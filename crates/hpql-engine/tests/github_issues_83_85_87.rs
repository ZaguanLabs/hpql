//! Regression and feature tests for GitHub issues #83, #85, and #87:
//! - #83: Composite-PK `AFTER` / `next_cursor` pagination (including deletion, mixed types,
//!   special characters, ASC/DESC, filtered prefix + ORDER BY suffix, DISTINCT, malformed cursor).
//! - #85: Full schema introspection (`_hpql_triggers`, `_hpql_foreign_keys`, `_hpql_checks`,
//!   extended `_hpql_tables`/`_hpql_columns`/`_hpql_indexes`, `SHOW TRIGGERS`,
//!   `SHOW CREATE TABLE` lossless round-trip, `SHOW COLUMNS` enum variants,
//!   `_hpql_sessions` / `_hpql_processes` with Admin-only RBAC and credential redaction).
//! - #87: `ALTER TABLE` `ADD FULLTEXT INDEX`, `DROP [VECTOR|FULLTEXT] INDEX`, `SET`/`DROP TTL`,
//!   `ADD`/`DROP CONSTRAINT`/`CHECK`/`FOREIGN KEY`, `SET`/`DROP NOT NULL`,
//!   `ALTER COLUMN TYPE` and `MODIFY COLUMN` (both autocommit and transactional commit/rollback).

use std::sync::Arc;

use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Params, QueryResult, Session};
use hpql_storage::PackedStorage;

fn open_engine() -> Result<Engine, HpqlError> {
    Engine::open(Arc::new(PackedStorage::in_memory()?))
}

type QueryRowsResult = (Vec<String>, Vec<Vec<Value>>, Option<String>);

fn query_rows(
    engine: &Engine,
    session: &mut Session,
    sql: &str,
    params: &Params,
) -> Result<QueryRowsResult, HpqlError> {
    let QueryResult::Rows {
        columns,
        rows,
        next_cursor,
        ..
    } = engine.execute_str(session, sql, params)?
    else {
        panic!("expected rows for `{sql}`");
    };
    Ok((
        columns,
        rows.into_iter().map(|r| r.values).collect(),
        next_cursor,
    ))
}

// ============================================================================
// Issue #83: Composite-PK cursor pagination
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_83_composite_pk_cursor_pagination_repro_and_edge_cases() -> Result<(), HpqlError> {
    let engine = open_engine()?;
    let mut s = Session::default();
    s.strict_indexes = false;
    let empty = Params::new();

    // Exact repro from issue #83
    engine.execute_str(
        &mut s,
        "TABLE t { a str, b str, v i64, PRIMARY KEY (a, b) };",
        &empty,
    )?;
    for i in 0..6i64 {
        let mut p = Params::new();
        p.insert("1".into(), Value::Str("t1".into()));
        p.insert("2".into(), Value::Str(format!("i{i}")));
        p.insert("3".into(), Value::I64(i));
        engine.execute_str(&mut s, "PUT t { a: $1, b: $2, v: $3 };", &p)?;
    }

    let mut seen: Vec<(String, String, i64)> = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..10 {
        let (rows, next) = match &cursor {
            None => {
                let (_, r, c) = query_rows(
                    &engine,
                    &mut s,
                    "GET t SCAN LIMIT 2 SELECT a, b, v;",
                    &empty,
                )?;
                (r, c)
            }
            Some(cur) => {
                let mut p = Params::new();
                p.insert("1".into(), Value::Str(cur.clone()));
                let (_, r, c) = query_rows(
                    &engine,
                    &mut s,
                    "GET t SCAN AFTER $1 LIMIT 2 SELECT a, b, v;",
                    &p,
                )?;
                (r, c)
            }
        };
        assert!(page < 3, "composite PK pagination looped infinitely");
        for r in rows {
            let (Value::Str(a), Value::Str(b), Value::I64(v)) = (&r[0], &r[1], &r[2]) else {
                panic!("unexpected row types: {r:?}");
            };
            seen.push((a.clone(), b.clone(), *v));
        }
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        seen,
        vec![
            ("t1".into(), "i0".into(), 0),
            ("t1".into(), "i1".into(), 1),
            ("t1".into(), "i2".into(), 2),
            ("t1".into(), "i3".into(), 3),
            ("t1".into(), "i4".into(), 4),
            ("t1".into(), "i5".into(), 5),
        ]
    );

    // Malformed composite cursor (legacy single string "t1") must NOT loop from row 0!
    let mut bad_p = Params::new();
    bad_p.insert("1".into(), Value::Str("t1".into()));
    let (_, bad_rows, bad_cur) = query_rows(
        &engine,
        &mut s,
        "GET t SCAN AFTER $1 LIMIT 2 SELECT a, b, v;",
        &bad_p,
    )?;
    assert!(bad_rows.is_empty());
    assert!(bad_cur.is_none());

    // Deleted cursor row mid-pagination must advance past the deleted composite key (not restart at 0).
    let (_, p0, c0) = query_rows(
        &engine,
        &mut s,
        "GET t SCAN LIMIT 2 SELECT a, b, v;",
        &empty,
    )?;
    assert_eq!(p0.len(), 2);
    let c0 = c0.expect("page 0 cursor");
    engine.execute_str(&mut s, "DELETE t WHERE a = 't1' AND b = 'i1';", &empty)?;
    let mut p1 = Params::new();
    p1.insert("1".into(), Value::Str(c0));
    let (_, p1_rows, _) = query_rows(
        &engine,
        &mut s,
        "GET t SCAN AFTER $1 LIMIT 2 SELECT a, b, v;",
        &p1,
    )?;
    assert_eq!(p1_rows.len(), 2);
    assert_eq!(p1_rows[0][1], Value::Str("i2".into()));
    assert_eq!(p1_rows[1][1], Value::Str("i3".into()));

    // Mixed-type 3-column composite PK with special characters (commas, quotes, brackets) + DESC order.
    engine.execute_str(
        &mut s,
        "TABLE mix { tenant str, seq i64, tag str, payload str, PRIMARY KEY (tenant, seq, tag) };",
        &empty,
    )?;
    let rows_in = [
        ("a,b", 1i64, "k\"1", "p1"),
        ("a,b", 2i64, "k[2]", "p2"),
        ("a,b", 10i64, "k,3", "p3"),
        ("c:d", 1i64, "k\\4", "p4"),
    ];
    for (tenant, seq, tag, payload) in rows_in {
        let mut p = Params::new();
        p.insert("t".into(), Value::Str(tenant.into()));
        p.insert("s".into(), Value::I64(seq));
        p.insert("g".into(), Value::Str(tag.into()));
        p.insert("p".into(), Value::Str(payload.into()));
        engine.execute_str(
            &mut s,
            "PUT mix { tenant: $t, seq: $s, tag: $g, payload: $p };",
            &p,
        )?;
    }
    let mut desc_seen = Vec::new();
    let mut cur: Option<String> = None;
    loop {
        let (rows, next) = match &cur {
            None => {
                let (_, r, c) = query_rows(
                    &engine,
                    &mut s,
                    "GET mix SCAN ORDER BY tenant DESC, seq DESC, tag DESC LIMIT 2 SELECT payload;",
                    &empty,
                )?;
                (r, c)
            }
            Some(c_str) => {
                let mut p = Params::new();
                p.insert("c".into(), Value::Str(c_str.clone()));
                let (_, r, c) = query_rows(
                    &engine,
                    &mut s,
                    "GET mix SCAN ORDER BY tenant DESC, seq DESC, tag DESC AFTER $c LIMIT 2 SELECT payload;",
                    &p,
                )?;
                (r, c)
            }
        };
        for r in rows {
            if let Value::Str(v) = &r[0] {
                desc_seen.push(v.clone());
            }
        }
        cur = next;
        if cur.is_none() {
            break;
        }
    }
    assert_eq!(desc_seen, vec!["p4", "p3", "p2", "p1"]);

    // Filtered prefix + ORDER BY suffix + deleted cursor row
    let (_, f0, fc0) = query_rows(
        &engine,
        &mut s,
        "GET mix SCAN WHERE tenant = 'a,b' ORDER BY seq ASC, tag ASC LIMIT 1 SELECT seq;",
        &empty,
    )?;
    assert_eq!(f0, vec![vec![Value::I64(1)]]);
    engine.execute_str(
        &mut s,
        "DELETE mix WHERE tenant = 'a,b' AND seq = 1 AND tag = 'k\"1';",
        &empty,
    )?;
    let mut fp = Params::new();
    fp.insert("c".into(), Value::Str(fc0.expect("filtered cursor")));
    let (_, f1, _) = query_rows(
        &engine,
        &mut s,
        "GET mix SCAN WHERE tenant = 'a,b' ORDER BY seq ASC, tag ASC AFTER $c LIMIT 2 SELECT seq;",
        &fp,
    )?;
    assert_eq!(f1, vec![vec![Value::I64(2)], vec![Value::I64(10)]]);
    Ok(())
}

// ============================================================================
// Issue #85: Full schema introspection + active sessions view
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_85_full_schema_introspection_show_create_and_sessions() -> Result<(), HpqlError> {
    let engine = open_engine()?;
    let mut admin = Session::default();
    let p = Params::new();

    engine.execute_str(
        &mut admin,
        "TABLE orgs {
            id i64 PRIMARY KEY AUTO_INCREMENT,
            slug str(64) UNIQUE COLLATE NOCASE
        };",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "TABLE docs {
            id i64 PRIMARY KEY,
            org_id i64 REFERENCES orgs(id) ON DELETE CASCADE ON UPDATE RESTRICT,
            status enum('draft', 'published', 'it''s live') DEFAULT 'draft',
            title str(200) COLLATE NOCASE,
            body str,
            score i64 CHECK (score >= 0),
            upper_title str GENERATED ALWAYS AS (UPPER(title)) VIRTUAL,
            doubled i64 GENERATED ALWAYS AS (score * 2) STORED,
            emb vec<f32, 3>?,
            expires_at timestamp?,
            CONSTRAINT chk_title_nonempty CHECK (LENGTH(title) > 0),
            INDEX idx_org_score (org_id, score DESC) INCLUDE (title) WHERE score > 10,
            INDEX idx_lower_title (LOWER(title)),
            VECTOR INDEX idx_emb (emb) USING HNSW METRIC cosine,
            FULLTEXT INDEX ft_docs (title WEIGHT 3, body WEIGHT 1.5) TOKENIZER trigram,
            TTL expires_at
        };",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "TABLE audit_log { id i64 PRIMARY KEY AUTO_INCREMENT, msg str };",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "CREATE TRIGGER trg_docs_upd AFTER UPDATE OF title, body ON docs FOR EACH ROW WHEN NEW.score > 0 BEGIN
            PUT audit_log { msg: NEW.title };
        END;",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "TABLE comp_tbl { a str, b i64, PRIMARY KEY (a, b) } WITHOUT ROWID;",
        &p,
    )?;

    engine.execute_str(&mut admin, "PUT orgs { id: 1, slug: 'acme' };", &p)?;
    engine.execute_str(
        &mut admin,
        "PUT docs { id: 1, org_id: 1, status: 'published', title: 'Hello', body: 'World', score: 25 };",
        &p,
    )?;

    // 1. SHOW COLUMNS exposes full enum('draft', 'published', 'it''s live') spelling.
    let (_, show_cols, _) = query_rows(&engine, &mut admin, "SHOW COLUMNS FROM docs;", &p)?;
    let status_row = show_cols
        .iter()
        .find(|r| r[0] == Value::Str("status".into()))
        .expect("status col");
    assert_eq!(
        status_row[1],
        Value::Str("enum('draft', 'published', 'it''s live')".into())
    );

    // 2. SHOW INDEXES includes btree, vector, AND fulltext indexes.
    let (_, show_idxs, _) = query_rows(&engine, &mut admin, "SHOW INDEXES ON docs;", &p)?;
    assert!(
        show_idxs
            .iter()
            .any(|r| r[0] == Value::Str("ft_docs".into()))
    );
    assert!(
        show_idxs
            .iter()
            .any(|r| r[0] == Value::Str("idx_emb".into()))
    );

    // 3. SHOW TRIGGERS [ON <table>] and _hpql_triggers.
    let (_, tr_all, _) = query_rows(&engine, &mut admin, "SHOW TRIGGERS;", &p)?;
    assert_eq!(tr_all.len(), 1);
    assert_eq!(tr_all[0][0], Value::Str("trg_docs_upd".into()));
    assert_eq!(tr_all[0][1], Value::Str("docs".into()));
    assert_eq!(tr_all[0][2], Value::Str("AFTER".into()));
    assert_eq!(tr_all[0][3], Value::Str("UPDATE".into()));
    assert_eq!(tr_all[0][4], Value::Str("title, body".into()));
    assert_eq!(tr_all[0][5], Value::Str("NEW.score > 0".into()));
    assert!(matches!(&tr_all[0][6], Value::Str(b) if b.contains("PUT audit_log")));

    let (_, tr_on, _) = query_rows(&engine, &mut admin, "SHOW TRIGGERS ON docs;", &p)?;
    assert_eq!(tr_on.len(), 1);
    let (_, tr_empty, _) = query_rows(&engine, &mut admin, "SHOW TRIGGERS ON orgs;", &p)?;
    assert!(tr_empty.is_empty());

    let (_, vt_tr, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_triggers WHERE table_name = 'docs' SELECT trigger_name, timing, event, update_columns, when_expr;",
        &p,
    )?;
    assert_eq!(vt_tr.len(), 1);
    assert_eq!(vt_tr[0][0], Value::Str("trg_docs_upd".into()));
    assert_eq!(vt_tr[0][3], Value::Str("title, body".into()));

    // 4. _hpql_foreign_keys.
    let (_, fks, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_foreign_keys WHERE table_name = 'docs' SELECT column_name, referenced_table, referenced_column, on_delete, on_update;",
        &p,
    )?;
    assert_eq!(
        fks,
        vec![vec![
            Value::Str("org_id".into()),
            Value::Str("orgs".into()),
            Value::Str("id".into()),
            Value::Str("CASCADE".into()),
            Value::Str("RESTRICT".into()),
        ]]
    );

    // 5. _hpql_checks.
    let (_, checks, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_checks WHERE table_name = 'docs' ORDER BY ordinal ASC SELECT constraint_name, expression;",
        &p,
    )?;
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0][0], Value::Null);
    assert_eq!(checks[0][1], Value::Str("score >= 0".into()));
    assert_eq!(checks[1][0], Value::Str("chk_title_nonempty".into()));
    assert_eq!(checks[1][1], Value::Str("LENGTH(title) > 0".into()));

    // 6. Extended _hpql_tables, _hpql_columns, _hpql_indexes.
    let (_, t_info, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_tables WHERE table_name = 'docs' SELECT ttl_column, without_rowid, temporary, primary_key, foreign_key_count, row_count;",
        &p,
    )?;
    assert_eq!(
        t_info,
        vec![vec![
            Value::Str("expires_at".into()),
            Value::Bool(false),
            Value::Bool(false),
            Value::Str("id".into()),
            Value::I64(1),
            Value::I64(1),
        ]]
    );

    let (_, comp_cols, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_columns WHERE table_name = 'comp_tbl' ORDER BY pk_ordinal ASC SELECT column_name, pk_ordinal;",
        &p,
    )?;
    assert_eq!(
        comp_cols,
        vec![
            vec![Value::Str("a".into()), Value::I64(1)],
            vec![Value::Str("b".into()), Value::I64(2)],
        ]
    );

    let (_, doc_cols, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_columns WHERE table_name = 'docs' AND column_name IN ('status', 'title', 'upper_title', 'doubled') ORDER BY ordinal ASC SELECT column_name, type_sql, default_sql, generated_expr, generated_storage, collation;",
        &p,
    )?;
    assert_eq!(doc_cols.len(), 4);
    assert_eq!(
        doc_cols[0][1],
        Value::Str("enum('draft', 'published', 'it''s live')".into())
    );
    assert_eq!(doc_cols[0][2], Value::Str("'draft'".into()));
    assert_eq!(doc_cols[1][5], Value::Str("NOCASE".into()));
    assert_eq!(doc_cols[2][3], Value::Str("UPPER(title)".into()));
    assert_eq!(doc_cols[2][4], Value::Str("VIRTUAL".into()));
    assert_eq!(doc_cols[3][3], Value::Str("score * 2".into()));
    assert_eq!(doc_cols[3][4], Value::Str("STORED".into()));

    let (_, idx_ext, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_indexes WHERE table_name = 'docs' AND index_name IN ('idx_org_score', 'idx_lower_title') ORDER BY index_name ASC SELECT index_name, where_sql, has_expr_keys, key_exprs;",
        &p,
    )?;
    assert_eq!(idx_ext.len(), 2);
    assert_eq!(idx_ext[0][0], Value::Str("idx_lower_title".into()));
    assert_eq!(idx_ext[0][2], Value::Bool(true));
    assert!(matches!(&idx_ext[0][3], Value::Str(s) if s.contains("LOWER(title)")));
    assert_eq!(idx_ext[1][0], Value::Str("idx_org_score".into()));
    assert_eq!(idx_ext[1][1], Value::Str("score > 10".into()));
    assert_eq!(idx_ext[1][2], Value::Bool(false));

    // 7. SHOW CREATE TABLE lossless round-trip for both single-PK kitchen-sink table and composite-PK WITHOUT ROWID table.
    for tbl_name in ["docs", "comp_tbl"] {
        let (_, show_create, _) = query_rows(
            &engine,
            &mut admin,
            &format!("SHOW CREATE TABLE {tbl_name};"),
            &p,
        )?;
        assert_eq!(show_create.len(), 1);
        let Value::Str(ddl) = &show_create[0][1] else {
            panic!("expected DDL string");
        };
        let parsed = hpql_lang::parse_statement(ddl)?;
        let hpql_lang::Statement::CreateTable {
            table: reparsed, ..
        } = parsed
        else {
            panic!("expected CreateTable from SHOW CREATE TABLE, got: {ddl}");
        };
        assert_eq!(reparsed.name, tbl_name);

        // Execute renamed copy to confirm engine validation accepts the generated DDL 100%.
        let copy_name = format!("{tbl_name}_copy");
        let copy_ddl = ddl.replacen(
            &format!("TABLE {tbl_name} {{"),
            &format!("TABLE {copy_name} {{"),
            1,
        );
        engine.execute_str(&mut admin, &copy_ddl, &p)?;
    }

    // 8. _hpql_sessions / _hpql_processes + credential redaction + Admin-only RBAC.
    let sess_guard =
        engine.register_active_session(101, "root".into(), "127.0.0.1".into(), "default".into());
    let query_guard = engine.begin_session_query(
        101,
        "default",
        true,
        "CREATE USER 'secret'@'localhost' IDENTIFIED BY 'topsecret123';",
    );
    let (_, sess_rows, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_sessions WHERE session_id = 101 SELECT username, client_host, in_transaction, state, current_query;",
        &p,
    )?;
    assert_eq!(sess_rows.len(), 1);
    assert_eq!(sess_rows[0][0], Value::Str("root".into()));
    assert_eq!(sess_rows[0][2], Value::Bool(true));
    assert_eq!(sess_rows[0][3], Value::Str("running".into()));
    assert_eq!(
        sess_rows[0][4],
        Value::Str("<redacted credential statement>".into())
    );
    drop(query_guard);

    let (_, proc_rows, _) = query_rows(
        &engine,
        &mut admin,
        "GET _hpql_processes WHERE session_id = 101 SELECT state, current_query, queries_executed;",
        &p,
    )?;
    assert_eq!(proc_rows[0][0], Value::Str("idle".into()));
    assert_eq!(proc_rows[0][1], Value::Null);
    assert_eq!(proc_rows[0][2], Value::I64(1));

    // RBAC: non-admin (even with METRICS + READ on *.*) is DENIED _hpql_sessions and _hpql_processes,
    // and only sees tables they are granted visibility on in _hpql_triggers/_hpql_foreign_keys/_hpql_checks.
    engine.execute_str(
        &mut admin,
        "CREATE USER 'observer'@'127.0.0.1' IDENTIFIED BY 'pw123';",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "GRANT METRICS ON *.* TO 'observer'@'127.0.0.1';",
        &p,
    )?;
    engine.execute_str(
        &mut admin,
        "GRANT READ ON default.orgs TO 'observer'@'127.0.0.1';",
        &p,
    )?;
    let obs_user = engine.authenticate("observer", "pw123", "127.0.0.1")?;
    let mut obs = engine.authenticated_session(obs_user, false, Some("default".into()))?;

    assert!(matches!(
        engine.execute_str(&mut obs, "GET _hpql_sessions;", &p),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.execute_str(&mut obs, "GET _hpql_processes;", &p),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.execute_str(&mut obs, "SHOW CREATE TABLE docs;", &p),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.execute_str(&mut obs, "SHOW TRIGGERS ON docs;", &p),
        Err(HpqlError::PermissionDenied(_))
    ));
    // Observer CAN inspect orgs (granted READ) and does NOT see docs triggers/checks/FKs!
    assert!(
        engine
            .execute_str(&mut obs, "SHOW CREATE TABLE orgs;", &p)
            .is_ok()
    );
    let (_, obs_triggers, _) = query_rows(&engine, &mut obs, "GET _hpql_triggers;", &p)?;
    assert!(obs_triggers.is_empty());
    let (_, obs_fks, _) = query_rows(&engine, &mut obs, "GET _hpql_foreign_keys;", &p)?;
    assert!(obs_fks.is_empty());
    let (_, obs_checks, _) = query_rows(&engine, &mut obs, "GET _hpql_checks;", &p)?;
    assert!(obs_checks.is_empty());

    drop(sess_guard);
    let (_, after_drop, _) = query_rows(&engine, &mut admin, "GET _hpql_sessions;", &p)?;
    assert!(after_drop.is_empty());
    Ok(())
}

// ============================================================================
// Issue #87: ALTER TABLE ADD/DROP FULLTEXT & VECTOR INDEX, TTL, CONSTRAINTS,
//            NULLABILITY, AND COLUMN TYPE CHANGES
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn issue_87_alter_table_fulltext_vector_ttl_constraints_and_column_changes() -> Result<(), HpqlError>
{
    let engine = open_engine()?;
    let mut s = Session::default();
    let p = Params::new();

    engine.execute_str(&mut s, "TABLE parents { id i64 PRIMARY KEY };", &p)?;
    engine.execute_str(&mut s, "PUT parents { id: 10 };", &p)?;

    engine.execute_str(
        &mut s,
        "TABLE articles {
            id i64 PRIMARY KEY,
            parent_id i64?,
            title str,
            body str,
            score i32,
            status enum('draft', 'open'),
            notes str?,
            emb vec<f32, 3>?,
            expires_at timestamp?,
            INDEX idx_score (score),
            VECTOR INDEX idx_emb (emb) USING HNSW METRIC cosine
        };",
        &p,
    )?;
    engine.execute_str(
        &mut s,
        "PUT articles { id: 1, parent_id: 10, title: 'Rust Engine', body: 'Fast storage and search', score: 100, status: 'draft', notes: 'ok', emb: [1.0, 0.0, 0.0] };",
        &p,
    )?;
    engine.execute_str(
        &mut s,
        "PUT articles { id: 2, parent_id: 10, title: 'PHP Driver', body: 'Native binary wire protocol', score: 50, status: 'open', notes: 'ok2', emb: [0.0, 1.0, 0.0] };",
        &p,
    )?;

    // 1. ALTER TABLE ADD FULLTEXT INDEX backfills existing rows!
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ADD FULLTEXT INDEX ft_articles (title WEIGHT 3, body) TOKENIZER code;",
        &p,
    )?;
    let (_, fts_hits, _) = query_rows(
        &engine,
        &mut s,
        "GET fts_match('articles', 'binary protocol') SELECT id;",
        &p,
    )?;
    assert_eq!(fts_hits, vec![vec![Value::I64(2)]]);

    // 2. ALTER TABLE DROP INDEX works on BOTH vector AND fulltext indexes (and explicit DROP VECTOR/FULLTEXT INDEX)!
    engine.execute_str(&mut s, "ALTER TABLE articles DROP INDEX idx_emb;", &p)?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "GET articles NEAR(emb, [1.0, 0.0, 0.0], LIMIT 1) SELECT id;",
                &p
            )
            .is_err()
    );
    // Re-add vector index, then drop via DROP VECTOR INDEX inside a rolled-back tx vs committed tx!
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ADD VECTOR INDEX idx_emb (emb) USING HNSW METRIC cosine;",
        &p,
    )?;
    engine.execute_str(&mut s, "BEGIN;", &p)?;
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles DROP VECTOR INDEX idx_emb;",
        &p,
    )?;
    engine.execute_str(&mut s, "ROLLBACK;", &p)?;
    // Vector index must STILL work after ROLLBACK!
    let (_, vec_rows, _) = query_rows(
        &engine,
        &mut s,
        "GET articles NEAR(emb, [1.0, 0.0, 0.0], LIMIT 1) SELECT id;",
        &p,
    )?;
    assert_eq!(vec_rows, vec![vec![Value::I64(1)]]);

    engine.execute_str(&mut s, "BEGIN;", &p)?;
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles DROP VECTOR INDEX idx_emb;",
        &p,
    )?;
    engine.execute_str(&mut s, "COMMIT;", &p)?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "GET articles NEAR(emb, [1.0, 0.0, 0.0], LIMIT 1) SELECT id;",
                &p
            )
            .is_err()
    );

    // Drop fulltext index via DROP INDEX (generic) and verify FTS index is removed cleanly.
    engine.execute_str(&mut s, "ALTER TABLE articles DROP INDEX ft_articles;", &p)?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "GET fts_match('articles', 'binary protocol') SELECT id;",
                &p
            )
            .is_err()
    );
    // Re-add fulltext index and drop via explicit DROP FULLTEXT INDEX.
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ADD FULLTEXT INDEX ft_tri (title) TOKENIZER trigram;",
        &p,
    )?;
    let (_, tri_hits, _) = query_rows(
        &engine,
        &mut s,
        "GET fts_match('articles', 'Engin') SELECT id;",
        &p,
    )?;
    assert_eq!(tri_hits, vec![vec![Value::I64(1)]]);
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles DROP FULLTEXT INDEX ft_tri;",
        &p,
    )?;

    // 3. ALTER TABLE SET TTL / DROP TTL.
    engine.execute_str(&mut s, "ALTER TABLE articles SET TTL expires_at;", &p)?;
    engine.execute_str(
        &mut s,
        "PUT articles { id: 99, parent_id: 10, title: 'Expired', body: 'x', score: 1, status: 'draft', notes: 'x', expires_at: 1 };",
        &p,
    )?;
    let (_, exp_rows, _) =
        query_rows(&engine, &mut s, "GET articles WHERE id = 99 SELECT id;", &p)?;
    assert!(exp_rows.is_empty());
    engine.execute_str(&mut s, "ALTER TABLE articles DROP TTL;", &p)?;
    // After DROP TTL, row 99 is no longer filtered as expired!
    let (_, unexp_rows, _) =
        query_rows(&engine, &mut s, "GET articles WHERE id = 99 SELECT id;", &p)?;
    assert_eq!(unexp_rows, vec![vec![Value::I64(99)]]);
    engine.execute_str(&mut s, "DELETE articles WHERE id = 99;", &p)?;

    // 4. ALTER TABLE ADD/DROP CONSTRAINT (CHECK + FOREIGN KEY) with existing-row validation!
    // Failing CHECK against existing rows must abort atomically.
    assert!(
        engine
            .execute_str(
                &mut s,
                "ALTER TABLE articles ADD CONSTRAINT chk_hi CHECK (score > 75);",
                &p
            )
            .is_err()
    );
    // Valid CHECK succeeds and enforces on future writes.
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ADD CONSTRAINT chk_pos CHECK (score > 0);",
        &p,
    )?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "PUT articles { id: 3, parent_id: 10, title: 'Bad', body: 'x', score: -5, status: 'draft', notes: 'x' };",
                &p
            )
            .is_err()
    );
    engine.execute_str(&mut s, "ALTER TABLE articles DROP CONSTRAINT chk_pos;", &p)?;

    // ADD FOREIGN KEY validates existing rows and enforces future writes.
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ADD CONSTRAINT fk_parent FOREIGN KEY (parent_id) REFERENCES parents(id) ON DELETE SET NULL;",
        &p,
    )?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "PUT articles { id: 3, parent_id: 999, title: 'Orphan', body: 'x', score: 1, status: 'draft', notes: 'x' };",
                &p
            )
            .is_err()
    );
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles DROP FOREIGN KEY parent_id;",
        &p,
    )?;

    // 5. ALTER COLUMN SET NOT NULL / DROP NOT NULL.
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ALTER COLUMN notes SET NOT NULL;",
        &p,
    )?;
    assert!(
        engine
            .execute_str(
                &mut s,
                "PUT articles { id: 3, parent_id: 10, title: 'NoNotes', body: 'x', score: 1, status: 'draft', notes: null };",
                &p
            )
            .is_err()
    );
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ALTER COLUMN notes DROP NOT NULL;",
        &p,
    )?;
    engine.execute_str(
        &mut s,
        "PUT articles { id: 3, parent_id: 10, title: 'NullNotes', body: 'x', score: 1, status: 'draft', notes: null };",
        &p,
    )?;
    // Now SET NOT NULL must fail because row 3 has NULL!
    assert!(
        engine
            .execute_str(
                &mut s,
                "ALTER TABLE articles ALTER COLUMN notes SET NOT NULL;",
                &p
            )
            .is_err()
    );
    engine.execute_str(&mut s, "DELETE articles WHERE id = 3;", &p)?;

    // 6. ALTER COLUMN TYPE + MODIFY COLUMN (widening i32 -> i64 rebuilds idx_score, enum expansion).
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles ALTER COLUMN score TYPE i64;",
        &p,
    )?;
    // Indexed lookup on score must work with widened i64 type!
    let (_, big_score_before, _) = query_rows(
        &engine,
        &mut s,
        "GET articles WHERE score = 100 SELECT id, score;",
        &p,
    )?;
    assert_eq!(big_score_before, vec![vec![Value::I64(1), Value::I64(100)]]);
    engine.execute_str(
        &mut s,
        "UPDATE articles WHERE id = 1 SET score = 5000000000;",
        &p,
    )?;
    let (_, big_score, _) = query_rows(
        &engine,
        &mut s,
        "GET articles WHERE score = 5000000000 SELECT id, score;",
        &p,
    )?;
    assert_eq!(
        big_score,
        vec![vec![Value::I64(1), Value::I64(5_000_000_000)]]
    );

    // Enum expansion via MODIFY COLUMN
    engine.execute_str(
        &mut s,
        "ALTER TABLE articles MODIFY COLUMN status enum('draft', 'open', 'archived');",
        &p,
    )?;
    engine.execute_str(
        &mut s,
        "UPDATE articles WHERE id = 2 SET status = 'archived';",
        &p,
    )?;
    // Shrinking enum to remove an in-use variant ('archived') must fail atomically!
    assert!(
        engine
            .execute_str(
                &mut s,
                "ALTER TABLE articles MODIFY COLUMN status enum('draft', 'open');",
                &p
            )
            .is_err()
    );
    // Incompatible type change (vec -> i64) and PK type change must be rejected.
    assert!(
        engine
            .execute_str(
                &mut s,
                "ALTER TABLE articles ALTER COLUMN emb TYPE i64;",
                &p
            )
            .is_err()
    );
    assert!(
        engine
            .execute_str(&mut s, "ALTER TABLE articles ALTER COLUMN id TYPE str;", &p)
            .is_err()
    );
    Ok(())
}

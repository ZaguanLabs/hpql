#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]
//! Defensive fail-closed regression tests for RBAC enforcement and tenant/database
//! isolation across `_hpql_*` virtual tables, prepared/compiled statements, `EXPLAIN`,
//! error hints, `fts_match`, `WITH RECURSIVE` CTEs, triggers, and `WRITE`-only predicates.

use std::ops::ControlFlow;
use std::sync::Arc;

use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, FtsSearchOptions, Params, QueryResult, Session};
use hpql_lang::parse_statement;
use hpql_storage::PackedStorage;

fn exec(engine: &Engine, session: &mut Session, sql: &str) -> QueryResult {
    engine
        .execute_str(session, sql, &Params::new())
        .unwrap_or_else(|e| panic!("expected Ok for `{sql}`, got {e:?}"))
}

fn exec_params(engine: &Engine, session: &mut Session, sql: &str, params: &Params) -> QueryResult {
    engine
        .execute_str(session, sql, params)
        .unwrap_or_else(|e| panic!("expected Ok for `{sql}`, got {e:?}"))
}

fn denied(engine: &Engine, session: &mut Session, sql: &str) -> String {
    let err = engine
        .execute_str(session, sql, &Params::new())
        .expect_err(&format!("expected PermissionDenied for `{sql}`"));
    assert!(
        matches!(err, HpqlError::PermissionDenied(_)),
        "expected PermissionDenied for `{sql}`, got {err:?}"
    );
    err.to_string()
}

fn denied_params(engine: &Engine, session: &mut Session, sql: &str, params: &Params) -> String {
    let err = engine
        .execute_str(session, sql, params)
        .expect_err(&format!("expected PermissionDenied for `{sql}`"));
    assert!(
        matches!(err, HpqlError::PermissionDenied(_)),
        "expected PermissionDenied for `{sql}`, got {err:?}"
    );
    err.to_string()
}

fn col0(res: QueryResult) -> Vec<Value> {
    let QueryResult::Rows { rows, .. } = res else {
        panic!("expected Rows, got {res:?}");
    };
    rows.into_iter().map(|r| r.values[0].clone()).collect()
}

fn login(engine: &Engine, user: &str, pw: &str, db: Option<&str>) -> Session {
    let rec = engine.authenticate(user, pw, "127.0.0.1").unwrap();
    engine
        .authenticated_session(rec, false, db.map(str::to_owned))
        .unwrap()
}

#[test]
fn virtual_tables_isolate_metrics_role_and_live_subscriptions_by_tenant() {
    let engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
    let mut admin = login(&engine, "root", "root-pw", Some("default"));

    for stmt in [
        "CREATE DATABASE tenant_a;",
        "CREATE DATABASE tenant_b;",
        "USE tenant_a;",
        "TABLE public_a { id i64 PRIMARY KEY, label str };",
        "TABLE secret_a { id i64 PRIMARY KEY, api_key str };",
        "USE tenant_b;",
        "TABLE public_b { id i64 PRIMARY KEY, label str };",
        "TABLE secret_b { id i64 PRIMARY KEY, payroll i64 };",
        "USE default;",
        "CREATE USER 'monitor'@'127.0.0.1' IDENTIFIED BY 'mon-pw';",
        "GRANT METRICS ON *.* TO 'monitor'@'127.0.0.1';",
        "CREATE USER 'tenant_a_mon'@'127.0.0.1' IDENTIFIED BY 'ta-pw';",
        "GRANT READ ON tenant_a.public_a TO 'tenant_a_mon'@'127.0.0.1';",
        "GRANT METRICS ON *.* TO 'tenant_a_mon'@'127.0.0.1';",
    ] {
        exec(&engine, &mut admin, stmt);
    }

    // Scoped ADMIN / METRICS grants must fail closed instead of polluting catalog visibility.
    denied(
        &engine,
        &mut admin,
        "GRANT METRICS ON tenant_a.* TO 'monitor'@'127.0.0.1';",
    );
    denied(
        &engine,
        &mut admin,
        "GRANT ADMIN ON tenant_a.public_a TO 'monitor'@'127.0.0.1';",
    );

    // Physical DDL cannot shadow reserved `_hpql_*` virtual system table names.
    assert!(matches!(
        engine.execute_str(
            &mut admin,
            "TABLE _hpql_tables { id i64 PRIMARY KEY };",
            &Params::new()
        ),
        Err(HpqlError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        engine.execute_str(
            &mut admin,
            "TABLE _hpql_custom { id i64 PRIMARY KEY };",
            &Params::new()
        ),
        Err(HpqlError::InvalidIdentifier(_))
    ));
    exec(&engine, &mut admin, "USE tenant_a;");
    assert!(matches!(
        engine.execute_str(
            &mut admin,
            "ALTER TABLE public_a RENAME TO _hpql_metrics;",
            &Params::new()
        ),
        Err(HpqlError::InvalidIdentifier(_))
    ));

    // Active subscriptions across both tenants and hidden tables.
    let _sub_a_pub = engine.subscribe_live("tenant_a", "public_a", 8);
    let _sub_a_sec = engine.subscribe_live("tenant_a", "secret_a", 8);
    let _sub_b_sec = engine.subscribe_live("tenant_b", "secret_b", 8);

    // 1. Pure METRICS user must NOT gain catalog/database visibility!
    let mut monitor = login(&engine, "monitor", "mon-pw", None);
    assert!(col0(exec(&engine, &mut monitor, "SHOW DATABASES;")).is_empty());
    for stmt in [
        "USE tenant_a;",
        "USE tenant_b;",
        "USE default;",
        "SHOW TABLES;",
        "SHOW COLUMNS FROM public_a;",
        "SHOW INDEXES ON public_a;",
        "GET _hpql_tables SELECT table_name;",
        "GET _hpql_columns SELECT table_name;",
        "GET _hpql_indexes SELECT table_name;",
        "EXPLAIN GET _hpql_tables SELECT table_name;",
    ] {
        denied(&engine, &mut monitor, stmt);
    }
    // Metrics counters and session budget remain accessible.
    assert!(
        !col0(exec(
            &engine,
            &mut monitor,
            "GET _hpql_metrics WHERE metric = 'queries_total' SELECT value;"
        ))
        .is_empty()
    );
    assert!(
        !col0(exec(
            &engine,
            &mut monitor,
            "GET _hpql_budget SELECT dialect;"
        ))
        .is_empty()
    );
    // `_hpql_live_subscriptions` must NEVER leak tenant database or table names to METRICS-only caller.
    assert!(
        col0(exec(
            &engine,
            &mut monitor,
            "GET _hpql_live_subscriptions SELECT table_name;"
        ))
        .is_empty()
    );
    assert_eq!(
        col0(exec(
            &engine,
            &mut monitor,
            "GET _hpql_live_subscriptions WHERE database = 'tenant_b' SELECT COUNT(*);"
        )),
        vec![Value::I64(0)]
    );

    // 2. Tenant user with READ on tenant_a.public_a + METRICS sees ONLY tenant_a.public_a.
    let mut ta = login(&engine, "tenant_a_mon", "ta-pw", Some("tenant_a"));
    assert_eq!(
        col0(exec(&engine, &mut ta, "SHOW DATABASES;")),
        vec![Value::Str("tenant_a".into())]
    );
    denied(&engine, &mut ta, "USE tenant_b;");
    denied(&engine, &mut ta, "SHOW COLUMNS FROM secret_a;");
    denied(&engine, &mut ta, "SHOW INDEXES ON secret_a;");
    assert_eq!(
        col0(exec(
            &engine,
            &mut ta,
            "GET _hpql_tables SELECT table_name;"
        )),
        vec![Value::Str("public_a".into())]
    );
    assert!(
        col0(exec(
            &engine,
            &mut ta,
            "GET _hpql_columns SELECT table_name;"
        ))
        .iter()
        .all(|v| v == &Value::Str("public_a".into()))
    );
    assert_eq!(
        col0(exec(
            &engine,
            &mut ta,
            "GET _hpql_live_subscriptions SELECT table_name;"
        )),
        vec![Value::Str("public_a".into())]
    );
    denied(&engine, &mut ta, "GET _hpql_tables FOR UPDATE SELECT *;");

    // 3. Global admin sees all 3 active subscriptions across both tenants.
    let all_subs = col0(exec(
        &engine,
        &mut admin,
        "GET _hpql_live_subscriptions ORDER BY table_name ASC SELECT table_name;",
    ));
    assert_eq!(
        all_subs,
        vec![
            Value::Str("public_a".into()),
            Value::Str("secret_a".into()),
            Value::Str("secret_b".into()),
        ]
    );
}

#[test]
fn prepared_compiled_get_and_traverse_enforce_rbac_tenant_and_engine_isolation() {
    let engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    let other_engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
    let mut admin = login(&engine, "root", "root-pw", Some("default"));

    for stmt in [
        "CREATE DATABASE tenant_a;",
        "CREATE DATABASE tenant_b;",
        "USE tenant_a;",
        "TABLE items { id i64 PRIMARY KEY, val str, FULLTEXT INDEX ft_val (val) TOKENIZER trigram };",
        "TABLE secrets { id i64 PRIMARY KEY, token str, FULLTEXT INDEX ft_tok (token) TOKENIZER trigram };",
        "TABLE edges { id i64 PRIMARY KEY, src i64, dst i64, INDEX idx_src (src) INCLUDE (dst) };",
        "PUT items { id: 1, val: 'alpha' };",
        "PUT secrets { id: 1, token: 'top-secret-a' };",
        "PUT edges { id: 1, src: 10, dst: 20 };",
        "USE tenant_b;",
        "TABLE items { id i64 PRIMARY KEY, val str };",
        "PUT items { id: 1, val: 'beta-tenant-b' };",
        "USE default;",
        "CREATE USER 'alice'@'127.0.0.1' IDENTIFIED BY 'alice-pw';",
        "GRANT READ ON tenant_a.items TO 'alice'@'127.0.0.1';",
        "CREATE USER 'dual'@'127.0.0.1' IDENTIFIED BY 'dual-pw';",
        "GRANT READ ON tenant_a.items TO 'dual'@'127.0.0.1';",
        "GRANT READ ON tenant_b.items TO 'dual'@'127.0.0.1';",
        "CREATE USER 'grapher'@'127.0.0.1' IDENTIFIED BY 'graph-pw';",
        "GRANT READ ON tenant_a.edges TO 'grapher'@'127.0.0.1';",
    ] {
        exec(&engine, &mut admin, stmt);
    }

    // Also create a matching table in `other_engine` to prove cross-engine plans fail closed.
    let mut other_sess = Session::default();
    other_engine
        .execute_str(
            &mut other_sess,
            "TABLE items { id i64 PRIMARY KEY, val str };",
            &Params::new(),
        )
        .unwrap();

    let stmt_items = parse_statement("GET items WHERE id = $id SELECT val;").unwrap();
    let stmt_secrets = parse_statement("GET secrets WHERE id = $id SELECT token;").unwrap();
    let plan_a_items = engine
        .compile_fast_get("tenant_a", &stmt_items)
        .unwrap()
        .expect("compiled tenant_a.items");
    let plan_a_secrets = engine
        .compile_fast_get("tenant_a", &stmt_secrets)
        .unwrap()
        .expect("compiled tenant_a.secrets");
    let tenant_b_items_plan = engine
        .compile_fast_get("tenant_b", &stmt_items)
        .unwrap()
        .expect("compiled tenant_b.items");
    let trav_a = engine
        .prepare_traverse_i64("tenant_a", "edges", "src", "dst", None)
        .unwrap();

    let mut params = Params::new();
    params.insert("id".into(), Value::I64(1));

    let alice_a = login(&engine, "alice", "alice-pw", Some("tenant_a"));

    // 1. Authorized compiled GET + streaming succeed on `tenant_a.items`.
    let (_, rows, _) = engine
        .execute_compiled_get_in_session(&alice_a, &plan_a_items, &params)
        .unwrap()
        .expect("compiled fast hit");
    assert_eq!(rows[0].values, vec![Value::Str("alpha".into())]);

    let mut streamed = Vec::new();
    assert!(
        engine
            .execute_compiled_get_each_in_session(&alice_a, &plan_a_items, &params, &mut |sr| {
                streamed.push(sr.decode_col(0)?);
                Ok(ControlFlow::Continue(()))
            })
            .unwrap()
    );
    assert_eq!(streamed, vec![Value::Str("alpha".into())]);

    // 2. Unauthorized table compiled GET + streaming fail closed with PermissionDenied!
    assert!(matches!(
        engine.execute_compiled_get_in_session(&alice_a, &plan_a_secrets, &params),
        Err(HpqlError::PermissionDenied(_))
    ));
    let mut leaked_calls = 0usize;
    assert!(matches!(
        engine.execute_compiled_get_each_in_session(
            &alice_a,
            &plan_a_secrets,
            &params,
            &mut |_| {
                leaked_calls += 1;
                Ok(ControlFlow::Continue(()))
            }
        ),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert_eq!(leaked_calls, 0);

    // 3. Cross-tenant compiled plan (same table name `items` in `tenant_b`) fails closed!
    assert!(matches!(
        engine.execute_compiled_get_in_session(&alice_a, &tenant_b_items_plan, &params),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.execute_compiled_get_each_in_session(
            &alice_a,
            &tenant_b_items_plan,
            &params,
            &mut |_| {
                leaked_calls += 1;
                Ok(ControlFlow::Continue(()))
            }
        ),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert_eq!(leaked_calls, 0);

    // 4. Dual-tenant caller sitting in `tenant_b` MUST NOT execute a `tenant_a` compiled plan!
    let dual_b = login(&engine, "dual", "dual-pw", Some("tenant_b"));
    assert!(
        engine
            .execute_compiled_get_in_session(&dual_b, &plan_a_items, &params)
            .unwrap()
            .is_none()
    );
    assert!(
        !engine
            .execute_compiled_get_each_in_session(&dual_b, &plan_a_items, &params, &mut |_| {
                leaked_calls += 1;
                Ok(ControlFlow::Continue(()))
            })
            .unwrap()
    );
    assert_eq!(leaked_calls, 0);

    // 5. Cross-engine compiled plan and prepared traverse plan fail closed!
    assert!(matches!(
        other_engine.execute_compiled_get_in_session(&other_sess, &plan_a_items, &params),
        Err(HpqlError::TransactionState(_))
    ));
    assert!(matches!(
        other_engine.execute_compiled_get_fast(&plan_a_items, &params),
        Err(HpqlError::TransactionState(_))
    ));
    assert!(matches!(
        other_engine.execute_traverse_i64(&trav_a, 10, None, 2, 16, 64),
        Err(HpqlError::TransactionState(_))
    ));

    // 6. Session-scoped prepared traverse enforces both tenant DB match and table Read!
    assert!(matches!(
        engine.execute_traverse_i64_in_session(&alice_a, &trav_a, 10, None, 2, 16, 64),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.execute_traverse_i64_in_session(&dual_b, &trav_a, 10, None, 2, 16, 64),
        Err(HpqlError::PermissionDenied(_))
    ));
    let grapher_a = login(&engine, "grapher", "graph-pw", Some("tenant_a"));
    assert_eq!(
        engine
            .execute_traverse_i64_in_session(&grapher_a, &trav_a, 10, None, 2, 16, 64)
            .unwrap(),
        vec![(20, 1)]
    );

    // 7. Session-scoped engine helpers enforce RBAC on authenticated sessions!
    let mut alice_mut = login(&engine, "alice", "alice-pw", Some("tenant_a"));
    assert!(matches!(
        engine.fts_search_rows_in_session_filtered(
            &alice_mut,
            "secrets",
            "ft_tok",
            "secret",
            FtsSearchOptions::new(10),
            None,
            &Params::new(),
            &[],
        ),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.fts_delete_all(&mut alice_mut, "items"),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.fts_rebuild(&mut alice_mut, "items"),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.bulk_insert_positional_in_session(&mut alice_mut, "items", vec![]),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.bulk_update_by_pk_in_session(
            &mut alice_mut,
            "items",
            &["val"],
            vec![(Value::I64(1), vec![Value::Str("hacked".into())])],
        ),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.get_db_pragma_i64("tenant_b", "user_version", Some(&alice_mut)),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        engine.set_db_pragma_i64("tenant_a", "user_version", 7, Some(&mut alice_mut)),
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(
        engine
            .session_table_columns(Some(&alice_mut), "tenant_a", "secrets")
            .is_none()
    );
    assert!(
        engine
            .session_table_columns(Some(&alice_mut), "tenant_a", "items")
            .is_some()
    );

    // 8. Live grant revocation and password rotation immediately reject fresh compiled plans!
    exec(
        &engine,
        &mut admin,
        "REVOKE READ ON tenant_a.items FROM 'alice'@'127.0.0.1';",
    );
    let fresh_plan = engine
        .compile_fast_get("tenant_a", &stmt_items)
        .unwrap()
        .expect("fresh plan");
    assert!(matches!(
        engine.execute_compiled_get_in_session(&alice_a, &fresh_plan, &params),
        Err(HpqlError::PermissionDenied(_))
    ));
    exec(
        &engine,
        &mut admin,
        "GRANT READ ON tenant_a.items TO 'alice'@'127.0.0.1';",
    );
    exec(
        &engine,
        &mut admin,
        "ALTER USER 'alice'@'127.0.0.1' IDENTIFIED BY 'rotated-pw';",
    );
    let post_rotate_plan = engine
        .compile_fast_get("tenant_a", &stmt_items)
        .unwrap()
        .expect("post-rotate plan");
    assert!(matches!(
        engine.execute_compiled_get_in_session(&alice_a, &post_rotate_plan, &params),
        Err(HpqlError::AuthFailed)
    ));
}

#[test]
fn explain_enforces_rbac_redacts_passwords_and_handles_virtual_joins() {
    let engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
    let mut admin = login(&engine, "root", "root-pw", Some("default"));

    for stmt in [
        "TABLE posts { id i64 PRIMARY KEY, title str };",
        "TABLE secrets { id i64 PRIMARY KEY, body str, FULLTEXT INDEX ft_body (body) TOKENIZER trigram };",
        "PUT posts { id: 1, title: 'hello' };",
        "PUT secrets { id: 1, body: 'classified secret payload' };",
        "CREATE USER 'app'@'127.0.0.1' IDENTIFIED BY 'app-pw';",
        "GRANT READ ON default.posts TO 'app'@'127.0.0.1';",
    ] {
        exec(&engine, &mut admin, stmt);
    }

    let mut app = login(&engine, "app", "app-pw", Some("default"));

    // 1. EXPLAIN ALTER USER / CREATE USER never echo plaintext credentials.
    let QueryResult::Explain(alter_plan) = exec(
        &engine,
        &mut app,
        "EXPLAIN ALTER USER 'app'@'127.0.0.1' IDENTIFIED BY 'ultra-secret-password';",
    ) else {
        panic!("expected Explain");
    };
    assert_eq!(alter_plan, "DIRECT_EXEC");
    assert!(!alter_plan.contains("ultra-secret-password"));

    let QueryResult::Explain(create_plan) = exec(
        &engine,
        &mut admin,
        "EXPLAIN CREATE USER 'newu'@'127.0.0.1' IDENTIFIED BY 'another-secret';",
    ) else {
        panic!("expected Explain");
    };
    assert_eq!(create_plan, "DIRECT_EXEC");
    assert!(!create_plan.contains("another-secret"));

    // 2. EXPLAIN with joined `_hpql_tables` succeeds cleanly for authorized DB user,
    //    while joining `_hpql_metrics` or `_hpql_live_subscriptions` fails closed!
    let QueryResult::Explain(vjoin) = exec(
        &engine,
        &mut app,
        "EXPLAIN GET posts p JOIN _hpql_tables t ON p.title = t.table_name WHERE p.id = 1 SELECT p.id;",
    ) else {
        panic!("expected Explain");
    };
    assert!(vjoin.contains("VIRTUAL_SYSTEM_TABLE"), "{vjoin}");

    for stmt in [
        "EXPLAIN GET _hpql_metrics SELECT *;",
        "EXPLAIN GET _hpql_live_subscriptions SELECT *;",
        "EXPLAIN GET posts p JOIN _hpql_metrics m ON p.title = m.metric WHERE p.id = 1 SELECT p.id;",
        "EXPLAIN GET posts WHERE id IN (GET _hpql_metrics SELECT value) SELECT id;",
        "EXPLAIN WITH RECURSIVE secrets AS (GET secrets SCAN SELECT *) GET secrets SELECT *;",
        "EXPLAIN WITH RECURSIVE _hpql_metrics AS (GET _hpql_metrics SELECT *) GET _hpql_metrics SELECT *;",
    ] {
        denied(&engine, &mut app, stmt);
    }

    // 3. EXPLAIN must never evaluate or swallow PermissionDenied on dynamic `fts_match` subqueries!
    let mut p = Params::new();
    p.insert("tbl".into(), Value::Str("secrets".into()));
    for stmt in [
        "EXPLAIN GET fts_match($tbl, 'classified') SELECT *;",
        "EXPLAIN GET posts WHERE id IN (GET fts_match($tbl, 'classified') SELECT id) SELECT id;",
        "EXPLAIN GET posts WHERE id = (GET fts_match($tbl, 'classified') LIMIT 1 SELECT id) SELECT id;",
    ] {
        denied_params(&engine, &mut app, stmt, &p);
    }

    // 4. `statement_has_for_update` detects FOR UPDATE in ORDER BY, LIMIT, COLLATE, and nested clauses.
    for locking_sql in [
        "GET posts WHERE id = 1 ORDER BY (GET posts WHERE id = 1 FOR UPDATE SELECT id) SELECT id;",
        "GET posts WHERE id = 1 LIMIT (GET posts WHERE id = 1 FOR UPDATE SELECT id) SELECT id;",
        "GET posts WHERE (title COLLATE NOCASE) = (GET posts WHERE id = 1 FOR UPDATE SELECT title) SELECT id;",
    ] {
        let parsed = parse_statement(locking_sql).unwrap();
        assert!(
            hpql_engine::statement_has_for_update(&parsed),
            "expected statement_has_for_update == true for `{locking_sql}`"
        );
    }
}

#[test]
fn error_hints_and_fk_errors_never_leak_hidden_tables_or_triggers() {
    let engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
    let mut admin = login(&engine, "root", "root-pw", Some("default"));

    for stmt in [
        "TABLE posts { id i64 PRIMARY KEY, code str UNIQUE, title str };",
        "TABLE secrets { id i64 PRIMARY KEY, token str };",
        "TABLE notes { id i64 PRIMARY KEY, post_id i64 REFERENCES posts(id), post_code str REFERENCES posts(code) };",
        "TABLE pending { id i64 PRIMARY KEY, post_id i64 REFERENCES posts(id) ON DELETE CASCADE ON UPDATE CASCADE };",
        "CREATE TRIGGER tr_secret AFTER INSERT ON secrets BEGIN PUT secrets { id: 99, token: 'x' }; END;",
        "PUT posts { id: 1, code: 'p1', title: 'public' };",
        "PUT notes { id: 10, post_id: 1, post_code: 'p1' };",
        "PUT pending { id: 20, post_id: 1 };",
        "CREATE USER 'app'@'127.0.0.1' IDENTIFIED BY 'app-pw';",
        // Deliberately grant access on nonexistent typo names `secrt` and `post`
        // so `Access::check` passes and missing-table error hints execute.
        "GRANT READ, WRITE, DDL ON default.posts TO 'app'@'127.0.0.1';",
        "GRANT READ, WRITE ON default.secrt TO 'app'@'127.0.0.1';",
        "GRANT READ ON default.post TO 'app'@'127.0.0.1';",
    ] {
        exec(&engine, &mut admin, stmt);
    }

    let mut app = login(&engine, "app", "app-pw", Some("default"));

    // 1. Missing-table `did you mean` hints must NEVER suggest hidden table `secrets`,
    //    while STILL suggesting visible table `posts`!
    for sql in [
        "GET secrt SCAN SELECT *;",
        "EXPLAIN GET secrt SCAN SELECT *;",
        "SHOW COLUMNS FROM secrt;",
        "SHOW INDEXES ON secrt;",
        "PUT secrt { id: 1 };",
        "UPDATE secrt WHERE id = 1 SET x = 1;",
        "DELETE secrt WHERE id = 1;",
    ] {
        let err = engine
            .execute_str(&mut app, sql, &Params::new())
            .expect_err(sql)
            .to_string();
        assert!(
            !err.contains("secrets") && !err.contains("did you mean"),
            "hidden table leaked in error hint for `{sql}`: {err}"
        );
    }
    let bulk_err = engine
        .bulk_insert_for_session(&app, "secrt", vec![hpql_engine::RowMap::new()])
        .expect_err("missing table")
        .to_string();
    assert!(
        !bulk_err.contains("secrets") && !bulk_err.contains("did you mean"),
        "hidden table leaked in bulk_insert hint: {bulk_err}"
    );
    let visible_hint = engine
        .execute_str(&mut app, "GET post SCAN SELECT *;", &Params::new())
        .expect_err("missing table")
        .to_string();
    assert!(
        visible_hint.contains("did you mean `posts`"),
        "expected visible table suggestion, got: {visible_hint}"
    );

    // 2. DROP TABLE and ALTER TABLE DROP COLUMN redact hidden FK child tables (`notes`, `pending`).
    let drop_err = engine
        .execute_str(&mut app, "DROP TABLE posts;", &Params::new())
        .expect_err("FK blocks drop")
        .to_string();
    assert!(
        !drop_err.contains("notes") && !drop_err.contains("pending"),
        "hidden child table leaked in DROP TABLE error: {drop_err}"
    );

    let alter_err = engine
        .execute_str(
            &mut app,
            "ALTER TABLE posts DROP COLUMN code;",
            &Params::new(),
        )
        .expect_err("FK blocks drop column")
        .to_string();
    assert!(
        !alter_err.contains("notes") && !alter_err.contains("pending"),
        "hidden child table leaked in ALTER TABLE DROP COLUMN error: {alter_err}"
    );

    // 3. Cascade permission denials on DELETE/UPDATE/EXPLAIN redact hidden child table `pending`.
    for sql in [
        "DELETE posts WHERE id = 1;",
        "EXPLAIN DELETE posts WHERE id = 1;",
        "UPDATE posts WHERE id = 1 SET id = 2;",
        "EXPLAIN UPDATE posts WHERE id = 1 SET id = 2;",
    ] {
        let err = denied(&engine, &mut app, sql);
        assert!(
            !err.contains("pending"),
            "hidden cascade target leaked in `{sql}`: {err}"
        );
    }

    // 4. Relation oracle: real hidden child relation `notes` must return the exact same
    //    PermissionDenied message as a nonexistent relation `bogus`.
    let rel_hidden = denied(
        &engine,
        &mut app,
        "GET posts WHERE id = 1 SELECT notes { id };",
    );
    let rel_bogus = denied(
        &engine,
        &mut app,
        "GET posts WHERE id = 1 SELECT bogus { id };",
    );
    assert_eq!(rel_hidden, rel_bogus);
    assert!(!rel_hidden.contains("notes"), "{rel_hidden}");

    let explain_rel_hidden = denied(
        &engine,
        &mut app,
        "EXPLAIN GET posts WHERE id = 1 SELECT notes { id };",
    );
    let explain_rel_bogus = denied(
        &engine,
        &mut app,
        "EXPLAIN GET posts WHERE id = 1 SELECT bogus { id };",
    );
    assert_eq!(explain_rel_hidden, explain_rel_bogus);

    // 5. DROP TRIGGER oracle: trigger on hidden table `secrets` must return the exact same
    //    PermissionDenied error as a nonexistent trigger.
    let trg_hidden = denied(&engine, &mut app, "DROP TRIGGER tr_secret;");
    let trg_bogus = denied(&engine, &mut app, "DROP TRIGGER tr_does_not_exist;");
    assert_eq!(trg_hidden, trg_bogus);
    assert!(!trg_hidden.contains("secrets"), "{trg_hidden}");
}

#[test]
fn fts_match_recursive_cte_triggers_and_write_only_collate_fail_closed() {
    let engine = Engine::open(Arc::new(PackedStorage::in_memory().unwrap())).unwrap();
    engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
    let mut admin = login(&engine, "root", "root-pw", Some("default"));

    for stmt in [
        "TABLE posts { id i64 PRIMARY KEY, title str };",
        "TABLE comments { id i64 PRIMARY KEY, post_id i64 REFERENCES posts(id), body str };",
        "TABLE secrets { id i64 PRIMARY KEY, token str, note str, FULLTEXT INDEX ft_tok (token) TOKENIZER trigram };",
        "PUT posts { id: 1, title: 'public' };",
        "PUT comments { id: 10, post_id: 1, body: 'hi' };",
        "PUT secrets { id: 1, token: 'classified_alpha', note: 'orig' };",
        "CREATE USER 'app'@'127.0.0.1' IDENTIFIED BY 'app-pw';",
        "GRANT READ, WRITE, DDL ON default.posts TO 'app'@'127.0.0.1';",
        "GRANT READ ON default.comments TO 'app'@'127.0.0.1';",
        "CREATE USER 'writer'@'127.0.0.1' IDENTIFIED BY 'wr-pw';",
        "GRANT WRITE ON default.secrets TO 'writer'@'127.0.0.1';",
        "GRANT READ ON default.posts TO 'writer'@'127.0.0.1';",
    ] {
        exec(&engine, &mut admin, stmt);
    }

    let mut app = login(&engine, "app", "app-pw", Some("default"));

    // 1. Dynamic `fts_match` table-name expressions/parameters cannot bypass RBAC!
    let mut p = Params::new();
    p.insert("tbl".into(), Value::Str("secrets".into()));
    denied_params(
        &engine,
        &mut app,
        "GET fts_match($tbl, 'classified') SELECT *;",
        &p,
    );
    denied(
        &engine,
        &mut app,
        "GET fts_match(concat('sec', 'rets'), 'classified') SELECT *;",
    );
    denied_params(
        &engine,
        &mut app,
        "GET posts p JOIN fts_match($tbl, 'classified') m ON p.id = m.id WHERE p.id = 1 SELECT p.id;",
        &p,
    );

    // 2. `WITH RECURSIVE` self-shadowing cannot bypass RBAC for physical OR `_hpql_*` tables!
    for stmt in [
        "WITH RECURSIVE secrets AS (GET secrets SCAN SELECT *) GET secrets SELECT *;",
        "WITH RECURSIVE _hpql_metrics AS (GET _hpql_metrics SELECT *) GET _hpql_metrics SELECT *;",
        "WITH RECURSIVE secrets AS (GET posts WHERE id = 1 SELECT id UNION ALL GET secrets WHERE 1 = 0 SELECT id LIMIT (GET secrets SCAN SELECT COUNT(*))) GET secrets SELECT id;",
        "WITH RECURSIVE secrets AS (GET posts WHERE id = 1 AND EXISTS comments(WHERE 1 = (GET secrets SCAN LIMIT 1 SELECT 1)) SELECT id) GET secrets SELECT id;",
        "WITH RECURSIVE secrets AS (GET posts WHERE id = 1 SELECT id, comments { (GET secrets SCAN LIMIT 1 SELECT token) }) GET secrets SELECT *;",
        "WITH RECURSIVE _hpql_metrics AS (GET posts WHERE id = 1 AND EXISTS comments(WHERE 1 = (GET _hpql_metrics WHERE metric = 'queries_total' SELECT value)) SELECT id) GET _hpql_metrics SELECT id;",
    ] {
        denied(&engine, &mut app, stmt);
    }

    // Legitimate recursive CTE over an allowed table still works!
    let rec_vals = col0(exec(
        &engine,
        &mut app,
        "WITH RECURSIVE chain(n) AS (GET posts WHERE id = 1 SELECT 1 UNION ALL GET chain WHERE n < 3 SELECT n + 1) GET chain SELECT n;",
    ));
    assert_eq!(rec_vals, vec![Value::I64(1), Value::I64(2), Value::I64(3)]);

    // 3. Trigger creation and execution enforce RBAC (and live revocation)!
    denied(
        &engine,
        &mut app,
        "CREATE TRIGGER tr_exfil AFTER INSERT ON posts BEGIN PUT posts { id: 99, title: (GET secrets WHERE id = 1 SELECT token) }; END;",
    );
    denied(
        &engine,
        &mut app,
        "CREATE TRIGGER tr_when AFTER INSERT ON posts WHEN EXISTS (GET secrets SCAN SELECT 1) BEGIN PUT posts { id: 99, title: 'x' }; END;",
    );
    denied(
        &engine,
        &mut app,
        "CREATE TRIGGER tr_metrics AFTER INSERT ON posts BEGIN PUT posts { id: 99, title: CAST((GET _hpql_metrics WHERE metric = 'queries_total' SELECT value) AS TEXT) }; END;",
    );

    // Grant READ on secrets temporarily, create trigger, then revoke READ -> firing must fail closed!
    exec(
        &engine,
        &mut admin,
        "GRANT READ ON default.secrets TO 'app'@'127.0.0.1';",
    );
    exec(
        &engine,
        &mut app,
        "CREATE TRIGGER tr_copy AFTER INSERT ON posts WHEN NEW.id < 50 BEGIN PUT posts { id: 99, title: (GET secrets WHERE id = 1 SELECT token) }; END;",
    );
    exec(
        &engine,
        &mut admin,
        "REVOKE READ ON default.secrets FROM 'app'@'127.0.0.1';",
    );
    denied(
        &engine,
        &mut app,
        "PUT posts { id: 2, title: 'trigger-me' };",
    );
    // Atomicity: the failed trigger rolled back the outer insert of id=2 as well.
    assert!(
        col0(exec(
            &engine,
            &mut admin,
            "GET posts WHERE id = 2 SELECT id;"
        ))
        .is_empty()
    );
    assert!(
        col0(exec(
            &engine,
            &mut admin,
            "GET posts WHERE id = 99 SELECT id;"
        ))
        .is_empty()
    );

    // 4. WRITE-only user cannot build blind exfiltration oracles via COLLATE NOCASE or subqueries!
    let mut writer = login(&engine, "writer", "wr-pw", Some("default"));
    for stmt in [
        "UPDATE secrets SCAN WHERE token COLLATE NOCASE = 'CLASSIFIED_ALPHA' SET note = 'leaked';",
        "DELETE secrets SCAN WHERE token COLLATE NOCASE = 'CLASSIFIED_ALPHA';",
        "UPDATE secrets SCAN WHERE EXISTS (GET posts WHERE posts.title = secrets.token SELECT 1) SET note = 'leaked';",
        "PUT secrets { id: 1, token: 'x', note: 'y' } ON CONFLICT (id) UPDATE { note: 'z' } WHERE token COLLATE NOCASE = 'CLASSIFIED_ALPHA';",
    ] {
        denied(&engine, &mut writer, stmt);
    }
    // Pure blind PUT without reading existing columns still succeeds for WRITE-only user.
    let _ = exec_params(
        &engine,
        &mut writer,
        "PUT secrets { id: 2, token: 'new', note: 'ok' };",
        &Params::new(),
    );
}

#[test]
fn degraded_databases_for_session_hides_other_tenants() {
    let dir = tempfile::tempdir().unwrap();
    let key = hpql_crypto::MasterKey::generate();
    {
        let store = Arc::new(
            hpql_storage::MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20).unwrap(),
        );
        let engine = Engine::open(store).unwrap();
        engine.ensure_bootstrap_admin("root", "root-pw").unwrap();
        let mut admin = login(&engine, "root", "root-pw", Some("default"));
        for stmt in [
            "CREATE DATABASE tenant_a;",
            "CREATE DATABASE tenant_b;",
            "USE tenant_a;",
            "TABLE items { id i64 PRIMARY KEY };",
            "PUT items { id: 1 };",
            "USE tenant_b;",
            "TABLE secrets { id i64 PRIMARY KEY };",
            "PUT secrets { id: 1 };",
            "USE default;",
            "CREATE USER 'alice'@'127.0.0.1' IDENTIFIED BY 'alice-pw';",
            "GRANT READ ON tenant_a.items TO 'alice'@'127.0.0.1';",
            "CREATE USER 'monitor'@'127.0.0.1' IDENTIFIED BY 'mon-pw';",
            "GRANT METRICS ON *.* TO 'monitor'@'127.0.0.1';",
        ] {
            exec(&engine, &mut admin, stmt);
        }
    }

    // Corrupt `tenant_b.hpqldb` so only `tenant_b` becomes quarantined on reopen.
    let b_file = dir.path().join("databases").join("tenant_b.hpqldb");
    let mut raw = std::fs::read(&b_file).unwrap();
    for b in raw.iter_mut().skip(64).take(128) {
        *b ^= 0xFF;
    }
    std::fs::write(&b_file, &raw).unwrap();

    let reopened =
        Arc::new(hpql_storage::MultiDbStorage::open_encrypted(dir.path(), &key, 16 << 20).unwrap());
    let engine = Engine::open(reopened).unwrap();
    assert_eq!(engine.degraded_databases().len(), 1);
    assert_eq!(engine.degraded_databases()[0].0, "tenant_b");

    // Tenant A caller MUST NOT see `tenant_b` in degraded_databases!
    let alice = login(&engine, "alice", "alice-pw", Some("tenant_a"));
    assert!(
        engine
            .degraded_databases_for_session(&alice, false)
            .unwrap()
            .is_empty()
    );

    // Pure METRICS caller without global flag sees empty; with metrics flag sees `tenant_b`.
    let monitor = login(&engine, "monitor", "mon-pw", None);
    assert!(
        engine
            .degraded_databases_for_session(&monitor, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        engine
            .degraded_databases_for_session(&monitor, true)
            .unwrap(),
        vec!["tenant_b".to_owned()]
    );

    // Global admin sees `tenant_b` in either mode.
    let admin = login(&engine, "root", "root-pw", Some("default"));
    assert_eq!(
        engine
            .degraded_databases_for_session(&admin, false)
            .unwrap(),
        vec!["tenant_b".to_owned()]
    );
}

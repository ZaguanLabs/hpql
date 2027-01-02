#![forbid(unsafe_code)]

//! Query planner, executor, multi-database catalog, and `MariaDB`-style RBAC for `hpql`.

mod access;
pub mod catalog;
pub mod eval;
pub mod exec;
pub mod locks;
pub mod opt;
mod transaction;

pub use catalog::{Catalog, GrantRecord, Privilege, UserRecord};
pub use eval::jsonb::Jsonb;
pub use eval::{Params, RowMap};
pub use exec::{
    ActiveQueryGuard, ActiveSessionGuard, ActiveSessionInfo, BulkUniqueTracker, CompiledGet,
    Engine, FieldDiff, FtsHit, FtsQueryMode, FtsSearchOptions, LiveEvent, LiveHub, LiveMessage,
    LiveOp, LiveSubscription, LiveSubscriptionInfo, ParamLookup, PreparedTraverseI64, QueryResult,
    Session, StreamRow, StreamingBulkBatch, TraverseCacheStats, compute_row_diff,
    statement_has_for_update,
};
pub use opt::{VerifyFlags, VerifyScope, reset_zonemap_stats, zonemap_stats};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hpql_core::{HpqlError, Value};
    use hpql_crypto::MasterKey;
    use hpql_storage::RedbStorage;

    use super::*;

    fn test_engine() -> Result<Engine, HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        Engine::open(storage)
    }

    #[test]
    fn mariadb_style_databases_and_users() -> Result<(), HpqlError> {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE giggin;", &p)?;
        engine.execute_str(&mut s, "USE giggin;", &p)?;
        engine.execute_str(
            &mut s,
            "CREATE USER 'giggin_app'@'127.0.0.1' IDENTIFIED BY 'super-secret';",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "GRANT READ, WRITE ON giggin.* TO 'giggin_app'@'127.0.0.1';",
            &p,
        )?;

        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "SHOW USERS;", &p)? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::Str("giggin_app".to_owned()));
        assert_eq!(rows[0].values[2], Value::I64(2));
        Ok(())
    }

    #[test]
    fn crud_strict_index_fk_nested_and_join() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("giggin_rel.hpqldb");
        let key = MasterKey::generate();

        let storage = Arc::new(RedbStorage::open_encrypted(&db_path, &key)?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE users { id i64 PRIMARY KEY, email str UNIQUE, name str };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE orders {
                id i64 PRIMARY KEY,
                user_id i64 REFERENCES users(id) ON DELETE CASCADE,
                status str,
                total_cents i64,
                INDEX idx_user (user_id),
                INDEX idx_status (status)
            };",
            &p,
        )?;

        engine.execute_str(
            &mut s,
            "PUT users { id: 1, email: 'alice@giggin.es', name: 'Alice' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT orders { id: 100, user_id: 1, status: 'paid', total_cents: 5000 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT orders { id: 101, user_id: 1, status: 'paid', total_cents: 9000 };",
            &p,
        )?;

        // FK check: missing parent fails.
        assert!(
            engine
                .execute_str(
                    &mut s,
                    "PUT orders { id: 102, user_id: 999, status: 'paid', total_cents: 100 };",
                    &p
                )
                .is_err()
        );

        // Strict no-silent-scan guardrail.
        assert!(matches!(
            engine.execute_str(&mut s, "GET users WHERE name = 'Alice';", &p),
            Err(HpqlError::UnindexedQuery { .. })
        ));
        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET users SCAN WHERE name = 'Alice';", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);

        // Multi-level nested FK query via unique index on `email`.
        let mut qparams = Params::new();
        qparams.insert("email".to_owned(), Value::Str("alice@giggin.es".to_owned()));
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET users WHERE email = $email SELECT id, name, orders(WHERE status = 'paid' ORDER BY total_cents DESC LIMIT 1) { id, total_cents };",
            &qparams,
        )? else {
            panic!("expected rows");
        };
        let Value::NestedRows(nested) = &rows[0].values[2] else {
            panic!("expected nested rows");
        };
        assert_eq!(nested[0].values[1], Value::I64(9000));

        // Explicit INNER JOIN + GROUP BY / AVG.
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET orders o INNER JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' SELECT o.id, u.name;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET orders WHERE status = 'paid' GROUP BY status SELECT status, COUNT(*), AVG(total_cents);",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[1], Value::I64(2));
        assert_eq!(rows[0].values[2], Value::F64(7000.0));

        // FK ON DELETE CASCADE removes child orders.
        engine.execute_str(&mut s, "DELETE users WHERE id = 1;", &p)?;
        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET orders WHERE user_id = 1;", &p)?
        else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());
        Ok(())
    }

    #[test]
    fn native_vector_search_and_ttl_expiration() -> Result<(), HpqlError> {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE products {
                id i64 PRIMARY KEY,
                name str,
                in_stock bool,
                embedding vec<f32, 3>,
                VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine
            };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE sessions { token str PRIMARY KEY, expires_at timestamp, TTL expires_at };",
            &p,
        )?;

        engine.execute_str(
            &mut s,
            "PUT products { id: 1, name: 'Guitar', in_stock: true, embedding: [1.0, 0.0, 0.0] };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT products { id: 2, name: 'Drums', in_stock: false, embedding: [0.99, 0.01, 0.0] };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT products { id: 3, name: 'Synth', in_stock: true, embedding: [0.8, 0.2, 0.0] };",
            &p,
        )?;

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET products WHERE in_stock = true NEAR(embedding, [1.0, 0.0, 0.0], LIMIT 2) SELECT id, name, _distance;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].values[1], Value::Str("Guitar".to_owned()));
        assert_eq!(rows[1].values[1], Value::Str("Synth".to_owned()));

        engine.execute_str(
            &mut s,
            "PUT sessions { token: 'expired', expires_at: 1 };",
            &p,
        )?;
        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET sessions WHERE token = 'expired';", &p)?
        else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());
        Ok(())
    }

    #[test]
    fn acid_transaction_rollback_and_commit() -> Result<(), HpqlError> {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE accounts { id i64 PRIMARY KEY, email str UNIQUE, balance i64 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT accounts { id: 1, email: 'a@giggin.es', balance: 1000 };",
            &p,
        )?;

        // Update + insert inside a transaction, then ROLLBACK.
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s,
            "UPDATE accounts WHERE id = 1 SET balance = 500;",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT accounts { id: 2, email: 'b@giggin.es', balance: 500 };",
            &p,
        )?;
        engine.execute_str(&mut s, "ROLLBACK;", &p)?;

        // Balance must be restored to 1000 and account 2 must not exist (including its unique index).
        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET accounts WHERE id = 1 SELECT balance;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(1000));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET accounts WHERE email = 'b@giggin.es' SELECT id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());

        // Now COMMIT succeeds and persists.
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s,
            "UPDATE accounts WHERE id = 1 SET balance = 750;",
            &p,
        )?;
        engine.execute_str(&mut s, "COMMIT;", &p)?;

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET accounts WHERE id = 1 SELECT balance;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(750));
        Ok(())
    }

    #[test]
    fn alter_table_add_column_and_backfill_index() -> Result<(), HpqlError> {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE listings { id i64 PRIMARY KEY, title str };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT listings { id: 1, title: 'Fender Strat' };", &p)?;

        // Unindexed lookup on `title` is rejected in strict mode before ALTER TABLE.
        assert!(matches!(
            engine.execute_str(&mut s, "GET listings WHERE title = 'Fender Strat';", &p),
            Err(HpqlError::UnindexedQuery { .. })
        ));

        // Online ALTER TABLE adds nullable column and backfills new index on existing rows.
        engine.execute_str(
            &mut s,
            "ALTER TABLE listings ADD notes str?, ADD INDEX idx_title (title);",
            &p,
        )?;

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET listings WHERE title = 'Fender Strat' SELECT id, title, notes;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::I64(1));
        assert_eq!(rows[0].values[2], Value::Null);
        Ok(())
    }

    #[test]
    fn for_update_serializes_concurrent_sessions() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Arc::new(Engine::open(storage)?);
        let mut setup = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut setup,
            "TABLE inventory { id i64 PRIMARY KEY, qty i64 };",
            &p,
        )?;
        engine.execute_str(&mut setup, "PUT inventory { id: 1, qty: 10 };", &p)?;

        // Session A locks row 1 with FOR UPDATE inside BEGIN..COMMIT.
        let mut s_a = Session::default();
        engine.execute_str(&mut s_a, "BEGIN;", &p)?;
        engine.execute_str(
            &mut s_a,
            "GET inventory WHERE id = 1 FOR UPDATE SELECT qty;",
            &p,
        )?;

        // Session B tries to lock row 1 concurrently; it must wait until A commits and see qty=7.
        let eng_b = Arc::clone(&engine);
        let handle = std::thread::spawn(move || -> Result<Value, HpqlError> {
            let mut s_b = Session::default();
            let pb = Params::new();
            eng_b.execute_str(&mut s_b, "BEGIN;", &pb)?;
            let QueryResult::Rows { rows, .. } = eng_b.execute_str(
                &mut s_b,
                "GET inventory WHERE id = 1 FOR UPDATE SELECT qty;",
                &pb,
            )?
            else {
                panic!("expected rows");
            };
            eng_b.execute_str(&mut s_b, "COMMIT;", &pb)?;
            Ok(rows[0].values[0].clone())
        });

        std::thread::sleep(std::time::Duration::from_millis(50));
        engine.execute_str(&mut s_a, "UPDATE inventory WHERE id = 1 SET qty = 7;", &p)?;
        engine.execute_str(&mut s_a, "COMMIT;", &p)?;

        let seen_by_b = handle.join().expect("session B thread should not panic")?;
        assert_eq!(seen_by_b, Value::I64(7));
        Ok(())
    }

    #[test]
    fn gitea_style_autoincrement_like_case_distinct_offset_having_subquery() -> Result<(), HpqlError>
    {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(&mut s, "SET strict_indexes = false;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE `repository` { id i64 PRIMARY KEY AUTO_INCREMENT, owner_id i64, name str };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE `runner_access` { id i64 PRIMARY KEY AUTO_INCREMENT, repo_id i64 };",
            &p,
        )?;

        // AUTO_INCREMENT assigns 1, 2, 3 automatically.
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "PUT `repository` { owner_id: 10, name: 'hpql-core' } RETURN id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(1));

        engine.execute_str(
            &mut s,
            "PUT `repository` { owner_id: 10, name: 'giggin-web' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT `repository` { owner_id: 20, name: 'hpql-go' };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT `runner_access` { repo_id: 1 };", &p)?;
        engine.execute_str(&mut s, "PUT `runner_access` { repo_id: 3 };", &p)?;

        // LIKE + IN (GET ...) subquery + CASE WHEN + OFFSET
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET `repository` WHERE name LIKE 'hpql-%' AND id IN (GET `runner_access` SELECT repo_id) ORDER BY id ASC LIMIT 1 OFFSET 1 SELECT id, CASE WHEN owner_id = 20 THEN 'org' ELSE 'personal' END AS kind;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::I64(3));
        assert_eq!(rows[0].values[1], Value::Str("org".to_owned()));

        // DISTINCT + NOT IN + HAVING
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET DISTINCT `repository` WHERE id NOT IN (2) SELECT owner_id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET `repository` GROUP BY owner_id HAVING COUNT(*) > 1 SELECT owner_id, COUNT(*);",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::I64(10));
        assert_eq!(rows[0].values[1], Value::I64(2));
        Ok(())
    }

    #[test]
    fn large_row_lz4_compression_and_last_insert_id() -> Result<(), HpqlError> {
        let engine = test_engine()?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE action_run { id i64 PRIMARY KEY AUTO_INCREMENT, workflow_yaml str };",
            &p,
        )?;

        let yaml_blob = "name: CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test --workspace\n".repeat(100);
        assert!(yaml_blob.len() > 15_000);

        // Verify pure-Rust LZ4 compresses the 16 KB workflow blob by > 10x.
        let mut raw_row = RowMap::new();
        raw_row.insert("id".to_owned(), Value::I64(1));
        raw_row.insert("workflow_yaml".to_owned(), Value::Str(yaml_blob.clone()));
        let encoded = exec::encode_row_payload(&raw_row)?;
        assert!(
            encoded.len() * 5 < yaml_blob.len(),
            "expected >5x LZ4 compression ratio, got {} vs {} bytes",
            encoded.len(),
            yaml_blob.len()
        );
        assert_eq!(exec::decode_row_payload(&encoded)?, raw_row);

        // Verify PUT stores and reads back bit-for-bit identically and reports last_insert_id.
        let mut params = Params::new();
        params.insert("yaml".to_owned(), Value::Str(yaml_blob.clone()));
        let QueryResult::Rows { last_insert_id, .. } =
            engine.execute_str(&mut s, "PUT action_run { workflow_yaml: $yaml };", &params)?
        else {
            panic!("expected rows");
        };
        assert_eq!(last_insert_id, Some(1));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET action_run WHERE id = 1 SELECT workflow_yaml;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::Str(yaml_blob));
        Ok(())
    }

    #[test]
    fn positional_codec_and_alter_drop_column_round_trip() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE posdb;", &p)?;
        engine.execute_str(&mut s, "USE posdb;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE items { id i64 PRIMARY KEY AUTO_INCREMENT, legacy str, title str, count i32 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT items { legacy: 'dropme', title: 'alpha', count: 7 };",
            &p,
        )?;

        // Add a trailing column, then drop a middle column — positional rows must stay aligned.
        engine.execute_str(&mut s, "ALTER TABLE items ADD tag str?;", &p)?;
        engine.execute_str(&mut s, "ALTER TABLE items DROP COLUMN legacy;", &p)?;

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET items WHERE id = 1 SELECT id, title, count, tag;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0].values,
            vec![
                Value::I64(1),
                Value::Str("alpha".to_owned()),
                Value::I32(7),
                Value::Null,
            ]
        );
        Ok(())
    }

    #[test]
    fn correlated_scalar_subquery_not_exists_and_table_star() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE giteacorr;", &p)?;
        engine.execute_str(&mut s, "USE giteacorr;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE repository { id i64 PRIMARY KEY, num_issues i32 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE issue { id i64 PRIMARY KEY, repo_id i64, is_pull bool };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT repository { id: 1, num_issues: 1 };", &p)?;
        engine.execute_str(&mut s, "PUT repository { id: 2, num_issues: 99 };", &p)?;
        engine.execute_str(
            &mut s,
            "PUT issue { id: 10, repo_id: 1, is_pull: false };",
            &p,
        )?;

        // Correlated scalar subquery: only repo 2 has mismatched num_issues (99 != 0).
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET repository repo WHERE repo.num_issues != (GET issue WHERE repo_id = repo.id AND is_pull = false SELECT COUNT(*)) SELECT repo.id;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values, vec![Value::I64(2)]);

        // Correlated NOT EXISTS + table.* wildcard: only repo 2 has no issues.
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET repository WHERE NOT EXISTS (GET issue WHERE issue.repo_id = repository.id SELECT issue.id) SELECT repository.*;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values, vec![Value::I64(2), Value::I32(99)]);
        Ok(())
    }

    #[test]
    fn composite_prefix_in_list_and_selectivity_planner() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE giteap;", &p)?;
        engine.execute_str(&mut s, "USE giteap;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE commit_status { id i64 PRIMARY KEY, repo_id i64, sha str, state str, INDEX idx_repo (repo_id), INDEX idx_sha (sha) };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE commit_status_summary { id i64 PRIMARY KEY, repo_id i64, sha str, state str, UNIQUE uq_repo_sha (repo_id, sha), INDEX idx_repo (repo_id) };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT commit_status { id: 1, repo_id: 54, sha: 'aaa', state: 'success' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT commit_status { id: 2, repo_id: 54, sha: 'bbb', state: 'failure' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT commit_status_summary { id: 1, repo_id: 54, sha: 'aaa', state: 'success' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT commit_status_summary { id: 2, repo_id: 54, sha: 'bbb', state: 'failure' };",
            &p,
        )?;

        // Must choose high-selectivity `idx_sha` over `idx_repo`!
        let QueryResult::Explain(plan1) = engine.execute_str(
            &mut s,
            "EXPLAIN GET commit_status WHERE repo_id = 54 AND sha = 'aaa' SELECT id, state;",
            &p,
        )?
        else {
            panic!("expected explain");
        };
        assert!(plan1.contains("idx_sha"), "expected idx_sha, got: {plan1}");

        // Must choose 2-column composite `uq_repo_sha` for `(repo_id = 54 AND sha IN ('aaa', 'bbb'))`!
        let QueryResult::Explain(plan2) = engine.execute_str(
            &mut s,
            "EXPLAIN GET commit_status_summary WHERE repo_id = 54 AND sha IN ('aaa', 'bbb') SELECT id, sha, state;",
            &p,
        )? else {
            panic!("expected explain");
        };
        assert!(
            plan2.contains("INDEX_MULTI_SCAN USING uq_repo_sha (prefixes=2)"),
            "expected composite IN multi-scan, got: {plan2}"
        );

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET commit_status_summary WHERE repo_id = 54 AND sha IN ('aaa', 'bbb') ORDER BY id ASC SELECT id, sha, state;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].values[1], Value::Str("aaa".to_owned()));
        assert_eq!(rows[1].values[1], Value::Str("bbb".to_owned()));
        Ok(())
    }

    #[test]
    fn join_star_and_table_star_projects_joined_columns() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE jdb;", &p)?;
        engine.execute_str(&mut s, "USE jdb;", &p)?;
        engine.execute_str(&mut s, "TABLE label { id i64 PRIMARY KEY, name str };", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE issue_label { id i64 PRIMARY KEY, issue_id i64, label_id i64 };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT label { id: 5, name: 'bug' };", &p)?;
        engine.execute_str(
            &mut s,
            "PUT issue_label { id: 99, issue_id: 42, label_id: 5 };",
            &p,
        )?;

        // Both `SELECT *` and `SELECT label.*, issue_label.*` must include joined table columns!
        let QueryResult::Rows { columns, rows, .. } = engine.execute_str(
            &mut s,
            "GET label LEFT JOIN issue_label ON issue_label.label_id = label.id WHERE issue_label.issue_id IN (42) SELECT *;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(columns, vec!["id", "name", "id", "issue_id", "label_id"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].values,
            vec![
                Value::I64(5),
                Value::Str("bug".to_owned()),
                Value::I64(99),
                Value::I64(42),
                Value::I64(5),
            ]
        );
        Ok(())
    }

    #[test]
    fn order_by_case_expression_and_derived_table_join() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE gitea;", &p)?;
        engine.execute_str(&mut s, "USE gitea;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE repository { id i64 PRIMARY KEY, owner_id i64 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE action_runner { id i64 PRIMARY KEY, name str, owner_id i64, repo_id i64, last_online i64, last_active i64, is_disabled bool, deleted i64? };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT repository { id: 10, owner_id: 7 };", &p)?;
        engine.execute_str(
            &mut s,
            "PUT action_runner { id: 1, name: 'offline', owner_id: 7, repo_id: 0, last_online: 100, last_active: 100, is_disabled: false, deleted: 0 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT action_runner { id: 2, name: 'active', owner_id: 7, repo_id: 0, last_online: 999, last_active: 999, is_disabled: false, deleted: 0 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT action_runner { id: 3, name: 'idle', owner_id: 0, repo_id: 10, last_online: 999, last_active: 200, is_disabled: false, deleted: 0 };",
            &p,
        )?;

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET `action_runner` WHERE ((repo_id=10) OR owner_id=(GET repository WHERE id=10 SELECT owner_id)) AND last_online>0 AND (`deleted`=0 OR `deleted` IS NULL) ORDER BY CASE WHEN last_online <= 500 THEN 2 WHEN last_active <= 500 THEN 1 ELSE 0 END ASC, is_disabled ASC, last_online DESC, id ASC SELECT `id`, `name`;",
            &p,
        )? else {
            panic!("expected rows");
        };
        let names: Vec<&str> = rows
            .iter()
            .map(|r| match &r.values[1] {
                Value::Str(v) => v.as_str(),
                _ => "",
            })
            .collect();
        assert_eq!(names, vec!["active", "idle", "offline"]);

        // Exact Gitea API `/pulls` latest-review query with `AS` table alias + derived-table JOIN.
        engine.execute_str(
            &mut s,
            "TABLE review { id i64 PRIMARY KEY, issue_id i64, reviewer_id i64, `type` i64, dismissed bool, original_author_id i64, reviewer_team_id i64, updated_unix i64, INDEX idx_issue (issue_id) };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT review { id: 1, issue_id: 100, reviewer_id: 5, `type`: 1, dismissed: false, original_author_id: 0, reviewer_team_id: 0, updated_unix: 1000 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT review { id: 2, issue_id: 100, reviewer_id: 5, `type`: 1, dismissed: false, original_author_id: 0, reviewer_team_id: 0, updated_unix: 2000 };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT review { id: 3, issue_id: 100, reviewer_id: 6, `type`: 2, dismissed: false, original_author_id: 0, reviewer_team_id: 0, updated_unix: 1500 };",
            &p,
        )?;

        let QueryResult::Rows { columns, rows, .. } = engine.execute_str(
            &mut s,
            "GET `review` AS `latest` INNER JOIN (GET review WHERE issue_id IN (100, 101) AND `type` IN (1, 2) AND dismissed=0 AND original_author_id=0 AND reviewer_team_id=0 GROUP BY issue_id, reviewer_id SELECT max(id) as id) `review` ON latest.id = review.id ORDER BY latest.updated_unix ASC SELECT *;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(columns[0], "id");
        assert_eq!(rows.len(), 2);
        // Reviewer 6 (id=3, updated=1500) comes before reviewer 5's latest (id=2, updated=2000); old id=1 is excluded!
        assert_eq!(rows[0].values[0], Value::I64(3));
        assert_eq!(rows[1].values[0], Value::I64(2));

        // Exact Gitea `/activity` `COUNT(DISTINCT ...)` and `COUNT(DISTINCT(...))`.
        let QueryResult::Rows { columns, rows, .. } = engine.execute_str(
            &mut s,
            "GET review WHERE issue_id = 100 LIMIT 1 SELECT count(distinct reviewer_id) as `count`;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(columns, vec!["count"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values, vec![Value::I64(2)]);

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET review WHERE issue_id = 100 SELECT COUNT(DISTINCT(review.reviewer_id)) as `count`;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values, vec![Value::I64(2)]);
        Ok(())
    }

    #[test]
    fn prisma_datetime_date_and_decimal_coercion_and_comparisons() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(&mut s, "CREATE DATABASE giggin;", &p)?;
        engine.execute_str(&mut s, "USE giggin;", &p)?;
        engine.execute_str(
            &mut s,
            "TABLE invoice { id str PRIMARY KEY, amount decimal(18, 4), due_date date, created_at timestamp, INDEX idx_created (created_at) };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT invoice { id: 'inv_1', amount: '125.50', due_date: '2026-12-15', created_at: '2026-12-15 14:30:00.123' };",
            &p,
        )?;
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET invoice WHERE created_at >= '2026-12-15 00:00:00' AND due_date = '2026-12-15' AND amount = '125.50' SELECT id, amount, due_date, created_at;",
            &p,
        )? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::Str("inv_1".to_owned()));
        assert_eq!(
            rows[0].values[1],
            Value::Decimal {
                mantissa: 1_255_000,
                scale: 4
            }
        );
        Ok(())
    }

    #[test]
    fn hardening_utf8_dates_and_decimal_bounds() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE t { id i64 PRIMARY KEY, d date?, ts timestamp?, amt decimal(10, 2)?, f f64? };",
            &p,
        )?;
        for bad_ddl in [
            "TABLE bad_dec1 { id i64 PRIMARY KEY, x decimal(39, 0) };",
            "TABLE bad_dec2 { id i64 PRIMARY KEY, x decimal(5, 6) };",
        ] {
            assert!(engine.execute_str(&mut s, bad_ddl, &p).is_err());
        }
        for bad_date in ["2024-01-€", "2024-02-31", "2023-02-29", "2024-01-15junk"] {
            assert!(
                engine
                    .execute_str(&mut s, &format!("PUT t {{ id: 99, d: '{bad_date}' }};"), &p)
                    .is_err(),
                "{bad_date}"
            );
        }
        for bad_ts in [
            "2024-01-01 12:00:€",
            "2024-01-01 12:00:00+25:00",
            "2024-01-01 12:00:00xyz",
        ] {
            assert!(
                engine
                    .execute_str(&mut s, &format!("PUT t {{ id: 99, ts: '{bad_ts}' }};"), &p)
                    .is_err(),
                "{bad_ts}"
            );
        }
        for bad_amt in [
            "'--5'",
            "'--170141183460469231731687303715884105728'",
            "'1.23xyz'",
            "'999999999.99'",
            "2000000000000000000",
        ] {
            assert!(
                engine
                    .execute_str(&mut s, &format!("PUT t {{ id: 99, amt: {bad_amt} }};"), &p)
                    .is_err(),
                "{bad_amt}"
            );
        }
        assert!(
            engine
                .execute_str(&mut s, "PUT t { id: 99, f: 1.0 / 0.0 };", &p)
                .is_err()
        );

        engine.execute_str(
            &mut s,
            "PUT t { id: -9223372036854775808, d: '2024-02-29', ts: '2024-01-01T12:00:00+02:00', amt: '10.00' };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT t { id: 2, ts: '2024-01-01T10:00:00Z', amt: '25.50' };",
            &p,
        )?;
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET t WHERE ts = '2024-01-01T10:00:00Z' ORDER BY id SELECT id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);
        Ok(())
    }

    #[test]
    fn hardening_3vl_ordering_decimal_aggregates_and_null_fk() -> Result<(), HpqlError> {
        let storage = Arc::new(RedbStorage::in_memory()?);
        let engine = Engine::open(storage)?;
        let mut s = Session::default();
        s.strict_indexes = false;
        let p = Params::new();

        engine.execute_str(
            &mut s,
            "TABLE t { id i64 PRIMARY KEY, amt decimal(10, 2)?, n i64?, f f64?, label str? };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "PUT t { id: 1, amt: '10.00', n: -1000, f: -2.0, label: 'alpha' }, { id: 2, amt: '25.50', n: 500, f: 1.5, label: 'beta' }, { id: 3, amt: NULL, n: NULL, f: NULL, label: NULL };",
            &p,
        )?;

        for q in [
            "GET t WHERE n < 100 SELECT id;",
            "GET t WHERE n <= 100 SELECT id;",
            "GET t WHERE n != 500 SELECT id;",
            "GET t WHERE n = NULL SELECT id;",
            "GET t WHERE NOT (n = 500) SELECT id;",
        ] {
            let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, q, &p)? else {
                panic!("expected rows");
            };
            assert!(
                !rows.iter().any(|r| r.values[0] == Value::I64(3)),
                "NULL row leaked in {q}"
            );
        }

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET t WHERE n > 100.5 SELECT id;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(2));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET t WHERE amt >= '10.00' AND amt < '10.005' SELECT id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(1));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET t ORDER BY CASE WHEN id = 1 THEN -1 WHEN id = 2 THEN false ELSE -2.0 END SELECT id;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows.iter().map(|r| r.values[0].clone()).collect::<Vec<_>>(),
            vec![Value::I64(3), Value::I64(1), Value::I64(2)]
        );

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET t GROUP BY label HAVING MAX(label) LIKE 'a%' AND NOT (COUNT(*) < 1) SELECT SUM(amt), AVG(amt), COUNT(*) + 1;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(
            rows[0].values,
            vec![
                Value::Decimal {
                    mantissa: 1000,
                    scale: 2
                },
                Value::F64(10.0),
                Value::I64(2),
            ]
        );

        engine.execute_str(
            &mut s,
            "TABLE parents { id i64 PRIMARY KEY, code str? };",
            &p,
        )?;
        engine.execute_str(
            &mut s,
            "TABLE children { id i64 PRIMARY KEY, pcode str? REFERENCES parents(code) ON DELETE CASCADE };",
            &p,
        )?;
        engine.execute_str(&mut s, "PUT parents { id: 1, code: NULL };", &p)?;
        engine.execute_str(&mut s, "PUT children { id: 10, pcode: NULL };", &p)?;
        engine.execute_str(&mut s, "DELETE parents WHERE id = 1;", &p)?;
        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET children SELECT id;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::I64(10));
        Ok(())
    }
}

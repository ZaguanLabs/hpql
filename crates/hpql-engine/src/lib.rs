#![forbid(unsafe_code)]

//! Query planner, executor, multi-database catalog, and `MariaDB`-style RBAC for `hpql`.

pub mod catalog;
pub mod eval;
pub mod exec;

pub use catalog::{Catalog, GrantRecord, Privilege, UserRecord};
pub use eval::{Params, RowMap};
pub use exec::{Engine, QueryResult, Session};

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

        engine.execute_str(&mut s, "PUT users { id: 1, email: 'alice@giggin.es', name: 'Alice' };", &p)?;
        engine.execute_str(&mut s, "PUT orders { id: 100, user_id: 1, status: 'paid', total_cents: 5000 };", &p)?;
        engine.execute_str(&mut s, "PUT orders { id: 101, user_id: 1, status: 'paid', total_cents: 9000 };", &p)?;

        // FK check: missing parent fails.
        assert!(engine.execute_str(&mut s, "PUT orders { id: 102, user_id: 999, status: 'paid', total_cents: 100 };", &p).is_err());

        // Strict no-silent-scan guardrail.
        assert!(matches!(
            engine.execute_str(&mut s, "GET users WHERE name = 'Alice';", &p),
            Err(HpqlError::UnindexedQuery { .. })
        ));
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "GET users SCAN WHERE name = 'Alice';", &p)? else {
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
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "GET orders WHERE user_id = 1;", &p)? else {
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

        engine.execute_str(&mut s, "PUT products { id: 1, name: 'Guitar', in_stock: true, embedding: [1.0, 0.0, 0.0] };", &p)?;
        engine.execute_str(&mut s, "PUT products { id: 2, name: 'Drums', in_stock: false, embedding: [0.99, 0.01, 0.0] };", &p)?;
        engine.execute_str(&mut s, "PUT products { id: 3, name: 'Synth', in_stock: true, embedding: [0.8, 0.2, 0.0] };", &p)?;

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

        engine.execute_str(&mut s, "PUT sessions { token: 'expired', expires_at: 1 };", &p)?;
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "GET sessions WHERE token = 'expired';", &p)? else {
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
        engine.execute_str(&mut s, "UPDATE accounts WHERE id = 1 SET balance = 500;", &p)?;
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
        )? else {
            panic!("expected rows");
        };
        assert!(rows.is_empty());

        // Now COMMIT succeeds and persists.
        engine.execute_str(&mut s, "BEGIN;", &p)?;
        engine.execute_str(&mut s, "UPDATE accounts WHERE id = 1 SET balance = 750;", &p)?;
        engine.execute_str(&mut s, "COMMIT;", &p)?;

        let QueryResult::Rows { rows, .. } =
            engine.execute_str(&mut s, "GET accounts WHERE id = 1 SELECT balance;", &p)?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(750));
        Ok(())
    }
}

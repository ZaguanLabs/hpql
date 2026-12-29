#![forbid(unsafe_code)]

//! Orthogonal verification matrix for `hpql-engine`.
//!
//! Runs a diverse query corpus (PK/composite/secondary/covering/partial/expression/sargable
//! queries, CTE flattening, dead `LEFT JOIN` elimination, streaming `LEFT JOIN`, hash joins,
//! `GROUP BY`/`HAVING`/`COUNT(DISTINCT)`, `UNION`, window functions, subqueries, `CHECK`,
//! `STORED`/`VIRTUAL` generated columns) across orthogonal stress axes and asserts exact
//! result equivalence:
//!
//! 1. Baseline (all fast paths & optimizers enabled)
//! 2. `DISABLE_FAST_READ` (bypasses `CompiledGet` & `try_exec_fast_get`)
//! 3. `DISABLE_PLAN_OPT` (bypasses CTE flattening, dead `LEFT JOIN` elim, streaming `LEFT JOIN`)
//! 4. `DISABLE_SARGABLE_OPT` (bypasses `MonotonePreimage`, `PredicateFactoring`, `OrRangeMerge`, `LikePrefix`)
//! 5. `FORCE_HASH_ZERO` (forces every join/group/distinct hash bucket to `0`)
//! 6. Auto-parameterized round-trip (`opt::hoist_literals_to_params` + `compile_fast_get`)
//! 7. Combined stress flags over persistent unencrypted (`HPQLPK1`) and encrypted (`HPQLPKE1`)
//!    `PackedStorage` files across reopen boundaries.

use std::sync::Arc;

use hpql_core::{HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::opt::hoist_literals_to_params;
use hpql_engine::{Engine, Params, QueryResult, Session, VerifyFlags, VerifyScope};
use hpql_lang::{Statement, parse_statement};
use hpql_storage::{Durability, PackedStorage};

fn run_rows(
    engine: &Engine,
    session: &mut Session,
    stmt: &Statement,
    params: &Params,
) -> (Vec<String>, Vec<Vec<Value>>) {
    match engine
        .execute(session, stmt, params)
        .unwrap_or_else(|e| panic!("query failed: {e}"))
    {
        QueryResult::Rows { columns, rows, .. } => {
            (columns, rows.into_iter().map(|r| r.values).collect())
        }
        other => panic!("expected Rows, got {other:?}"),
    }
}

fn seed_corpus(engine: &Engine) -> Result<(), HpqlError> {
    let mut s = Session::default();
    let p = Params::new();
    for ddl in [
        "TABLE users {
            id i64 PRIMARY KEY,
            email str UNIQUE,
            name str,
            tier str,
            score f64,
            created_unix i64,
            INDEX idx_tier (tier),
            INDEX idx_name (name),
            INDEX idx_score (score),
            INDEX idx_unix (created_unix),
            INDEX idx_email_lower ((lower(email)))
        };",
        "TABLE orders {
            id i64 PRIMARY KEY,
            user_id i64 REFERENCES users(id),
            status str,
            qty i64 CHECK (qty > 0),
            unit_cents i64 CHECK (unit_cents >= 0),
            total_cents i64 GENERATED ALWAYS AS (qty * unit_cents) STORED,
            summary str GENERATED ALWAYS AS (CONCAT(status, '#', id)) VIRTUAL,
            INDEX idx_user (user_id),
            INDEX idx_status_cov (status) INCLUDE (user_id, total_cents),
            INDEX idx_paid (user_id, total_cents) WHERE status = 'paid'
        };",
    ] {
        engine.execute_str(&mut s, ddl, &p)?;
    }

    engine.execute_str(
        &mut s,
        "PUT users
            { id: 1, email: 'Alice@Ex.com', name: 'alice', tier: 'pro', score: 2.4, created_unix: 1781481600 },
            { id: 2, email: 'Alicia@Ex.com', name: 'alicia', tier: 'pro', score: 3.1, created_unix: 1781500000 },
            { id: 3, email: 'Bob@Ex.com', name: 'bob', tier: 'free', score: 3.8, created_unix: 1781568000 },
            { id: 4, email: 'Carol@Ex.com', name: 'carol', tier: 'pro', score: 12.0, created_unix: 1782864000 },
            { id: 5, email: 'Dave@Ex.com', name: 'dave', tier: 'enterprise', score: 25.0, created_unix: 1783000000 };",
        &p,
    )?;
    engine.execute_str(
        &mut s,
        "PUT orders
            { id: 101, user_id: 1, status: 'paid', qty: 2, unit_cents: 500 },
            { id: 102, user_id: 1, status: 'paid', qty: 1, unit_cents: 1200 },
            { id: 103, user_id: 2, status: 'pending', qty: 3, unit_cents: 300 },
            { id: 104, user_id: 3, status: 'paid', qty: 4, unit_cents: 250 },
            { id: 105, user_id: 4, status: 'refunded', qty: 1, unit_cents: 800 },
            { id: 106, user_id: 5, status: 'paid', qty: 2, unit_cents: 2000 };",
        &p,
    )?;
    Ok(())
}

const VERIFY_QUERIES: &[&str] = &[
    // Point, secondary, covering, partial, expression indexes
    "GET users WHERE id = 2 SELECT id, name;",
    "GET users WHERE tier = 'pro' ORDER BY id SELECT id, name;",
    "GET users WHERE lower(email) = 'alice@ex.com' SELECT id, email;",
    "GET orders WHERE status = 'paid' ORDER BY id SELECT id, user_id, total_cents;",
    "GET orders WHERE status = 'paid' AND user_id = 1 ORDER BY id SELECT id, total_cents, summary;",
    // Sargable MonotonePreimage / PredicateFactoring / OrRangeMerge / LikePrefix
    "GET users WHERE strftime('%Y-%m', created_unix, 'unixepoch') = '2026-06' ORDER BY id SELECT id;",
    "GET users WHERE floor(score) = 3 ORDER BY id SELECT id;",
    "GET users WHERE (tier = 'pro' AND name = 'alice') OR (tier = 'free' AND name = 'bob') ORDER BY id SELECT id;",
    "GET users WHERE (score >= 10.0 AND score <= 20.0) OR (score >= 20.0 AND score <= 30.0) ORDER BY id SELECT id;",
    "GET users WHERE name LIKE 'ali%' ORDER BY id SELECT id;",
    // CTE flattening, dead LEFT JOIN elimination, streaming 1-to-1 PK LEFT JOIN, hash join
    "WITH pro_users AS (GET users WHERE tier = 'pro' SELECT id, name) GET pro_users ORDER BY id SELECT id, name;",
    "GET orders o SCAN LEFT JOIN users u ON o.user_id = u.id ORDER BY o.id SELECT o.id, o.total_cents;",
    "GET orders o SCAN LEFT JOIN users u ON o.user_id = u.id WHERE o.status = 'paid' ORDER BY o.id LIMIT 3 SELECT o.id, u.name, o.summary;",
    "GET orders o SCAN INNER JOIN users u ON o.user_id = u.id ORDER BY o.id SELECT o.id, u.tier, o.total_cents;",
    // GROUP BY / HAVING / COUNT(DISTINCT) / SUM(DISTINCT) / DISTINCT (stresses FORCE_HASH_ZERO)
    "GET orders SCAN GROUP BY status HAVING COUNT(*) >= 1 ORDER BY status SELECT status, COUNT(*) AS cnt, COUNT(DISTINCT user_id) AS uniq_users, SUM(total_cents) AS rev;",
    "GET DISTINCT orders SCAN ORDER BY status SELECT status;",
    // Window functions + UNION
    "GET orders SCAN ORDER BY id SELECT id, user_id, SUM(total_cents) OVER (PARTITION BY user_id ORDER BY id) AS running_total;",
    "GET users WHERE tier = 'free' SELECT id UNION GET users WHERE tier = 'enterprise' SELECT id ORDER BY id;",
    // Uncorrelated IN (SELECT ...) + correlated EXISTS
    "GET users SCAN WHERE id IN (GET orders WHERE status = 'paid' SELECT user_id) ORDER BY id SELECT id;",
    "GET users u SCAN WHERE EXISTS (GET orders o WHERE o.user_id = u.id AND o.total_cents >= 1000 SELECT 1) ORDER BY u.id SELECT u.id;",
];

fn assert_all_axes_equivalent(engine: &Engine) {
    let empty = Params::new();
    for &sql in VERIFY_QUERIES {
        let stmt = parse_statement(sql).unwrap_or_else(|e| panic!("parse failed for `{sql}`: {e}"));

        // Axis 1: Baseline (all optimizations ON).
        let mut s_base = Session::default();
        let baseline = run_rows(engine, &mut s_base, &stmt, &empty);

        // Axis 2: DISABLE_FAST_READ.
        {
            let _g = VerifyScope::enter(VerifyFlags::DISABLE_FAST_READ);
            let mut s = Session::default();
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "DISABLE_FAST_READ diverged on `{sql}`"
            );
        }

        // Axis 3: DISABLE_PLAN_OPT.
        {
            let _g = VerifyScope::enter(VerifyFlags::DISABLE_PLAN_OPT);
            let mut s = Session::default();
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "DISABLE_PLAN_OPT diverged on `{sql}`"
            );
        }

        // Axis 4: DISABLE_SARGABLE_OPT (with strict_indexes = false so fallback SCAN works).
        {
            let _g = VerifyScope::enter(VerifyFlags::DISABLE_SARGABLE_OPT);
            let mut s = Session::default();
            s.strict_indexes = false;
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "DISABLE_SARGABLE_OPT diverged on `{sql}`"
            );
        }

        // Axis 5: FORCE_HASH_ZERO (all join/group/distinct hashes collide in bucket 0).
        {
            let _g = VerifyScope::enter(VerifyFlags::FORCE_HASH_ZERO);
            let mut s = Session::default();
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "FORCE_HASH_ZERO diverged on `{sql}`"
            );
        }

        // Axis 6: Auto-parameterize round-trip (hoist literals -> $params + CompiledGet check).
        if let Statement::Get(ref q) = stmt {
            let (param_q, hoisted_params) = hoist_literals_to_params(q);
            let param_stmt = Statement::Get(Box::new(param_q));
            let mut s = Session::default();
            s.strict_indexes = false;
            assert_eq!(
                run_rows(engine, &mut s, &param_stmt, &hoisted_params),
                baseline,
                "auto-parameterize round-trip diverged on `{sql}`"
            );
            if let Ok(Some(compiled)) = engine.compile_fast_get(&s.database, &param_stmt) {
                let compiled_res = engine
                    .execute_compiled_get(&compiled, &hoisted_params)
                    .unwrap_or_else(|e| panic!("compiled auto-param failed for `{sql}`: {e}"));
                if let Some(QueryResult::Rows { columns, rows, .. }) = compiled_res {
                    let got: (Vec<String>, Vec<Vec<Value>>) =
                        (columns, rows.into_iter().map(|r| r.values).collect());
                    assert_eq!(
                        got, baseline,
                        "CompiledGet auto-parameterize diverged on `{sql}`"
                    );
                }
            }
        }

        // Axis 7: All stress/disable flags simultaneously.
        {
            let all_flags = VerifyFlags::DISABLE_SARGABLE_OPT
                .union(VerifyFlags::DISABLE_FAST_READ)
                .union(VerifyFlags::DISABLE_PLAN_OPT)
                .union(VerifyFlags::FORCE_HASH_ZERO);
            let _g = VerifyScope::enter(all_flags);
            let mut s = Session::default();
            s.strict_indexes = false;
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "ALL_VERIFY_FLAGS diverged on `{sql}`"
            );
        }
    }
}

#[test]
fn orthogonal_verification_matrix_across_in_memory_plain_and_encrypted_reopen()
-> Result<(), HpqlError> {
    // 1. In-memory PackedStorage
    let mem_engine = Engine::open(Arc::new(PackedStorage::in_memory()?))?;
    seed_corpus(&mem_engine)?;
    assert_all_axes_equivalent(&mem_engine);

    // 2. Persistent unencrypted (`HPQLPK1`) & encrypted (`HPQLPKE1`) with flush + reopen
    let dir = tempfile::tempdir().unwrap();
    for encrypted in [false, true] {
        let path = dir.path().join(if encrypted {
            "matrix_enc.hpqldb"
        } else {
            "matrix_plain.hpqldb"
        });
        let key = MasterKey::generate();
        {
            let store = Arc::new(if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, true)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, true)?
            });
            let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
            seed_corpus(&engine)?;
            store.flush()?;
        }
        {
            let store = Arc::new(if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, false)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, false)?
            });
            let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
            assert_all_axes_equivalent(&engine);
        }
    }
    Ok(())
}

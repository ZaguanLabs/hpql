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

use std::fmt::Write as _;
use std::sync::Arc;

use hpql_core::observe::{ExecutionObserver, MetricsObserver};
use hpql_core::{HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::opt::hoist_literals_to_params;
use hpql_engine::{
    Engine, LiveMessage, LiveOp, Params, QueryResult, Session, VerifyFlags, VerifyScope,
    reset_zonemap_stats, zonemap_stats,
};
use hpql_lang::{Statement, parse_statement, sqlite};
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
            meta str,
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
            { id: 1, email: 'Alice@Ex.com', name: 'alice', tier: 'pro', score: 2.4, created_unix: 1781481600, meta: '{\"plan\":\"pro\",\"seats\":3,\"tags\":[\"a\",\"b\"]}' },
            { id: 2, email: 'Alicia@Ex.com', name: 'alicia', tier: 'pro', score: 3.1, created_unix: 1781500000, meta: '{\"plan\":\"pro\",\"seats\":1,\"tags\":[\"a\"]}' },
            { id: 3, email: 'Bob@Ex.com', name: 'bob', tier: 'free', score: 3.8, created_unix: 1781568000, meta: '{\"plan\":\"free\",\"seats\":0,\"tags\":[]}' },
            { id: 4, email: 'Carol@Ex.com', name: 'carol', tier: 'pro', score: 12.0, created_unix: 1782864000, meta: '{\"plan\":\"pro\",\"seats\":5,\"tags\":[\"x\",\"y\",\"z\"]}' },
            { id: 5, email: 'Dave@Ex.com', name: 'dave', tier: 'enterprise', score: 25.0, created_unix: 1783000000, meta: '{\"plan\":\"ent\",\"seats\":20,\"tags\":[\"vip\"]}' };",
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
    // Uncorrelated IN (SELECT ...) + correlated EXISTS / NOT EXISTS / correlated scalar aggregates
    "GET users SCAN WHERE id IN (GET orders WHERE status = 'paid' SELECT user_id) ORDER BY id SELECT id;",
    "GET users u SCAN WHERE EXISTS (GET orders o WHERE o.user_id = u.id AND o.total_cents >= 1000 SELECT 1) ORDER BY u.id SELECT u.id;",
    "GET users u SCAN WHERE NOT EXISTS (GET orders o WHERE o.user_id = u.id AND o.status = 'paid' SELECT 1) ORDER BY u.id SELECT u.id;",
    "GET users u SCAN ORDER BY u.id SELECT u.id, (GET orders o WHERE o.user_id = u.id AND o.status = 'paid' SELECT COUNT(*)) AS paid_cnt, (GET orders o WHERE o.user_id = u.id AND o.status = 'paid' SELECT SUM(o.total_cents)) AS paid_sum;",
    // Zero-DOM streaming json_extract / json_type / json_array_length / json_valid
    "GET users SCAN WHERE json_valid(meta) = 1 AND json_extract(meta, '$.seats') >= 1 ORDER BY id SELECT id, json_extract(meta, '$.plan') AS plan, json_type(meta, '$.tags') AS t, json_array_length(meta, '$.tags') AS ntags;",
    // Unindexed Top-N ORDER BY ... LIMIT / OFFSET
    "GET users SCAN ORDER BY score DESC LIMIT 3 OFFSET 1 SELECT id, name, score;",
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

        // Axis 7: FORCE_EXTERNAL_SPILL (multi-run CRC32C temp spill + K-way merge).
        {
            let _g = VerifyScope::enter(VerifyFlags::FORCE_EXTERNAL_SPILL);
            let mut s = Session::default();
            assert_eq!(
                run_rows(engine, &mut s, &stmt, &empty),
                baseline,
                "FORCE_EXTERNAL_SPILL diverged on `{sql}`"
            );
        }

        // Axis 8: All stress/disable flags simultaneously.
        {
            let all_flags = VerifyFlags::DISABLE_SARGABLE_OPT
                .union(VerifyFlags::DISABLE_FAST_READ)
                .union(VerifyFlags::DISABLE_PLAN_OPT)
                .union(VerifyFlags::FORCE_HASH_ZERO)
                .union(VerifyFlags::FORCE_EXTERNAL_SPILL);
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

#[test]
#[allow(clippy::too_many_lines)]
fn stage2_zonemap_pruning_top_n_decorrelation_and_compact_hash_parity() -> Result<(), HpqlError> {
    let dir = tempfile::tempdir().unwrap();
    for encrypted in [false, true] {
        let path = dir.path().join(if encrypted {
            "stage2_enc.hpqldb"
        } else {
            "stage2_plain.hpqldb"
        });
        let key = MasterKey::generate();

        // Populate 1,200 wide rows across dozens of 8 KiB compressed blocks so
        // monotonic columns (`bucket`, `metric`, `code`) span disjoint block ranges,
        // plus an unindexed child table (`events`) for correlated decorrelation & hash joins.
        {
            let store = Arc::new(if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, true)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, true)?
            });
            let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
            let mut s = Session::default();
            s.strict_indexes = false;
            let p = Params::new();
            engine.execute_str(
                &mut s,
                "TABLE metrics {
                    id i64 PRIMARY KEY,
                    bucket i64,
                    metric i64,
                    code str,
                    payload str
                };",
                &p,
            )?;
            engine.execute_str(
                &mut s,
                "TABLE events {
                    eid i64 PRIMARY KEY,
                    metric_id i64,
                    kind str,
                    weight i64
                };",
                &p,
            )?;

            let pad = "x".repeat(420);
            for batch in 0..12_i64 {
                let mut rows_sql = String::from("PUT metrics ");
                for j in 0..100_i64 {
                    let id = batch * 100 + j + 1;
                    let bucket = id / 10; // monotonically increasing 0..=120
                    let metric = id * 10; // monotonically increasing 10..=12000
                    let code = format!("grp_{bucket:03}");
                    if j > 0 {
                        rows_sql.push(',');
                    }
                    let _ = write!(
                        rows_sql,
                        "{{ id: {id}, bucket: {bucket}, metric: {metric}, code: '{code}', payload: '{pad}_{id}' }}"
                    );
                }
                rows_sql.push(';');
                engine.execute_str(&mut s, &rows_sql, &p)?;
            }

            // Insert 300 unindexed events referencing a selective subset of metrics (ids 1..=150).
            let mut ev_sql = String::from("PUT events ");
            for i in 1..=300_i64 {
                let metric_id = ((i - 1) % 150) + 1;
                let kind = if i % 3 == 0 { "vip" } else { "std" };
                let weight = (i % 7) + 1;
                if i > 1 {
                    ev_sql.push(',');
                }
                let _ = write!(
                    ev_sql,
                    "{{ eid: {i}, metric_id: {metric_id}, kind: '{kind}', weight: {weight} }}"
                );
            }
            ev_sql.push(';');
            engine.execute_str(&mut s, &ev_sql, &p)?;
            store.flush()?;
        }

        // Reopen from disk (verifying SEG_FOOTER_V2 zone maps survive reopen in plain & encrypted modes).
        let store = Arc::new(if encrypted {
            PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, false)?
        } else {
            PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, false)?
        });
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
        let p = Params::new();

        // 1. Filtered full-table scan prunes > 75% of blocks via BlockZoneMap BEFORE LZ4 decompression!
        let q_filter = parse_statement(
            "GET metrics SCAN WHERE bucket = 115 ORDER BY id SELECT id, bucket, code;",
        )?;
        reset_zonemap_stats();
        let mut s = Session::default();
        s.strict_indexes = false;
        let fast_filter = run_rows(&engine, &mut s, &q_filter, &p);
        let (total_blks, skipped_blks) = zonemap_stats();
        assert!(
            total_blks >= 20 && skipped_blks * 4 >= total_blks * 3,
            "expected BlockZoneMap to skip >= 75% of blocks (encrypted={encrypted}), got skipped={skipped_blks}/{total_blks}"
        );
        {
            let _g = VerifyScope::enter(VerifyFlags::DISABLE_PLAN_OPT);
            assert_eq!(run_rows(&engine, &mut s, &q_filter, &p), fast_filter);
        }

        // 2. Unindexed Top-N ORDER BY metric DESC LIMIT 5 OFFSET 2 uses BlockReorderer +
        //    live TopNBoundary cutoff to skip > 75% of blocks BEFORE LZ4 decompression!
        let q_top_n = parse_statement(
            "GET metrics SCAN ORDER BY metric DESC LIMIT 5 OFFSET 2 SELECT id, metric, code;",
        )?;
        reset_zonemap_stats();
        let fast_top_n = run_rows(&engine, &mut s, &q_top_n, &p);
        let (top_total, top_skipped) = zonemap_stats();
        assert!(
            top_total >= 20 && top_skipped * 4 >= top_total * 3,
            "expected BlockReorderer + TopNBoundary to skip >= 75% of blocks (encrypted={encrypted}), got skipped={top_skipped}/{top_total}"
        );
        assert_eq!(fast_top_n.1.len(), 5);
        assert_eq!(fast_top_n.1[0][0], Value::I64(1198));
        {
            let _g = VerifyScope::enter(VerifyFlags::DISABLE_PLAN_OPT);
            assert_eq!(run_rows(&engine, &mut s, &q_top_n, &p), fast_top_n);
        }
        {
            let _g = VerifyScope::enter(
                VerifyFlags::DISABLE_PLAN_OPT.union(VerifyFlags::FORCE_EXTERNAL_SPILL),
            );
            assert_eq!(run_rows(&engine, &mut s, &q_top_n, &p), fast_top_n);
        }

        // 3. Multi-conjunct pure AND filter (AdaptiveFilter), PerfectHashAgg (dense int GROUP BY),
        //    SaltedHashTable string GROUP BY, PerfectHashJoin, PrefixRangeFilter, and
        //    unindexed correlated EXISTS + scalar aggregate decorrelation all match baseline!
        for sql in [
            "GET metrics SCAN WHERE id > 0 AND bucket >= 100 AND code = 'grp_110' ORDER BY id SELECT id, bucket;",
            "GET metrics SCAN GROUP BY bucket ORDER BY bucket DESC LIMIT 10 SELECT bucket, COUNT(*) AS cnt, SUM(metric) AS sm;",
            "GET metrics SCAN GROUP BY code ORDER BY code ASC LIMIT 10 SELECT code, COUNT(*) AS cnt;",
            "GET metrics m SCAN INNER JOIN events e ON m.id = e.metric_id WHERE e.kind = 'vip' ORDER BY m.id, e.eid LIMIT 20 SELECT m.id, e.eid, e.weight;",
            "GET metrics m SCAN WHERE m.id <= 200 AND EXISTS (GET events e WHERE e.metric_id = m.id AND e.kind = 'vip' SELECT 1) ORDER BY m.id LIMIT 15 SELECT m.id;",
            "GET metrics m SCAN WHERE m.id <= 160 ORDER BY m.id SELECT m.id, (GET events e WHERE e.metric_id = m.id AND e.kind = 'vip' SELECT COUNT(*)) AS vip_cnt, (GET events e WHERE e.metric_id = m.id SELECT SUM(e.weight)) AS w_sum;",
        ] {
            let stmt = parse_statement(sql)?;
            let baseline = run_rows(&engine, &mut s, &stmt, &p);
            for flags in [
                VerifyFlags::DISABLE_PLAN_OPT,
                VerifyFlags::FORCE_HASH_ZERO,
                VerifyFlags::FORCE_EXTERNAL_SPILL,
                VerifyFlags::DISABLE_PLAN_OPT
                    .union(VerifyFlags::FORCE_HASH_ZERO)
                    .union(VerifyFlags::FORCE_EXTERNAL_SPILL),
            ] {
                let _g = VerifyScope::enter(flags);
                assert_eq!(
                    run_rows(&engine, &mut s, &stmt, &p),
                    baseline,
                    "parity mismatch with {flags:?} on `{sql}` (encrypted={encrypted})"
                );
            }
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn stage3_persistent_hnsw_traverse_codecs_live_and_sys_tables_reopen() -> Result<(), HpqlError> {
    let dir = tempfile::tempdir().unwrap();
    for encrypted in [false, true] {
        let path = dir.path().join(if encrypted {
            "stage3_enc.hpqldb"
        } else {
            "stage3_plain.hpqldb"
        });
        let key = MasterKey::generate();

        // Phase 1: create vector + graph tables, populate float-heavy vectors (exercising
        // adaptive shuffle+LZ4 blocks), build & persist HNSW graph to db:default:vec:..., flush.
        {
            let store = Arc::new(if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, true)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, true)?
            });
            let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
            let mut s = Session::default();
            let p = Params::new();

            engine.execute_str(
                &mut s,
                "TABLE docs {
                    id i64 PRIMARY KEY,
                    emb vec<f32, 4>,
                    VECTOR INDEX idx_emb (emb) USING HNSW METRIC l2
                };",
                &p,
            )?;
            engine.execute_str(
                &mut s,
                "TABLE links {
                    id i64 PRIMARY KEY,
                    src i64,
                    dst i64,
                    kind str,
                    INDEX idx_src (src) INCLUDE (dst, kind)
                };",
                &p,
            )?;

            for i in 1..=96_i64 {
                let f0 = format!("{:.2}", f64::from(i32::try_from(i).unwrap()));
                let f1 = format!("{:.2}", f64::from(i32::try_from(i % 9).unwrap()));
                engine.execute_str(
                    &mut s,
                    &format!("PUT docs {{ id: {i}, emb: [{f0}, {f1}, 0.5, 1.0] }};"),
                    &p,
                )?;
            }
            for i in 1..=10_i64 {
                engine.execute_str(
                    &mut s,
                    &format!(
                        "PUT links {{ id: {i}, src: {i}, dst: {}, kind: 'next' }};",
                        i + 1
                    ),
                    &p,
                )?;
            }

            // Build HNSW graph via explicit ANN search, then persist it to PackedStorage.
            let mut sp = Params::new();
            sp.insert(
                "r".into(),
                Value::Json(
                    serde_json::json!({
                        "inputs": [{"id": "q1", "vector": [50.0, 5.0, 0.5, 1.0]}],
                        "column": "emb",
                        "limit": 5,
                        "mode": "approximate"
                    })
                    .to_string(),
                ),
            );
            let QueryResult::Rows { rows, .. } =
                engine.execute_str(&mut s, "SEARCH docs $r;", &sp)?
            else {
                panic!("expected search result");
            };
            let Value::Json(ref built_raw) = rows[0].values[0] else {
                panic!("expected json search payload");
            };
            let built_json: serde_json::Value = serde_json::from_str(built_raw).unwrap();
            assert!(
                built_json["build_comparisons"].as_u64().unwrap_or(0) > 0,
                "expected cold HNSW build before persistence"
            );
            assert_eq!(built_json["results"][0]["hits"][0]["id"], 50);

            let persisted = engine.persist_vector_graphs("default")?;
            assert_eq!(
                persisted, 1,
                "expected persist_vector_graphs to persist the built HNSW graph"
            );
            store.flush()?;
        }

        // Phase 2: cold reopen from disk — verify warm-reloaded HPQLHN01 HNSW graph
        // (`build_comparisons == 0`), HnswContinuity after append, traverse frontier cache,
        // MetricsObserver, LiveHub, and both native & SQLite-mode `_hpql_*` virtual tables!
        let store = Arc::new(if encrypted {
            PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::None, false)?
        } else {
            PackedStorage::open_unencrypted(&path, 1 << 20, Durability::None, false)?
        });
        let engine = Engine::open(Arc::clone(&store) as Arc<dyn hpql_storage::StorageEngine>)?;
        let metrics = Arc::new(MetricsObserver::new());
        engine.set_observer(Arc::clone(&metrics) as Arc<dyn ExecutionObserver>);

        let mut s = Session::default();
        let p = Params::new();

        // 1. Cold reopen serves ANN search from persisted HNSW with ZERO cold rebuild!
        let mut sp = Params::new();
        sp.insert(
            "r".into(),
            Value::Json(
                serde_json::json!({
                    "inputs": [{"id": "q1", "vector": [50.0, 5.0, 0.5, 1.0]}],
                    "column": "emb",
                    "limit": 3,
                    "mode": "approximate"
                })
                .to_string(),
            ),
        );
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "SEARCH docs $r;", &sp)?
        else {
            panic!("expected search result");
        };
        let Value::Json(ref reopen_raw) = rows[0].values[0] else {
            panic!("expected json search payload");
        };
        let reopen_json: serde_json::Value = serde_json::from_str(reopen_raw).unwrap();
        assert_eq!(
            reopen_json["build_comparisons"].as_u64(),
            Some(0),
            "expected Engine::open to warm-load persisted HNSW graph without rebuild (encrypted={encrypted})"
        );
        assert_eq!(reopen_json["results"][0]["hits"][0]["id"], 50);

        // Append a new nearest vector -> HnswContinuity serves it with build_comparisons == 0!
        engine.execute_str(
            &mut s,
            "PUT docs { id: 999, emb: [50.01, 5.0, 0.5, 1.0] };",
            &p,
        )?;
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, "SEARCH docs $r;", &sp)?
        else {
            panic!("expected search result");
        };
        let Value::Json(ref cont_raw) = rows[0].values[0] else {
            panic!("expected json search payload");
        };
        let cont_json: serde_json::Value = serde_json::from_str(cont_raw).unwrap();
        assert_eq!(cont_json["build_comparisons"].as_u64(), Some(0));
        assert_eq!(cont_json["results"][0]["hits"][1]["id"], 999);

        // 2. PreparedTraverseI64 with sorted frontier batching + StickyAdjacencyCache + invalidation.
        let plan = engine.prepare_traverse_i64("default", "links", "src", "dst", Some("kind"))?;
        let hops = engine.execute_traverse_i64(&plan, 1, Some("next"), 4, 16, 64)?;
        assert_eq!(hops, vec![(2, 1), (3, 2), (4, 3), (5, 4)]);
        assert!(plan.cache_stats().inline_nodes >= 4);

        // 3. Off-write LiveHub emits committed diff + invalidates traverse cache.
        let sub = engine.subscribe_live("default", "links", 16);
        engine.execute_str(
            &mut s,
            "PUT links { id: 99, src: 2, dst: 42, kind: 'next' };",
            &p,
        )?;
        let Some(LiveMessage::Event(ev)) = sub.try_recv() else {
            panic!("expected live event after commit");
        };
        assert_eq!(ev.op, LiveOp::Insert);
        assert_eq!(ev.pk, Value::I64(99));
        let hops_after = engine.execute_traverse_i64(&plan, 1, Some("next"), 2, 16, 64)?;
        assert!(hops_after.contains(&(42, 2)));

        // 4. Queryable `_hpql_*` virtual system tables in BOTH native HPQL and SQLite-SQL syntax!
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET _hpql_indexes WHERE index_kind = 'vector' SELECT table_name, index_name;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values[0], Value::Str("docs".into()));
        assert_eq!(rows[0].values[1], Value::Str("idx_emb".into()));

        let sqlite::SqlitePlan::Hpql(translated) = sqlite::translate_sqlite(
            "SELECT table_name FROM _hpql_tables ORDER BY table_name ASC;",
        )?
        else {
            panic!("expected translated HPQL query");
        };
        let QueryResult::Rows { rows, .. } = engine.execute_str(&mut s, &translated, &p)? else {
            panic!("expected rows");
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].values[0], Value::Str("docs".into()));
        assert_eq!(rows[1].values[0], Value::Str("links".into()));

        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            "GET _hpql_metrics WHERE metric = 'observer_active' SELECT value;",
            &p,
        )?
        else {
            panic!("expected rows");
        };
        assert_eq!(rows[0].values[0], Value::I64(1));
        drop(sub);
    }
    Ok(())
}

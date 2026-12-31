#![forbid(unsafe_code)]

//! Fuzzing and adversarial robustness suite for `hpql-engine`:
//! - Planner & optimizer (linearized `AND` stack overflows, `O(2^N)` CTE/derived-table
//!   flattening, `SELECT`-alias deep recursion, exponential `norm_implies` partial-index
//!   implication, `Trailing::InComposite` Cartesian `IN` OOM, `SaltedHashTable` & lossy
//!   numeric hashing, `GLOB`/`trim`/`instr`/`printf`)
//! - JSON & `Jsonb` scanner (`Jsonb` DAG hang/decompression bomb, `json_set`/`json_insert`
//!   deep path stack overflow + `O(D^2)` `can_create_suffix`, UTF-8 path panic `$."\é"`,
//!   multi-path `json_extract` memory amplification, `json_quote` 6x expansion, `json_remove`
//!   `O(K*N)`, `json_each` upfront reserve)
//! - `Value::NestedRows` `postcard` recursion bomb
//! - Cooperative deadline & cancellation across planner, joins, `fast_read`, `FTS`,
//!   `TRAVERSE`, `Jsonb`, `json1`, and `strings`

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use hpql_core::budget::QueryLimits;
use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Jsonb, Params, QueryResult, Session};
use hpql_lang::parse_statement;
use hpql_storage::RedbStorage;

const SMALL_STACK_BYTES: usize = 2 * 1024 * 1024;

struct Xoshiro {
    s: [u64; 4],
}

impl Xoshiro {
    fn from_seed(mut seed: u64) -> Self {
        let mut next = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self {
            s: [next(), next(), next(), next()],
        }
    }

    fn next_u64(&mut self) -> u64 {
        let res = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        res
    }

    fn usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }

    fn u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize(items.len())]
    }
}

fn fuzz_iters(default: usize) -> usize {
    std::env::var("HPQL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn run_on_small_stack<F>(name: &str, f: F)
where
    F: FnOnce() + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name(format!("fuzz-{name}"))
        .stack_size(SMALL_STACK_BYTES)
        .spawn(f)
        .expect("spawn small-stack thread");
    handle.join().expect("small-stack thread panicked");
}

fn make_engine() -> Engine {
    let engine = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    let mut s = Session::default();
    let p = Params::new();
    engine
        .execute_str(
            &mut s,
            "TABLE items {
                id i64 PRIMARY KEY,
                a i64,
                b i64,
                c i64,
                label str,
                doc json,
                INDEX idx_abc (a, b, c),
                INDEX idx_label (label),
                INDEX idx_partial (a) WHERE a = 1 AND b = 1
            };",
            &p,
        )
        .unwrap();
    for i in 0..32i64 {
        let sql = format!(
            "PUT items {{ id: {i}, a: {}, b: {}, c: {}, label: 'row_{i}', doc: '{{\"k\":{i},\"arr\":[1,2,{i}],\"nested\":{{\"x\":\"v{i}\"}}}}' }};",
            i % 4,
            i % 3,
            i % 5
        );
        engine.execute_str(&mut s, &sql, &p).unwrap();
    }
    engine
}

fn mutate_bytes(rng: &mut Xoshiro, src: &[u8]) -> Vec<u8> {
    let mut out = src.to_vec();
    let ops = 1 + rng.usize(8);
    for _ in 0..ops {
        match rng.usize(5) {
            0 if !out.is_empty() => {
                let idx = rng.usize(out.len());
                out[idx] ^= 1u8 << rng.usize(8);
            }
            1 if !out.is_empty() => {
                let idx = rng.usize(out.len());
                out[idx] = rng.u8();
            }
            2 => {
                let idx = rng.usize(out.len() + 1);
                out.insert(idx, rng.u8());
            }
            3 if !out.is_empty() => {
                let idx = rng.usize(out.len());
                out.remove(idx);
            }
            _ if out.len() > 1 => {
                let len = rng.usize(out.len());
                out.truncate(len);
            }
            _ => {}
        }
    }
    out
}

/// Builds a malicious `Jsonb` DAG of `depth` nested `TAG_ARRAY` layers where each array has
/// `fanout` slots ALL pointing to relative offset `0` (the single child array).
fn build_jsonb_dag_blob(depth: usize, fanout: usize) -> Vec<u8> {
    // Innermost leaf: TAG_NULL (1 byte).
    let mut child = vec![0x00u8];
    for _ in 0..depth {
        let count_u32 = u32::try_from(fanout).expect("fanout u32");
        let table_bytes = fanout * 4;
        let payload_len = u32::try_from(4 + table_bytes + child.len()).expect("payload u32");
        let mut node = Vec::with_capacity(5 + payload_len as usize);
        node.push(0x06u8); // TAG_ARRAY
        node.extend_from_slice(&payload_len.to_le_bytes());
        node.extend_from_slice(&count_u32.to_le_bytes());
        // All `fanout` elements point to relative offset 0!
        for _ in 0..fanout {
            node.extend_from_slice(&0u32.to_le_bytes());
        }
        node.extend_from_slice(&child);
        child = node;
    }
    child
}

#[test]
fn fuzz_random_jsonb_bytes_and_paths_no_panics() {
    let iters = fuzz_iters(2_000);
    run_on_small_stack("jsonb-random", move || {
        let mut rng = Xoshiro::from_seed(0xABCD_1234_5678_90EF);
        let seed_json = r#"{"a":1,"b":"hello","c":[true,false,null,3.5,{"d":"日本語"}]}"#;
        let valid_jb = Jsonb::from_json_str(seed_json).unwrap();
        let valid_bytes = valid_jb.as_bytes().to_vec();
        let path_seeds = [
            "$",
            "$.a",
            "$.c[4].d",
            "$.c[#-1]",
            "$[\"a\"]",
            "$.\"a\\\"b\"",
            "$.\"\\é\"",
            "$.x.y[0][1]",
        ];
        for i in 0..iters {
            let bytes = if i % 4 == 0 {
                let len = rng.usize(96);
                (0..len).map(|_| rng.u8()).collect()
            } else {
                mutate_bytes(&mut rng, &valid_bytes)
            };
            if let Ok(jb) = Jsonb::from_bytes(bytes) {
                let _ = jb.to_json_value();
                let path = path_seeds[i % path_seeds.len()];
                let _ = jb.extract_path(path);
                let _ = jb.type_at_path(path);
                let _ = jb.array_len_at_path(path);
            }
        }
    });
}

#[test]
fn fuzz_random_json1_and_strings_no_panics() {
    let iters = fuzz_iters(800);
    run_on_small_stack("json1-random", move || {
        let engine = make_engine();
        let mut s = Session::default();
        let mut rng = Xoshiro::from_seed(0xFACE_B00C_1122_3344);
        let docs = [
            "{}",
            "[]",
            "null",
            "123",
            "\"abc\\u0000é\"",
            "{\"a\":[1,{\"b\":\"x\"}],\"k\":true}",
            "[[[[1]]]]",
            "{bad",
        ];
        let paths = [
            "$",
            "$.a",
            "$.a[0]",
            "$.a[#]",
            "$.a[#-1]",
            "$.\"a\"",
            "$.\"\\é\"",
            "$.\"\\n\"",
            "$.bad[",
            "no_dollar",
        ];
        let fns = [
            "json_extract($d, $p)",
            "json_type($d, $p)",
            "json_array_length($d, $p)",
            "json_valid($d)",
            "json_quote($d)",
            "json_set($d, $p, 42)",
            "json_insert($d, $p, 42)",
            "json_replace($d, $p, 42)",
            "json_remove($d, $p)",
            "json_patch($d, $d)",
            "printf($p, $d)",
        ];
        for i in 0..iters {
            let mut doc = (*rng.choose(&docs)).to_owned();
            let mut path = (*rng.choose(&paths)).to_owned();
            if i % 2 == 0 {
                // Random UTF-8 safe mutation on path/doc
                let b = mutate_bytes(&mut rng, path.as_bytes());
                path = String::from_utf8_lossy(&b).into_owned();
            }
            if i % 3 == 0 {
                let b = mutate_bytes(&mut rng, doc.as_bytes());
                doc = String::from_utf8_lossy(&b).into_owned();
            }
            let expr = rng.choose(&fns);
            let sql = format!("GET items WHERE id = 0 SELECT {expr} AS out;");
            let params = Params::from([
                ("d".into(), Value::Str(doc)),
                ("p".into(), Value::Str(path)),
            ]);
            let _ = engine.execute_str(&mut s, &sql, &params);
        }
    });
}

#[test]
fn fuzz_random_planner_queries_no_panics() {
    let iters = fuzz_iters(300);
    run_on_small_stack("planner-random", move || {
        let engine = make_engine();
        let mut s = Session::default();
        let p = Params::new();
        let mut rng = Xoshiro::from_seed(0xD00D_F00D_9988_7766);
        let preds = [
            "a = 1",
            "b = 2",
            "c > 1",
            "a IN (0, 1, 2)",
            "b NOT IN (1, 2)",
            "label LIKE 'row_%'",
            "label GLOB 'row_*'",
            "a = 1 AND b = 1",
            "a = 1 OR b = 2",
            "NOT (c = 0)",
            "json_extract(doc, '$.k') > 5",
            "id BETWEEN 2 AND 20",
        ];
        for i in 0..iters {
            let p1 = *rng.choose(&preds);
            let p2 = *rng.choose(&preds);
            let sql = match i % 6 {
                0 => format!(
                    "GET items SCAN WHERE ({p1}) AND ({p2}) ORDER BY a DESC, id ASC LIMIT 5 SELECT id, a, b;"
                ),
                1 => format!(
                    "WITH c1 AS (GET items SCAN WHERE {p1} SELECT id, a, b), c2 AS (GET c1 SCAN WHERE {p2} SELECT id, a) GET c2 SCAN SELECT id, a;"
                ),
                2 => format!(
                    "GET items l SCAN INNER JOIN items r ON l.a = r.a AND ({p1}) WHERE ({p2}) LIMIT 10 SELECT l.id, r.id;"
                ),
                3 => format!(
                    "GET items l SCAN LEFT JOIN items r ON l.id = r.id WHERE ({p1}) LIMIT 10 SELECT l.id, r.label;"
                ),
                4 => format!(
                    "GET items SCAN WHERE {p1} GROUP BY a HAVING COUNT(*) > 0 ORDER BY a SELECT a, COUNT(*), MIN(label), MAX(b);"
                ),
                _ => format!(
                    "GET items SCAN WHERE ({p1}) AND EXISTS (GET items sub SCAN WHERE sub.id = items.id AND ({p2}) SELECT sub.id) SELECT id;"
                ),
            };
            let _ = engine.execute_str(&mut s, &sql, &p);
            let _ = engine.execute_str(&mut s, &format!("EXPLAIN {sql}"), &p);
        }
    });
}

#[test]
fn jsonb_dag_exponential_hang_and_decompression_bomb_rejected() {
    let dag_deep = build_jsonb_dag_blob(128, 2); // 2^128 virtual nodes from ~2.1 KiB!
    let t0 = Instant::now();
    let err = Jsonb::from_bytes(dag_deep).expect_err("must reject overlapping Jsonb DAG");
    assert!(matches!(err, HpqlError::Corrupt(_)), "{err}");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "Jsonb DAG rejection took too long: {:?}",
        t0.elapsed()
    );

    let dag_mem = build_jsonb_dag_blob(25, 2); // 2^25 virtual nodes from 426 bytes!
    let err2 = Jsonb::from_bytes(dag_mem).expect_err("must reject Jsonb DAG decompression bomb");
    assert!(matches!(err2, HpqlError::Corrupt(_)), "{err2}");
}

#[test]
fn json_set_deep_path_rejected_without_stack_overflow_or_quadratic_hang() {
    run_on_small_stack("json-set-deep", || {
        let engine = make_engine();
        let mut s = Session::default();
        let deep_path = format!("${}", ".a".repeat(2_000));
        let params = Params::from([("p".into(), Value::Str(deep_path))]);
        let t0 = Instant::now();
        let res = engine.execute_str(
            &mut s,
            "GET items WHERE id = 0 SELECT json_set('{}', $p, 1) AS j;",
            &params,
        );
        assert!(
            matches!(res, Err(HpqlError::ResourceLimit(_))),
            "expected ResourceLimit on deep json_set path, got {res:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "json_set deep path took too long: {:?}",
            t0.elapsed()
        );
    });
}

#[test]
fn json_path_and_printf_utf8_no_panic() {
    let engine = make_engine();
    let mut s = Session::default();
    let params = Params::from([
        ("p".into(), Value::Str("$.\"\\é\"".into())),
        ("fmt".into(), Value::Str("%é".into())),
    ]);
    let _ = engine.execute_str(
        &mut s,
        "GET items WHERE id = 0 SELECT json_extract('{\"a\":1}', $p);",
        &params,
    );
    let _ = engine.execute_str(
        &mut s,
        "GET items WHERE id = 0 SELECT printf($fmt, 1);",
        &params,
    );
}

#[test]
fn json_extract_multipath_and_json_quote_respect_memory_budget() {
    let engine = make_engine();
    let mut s = Session::default();
    let big_doc = format!("{{\"s\":\"{}\"}}", "x".repeat(64 * 1024));
    let paths = vec!["'$'"; 200].join(", ");
    let stmt = parse_statement(&format!(
        "GET items WHERE id = 0 SELECT json_extract($doc, {paths});"
    ))
    .unwrap();
    let params = Params::from([("doc".into(), Value::Str(big_doc))]);
    let limits = QueryLimits::new(2 * 1024 * 1024, 2 * 1024 * 1024, 1_000_000);
    let err = engine
        .execute_limited(&mut s, &stmt, &params, &limits)
        .expect_err("multi-path json_extract amplification must trip memory budget");
    assert!(matches!(err, HpqlError::ResourceLimit(_)), "{err}");

    // 6x control-char expansion in json_quote must fail BEFORE allocating 6x beyond budget.
    let zeros = "\u{0000}".repeat(256 * 1024);
    let q_stmt = parse_statement("GET items WHERE id = 0 SELECT json_quote($z);").unwrap();
    let q_params = Params::from([("z".into(), Value::Str(zeros))]);
    let small_limits = QueryLimits::new(512 * 1024, 512 * 1024, 1_000_000);
    let err2 = engine
        .execute_limited(&mut s, &q_stmt, &q_params, &small_limits)
        .expect_err("json_quote 6x expansion must trip memory budget");
    assert!(matches!(err2, HpqlError::ResourceLimit(_)), "{err2}");
}

#[test]
fn json_remove_and_glob_and_trim_not_quadratic_or_uncancellable() {
    let engine = make_engine();
    let mut s = Session::default();

    // Cubic GLOB with repeated unclosed '[' must finish quickly (O(N*M) not O(N*M^2))
    // AND honor cancellation!
    let text = "[".repeat(1_500);
    let pat = format!("*{}x", "[".repeat(1_498));
    let stmt = parse_statement("GET items WHERE id = 0 SELECT $t GLOB $p;").unwrap();
    let params = Params::from([
        ("t".into(), Value::Str(text)),
        ("p".into(), Value::Str(pat)),
    ]);
    let t0 = Instant::now();
    let res = engine.execute_str(&mut s, "GET items WHERE id = 0 SELECT $t GLOB $p;", &params);
    assert!(res.is_ok(), "{res:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "GLOB with unclosed '[' took too long: {:?}",
        t0.elapsed()
    );

    // Pre-cancelled GLOB must abort mid-match (asserted inside closure, not post-run!).
    let cancel = Arc::new(AtomicBool::new(true));
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(cancel)
        .run(|| {
            let inner = engine.execute(&mut s, &stmt, &params);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    // trim(s, set) with large set must not be O(|s| * |set|).
    let trim_s = "a".repeat(20_000);
    let trim_set = format!("{}a", "b".repeat(20_000));
    let t_params = Params::from([
        ("s".into(), Value::Str(trim_s)),
        ("set".into(), Value::Str(trim_set)),
    ]);
    let t1 = Instant::now();
    let trim_res = engine
        .execute_str(
            &mut s,
            "GET items WHERE id = 0 SELECT trim($s, $set);",
            &t_params,
        )
        .unwrap();
    assert!(
        t1.elapsed() < Duration::from_secs(1),
        "trim with large charset was quadratic: {:?}",
        t1.elapsed()
    );
    if let QueryResult::Rows { rows, .. } = trim_res {
        assert_eq!(rows[0].values[0], Value::Str(String::new()));
    }

    // json_remove repeated '$[0]' must honor work/cancellation limits.
    let big_arr = format!("[{}]", vec!["1"; 4_000].join(","));
    let rm_paths = vec!["'$[0]'"; 1_000].join(", ");
    let rm_stmt = parse_statement(&format!(
        "GET items WHERE id = 0 SELECT json_remove($arr, {rm_paths});"
    ))
    .unwrap();
    let rm_params = Params::from([("arr".into(), Value::Str(big_arr))]);
    let work_limits = QueryLimits::new(16 << 20, 16 << 20, 50_000);
    let rm_err = engine
        .execute_limited(&mut s, &rm_stmt, &rm_params, &work_limits)
        .expect_err("O(K*N) json_remove must trip work budget");
    assert!(matches!(rm_err, HpqlError::ResourceLimit(_)), "{rm_err}");
}

#[test]
fn planner_linearized_and_cte_and_alias_stack_safety() {
    run_on_small_stack("planner-stack", || {
        let engine = make_engine();
        let mut s = Session::default();
        let p = Params::new();

        // 1. Multi-index OR with 2,500 AND conjuncts (previously rebuilt degenerate chain).
        let conj = vec!["c >= 0"; 2_500].join(" AND ");
        let sql_or = format!("GET items SCAN WHERE (a = 1 OR b = 1) AND {conj} LIMIT 1 SELECT id;");
        let _ = engine.execute_str(&mut s, &sql_or, &p).unwrap();

        // 2. Exponential O(2^N) CTE doubling must NOT hang or OOM.
        let mut ctes = vec!["c0 AS (GET items SCAN SELECT id + id AS x)".to_owned()];
        for i in 1..28 {
            ctes.push(format!("c{i} AS (GET c{} SCAN SELECT x + x AS x)", i - 1));
        }
        let sql_cte = format!("WITH {} GET c27 SCAN LIMIT 1 SELECT x;", ctes.join(", "));
        let t0 = Instant::now();
        let _ = engine.execute_str(&mut s, &sql_cte, &p);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "CTE expression doubling took too long: {:?}",
            t0.elapsed()
        );

        // 3. AS NOT MATERIALIZED diamond join bomb must NOT expand to 2^18 joins.
        let mut d_ctes = vec!["d0 AS NOT MATERIALIZED (GET items SCAN SELECT id)".to_owned()];
        for i in 1..18 {
            d_ctes.push(format!(
                "d{i} AS NOT MATERIALIZED (GET d{p} l SCAN INNER JOIN d{p} r ON l.id = r.id SELECT l.id)",
                p = i - 1
            ));
        }
        let sql_diamond = format!("WITH {} GET d17 SCAN LIMIT 1 SELECT id;", d_ctes.join(", "));
        let t1 = Instant::now();
        let _ = engine.execute_str(&mut s, &sql_diamond, &p);
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "CTE join diamond took too long: {:?}",
            t1.elapsed()
        );

        // 4. Deep SELECT-alias dependency chain must not overflow stack.
        let mut cols = vec!["id + 1 AS a0".to_owned()];
        for i in 1..600 {
            cols.push(format!("a{} + 1 AS a{i}", i - 1));
        }
        let sql_alias = format!(
            "GET items SCAN WHERE a599 > 0 LIMIT 1 SELECT {};",
            cols.join(", ")
        );
        let _ = engine.execute_str(&mut s, &sql_alias, &p);
    });
}

#[test]
fn planner_norm_implies_and_in_composite_bounded() {
    let engine = make_engine();
    let mut s = Session::default();
    let p = Params::new();

    // 1. Partial index with alternating OR/AND + alternating AND/OR query predicate.
    let mut idx_pred = String::from("a = 1");
    for _ in 0..16 {
        idx_pred = format!("(b = 1 OR (a = 1 AND {idx_pred}))");
    }
    let _ = engine.execute_str(
        &mut s,
        &format!("ALTER TABLE items ADD INDEX idx_alt (a) WHERE {idx_pred};"),
        &p,
    );
    let mut q_pred = String::from("a = 1");
    for _ in 0..16 {
        q_pred = format!("(a = 1 AND (b = 1 OR {q_pred}))");
    }
    let t0 = Instant::now();
    let _ = engine.execute_str(
        &mut s,
        &format!("GET items SCAN WHERE {q_pred} SELECT id;"),
        &p,
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "norm_implies exponential blowup: {:?}",
        t0.elapsed()
    );

    // 2. Trailing::InComposite Cartesian IN bomb: 500 x 500 x 500 = 125M prefixes!
    let list_a = (0..500)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let list_b = (0..500)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let list_c = (0..500)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let sql_in = format!(
        "GET items SCAN WHERE a IN ({list_a}) AND b IN ({list_b}) AND c IN ({list_c}) SELECT id;"
    );
    let t1 = Instant::now();
    let res = engine.execute_str(&mut s, &sql_in, &p);
    assert!(res.is_ok(), "{res:?}");
    assert!(
        t1.elapsed() < Duration::from_secs(2),
        "InComposite Cartesian product blew up: {:?}",
        t1.elapsed()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn fast_read_and_jsonb_honor_cancellation_and_memory_budget() {
    let engine = make_engine();
    let mut s = Session::default();
    let p = Params::new();

    // Put a row with a 128 KiB string and verify fast_read charges decoded row memory!
    let big = "Z".repeat(128 * 1024);
    engine
        .execute_str(
            &mut s,
            "PUT items { id: 999, a: 9, b: 9, c: 9, label: $big, doc: '{}' };",
            &Params::from([("big".into(), Value::Str(big))]),
        )
        .unwrap();
    let stmt = parse_statement("GET items WHERE id = 999 SELECT label;").unwrap();
    let tight = QueryLimits::new(16 * 1024, 16 * 1024, 100_000);
    let err = engine
        .execute_limited(&mut s, &stmt, &p, &tight)
        .expect_err("fast_read must charge decoded row bytes against query memory budget");
    assert!(matches!(err, HpqlError::ResourceLimit(_)), "{err}");

    // Jsonb::from_bytes / to_json_value / from_json_str must honor cancellation mid-flight.
    let jb = Jsonb::from_json_str(&format!("[{}]", vec!["1"; 1_000].join(","))).unwrap();
    let cancel = Arc::new(AtomicBool::new(true));
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = Jsonb::from_bytes(jb.as_bytes().to_vec());
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = jb.to_json_value();
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    // Deeply nested Value::NestedRows postcard payload (20,000 levels = 60 KiB) must be
    // rejected cleanly by MAX_VALUE_NESTING_DEPTH without stack overflow on a 2 MiB stack!
    run_on_small_stack("value-nested-rows-postcard", || {
        // Postcard encoding: Value::NestedRows is variant index 13 (0x0D), Vec<Row> len 1 (0x01),
        // Row.values Vec<Value> len 1 (0x01); innermost leaf Value::Null (0x00).
        let depth = 20_000usize;
        let mut payload = Vec::with_capacity(depth * 3 + 1);
        for _ in 0..depth {
            payload.extend_from_slice(&[13u8, 1u8, 1u8]);
        }
        payload.push(0u8);
        let res: Result<Value, _> = postcard::from_bytes(&payload);
        assert!(
            res.is_err(),
            "20,000-deep NestedRows postcard must be rejected"
        );
    });

    // FTS search and native integer TRAVERSE must honor cooperative cancellation mid-flight.
    engine
        .execute_str(
            &mut s,
            "TABLE fts_docs { id i64 PRIMARY KEY, body str, FULLTEXT INDEX ft (body) };",
            &p,
        )
        .unwrap();
    engine
        .execute_str(
            &mut s,
            "TABLE edges { id i64 PRIMARY KEY, src i64, dst i64, INDEX idx_src (src) };",
            &p,
        )
        .unwrap();
    for i in 0..300i64 {
        engine
            .execute_str(
                &mut s,
                "PUT fts_docs { id: $id, body: 'alpha beta gamma' };",
                &Params::from([("id".into(), Value::I64(i))]),
            )
            .unwrap();
        engine
            .execute_str(
                &mut s,
                "PUT edges { id: $id, src: $s, dst: $d };",
                &Params::from([
                    ("id".into(), Value::I64(i)),
                    ("s".into(), Value::I64(i)),
                    ("d".into(), Value::I64(i + 1)),
                ]),
            )
            .unwrap();
    }
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = engine.fts_search("default", "fts_docs", "ft", "alpha beta", 50);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });
    let plan = engine
        .prepare_traverse_i64("default", "edges", "src", "dst", None)
        .unwrap();
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = engine.execute_traverse_i64(&plan, 0, None, 200, 10, 1_000);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });
}

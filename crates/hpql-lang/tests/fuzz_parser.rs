#![forbid(unsafe_code)]

//! Fuzzing and adversarial robustness suite for `hpql-lang` (lexer, parser, AST Drop,
//! `SQLite` compatibility translator, and `MySQL` column-options parser).
//!
//! Covers:
//! - Stack overflows (prefix `NOT`, `COLLATE`, `JOIN USING`, tuple `IN`, `chain_height`
//!   bypass, `sqlite.rs` recursion, and deep AST `Drop`/`Clone`/`Debug`/`PartialEq`)
//! - Quadratic / exponential blowups (tuple comparison `3^d` desugaring bomb, tuple `IN`
//!   amplification, `sqlite.rs` `find_matching_paren` scans, `INSERT` output amplification)
//! - UTF-8 / slice-indexing panics on unterminated quotes and arbitrary mutated SQL/HPQL
//! - Missing cooperative deadline and cancellation checks during lexing/parsing/translation

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use hpql_core::HpqlError;
use hpql_core::budget::QueryLimits;
use hpql_lang::mysql::column_options;
use hpql_lang::sqlite::{split_sqlite_statements, translate_sqlite, translate_sqlite_with_schema};
use hpql_lang::{parse_expr, parse_program, parse_statement, split_statements, tokenize};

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
        .expect("spawn small-stack test thread");
    handle.join().expect("small-stack thread panicked");
}

fn assert_resource_limit<T: std::fmt::Debug>(res: Result<T, HpqlError>, ctx: &str) {
    match res {
        Err(HpqlError::ResourceLimit(_)) => {}
        other => panic!("{ctx}: expected ResourceLimit, got {other:?}"),
    }
}

#[allow(clippy::too_many_lines)]
fn generate_random_sql_tokens(rng: &mut Xoshiro, max_tokens: usize) -> String {
    const VOCAB: &[&str] = &[
        "GET",
        "SELECT",
        "PUT",
        "INSERT",
        "INTO",
        "VALUES",
        "UPDATE",
        "DELETE",
        "FROM",
        "WHERE",
        "AND",
        "OR",
        "NOT",
        "IN",
        "IS",
        "NULL",
        "TRUE",
        "FALSE",
        "CASE",
        "WHEN",
        "THEN",
        "ELSE",
        "END",
        "WITH",
        "RECURSIVE",
        "AS",
        "MATERIALIZED",
        "UNION",
        "ALL",
        "EXCEPT",
        "INTERSECT",
        "JOIN",
        "LEFT",
        "INNER",
        "ON",
        "USING",
        "GROUP",
        "BY",
        "HAVING",
        "ORDER",
        "ASC",
        "DESC",
        "LIMIT",
        "OFFSET",
        "SCAN",
        "COLLATE",
        "NOCASE",
        "BETWEEN",
        "LIKE",
        "ILIKE",
        "GLOB",
        "EXISTS",
        "OVER",
        "PARTITION",
        "ROWS",
        "UNBOUNDED",
        "PRECEDING",
        "FOLLOWING",
        "CURRENT",
        "ROW",
        "FILTER",
        "GROUP_CONCAT",
        "STRING_AGG",
        "CREATE",
        "TABLE",
        "TRIGGER",
        "INDEX",
        "DEFAULT",
        "PRIMARY",
        "KEY",
        "UNIQUE",
        "REFERENCES",
        "BEGIN",
        "COMMIT",
        "EXPLAIN",
        "PRAGMA",
        "pragma_table_info",
        "bm25",
        "sqlite_schema",
        "json_extract",
        "COUNT",
        "SUM",
        "a",
        "b",
        "c",
        "t",
        "x",
        "1",
        "0",
        "-1",
        "3.14",
        "'str'",
        "'o''ne'",
        "\"col\"",
        "`col`",
        "[col]",
        "$p",
        "?",
        "X'dead'",
        "->",
        "->>",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        ",",
        ";",
        ".",
        "+",
        "-",
        "*",
        "/",
        "%",
        "=",
        "!=",
        "<>",
        "<",
        "<=",
        ">",
        ">=",
        "||",
        "&",
        "|",
        "<<",
        ">>",
        "-- c\n",
        "/* c */",
        "\u{00A0}",
        "\"é",
        "`é",
        "'é",
        "/*",
    ];
    let count = 1 + rng.usize(max_tokens);
    let mut out = String::with_capacity(count * 5);
    for i in 0..count {
        if i > 0 && rng.usize(4) != 0 {
            out.push(' ');
        }
        out.push_str(rng.choose::<&str>(VOCAB));
    }
    out
}

fn mutate_utf8_string(rng: &mut Xoshiro, seed: &str) -> String {
    const MUT_CHARS: &[char] = &[
        '(', ')', '"', '\'', '`', '[', ']', '{', '}', ';', ',', '.', '-', '>', '<', '=', '/', '*',
        '\\', '$', '?', ':', 'é', '日', '\0', '\n', '\r', '\u{200B}',
    ];
    let mut chars: Vec<char> = seed.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let ops = 1 + rng.usize(6);
    for _ in 0..ops {
        match rng.usize(4) {
            0 => {
                // Insert char
                let pos = rng.usize(chars.len() + 1);
                chars.insert(pos, *rng.choose(MUT_CHARS));
            }
            1 if !chars.is_empty() => {
                // Delete char
                let pos = rng.usize(chars.len());
                chars.remove(pos);
            }
            2 if !chars.is_empty() => {
                // Replace char
                let pos = rng.usize(chars.len());
                chars[pos] = *rng.choose(MUT_CHARS);
            }
            _ if chars.len() > 2 => {
                // Truncate at random char boundary
                let len = 1 + rng.usize(chars.len());
                chars.truncate(len);
            }
            _ => {}
        }
    }
    chars.into_iter().collect()
}

#[test]
fn fuzz_random_hpql_and_sqlite_no_panics() {
    let iters = fuzz_iters(1_500);
    run_on_small_stack("parser-random", move || {
        let mut rng = Xoshiro::from_seed(0x51A0_2026_CAFE_BABE);
        let seeds = [
            "GET t WHERE a = 1 AND b IN (1, 2, 3) ORDER BY a LIMIT 5 SELECT a, b;",
            "WITH a AS (SELECT id FROM t) SELECT a.id FROM a JOIN t USING (id) WHERE (a.id, 1) < (2, 3);",
            "SELECT doc->'$.a'->>'$.b', GROUP_CONCAT(x, ',') FROM t WHERE x LIKE '%a%' GROUP BY a;",
            "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO log VALUES (NEW.id); END;",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT DEFAULT ('hi'), b INT NOT NULL);",
            "SELECT * FROM pragma_table_info('t') WHERE name = \"a\";",
            "INSERT INTO t (a, b) VALUES (1, 2), (3, 4) ON CONFLICT(a) DO UPDATE SET b = excluded.b;",
        ];
        for i in 0..iters {
            let input = if i % 3 == 0 {
                generate_random_sql_tokens(&mut rng, 48)
            } else {
                let base = seeds[i % seeds.len()];
                mutate_utf8_string(&mut rng, base)
            };
            let _ = tokenize(&input);
            let _ = split_statements(&input);
            let _ = parse_statement(&input);
            let _ = parse_program(&input);
            let _ = parse_expr(&input);
            let _ = split_sqlite_statements(&input);
            let _ = translate_sqlite(&input);
            let _ = translate_sqlite_with_schema(&input, |_| {
                Some(vec!["id".into(), "a".into(), "b".into()])
            });
            let _ = column_options(&input);
        }
    });
}

#[test]
fn parser_stack_overflow_prefix_not_rejected() {
    run_on_small_stack("not-chain", || {
        let nots = "NOT ".repeat(2_000);
        let sql = format!("GET t WHERE {nots}true;");
        assert_resource_limit(parse_statement(&sql), "deep prefix NOT statement");

        let expr = format!("{nots}true");
        assert_resource_limit(parse_expr(&expr), "deep prefix NOT expr");
    });
}

#[test]
fn parser_stack_overflow_collate_and_drop_rejected() {
    run_on_small_stack("collate-chain", || {
        let collates = " COLLATE NOCASE".repeat(4_000);
        let sql = format!("GET t WHERE a{collates} = 'x';");
        assert_resource_limit(parse_statement(&sql), "deep COLLATE chain");
    });
}

#[test]
fn parser_stack_overflow_join_using_balanced_and_bounded() {
    run_on_small_stack("join-using", || {
        let cols = vec!["c"; 20_000].join(", ");
        let sql = format!("GET a JOIN b USING ({cols}) SELECT a.c;");
        let res = parse_statement(&sql);
        // Either rejected cleanly by ResourceLimit OR balanced so Drop/Clone/Debug stay shallow.
        if let Ok(stmt) = res {
            let cloned = stmt.clone();
            let _ = format!("{cloned:?}");
            assert_eq!(stmt, cloned);
            drop(cloned);
            drop(stmt);
        }
    });
}

#[test]
fn parser_stack_overflow_tuple_in_balanced_and_bounded() {
    run_on_small_stack("tuple-in", || {
        let tuples = vec!["(1, 2)"; 10_000].join(", ");
        let sql = format!("GET t WHERE (a, b) IN ({tuples});");
        assert_resource_limit(parse_statement(&sql), "huge tuple IN");
    });
}

#[test]
fn parser_chain_height_bypass_via_nested_parens_rejected() {
    run_on_small_stack("chain-height-bypass", || {
        // 60 nested parens each with 200 '+' operators -> 12,000-deep spine if chain_height resets!
        let mut expr = String::from("1");
        let chunk = " + 1".repeat(200);
        for _ in 0..60 {
            expr = format!("(1{chunk} + {expr})");
        }
        let sql = format!("GET t WHERE {expr} > 0;");
        assert_resource_limit(parse_statement(&sql), "nested paren chain_height bypass");
    });
}

#[test]
fn parser_exponential_tuple_cmp_desugaring_bomb_rejected() {
    run_on_small_stack("tuple-cmp-bomb", || {
        // Nested ordered tuple comparisons: each level triples lhs[0] -> 3^22 = 31 billion nodes!
        let mut expr = String::from("(a, 1) < (1, 1)");
        for _ in 0..22 {
            expr = format!("({expr}, 1) < (1, 1)");
        }
        let sql = format!("GET t WHERE {expr};");
        let t0 = Instant::now();
        assert_resource_limit(parse_statement(&sql), "3^22 nested tuple comparison bomb");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "tuple bomb took too long: {:?}",
            t0.elapsed()
        );
    });
}

#[test]
fn parser_tuple_in_lhs_cloning_quadratic_bomb_rejected() {
    run_on_small_stack("tuple-in-clone-bomb", || {
        let big_in = (0..500)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let rhs = vec!["(1, 2)"; 500].join(", ");
        let sql = format!("GET t WHERE (a IN ({big_in}), b) IN ({rhs});");
        let t0 = Instant::now();
        assert_resource_limit(parse_statement(&sql), "tuple IN cloning amplification bomb");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "tuple IN bomb took too long: {:?}",
            t0.elapsed()
        );
    });
}

#[test]
fn parser_is_tuple_ahead_linear_not_quadratic() {
    run_on_small_stack("tuple-ahead-linear", || {
        let open = "(".repeat(100);
        let tail = " + 1".repeat(10_000);
        let close = ")".repeat(100);
        let sql = format!("GET t WHERE {open}a{tail}{close} = 1;");
        let t0 = Instant::now();
        let _ = parse_statement(&sql);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "is_tuple_ahead took too long: {:?}",
            t0.elapsed()
        );
    });
}

#[test]
fn sqlite_unterminated_quote_and_utf8_no_panic() {
    for sql in [
        "SELECT \"",
        "SELECT \"é",
        "SELECT `",
        "SELECT `é",
        "SELECT '",
        "SELECT 'é",
        "SELECT * FROM \"é",
        "SELECT * FROM `é",
        "SELECT \"sqlite_schema",
        "SELECT `sqlite_schema",
    ] {
        let _ = translate_sqlite(sql);
        let _ = split_sqlite_statements(sql);
    }
}

#[test]
fn sqlite_translator_recursion_limits_prevent_stack_overflow() {
    run_on_small_stack("sqlite-recursion", || {
        let explain_deep = format!("{}SELECT 1", "EXPLAIN ".repeat(2_000));
        assert_resource_limit(translate_sqlite(&explain_deep), "deep EXPLAIN");

        let trigger_deep = format!(
            "{}SELECT 1;{}",
            "CREATE TRIGGER t AFTER INSERT ON x BEGIN ".repeat(500),
            " END".repeat(500)
        );
        assert_resource_limit(translate_sqlite(&trigger_deep), "deep CREATE TRIGGER");

        let gc_deep = format!(
            "SELECT {}x{}",
            "GROUP_CONCAT(".repeat(1_000),
            ")".repeat(1_000)
        );
        assert_resource_limit(translate_sqlite(&gc_deep), "deep GROUP_CONCAT");

        let subq_deep = format!("{}1{}", "SELECT (".repeat(1_000), ")".repeat(1_000));
        let _ = translate_sqlite(&subq_deep);
        let subq_select_deep = format!("{}1{}", "SELECT (SELECT ".repeat(500), ")".repeat(500));
        assert_resource_limit(translate_sqlite(&subq_select_deep), "deep scalar subquery");

        let union_deep = format!(
            "SELECT 1{} UNION SELECT 1{}",
            " UNION (SELECT 1".repeat(500),
            ")".repeat(500)
        );
        assert_resource_limit(translate_sqlite(&union_deep), "deep parenthesized UNION");

        let default_deep = format!(
            "CREATE TABLE t (a INT DEFAULT {}1{})",
            "(".repeat(2_000),
            ")".repeat(2_000)
        );
        assert_resource_limit(translate_sqlite(&default_deep), "deep DEFAULT parens");
    });
}

#[test]
fn sqlite_translator_quadratic_paren_scans_stay_linear() {
    run_on_small_stack("sqlite-linear-parens", || {
        let n = 40_000;
        let parens = "(".repeat(n);
        let closes = ")".repeat(n);
        let cases = [
            format!("SELECT {parens}1{closes}"),
            format!("SELECT {parens}1"),
            format!("SELECT {parens}a->'$.b'"),
            format!("SELECT {}1", "GROUP_CONCAT(".repeat(10_000)),
            format!("SELECT * FROM {}", "pragma_table_info(".repeat(10_000)),
            format!("SELECT {}", "bm25(".repeat(10_000)),
        ];
        for (idx, sql) in cases.iter().enumerate() {
            let t0 = Instant::now();
            let _ = translate_sqlite(sql);
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "sqlite case {idx} exhibited superlinear runtime: {:?}",
                t0.elapsed()
            );
        }
    });
}

#[test]
fn sqlite_translator_insert_amplification_capped() {
    // 400 wide column names x 400 rows would expand ~40 MB if uncapped.
    let cols: Vec<String> = (0..400).map(|i| format!("col_{i:0100}")).collect();
    let col_list = cols.join(",");
    let row = format!("({})", vec!["1"; 400].join(","));
    let rows = vec![row; 400].join(",");
    let sql = format!("INSERT INTO t ({col_list}) VALUES {rows}");
    assert_resource_limit(
        translate_sqlite(&sql),
        "sqlite INSERT column x row amplification",
    );
}

#[test]
fn parser_and_sqlite_honor_deadline_and_cancellation() {
    let big_values = (0..40_000)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let hpql = format!("GET t WHERE id IN ({big_values});");
    let sqlite_sql = format!("SELECT id FROM t WHERE id IN ({big_values})");

    // Pre-cancelled token must abort lexing, parsing, and SQLite translation mid-flight
    // (asserted directly inside the closure so `Budget::run` post-check cannot mask a no-op!).
    let cancel = Arc::new(AtomicBool::new(true));
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = tokenize(&hpql);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = parse_statement(&hpql);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = translate_sqlite(&sqlite_sql);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    // Expired deadline must abort inside parse_program with deadline kind.
    let past = Instant::now()
        .checked_sub(Duration::from_millis(5))
        .unwrap_or_else(Instant::now);
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_deadline(past)
        .run(|| {
            let inner = parse_program(&hpql);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("deadline"));
            Ok(())
        });
}

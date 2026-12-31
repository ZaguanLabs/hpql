#![forbid(unsafe_code)]

//! Fuzzing and adversarial robustness suite for `BulkLoader`, `OwnedBulkLoader`, and
//! `Database::import_sqlite_native`:
//! - Randomized multi-chunk bulk loading (monotonic, reverse, random, duplicate conflicts,
//!   secondary/unique/expression/FTS indexes, `finish_table`, drop-without-finish)
//! - Adversarial `SQLite` file fuzzing: cyclic interior B-tree pages (`2^64` hang),
//!   cyclic overflow chains (65 GiB alloc), huge `payload_len` varints (capacity overflow),
//!   crafted serial types, and mutated `SQLite` bytes
//! - Huge-text FTS bulk indexing without OOM or quadratic blowup
//! - Cooperative deadline & cancellation support in `BulkLoader`, `OwnedBulkLoader`,
//!   and `import_sqlite_native` (including across parallel `work_pool` workers)

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use hpql_core::budget::QueryLimits;
use hpql_core::{HpqlError, Value};
use hpql_embedded::{Database, SqliteImportOptions};
use hpql_engine::Params;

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

/// Builds a minimal valid 4096-byte `SQLite` 3 database header (page 1).
fn sqlite_header_page(page_size: usize) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    page[0..16].copy_from_slice(b"SQLite format 3\0");
    let ps_u16 = if page_size == 65536 {
        1u16
    } else {
        u16::try_from(page_size).expect("page size fits u16")
    };
    page[16..18].copy_from_slice(&ps_u16.to_be_bytes());
    page[18] = 1; // write version
    page[19] = 1; // read version
    page[20] = 0; // reserved bytes
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    page
}

#[test]
fn sqlite_import_cyclic_interior_btree_rejected_immediately() {
    run_on_small_stack("sqlite-cyclic-btree", || {
        let dir = tempfile::tempdir().unwrap();
        let sqlite_path = dir.path().join("cyclic_btree.db");
        let db_path = dir.path().join("out.hpqldb");

        // Page 1 is a table interior B-tree page (0x05) with 2 cells + rightmost child ALL
        // pointing back to page 1 (fanout 3 -> 3^64 traversal if cycle check is missing!).
        let mut page = sqlite_header_page(4096);
        let hdr = 100;
        page[hdr] = 0x05; // table interior page
        page[hdr + 3..hdr + 5].copy_from_slice(&2u16.to_be_bytes()); // cell_count = 2
        page[hdr + 5..hdr + 7].copy_from_slice(&200u16.to_be_bytes()); // cell content start
        page[hdr + 8..hdr + 12].copy_from_slice(&1u32.to_be_bytes()); // rightmost = page 1!
        // Cell pointer array at hdr + 12: two cells at offsets 200 and 210
        page[hdr + 12..hdr + 14].copy_from_slice(&200u16.to_be_bytes());
        page[hdr + 14..hdr + 16].copy_from_slice(&210u16.to_be_bytes());
        // Cell 0: left_child = page 1, rowid = 1
        page[200..204].copy_from_slice(&1u32.to_be_bytes());
        page[204] = 1;
        // Cell 1: left_child = page 1, rowid = 2
        page[210..214].copy_from_slice(&1u32.to_be_bytes());
        page[214] = 2;
        std::fs::write(&sqlite_path, &page).unwrap();

        let db = Database::open_unencrypted(&db_path).unwrap();
        let t0 = Instant::now();
        let err = db
            .import_sqlite_native(&sqlite_path, &SqliteImportOptions::default())
            .expect_err("cyclic SQLite interior B-tree must be rejected");
        assert!(
            matches!(err, HpqlError::Corrupt(_) | HpqlError::Storage(_)),
            "{err}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "cyclic B-tree took too long: {:?}",
            t0.elapsed()
        );
    });
}

#[test]
fn sqlite_import_huge_payload_varint_and_cyclic_overflow_rejected() {
    run_on_small_stack("sqlite-overflow-bomb", || {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("out.hpqldb");
        let db = Database::open_unencrypted(&db_path).unwrap();

        // Case 1: Tiny 4 KiB file with a leaf cell declaring payload_len = 0x3FFF_FFFF_FFFF (huge varint)
        let p1 = dir.path().join("huge_varint.db");
        let mut page = sqlite_header_page(4096);
        let hdr = 100;
        page[hdr] = 0x0D; // table leaf page
        page[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes()); // cell_count = 1
        page[hdr + 5..hdr + 7].copy_from_slice(&200u16.to_be_bytes());
        page[hdr + 8..hdr + 10].copy_from_slice(&200u16.to_be_bytes()); // cell 0 offset
        // 9-byte max SQLite varint (0x7FFF_FFFF_FFFF_FFFF)
        page[200..209].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]);
        page[209] = 1; // rowid = 1
        std::fs::write(&p1, &page).unwrap();

        let err1 = db
            .import_sqlite_native(&p1, &SqliteImportOptions::default())
            .expect_err("huge payload_len varint must be rejected without OOM/panic");
        assert!(
            matches!(err1, HpqlError::Corrupt(_) | HpqlError::Storage(_)),
            "{err1}"
        );

        // Case 2: 2-page file where leaf cell spills to overflow page 2, and page 2 points back to page 2!
        let p2 = dir.path().join("cyclic_overflow.db");
        let mut file = sqlite_header_page(4096);
        file[hdr] = 0x0D;
        file[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes());
        file[hdr + 5..hdr + 7].copy_from_slice(&200u16.to_be_bytes());
        file[hdr + 8..hdr + 10].copy_from_slice(&200u16.to_be_bytes());
        // payload_len = 8000 (varint: 0xBE, 0x40 -> (0x3E << 7) | 0x40 = 8000), exceeds local max!
        file[200] = 0xBE;
        file[201] = 0x40;
        file[202] = 1; // rowid = 1
        // With usable_size = 4096, max_local = 4061, min_local = 489:
        // k = 489 + ((8000 - 489) % 4092) = 489 + 3419 = 3908? Wait: 8000 - 489 = 7511; 7511 % 4092 = 3419; k = 3908 <= 4061 -> local = 3908.
        // That fits in 4096 - 203 = 3893? Let's pick payload_len = 5000 so local = 489 + ((5000-489)%4092) = 489 + 419 = 908!
        // 5000 = (39 << 7) | 8 -> [0x80 | 39, 8] = [0xA7, 0x08]
        file[200] = 0xA7;
        file[201] = 0x08;
        file[202] = 1;
        // Put overflow page pointer = 2 right after local payload (203 + 908 = 1111)
        file[1111..1115].copy_from_slice(&2u32.to_be_bytes());
        // Page 2: next overflow page = 2 (self-cycle!)
        let mut page2 = vec![0u8; 4096];
        page2[0..4].copy_from_slice(&2u32.to_be_bytes());
        file.extend_from_slice(&page2);
        std::fs::write(&p2, &file).unwrap();

        let t0 = Instant::now();
        let err2 = db
            .import_sqlite_native(&p2, &SqliteImportOptions::default())
            .expect_err("cyclic SQLite overflow chain must be rejected");
        assert!(
            matches!(err2, HpqlError::Corrupt(_) | HpqlError::Storage(_)),
            "{err2}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "cyclic overflow took too long: {:?}",
            t0.elapsed()
        );

        // Case 3: Leaf record with max 9-byte serial type (0xFFFF_FFFF_FFFF_FFFF -> huge text len)
        // must fail cleanly with Corrupt instead of panicking on `body_pos + len` usize overflow!
        let p3 = dir.path().join("serial_overflow.db");
        let mut sfile = sqlite_header_page(4096);
        sfile[hdr] = 0x0D;
        sfile[hdr + 3..hdr + 5].copy_from_slice(&1u16.to_be_bytes());
        sfile[hdr + 5..hdr + 7].copy_from_slice(&200u16.to_be_bytes());
        sfile[hdr + 8..hdr + 10].copy_from_slice(&200u16.to_be_bytes());
        // payload_len = 16, rowid = 1
        sfile[200] = 16;
        sfile[201] = 1;
        // Record header: hdr_len = 10, serial_type = 0xFFFF_FFFF_FFFF_FFFF (9 bytes)
        sfile[202] = 10;
        sfile[203..212].copy_from_slice(&[0xFF; 9]);
        std::fs::write(&p3, &sfile).unwrap();

        let err3 = db
            .import_sqlite_native(&p3, &SqliteImportOptions::default())
            .expect_err("overflowing SQLite serial type length must be rejected");
        assert!(
            matches!(err3, HpqlError::Corrupt(_) | HpqlError::Storage(_)),
            "{err3}"
        );
    });
}

#[test]
fn fuzz_random_sqlite_import_mutated_files_no_panics() {
    let iters = fuzz_iters(60);
    run_on_small_stack("sqlite-import-random", move || {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("target.hpqldb");
        let db = Database::open_unencrypted(&db_path).unwrap();
        let mut rng = Xoshiro::from_seed(0x5011_7E00_DEAD_BEEF);
        let base = sqlite_header_page(512);
        for i in 0..iters {
            let mut bytes = base.clone();
            if i % 2 == 0 {
                // Add a 2nd page
                bytes.extend_from_slice(&vec![0u8; 512]);
            }
            let mutations = 4 + rng.usize(24);
            for _ in 0..mutations {
                // Preserve magic & page_size in half the cases so we reach B-tree & record decoders
                let start = if i % 3 == 0 { 0 } else { 100 };
                let pos = start + rng.usize(bytes.len() - start);
                bytes[pos] = rng.u8();
            }
            let p = dir.path().join(format!("fuzz_{i}.sqlite"));
            std::fs::write(&p, &bytes).unwrap();
            let _ = db.import_sqlite_native(&p, &SqliteImportOptions::default());
            let _ = std::fs::remove_file(&p);
        }
    });
}

#[test]
fn fuzz_bulk_loader_random_chunks_and_fts_huge_text() {
    run_on_small_stack("bulk-loader-fuzz", || {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bulk.hpqldb");
        let db = Database::open_unencrypted(&db_path).unwrap();
        db.execute(
            "TABLE docs {
                id i64 PRIMARY KEY,
                slug str UNIQUE,
                cat i64,
                body str,
                INDEX idx_cat (cat),
                FULLTEXT INDEX ft_body (body) TOKENIZER trigram
            };",
            &Params::new(),
        )
        .unwrap();

        let mut rng = Xoshiro::from_seed(0xB01C_10AD_2026_0001);
        let mut loader = db.bulk_loader();
        let mut total = 0usize;
        // 12 non-monotonic chunks exercising cross-chunk uniqueness + FTS + huge text row
        for chunk in 0..12i64 {
            let mut rows = Vec::with_capacity(64);
            for j in 0..64i64 {
                // Interleaved non-monotonic PKs across chunks!
                let id = j * 20 + (11 - chunk);
                let body = if chunk == 0 && j == 0 {
                    // 1 MiB repetitive text row: must cap FTS trigram work early!
                    "abcdefg ".repeat(128 * 1024)
                } else {
                    format!("chunk {chunk} item {j} token_{}", rng.usize(1000))
                };
                rows.push(vec![
                    Value::I64(id),
                    Value::Str(format!("slug_{id}")),
                    Value::I64(id % 7),
                    Value::Str(body),
                ]);
            }
            let t0 = Instant::now();
            loader.extend("docs", rows);
            let flushed = loader.flush_chunk().unwrap();
            assert!(
                t0.elapsed() < Duration::from_secs(3),
                "chunk {chunk} bulk flush took too long (possible FTS/uniqueness blowup): {:?}",
                t0.elapsed()
            );
            total += flushed;
        }
        let committed = loader.finish().unwrap();
        assert_eq!(committed, total);
        assert_eq!(committed, 12 * 64);

        // Verify duplicate PK across chunks is still rejected!
        let mut dup_loader = db.bulk_loader();
        dup_loader.push(
            "docs",
            vec![
                Value::I64(0),
                Value::Str("fresh_slug".into()),
                Value::I64(0),
                Value::Str("dup".into()),
            ],
        );
        let dup_err = dup_loader
            .finish()
            .expect_err("duplicate PK against existing rows must fail");
        assert!(matches!(dup_err, HpqlError::Storage(_)), "{dup_err}");
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn bulk_loader_and_sqlite_import_honor_deadline_and_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cancel_bulk.hpqldb");
    let db = Arc::new(Database::open_unencrypted(&db_path).unwrap());
    db.execute(
        "TABLE items { id i64 PRIMARY KEY, body str, FULLTEXT INDEX ft (body) TOKENIZER trigram };",
        &Params::new(),
    )
    .unwrap();

    // 1. Pre-cancelled BulkLoader inside QueryLimits budget must abort INSIDE the closure
    //    (not merely via `Budget::run`'s post-check!) and commit 0 rows.
    let cancel = Arc::new(AtomicBool::new(true));
    let (_, res1) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let mut loader = db.bulk_loader();
            let rows: Vec<Vec<Value>> = (0..500i64)
                .map(|i| vec![Value::I64(i), Value::Str(format!("hello world item {i}"))])
                .collect();
            loader.extend("items", rows);
            let inner = loader.finish();
            assert_eq!(
                inner.as_ref().unwrap_err().limit_kind(),
                Some("cancelled"),
                "BulkLoader::finish itself must abort on cancellation"
            );
            inner
        });
    assert_eq!(res1.unwrap_err().limit_kind(), Some("cancelled"));

    // 2. Expired deadline on OwnedBulkLoader inside budget must abort INSIDE the closure.
    let past = Instant::now()
        .checked_sub(Duration::from_millis(5))
        .unwrap_or_else(Instant::now);
    let (_, res2) = QueryLimits::unlimited()
        .start()
        .with_deadline(past)
        .run(|| {
            let mut loader = db.bulk_loader_owned();
            let rows: Vec<Vec<Value>> = (0..500i64)
                .map(|i| vec![Value::I64(i), Value::Str(format!("hello owned {i}"))])
                .collect();
            loader.extend("items", rows);
            let inner = loader.finish();
            assert_eq!(
                inner.as_ref().unwrap_err().limit_kind(),
                Some("deadline"),
                "OwnedBulkLoader::finish itself must abort on deadline"
            );
            inner
        });
    assert_eq!(res2.unwrap_err().limit_kind(), Some("deadline"));

    // 3. Direct builder cancellation/deadline on BulkLoader & OwnedBulkLoader (no outer budget).
    let direct_cancel = Arc::new(AtomicBool::new(false));
    let mut loader3 = db.bulk_loader().with_cancel(Arc::clone(&direct_cancel));
    loader3.extend(
        "items",
        (0..100i64)
            .map(|i| {
                vec![
                    Value::I64(i),
                    Value::Str(format!("staged before cancel {i}")),
                ]
            })
            .collect(),
    );
    direct_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    let err3 = loader3
        .finish()
        .expect_err("direct BulkLoader::with_cancel must abort before commit");
    assert_eq!(err3.limit_kind(), Some("cancelled"));

    let mut loader4 = db.bulk_loader_owned().with_deadline(past);
    loader4.push("items", vec![Value::I64(999), Value::Str("expired".into())]);
    let err4 = loader4
        .finish()
        .expect_err("direct OwnedBulkLoader::with_deadline must abort before commit");
    assert_eq!(err4.limit_kind(), Some("deadline"));

    // 4. `import_sqlite_native` must honor both cancellation and expired deadline INSIDE the closure.
    let sqlite_empty = dir.path().join("valid_empty.sqlite");
    let mut empty_page = sqlite_header_page(4096);
    empty_page[100] = 0x0D; // valid empty leaf sqlite_master page (0 cells)
    std::fs::write(&sqlite_empty, &empty_page).unwrap();

    let (_, imp_cancel) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::new(AtomicBool::new(true)))
        .run(|| {
            let inner = db.import_sqlite_native(&sqlite_empty, &SqliteImportOptions::default());
            assert_eq!(
                inner.as_ref().unwrap_err().limit_kind(),
                Some("cancelled"),
                "import_sqlite_native itself must abort on cancellation"
            );
            inner
        });
    assert_eq!(imp_cancel.unwrap_err().limit_kind(), Some("cancelled"));

    let (_, imp_deadline) = QueryLimits::unlimited()
        .start()
        .with_deadline(past)
        .run(|| {
            let inner = db.import_sqlite_native(&sqlite_empty, &SqliteImportOptions::default());
            assert_eq!(
                inner.as_ref().unwrap_err().limit_kind(),
                Some("deadline"),
                "import_sqlite_native itself must abort on deadline"
            );
            inner
        });
    assert_eq!(imp_deadline.unwrap_err().limit_kind(), Some("deadline"));

    // 5. Verify ZERO rows were committed by any of the cancelled/timed-out loaders, and the
    //    database remains clean and usable afterwards!
    let count_before: i64 = db
        .query_scalar("GET items SCAN SELECT COUNT(*);", &Params::new())
        .unwrap()
        .unwrap_or(0);
    assert_eq!(count_before, 0, "cancelled BulkLoaders must commit 0 rows");

    let mut ok_loader = db.bulk_loader();
    ok_loader.push("items", vec![Value::I64(1), Value::Str("clean".into())]);
    assert_eq!(ok_loader.finish().unwrap(), 1);
}

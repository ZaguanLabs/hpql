#![forbid(unsafe_code)]

//! Fuzzing and adversarial robustness suite for `hpql-storage`:
//! - `BitpackIntCodec` / `AlpFloatCodec` decompression bombs & mutated byte fuzzing
//! - `PackedStorage::open_unencrypted` fuzzing on mutated/corrupted database files
//! - Crafted LZ4 / shuffle-LZ4 decompression bombs & oversized `manifest_len` in packed files
//! - `work_pool::map_parallel` deadline & cancellation propagation to worker threads
//! - `PackedStorage` scan & compaction cooperative cancellation checks

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use hpql_core::HpqlError;
use hpql_core::budget::{QueryLimits, check_interrupt};
use hpql_storage::{
    AlpFloatCodec, BitpackIntCodec, Durability, PackedStorage, ReadView, RowScan, StorageEngine,
    work_pool,
};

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

#[test]
fn codec_constant_mode_decompression_bombs_rejected() {
    // INT_MODE_CONSTANT (0), count = u32::MAX, value = 42 -> would allocate 32 GiB!
    let mut int_bomb = vec![0u8];
    int_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    int_bomb.extend_from_slice(&42i64.to_le_bytes());
    let err =
        BitpackIntCodec::decode_i64(&int_bomb).expect_err("must reject 32 GiB constant int bomb");
    assert!(
        matches!(err, HpqlError::Corrupt(_) | HpqlError::ResourceLimit(_)),
        "{err}"
    );

    // INT_MODE_FOR (1), count = u32::MAX, min_v = 0, width = 0 -> would allocate 32 GiB!
    let mut for_bomb = vec![1u8];
    for_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    for_bomb.extend_from_slice(&0i64.to_le_bytes());
    for_bomb.push(0u8);
    let err2 =
        BitpackIntCodec::decode_i64(&for_bomb).expect_err("must reject 32 GiB width=0 FOR bomb");
    assert!(
        matches!(err2, HpqlError::Corrupt(_) | HpqlError::ResourceLimit(_)),
        "{err2}"
    );

    // FLOAT_MODE_CONSTANT (0), count = u32::MAX, val = 1.0 -> would allocate 32 GiB / 16 GiB!
    let mut f64_bomb = vec![0u8];
    f64_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    f64_bomb.extend_from_slice(&1.0f64.to_le_bytes());
    let err3 =
        AlpFloatCodec::decode_f64(&f64_bomb).expect_err("must reject 32 GiB constant f64 bomb");
    assert!(
        matches!(err3, HpqlError::Corrupt(_) | HpqlError::ResourceLimit(_)),
        "{err3}"
    );

    let mut f32_bomb = vec![0u8];
    f32_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    f32_bomb.extend_from_slice(&1.0f32.to_le_bytes());
    let err4 =
        AlpFloatCodec::decode_f32(&f32_bomb).expect_err("must reject 16 GiB constant f32 bomb");
    assert!(
        matches!(err4, HpqlError::Corrupt(_) | HpqlError::ResourceLimit(_)),
        "{err4}"
    );
}

#[test]
fn fuzz_random_codecs_no_panics() {
    let iters = fuzz_iters(2_000);
    let mut rng = Xoshiro::from_seed(0xC0DE_C0DE_1234_5678);
    let int_seed = BitpackIntCodec::encode_i64(&[10, 20, 30, 40, 50]);
    let double_seed = AlpFloatCodec::encode_f64(&[1.25, 2.5, 3.75, -0.0, 100.125]);
    let float_seed = AlpFloatCodec::encode_f32(&[0.5, 1.5, -2.25, 3.0]);
    let seeds: [&[u8]; 3] = [&int_seed, &double_seed, &float_seed];
    for i in 0..iters {
        let mut buf = if i % 3 == 0 {
            let len = rng.usize(64);
            (0..len).map(|_| rng.u8()).collect::<Vec<u8>>()
        } else {
            let mut b = seeds[i % seeds.len()].to_vec();
            let ops = 1 + rng.usize(4);
            for _ in 0..ops {
                if !b.is_empty() {
                    let pos = rng.usize(b.len());
                    b[pos] ^= 1u8 << rng.usize(8);
                }
            }
            b
        };
        // Keep count <= 1_000_000 in purely random mutations only after codec cap exists;
        // once fixed, even arbitrary u32::MAX counts must never OOM!
        if buf.len() >= 5 && i % 7 == 0 {
            buf[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        let _ = BitpackIntCodec::decode_i64(&buf);
        let _ = AlpFloatCodec::decode_f64(&buf);
        let _ = AlpFloatCodec::decode_f32(&buf);
    }
}

#[test]
fn fuzz_random_packed_open_corrupted_bytes_no_panics() {
    let iters = fuzz_iters(80);
    let dir = tempfile::tempdir().unwrap();
    let seed_path = dir.path().join("seed.hpqldb");
    {
        let st =
            PackedStorage::open_unencrypted(&seed_path, 4 << 20, Durability::None, true).unwrap();
        for i in 0u32..40 {
            st.put("default:t", &i.to_be_bytes(), &vec![b'x'; 256])
                .unwrap();
        }
        st.compact_in_place().unwrap();
    }
    let valid_bytes = std::fs::read(&seed_path).unwrap();
    let mut rng = Xoshiro::from_seed(0x9AC8_ED57_0011_2233);
    for i in 0..iters {
        let mut mutated = valid_bytes.clone();
        let flips = 1 + rng.usize(6);
        for _ in 0..flips {
            let pos = rng.usize(mutated.len());
            mutated[pos] ^= 1u8 << rng.usize(8);
        }
        if i % 5 == 0 && mutated.len() > 64 {
            let cut = 32 + rng.usize(mutated.len() - 32);
            mutated.truncate(cut);
        }
        let p = dir.path().join(format!("mut_{i}.hpqldb"));
        std::fs::write(&p, &mutated).unwrap();
        if let Ok(st) = PackedStorage::open_unencrypted(&p, 4 << 20, Durability::None, false) {
            let _ = st.walk_rows(
                RowScan {
                    data: "default:t",
                    index: None,
                    reverse: false,
                },
                &mut |_k, _v| Ok(true),
            );
        }
        let _ = std::fs::remove_file(&p);
    }
}

#[test]
fn work_pool_propagates_deadline_and_cancellation() {
    let cancel = Arc::new(AtomicBool::new(true));
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let items: Vec<usize> = (0..16).collect();
            let out: Vec<Result<(), HpqlError>> = work_pool::map_parallel(items, |_x| {
                for _ in 0..300 {
                    check_interrupt()?;
                }
                Ok(())
            });
            // EVERY item (including those executed on background hpql-pool-* workers) must fail!
            assert_eq!(out.len(), 16);
            for r in out {
                assert_eq!(
                    r.unwrap_err().limit_kind(),
                    Some("cancelled"),
                    "every work_pool worker thread must observe caller cancellation"
                );
            }
            Ok(())
        });

    let past = Instant::now()
        .checked_sub(Duration::from_millis(5))
        .unwrap_or_else(Instant::now);
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_deadline(past)
        .run(|| {
            let items: Vec<usize> = (0..16).collect();
            let out: Vec<Result<(), HpqlError>> = work_pool::map_parallel(items, |_x| {
                for _ in 0..300 {
                    check_interrupt()?;
                }
                Ok(())
            });
            assert_eq!(out.len(), 16);
            for r in out {
                assert_eq!(
                    r.unwrap_err().limit_kind(),
                    Some("deadline"),
                    "every work_pool worker thread must observe caller deadline"
                );
            }
            Ok(())
        });
}

#[test]
fn packed_scans_and_compaction_honor_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cancel.hpqldb");
    let st = PackedStorage::open_unencrypted(&path, 4 << 20, Durability::None, true).unwrap();
    // Create two segments with tombstones and live rows.
    for i in 0u32..500 {
        st.put("default:t", &i.to_be_bytes(), b"val").unwrap();
    }
    for i in 0u32..400 {
        st.delete("default:t", &i.to_be_bytes()).unwrap();
    }

    let cancel = Arc::new(AtomicBool::new(true));

    // Assert inner results directly inside Budget::run so post-run check cannot mask a no-op!
    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = st.walk_prefix_raw("default:t", &[], true, &mut |_k, _v| Ok(true));
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = st.count_prefix("default:t", &[]);
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    let (_, _) = QueryLimits::unlimited()
        .start()
        .with_cancel(Arc::clone(&cancel))
        .run(|| {
            let inner = st.compact_in_place();
            assert_eq!(inner.unwrap_err().limit_kind(), Some("cancelled"));
            Ok(())
        });

    // Database remains intact after cancelled compaction.
    let mut live = 0usize;
    st.walk_rows(
        RowScan {
            data: "default:t",
            index: None,
            reverse: false,
        },
        &mut |_k, _v| {
            live += 1;
            Ok(true)
        },
    )
    .unwrap();
    assert_eq!(live, 100);
}

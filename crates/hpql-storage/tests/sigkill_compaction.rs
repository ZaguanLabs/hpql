#![forbid(unsafe_code)]
#![cfg(unix)]

//! Real OS `SIGKILL` mid-compaction crash-recovery test.
//!
//! Spawns a real child process (re-invoking this test binary via `HPQL_SIGKILL_CHILD=1`)
//! that performs durable commits (`Durability::Full`), flushes, `compact_minor()`, and
//! `compact_in_place()`, emitting each acknowledged transaction ID on stdout. The parent
//! sends `SIGKILL` while compaction is actively executing — guaranteeing zero Rust `Drop`
//! handlers run — then reopens the database file and verifies zero lost committed
//! transactions and zero corruption.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hpql_crypto::MasterKey;
use hpql_storage::{BatchOp, Durability, PackedStorage, ReadView, StorageEngine};

const CHILD_ENV: &str = "HPQL_SIGKILL_COMPACT_CHILD";
const PATH_ENV: &str = "HPQL_SIGKILL_COMPACT_PATH";
const KEY_ENV: &str = "HPQL_SIGKILL_COMPACT_ENC";
const TBL: &str = "db:default:tbl:sigkill_items";

fn deterministic_key() -> MasterKey {
    MasterKey::from_bytes([0x5A; 32])
}

fn payload_for(tx_id: u64, row_idx: u64) -> Vec<u8> {
    let mut buf = format!("tx={tx_id:06}:row={row_idx:04}:").into_bytes();
    buf.resize(512, u8::try_from((tx_id + row_idx) % 251).unwrap());
    buf
}

fn run_child_worker() {
    let db_path = PathBuf::from(std::env::var(PATH_ENV).expect("missing db path env"));
    let encrypted = std::env::var(KEY_ENV).as_deref() == Ok("1");
    let key = deterministic_key();

    let store = if encrypted {
        PackedStorage::open_encrypted(&db_path, &key, 1 << 20, Durability::Full, true)
            .expect("child open encrypted")
    } else {
        PackedStorage::open_unencrypted(&db_path, 1 << 20, Durability::Full, true)
            .expect("child open unencrypted")
    };

    let mut stdout = std::io::stdout().lock();

    // Seed several segments so every compaction round does real multi-segment I/O.
    let mut tx_id = 1u64;
    for seg in 0..6u64 {
        let mut pairs = Vec::with_capacity(200);
        for r in 0..200u64 {
            let k = format!("seed:{seg:02}:{r:04}").into_bytes();
            pairs.push((k, payload_for(tx_id, r)));
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        store
            .bulk_put_sorted(vec![(TBL.to_owned(), pairs)])
            .expect("child seed bulk");
        writeln!(stdout, "ACK_SEED {tx_id} {seg}").expect("stdout");
        stdout.flush().expect("flush");
        tx_id += 1;
    }

    // Alternate durable commits + flushes + compactions indefinitely until SIGKILLed.
    for round in 0..200u64 {
        // 3 durable transactions per round (overwrites + inserts + deletes)
        for sub in 0..3u64 {
            let mut ops = Vec::with_capacity(32);
            for r in 0..32u64 {
                let k = format!("tx:{tx_id:06}:{r:04}").into_bytes();
                ops.push(BatchOp::Put {
                    table: TBL.into(),
                    key: k,
                    value: payload_for(tx_id, r),
                });
            }
            let mut tx = store.begin_transaction().expect("begin");
            tx.stage(ops).expect("stage");
            store.commit(tx).expect("commit");
            writeln!(stdout, "ACK_TX {tx_id}").expect("stdout");
            stdout.flush().expect("flush");
            tx_id += 1;
            if sub == 1 {
                store.flush().expect("flush");
            }
        }

        writeln!(stdout, "COMPACT_START {round}").expect("stdout");
        stdout.flush().expect("flush");
        if round % 2 == 0 {
            let _ = store.compact_minor().expect("compact_minor");
        }
        let _ = store.compact_in_place().expect("compact_in_place");
        writeln!(stdout, "COMPACT_DONE {round}").expect("stdout");
        stdout.flush().expect("flush");
    }
}

#[test]
fn sigkill_mid_compaction_child_worker() {
    if std::env::var(CHILD_ENV).as_deref() == Ok("1") {
        run_child_worker();
    }
}

#[allow(clippy::too_many_lines)]
fn verify_sigkill_round(encrypted: bool, rounds: usize) {
    let key = deterministic_key();
    let mode = if encrypted {
        "encrypted"
    } else {
        "unencrypted"
    };

    for iter in 0..rounds {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join(format!("sigkill_{mode}_{iter}.hpqldb"));
        let exe = std::env::current_exe().expect("current_exe");

        let mut child = Command::new(exe)
            .arg("--exact")
            .arg("sigkill_mid_compaction_child_worker")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env(PATH_ENV, &db_path)
            .env(KEY_ENV, if encrypted { "1" } else { "0" })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child");

        let stdout = child.stdout.take().expect("child stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();

        let mut ack_seeds: Vec<(u64, u64)> = Vec::new();
        let mut ack_txs: Vec<u64> = Vec::new();
        let target_compact_round = u64::try_from(iter % 3).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);

        loop {
            assert!(
                Instant::now() < deadline,
                "[{mode} iter={iter}] timed out waiting for child compaction"
            );
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout");
            assert!(
                n > 0,
                "[{mode} iter={iter}] child exited unexpectedly early"
            );
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("ACK_SEED ") {
                let mut parts = rest.split_whitespace();
                let tx_id: u64 = parts.next().unwrap().parse().unwrap();
                let seg: u64 = parts.next().unwrap().parse().unwrap();
                ack_seeds.push((tx_id, seg));
            } else if let Some(rest) = trimmed.strip_prefix("ACK_TX ") {
                let tx_id: u64 = rest.parse().unwrap();
                ack_txs.push(tx_id);
            } else if let Some(rest) = trimmed.strip_prefix("COMPACT_START ") {
                let round: u64 = rest.parse().unwrap();
                if round >= target_compact_round {
                    // Brief staggered delay (0..=4ms deterministic) so SIGKILL hits different
                    // phases inside compact_minor / compact_in_place / rename!
                    if iter > 0 {
                        std::thread::sleep(Duration::from_millis((iter % 5) as u64));
                    }
                    child.kill().expect("SIGKILL child");
                    break;
                }
            }
        }

        // Drain any already-buffered stdout lines written before SIGKILL took effect.
        let status = child.wait().expect("wait child");
        assert!(
            !status.success(),
            "[{mode} iter={iter}] expected child to terminate via SIGKILL"
        );
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("ACK_TX ")
                && let Ok(tx_id) = rest.parse::<u64>()
            {
                ack_txs.push(tx_id);
            }
        }
        assert!(
            !ack_txs.is_empty(),
            "[{mode} iter={iter}] child must have acknowledged transactions before SIGKILL"
        );

        // Reopen the SIGKILLed database and verify 100% of acknowledged transactions!
        let recovered = if encrypted {
            PackedStorage::open_encrypted(&db_path, &key, 1 << 20, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!("[{mode} iter={iter}] recovery FAILED after SIGKILL: {e}")
                })
        } else {
            PackedStorage::open_unencrypted(&db_path, 1 << 20, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!("[{mode} iter={iter}] recovery FAILED after SIGKILL: {e}")
                })
        };

        let all_rows: BTreeMap<Vec<u8>, Vec<u8>> = recovered
            .scan_all(TBL)
            .unwrap_or_else(|e| panic!("[{mode} iter={iter}] scan_all FAILED after SIGKILL: {e}"))
            .into_iter()
            .collect();

        // Every acknowledged seed segment must be 100% present with exact bytes.
        for &(tx_id, seg) in &ack_seeds {
            for r in 0..200u64 {
                let k = format!("seed:{seg:02}:{r:04}").into_bytes();
                assert_eq!(
                    all_rows.get(&k),
                    Some(&payload_for(tx_id, r)),
                    "[{mode} iter={iter}] LOST or CORRUPT seed row seg={seg} r={r} after SIGKILL!"
                );
            }
        }

        // Every acknowledged transaction must be 100% present (all 32 rows intact).
        for &tx_id in &ack_txs {
            for r in 0..32u64 {
                let k = format!("tx:{tx_id:06}:{r:04}").into_bytes();
                assert_eq!(
                    all_rows.get(&k),
                    Some(&payload_for(tx_id, r)),
                    "[{mode} iter={iter}] LOST COMMITTED TRANSACTION tx_id={tx_id} row={r} after mid-compaction SIGKILL!"
                );
            }
        }

        // Any extra in-flight tx (whose ACK hadn't been flushed before SIGKILL) must be atomic:
        // either all 32 rows exist or 0 rows exist!
        let next_possible = ack_txs.iter().copied().max().unwrap_or(0) + 1;
        for probe_tx in next_possible..=next_possible + 2 {
            let count = (0..32u64)
                .filter(|&r| {
                    all_rows.contains_key(&format!("tx:{probe_tx:06}:{r:04}").into_bytes())
                })
                .count();
            assert!(
                count == 0 || count == 32,
                "[{mode} iter={iter}] TORN TRANSACTION tx_id={probe_tx}: found {count}/32 rows after SIGKILL!"
            );
        }

        // Post-recovery writes and compaction must succeed cleanly.
        recovered
            .put(TBL, b"post_sigkill_ok", b"recovered_cleanly")
            .expect("post-sigkill put");
        let _ = recovered.compact_in_place().expect("post-sigkill compact");
        assert_eq!(
            recovered.get(TBL, b"post_sigkill_ok").expect("get post"),
            Some(b"recovered_cleanly".to_vec())
        );
    }
}

#[test]
fn real_sigkill_mid_compaction_unencrypted() {
    verify_sigkill_round(false, 4);
}

#[test]
fn real_sigkill_mid_compaction_encrypted() {
    verify_sigkill_round(true, 4);
}

#![forbid(unsafe_code)]

//! Deterministic adversarial fault-injection harness targeting `PackedStorage`
//! (`HPQLPK1` unencrypted & `HPQLPKE1` encrypted) and `EncryptedFileBackend`/`RedbStorage`
//! (`HPQLENC2`).
//!
//! Fault classes exercised:
//! 1. Simulated short / torn writes across WAL frames, segments, footers, manifests, and superblocks
//! 2. Out-of-order `fsync`s, POSIX-legal pending writeback reordering, and missing `dir.sync_all()`
//! 3. Exhaustive mid-compaction crashes (`compact_minor` & `compact_in_place`) at every I/O step
//! 4. Full-disk `ENOSPC` across WAL preallocation, WAL append, auto-flush, bulk load, and compaction
//! 5. Structural bit-flips in headers, superblocks, manifests, segment footers, zone maps,
//!    data blocks, and every WAL frame header/payload field
//! 6. Deterministic multi-seed chaos workloads with shadow oracle verification

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use hpql_core::HpqlError;
use hpql_crypto::MasterKey;

use crate::fault_sim::{CrashModel, DetRng, FaultFs, FaultRule};
use crate::{
    BatchOp, CompactPolicy, Durability, PackedStorage, ReadView, RedbStorage, RowScan,
    StorageEngine, ZonePredicate,
};

type Oracle = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

const TBL_DATA: &str = "db:default:tbl:items";
const TBL_IDX: &str = "db:default:idx:items_by_tag";

fn encode_zm_row(id: i64, tag: &str) -> Vec<u8> {
    // ROW_CODEC_INDEXED_U16 (0x05), 2 columns: [I64 (0x04), STR (0x06)].
    let mut out = vec![0x05, 2, 0, 0, 0, 0, 0];
    let base = out.len();
    out.push(0x04);
    out.extend_from_slice(&id.to_le_bytes());
    let e0 = u16::try_from(out.len() - base).expect("col 0 end fits u16");
    out.push(0x06);
    out.extend_from_slice(tag.as_bytes());
    let e1 = u16::try_from(out.len() - base).expect("col 1 end fits u16");
    out[3..5].copy_from_slice(&e0.to_le_bytes());
    out[5..7].copy_from_slice(&e1.to_le_bytes());
    out
}

fn oracle_put(oracle: &mut Oracle, table: &str, key: Vec<u8>, val: Vec<u8>) {
    oracle.entry(table.to_owned()).or_default().insert(key, val);
}

fn oracle_del(oracle: &mut Oracle, table: &str, key: &[u8]) {
    if let Some(t) = oracle.get_mut(table) {
        t.remove(key);
    }
}

fn read_all_tables(store: &dyn ReadView, tables: &[&str]) -> Result<Oracle, HpqlError> {
    let mut actual = Oracle::new();
    for &t in tables {
        let rows = store.scan_all(t)?;
        if !rows.is_empty() {
            let map: BTreeMap<Vec<u8>, Vec<u8>> = rows.into_iter().collect();
            actual.insert(t.to_owned(), map);
        }
    }
    Ok(actual)
}

fn assert_oracle_eq(actual: &Oracle, expected: &Oracle, ctx: &str) {
    let mut expected_clean = Oracle::new();
    for (t, m) in expected {
        if !m.is_empty() {
            expected_clean.insert(t.clone(), m.clone());
        }
    }
    assert_eq!(
        actual, &expected_clean,
        "recovered database diverged from oracle ({ctx})"
    );
}

fn assert_oracle_matches_any(actual: &Oracle, candidates: &[Oracle], ctx: &str) {
    for cand in candidates {
        let mut clean = Oracle::new();
        for (t, m) in cand {
            if !m.is_empty() {
                clean.insert(t.clone(), m.clone());
            }
        }
        if actual == &clean {
            return;
        }
    }
    panic!(
        "recovered state matched NONE of {} valid atomic checkpoints ({ctx}): actual tables={:?}",
        candidates.len(),
        actual
            .iter()
            .map(|(t, m)| (t.as_str(), m.len()))
            .collect::<Vec<_>>()
    );
}

fn open_packed_sim(
    fs: &FaultFs,
    path: &Path,
    key: Option<&MasterKey>,
    durability: Durability,
    create: bool,
) -> Result<PackedStorage, HpqlError> {
    match key {
        Some(k) => PackedStorage::open_sim_encrypted(fs, path, k, 256 * 1024, durability, create),
        None => PackedStorage::open_sim_unencrypted(fs, path, 256 * 1024, durability, create),
    }
}

fn open_packed_sim_ro(
    fs: &FaultFs,
    path: &Path,
    key: Option<&MasterKey>,
) -> Result<PackedStorage, HpqlError> {
    match key {
        Some(k) => PackedStorage::open_sim_encrypted_read_only(fs, path, k, 256 * 1024),
        None => PackedStorage::open_sim_unencrypted_read_only(fs, path, 256 * 1024),
    }
}

fn commit_tx(store: &PackedStorage, ops: Vec<BatchOp>) -> Result<(), HpqlError> {
    let mut tx = store.begin_transaction()?;
    tx.stage(ops)?;
    store.commit(tx)
}

fn apply_ops_to_oracle(oracle: &mut Oracle, ops: &[BatchOp]) {
    for op in ops {
        match op {
            BatchOp::Put { table, key, value } => {
                oracle_put(oracle, table, key.clone(), value.clone());
            }
            BatchOp::Delete { table, key } => {
                oracle_del(oracle, table, key);
            }
        }
    }
}

fn make_deterministic_key(seed: u64) -> MasterKey {
    let mut rng = DetRng::new(seed);
    let mut raw = [0u8; 32];
    rng.fill_bytes(&mut raw);
    MasterKey::from_bytes(raw)
}

/// Scans raw WAL frames starting at `wal_start` in a `PackedStorage` image.
/// Returns `(frame_offset, sealed_len, frame_seq, is_v2)` for each frame.
fn locate_wal_frames(raw: &[u8], wal_start: u64, wal_end: u64) -> Vec<(usize, usize, u64, bool)> {
    let mut frames = Vec::new();
    let mut cursor = usize::try_from(wal_start).expect("wal_start fits usize");
    let end = usize::try_from(wal_end)
        .expect("wal_end fits usize")
        .min(raw.len());
    while cursor + 16 <= end {
        let magic = &raw[cursor..cursor + 4];
        let is_v2 = magic == b"HPW2";
        if !is_v2 && magic != b"HPWL" {
            break;
        }
        let sealed_len = u32::from_le_bytes([
            raw[cursor + 4],
            raw[cursor + 5],
            raw[cursor + 6],
            raw[cursor + 7],
        ]) as usize;
        let seq = u64::from_le_bytes(raw[cursor + 8..cursor + 16].try_into().unwrap());
        let next = cursor.saturating_add(16).saturating_add(sealed_len);
        if next > end {
            break;
        }
        frames.push((cursor, sealed_len, seq, is_v2));
        cursor = next;
    }
    frames
}

/// Populates a multi-segment + multi-WAL database containing both `:tbl:` (with zone maps),
/// `:idx:`, overwrites, and tombstones.
fn populate_rich_packed_db(
    fs: &FaultFs,
    path: &Path,
    key: Option<&MasterKey>,
    durability: Durability,
) -> (PackedStorage, Oracle) {
    let store = open_packed_sim(fs, path, key, durability, true).expect("open new db");
    let mut oracle = Oracle::new();

    // Segment 1: bulk load 120 rows across two tables so multiple 8 KiB blocks + zone maps exist.
    let mut tbl_pairs = Vec::new();
    let mut idx_pairs = Vec::new();
    for i in 0..120_i64 {
        let k = format!("row:{i:06}").into_bytes();
        let tag = format!("tag_{:02}_payload_{:032}", i % 10, i);
        let v = encode_zm_row(i, &tag);
        let ik = format!("tag_{:02}:row:{i:06}", i % 10).into_bytes();
        oracle_put(&mut oracle, TBL_DATA, k.clone(), v.clone());
        oracle_put(&mut oracle, TBL_IDX, ik.clone(), k.clone());
        tbl_pairs.push((k.clone(), v));
        idx_pairs.push((ik, k));
    }
    tbl_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    idx_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    store
        .bulk_put_sorted(vec![
            (TBL_DATA.to_owned(), tbl_pairs),
            (TBL_IDX.to_owned(), idx_pairs),
        ])
        .expect("bulk 1");

    // Segment 2: updates + tombstones flushed into a second segment.
    let mut batch2 = Vec::new();
    for i in 0..30_i64 {
        let k = format!("row:{i:06}").into_bytes();
        if i % 3 == 0 {
            batch2.push(BatchOp::Delete {
                table: TBL_DATA.into(),
                key: k,
            });
        } else {
            let v = encode_zm_row(i + 10_000, &format!("updated_v2_{i:04}"));
            batch2.push(BatchOp::Put {
                table: TBL_DATA.into(),
                key: k,
                value: v,
            });
        }
    }
    commit_tx(&store, batch2.clone()).expect("tx seg 2");
    apply_ops_to_oracle(&mut oracle, &batch2);
    store.flush().expect("flush seg 2");

    // Segment 3: another small flushed segment so minor compaction has multiple tiers.
    let mut batch3 = Vec::new();
    for i in 120..150_i64 {
        let k = format!("row:{i:06}").into_bytes();
        let v = encode_zm_row(i, &format!("seg3_tag_{i:04}"));
        batch3.push(BatchOp::Put {
            table: TBL_DATA.into(),
            key: k,
            value: v,
        });
    }
    commit_tx(&store, batch3.clone()).expect("tx seg 3");
    apply_ops_to_oracle(&mut oracle, &batch3);
    store.flush().expect("flush seg 3");

    // Pending WAL frames: 3 HPW2 transactional frames + 2 HPWL direct frames.
    for w in 0..3_i64 {
        let k = format!("wal_tx:{w:04}").into_bytes();
        let v = encode_zm_row(20_000 + w, &format!("wal_v2_{w}"));
        let ops = vec![
            BatchOp::Put {
                table: TBL_DATA.into(),
                key: k.clone(),
                value: v,
            },
            BatchOp::Put {
                table: TBL_IDX.into(),
                key: format!("wal_idx:{w:04}").into_bytes(),
                value: k,
            },
        ];
        commit_tx(&store, ops.clone()).expect("wal tx commit");
        apply_ops_to_oracle(&mut oracle, &ops);
    }
    for w in 0..2_i64 {
        let k = format!("wal_put:{w:04}").into_bytes();
        let v = encode_zm_row(30_000 + w, &format!("wal_v1_{w}"));
        store.put(TBL_DATA, &k, &v).expect("wal put");
        oracle_put(&mut oracle, TBL_DATA, k, v);
    }

    (store, oracle)
}

// ============================================================================
// 1. SIMULATED SHORT WRITES
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn fault_short_writes_wal_flush_and_compaction_plain_and_encrypted() {
    let enc_key = make_deterministic_key(0x5107_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/short_write.hpqldb");

        // Build baseline state and capture its clean durable snapshot.
        let base_fs = FaultFs::new();
        let (base_store, base_oracle) =
            populate_rich_packed_db(&base_fs, path, key_opt, Durability::Full);
        let baseline_crash = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);
        drop(base_store);

        // Probe how many writes a WAL tx + flush + compact_minor + compact_in_place perform.
        let probe_fs = baseline_crash.snapshot_crash(CrashModel::CleanPowerLoss);
        let probe_writes = {
            let s = open_packed_sim(&probe_fs, path, key_opt, Durability::Full, false)
                .expect("probe open");
            let w0 = probe_fs.write_count();
            let ops = vec![BatchOp::Put {
                table: TBL_DATA.into(),
                key: b"short_tx_k".to_vec(),
                value: encode_zm_row(999, "short_tx_val"),
            }];
            commit_tx(&s, ops).expect("probe tx");
            s.flush().expect("probe flush");
            let _ = s.compact_minor().expect("probe minor");
            let _ = s.compact_in_place().expect("probe compact");
            probe_fs.write_count() - w0
        };
        assert!(probe_writes > 5, "{label}: expected multiple writes");

        // Inject deterministic short writes at EVERY write index with varied cut sizes.
        let mut rng = DetRng::new(0xA11C_E001);
        for target_rel in 1..=probe_writes {
            let cut = match target_rel % 5 {
                0 => 0,
                1 => 1,
                2 => 7,
                3 => 17,
                _ => rng.gen_range(2, 64),
            };
            let run_fs = baseline_crash.snapshot_crash(CrashModel::CleanPowerLoss);
            let s =
                open_packed_sim(&run_fs, path, key_opt, Durability::Full, false).expect("run open");
            let start_w = run_fs.write_count();
            run_fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: start_w + target_rel,
                keep_bytes: cut,
                err_kind: io::ErrorKind::WriteZero,
            });

            let tx_ops = vec![BatchOp::Put {
                table: TBL_DATA.into(),
                key: b"short_tx_k".to_vec(),
                value: encode_zm_row(999, "short_tx_val"),
            }];
            let mut after_tx_oracle = base_oracle.clone();
            apply_ops_to_oracle(&mut after_tx_oracle, &tx_ops);

            let tx_res = commit_tx(&s, tx_ops);
            let mut committed_oracle = if tx_res.is_ok() {
                after_tx_oracle.clone()
            } else {
                base_oracle.clone()
            };
            if tx_res.is_ok() {
                let _ = s.flush();
                let _ = s.compact_minor();
                let _ = s.compact_in_place();
            }

            // If the writer claims it is still healthy after a short write, test whether a
            // subsequent acknowledged commit + crash can corrupt recovery or lose data!
            run_fs.clear_rules();
            let mut post_err_oracle = None;
            if s.writer_healthy() && tx_res.is_ok() {
                let follow_ops = vec![BatchOp::Put {
                    table: TBL_DATA.into(),
                    key: b"after_short_err".to_vec(),
                    value: encode_zm_row(1000, "must_survive"),
                }];
                if commit_tx(&s, follow_ops.clone()).is_ok() {
                    let mut o2 = committed_oracle.clone();
                    apply_ops_to_oracle(&mut o2, &follow_ops);
                    post_err_oracle = Some(o2);
                }
            }

            // Crash WITHOUT running Drop (`snapshot_crash` while `s` is still alive!).
            for model in [CrashModel::ProcessSigkill, CrashModel::CleanPowerLoss] {
                let crashed = run_fs.snapshot_crash(model);
                let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                    .unwrap_or_else(|e| {
                        panic!(
                            "[{label}] recovery FAILED after short write #{target_rel} (cut={cut}, model={model:?}): {e}"
                        )
                    });
                let actual =
                    read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan recovered");
                let mut valid = Vec::new();
                if let Some(ref o2) = post_err_oracle {
                    valid.push(o2.clone());
                } else {
                    valid.push(committed_oracle.clone());
                    if tx_res.is_err() {
                        // In-flight tx might have become durable if error happened on post-write op
                        valid.push(after_tx_oracle.clone());
                    }
                }
                assert_oracle_matches_any(
                    &actual,
                    &valid,
                    &format!("{label} short_write=#{target_rel} cut={cut} model={model:?}"),
                );
            }

            // Keep `committed_oracle` used and drop `s` only after crash capture.
            let _ = &mut committed_oracle;
            drop(s);
        }
    }
}

#[test]
fn fault_short_write_during_deferred_manifest_publish_never_loses_followup_commit() {
    let enc_key = make_deterministic_key(0x5107_0002);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/defer_publish.hpqldb");

        // Probe writes inside `publish_deferred_manifest`.
        let probe_fs = FaultFs::new();
        let pub_writes = {
            let s =
                open_packed_sim(&probe_fs, path, key_opt, Durability::Full, true).expect("open");
            s.put(TBL_DATA, b"seed", b"v0").expect("seed put");
            s.flush().expect("seed flush");
            s.set_bulk_defer_manifest(true);
            s.bulk_put_sorted(vec![(
                TBL_DATA.to_owned(),
                vec![(b"bulk1".to_vec(), b"bv1".to_vec())],
            )])
            .expect("bulk1");
            let w0 = probe_fs.write_count();
            s.publish_deferred_manifest().expect("probe publish");
            probe_fs.write_count() - w0
        };
        assert!(
            pub_writes >= 2,
            "{label}: expected manifest + superblock writes"
        );

        for fail_rel in 1..=pub_writes {
            let fs = FaultFs::new();
            let s = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
            s.put(TBL_DATA, b"seed", b"v0").expect("seed put");
            s.flush().expect("seed flush");
            s.set_bulk_defer_manifest(true);
            s.bulk_put_sorted(vec![(
                TBL_DATA.to_owned(),
                vec![(b"bulk1".to_vec(), b"bv1".to_vec())],
            )])
            .expect("bulk1");

            let w0 = fs.write_count();
            fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: w0 + fail_rel,
                keep_bytes: 5,
                err_kind: io::ErrorKind::WriteZero,
            });
            let pub_res = s.publish_deferred_manifest();
            assert!(
                pub_res.is_err(),
                "[{label}] publish should have failed on injected short write #{fail_rel}"
            );
            fs.clear_rules();

            // Critical invariant: after a failed `publish_deferred_manifest()`, either the
            // writer MUST reject further writes (`Err`) OR any acknowledged write MUST survive
            // crash & recovery! Silently acknowledging a write at an unreachable offset is
            // committed-transaction loss!
            let followup = s.put(TBL_DATA, b"after_failed_publish", b"committed_val");
            let crashed = fs.snapshot_crash(CrashModel::ProcessSigkill);
            drop(s);

            let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!(
                        "[{label}] recovery failed after failed deferred publish #{fail_rel}: {e}"
                    )
                });
            assert_eq!(
                recovered.get(TBL_DATA, b"seed").expect("get seed"),
                Some(b"v0".to_vec()),
                "[{label}] lost pre-existing committed key"
            );
            if followup.is_ok() {
                assert_eq!(
                    recovered
                        .get(TBL_DATA, b"after_failed_publish")
                        .expect("get followup"),
                    Some(b"committed_val".to_vec()),
                    "[{label}] SILENT COMMITTED TRANSACTION LOSS: put() returned Ok after failed publish_deferred_manifest (write #{fail_rel}) but vanished on recovery!"
                );
            }
        }
    }
}

#[test]
fn fault_short_writes_encrypted_redb_v2_recovery() {
    let key = make_deterministic_key(0x5107_0003);
    let path = Path::new("/sim/redb_short.hpqldb");

    let base_fs = FaultFs::new();
    let mut base_oracle = Oracle::new();
    {
        let db = RedbStorage::open_encrypted_sim(&base_fs, path, &key, 1 << 20, Durability::Full)
            .expect("open redb");
        for i in 0..20_u32 {
            let k = format!("k:{i:04}").into_bytes();
            let v = format!("val_{i:04}_{}", "x".repeat(128)).into_bytes();
            db.put("items", &k, &v).expect("put");
            oracle_put(&mut base_oracle, "items", k, v);
        }
    }
    let baseline = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);

    // Probe writes for a batch that grows the database across new 4 KiB blocks.
    let probe_fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
    let big_ops: Vec<BatchOp> = (20..60_u32)
        .map(|i| BatchOp::Put {
            table: "items".into(),
            key: format!("k:{i:04}").into_bytes(),
            value: vec![u8::try_from(i % 251).unwrap(); 512],
        })
        .collect();
    let probe_writes = {
        let db = RedbStorage::open_existing_encrypted_sim(
            &probe_fs,
            path,
            &key,
            1 << 20,
            Durability::Full,
        )
        .expect("probe reopen");
        let w0 = probe_fs.write_count();
        db.apply_batch(&big_ops).expect("probe batch");
        probe_fs.write_count() - w0
    };
    assert!(
        probe_writes >= 2,
        "expected multiple encrypted block writes"
    );

    let mut after_oracle = base_oracle.clone();
    apply_ops_to_oracle(&mut after_oracle, &big_ops);

    for rel in 1..=probe_writes {
        let fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
        let db =
            RedbStorage::open_existing_encrypted_sim(&fs, path, &key, 1 << 20, Durability::Full)
                .expect("reopen");
        let w0 = fs.write_count();
        fs.add_rule(FaultRule::ShortWrite {
            on_write_idx: w0 + rel,
            keep_bytes: 37,
            err_kind: io::ErrorKind::WriteZero,
        });
        let res = db.apply_batch(&big_ops);
        for model in [CrashModel::ProcessSigkill, CrashModel::CleanPowerLoss] {
            let crashed = fs.snapshot_crash(model);
            let recovered = RedbStorage::open_existing_encrypted_sim(
                &crashed,
                path,
                &key,
                1 << 20,
                Durability::Full,
            )
            .unwrap_or_else(|e| {
                panic!("[redb v2] recovery FAILED on short write #{rel} ({model:?}): {e}")
            });
            let actual = read_all_tables(&recovered, &["items"]).expect("scan redb");
            let valid = if res.is_ok() {
                vec![after_oracle.clone()]
            } else {
                vec![base_oracle.clone(), after_oracle.clone()]
            };
            assert_oracle_matches_any(
                &actual,
                &valid,
                &format!("redb_v2 short_write=#{rel} model={model:?}"),
            );
        }
        drop(db);
    }
}

// ============================================================================
// 2. OUT-OF-ORDER FSYNCS, WRITEBACK REORDERING & MISSING DIR_SYNC
// ============================================================================

#[test]
fn fault_out_of_order_pending_writes_packed_full_lifecycle() {
    let enc_key = make_deterministic_key(0x000F_5001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let fs = FaultFs::new();
        let path = Path::new("/sim/ooo_packed.hpqldb");
        let mut checkpoints: Vec<Oracle> = vec![Oracle::new()];
        let mut oracle = Oracle::new();

        let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
        store.set_mem_flush_bytes_for_test(4096);
        fs.mark_committed_checkpoint(0);

        fs.enable_crash_capture(
            vec![
                CrashModel::CleanPowerLoss,
                CrashModel::OutOfOrderPending { seed: 0 },
                CrashModel::ReverseOrderPending { keep_last: 1 },
            ],
            true,
            0xC001_0001,
            600,
        );

        // Execute transactions triggering WAL preallocation, WAL appends, auto-flush,
        // bulk load, minor compaction, and in-place compaction.
        for step in 0..10_i64 {
            let mut ops = Vec::new();
            for j in 0..12_i64 {
                let id = step * 100 + j;
                let k = format!("k:{id:06}").into_bytes();
                let v = encode_zm_row(id, &format!("step_{step}_row_{j}_{}", "p".repeat(64)));
                ops.push(BatchOp::Put {
                    table: TBL_DATA.into(),
                    key: k,
                    value: v,
                });
            }
            if step > 0 {
                ops.push(BatchOp::Delete {
                    table: TBL_DATA.into(),
                    key: format!("k:{:06}", (step - 1) * 100).into_bytes(),
                });
            }
            commit_tx(&store, ops.clone()).expect("commit");
            apply_ops_to_oracle(&mut oracle, &ops);
            checkpoints.push(oracle.clone());
            fs.mark_committed_checkpoint(checkpoints.len() as u64 - 1);

            if step == 4 {
                store.flush().expect("flush");
                let _ = store.compact_minor().expect("minor");
            }
            if step == 7 {
                let _ = store.compact_in_place().expect("compact in place");
            }
        }

        let crashes = fs.take_captured_crashes();
        drop(store);
        assert!(
            crashes.len() > 30,
            "[{label}] expected many captured crash points, got {}",
            crashes.len()
        );

        for crash in crashes {
            let cp_idx = usize::try_from(crash.checkpoint_id).unwrap();
            let recovered = open_packed_sim(&crash.fs, path, key_opt, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!(
                        "[{label}] OOO crash recovery FAILED at op={} ({}, model={:?}, cp={cp_idx}): {e}",
                        crash.op_seq, crash.trigger, crash.model
                    )
                });
            let actual = read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan");
            // Recovery must match EITHER the last acknowledged checkpoint OR the next in-flight tx.
            let mut allowed = vec![checkpoints[cp_idx].clone()];
            if cp_idx + 1 < checkpoints.len() {
                allowed.push(checkpoints[cp_idx + 1].clone());
            }
            assert_oracle_matches_any(
                &actual,
                &allowed,
                &format!(
                    "{label} op={} {} model={:?} cp={cp_idx}",
                    crash.op_seq, crash.trigger, crash.model
                ),
            );
        }
    }
}

#[test]
fn fault_relative_path_create_and_compact_dir_sync_power_loss() {
    let enc_key = make_deterministic_key(0x000F_5002);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let fs = FaultFs::new();
        // Relative filename with NO directory prefix (`path.parent()` == `Some("")`)!
        let rel_path = Path::new("relative_durable.hpqldb");

        let store = open_packed_sim(&fs, rel_path, key_opt, Durability::Full, true).expect("open");
        store.put(TBL_DATA, b"k1", b"v1").expect("put k1");

        // 1. Power loss right after creation + Durability::Full commit must NOT lose the file!
        let after_create = fs.snapshot_crash(CrashModel::CleanPowerLoss);
        assert!(
            after_create.file_exists(rel_path),
            "[{label}] DURABILITY BUG: newly created relative-path DB `{}` vanished on power loss because parent dir `.` was not fsynced!",
            rel_path.display()
        );
        let rec1 = open_packed_sim(&after_create, rel_path, key_opt, Durability::Full, false)
            .expect("reopen after create");
        assert_eq!(
            rec1.get(TBL_DATA, b"k1").expect("get k1"),
            Some(b"v1".to_vec())
        );
        drop(rec1);

        // 2. Create multiple segments, compact_in_place(), then commit k2 with Durability::Full!
        store.flush().expect("flush 1");
        store.put(TBL_DATA, b"k2", b"v2").expect("put k2");
        store.flush().expect("flush 2");
        let _ = store.compact_in_place().expect("compact");
        // Commit a brand-new transaction onto the newly renamed inode!
        store
            .put(TBL_DATA, b"k3_post_compact", b"must_not_vanish")
            .expect("put k3");

        // Power loss: if `compact_in_place` did NOT fsync parent dir `.`, the rename reverts
        // to the old inode and `k3_post_compact` (acknowledged under Durability::Full!) is LOST!
        let after_compact = fs.snapshot_crash(CrashModel::CleanPowerLoss);
        drop(store);

        let rec2 = open_packed_sim(&after_compact, rel_path, key_opt, Durability::Full, false)
            .expect("reopen after compact power loss");
        assert_eq!(
            rec2.get(TBL_DATA, b"k3_post_compact").expect("get k3"),
            Some(b"must_not_vanish".to_vec()),
            "[{label}] COMMITTED TRANSACTION LOST: post-compact Durability::Full commit vanished on power loss because relative-path parent dir `.` was not fsynced after rename!"
        );
    }
}

#[test]
fn fault_out_of_order_fsync_barrier_superblock_ahead_of_manifest_and_data() {
    let enc_key = make_deterministic_key(0x000F_5003);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/ooo_barrier.hpqldb");
        let fs = FaultFs::new();
        let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
        store
            .put(TBL_DATA, b"committed_before", b"safe_v1")
            .expect("put 1");
        store.flush().expect("flush 1");
        store
            .put(TBL_DATA, b"committed_wal", b"safe_v2")
            .expect("put 2");

        // During the next flush, defer the pre-superblock `sync_data()` barrier so the NEW
        // superblock slot (Slot B/A) lands on persistent media BEFORE the new segment & manifest!
        let next_sync = fs.sync_count() + 1;
        fs.add_rule(FaultRule::OutOfOrderFsyncBarrier {
            on_sync_idx: next_sync,
        });
        store.flush().expect("flush with reordered barrier");

        // Crash with the reordered barrier (new superblock persisted, new manifest/segment lost).
        let crashed = fs.snapshot_crash(CrashModel::ReorderedFsyncBarrier);
        drop(store);

        let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
            .unwrap_or_else(|e| {
                panic!(
                    "[{label}] CORRUPT RECOVERY on out-of-order fsync barrier (new superblock landed ahead of manifest/segment; failed to fall back to intact alternate superblock slot!): {e}"
                )
            });
        assert_eq!(
            recovered.get(TBL_DATA, b"committed_before").expect("get 1"),
            Some(b"safe_v1".to_vec()),
            "[{label}] lost previously committed segment row"
        );
        assert_eq!(
            recovered.get(TBL_DATA, b"committed_wal").expect("get 2"),
            Some(b"safe_v2".to_vec()),
            "[{label}] lost previously committed WAL row"
        );
    }
}

#[test]
fn fault_out_of_order_writeback_encrypted_redb_v2_file_growth() {
    let key = make_deterministic_key(0x000F_5004);
    let path = Path::new("/sim/ooo_redb.hpqldb");
    let fs = FaultFs::new();
    let db = RedbStorage::open_encrypted_sim(&fs, path, &key, 1 << 20, Durability::Full)
        .expect("open redb");

    let mut checkpoints: Vec<Oracle> = vec![Oracle::new()];
    let mut oracle = Oracle::new();
    fs.mark_committed_checkpoint(0);

    fs.enable_crash_capture_strided(
        vec![
            CrashModel::CleanPowerLoss,
            CrashModel::OutOfOrderPending { seed: 0 },
            CrashModel::ReverseOrderPending { keep_last: 1 },
        ],
        true,
        0xC001_0004,
        64,
        16,
    );

    // Multi-transaction growth forcing `set_len_v2` extensions + `block_0` updates.
    for step in 0..4_u32 {
        let ops: Vec<BatchOp> = (0..16_u32)
            .map(|j| {
                let id = step * 16 + j;
                BatchOp::Put {
                    table: "items".into(),
                    key: format!("rk:{id:05}").into_bytes(),
                    value: vec![u8::try_from((id % 251) + 1).unwrap(); 384],
                }
            })
            .collect();
        db.apply_batch(&ops).expect("redb batch");
        apply_ops_to_oracle(&mut oracle, &ops);
        checkpoints.push(oracle.clone());
        fs.mark_committed_checkpoint(checkpoints.len() as u64 - 1);
    }

    let crashes = fs.take_captured_crashes();
    drop(db);
    assert!(crashes.len() > 20, "expected captured redb crashes");

    for crash in crashes {
        let cp_idx = usize::try_from(crash.checkpoint_id).unwrap();
        let recovered = RedbStorage::open_existing_encrypted_sim(
            &crash.fs,
            path,
            &key,
            1 << 20,
            Durability::Full,
        )
        .unwrap_or_else(|e| {
            panic!(
                "[redb v2] OOO crash recovery BRICKED at op={} ({}, model={:?}, cp={cp_idx}): {e}",
                crash.op_seq, crash.trigger, crash.model
            )
        });
        let actual = read_all_tables(&recovered, &["items"]).expect("scan redb");
        let mut allowed = vec![checkpoints[cp_idx].clone()];
        if cp_idx + 1 < checkpoints.len() {
            allowed.push(checkpoints[cp_idx + 1].clone());
        }
        assert_oracle_matches_any(
            &actual,
            &allowed,
            &format!(
                "redb_v2 op={} {} model={:?} cp={cp_idx}",
                crash.op_seq, crash.trigger, crash.model
            ),
        );
    }
}

#[test]
fn fault_fsync_eio_halts_writer_and_preserves_committed_data() {
    let enc_key = make_deterministic_key(0x000F_5005);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        for flush_before_error in [false, true] {
            let path = Path::new("/sim/fsync_eio.hpqldb");
            let fs = FaultFs::new();
            let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
            store.put(TBL_DATA, b"k1", b"committed_v1").expect("put k1");

            // Fail the sync on the next WAL commit.
            let next_sync = fs.sync_count() + 1;
            fs.add_rule(FaultRule::FailSync {
                on_sync_idx: next_sync,
                flush_before_error,
            });
            let res = store.put(TBL_DATA, b"k2", b"indeterminate_v2");
            assert!(
                matches!(res, Err(HpqlError::CommitOutcomeUnknown(_))),
                "[{label}] expected CommitOutcomeUnknown on WAL sync EIO, got {res:?}"
            );
            assert!(
                !store.writer_healthy(),
                "[{label}] writer must halt after indeterminate sync failure"
            );
            // Live reads on a commit-unknown handle MUST fail closed so clients cannot
            // read stale pre-commit state ("false absent") and duplicate writes before reopen.
            assert!(
                matches!(
                    store.get(TBL_DATA, b"k2"),
                    Err(HpqlError::CommitOutcomeUnknown(_))
                ),
                "[{label}] live read after CommitOutcomeUnknown must fail closed"
            );
            fs.clear_rules();
            assert!(
                store.put(TBL_DATA, b"k3", b"must_reject").is_err(),
                "[{label}] halted writer must reject subsequent writes"
            );

            let crashed = fs.snapshot_crash(CrashModel::CleanPowerLoss);
            drop(store);

            let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                .expect("reopen after sync EIO");
            assert_eq!(
                recovered.get(TBL_DATA, b"k1").expect("get k1"),
                Some(b"committed_v1".to_vec())
            );
            let k2 = recovered.get(TBL_DATA, b"k2").expect("get k2");
            if flush_before_error {
                assert_eq!(k2, Some(b"indeterminate_v2".to_vec()));
            } else {
                assert_eq!(k2, None);
            }
            assert_eq!(recovered.get(TBL_DATA, b"k3").expect("get k3"), None);
        }
    }
}

// ============================================================================
// 3. EXHAUSTIVE MID-COMPACTION CRASHES (compact_minor & compact_in_place)
// ============================================================================

#[test]
fn fault_mid_compaction_exhaustive_crashes_minor_and_in_place_plain_and_encrypted() {
    let enc_key = make_deterministic_key(0xC049_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/compact_crash.hpqldb");
        let fs = FaultFs::new();
        let (store, oracle) = populate_rich_packed_db(&fs, path, key_opt, Durability::Full);
        assert!(store.segment_count() >= 3);

        // Open a concurrent read-only handle before compaction to test refresh_snapshot too.
        let ro_before = open_packed_sim_ro(&fs, path, key_opt).expect("open ro");

        // Capture crashes at EVERY SINGLE I/O op (including mid-write tears!) across
        // BOTH `compact_minor()` AND `compact_in_place()`.
        fs.enable_crash_capture(
            vec![
                CrashModel::ProcessSigkill,
                CrashModel::CleanPowerLoss,
                CrashModel::OutOfOrderPending { seed: 0 },
            ],
            true,
            0xC049_BEEF,
            1000,
        );
        let minor_ran = store.compact_minor().expect("compact_minor");
        assert!(minor_ran, "[{label}] expected compact_minor to run");
        let in_place_ran = store.compact_in_place().expect("compact_in_place");
        assert!(in_place_ran, "[{label}] expected compact_in_place to run");
        let crashes = fs.take_captured_crashes();

        // Also verify concurrent RO reader refreshes across inode swap cleanly.
        assert!(ro_before.refresh_snapshot().expect("ro refresh"));
        assert_oracle_eq(
            &read_all_tables(&ro_before, &[TBL_DATA, TBL_IDX]).expect("ro scan"),
            &oracle,
            &format!("{label} ro after compact"),
        );
        drop(ro_before);
        drop(store);

        assert!(
            crashes.len() > 25,
            "[{label}] expected dense mid-compaction crash points, got {}",
            crashes.len()
        );

        for crash in crashes {
            let recovered = open_packed_sim(&crash.fs, path, key_opt, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!(
                        "[{label}] MID-COMPACTION RECOVERY FAILED at op={} ({}, model={:?}): {e}",
                        crash.op_seq, crash.trigger, crash.model
                    )
                });
            let actual = read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan");
            assert_oracle_eq(
                &actual,
                &oracle,
                &format!(
                    "{label} mid-compact op={} {} model={:?}",
                    crash.op_seq, crash.trigger, crash.model
                ),
            );
            // Verify recovered DB can still accept new commits & compact cleanly!
            recovered
                .put(TBL_DATA, b"post_recovery_probe", b"ok")
                .expect("post-recovery write");
            let _ = recovered.compact_in_place().expect("post-recovery compact");
            assert_eq!(
                recovered
                    .get(TBL_DATA, b"post_recovery_probe")
                    .expect("get probe"),
                Some(b"ok".to_vec())
            );
        }
    }
}

// ============================================================================
// 4. FULL DISK ENOSPC
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn fault_enospc_sweep_and_post_enospc_recovery_plain_and_encrypted() {
    let enc_key = make_deterministic_key(0xE059_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/enospc.hpqldb");

        // Scenario A: ENOSPC during flush / segment write leaves leftover non-zero bytes
        // beyond `wal_end`, followed by disk space freeing and a subsequent torn WAL write!
        {
            let fs = FaultFs::new();
            let store =
                open_packed_sim(&fs, path, key_opt, Durability::Normal, true).expect("open");
            store.set_mem_flush_bytes_for_test(4096);
            let mut oracle = Oracle::new();
            for i in 0..8_i64 {
                let k = format!("k:{i:04}").into_bytes();
                let v = vec![b'A'; 200];
                store.put(TBL_DATA, &k, &v).expect("seed put");
                oracle_put(&mut oracle, TBL_DATA, k, v);
            }

            // Force ENOSPC on the 2nd write of `flush()` (after partial segment bytes were written
            // past `wal_end`), with partial bytes written!
            let w0 = fs.write_count();
            fs.add_rule(FaultRule::EnospcOnWrite {
                on_write_idx: w0 + 2,
                partial_bytes: 512,
            });
            let flush_res = store.flush();
            assert!(flush_res.is_err(), "[{label}] expected ENOSPC during flush");
            fs.clear_rules();

            // Now disk frees slightly; next commit attempts a WAL write and hits a short write
            // (crash mid-WAL-frame). Reopening MUST recover all prior committed rows cleanly and
            // MUST NOT fail with `Corrupt` because of leftover segment garbage past `wal_end`!
            if store.writer_healthy() {
                let w1 = fs.write_count();
                fs.add_rule(FaultRule::ShortWrite {
                    on_write_idx: w1 + 1,
                    keep_bytes: 24,
                    err_kind: io::ErrorKind::WriteZero,
                });
                let _ = store.put(TBL_DATA, b"torn_after_enospc", &[b'Z'; 128]);
            }

            let crashed = fs.snapshot_crash(CrashModel::ProcessSigkill);
            drop(store);

            let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!("[{label}] CORRUPTED RECOVERY after flush ENOSPC + torn WAL write: {e}")
                });
            let actual = read_all_tables(&recovered, &[TBL_DATA]).expect("scan");
            assert_oracle_eq(&actual, &oracle, &format!("{label} post-flush-enospc"));
        }

        // Scenario B: ENOSPC triggered inside `commit()`'s auto-flush (`should_flush`)!
        // If `commit()` returns `Err`, the caller believes the tx failed; OR if the tx WAS
        // already durable, the error must not contradict state or corrupt recovery!
        {
            let fs = FaultFs::new();
            let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
            store.set_mem_flush_bytes_for_test(512);
            let mut oracle = Oracle::new();
            store.put(TBL_DATA, b"base", b"v0").expect("base");
            oracle_put(&mut oracle, TBL_DATA, b"base".to_vec(), b"v0".to_vec());

            // Inject ENOSPC right after the WAL frame write (during the automatic flush inside
            // commit). Find exact write index by probing on a clone.
            let probe = fs.snapshot_crash(CrashModel::CleanPowerLoss);
            let (wal_writes, total_writes) = {
                let ps = open_packed_sim(&probe, path, key_opt, Durability::Full, false)
                    .expect("probe open");
                ps.set_mem_flush_bytes_for_test(512);
                let w0 = probe.write_count();
                let ops = vec![BatchOp::Put {
                    table: TBL_DATA.into(),
                    key: b"trigger_auto_flush".to_vec(),
                    value: vec![b'Q'; 600],
                }];
                commit_tx(&ps, ops).expect("probe commit");
                (1u64, probe.write_count() - w0)
            };
            assert!(total_writes > wal_writes, "expected auto-flush writes");

            let w0 = fs.write_count();
            fs.add_rule(FaultRule::EnospcOnWrite {
                on_write_idx: w0 + total_writes,
                partial_bytes: 16,
            });
            let ops = vec![BatchOp::Put {
                table: TBL_DATA.into(),
                key: b"trigger_auto_flush".to_vec(),
                value: vec![b'Q'; 600],
            }];
            let res = commit_tx(&store, ops.clone());
            // Verify atomic durability agreement: if `commit()` succeeded, row MUST survive;
            // if `commit()` returned `Err` (not `CommitOutcomeUnknown`), row MUST NOT be half-state
            // and DB MUST recover cleanly without corruption!
            let crashed = fs.snapshot_crash(CrashModel::CleanPowerLoss);
            drop(store);

            let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                .unwrap_or_else(|e| {
                    panic!("[{label}] recovery failed after auto-flush ENOSPC: {e}")
                });
            let mut with_ops = oracle.clone();
            apply_ops_to_oracle(&mut with_ops, &ops);
            let actual = read_all_tables(&recovered, &[TBL_DATA]).expect("scan");
            if res.is_ok() {
                assert_oracle_eq(&actual, &with_ops, &format!("{label} auto-flush ok"));
            } else if matches!(res, Err(HpqlError::CommitOutcomeUnknown(_))) {
                assert_oracle_matches_any(
                    &actual,
                    &[oracle, with_ops],
                    &format!("{label} auto-flush unknown"),
                );
            } else {
                // Non-indeterminate Err must NEVER report failure for an already-committed tx!
                assert_oracle_eq(&actual, &oracle, &format!("{label} auto-flush clean err"));
            }
        }

        // Scenario C: ENOSPC quota sweep during `compact_in_place` must NOT corrupt original file
        // AND must clean up `<db>.compact.tmp` so failed compaction does not stay stuck out of space!
        {
            let fs = FaultFs::new();
            let (store, oracle) = populate_rich_packed_db(&fs, path, key_opt, Durability::Full);
            let cur_bytes = fs.total_allocated_bytes();
            // Allow only +8 KiB headroom — enough to start writing `.compact.tmp`, then hit ENOSPC!
            fs.set_disk_quota(Some(cur_bytes + 8192));
            let res = store.compact_in_place();
            assert!(res.is_err(), "[{label}] expected compact_in_place ENOSPC");

            let tmp_path = Path::new("/sim/enospc.hpqldb.compact.tmp");
            assert!(
                !fs.file_exists(tmp_path),
                "[{label}] ENOSPC RESOURCE LEAK: failed compact_in_place left `{}` behind consuming remaining disk space!",
                tmp_path.display()
            );

            // Original file must still be 100% intact across crash + reopen.
            let crashed = fs.snapshot_crash(CrashModel::CleanPowerLoss);
            drop(store);
            let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                .expect("reopen after compact ENOSPC");
            assert_oracle_eq(
                &read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan"),
                &oracle,
                &format!("{label} compact ENOSPC"),
            );
        }

        // Scenario D: Tight byte-quota sweep across WAL commits & bulk loads.
        {
            let base_fs = FaultFs::new();
            let (base_store, base_oracle) =
                populate_rich_packed_db(&base_fs, path, key_opt, Durability::Full);
            let base_bytes = base_fs.total_allocated_bytes();
            let baseline = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);
            drop(base_store);

            for extra in [0u64, 64, 512, 4096, 32_768, 70_000] {
                let fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
                let s = open_packed_sim(&fs, path, key_opt, Durability::Full, false).expect("open");
                fs.set_disk_quota(Some(base_bytes + extra));

                let mut oracle = base_oracle.clone();
                let mut last_inflight: Option<Oracle> = None;
                for i in 0..10_i64 {
                    let ops = vec![BatchOp::Put {
                        table: TBL_DATA.into(),
                        key: format!("quota:{i:04}").into_bytes(),
                        value: vec![b'D'; 512],
                    }];
                    if commit_tx(&s, ops.clone()).is_ok() {
                        apply_ops_to_oracle(&mut oracle, &ops);
                        last_inflight = None;
                    } else {
                        let mut cand = oracle.clone();
                        apply_ops_to_oracle(&mut cand, &ops);
                        last_inflight = Some(cand);
                        break;
                    }
                }
                let crashed = fs.snapshot_crash(CrashModel::CleanPowerLoss);
                drop(s);
                let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                    .unwrap_or_else(|e| {
                        panic!("[{label}] ENOSPC quota (+{extra}B) recovery failed: {e}")
                    });
                let actual = read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan");
                let mut allowed = vec![oracle];
                if let Some(c) = last_inflight {
                    allowed.push(c);
                }
                assert_oracle_matches_any(
                    &actual,
                    &allowed,
                    &format!("{label} enospc_quota=+{extra}"),
                );
            }
        }
    }
}

#[test]
fn fault_enospc_encrypted_redb_v2() {
    let key = make_deterministic_key(0xE059_0002);
    let path = Path::new("/sim/redb_enospc.hpqldb");

    let base_fs = FaultFs::new();
    let mut base_oracle = Oracle::new();
    {
        let db = RedbStorage::open_encrypted_sim(&base_fs, path, &key, 1 << 20, Durability::Full)
            .expect("open redb");
        for i in 0..10_u32 {
            let k = format!("k:{i:03}").into_bytes();
            let v = vec![b'R'; 256];
            db.put("items", &k, &v).expect("put");
            oracle_put(&mut base_oracle, "items", k, v);
        }
    }
    let base_bytes = base_fs.total_allocated_bytes();
    let baseline = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);

    for extra in [0u64, 128, 4136, 10_000, 24_000] {
        let fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
        let db =
            RedbStorage::open_existing_encrypted_sim(&fs, path, &key, 1 << 20, Durability::Full)
                .expect("reopen");
        fs.set_disk_quota(Some(base_bytes + extra));

        let mut oracle = base_oracle.clone();
        let mut inflight = None;
        for i in 10..40_u32 {
            let ops = vec![BatchOp::Put {
                table: "items".into(),
                key: format!("k:{i:03}").into_bytes(),
                value: vec![b'N'; 1024],
            }];
            if db.apply_batch(&ops).is_ok() {
                apply_ops_to_oracle(&mut oracle, &ops);
            } else {
                let mut c = oracle.clone();
                apply_ops_to_oracle(&mut c, &ops);
                inflight = Some(c);
                break;
            }
        }
        let crashed = fs.snapshot_crash(CrashModel::CleanPowerLoss);
        drop(db);

        let recovered = RedbStorage::open_existing_encrypted_sim(
            &crashed,
            path,
            &key,
            1 << 20,
            Durability::Full,
        )
        .unwrap_or_else(|e| panic!("[redb v2] ENOSPC (+{extra}B) recovery failed: {e}"));
        let actual = read_all_tables(&recovered, &["items"]).expect("scan");
        let mut allowed = vec![oracle];
        if let Some(c) = inflight {
            allowed.push(c);
        }
        assert_oracle_matches_any(&actual, &allowed, &format!("redb_v2 enospc +{extra}"));
    }
}

// ============================================================================
// 5. BIT-FLIPS IN HEADERS, SUPERBLOCKS, FOOTERS, MANIFESTS, ZONE MAPS,
//    DATA BLOCKS & WAL FRAMES
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn fault_bitflips_packed_headers_footers_zonemaps_blocks_and_wal_frames() {
    let enc_key = make_deterministic_key(0xB17F_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/bitflip.hpqldb");
        let fs = FaultFs::new();
        let (store, oracle) = populate_rich_packed_db(&fs, path, key_opt, Durability::Full);
        let layout = store.debug_layout_snapshot().expect("layout");
        drop(store);

        let clean_bytes = fs.read_visible_file(path).expect("clean bytes");
        let wal_frames = locate_wal_frames(&clean_bytes, layout.wal_start, layout.wal_end);
        assert!(
            wal_frames.len() >= 5,
            "[{label}] expected >=5 WAL frames (3 HPW2 + 2 HPWL), got {}",
            wal_frames.len()
        );
        assert!(
            !layout.footers.is_empty(),
            "[{label}] expected segment footers"
        );
        assert!(
            !layout.zonemaps.is_empty(),
            "[{label}] expected out-of-line zone maps"
        );
        assert!(
            !layout.data_blocks.is_empty(),
            "[{label}] expected data blocks"
        );

        let try_open_mutated = |mutated: Vec<u8>| -> Result<PackedStorage, HpqlError> {
            let mfs = fs.snapshot_crash(CrashModel::ProcessSigkill);
            mfs.overwrite_file_bytes(path, mutated).expect("overwrite");
            open_packed_sim(&mfs, path, key_opt, Durability::Full, false)
        };

        // --- A. File Header (0..4096): magic, db_id, hdr_crc, feature block, zero padding ---
        for (name, offset) in [
            ("header.magic[0]", 0usize),
            ("header.magic[7]", 7),
            ("header.db_id[0]", 8),
            ("header.db_id[15]", 23),
            ("header.crc[0]", 24),
            ("header.crc[3]", 27),
            ("header.features[0]", 28),
            ("header.features[23]", 51),
            ("header.zero_pad[52]", 52),
            ("header.zero_pad[4095]", 4095),
        ] {
            let mut mutated = clean_bytes.clone();
            mutated[offset] ^= 0x01;
            assert!(
                try_open_mutated(mutated).is_err(),
                "[{label}] bit-flip in {name} (offset {offset}) was NOT rejected!"
            );
        }

        // --- B. Superblocks: both slots corrupted MUST fail closed; inactive slot corrupted
        //        MUST still recover 100% of data! ---
        {
            let mut both_bad = clean_bytes.clone();
            both_bad[4096] ^= 0x01;
            both_bad[8192] ^= 0x01;
            assert!(
                try_open_mutated(both_bad).is_err(),
                "[{label}] corrupting BOTH superblock slots was NOT rejected!"
            );

            let inactive_off = if layout.active_slot == 0 { 8192 } else { 4096 };
            let mut inactive_bad = clean_bytes.clone();
            inactive_bad[inactive_off + 2] ^= 0x80;
            let rec = try_open_mutated(inactive_bad)
                .expect("corrupt inactive superblock must still open via active slot");
            assert_oracle_eq(
                &read_all_tables(&rec, &[TBL_DATA, TBL_IDX]).expect("scan"),
                &oracle,
                &format!("{label} inactive superblock bitflip"),
            );
        }

        // --- C. Active Manifest: bit-flip at start, middle, and end MUST fail closed on open! ---
        {
            let m_off = usize::try_from(layout.manifest_offset).unwrap();
            let m_len = usize::try_from(layout.manifest_len).unwrap();
            for delta in [0, 1, 4, m_len / 2, m_len - 1] {
                let mut mutated = clean_bytes.clone();
                mutated[m_off + delta] ^= 0x04;
                assert!(
                    try_open_mutated(mutated).is_err(),
                    "[{label}] bit-flip in manifest+{delta} (off={}) was NOT rejected!",
                    m_off + delta
                );
            }
        }

        // --- D. Every Segment Footer: bit-flip at start, middle, end MUST fail closed on open! ---
        for (fi, &(f_off_u64, f_len_u64)) in layout.footers.iter().enumerate() {
            let f_off = usize::try_from(f_off_u64).unwrap();
            let f_len = usize::try_from(f_len_u64).unwrap();
            for delta in [0, 1, 5, f_len / 2, f_len - 1] {
                let mut mutated = clean_bytes.clone();
                mutated[f_off + delta] ^= 0x10;
                assert!(
                    try_open_mutated(mutated).is_err(),
                    "[{label}] bit-flip in segment footer #{fi}+{delta} (off={}) was NOT rejected!",
                    f_off + delta
                );
            }
        }

        // --- E. Out-of-line Zone Maps: bit-flip MUST fail closed on pruned scan & compact! ---
        {
            // Compact first so single clean segment exercises pruned scan directly.
            let c_fs = fs.snapshot_crash(CrashModel::ProcessSigkill);
            let cs = open_packed_sim(&c_fs, path, key_opt, Durability::Full, false).expect("open");
            let _ = cs.compact_in_place().expect("compact");
            let c_layout = cs.debug_layout_snapshot().expect("c_layout");
            drop(cs);
            assert!(
                !c_layout.zonemaps.is_empty(),
                "[{label}] expected compacted zonemaps"
            );
            let c_bytes = c_fs.read_visible_file(path).expect("c_bytes");
            let (zm_off_u64, zm_len_u64) = c_layout.zonemaps[0];
            let zm_off = usize::try_from(zm_off_u64).unwrap();
            let zm_len = usize::try_from(zm_len_u64).unwrap();
            for delta in [0, 2, zm_len / 2, zm_len - 1] {
                let mut mutated = c_bytes.clone();
                mutated[zm_off + delta] ^= 0x20;
                let mfs = c_fs.snapshot_crash(CrashModel::ProcessSigkill);
                mfs.overwrite_file_bytes(path, mutated).expect("overwrite");
                let rec = open_packed_sim(&mfs, path, key_opt, Durability::Full, false)
                    .expect("open lazy zm");
                let pred = ZonePredicate::int_eq(0, 50);
                let scan_res = rec.walk_rows_pruned(
                    RowScan {
                        data: TBL_DATA,
                        index: None,
                        reverse: false,
                    },
                    &pred,
                    &mut |_, _| Ok(true),
                );
                assert!(
                    scan_res.is_err(),
                    "[{label}] bit-flip in zone map +{delta} was NOT caught by pruned scan!"
                );
                let compact_res = rec.compact_if_needed(CompactPolicy {
                    force: true,
                    ..CompactPolicy::default()
                });
                assert!(
                    compact_res.is_err(),
                    "[{label}] bit-flip in zone map +{delta} was NOT caught by forced compact_if_needed!"
                );
            }
        }

        // --- F. Data Blocks: bit-flip MUST fail closed on scan / read! ---
        for (bi, &(b_off_u64, b_len_u64)) in layout.data_blocks.iter().take(4).enumerate() {
            let b_off = usize::try_from(b_off_u64).unwrap();
            let b_len = usize::try_from(b_len_u64).unwrap();
            for delta in [0, 2, b_len / 2, b_len - 1] {
                let mut mutated = clean_bytes.clone();
                mutated[b_off + delta] ^= 0x40;
                let rec = try_open_mutated(mutated).expect("open with corrupt lazy block");
                let scan_err = read_all_tables(&rec, &[TBL_DATA, TBL_IDX]);
                assert!(
                    scan_err.is_err(),
                    "[{label}] bit-flip in data block #{bi}+{delta} was NOT caught on scan!"
                );
            }
        }

        // --- G. WAL Frames (Frame 0, Frame 2 [middle], and last Frame):
        //        Test EVERY SINGLE FIELD: magic[0..4], sealed_len[4..8], frame_seq[8..16], payload!
        //        GOLDEN INVARIANT: A bit-flip in any non-final committed WAL frame MUST FAIL
        //        CLOSED (`Err(Corrupt)`), NEVER silently drop & truncate committed transactions!
        //        AND a bit-flip in `frame_seq` MUST NEVER be silently accepted! ---
        for &frame_idx in &[0usize, 2usize] {
            let (f_off, f_len, f_seq, is_v2) = wal_frames[frame_idx];
            let kind = if is_v2 { "HPW2" } else { "HPWL" };

            // 1. Flip bit in WAL magic (bytes 0..4)
            for b in 0..4 {
                let mut mutated = clean_bytes.clone();
                mutated[f_off + b] ^= 0x01;
                let res = try_open_mutated(mutated);
                assert!(
                    res.is_err(),
                    "[{label}] SILENT COMMITTED TRANSACTION LOSS: bit-flip in {kind} frame #{frame_idx} magic[{b}] (seq={f_seq}) opened as Ok instead of failing closed!"
                );
            }

            // 2. Flip bits in WAL sealed_len (bytes 4..8): small bit, mid bit, high bit!
            for (b, mask) in [(4usize, 0x01u8), (5, 0x04), (7, 0x80)] {
                let mut mutated = clean_bytes.clone();
                mutated[f_off + b] ^= mask;
                let res = try_open_mutated(mutated);
                assert!(
                    res.is_err(),
                    "[{label}] SILENT COMMITTED TRANSACTION LOSS: bit-flip in {kind} frame #{frame_idx} sealed_len byte {b} mask 0x{mask:02x} (seq={f_seq}) opened as Ok instead of failing closed!"
                );
            }

            // 3. Flip bits in WAL frame_seq (bytes 8..16):
            //    - Flip bit 0 (decreases odd seq -> <= prev_seq!)
            //    - Flip bit 10 (increases seq -> drops all following frames!)
            //    - Flip bit 63 (sets high bit -> corrupts commit_seq & drops following frames!)
            for (desc, byte_off, mask) in [
                ("seq_low_bit", 8usize, 0x01u8),
                ("seq_mid_bit", 9, 0x04),
                ("seq_high_bit", 15, 0x80),
            ] {
                let mut mutated = clean_bytes.clone();
                mutated[f_off + byte_off] ^= mask;
                let res = try_open_mutated(mutated);
                assert!(
                    res.is_err(),
                    "[{label}] SILENT COMMITTED TRANSACTION LOSS / CORRUPT SEQ: bit-flip in {kind} frame #{frame_idx} {desc} (orig seq={f_seq}) opened as Ok instead of failing closed!"
                );
            }

            // 4. Flip bits in WAL sealed payload (bytes 16..16+f_len)
            for delta in [0, 2, f_len / 2, f_len - 1] {
                let mut mutated = clean_bytes.clone();
                mutated[f_off + 16 + delta] ^= 0x08;
                let res = try_open_mutated(mutated);
                assert!(
                    res.is_err(),
                    "[{label}] SILENT COMMITTED TRANSACTION LOSS: bit-flip in {kind} frame #{frame_idx} payload+{delta} opened as Ok instead of failing closed!"
                );
            }
        }

        // Also test bit-flipping `frame_seq` of the LAST WAL frame (must NEVER silently accept a
        // corrupted `commit_seq`, e.g., `u64::MAX`, which would break future commits!).
        {
            let (last_off, _last_len, last_seq, _) = *wal_frames.last().unwrap();
            let mut mutated = clean_bytes.clone();
            // Flip bit 63 of last frame's seq -> huge bogus seq.
            mutated[last_off + 15] ^= 0x80;
            if let Ok(rec) = try_open_mutated(mutated) {
                // If it recovered by treating the corrupted tail frame as torn, verify the
                // corrupted frame was NOT accepted with a bogus huge commit_seq (test by writing!).
                rec.put(TBL_DATA, b"post_last_seq_flip", b"ok")
                    .expect("subsequent commit must not overflow commit_seq");
                let actual = rec.get(TBL_DATA, b"wal_put:0001").expect("get last");
                assert!(
                    actual.is_none(),
                    "[{label}] LAST WAL frame with corrupted frame_seq (orig={last_seq}) was ACCEPTED instead of rejected!"
                );
            }
        }
    }
}

#[test]
fn fault_bitflips_encrypted_redb_v2_headers_superblocks_and_blocks() {
    let key = make_deterministic_key(0xB17F_0002);
    let path = Path::new("/sim/redb_bitflip.hpqldb");
    let fs = FaultFs::new();
    let mut oracle = Oracle::new();
    {
        let db = RedbStorage::open_encrypted_sim(&fs, path, &key, 1 << 20, Durability::Full)
            .expect("open redb");
        for i in 0..25_u32 {
            let k = format!("k:{i:04}").into_bytes();
            let v = format!("secret_payload_{i:04}_{}", "z".repeat(200)).into_bytes();
            db.put("items", &k, &v).expect("put");
            oracle_put(&mut oracle, "items", k, v);
        }
    }
    let clean = fs.read_visible_file(path).expect("clean bytes");
    assert!(
        clean.len() > 20_480 + 4136,
        "expected encrypted data blocks"
    );

    let try_open_and_scan = |mutated: Vec<u8>| -> Result<Oracle, HpqlError> {
        let mfs = fs.snapshot_crash(CrashModel::ProcessSigkill);
        mfs.overwrite_file_bytes(path, mutated).expect("overwrite");
        let db =
            RedbStorage::open_existing_encrypted_sim(&mfs, path, &key, 1 << 20, Durability::Full)?;
        read_all_tables(&db, &["items"])
    };

    // 1. Header bit-flips (magic, db_id, zero padding) MUST fail closed.
    for (name, off) in [
        ("magic", 0usize),
        ("db_id", 10),
        ("zero_pad_start", 24),
        ("zero_pad_end", 4095),
    ] {
        let mut m = clean.clone();
        m[off] ^= 0x01;
        assert!(
            try_open_and_scan(m).is_err(),
            "[redb v2] header bit-flip ({name} @ {off}) was NOT rejected!"
        );
    }

    // 2. Both superblock slots corrupted MUST fail closed.
    {
        let mut m = clean.clone();
        m[4096 + 10] ^= 0x01;
        m[12_288 + 10] ^= 0x01;
        assert!(
            try_open_and_scan(m).is_err(),
            "[redb v2] corrupting BOTH superblock slots was NOT rejected!"
        );
    }

    // 3. Data block bit-flips across every physical data block MUST NEVER return corrupted data!
    let data_start = 20_480usize;
    let phys_blk = 24 + 4096 + 16;
    let num_blocks = (clean.len() - data_start) / phys_blk;
    assert!(num_blocks >= 1);
    for blk in 0..num_blocks.min(12) {
        let base = data_start + blk * phys_blk;
        for delta in [0, 24, 2000, phys_blk - 1] {
            let mut m = clean.clone();
            m[base + delta] ^= 0x02;
            match try_open_and_scan(m) {
                Err(_) => {} // Fail closed — good!
                Ok(actual) => {
                    // Acceptable ONLY if that physical block was an unreferenced/free redb page;
                    // NEVER acceptable if any committed row was corrupted or lost!
                    assert_oracle_eq(
                        &actual,
                        &oracle,
                        &format!("redb_v2 data block #{blk}+{delta} silent corruption"),
                    );
                }
            }
        }
    }
}

// ============================================================================
// 6. DETERMINISTIC MULTI-SEED CHAOS WORKLOAD WITH SHADOW ORACLE
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn fault_deterministic_chaos_workload_preserves_oracle_across_seeds() {
    let enc_key = make_deterministic_key(0xC4A0_5001);

    for seed in 1..=16_u64 {
        let mut rng = DetRng::new(0xC4A0_5000 ^ seed.wrapping_mul(0x9E37_79B9));
        let key_opt = if seed % 2 == 0 { Some(&enc_key) } else { None };
        let label = if key_opt.is_some() { "enc" } else { "plain" };
        let path = Path::new("/sim/chaos.hpqldb");

        let mut fs = FaultFs::new();
        let mut oracle = Oracle::new();
        let mut store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
        store.set_mem_flush_bytes_for_test(3072);

        for op_idx in 0..35_u32 {
            // Pick a random deterministic database operation.
            let action = rng.gen_usize(10);
            let mut pending_oracle = oracle.clone();
            let mut ops_attempted = false;

            // Optionally inject a transient fault on 25% of steps.
            let inject_fault = rng.gen_bool(1, 4);
            if inject_fault {
                let w = fs.write_count();
                match rng.gen_usize(4) {
                    0 => fs.add_rule(FaultRule::ShortWrite {
                        on_write_idx: w + 1 + rng.gen_usize(3) as u64,
                        keep_bytes: rng.gen_range(0, 48),
                        err_kind: io::ErrorKind::WriteZero,
                    }),
                    1 => fs.add_rule(FaultRule::EnospcOnWrite {
                        on_write_idx: w + 1 + rng.gen_usize(3) as u64,
                        partial_bytes: rng.gen_range(0, 64),
                    }),
                    2 => fs.add_rule(FaultRule::FailSync {
                        on_sync_idx: fs.sync_count() + 1,
                        flush_before_error: rng.gen_bool(1, 2),
                    }),
                    _ => {
                        let cur = fs.total_allocated_bytes();
                        fs.set_disk_quota(Some(cur + rng.gen_range(0, 4096) as u64));
                    }
                }
            }

            let res: Result<(), HpqlError> = match action {
                0..=3 => {
                    // Transactional multi-key put/delete
                    let n = rng.gen_range(1, 6);
                    let mut ops = Vec::with_capacity(n);
                    for _ in 0..n {
                        let k_id = rng.gen_range(0, 40);
                        let key = format!("k:{k_id:03}").into_bytes();
                        if rng.gen_bool(1, 4) {
                            ops.push(BatchOp::Delete {
                                table: TBL_DATA.into(),
                                key,
                            });
                        } else {
                            let val = encode_zm_row(
                                i64::from(op_idx) * 100 + i64::try_from(k_id).unwrap(),
                                &format!("s{seed}_o{op_idx}_{}", "v".repeat(rng.gen_range(8, 96))),
                            );
                            ops.push(BatchOp::Put {
                                table: TBL_DATA.into(),
                                key,
                                value: val,
                            });
                        }
                    }
                    apply_ops_to_oracle(&mut pending_oracle, &ops);
                    ops_attempted = true;
                    commit_tx(&store, ops)
                }
                4..=5 => {
                    // Direct put / delete (HPWL)
                    let k_id = rng.gen_range(0, 40);
                    let key = format!("k:{k_id:03}").into_bytes();
                    ops_attempted = true;
                    if rng.gen_bool(1, 3) {
                        oracle_del(&mut pending_oracle, TBL_DATA, &key);
                        store.delete(TBL_DATA, &key).map(|_| ())
                    } else {
                        let val = encode_zm_row(
                            i64::from(op_idx) * 100 + i64::try_from(k_id).unwrap(),
                            &format!("put_{seed}_{op_idx}"),
                        );
                        oracle_put(&mut pending_oracle, TBL_DATA, key.clone(), val.clone());
                        store.put(TBL_DATA, &key, &val)
                    }
                }
                6 => {
                    // Sorted bulk put
                    let base_k = rng.gen_range(50, 90);
                    let mut pairs = Vec::new();
                    for j in 0..8 {
                        let key = format!("b:{:03}", base_k + j).into_bytes();
                        let val = encode_zm_row(
                            i64::try_from(base_k + j).unwrap(),
                            &format!("bulk_{seed}_{op_idx}_{j}"),
                        );
                        oracle_put(&mut pending_oracle, TBL_DATA, key.clone(), val.clone());
                        pairs.push((key, val));
                    }
                    pairs.sort_by(|a, b| a.0.cmp(&b.0));
                    ops_attempted = true;
                    store.bulk_put_sorted(vec![(TBL_DATA.to_owned(), pairs)])
                }
                7 => store.flush(),
                8 => store.compact_minor().map(|_| ()),
                _ => store.compact_in_place().map(|_| ()),
            };

            fs.clear_rules();
            fs.set_disk_quota(None);

            let allow_new = match &res {
                Ok(()) => {
                    oracle = pending_oracle.clone();
                    false
                }
                Err(_) => ops_attempted,
            };

            // Simulate sudden crash (alternating ProcessSigkill, CleanPowerLoss, OutOfOrderPending)
            // whenever a fault fired OR every 5th step!
            if inject_fault || res.is_err() || op_idx % 5 == 4 {
                let model = match (seed + u64::from(op_idx)) % 3 {
                    0 => CrashModel::ProcessSigkill,
                    1 => CrashModel::CleanPowerLoss,
                    _ => CrashModel::OutOfOrderPending {
                        seed: rng.next_u64(),
                    },
                };
                let crashed_fs = fs.snapshot_crash(model);
                drop(store);

                let recovered = open_packed_sim(&crashed_fs, path, key_opt, Durability::Full, false)
                    .unwrap_or_else(|e| {
                        panic!(
                            "[chaos seed={seed} {label} step={op_idx} model={model:?} res={res:?}] recovery FAILED: {e}"
                        )
                    });
                let actual = read_all_tables(&recovered, &[TBL_DATA, TBL_IDX]).expect("scan");
                if allow_new {
                    assert_oracle_matches_any(
                        &actual,
                        &[oracle.clone(), pending_oracle.clone()],
                        &format!("chaos seed={seed} {label} step={op_idx} model={model:?}"),
                    );
                    oracle = actual;
                } else {
                    assert_oracle_eq(
                        &actual,
                        &oracle,
                        &format!("chaos seed={seed} {label} step={op_idx} model={model:?}"),
                    );
                }

                fs = crashed_fs;
                store = recovered;
                store.set_mem_flush_bytes_for_test(3072);
            }
        }
    }
}

// ============================================================================
// 7. CASCADING RECOVERY CRASHES, READ-ONLY REFRESH & DIRECT BULK / LARGE TX
// ============================================================================

#[test]
fn fault_cascading_crashes_during_and_after_recovery() {
    let enc_key = make_deterministic_key(0xCA5C_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/cascade.hpqldb");
        let fs = FaultFs::new();
        let mut oracle = Oracle::new();

        // Phase 1: Commit 3 transactions, then leave a torn 4th WAL frame + crash.
        {
            let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
            for i in 0..3_i64 {
                let k = format!("c1:{i:04}").into_bytes();
                let v = encode_zm_row(i, "phase1");
                store.put(TBL_DATA, &k, &v).expect("p1 put");
                oracle_put(&mut oracle, TBL_DATA, k, v);
            }
            let w0 = fs.write_count();
            fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: w0 + 1,
                keep_bytes: 19,
                err_kind: io::ErrorKind::WriteZero,
            });
            assert!(
                store
                    .put(TBL_DATA, b"torn1", b"partial_payload_data")
                    .is_err()
            );
            fs.clear_rules();
            let crash1 = fs.snapshot_crash(CrashModel::ProcessSigkill);
            drop(store);

            // Phase 2: Reopen (truncating torn tail + syncing), write Tx 4, hit torn Tx 5,
            // crash under OutOfOrderPending!
            let s2 = open_packed_sim(&crash1, path, key_opt, Durability::Full, false)
                .expect("recover 1");
            assert_oracle_eq(
                &read_all_tables(&s2, &[TBL_DATA]).expect("scan 1"),
                &oracle,
                &format!("{label} after crash 1"),
            );
            let k4 = b"c2:0001".to_vec();
            let v4 = encode_zm_row(100, "phase2_committed");
            s2.put(TBL_DATA, &k4, &v4).expect("p2 put");
            oracle_put(&mut oracle, TBL_DATA, k4, v4);

            let w1 = crash1.write_count();
            crash1.add_rule(FaultRule::ShortWrite {
                on_write_idx: w1 + 1,
                keep_bytes: 11,
                err_kind: io::ErrorKind::WriteZero,
            });
            assert!(s2.put(TBL_DATA, b"torn2", b"second_torn_frame").is_err());
            crash1.clear_rules();
            let crash2 = crash1.snapshot_crash(CrashModel::OutOfOrderPending { seed: 0xCA5C_0002 });
            drop(s2);

            // Phase 3: Reopen #2, flush, compact_in_place, commit Tx 5, crash #3!
            let s3 = open_packed_sim(&crash2, path, key_opt, Durability::Full, false)
                .expect("recover 2");
            assert_oracle_eq(
                &read_all_tables(&s3, &[TBL_DATA]).expect("scan 2"),
                &oracle,
                &format!("{label} after crash 2"),
            );
            s3.flush().expect("flush 3");
            let _ = s3.compact_in_place().expect("compact 3");
            let k5 = b"c3:0001".to_vec();
            let v5 = encode_zm_row(200, "phase3_post_compact");
            s3.put(TBL_DATA, &k5, &v5).expect("p3 put");
            oracle_put(&mut oracle, TBL_DATA, k5, v5);
            let crash3 = crash2.snapshot_crash(CrashModel::CleanPowerLoss);
            drop(s3);

            // Phase 4: Final recovery check.
            let s4 = open_packed_sim(&crash3, path, key_opt, Durability::Full, false)
                .expect("recover 3");
            assert_oracle_eq(
                &read_all_tables(&s4, &[TBL_DATA]).expect("scan 3"),
                &oracle,
                &format!("{label} after crash 3"),
            );
        }
    }
}

#[test]
fn fault_readonly_refresh_under_torn_wal_and_mid_compaction() {
    let enc_key = make_deterministic_key(0x5200_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/ro_fault.hpqldb");
        let fs = FaultFs::new();
        let writer = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open w");
        writer.put(TBL_DATA, b"k1", b"v1").expect("put k1");
        writer.put(TBL_DATA, b"k2", b"v2").expect("put k2");

        let ro = open_packed_sim_ro(&fs, path, key_opt).expect("open ro");
        assert_eq!(
            ro.get(TBL_DATA, b"k1").expect("ro k1"),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            ro.get(TBL_DATA, b"k2").expect("ro k2"),
            Some(b"v2".to_vec())
        );

        // Writer hits a torn short write on k3 at EOF.
        let w0 = fs.write_count();
        fs.add_rule(FaultRule::ShortWrite {
            on_write_idx: w0 + 1,
            keep_bytes: 20,
            err_kind: io::ErrorKind::WriteZero,
        });
        assert!(writer.put(TBL_DATA, b"k3_torn", b"partial_val").is_err());
        fs.clear_rules();

        // Concurrent RO reader refresh must cleanly ignore the torn tail and preserve k1, k2.
        let _ = ro.refresh_snapshot().expect("ro refresh across torn tail");
        assert_eq!(
            ro.get(TBL_DATA, b"k1").expect("ro k1"),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            ro.get(TBL_DATA, b"k2").expect("ro k2"),
            Some(b"v2".to_vec())
        );
        assert_eq!(ro.get(TBL_DATA, b"k3_torn").expect("ro k3"), None);

        // Writer crashes and restarts, commits k4, flushes, and runs compact_in_place (inode swap).
        drop(writer);
        let w2 = open_packed_sim(&fs, path, key_opt, Durability::Full, false).expect("reopen w2");
        w2.put(TBL_DATA, b"k4", b"v4").expect("put k4");
        w2.flush().expect("flush w2");
        w2.put(TBL_DATA, b"k5", b"v5").expect("put k5");
        let _ = w2.compact_in_place().expect("compact w2");
        w2.put(TBL_DATA, b"k6", b"v6").expect("put k6");

        assert!(
            ro.refresh_snapshot().expect("ro refresh across compact"),
            "[{label}] expected ro refresh to detect compacted inode + k6"
        );
        for (k, v) in [
            (b"k1".as_slice(), b"v1".as_slice()),
            (b"k2", b"v2"),
            (b"k4", b"v4"),
            (b"k5", b"v5"),
            (b"k6", b"v6"),
        ] {
            assert_eq!(
                ro.get(TBL_DATA, k).expect("ro get"),
                Some(v.to_vec()),
                "[{label}] ro reader missing key after refresh"
            );
        }
        drop(ro);
        drop(w2);
    }
}

#[test]
fn fault_bulk_direct_flat_and_large_commit_enospc_short_writes() {
    let enc_key = make_deterministic_key(0xF1A7_0001);
    for (label, key_opt) in [("plain", None), ("encrypted", Some(&enc_key))] {
        let path = Path::new("/sim/direct_flat.hpqldb");
        let fs = FaultFs::new();
        let store = open_packed_sim(&fs, path, key_opt, Durability::Full, true).expect("open");
        store.set_mem_flush_bytes_for_test(1024);
        let mut oracle = Oracle::new();

        store.put(TBL_DATA, b"seed", b"v0").expect("seed");
        oracle_put(&mut oracle, TBL_DATA, b"seed".to_vec(), b"v0".to_vec());

        // 1. Test `bulk_put_flat_sorted_ref` hitting ENOSPC mid-segment, followed by a torn WAL
        //    write — verifies `write_segment_direct_flat_locked` rolls back uncommitted tail!
        let mut flat = crate::FlatKvTable::new();
        for i in 0..80_i64 {
            let k = format!("flat:{i:04}").into_bytes();
            let v = encode_zm_row(i, &format!("flat_payload_{i:04}_{}", "x".repeat(48)));
            flat.push(&k, &v).expect("flat push");
        }
        let w0 = fs.write_count();
        fs.add_rule(FaultRule::EnospcOnWrite {
            on_write_idx: w0 + 2,
            partial_bytes: 128,
        });
        assert!(
            store
                .bulk_put_flat_sorted_ref(&[(TBL_DATA, &flat)])
                .is_err(),
            "[{label}] expected ENOSPC during bulk_put_flat_sorted_ref"
        );
        fs.clear_rules();

        // Now test large transactional commit (>= mem_flush_bytes) hitting a short write!
        let mut large_ops = Vec::new();
        for i in 0..20_i64 {
            large_ops.push(BatchOp::Put {
                table: TBL_DATA.into(),
                key: format!("bigtx:{i:04}").into_bytes(),
                value: vec![b'B'; 128],
            });
        }
        if store.writer_healthy() {
            let w1 = fs.write_count();
            fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: w1 + 2,
                keep_bytes: 33,
                err_kind: io::ErrorKind::WriteZero,
            });
            assert!(
                commit_tx(&store, large_ops).is_err(),
                "[{label}] expected short write during large direct-segment commit"
            );
            fs.clear_rules();
        }

        // Follow with a torn small WAL write and crash — recovery MUST succeed cleanly!
        if store.writer_healthy() {
            let w2 = fs.write_count();
            fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: w2 + 1,
                keep_bytes: 18,
                err_kind: io::ErrorKind::WriteZero,
            });
            let _ = store.put(TBL_DATA, b"torn_tail", b"after_failed_flat_and_bigtx");
            fs.clear_rules();
        }

        let crashed = fs.snapshot_crash(CrashModel::ProcessSigkill);
        drop(store);
        let recovered = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
            .unwrap_or_else(|e| {
                panic!(
                    "[{label}] recovery failed after direct_flat/large_tx ENOSPC+short_write: {e}"
                )
            });
        assert_oracle_eq(
            &read_all_tables(&recovered, &[TBL_DATA]).expect("scan"),
            &oracle,
            &format!("{label} direct_flat + large_tx recovery"),
        );
    }
}

/// Exhaustive write-by-write crash sweep of in-place `HPQLFT01` feature upgrades (`Case A`:
/// `ZERO -> INCOMPAT_CATALOG_SEMANTICS | INCOMPAT_AUTH_HEADER` and chained upgrade
/// `+INCOMPAT_CONTIGUOUS64_DIR`) across plain `HPQLPK1`, encrypted `HPQLPKE1`, and `HPQLENC2`!
///
/// At EVERY single write boundary and sync failure under both `CleanPowerLoss` and
/// `ProcessSigkill`, recovery MUST succeed with ZERO data loss and `header_features()` MUST
/// equal either `prev_features` or `next_features`, and subsequent commits MUST succeed.
#[test]
#[allow(clippy::too_many_lines)]
fn fault_header_feature_upgrade_crash_sweep_packed_and_hpqlenc2() {
    use crate::HeaderFeatures;

    let key = MasterKey::generate();
    let path = Path::new("/db/feat_upgrade.hpqldb");

    // --- Part 1: PackedStorage (HPQLPK1 unencrypted & HPQLPKE1 encrypted) ---
    for encrypted in [false, true] {
        let label = if encrypted { "HPQLPKE1" } else { "HPQLPK1" };
        let key_opt = encrypted.then_some(&key);

        let base_fs = FaultFs::new();
        let mut oracle = Oracle::new();
        {
            let store = open_packed_sim(&base_fs, path, key_opt, Durability::Full, true)
                .expect("create");
            for i in 0..8_i64 {
                let k = format!("seed:{i:02}").into_bytes();
                let v = format!("val_{i:02}").into_bytes();
                store.put(TBL_DATA, &k, &v).expect("seed put");
                oracle_put(&mut oracle, TBL_DATA, k, v);
            }
            store.flush().expect("seed flush");
            // Also leave a pending WAL entry before upgrade so `ensure_header_features`
            // exercises memtable flush + 3-step Case A upgrade together!
            store.put(TBL_DATA, b"wal_before", b"durable").expect("wal put");
            oracle_put(&mut oracle, TBL_DATA, b"wal_before".to_vec(), b"durable".to_vec());
        }

        let stages: &[(HeaderFeatures, HeaderFeatures)] = &[
            (
                HeaderFeatures::ZERO,
                HeaderFeatures {
                    compat: 0,
                    ro_compat: 0,
                    incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                        | HeaderFeatures::INCOMPAT_AUTH_HEADER,
                },
            ),
            (
                HeaderFeatures {
                    compat: 0,
                    ro_compat: 0,
                    incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                        | HeaderFeatures::INCOMPAT_AUTH_HEADER,
                },
                HeaderFeatures {
                    compat: 0,
                    ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                    incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                        | HeaderFeatures::INCOMPAT_CONTIGUOUS64_DIR
                        | HeaderFeatures::INCOMPAT_AUTH_HEADER,
                },
            ),
        ];

        let mut stage_base = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);
        for (stage_idx, &(prev_feat, next_feat)) in stages.iter().enumerate() {
            let probe_fs = stage_base.snapshot_crash(CrashModel::CleanPowerLoss);
            let probe_writes = {
                let s = open_packed_sim(&probe_fs, path, key_opt, Durability::Full, false)
                    .expect("probe reopen");
                assert_eq!(s.header_features(), prev_feat);
                let w0 = probe_fs.write_count();
                s.ensure_header_features(next_feat).expect("probe upgrade");
                assert_eq!(s.header_features(), next_feat);
                probe_fs.write_count() - w0
            };
            assert!(
                probe_writes >= 3,
                "[{label} stage {stage_idx}] expected >=3 writes for Case A upgrade, got {probe_writes}"
            );

            for rel in 1..=probe_writes {
                let fs = stage_base.snapshot_crash(CrashModel::CleanPowerLoss);
                let s = open_packed_sim(&fs, path, key_opt, Durability::Full, false)
                    .expect("reopen");
                let w0 = fs.write_count();
                // Fail cleanly BEFORE writing `rel` (0 partial bytes) so we sweep every
                // atomic write boundary (before Step 1, between Step 1 & 2, between Step 2 & 3).
                fs.add_rule(FaultRule::ShortWrite {
                    on_write_idx: w0 + rel,
                    keep_bytes: 0,
                    err_kind: io::ErrorKind::WriteZero,
                });
                let upgrade_res = s.ensure_header_features(next_feat);
                for model in [CrashModel::CleanPowerLoss, CrashModel::ProcessSigkill] {
                    let crashed = fs.snapshot_crash(model);
                    let rec = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                        .unwrap_or_else(|e| {
                            panic!(
                                "[{label} stage {stage_idx}] recovery FAILED at write #{rel} ({model:?}): {e}"
                            )
                        });
                    let got_feat = rec.header_features();
                    assert!(
                        got_feat == prev_feat || got_feat == next_feat,
                        "[{label} stage {stage_idx}] unexpected features {got_feat:?} at write #{rel} ({model:?})"
                    );
                    if upgrade_res.is_ok() {
                        assert_eq!(got_feat, next_feat);
                    }
                    assert_oracle_eq(
                        &read_all_tables(&rec, &[TBL_DATA]).expect("scan"),
                        &oracle,
                        &format!("{label} stage {stage_idx} write #{rel} {model:?}"),
                    );
                    // Post-recovery writes & flush MUST continue working cleanly!
                    rec.put(TBL_DATA, b"post_crash", b"ok").expect("post put");
                    rec.flush().expect("post flush");
                    drop(rec);
                    let recheck = open_packed_sim(&crashed, path, key_opt, Durability::Full, false)
                        .expect("reopen after post-crash write");
                    assert_eq!(
                        recheck.get(TBL_DATA, b"post_crash").expect("get").as_deref(),
                        Some(b"ok".as_slice())
                    );
                }
                drop(s);
            }

            // Advance baseline to completed stage for chained upgrade testing.
            stage_base = probe_fs.snapshot_crash(CrashModel::CleanPowerLoss);
        }
    }

    // --- Part 2: HPQLENC2 (`RedbStorage` / `EncryptedFileBackend`) ---
    {
        let enc_path = Path::new("/db/enc2_feat_upgrade.hpqldb");
        let base_fs = FaultFs::new();
        let mut oracle = Oracle::new();
        {
            let db = RedbStorage::open_encrypted_sim(
                &base_fs,
                enc_path,
                &key,
                1 << 20,
                Durability::Full,
            )
            .expect("create enc2");
            db.put("items", b"k1", b"v1").expect("put k1");
            oracle_put(&mut oracle, "items", b"k1".to_vec(), b"v1".to_vec());
        }
        let baseline = base_fs.snapshot_crash(CrashModel::CleanPowerLoss);
        let next_feat = HeaderFeatures {
            compat: 0,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                | HeaderFeatures::INCOMPAT_AUTH_HEADER,
        };
        let probe_fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
        let probe_writes = {
            let db = RedbStorage::open_existing_encrypted_sim(
                &probe_fs,
                enc_path,
                &key,
                1 << 20,
                Durability::Full,
            )
            .expect("probe enc2");
            let w0 = probe_fs.write_count();
            db.ensure_header_features(next_feat).expect("enc2 upgrade");
            probe_fs.write_count() - w0
        };
        assert!(probe_writes >= 3, "expected >=3 writes for HPQLENC2 Case A upgrade");

        for rel in 1..=probe_writes {
            let fs = baseline.snapshot_crash(CrashModel::CleanPowerLoss);
            let db = RedbStorage::open_existing_encrypted_sim(
                &fs,
                enc_path,
                &key,
                1 << 20,
                Durability::Full,
            )
            .expect("reopen enc2");
            let w0 = fs.write_count();
            fs.add_rule(FaultRule::ShortWrite {
                on_write_idx: w0 + rel,
                keep_bytes: 0,
                err_kind: io::ErrorKind::WriteZero,
            });
            let _ = db.ensure_header_features(next_feat);
            for model in [CrashModel::CleanPowerLoss, CrashModel::ProcessSigkill] {
                let crashed = fs.snapshot_crash(model);
                let rec = RedbStorage::open_existing_encrypted_sim(
                    &crashed,
                    enc_path,
                    &key,
                    1 << 20,
                    Durability::Full,
                )
                .unwrap_or_else(|e| {
                    panic!("[HPQLENC2] recovery FAILED at write #{rel} ({model:?}): {e}")
                });
                let got_feat = rec.header_features();
                assert!(
                    got_feat == HeaderFeatures::ZERO || got_feat == next_feat,
                    "[HPQLENC2] unexpected features {got_feat:?} at write #{rel} ({model:?})"
                );
                assert_oracle_eq(
                    &read_all_tables(&rec, &["items"]).expect("scan enc2"),
                    &oracle,
                    &format!("HPQLENC2 write #{rel} {model:?}"),
                );
            }
            drop(db);
        }
    }
}

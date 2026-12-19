#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

fn run_hpql(args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_hpql"))
        .env_clear()
        .args(args)
        .output()?;
    if !output.status.success() {
        anyhow::bail!(
            "hpql {:?} failed (status {}):\nstdout: {}\nstderr: {}",
            args,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 test path")
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_master_diff_index_merge_and_restore_end_to_end() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let db_key = dir.path().join("db.key");
    let bak_key = dir.path().join("bak.key");
    let merged_key = dir.path().join("merged.key");
    let db = dir.path().join("prod.hpqldb");
    let master = dir.path().join("master.hpqlbak");
    let master_idx = dir.path().join("master.hpqlidx");
    let diff1 = dir.path().join("day1.hpqldiff");
    let diff1_idx = dir.path().join("day1.hpqlidx");
    let diff2 = dir.path().join("day2.hpqldiff");
    let merged = dir.path().join("consolidated.hpqlbak");
    let restored_chain = dir.path().join("restored-chain.hpqldb");
    let restored_merged = dir.path().join("restored-merged-multi");

    run_hpql(&["keygen", s(&db_key)])?;
    run_hpql(&["keygen", s(&bak_key)])?;
    run_hpql(&["keygen", s(&merged_key)])?;

    run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "query",
        "CREATE DATABASE shop; USE shop; TABLE orders { id i64 PRIMARY KEY, item str }; PUT orders { id: 1, item: 'guitar' }, { id: 2, item: 'amp' };",
    ])?;

    // 1. Master + encrypted index.
    let out = run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "backup",
        s(&master),
        "--backup-key-file",
        s(&bak_key),
        "--write-index",
        s(&master_idx),
    ])?;
    assert!(
        out.contains("index "),
        "expected index bytes in output: {out}"
    );

    // 2. Day 1 change -> diff against master index.
    run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "-d",
        "shop",
        "query",
        "UPDATE orders WHERE id = 2 SET item = 'tube-amp'; PUT orders { id: 3, item: 'cable' };",
    ])?;
    let out = run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "backup",
        s(&diff1),
        "--base",
        s(&master_idx),
        "--backup-key-file",
        s(&bak_key),
        "--write-index",
        s(&diff1_idx),
    ])?;
    assert!(
        out.contains("2 upserts, 0 deletes"),
        "unexpected diff1 summary: {out}"
    );

    // 3. Day 2 change -> diff against diff1 index.
    run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "-d",
        "shop",
        "query",
        "DELETE orders WHERE id = 1; PUT orders { id: 4, item: 'pedal' };",
    ])?;
    let out = run_hpql(&[
        "--local",
        s(&db),
        "--key-file",
        s(&db_key),
        "backup",
        s(&diff2),
        "--base",
        s(&diff1_idx),
        "--backup-key-file",
        s(&bak_key),
    ])?;
    assert!(
        out.contains("1 upserts, 1 deletes"),
        "unexpected diff2 summary: {out}"
    );

    // 4. Restore master + diff1 + diff2 into a fresh single-file DB.
    let out = run_hpql(&[
        "--local",
        s(&restored_chain),
        "--key-file",
        s(&db_key),
        "restore",
        s(&master),
        "--apply",
        s(&diff1),
        "--apply",
        s(&diff2),
        "--backup-key-file",
        s(&bak_key),
    ])?;
    assert!(
        out.contains("+ 2 diff(s)"),
        "unexpected restore summary: {out}"
    );
    let q = run_hpql(&[
        "--local",
        s(&restored_chain),
        "--key-file",
        s(&db_key),
        "-d",
        "shop",
        "query",
        "GET orders SCAN ORDER BY id ASC SELECT id, item;",
    ])?;
    assert!(!q.contains("guitar"));
    assert!(q.contains("tube-amp"));
    assert!(q.contains("cable"));
    assert!(q.contains("pedal"));

    // 5. Consolidate master + diff1 + diff2 with `backup-merge` (re-keying to merged_key) and restore --multi-db.
    let out = run_hpql(&[
        "backup-merge",
        s(&master),
        "--apply",
        s(&diff1),
        "--apply",
        s(&diff2),
        "-o",
        s(&merged),
        "--backup-key-file",
        s(&bak_key),
        "--output-key-file",
        s(&merged_key),
    ])?;
    assert!(
        out.contains("Merged 2 diff(s)"),
        "unexpected merge summary: {out}"
    );

    run_hpql(&[
        "--local",
        s(&restored_merged),
        "--key-file",
        s(&db_key),
        "restore",
        s(&merged),
        "--backup-key-file",
        s(&merged_key),
        "--multi-db",
    ])?;
    let q2 = run_hpql(&[
        "--local",
        s(&restored_merged),
        "--key-file",
        s(&db_key),
        "-d",
        "shop",
        "query",
        "GET orders SCAN ORDER BY id ASC SELECT id, item;",
    ])?;
    assert_eq!(q, q2);
    Ok(())
}

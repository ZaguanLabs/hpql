use hpql_core::Value;
use hpql_engine::{Params, QueryResult, Session};
use std::fs;

use super::*;

fn seed_engine(db_path: &Path, key: &MasterKey) -> Result<Engine> {
    let storage = Arc::new(RedbStorage::open_encrypted(db_path, key)?);
    let engine = Engine::open(storage)?;
    let mut s = Session::default();
    let p = Params::new();
    engine.execute_str(&mut s, "CREATE DATABASE app;", &p)?;
    engine.execute_str(&mut s, "USE app;", &p)?;
    engine.execute_str(
        &mut s,
        "CREATE USER 'app'@'localhost' IDENTIFIED BY 'pw';",
        &p,
    )?;
    engine.execute_str(
            &mut s,
            "TABLE notes { id i64 PRIMARY KEY AUTO_INCREMENT, tag str, body str, INDEX idx_tag (tag) };",
            &p,
        )?;
    engine.execute_str(
        &mut s,
        "PUT notes { tag: 'secret', body: 'super-confidential-backup-marker' };",
        &p,
    )?;
    Ok(engine)
}

#[test]
fn encrypted_and_unencrypted_backup_restore_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src_key = MasterKey::generate();
    let backup_key = MasterKey::generate();
    let new_db_key = MasterKey::generate();

    let src_db = dir.path().join("src.hpqldb");
    let engine = seed_engine(&src_db, &src_key)?;

    // 1. Encrypted backup with separate offline backup key
    let enc_bak = dir.path().join("enc.hpqlbak");
    let enc_sum = create_backup(&engine, &enc_bak, Some(&backup_key))?;
    assert!(enc_sum.encrypted);
    assert_eq!(enc_sum.rows, 1);

    // Plaintext must NOT appear in encrypted backup file.
    let marker = b"super-confidential-backup-marker";
    let raw_enc = fs::read(&enc_bak)?;
    assert!(!raw_enc.windows(marker.len()).any(|w| w == marker));

    // Wrong backup key must fail restore.
    let wrong_restore = dir.path().join("wrong.hpqldb");
    assert!(
        restore_backup(
            &wrong_restore,
            &new_db_key,
            &enc_bak,
            Some(&src_key),
            false,
            false,
            None
        )
        .is_err()
    );

    // Restore encrypted backup into a brand-new DB encrypted with `new_db_key`!
    let restored_db = dir.path().join("restored_from_enc.hpqldb");
    let rsum = restore_backup(
        &restored_db,
        &new_db_key,
        &enc_bak,
        Some(&backup_key),
        false,
        false,
        None,
    )?;
    assert!(rsum.was_encrypted);
    assert_eq!(rsum.rows, 1);

    // Verify restored DB has data, secondary index, and users intact!
    let reopened = Engine::open(Arc::new(RedbStorage::open_encrypted(
        &restored_db,
        &new_db_key,
    )?))?;
    let mut s = Session::default();
    s.database = "app".to_owned();
    let QueryResult::Rows { rows, .. } = reopened.execute_str(
        &mut s,
        "GET notes WHERE tag = 'secret' SELECT id, body;",
        &Params::new(),
    )?
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].values[1],
        Value::Str("super-confidential-backup-marker".to_owned())
    );

    // 2. Unencrypted (--no-encrypt) backup + corruption check + restore
    let plain_bak = dir.path().join("plain.hpqlbak");
    let plain_sum = create_backup(&engine, &plain_bak, None)?;
    assert!(!plain_sum.encrypted);

    let restored_plain = dir.path().join("restored_from_plain.hpqldb");
    let psum = restore_backup(
        &restored_plain,
        &new_db_key,
        &plain_bak,
        None,
        false,
        true,
        None,
    )?;
    assert!(!psum.was_encrypted);
    assert_eq!(psum.rows, 1);

    // Tamper 1 byte in unencrypted backup -> checksum must reject!
    let mut corrupted = fs::read(&plain_bak)?;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    fs::write(&plain_bak, corrupted)?;
    let previous = fs::read(&restored_plain)?;
    assert!(
        restore_backup(
            &restored_plain,
            &new_db_key,
            &plain_bak,
            None,
            true,
            true,
            None
        )
        .is_err()
    );
    assert!(fs::read(&restored_plain)? == previous);
    Ok(())
}

#[test]
fn failed_force_preserves_database_and_success_can_rotate_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let new_key = MasterKey::generate();
    let target = dir.path().join("existing");
    let archive = dir.path().join("archive");
    let bad = dir.path().join("bad");
    let engine = seed_engine(&target, &key)?;
    create_backup(&engine, &archive, Some(&key))?;
    let original = fs::read(&archive)?;
    assert_eq!(&original[..8], MAGIC);
    assert!(create_backup(&engine, &archive, Some(&key)).is_err());
    assert_eq!(fs::read(&archive)?, original);
    assert!(create_backup(&engine, &target, Some(&key)).is_err());
    let restore = |path: &Path, backup_key: &MasterKey| {
        restore_backup(&target, &new_key, path, Some(backup_key), true, false, None)
    };
    assert!(restore(&archive, &key).is_err(), "database in use");
    drop(engine);
    let unchanged = fs::read(&target)?;
    assert!(restore(&archive, &new_key).is_err(), "wrong key");
    assert!(fs::read(&target)? == unchanged);
    let mut damaged = original.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let mut oversized = original.clone();
    oversized[27..31].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut trailing = original.clone();
    trailing.push(0);
    for bytes in [
        &original[..6],
        &original[..original.len() - 1],
        &damaged,
        &oversized,
        &trailing,
    ] {
        fs::write(&bad, bytes)?;
        assert!(restore(&bad, &key).is_err());
        assert!(fs::read(&target)? == unchanged);
    }
    assert_eq!(fs::read_dir(dir.path())?.count(), 3);
    assert_eq!(restore(&archive, &key)?.rows, 1);
    assert!(RedbStorage::open_existing(&target, &key).is_err());
    let restored = Engine::open(Arc::new(RedbStorage::open_existing(&target, &new_key)?))?;
    restored.authenticate("app", "pw", "unix")?;
    let mut session = Session::default();
    session.database = "app".to_owned();
    restored.execute_str(
        &mut session,
        "PUT notes { tag: 'next', body: 'ok' };",
        &Params::new(),
    )?;
    let rows = restored.export_table_rows("app", "notes")?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["id"], Value::I64(2));
    Ok(())
}

#[test]
fn encrypted_stream_pins_a_snapshot_and_rejects_reordered_batches() -> Result<()> {
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut session = Session::default();
    engine.execute_str(
        &mut session,
        "TABLE notes { id i64 PRIMARY KEY };",
        &Params::new(),
    )?;
    let rows = (0..2050)
        .map(|id| RowMap::from([("id".into(), Value::I64(id))]))
        .collect();
    engine.bulk_insert_rows("default", "notes", rows)?;
    let snapshot = engine.snapshot()?;
    engine.execute_str(&mut session, "PUT notes {id: 3000};", &Params::new())?;
    engine.execute_str(
        &mut session,
        "TABLE later { id i64 PRIMARY KEY };",
        &Params::new(),
    )?;
    let key = MasterKey::generate();
    let mut bytes = Vec::new();
    assert_eq!(write_stream(&snapshot, &mut bytes, &key)?, (1, 2050));
    let restore = |archive: &[u8]| -> Result<_> {
        let fresh = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        restore_stream(&fresh, &mut &archive[8..], &key, *MAGIC, None)
    };
    assert_eq!(restore(&bytes)?.rows, 2050);
    let next =
        |pos: usize| pos + 4 + u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    let a = next(27);
    let b = next(a);
    let end = next(b);
    bytes[a..end].rotate_left(b - a);
    assert!(restore(&bytes).is_err());
    Ok(())
}

#[test]
fn legacy_encryption_and_explicit_plaintext_are_supported() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let target = dir.path().join("target");
    let backup = dir.path().join("v1");
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    create_backup(&engine, &backup, None)?;
    assert!(restore_backup(&target, &key, &backup, Some(&key), false, false, None).is_err());
    assert!(!target.exists());
    let plain = fs::read(&backup)?;
    let sealed = PageCipher::new(&key).encrypt_page(BACKUP_AAD_ID, &plain[25..])?;
    let mut archive = LEGACY_MAGIC.to_vec();
    archive.push(1);
    archive.extend((sealed.len() as u64).to_le_bytes());
    archive.extend(fnv1a_64(&sealed).to_le_bytes());
    archive.extend(sealed);
    fs::write(&backup, &archive)?;
    assert!(restore_backup(&target, &key, &backup, Some(&key), false, false, None)?.was_encrypted);
    archive[9..17].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(&backup, archive)?;
    let old = fs::read(&target)?;
    assert!(restore_backup(&target, &key, &backup, Some(&key), true, false, None).is_err());
    assert!(fs::read(&target)? == old);
    Ok(())
}

#[test]
fn restores_child_before_parent_and_rebuilds_vector_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let target = dir.path().join("target");
    let archive = dir.path().join("archive");
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut session = Session::default();
    for sql in [
        "TABLE users { id i64 PRIMARY KEY };",
        "TABLE docs { id i64 PRIMARY KEY, author_id i64 REFERENCES users(id), embedding vec<f32, 2>, VECTOR INDEX idx (embedding) USING HNSW METRIC cosine };",
        "PUT users { id: 1 };",
        "PUT docs { id: 2, author_id: 1, embedding: [1.0, 0.0] };",
    ] {
        engine.execute_str(&mut session, sql, &Params::new())?;
    }
    create_backup(&engine, &archive, Some(&key))?;
    let summary = restore_backup(&target, &key, &archive, Some(&key), false, false, None)?;
    assert_eq!((summary.tables, summary.rows), (2, 2));
    let restored = Engine::open(Arc::new(RedbStorage::open_existing(&target, &key)?))?;
    let QueryResult::Rows { rows, .. } = restored.execute_str(
        &mut session,
        "GET docs NEAR(embedding, [1.0, 0.0], LIMIT 1) SELECT id;",
        &Params::new(),
    )?
    else {
        panic!("expected rows")
    };
    assert_eq!(rows[0].values, [Value::I64(2)]);
    Ok(())
}

// Produced by the previous CLI using a synthetic table and a public fixture key.
// Keep the bytes fixed so a change to the encoder cannot mask a broken reader.
#[test]
fn restores_before_column_defaults_were_added() -> Result<()> {
    const V1: &[u8] = &[
        72, 80, 81, 76, 66, 65, 75, 49, 0, 122, 0, 0, 0, 0, 0, 0, 0, 8, 97, 36, 239, 211, 143, 219,
        52, 1, 1, 7, 100, 101, 102, 97, 117, 108, 116, 7, 100, 101, 102, 97, 117, 108, 116, 1, 7,
        114, 101, 99, 111, 114, 100, 115, 7, 114, 101, 99, 111, 114, 100, 115, 3, 2, 105, 100, 2,
        0, 1, 1, 0, 0, 4, 110, 97, 109, 101, 5, 0, 0, 0, 0, 1, 0, 1, 110, 1, 0, 0, 0, 0, 0, 0, 0,
        0, 1, 7, 114, 101, 99, 111, 114, 100, 115, 2, 0, 1, 7, 100, 101, 102, 97, 117, 108, 116, 7,
        114, 101, 99, 111, 114, 100, 115, 1, 3, 2, 105, 100, 3, 2, 1, 110, 2, 20, 4, 110, 97, 109,
        101, 6, 8, 112, 114, 101, 118, 105, 111, 117, 115,
    ];
    const V2: &[u8] = &[
        72, 80, 81, 76, 66, 65, 75, 50, 89, 49, 52, 151, 16, 161, 117, 218, 150, 175, 87, 229, 53,
        37, 30, 9, 133, 231, 218, 94, 0, 0, 0, 60, 56, 83, 223, 177, 11, 120, 159, 219, 221, 167,
        137, 195, 96, 6, 30, 249, 117, 190, 246, 3, 70, 35, 159, 229, 86, 230, 166, 75, 58, 204,
        87, 151, 182, 104, 251, 120, 106, 33, 49, 187, 35, 114, 109, 164, 37, 121, 177, 79, 93, 62,
        37, 197, 143, 105, 46, 23, 127, 215, 134, 18, 101, 187, 43, 249, 202, 120, 240, 202, 215,
        148, 189, 70, 86, 51, 65, 2, 20, 90, 249, 70, 241, 160, 73, 181, 23, 64, 159, 122, 196, 92,
        6, 223, 38, 41, 0, 0, 0, 145, 195, 90, 179, 201, 177, 73, 202, 56, 165, 61, 89, 244, 84,
        41, 37, 182, 102, 225, 45, 100, 135, 184, 185, 251, 7, 181, 60, 129, 179, 254, 149, 162,
        167, 240, 254, 123, 0, 222, 80, 125, 16, 0, 0, 0, 90, 243, 83, 57, 177, 59, 206, 14, 22,
        174, 159, 216, 119, 106, 19, 96, 18, 0, 0, 0, 46, 11, 96, 117, 192, 117, 118, 85, 117, 117,
        252, 132, 139, 138, 5, 95, 90, 192,
    ];
    let key = MasterKey::read_from(&[42u8; 32][..])?;
    for bytes in [V1, V2] {
        let dir = tempfile::tempdir()?;
        let backup = dir.path().join("input");
        let target = dir.path().join("target");
        fs::write(&backup, bytes)?;
        let result = restore_backup(&target, &key, &backup, Some(&key), false, true, None)?;
        assert_eq!(result.rows, 1);
        let db = Engine::open(Arc::new(RedbStorage::open_existing(&target, &key)?))?;
        let mut session = Session::default();
        let QueryResult::Rows { rows, .. } = db.execute_str(
            &mut session,
            "GET records WHERE name='previous' SELECT id,n;",
            &Params::new(),
        )?
        else {
            panic!("expected a row")
        };
        assert_eq!(rows[0].values, [Value::I64(1), Value::I32(10)]);
        db.execute_str(
            &mut session,
            "PUT records {name:'new', n:11};",
            &Params::new(),
        )?;
    }
    Ok(())
}

fn reference_table(sql: &str) -> Result<DatabaseMeta> {
    let source = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    source.execute_str(&mut Session::default(), sql, &Params::new())?;
    Ok(source.snapshot()?.catalog().databases["default"].clone())
}

#[test]
fn schema_restore_only_reconciles_the_selected_columns() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let source = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut session = Session::default();
    for sql in [
        "CREATE DATABASE other;",
        "TABLE sample {id i64 PRIMARY KEY AUTO_INCREMENT, kind i32, title str?, body str, INDEX by_kind(kind)};",
        "PUT sample {kind:42, title:'x', body:'old'};",
        "CREATE USER 'api'@'localhost' IDENTIFIED BY 'temporary';",
        "GRANT READ ON default.* TO 'api'@'localhost';",
    ] {
        source.execute_str(&mut session, sql, &Params::new())?;
    }
    let reference = reference_table(
        "TABLE sample {id i64 PRIMARY KEY AUTO_INCREMENT, body longtext?, title char(4) DEFAULT 'new', kind u32 DEFAULT 42};",
    )?;
    let backup = dir.path().join("archive");
    let dest = dir.path().join("new");
    create_backup(&source, &backup, Some(&key))?;
    let result = restore_backup(
        &dest,
        &key,
        &backup,
        Some(&key),
        false,
        false,
        Some(&reference),
    )?;
    assert_eq!(
        result.changes,
        Some(schema::Changes {
            defaults: 2,
            types: 3,
            nullability: 2
        })
    );
    let restored = Engine::open(Arc::new(RedbStorage::open_existing(&dest, &key)?))?;
    let before = source.snapshot()?;
    let after = restored.snapshot()?;
    assert_eq!(after.catalog().users, before.catalog().users);
    assert_eq!(
        after.catalog().databases["other"],
        before.catalog().databases["other"]
    );
    let db = &after.catalog().databases["default"];
    let old = &before.catalog().databases["default"];
    assert_eq!(db.sequences, old.sequences);
    assert_eq!(db.tables["sample"].indexes, old.tables["sample"].indexes);
    drop(after);
    restored.execute_str(&mut session, "PUT sample {};", &Params::new())?;
    let QueryResult::Rows { rows, .. } = restored.execute_str(
        &mut session,
        "GET sample WHERE kind = 42 ORDER BY id ASC SELECT id,kind,title,body;",
        &Params::new(),
    )?
    else {
        panic!()
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].values,
        [
            Value::I64(1),
            Value::I64(42),
            Value::Str("x".into()),
            Value::Str("old".into())
        ]
    );
    assert_eq!(
        rows[1].values,
        [
            Value::I64(2),
            Value::I64(42),
            Value::Str("new".into()),
            Value::Null
        ]
    );
    Ok(())
}

#[test]
fn incompatible_reference_or_rows_never_publish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let source = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut s = Session::default();
    source.execute_str(
        &mut s,
        "TABLE sample {id i64 PRIMARY KEY, n i32 DEFAULT 0, label str?};",
        &Params::new(),
    )?;
    source.execute_str(&mut s, "PUT sample {id:1, n:-40000};", &Params::new())?;
    let archive = dir.path().join("archive");
    let dest = dir.path().join("new");
    create_backup(&source, &archive, Some(&key))?;
    for fields in [
        "n i16 DEFAULT 0, label str?",
        "n u32 DEFAULT 0, label str?",
        "n i32 DEFAULT 0, label str DEFAULT 'fallback'",
        "n i32 DEFAULT 1, label str?",
        "n i32, label str?",
        "n str DEFAULT '0', label str?",
        "n i32 DEFAULT 0, wrong str?",
        "n i32 DEFAULT 0 UNIQUE, label str?",
        "n i32 DEFAULT 0",
    ] {
        let reference =
            reference_table(&format!("TABLE sample {{id i64 PRIMARY KEY, {fields}}};"))?;
        assert!(
            restore_backup(
                &dest,
                &key,
                &archive,
                Some(&key),
                false,
                false,
                Some(&reference)
            )
            .is_err(),
            "{fields}"
        );
        assert!(!dest.exists());
    }
    let reference = reference_table("TABLE other {id i64 PRIMARY KEY};")?;
    for (force, plaintext) in [(true, false), (false, true), (false, false)] {
        assert!(
            restore_backup(
                &dest,
                &key,
                &archive,
                Some(&key),
                force,
                plaintext,
                Some(&reference)
            )
            .is_err()
        );
        assert!(!dest.exists());
    }
    Ok(())
}

#[test]
fn migrate_single_file_to_multi_db_backup_restore_and_fault_quarantine() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let legacy = dir.path().join("legacy.hpqldb");
    let multi_dir = dir.path().join("multi-data");

    {
        let engine = Engine::open(Arc::new(RedbStorage::open_encrypted(&legacy, &key)?))?;
        let mut s = Session::default();
        let p = Params::new();
        for sql in [
            "CREATE DATABASE app;",
            "CREATE DATABASE analytics;",
            "CREATE USER 'worker'@'localhost' IDENTIFIED BY 'secret-pw-123';",
            "GRANT READ, WRITE ON app.* TO 'worker'@'localhost';",
            "USE app;",
            "TABLE items { id i64 PRIMARY KEY AUTO_INCREMENT, tag str, INDEX by_tag(tag) };",
            "TABLE item_notes { id i64 PRIMARY KEY AUTO_INCREMENT, item_id i64 REFERENCES items(id) ON DELETE CASCADE, note str, INDEX by_item(item_id) };",
            "PUT items { tag: 'alpha' }, { tag: 'beta' };",
            "PUT item_notes { item_id: 1, note: 'pinned' };",
            "USE analytics;",
            "TABLE events { id i64 PRIMARY KEY, kind str, INDEX by_kind(kind) };",
            "PUT events { id: 10, kind: 'click' };",
        ] {
            engine.execute_str(&mut s, sql, &p)?;
        }
    }

    let summary = migrate_single_to_multi_db(&legacy, &multi_dir, &key)?;
    assert_eq!(summary.databases, 3);
    assert_eq!(summary.tables, 3);
    assert_eq!(summary.rows, 4);
    assert!(legacy.is_file());

    let sys_file = multi_dir.join(hpql_storage::SYSTEM_DB_FILE);
    let app_file = multi_dir
        .join(hpql_storage::DATABASES_DIR)
        .join("app.hpqldb");
    let ana_file = multi_dir
        .join(hpql_storage::DATABASES_DIR)
        .join("analytics.hpqldb");
    assert_eq!(&std::fs::read(&sys_file)?[..8], b"HPQLENC2");
    assert_eq!(&std::fs::read(&app_file)?[..8], b"HPQLENC2");
    assert_eq!(&std::fs::read(&ana_file)?[..8], b"HPQLENC2");
    assert_ne!(
        &std::fs::read(&app_file)?[8..24],
        &std::fs::read(&ana_file)?[8..24]
    );

    // Backup from multi-DB directory and restore into a fresh multi-DB directory.
    let archive = dir.path().join("multi.hpqlbak");
    {
        let multi = Engine::open(Arc::new(MultiDbStorage::open_existing(&multi_dir, &key)?))?;
        let bak = create_backup(&multi, &archive, Some(&key))?;
        assert_eq!(bak.databases, 3);
        assert_eq!(bak.rows, 4);
    }
    let restored_dir = dir.path().join("restored-multi");
    let res = restore_backup_multi_db(&restored_dir, &key, &archive, Some(&key), false, None)?;
    assert_eq!(res.databases, 3);
    assert_eq!(res.rows, 4);

    // Corrupt `analytics.hpqldb` inside `restored_dir`: `app` and `system` MUST stay online!
    let corrupt_ana = restored_dir
        .join(hpql_storage::DATABASES_DIR)
        .join("analytics.hpqldb");
    let mut raw = std::fs::read(&corrupt_ana)?;
    for b in &mut raw[..64] {
        *b ^= 0xFF;
    }
    std::fs::write(&corrupt_ana, &raw)?;

    let reopened = Engine::open(Arc::new(MultiDbStorage::open_existing(
        &restored_dir,
        &key,
    )?))?;
    assert_eq!(reopened.degraded_databases().len(), 1);
    assert_eq!(reopened.degraded_databases()[0].0, "analytics");

    let mut s = Session::default();
    let p = Params::new();
    reopened.execute_str(&mut s, "USE app;", &p)?;
    reopened.execute_str(&mut s, "PUT items { tag: 'gamma' };", &p)?;
    let QueryResult::Rows { rows, .. } =
        reopened.execute_str(&mut s, "GET items WHERE tag = 'gamma' SELECT id;", &p)?
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].values, vec![Value::I64(3)]);

    // Queries against the quarantined DB fail cleanly, and DROP DATABASE cleans it up.
    reopened.execute_str(&mut s, "USE analytics;", &p)?;
    assert!(
        reopened
            .execute_str(&mut s, "GET events WHERE kind = 'click' SELECT id;", &p)
            .is_err()
    );
    reopened.execute_str(&mut s, "USE default;", &p)?;
    reopened.execute_str(&mut s, "DROP DATABASE analytics;", &p)?;
    assert!(!corrupt_ana.exists());
    assert!(reopened.degraded_databases().is_empty());
    Ok(())
}

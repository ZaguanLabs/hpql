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
    let mut header_tampered = original.clone();
    header_tampered[8] ^= 1;
    let mut oversized = original.clone();
    oversized[43..47].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut trailing = original.clone();
    trailing.push(0);
    for bytes in [
        &original[..6],
        &original[..original.len() - 1],
        &damaged,
        &header_tampered,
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
    assert_eq!(
        write_stream::<_, File>(&snapshot, &mut bytes, &key, None, true)?,
        (1, 2050)
    );
    let restore = |archive: &[u8]| -> Result<_> {
        let fresh = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
        let cursor = ArchiveCursor::Master(Box::new(MasterReader::from_reader(
            Box::new(std::io::Cursor::new(archive[8..].to_vec())),
            *MAGIC,
            &key,
        )?));
        restore_from_cursor(&fresh, cursor, None)
    };
    assert_eq!(restore(&bytes)?.rows, 2050);
    let next =
        |pos: usize| pos + 4 + u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    let a = next(43);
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

fn assert_engines_logically_equal(expected: &Engine, actual: &Engine) -> Result<()> {
    let a = expected.snapshot()?;
    let b = actual.snapshot()?;
    assert_eq!(a.catalog(), b.catalog(), "catalogs differ");
    for (db, meta) in &a.catalog().databases {
        for table in meta.tables.keys() {
            let mut rows_a = Vec::new();
            let mut rows_b = Vec::new();
            a.visit_rows_with_keys(db, table, |pk, row| {
                rows_a.push((pk.to_vec(), row));
                Ok(())
            })?;
            b.visit_rows_with_keys(db, table, |pk, row| {
                rows_b.push((pk.to_vec(), row));
                Ok(())
            })?;
            assert_eq!(rows_a, rows_b, "rows differ on `{db}.{table}`");
        }
    }
    Ok(())
}

/// Synthesizes a legacy `HPQLBAK4` encrypted archive to guarantee backward compatibility
/// for both direct restores and diffing against legacy masters.
fn write_legacy_v4_backup(engine: &Engine, output: &Path, key: &MasterKey) -> Result<()> {
    let snapshot = engine.snapshot()?;
    let (nonce, mut stream) = key.archive_encryptor_v4()?;
    let mut out = Vec::new();
    out.extend_from_slice(V4_MAGIC);
    out.extend_from_slice(&nonce);
    let mut counts = (0usize, 0usize);
    {
        let mut emit = |frame: &mut Vec<u8>| -> Result<()> {
            stream
                .encrypt_next_in_place(V4_MAGIC, frame)
                .map_err(|_| anyhow::anyhow!("v4 encrypt failed"))?;
            out.extend_from_slice(&u32::try_from(frame.len())?.to_le_bytes());
            out.extend_from_slice(frame);
            frame.clear();
            Ok(())
        };
        emit(&mut serde_json::to_vec(snapshot.catalog())?)?;
        let mut batch = Vec::new();
        for (db, meta) in &snapshot.catalog().databases {
            for table in meta.tables.keys() {
                let mut n = 0usize;
                snapshot.visit_rows(db, table, |row| {
                    let bytes = postcard::to_allocvec(&row).map_err(storage_error)?;
                    if n > 0 && (n == BATCH_ROWS || batch.len() + bytes.len() > BATCH_BYTES) {
                        emit(&mut batch).map_err(storage_error)?;
                        n = 0;
                    }
                    batch.extend_from_slice(&bytes);
                    n += 1;
                    counts.1 += 1;
                    Ok(())
                })?;
                if !batch.is_empty() {
                    emit(&mut batch)?;
                }
                emit(&mut batch)?;
                counts.0 += 1;
            }
        }
    }
    let mut footer = postcard::to_allocvec(&counts)?;
    stream
        .encrypt_last_in_place(V4_MAGIC, &mut footer)
        .map_err(|_| anyhow::anyhow!("v4 finalize failed"))?;
    out.extend_from_slice(&u32::try_from(footer.len())?.to_le_bytes());
    out.extend_from_slice(&footer);
    fs::write(output, out)?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn differential_backup_saves_space_swaps_uniques_and_restores_single_and_multi_db() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_key = MasterKey::generate();
    let backup_key = MasterKey::generate();
    let restore_key = MasterKey::generate();
    let db_path = dir.path().join("live.hpqldb");

    let engine = Engine::open(Arc::new(RedbStorage::open_encrypted(&db_path, &db_key)?))?;
    let mut s = Session::default();
    let p = Params::new();
    for sql in [
        "CREATE DATABASE app;",
        "USE app;",
        "CREATE USER 'reader'@'localhost' IDENTIFIED BY 'read-pw';",
        "GRANT READ ON app.* TO 'reader'@'localhost';",
        "TABLE users { id i64 PRIMARY KEY AUTO_INCREMENT, email str UNIQUE, name str, INDEX by_name(name) };",
        "TABLE docs { id i64 PRIMARY KEY, owner_id i64 REFERENCES users(id) ON DELETE CASCADE, body str, embedding vec<f32, 3>, VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine };",
        "TABLE static_ref { id i64 PRIMARY KEY, payload str };",
        "PUT users { email: 'alice@example.com', name: 'Alice' };",
        "PUT users { email: 'bob@example.com', name: 'Bob' };",
        "PUT docs { id: 10, owner_id: 1, body: 'hello world', embedding: [1.0, 0.0, 0.0] };",
        "PUT docs { id: 11, owner_id: 2, body: 'second doc', embedding: [0.0, 1.0, 0.0] };",
    ] {
        engine.execute_str(&mut s, sql, &p)?;
    }

    // Populate 2,200 static rows (spanning >2 batches) with distinct payloads so diff savings are large.
    let static_rows: Vec<RowMap> = (1..=2200_i64)
        .map(|id| {
            RowMap::from([
                ("id".into(), Value::I64(id)),
                (
                    "payload".into(),
                    Value::Str(format!("reference-record-{id:06}-{}", id * 7919 % 999_983)),
                ),
            ])
        })
        .collect();
    engine.bulk_insert_rows("app", "static_ref", static_rows)?;

    // Level-0 Master (`HPQLBAK5`, compressed & uncompressed comparison).
    let master_bak = dir.path().join("master.hpqlbak");
    let master_uncomp = dir.path().join("master-raw.hpqlbak");
    let master_sum =
        create_backup_with_options(&engine, &master_bak, Some(&backup_key), None, true)?;
    let raw_sum =
        create_backup_with_options(&engine, &master_uncomp, Some(&backup_key), None, false)?;
    assert_eq!(master_sum.rows, 2204);
    assert!(
        master_sum.bytes < raw_sum.bytes,
        "LZ4 frame compression should shrink master archive ({} vs {})",
        master_sum.bytes,
        raw_sum.bytes
    );

    // Compacting the database between master and diff MUST produce a 0-change diff.
    drop(engine);
    let _ = RedbStorage::compact_encrypted(&db_path, &db_key)?;
    let engine = Engine::open(Arc::new(RedbStorage::open_existing(&db_path, &db_key)?))?;
    let zero_diff = dir.path().join("zero.hpqldiff");
    let zero_sum = create_diff_backup(
        &engine,
        &zero_diff,
        &master_bak,
        &[],
        &backup_key,
        None,
        true,
    )?;
    assert_eq!(zero_sum.upserts, 0);
    assert_eq!(zero_sum.deletes, 0);
    assert_eq!(zero_sum.unchanged_tables, 3);
    assert_eq!(zero_sum.patched_tables, 0);
    assert_eq!(zero_sum.replaced_tables, 0);

    // Mutate: swap UNIQUE emails between rows 1 & 2, insert user 3, update doc 10, delete doc 11, add user.
    s.database = "app".to_owned();
    for sql in [
        "UPDATE users WHERE id = 1 SET email = 'temp@example.com';",
        "UPDATE users WHERE id = 2 SET email = 'alice@example.com';",
        "UPDATE users WHERE id = 1 SET email = 'bob@example.com';",
        "PUT users { email: 'carol@example.com', name: 'Carol' };",
        "UPDATE docs WHERE id = 10 SET body = 'confidential-diff-secret-body', embedding = [0.5, 0.5, 0.0];",
        "DELETE docs WHERE id = 11;",
        "CREATE USER 'writer'@'localhost' IDENTIFIED BY 'write-pw';",
        "GRANT READ, WRITE ON app.* TO 'writer'@'localhost';",
    ] {
        engine.execute_str(&mut s, sql, &p)?;
    }

    let diff_bak = dir.path().join("day1.hpqldiff");
    let diff_sum = create_diff_backup(
        &engine,
        &diff_bak,
        &master_bak,
        &[],
        &backup_key,
        None,
        true,
    )?;
    assert_eq!(&fs::read(&diff_bak)?[..8], DIFF_MAGIC);
    assert_eq!(diff_sum.unchanged_tables, 1); // static_ref untouched!
    assert_eq!(diff_sum.patched_tables, 2); // users + docs
    assert_eq!(diff_sum.replaced_tables, 0);
    assert_eq!(diff_sum.upserts, 4); // users 1,2,3 + docs 10
    assert_eq!(diff_sum.deletes, 1); // docs 11
    assert_eq!(diff_sum.total_rows, 2204);
    assert!(
        diff_sum.bytes < master_sum.bytes / 5,
        "diff ({} B) should be much smaller than master ({} B)",
        diff_sum.bytes,
        master_sum.bytes
    );

    // Secret plaintext MUST NOT appear in raw diff file.
    let diff_raw = fs::read(&diff_bak)?;
    let secret = b"confidential-diff-secret-body";
    assert!(!diff_raw.windows(secret.len()).any(|w| w == secret));

    // Restore master + diff into a fresh single-file DB with a rotated DB key.
    let restored_single = dir.path().join("restored-single.hpqldb");
    let rsum = restore_backup_chain(
        &restored_single,
        &restore_key,
        &master_bak,
        std::slice::from_ref(&diff_bak),
        Some(&backup_key),
        false,
        false,
        None,
    )?;
    assert_eq!(rsum.rows, 2204);
    let restored_engine = Engine::open(Arc::new(RedbStorage::open_existing(
        &restored_single,
        &restore_key,
    )?))?;
    assert_engines_logically_equal(&engine, &restored_engine)?;

    // Verify rebuilt secondary index, vector index, auth, and AUTO_INCREMENT sequence on restored DB.
    restored_engine.authenticate("writer", "write-pw", "unix")?;
    let mut rs = Session::default();
    rs.database = "app".to_owned();
    let QueryResult::Rows { rows, .. } = restored_engine.execute_str(
        &mut rs,
        "GET docs NEAR(embedding, [0.5, 0.5, 0.0], LIMIT 1) SELECT id, body;",
        &p,
    )?
    else {
        panic!("expected vector result");
    };
    assert_eq!(
        rows[0].values,
        [
            Value::I64(10),
            Value::Str("confidential-diff-secret-body".into())
        ]
    );
    restored_engine.execute_str(
        &mut rs,
        "PUT users { email: 'dave@example.com', name: 'Dave' };",
        &p,
    )?;
    let QueryResult::Rows { rows, .. } = restored_engine.execute_str(
        &mut rs,
        "GET users WHERE email = 'dave@example.com' SELECT id;",
        &p,
    )?
    else {
        panic!("expected user row");
    };
    assert_eq!(rows[0].values, [Value::I64(4)]);

    // Also restore master + diff directly into a fresh --multi-db directory!
    let restored_multi = dir.path().join("restored-multi");
    let msum = restore_backup_multi_db_chain(
        &restored_multi,
        &restore_key,
        &master_bak,
        std::slice::from_ref(&diff_bak),
        Some(&backup_key),
        false,
        None,
    )?;
    assert_eq!(msum.rows, 2204);
    let multi_engine = Engine::open(Arc::new(MultiDbStorage::open_existing(
        &restored_multi,
        &restore_key,
    )?))?;
    assert_engines_logically_equal(&engine, &multi_engine)?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn incremental_chain_offsite_index_and_synthetic_merge_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_key = MasterKey::generate();
    let key1 = MasterKey::generate();
    let key2 = MasterKey::generate();

    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut s = Session::default();
    let p = Params::new();
    engine.execute_str(
        &mut s,
        "TABLE ledger { id str PRIMARY KEY, amount i64, note str };",
        &p,
    )?;
    for i in 1..=20 {
        engine.execute_str(
            &mut s,
            &format!("PUT ledger {{ id: 'acct-{i:03}', amount: {}, note: 'secret-index-pk-marker-{i}' }};", i * 100),
            &p,
        )?;
    }

    // Master + compact encrypted .hpqlidx
    let master = dir.path().join("m0.hpqlbak");
    let idx0 = dir.path().join("m0.hpqlidx");
    let msum = create_backup_with_options(&engine, &master, Some(&key1), Some(&idx0), true)?;
    assert!(msum.index_bytes.is_some());
    let raw_idx = fs::read(&idx0)?;
    assert_eq!(&raw_idx[..8], INDEX_MAGIC);
    assert!(
        !raw_idx.windows(b"acct-001".len()).any(|w| w == b"acct-001"),
        "PKs must never leak in plaintext inside .hpqlidx"
    );

    // Move master away temporarily to prove diff creation via .hpqlidx never touches master!
    let master_offsite = dir.path().join("offsite-m0.hpqlbak");
    fs::rename(&master, &master_offsite)?;

    // Day 1 mutations -> inc1 created solely against idx0, writing idx1.
    engine.execute_str(
        &mut s,
        "UPDATE ledger WHERE id = 'acct-002' SET amount = 999;",
        &p,
    )?;
    engine.execute_str(&mut s, "DELETE ledger WHERE id = 'acct-005';", &p)?;
    engine.execute_str(
        &mut s,
        "PUT ledger { id: 'acct-021', amount: 2100, note: 'day1' };",
        &p,
    )?;
    let inc1 = dir.path().join("inc1.hpqldiff");
    let idx1 = dir.path().join("inc1.hpqlidx");
    let d1 = create_diff_backup(&engine, &inc1, &idx0, &[], &key1, Some(&idx1), true)?;
    assert_eq!((d1.upserts, d1.deletes, d1.total_rows), (2, 1, 20));

    // Day 2 mutations (delete row added in inc1, re-update acct-002, delete acct-001) -> inc2 via idx1.
    engine.execute_str(&mut s, "DELETE ledger WHERE id = 'acct-021';", &p)?;
    engine.execute_str(
        &mut s,
        "UPDATE ledger WHERE id = 'acct-002' SET amount = 1234;",
        &p,
    )?;
    engine.execute_str(&mut s, "DELETE ledger WHERE id = 'acct-001';", &p)?;
    engine.execute_str(
        &mut s,
        "PUT ledger { id: 'acct-022', amount: 2200, note: 'day2' };",
        &p,
    )?;
    let inc2 = dir.path().join("inc2.hpqldiff");
    let d2 = create_diff_backup(&engine, &inc2, &idx1, &[], &key1, None, true)?;
    assert_eq!((d2.upserts, d2.deletes, d2.total_rows), (2, 2, 19));

    // Bring master back for Day 3 incremental via `--base master --base-apply inc1 --base-apply inc2`.
    fs::rename(&master_offsite, &master)?;
    engine.execute_str(
        &mut s,
        "PUT ledger { id: 'acct-001', amount: 777, note: 'recreated' };",
        &p,
    )?;
    let inc3 = dir.path().join("inc3.hpqldiff");
    let d3 = create_diff_backup(
        &engine,
        &inc3,
        &master,
        &[inc1.clone(), inc2.clone()],
        &key1,
        None,
        true,
    )?;
    assert_eq!((d3.upserts, d3.deletes, d3.total_rows), (1, 0, 20));

    // Restore full 4-file chain (master + inc1 + inc2 + inc3).
    let restored_chain = dir.path().join("restored-chain.hpqldb");
    let rsum = restore_backup_chain(
        &restored_chain,
        &db_key,
        &master,
        &[inc1.clone(), inc2.clone(), inc3.clone()],
        Some(&key1),
        false,
        false,
        None,
    )?;
    assert_eq!(rsum.rows, 20);
    let restored_engine = Engine::open(Arc::new(RedbStorage::open_existing(
        &restored_chain,
        &db_key,
    )?))?;
    assert_engines_logically_equal(&engine, &restored_engine)?;

    // Consolidate master + inc1 + inc2 + inc3 into a fresh standalone HPQLBAK5 master with a NEW key + index!
    let merged = dir.path().join("merged.hpqlbak");
    let merged_idx = dir.path().join("merged.hpqlidx");
    let merge_sum = merge_backups(
        &master,
        &[inc1, inc2, inc3],
        &merged,
        &key1,
        &key2,
        Some(&merged_idx),
        true,
    )?;
    assert_eq!(merge_sum.diffs_applied, 3);
    assert_eq!(merge_sum.rows, 20);
    assert!(merge_sum.index_bytes.is_some());

    // Old key must fail to restore the re-keyed consolidated master.
    let bad_restore = dir.path().join("bad-merged.hpqldb");
    assert!(
        restore_backup(
            &bad_restore,
            &db_key,
            &merged,
            Some(&key1),
            false,
            false,
            None
        )
        .is_err()
    );
    assert!(!bad_restore.exists());

    // New key restores identically, and future diffs chain cleanly off `merged_idx`!
    engine.execute_str(
        &mut s,
        "PUT ledger { id: 'acct-099', amount: 9900, note: 'after-merge' };",
        &p,
    )?;
    let post_diff = dir.path().join("post-merge.hpqldiff");
    let pd = create_diff_backup(&engine, &post_diff, &merged_idx, &[], &key2, None, true)?;
    assert_eq!((pd.upserts, pd.deletes, pd.total_rows), (1, 0, 21));

    let restored_post = dir.path().join("restored-post.hpqldb");
    restore_backup_chain(
        &restored_post,
        &db_key,
        &merged,
        &[post_diff],
        Some(&key2),
        false,
        false,
        None,
    )?;
    let post_engine = Engine::open(Arc::new(RedbStorage::open_existing(
        &restored_post,
        &db_key,
    )?))?;
    assert_engines_logically_equal(&engine, &post_engine)?;
    Ok(())
}

#[test]
fn diff_handles_schema_evolution_interleaved_tables_dropped_dbs_empty_tables_and_ttl() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut s = Session::default();
    let p = Params::new();

    for sql in [
        "CREATE DATABASE alpha;",
        "CREATE DATABASE beta;",
        "USE alpha;",
        "TABLE a_keep { id i64 PRIMARY KEY, val str };",
        "TABLE b_drop { id i64 PRIMARY KEY, v str };",
        "TABLE d_alter { id i64 PRIMARY KEY, title str };",
        "TABLE e_emptied { id i64 PRIMARY KEY, label str };",
        "TABLE f_empty { id i64 PRIMARY KEY };",
        "TABLE g_sessions { token str PRIMARY KEY, expires_at timestamp, TTL expires_at };",
        "PUT a_keep { id: 1, val: 'one' }, { id: 2, val: 'two' };",
        "PUT b_drop { id: 1, v: 'gone' };",
        "PUT d_alter { id: 10, title: 'before' };",
        "PUT e_emptied { id: 1, label: 'clear-me' }, { id: 2, label: 'clear-me-2' };",
        "PUT g_sessions { token: 'alive', expires_at: 9000000000000000 };",
        "PUT g_sessions { token: 'will-expire', expires_at: 9000000000000000 };",
        "USE beta;",
        "TABLE doomed { id i64 PRIMARY KEY, x i64 };",
        "PUT doomed { id: 1, x: 42 };",
    ] {
        engine.execute_str(&mut s, sql, &p)?;
    }

    let master = dir.path().join("master.hpqlbak");
    create_backup(&engine, &master, Some(&key))?;

    // Apply DDL + data + TTL changes.
    for sql in [
        "DROP DATABASE beta;",
        "CREATE DATABASE gamma;",
        "USE gamma;",
        "TABLE new_tbl { id i64 PRIMARY KEY, name str };",
        "PUT new_tbl { id: 7, name: 'fresh-db' };",
        "USE alpha;",
        // Adding an index does NOT alter row layout -> remains Patch (0 row upserts).
        "ALTER TABLE a_keep ADD INDEX idx_val (val);",
        // Drop `b_drop` and create `c_new` alphabetically between `b_drop` and `d_alter`.
        "DROP TABLE b_drop;",
        "TABLE c_new { id i64 PRIMARY KEY, info str };",
        "PUT c_new { id: 1, info: 'interleaved' };",
        // Alter column list + later change default -> must Replace table cleanly!
        "ALTER TABLE d_alter ADD tag str DEFAULT 'initial';",
        "ALTER TABLE d_alter ALTER COLUMN tag SET DEFAULT 'later-default';",
        "PUT d_alter { id: 11, title: 'after' };",
        // Delete every row in `e_emptied`.
        "DELETE e_emptied WHERE id = 1;",
        "DELETE e_emptied WHERE id = 2;",
        // Expire one session row via TTL timestamp in the past.
        "UPDATE g_sessions WHERE token = 'will-expire' SET expires_at = 1;",
    ] {
        engine.execute_str(&mut s, sql, &p)?;
    }

    let diff = dir.path().join("ddl.hpqldiff");
    let dsum = create_diff_backup(&engine, &diff, &master, &[], &key, None, true)?;
    assert_eq!(dsum.replaced_tables, 3); // alpha.c_new, alpha.d_alter, gamma.new_tbl
    assert_eq!(dsum.unchanged_tables, 2); // alpha.a_keep (index-only DDL!), alpha.f_empty
    assert_eq!(dsum.patched_tables, 2); // alpha.e_emptied, alpha.g_sessions
    assert_eq!(dsum.deletes, 3); // 2 in e_emptied + 1 TTL-expired in g_sessions

    let restored = dir.path().join("restored-ddl.hpqldb");
    restore_backup_chain(
        &restored,
        &key,
        &master,
        &[diff],
        Some(&key),
        false,
        false,
        None,
    )?;
    let restored_engine = Engine::open(Arc::new(RedbStorage::open_existing(&restored, &key)?))?;
    assert_engines_logically_equal(&engine, &restored_engine)?;

    // Confirm `d_alter` preserved row 10's backfilled 'initial' and row 11's 'later-default',
    // and `a_keep`'s newly added index works in strict mode.
    let mut rs = Session::default();
    rs.database = "alpha".to_owned();
    let QueryResult::Rows { rows, .. } =
        restored_engine.execute_str(&mut rs, "GET a_keep WHERE val = 'two' SELECT id;", &p)?
    else {
        panic!("expected index lookup");
    };
    assert_eq!(rows[0].values, [Value::I64(2)]);

    let QueryResult::Rows { rows, .. } = restored_engine.execute_str(
        &mut rs,
        "GET d_alter SCAN ORDER BY id ASC SELECT id, tag;",
        &p,
    )?
    else {
        panic!("expected d_alter rows");
    };
    assert_eq!(
        rows[0].values,
        [Value::I64(10), Value::Str("initial".into())]
    );
    assert_eq!(
        rows[1].values,
        [Value::I64(11), Value::Str("later-default".into())]
    );
    Ok(())
}

#[test]
fn legacy_v4_master_supports_direct_restore_diffs_and_merge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut s = Session::default();
    let p = Params::new();
    engine.execute_str(&mut s, "TABLE items { id i64 PRIMARY KEY, name str };", &p)?;
    engine.execute_str(
        &mut s,
        "PUT items { id: 1, name: 'old' }, { id: 2, name: 'keep' };",
        &p,
    )?;

    let v4_master = dir.path().join("legacy-v4.hpqlbak");
    write_legacy_v4_backup(&engine, &v4_master, &key)?;

    // Direct restore of legacy HPQLBAK4 still works.
    let direct_target = dir.path().join("direct-v4.hpqldb");
    assert_eq!(
        restore_backup(
            &direct_target,
            &key,
            &v4_master,
            Some(&key),
            false,
            false,
            None
        )?
        .rows,
        2
    );

    // Build a different v4 archive (to confirm wrong legacy master is caught by base_state_hash).
    let other_v4 = dir.path().join("other-v4.hpqlbak");
    engine.execute_str(
        &mut s,
        "UPDATE items WHERE id = 1 SET name = 'diverged';",
        &p,
    )?;
    write_legacy_v4_backup(&engine, &other_v4, &key)?;

    // Apply real changes and diff against `v4_master`.
    engine.execute_str(
        &mut s,
        "UPDATE items WHERE id = 1 SET name = 'updated';",
        &p,
    )?;
    engine.execute_str(&mut s, "PUT items { id: 3, name: 'added' };", &p)?;
    let diff = dir.path().join("from-v4.hpqldiff");
    let dsum = create_diff_backup(&engine, &diff, &v4_master, &[], &key, None, true)?;
    assert_eq!((dsum.upserts, dsum.deletes, dsum.total_rows), (2, 0, 3));

    // Restoring `v4_master + diff` succeeds.
    let restored = dir.path().join("restored-from-v4.hpqldb");
    restore_backup_chain(
        &restored,
        &key,
        &v4_master,
        std::slice::from_ref(&diff),
        Some(&key),
        false,
        false,
        None,
    )?;
    let restored_engine = Engine::open(Arc::new(RedbStorage::open_existing(&restored, &key)?))?;
    assert_engines_logically_equal(&engine, &restored_engine)?;

    // Restoring `other_v4 + diff` MUST fail closed via base_state_hash mismatch and never publish.
    let wrong_target = dir.path().join("wrong-v4.hpqldb");
    assert!(
        restore_backup_chain(
            &wrong_target,
            &key,
            &other_v4,
            std::slice::from_ref(&diff),
            Some(&key),
            false,
            false,
            None,
        )
        .is_err()
    );
    assert!(!wrong_target.exists());

    // Merging `v4_master + diff` upgrades cleanly to a standalone `HPQLBAK5`.
    let merged = dir.path().join("upgraded-v5.hpqlbak");
    let msum = merge_backups(&v4_master, &[diff], &merged, &key, &key, None, true)?;
    assert_eq!(&fs::read(&merged)?[..8], MAGIC);
    assert_eq!(msum.rows, 3);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn diff_and_index_fail_closed_on_tampering_wrong_lineage_and_misuse() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let wrong_key = MasterKey::generate();
    let engine = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut s = Session::default();
    let p = Params::new();
    engine.execute_str(&mut s, "TABLE t { id i64 PRIMARY KEY, v str };", &p)?;
    engine.execute_str(&mut s, "PUT t { id: 1, v: 'a' };", &p)?;

    let m1 = dir.path().join("m1.hpqlbak");
    let idx1 = dir.path().join("m1.hpqlidx");
    create_backup_with_options(&engine, &m1, Some(&key), Some(&idx1), true)?;

    // Second independent master (same data, different random archive_id).
    let m2 = dir.path().join("m2.hpqlbak");
    create_backup(&engine, &m2, Some(&key))?;

    engine.execute_str(&mut s, "PUT t { id: 2, v: 'b' };", &p)?;
    let d1 = dir.path().join("d1.hpqldiff");
    let d1_idx = dir.path().join("d1.hpqlidx");
    create_diff_backup(&engine, &d1, &m1, &[], &key, Some(&d1_idx), true)?;

    engine.execute_str(&mut s, "PUT t { id: 3, v: 'c' };", &p)?;
    let d2 = dir.path().join("d2.hpqldiff");
    create_diff_backup(&engine, &d2, &d1_idx, &[], &key, None, true)?;

    let out = dir.path().join("should-not-exist.hpqldb");

    // 1. Passing diff or index directly as restore master must fail.
    assert!(restore_backup(&out, &key, &d1, Some(&key), false, false, None).is_err());
    assert!(restore_backup(&out, &key, &idx1, Some(&key), false, false, None).is_err());

    // 2. Wrong master (`m2` instead of `m1`) must fail immediately on archive_id mismatch.
    assert!(
        restore_backup_chain(
            &out,
            &key,
            &m2,
            std::slice::from_ref(&d1),
            Some(&key),
            false,
            false,
            None
        )
        .is_err()
    );

    // 3. Missing middle link (`[d2]`) or swapped order (`[d2, d1]`) must fail.
    assert!(
        restore_backup_chain(
            &out,
            &key,
            &m1,
            std::slice::from_ref(&d2),
            Some(&key),
            false,
            false,
            None
        )
        .is_err()
    );
    assert!(
        restore_backup_chain(
            &out,
            &key,
            &m1,
            &[d2.clone(), d1.clone()],
            Some(&key),
            false,
            false,
            None
        )
        .is_err()
    );

    // 4. Wrong key must fail on diff and index.
    assert!(
        restore_backup_chain(
            &out,
            &key,
            &m1,
            std::slice::from_ref(&d1),
            Some(&wrong_key),
            false,
            false,
            None
        )
        .is_err()
    );
    assert!(
        create_diff_backup(
            &engine,
            &dir.path().join("bad-key.hpqldiff"),
            &idx1,
            &[],
            &wrong_key,
            None,
            true,
        )
        .is_err()
    );

    // 5. Tampering header (archive_id / base_archive_id), body, or trailing bytes on diff must fail.
    let orig_diff = fs::read(&d1)?;
    let mut diff_hdr_flip = orig_diff.clone();
    diff_hdr_flip[8] ^= 0x01; // archive_id in AAD
    let mut diff_base_flip = orig_diff.clone();
    diff_base_flip[24] ^= 0x01; // base_archive_id in AAD
    let mut diff_body_flip = orig_diff.clone();
    *diff_body_flip.last_mut().unwrap() ^= 0x01;
    let mut diff_trailing = orig_diff.clone();
    diff_trailing.push(0);
    let bad_diff = dir.path().join("bad.hpqldiff");
    for mutant in [
        &diff_hdr_flip,
        &diff_base_flip,
        &diff_body_flip,
        &diff_trailing,
    ] {
        fs::write(&bad_diff, mutant)?;
        assert!(
            restore_backup_chain(
                &out,
                &key,
                &m1,
                std::slice::from_ref(&bad_diff),
                Some(&key),
                false,
                false,
                None,
            )
            .is_err()
        );
        assert!(!out.exists());
    }

    // 6. Tampering header, body, or trailing bytes on .hpqlidx must fail.
    let orig_idx = fs::read(&idx1)?;
    let mut idx_hdr_flip = orig_idx.clone();
    idx_hdr_flip[8] ^= 0x01;
    let mut idx_body_flip = orig_idx.clone();
    *idx_body_flip.last_mut().unwrap() ^= 0x01;
    let mut idx_trailing = orig_idx.clone();
    idx_trailing.push(0);
    let bad_idx = dir.path().join("bad.hpqlidx");
    for mutant in [&idx_hdr_flip, &idx_body_flip, &idx_trailing] {
        fs::write(&bad_idx, mutant)?;
        let dst = dir.path().join("from-bad-idx.hpqldiff");
        assert!(create_diff_backup(&engine, &dst, &bad_idx, &[], &key, None, true).is_err());
        assert!(!dst.exists());
    }

    // 7. Distinct output and --write-index paths enforced.
    assert!(
        create_backup_with_options(
            &engine,
            &dir.path().join("same"),
            Some(&key),
            Some(&dir.path().join("same")),
            true,
        )
        .is_err()
    );

    // 8. Force restore onto an existing DB preserves original on tampered diff, then replaces on valid diff.
    let existing = dir.path().join("existing.hpqldb");
    restore_backup(&existing, &key, &m1, Some(&key), false, false, None)?;
    let before = fs::read(&existing)?;
    fs::write(&bad_diff, &diff_body_flip)?;
    assert!(
        restore_backup_chain(
            &existing,
            &key,
            &m1,
            std::slice::from_ref(&bad_diff),
            Some(&key),
            true,
            false,
            None,
        )
        .is_err()
    );
    assert_eq!(fs::read(&existing)?, before);
    let replaced = restore_backup_chain(
        &existing,
        &key,
        &m1,
        &[d1, d2],
        Some(&key),
        true,
        false,
        None,
    )?;
    assert_eq!(replaced.rows, 3);

    // 9. `--schema-from` reconciliation works cleanly across a master + diff chain.
    let schema_src = Engine::open(Arc::new(RedbStorage::in_memory()?))?;
    let mut ss = Session::default();
    schema_src.execute_str(
        &mut ss,
        "TABLE sample { id i64 PRIMARY KEY, kind i32, note str? };",
        &p,
    )?;
    schema_src.execute_str(&mut ss, "PUT sample { id: 1, kind: 10, note: 'm' };", &p)?;
    let sm = dir.path().join("schema-master.hpqlbak");
    create_backup(&schema_src, &sm, Some(&key))?;
    schema_src.execute_str(&mut ss, "PUT sample { id: 2, kind: 20, note: 'd' };", &p)?;
    let sd = dir.path().join("schema-diff.hpqldiff");
    create_diff_backup(&schema_src, &sd, &sm, &[], &key, None, true)?;
    let reference =
        reference_table("TABLE sample { id i64 PRIMARY KEY, kind u32 DEFAULT 7, note char(4) };")?;
    let schema_out = dir.path().join("schema-reconciled.hpqldb");
    let rec = restore_backup_chain(
        &schema_out,
        &key,
        &sm,
        &[sd],
        Some(&key),
        false,
        false,
        Some(&reference),
    )?;
    assert_eq!(rec.rows, 2);
    assert_eq!(
        rec.changes,
        Some(schema::Changes {
            defaults: 1,
            types: 2,
            nullability: 1,
        })
    );
    Ok(())
}

#[test]
fn encrypted_restore_keeps_ids_consumed_by_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let dest_key = MasterKey::generate();
    let source = seed_engine(&dir.path().join("source.hpqldb"), &key)?;
    let mut session = Session::default();
    let params = Params::new();
    let insert = "PUT notes { tag: 'probe', body: 'test' };";
    for sql in ["USE app;", "BEGIN;", insert, "ROLLBACK;"] {
        source.execute_str(&mut session, sql, &params)?;
    }
    let archive = dir.path().join("snapshot.hpqlbak");
    create_backup(&source, &archive, Some(&key))?;
    let dest = dir.path().join("restored");
    restore_backup_multi_db(&dest, &dest_key, &archive, Some(&key), false, None)?;
    let restored = Engine::open(Arc::new(MultiDbStorage::open_existing(&dest, &dest_key)?))?;
    assert_eq!(
        restored.snapshot()?.catalog().databases["app"].sequences["notes"],
        2
    );
    let mut session = Session::default();
    restored.execute_str(&mut session, "USE app;", &params)?;
    let QueryResult::Rows { last_insert_id, .. } =
        restored.execute_str(&mut session, insert, &params)?
    else {
        panic!("expected an insert ID");
    };
    assert_eq!(last_insert_id, Some(3));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn backup_and_restore_reject_future_catalog_features_and_preserve_known_features() -> Result<()> {
    use hpql_storage::{HeaderFeatures, StorageEngine};

    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();

    // 1. Database with COLLATE NOCASE + CHECK: backup embeds catalog features and restore
    //    stamps HPQLFT01 on the restored HPQLENC2 file!
    let src_path = dir.path().join("src_features.hpqldb");
    let src_store = Arc::new(RedbStorage::open_encrypted(&src_path, &key)?);
    let src_engine = Engine::open(Arc::clone(&src_store) as Arc<dyn StorageEngine>)?;
    let mut s = Session::default();
    let p = Params::new();
    src_engine.execute_str(
        &mut s,
        "TABLE accounts { id i64 PRIMARY KEY, email str COLLATE NOCASE, balance i64 CHECK (balance >= 0), INDEX idx_email (email) };",
        &p,
    )?;
    src_engine.execute_str(
        &mut s,
        "PUT accounts { id: 1, email: 'Alice@Example.com', balance: 100 };",
        &p,
    )?;

    let bak_path = dir.path().join("features.hpqlbak");
    create_backup(&src_engine, &bak_path, Some(&key))?;

    let restored_path = dir.path().join("restored_features.hpqldb");
    restore_backup(
        &restored_path,
        &key,
        &bak_path,
        Some(&key),
        false,
        false,
        None,
    )?;
    let restored_store = RedbStorage::open_existing(&restored_path, &key)?;
    assert_eq!(
        restored_store.header_features(),
        HeaderFeatures {
            compat: 0,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                | HeaderFeatures::INCOMPAT_AUTH_HEADER,
        }
    );
    drop(restored_store);

    // 2. Helper to craft an authentic HPQLBAK5 archive with an arbitrary Catalog payload.
    let write_archive_with_catalog = |out_path: &Path, cat: &Catalog| -> Result<()> {
        let cat_json = serde_json::to_vec(cat)?;
        let archive_id = [0x42u8; 16];
        let (nonce, stream) = key.archive_encryptor_with_domain(V5_DOMAIN)?;
        let mut file = fs::File::create(out_path)?;
        file.write_all(MAGIC)?;
        file.write_all(&archive_id)?;
        file.write_all(&nonce)?;
        let mut writer =
            stream::StreamWriter::new(file, stream, v5_aad(&archive_id).to_vec(), true);
        writer.write_next(&cat_json)?;
        let hasher = StateHasher::new(&cat_json);
        let footer = postcard::to_allocvec(&MasterFooter {
            tables: 0,
            rows: 0,
            state_hash: hasher.finish()?,
        })?;
        writer.finish(&footer)?;
        Ok(())
    };

    // (a) Future `index_encoding_version = 2` -> restore MUST fail closed!
    let future_ver = Catalog {
        index_encoding_version: 2,
        ..Catalog::default()
    };
    let bak_ver = dir.path().join("future_ver.hpqlbak");
    write_archive_with_catalog(&bak_ver, &future_ver)?;
    assert!(
        restore_backup(
            &dir.path().join("out_ver.hpqldb"),
            &key,
            &bak_ver,
            Some(&key),
            false,
            false,
            None,
        )
        .is_err()
    );

    // (b) Unknown `Catalog.incompat_features` -> restore MUST fail closed!
    let future_incompat = Catalog {
        incompat_features: 1 << 16,
        ..Catalog::default()
    };
    let bak_incompat = dir.path().join("future_incompat.hpqlbak");
    write_archive_with_catalog(&bak_incompat, &future_incompat)?;
    assert!(
        restore_backup(
            &dir.path().join("out_incompat.hpqldb"),
            &key,
            &bak_incompat,
            Some(&key),
            false,
            false,
            None,
        )
        .is_err()
    );

    // (c) Unknown `Catalog.ro_compat_features` -> restore MUST fail closed!
    let future_ro = Catalog {
        ro_compat_features: 1 << 16,
        ..Catalog::default()
    };
    let bak_ro = dir.path().join("future_ro.hpqlbak");
    write_archive_with_catalog(&bak_ro, &future_ro)?;
    assert!(
        restore_backup(
            &dir.path().join("out_ro.hpqldb"),
            &key,
            &bak_ro,
            Some(&key),
            false,
            false,
            None,
        )
        .is_err()
    );

    Ok(())
}

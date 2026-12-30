use std::fs;
use std::io::{Seek, SeekFrom, Write};

use hpql_crypto::MasterKey;
use redb::StorageBackend;

use crate::{EncryptedFileBackend, ReadView, RedbStorage, ReplacementGuard, StorageEngine};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn database_lock_follows_the_file_and_covers_all_maintenance() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("store");
    let alias = dir.path().join("alias");
    let key = MasterKey::generate();
    let live = RedbStorage::open_encrypted(&db, &key)?;
    live.put("t", b"key", b"value")?;
    fs::hard_link(&db, &alias)?;
    for path in [&db, &alias] {
        assert!(RedbStorage::open_encrypted(path, &key).is_err());
        assert!(RedbStorage::compact_encrypted(path, &key).is_err());
        assert!(ReplacementGuard::acquire(path).is_err());
    }
    drop(live);
    #[cfg(unix)]
    assert!(ReplacementGuard::acquire(&db).is_err());
    fs::remove_file(alias)?;
    let guard = ReplacementGuard::acquire(&db)?;
    assert!(RedbStorage::open_existing(&db, &key).is_err());
    drop(guard);
    RedbStorage::compact_encrypted(&db, &key)?;
    let reopened = RedbStorage::open_existing(&db, &key)?;
    assert_eq!(reopened.get("t", b"key")?, Some(b"value".to_vec()));
    Ok(())
}

#[test]
fn corrupt_or_missing_files_are_never_reinitialized() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("store");
    let key = MasterKey::generate();
    assert!(RedbStorage::open_existing(&db, &key).is_err());
    assert!(RedbStorage::compact_encrypted(&db, &key).is_err());
    assert!(!db.exists());
    let store = RedbStorage::open_encrypted(&db, &key)?;
    store.put("t", b"key", b"value")?;
    drop(store);
    let valid = fs::read(&db)?;
    let length = u64::from_le_bytes(valid[8..16].try_into()?);
    for size in [0, u64::MAX, length - 1, length + 4096] {
        let mut file = fs::OpenOptions::new().write(true).open(&db)?;
        file.seek(SeekFrom::Start(8))?;
        file.write_all(&size.to_le_bytes())?;
        let before = fs::read(&db)?;
        assert!(RedbStorage::open_encrypted(&db, &key).is_err());
        assert!(fs::read(&db)? == before);
    }
    for end in [0, 5, 64, valid.len() - 1] {
        fs::write(&db, &valid[..end])?;
        assert!(RedbStorage::open_encrypted(&db, &key).is_err());
        assert!(fs::read(&db)? == valid[..end]);
    }
    Ok(())
}

#[test]
fn encrypted_io_rejects_overflow_and_zeroes_truncated_tail() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("store");
    let key = MasterKey::generate();
    let file = EncryptedFileBackend::open(&db, &key)?;
    file.write(0, b"visible-hidden")?;
    file.set_len(7)?;
    file.set_len(14)?;
    assert_eq!(file.read(0, 14)?, b"visible\0\0\0\0\0\0\0");
    assert!(file.read(u64::MAX, 1).is_err());
    assert!(file.write(u64::MAX, b"x").is_err());
    assert!(file.set_len(u64::MAX).is_err());
    assert!(file.read(14, 1).is_err());
    Ok(())
}

#[test]
fn disk_reserve_rejects_writes_without_losing_committed_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guarded.db");
    let key = MasterKey::generate();
    let open = |minimum| RedbStorage::open_encrypted_guarded(&path, &key, 8 << 20, minimum);
    assert!(open(u64::MAX).is_err());
    assert!(!path.exists());
    let db = open(1).unwrap();
    db.put("t", b"key", b"committed").unwrap();
    drop(db);
    let db = open(u64::MAX).unwrap();
    assert!(!db.writer_healthy());
    assert!(matches!(
        db.put("t", b"key", b"changed"),
        Err(hpql_core::HpqlError::ResourceLimit(_))
    ));
    assert!(db.delete("t", b"key").is_err());
    assert_eq!(db.disk_reserve().unwrap().rejected(), 2);
    assert_eq!(db.get("t", b"key").unwrap().unwrap(), b"committed");
    drop(db);
    let db = open(1).unwrap();
    assert!(db.writer_healthy());
    db.put("t", b"key", b"recovered").unwrap();
}

#[test]
fn v2_survives_torn_superblock_and_uncommitted_trailing_blocks() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("crash.hpqldb");
    let key = MasterKey::generate();

    {
        let store = RedbStorage::open_encrypted(&db, &key)?;
        store.put("t", b"k1", b"committed-v1")?;
        store.put("t", b"k2", b"committed-v2")?;
    }

    // 1. Trailing uncommitted blocks (crash/ENOSPC before superblock update) recover cleanly.
    let valid_len = fs::metadata(&db)?.len();
    {
        let mut f = fs::OpenOptions::new().append(true).open(&db)?;
        f.write_all(&vec![0xAAu8; 8272])?;
        f.sync_all()?;
    }
    {
        let reopened = RedbStorage::open_encrypted(&db, &key)?;
        assert_eq!(reopened.get("t", b"k1")?, Some(b"committed-v1".to_vec()));
        assert_eq!(reopened.get("t", b"k2")?, Some(b"committed-v2".to_vec()));
    }
    assert_eq!(fs::metadata(&db)?.len(), valid_len);

    // 2. Corrupting one of the two A/B superblock slots (simulated torn commit write)
    //    must recover the intact alternate superblock slot instead of bricking the DB.
    let mut raw = fs::read(&db)?;
    // Slot B starts at 12288; corrupt across the 4 KiB sector boundary inside Slot B.
    for b in &mut raw[12288 + 4000..12288 + 4120] {
        *b ^= 0xFF;
    }
    fs::write(&db, &raw)?;
    let recovered = RedbStorage::open_encrypted(&db, &key)?;
    assert_eq!(recovered.get("t", b"k1")?, Some(b"committed-v1".to_vec()));
    Ok(())
}

#[test]
fn v2_rejects_zeroed_data_block_and_cross_db_block_swap() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db1 = dir.path().join("db1.hpqldb");
    let db2 = dir.path().join("db2.hpqldb");
    let key = MasterKey::generate();

    {
        let b1 = EncryptedFileBackend::open(&db1, &key)?;
        b1.write(0, &[1u8; 4096])?;
        b1.write(4096, &[2u8; 4096])?;
        b1.write(12_288, &[3u8; 4096])?; // sparse gap on block 2 must write authenticated zeros
        b1.sync_data(false)?;
        assert_eq!(b1.read(8192, 16)?, vec![0u8; 16]);
    }
    {
        let b2 = EncryptedFileBackend::open(&db2, &key)?;
        b2.write(0, &[9u8; 4096])?;
        b2.write(4096, &[8u8; 4096])?;
        b2.sync_data(false)?;
    }

    // Zeroing physical data block 1 (offset 20480) must fail AEAD verification, not return zeros.
    let original = fs::read(&db1)?;
    let mut zeroed = original.clone();
    zeroed[20_480..20_480 + 4136].fill(0);
    fs::write(&db1, &zeroed)?;
    {
        let b1 = EncryptedFileBackend::open(&db1, &key)?;
        assert!(b1.read(4096, 16).is_err());
    }

    // Swapping physical data block 1 from db2 (same MasterKey, different db_id) must fail AEAD.
    let raw2 = fs::read(&db2)?;
    let mut swapped = original;
    swapped[20_480..20_480 + 4136].copy_from_slice(&raw2[20_480..20_480 + 4136]);
    fs::write(&db1, &swapped)?;
    {
        let b1 = EncryptedFileBackend::open(&db1, &key)?;
        assert!(b1.read(4096, 16).is_err());
    }
    Ok(())
}

#[test]
fn concurrent_encrypted_reads_and_writes_never_tear() -> TestResult {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("concurrent.hpqldb");
    let key = MasterKey::generate();
    let backend = Arc::new(EncryptedFileBackend::open(&db, &key)?);
    backend.write(0, &[0u8; 16_384])?;
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let b = Arc::clone(&backend);
        let s = Arc::clone(&stop);
        readers.push(std::thread::spawn(move || -> io::Result<()> {
            while !s.load(Ordering::Relaxed) {
                let data = b.read(4096, 4096)?;
                let first = data[0];
                assert!(data.iter().all(|&x| x == first), "torn block observed");
            }
            Ok(())
        }));
    }
    for iter in 1..=200u8 {
        backend.write(4096, &[iter; 4096])?;
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn legacy_v1_database_opens_and_upgrades_on_compact() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("legacy_v1.hpqldb");
    let key = MasterKey::generate();

    // Build a valid redb database in memory, then wrap it in legacy HPQLENC1 framing.
    let mem = redb::backends::InMemoryBackend::new();
    let raw_redb = {
        let db = redb::Database::builder().create_with_backend(mem)?;
        let w = db.begin_write()?;
        {
            let mut t = w.open_table(redb::TableDefinition::<&[u8], &[u8]>::new("items"))?;
            t.insert(b"hello".as_slice(), b"world".as_slice())?;
        }
        w.commit()?;
        drop(db);
        // Re-create cleanly using a temp plain file to capture exact redb bytes.
        let plain = dir.path().join("plain.redb");
        let db2 = redb::Database::create(&plain)?;
        let w2 = db2.begin_write()?;
        {
            let mut t = w2.open_table(redb::TableDefinition::<&[u8], &[u8]>::new("items"))?;
            t.insert(b"hello".as_slice(), b"world".as_slice())?;
        }
        w2.commit()?;
        drop(db2);
        fs::read(&plain)?
    };
    let cipher = hpql_crypto::PageCipher::new(&key);
    let mut v1 = Vec::new();
    let mut hdr = [0u8; 64];
    hdr[..8].copy_from_slice(b"HPQLENC1");
    hdr[8..16].copy_from_slice(&(raw_redb.len() as u64).to_le_bytes());
    v1.extend_from_slice(&hdr);
    for (idx, chunk) in raw_redb.chunks(4096).enumerate() {
        let mut blk = [0u8; 4096];
        blk[..chunk.len()].copy_from_slice(chunk);
        v1.extend_from_slice(&cipher.encrypt_page(idx as u64, &blk)?);
    }
    fs::write(&db_path, &v1)?;

    // Open, read, write, and compact legacy V1 seamlessly.
    {
        let store = RedbStorage::open_existing(&db_path, &key)?;
        assert_eq!(store.get("items", b"hello")?, Some(b"world".to_vec()));
        store.put("items", b"k2", b"v2")?;
    }
    RedbStorage::compact_encrypted(&db_path, &key)?;
    let reopened = RedbStorage::open_existing(&db_path, &key)?;
    assert_eq!(reopened.get("items", b"hello")?, Some(b"world".to_vec()));
    assert_eq!(reopened.get("items", b"k2")?, Some(b"v2".to_vec()));
    drop(reopened);

    // Newly initialized databases always use HPQLENC2.
    let v2_path = dir.path().join("new_v2.hpqldb");
    let v2 = RedbStorage::open_encrypted(&v2_path, &key)?;
    v2.put("items", b"hello", b"v2")?;
    drop(v2);
    assert_eq!(&fs::read(&v2_path)?[..8], b"HPQLENC2");
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn hpqlenc2_header_features_auth_aad_and_multi_db_propagation() -> TestResult {
    use crate::{HeaderFeatures, MultiDbStorage};

    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("enc_features.hpqldb");
    let key = MasterKey::generate();

    // 1. Create HPQLENC2 DB, upgrade RO_COMPAT (Case B) then INCOMPAT (Case A with AEAD AAD).
    {
        let store = RedbStorage::open_encrypted(&db_path, &key)?;
        assert_eq!(store.header_features(), HeaderFeatures::ZERO);
        store.put("items", b"k1", b"v1")?;

        store.ensure_header_features(HeaderFeatures {
            compat: 0,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: 0,
        })?;
        assert_eq!(
            store.header_features(),
            HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: 0,
            }
        );

        store.ensure_header_features(HeaderFeatures {
            compat: 0,
            ro_compat: 0,
            incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
        })?;
        assert_eq!(
            store.header_features(),
            HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                    | HeaderFeatures::INCOMPAT_AUTH_HEADER,
            }
        );
        store.put("items", b"k2", b"v2")?;
    }

    // 2. Reopen verifies persisted features and authenticated superblocks.
    {
        let reopened = RedbStorage::open_existing(&db_path, &key)?;
        assert_eq!(
            reopened.header_features(),
            HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                    | HeaderFeatures::INCOMPAT_AUTH_HEADER,
            }
        );
        assert_eq!(reopened.get("items", b"k1")?, Some(b"v1".to_vec()));
        assert_eq!(reopened.get("items", b"k2")?, Some(b"v2".to_vec()));
    }

    let clean = fs::read(&db_path)?;

    // 3. Tampering attacks against HPQLENC2 `HPQLFT01` MUST all fail closed!
    // (a) Strip `HPQLFT01` bytes 28..52 to all zeros -> AEAD mismatch!
    let mut stripped = clean.clone();
    stripped[28..52].fill(0);
    fs::write(&db_path, &stripped)?;
    assert!(
        RedbStorage::open_existing(&db_path, &key).is_err(),
        "HPQLENC2 accepted stripped HPQLFT01 header"
    );

    // (b) Forge valid CRC32 clearing `INCOMPAT_AUTH_HEADER` -> AEAD mismatch!
    let mut cleared_auth = clean.clone();
    HeaderFeatures {
        compat: 0,
        ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
        incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
    }
    .encode_into_header(&mut cleared_auth[..4096]);
    fs::write(&db_path, &cleared_auth)?;
    assert!(
        RedbStorage::open_existing(&db_path, &key).is_err(),
        "HPQLENC2 accepted forged header without INCOMPAT_AUTH_HEADER"
    );

    // (c) Unknown `incompat` bit -> rejected before superblock open!
    let mut unknown_incompat = clean.clone();
    HeaderFeatures {
        compat: 0,
        ro_compat: 0,
        incompat: 0x0000_0080,
    }
    .encode_into_header(&mut unknown_incompat[..4096]);
    fs::write(&db_path, &unknown_incompat)?;
    let err = RedbStorage::open_existing(&db_path, &key).unwrap_err();
    assert!(
        err.to_string().contains("unsupported incompatible"),
        "expected incompat error, got: {err}"
    );

    // (d) Unknown `ro_compat` bit -> rejected on RW open!
    let mut unknown_ro = clean.clone();
    HeaderFeatures {
        compat: 0,
        ro_compat: 0x0000_0080,
        incompat: 0,
    }
    .encode_into_header(&mut unknown_ro[..4096]);
    fs::write(&db_path, &unknown_ro)?;
    let err = RedbStorage::open_existing(&db_path, &key).unwrap_err();
    assert!(
        err.to_string().contains("read-only-compatible"),
        "expected ro_compat error, got: {err}"
    );

    // 4. MultiDbStorage propagates `ensure_header_features` across system, existing user DBs,
    //    and newly created user DBs.
    let multi_dir = dir.path().join("multi");
    {
        let multi = MultiDbStorage::open_encrypted(&multi_dir, &key, 16 * 1024 * 1024)?;
        multi.create_database("app")?;
        multi.put("db:app:tbl:t", b"1", b"one")?;
        multi.ensure_header_features(HeaderFeatures {
            compat: 0,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
        })?;
        // Create another database AFTER the upgrade; it must inherit system features!
        multi.create_database("later")?;
        multi.put("db:later:tbl:t", b"2", b"two")?;
    }
    let expected = HeaderFeatures {
        compat: 0,
        ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
        incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS | HeaderFeatures::INCOMPAT_AUTH_HEADER,
    };
    for rel in ["system.hpqldb", "databases/app.hpqldb", "databases/later.hpqldb"] {
        let store = RedbStorage::open_existing(&multi_dir.join(rel), &key)?;
        assert_eq!(
            store.header_features(),
            expected,
            "missing header features on {rel}"
        );
    }
    Ok(())
}

use std::io;

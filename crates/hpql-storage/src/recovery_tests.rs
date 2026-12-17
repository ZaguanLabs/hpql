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

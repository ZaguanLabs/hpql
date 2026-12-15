#![forbid(unsafe_code)]

//! Portable `HPQLBAK1` backup and restore archives supporting both
//! **encrypted (`XChaCha20-Poly1305`)** and **unencrypted (checksummed)** modes.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use hpql_crypto::{MasterKey, PageCipher};
use hpql_engine::{Catalog, Engine, RowMap};
use hpql_storage::RedbStorage;
use serde::{Deserialize, Serialize};

const BACKUP_MAGIC: &[u8; 8] = b"HPQLBAK1";
const FLAG_PLAINTEXT: u8 = 0x00;
const FLAG_ENCRYPTED: u8 = 0x01;
const HEADER_LEN: usize = 8 + 1 + 8 + 8; // magic(8) + flags(1) + len(8) + fnv1a_64(8)
const BACKUP_AAD_ID: u64 = 0x4241_434B_5550_0001;

#[derive(Debug, Serialize, Deserialize)]
struct TableSnapshot {
    database: String,
    table: String,
    rows: Vec<RowMap>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupSnapshot {
    version: u32,
    catalog: Catalog,
    tables: Vec<TableSnapshot>,
}

/// Summary returned after creating a backup archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackupSummary {
    pub encrypted: bool,
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
    pub bytes: usize,
}

/// Summary returned after restoring a backup archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoreSummary {
    pub was_encrypted: bool,
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
}

/// Creates a portable `HPQLBAK1` backup archive from `engine`.
///
/// - When `encrypt_key` is `Some(key)`, seals the snapshot with `XChaCha20-Poly1305`.
/// - When `encrypt_key` is `None`, writes an unencrypted, checksummed archive.
pub(crate) fn create_backup(
    engine: &Engine,
    output: &Path,
    encrypt_key: Option<&MasterKey>,
) -> Result<BackupSummary> {
    let catalog = engine.catalog_snapshot()?;
    let mut tables = Vec::new();
    let mut total_rows = 0usize;

    for (db_name, db_meta) in &catalog.databases {
        for tbl_name in db_meta.tables.keys() {
            let rows = engine.export_table_rows(db_name, tbl_name)?;
            total_rows += rows.len();
            tables.push(TableSnapshot {
                database: db_name.clone(),
                table: tbl_name.clone(),
                rows,
            });
        }
    }

    let snapshot = BackupSnapshot {
        version: 1,
        catalog: catalog.clone(),
        tables,
    };
    let raw_bytes =
        postcard::to_allocvec(&snapshot).context("failed to encode backup snapshot")?;

    let (flags, payload) = match encrypt_key {
        Some(key) => {
            let cipher = PageCipher::new(key);
            let sealed = cipher
                .encrypt_page(BACKUP_AAD_ID, &raw_bytes)
                .context("failed to encrypt backup archive")?;
            (FLAG_ENCRYPTED, sealed)
        }
        None => (FLAG_PLAINTEXT, raw_bytes),
    };

    let checksum = fnv1a_64(&payload);
    let payload_len = u64::try_from(payload.len()).context("backup payload overflow")?;

    let mut archive = Vec::with_capacity(HEADER_LEN + payload.len());
    archive.extend_from_slice(BACKUP_MAGIC);
    archive.push(flags);
    archive.extend_from_slice(&payload_len.to_le_bytes());
    archive.extend_from_slice(&checksum.to_le_bytes());
    archive.extend_from_slice(&payload);

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, &archive)
        .with_context(|| format!("failed to write backup `{}`", output.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(output, fs::Permissions::from_mode(0o600))?;
    }

    Ok(BackupSummary {
        encrypted: encrypt_key.is_some(),
        databases: catalog.databases.len(),
        tables: snapshot.tables.len(),
        rows: total_rows,
        bytes: archive.len(),
    })
}

/// Restores a portable `HPQLBAK1` backup archive into an encrypted local `.hpqldb` database.
pub(crate) fn restore_backup(
    target_db: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    backup_key: Option<&MasterKey>,
    force: bool,
) -> Result<RestoreSummary> {
    if target_db.exists() {
        if !force {
            bail!(
                "target database `{}` already exists (pass `--force` to overwrite)",
                target_db.display()
            );
        }
        fs::remove_file(target_db).with_context(|| {
            format!(
                "failed to remove existing target database `{}`",
                target_db.display()
            )
        })?;
    }

    let raw = fs::read(backup_path)
        .with_context(|| format!("failed to read backup `{}`", backup_path.display()))?;
    if raw.len() < HEADER_LEN {
        bail!("backup archive `{}` is truncated", backup_path.display());
    }
    if &raw[..8] != BACKUP_MAGIC {
        bail!(
            "invalid backup header in `{}` (expected HPQLBAK1)",
            backup_path.display()
        );
    }

    let flags = raw[8];
    let payload_len = usize::try_from(u64::from_le_bytes([
        raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15], raw[16],
    ]))
    .context("invalid backup payload length")?;
    let expected_checksum = u64::from_le_bytes([
        raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23], raw[24],
    ]);

    if raw.len() != HEADER_LEN + payload_len {
        bail!("backup archive size mismatch (file may be truncated or corrupted)");
    }
    let payload = &raw[HEADER_LEN..];
    if fnv1a_64(payload) != expected_checksum {
        bail!("backup checksum mismatch (archive is corrupted or tampered)");
    }

    let (was_encrypted, plain_bytes) = match flags {
        FLAG_PLAINTEXT => (false, payload.to_vec()),
        FLAG_ENCRYPTED => {
            let key = backup_key.ok_or_else(|| {
                anyhow::anyhow!(
                    "backup `{}` is encrypted — provide `--backup-key-file` or `--key-file`",
                    backup_path.display()
                )
            })?;
            let plain = PageCipher::new(key)
                .decrypt_page(BACKUP_AAD_ID, payload)
                .context("backup decryption failed (wrong key or tampered archive)")?;
            (true, plain)
        }
        other => bail!("unsupported backup flags 0x{other:02X}"),
    };

    let snapshot: BackupSnapshot =
        postcard::from_bytes(&plain_bytes).context("failed to decode backup snapshot payload")?;
    if snapshot.version != 1 {
        bail!("unsupported backup snapshot version {}", snapshot.version);
    }

    if let Some(parent) = target_db.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let storage = Arc::new(RedbStorage::open_encrypted(target_db, target_db_key)?);
    let engine = Engine::open(storage)?;

    let db_count = snapshot.catalog.databases.len();
    let table_data: Vec<(String, String, Vec<RowMap>)> = snapshot
        .tables
        .into_iter()
        .map(|t| (t.database, t.table, t.rows))
        .collect();
    let (tables, rows) = engine.restore_snapshot(snapshot.catalog, table_data)?;

    Ok(RestoreSummary {
        was_encrypted,
        databases: db_count,
        tables,
        rows,
    })
}

/// Deterministic 64-bit FNV-1a checksum for fast archive corruption detection.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use hpql_core::Value;
    use hpql_engine::{Params, QueryResult, Session};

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
        assert!(restore_backup(&wrong_restore, &new_db_key, &enc_bak, Some(&src_key), false).is_err());

        // Restore encrypted backup into a brand-new DB encrypted with `new_db_key`!
        let restored_db = dir.path().join("restored_from_enc.hpqldb");
        let rsum = restore_backup(&restored_db, &new_db_key, &enc_bak, Some(&backup_key), false)?;
        assert!(rsum.was_encrypted);
        assert_eq!(rsum.rows, 1);

        // Verify restored DB has data, secondary index, and users intact!
        let reopened = Engine::open(Arc::new(RedbStorage::open_encrypted(&restored_db, &new_db_key)?))?;
        let mut s = Session::default();
        s.database = "app".to_owned();
        let QueryResult::Rows { rows, .. } = reopened.execute_str(
            &mut s,
            "GET notes WHERE tag = 'secret' SELECT id, body;",
            &Params::new(),
        )? else {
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
        let psum = restore_backup(&restored_plain, &new_db_key, &plain_bak, None, false)?;
        assert!(!psum.was_encrypted);
        assert_eq!(psum.rows, 1);

        // Tamper 1 byte in unencrypted backup -> checksum must reject!
        let mut corrupted = fs::read(&plain_bak)?;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        fs::write(&plain_bak, corrupted)?;
        assert!(restore_backup(&restored_plain, &new_db_key, &plain_bak, None, true).is_err());
        Ok(())
    }
}

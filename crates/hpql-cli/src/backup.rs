#![forbid(unsafe_code)]

//! Authenticated streaming archives and compatibility with HPQLBAK1/2.

mod legacy;
mod schema;
use hpql_engine::catalog::DatabaseMeta;

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use hpql_core::HpqlError;
use hpql_crypto::{MasterKey, PageCipher};
use hpql_engine::{Catalog, Engine, RowMap, exec::Snapshot};
use hpql_storage::{MultiDbStorage, RedbStorage};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::output::Output;

const MAGIC: &[u8; 8] = b"HPQLBAK4";
const V3_MAGIC: &[u8; 8] = b"HPQLBAK3";
const V2_MAGIC: &[u8; 8] = b"HPQLBAK2";
const LEGACY_MAGIC: &[u8; 8] = b"HPQLBAK1";
const BACKUP_AAD_ID: u64 = 0x4241_434B_5550_0001;
const TAG_BYTES: usize = 16;
const MAX_FRAME: usize = 64 * 1024 * 1024;
const BATCH_BYTES: usize = 1024 * 1024;
const BATCH_ROWS: usize = 1024;

#[derive(Debug, Serialize, Deserialize)]
struct TableSnapshot {
    database: String,
    table: String,
    rows: Vec<RowMap>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupSnapshot<C> {
    version: u32,
    catalog: C,
    tables: Vec<TableSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackupSummary {
    pub encrypted: bool,
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoreSummary {
    pub(crate) changes: Option<schema::Changes>,
    pub was_encrypted: bool,
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
}

pub(crate) fn create_backup(
    engine: &Engine,
    output: &Path,
    encrypt_key: Option<&MasterKey>,
) -> Result<BackupSummary> {
    let mut staged = Output::new(output)?;
    let snapshot = engine.snapshot()?;
    let mut out = BufWriter::new(staged.file.as_file_mut());
    let (tables, rows) = if let Some(key) = encrypt_key {
        write_stream(&snapshot, &mut out, key)?
    } else {
        write_plain(&snapshot, &mut out)?
    };
    out.flush()?;
    drop(out);
    let bytes = staged.file.as_file().metadata()?.len();
    staged.publish()?;
    Ok(BackupSummary {
        encrypted: encrypt_key.is_some(),
        databases: snapshot.catalog().databases.len(),
        tables,
        rows,
        bytes,
    })
}

fn write_frame(out: &mut impl Write, sealed: &[u8]) -> Result<()> {
    ensure!(
        sealed.len() <= MAX_FRAME + TAG_BYTES,
        "backup record exceeds 64 MiB"
    );
    out.write_all(&u32::try_from(sealed.len())?.to_le_bytes())?;
    out.write_all(sealed)?;
    Ok(())
}

fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    reader
        .read_exact(&mut len)
        .context("missing or truncated backup frame")?;
    let len = u32::from_le_bytes(len) as usize;
    ensure!(
        (TAG_BYTES..=MAX_FRAME + TAG_BYTES).contains(&len),
        "invalid backup frame length"
    );
    let mut sealed = Vec::new();
    reader.take(len as u64).read_to_end(&mut sealed)?;
    ensure!(sealed.len() == len, "truncated backup record");
    Ok(sealed)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes).context("invalid backup record")?;
    ensure!(rest.is_empty(), "trailing bytes in backup record");
    Ok(value)
}

fn storage_error(error: impl std::fmt::Display) -> HpqlError {
    HpqlError::Storage(error.to_string())
}

// RustCrypto STREAM binds order and the final flag to each authentication tag.
// The catalog determines table order. An empty frame terminates each table.
fn write_stream(
    snapshot: &Snapshot,
    out: &mut impl Write,
    key: &MasterKey,
) -> Result<(usize, usize)> {
    let (nonce, mut stream) = key.archive_encryptor_v4()?;
    out.write_all(MAGIC)?;
    out.write_all(&nonce)?;
    let mut counts = (0usize, 0usize);
    {
        let mut emit = |frame: &mut Vec<u8>| -> Result<()> {
            stream
                .encrypt_next_in_place(MAGIC, frame)
                .map_err(|_| anyhow::anyhow!("backup encryption failed"))?;
            write_frame(out, frame)?;
            frame.clear();
            Ok(())
        };
        emit(&mut serde_json::to_vec(snapshot.catalog())?)?;
        let mut batch = Vec::with_capacity(BATCH_BYTES + TAG_BYTES);
        for (db, meta) in &snapshot.catalog().databases {
            for table in meta.tables.keys() {
                let mut n = 0;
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
        .encrypt_last_in_place(MAGIC, &mut footer)
        .map_err(|_| anyhow::anyhow!("backup finalization failed"))?;
    write_frame(out, &footer)?;
    Ok(counts)
}

fn restore_stream(
    engine: &Engine,
    reader: &mut impl Read,
    key: &MasterKey,
    magic: [u8; 8],
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    let mut nonce = [0; 19];
    reader.read_exact(&mut nonce)?;
    let mut stream = if &magic == MAGIC {
        key.archive_decryptor_v4(&nonce)
    } else {
        key.archive_decryptor(&nonce)
    };
    let mut next = || -> Result<Vec<u8>> {
        let mut frame = read_frame(reader)?;
        stream
            .decrypt_next_in_place(&magic, &mut frame)
            .map_err(|_| {
                anyhow::anyhow!("backup authentication failed (incorrect key or damaged archive)")
            })?;
        Ok(frame)
    };
    let mut catalog: Catalog = if &magic == V2_MAGIC {
        decode::<legacy::OldCatalog>(&next()?)?.into()
    } else {
        serde_json::from_slice(&next()?).context("invalid backup catalog")?
    };
    let changes = reference
        .map(|db| schema::reconcile(&mut catalog, db))
        .transpose()?;
    let databases = catalog.databases.len();
    let (tables, rows) = engine.restore_batches(catalog, |_, _| -> Result<_> {
        let frame = next()?;
        if frame.is_empty() {
            return Ok(None);
        }
        let mut rest = frame.as_slice();
        let mut batch = Vec::new();
        while !rest.is_empty() {
            ensure!(batch.len() < BATCH_ROWS, "too many rows in backup frame");
            let (row, tail) = postcard::take_from_bytes(rest)?;
            batch.push(row);
            rest = tail;
        }
        Ok(Some(batch))
    })?;
    let mut footer = read_frame(reader)?;
    stream
        .decrypt_last_in_place(&magic, &mut footer)
        .map_err(|_| anyhow::anyhow!("invalid backup footer"))?;
    ensure!(
        decode::<(usize, usize)>(&footer)? == (tables, rows),
        "backup counts do not match"
    );
    Ok(RestoreSummary {
        changes,
        was_encrypted: true,
        databases,
        tables,
        rows,
    })
}

// Keep the original portable checksummed format for explicit plaintext exports.
fn write_plain(snapshot: &Snapshot, out: &mut impl Write) -> Result<(usize, usize)> {
    let mut tables = Vec::new();
    let mut total = 0;
    for (db, meta) in &snapshot.catalog().databases {
        for name in meta.tables.keys() {
            let mut rows = Vec::new();
            snapshot.visit_rows(db, name, |row| {
                rows.push(row);
                Ok(())
            })?;
            total += rows.len();
            tables.push(TableSnapshot {
                database: db.clone(),
                table: name.clone(),
                rows,
            });
        }
    }
    let count = tables.len();
    let payload = postcard::to_allocvec(&BackupSnapshot {
        version: 2,
        catalog: serde_json::to_vec(snapshot.catalog())?,
        tables,
    })?;
    out.write_all(LEGACY_MAGIC)?;
    out.write_all(&[0])?;
    out.write_all(&u64::try_from(payload.len())?.to_le_bytes())?;
    out.write_all(&fnv1a_64(&payload).to_le_bytes())?;
    out.write_all(&payload)?;
    Ok((count, total))
}

fn restore_legacy(
    engine: &Engine,
    reader: &mut BufReader<File>,
    key: Option<&MasterKey>,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    let mut flags = [0];
    let mut length = [0; 8];
    let mut checksum = [0; 8];
    reader.read_exact(&mut flags)?;
    reader.read_exact(&mut length)?;
    reader.read_exact(&mut checksum)?;
    ensure!(flags[0] <= 1, "unsupported backup flags");
    let was_encrypted = flags[0] == 1;
    ensure!(
        was_encrypted || allow_plaintext,
        "plaintext backup requires --allow-plaintext and a trusted source"
    );
    let len = u64::from_le_bytes(length);
    ensure!(
        len.checked_add(25) == Some(reader.get_ref().metadata()?.len()),
        "backup size mismatch"
    );
    let mut payload = Vec::new();
    reader.take(len).read_to_end(&mut payload)?;
    ensure!(
        payload.len() as u64 == len && fnv1a_64(&payload) == u64::from_le_bytes(checksum),
        "backup checksum mismatch"
    );
    if was_encrypted {
        payload = PageCipher::new(key.context("missing backup key")?)
            .decrypt_page(BACKUP_AAD_ID, &payload)
            .context("backup decryption failed")?;
    }
    let (version, _) = postcard::take_from_bytes::<u32>(&payload)?;
    let (mut catalog, tables): (Catalog, _) = match version {
        1 => {
            let old: BackupSnapshot<legacy::OldCatalog> = decode(&payload)?;
            (old.catalog.into(), old.tables)
        }
        2 => {
            let snapshot: BackupSnapshot<Vec<u8>> = decode(&payload)?;
            (serde_json::from_slice(&snapshot.catalog)?, snapshot.tables)
        }
        _ => bail!("unsupported backup snapshot version"),
    };
    drop(payload);
    let changes = reference
        .map(|db| schema::reconcile(&mut catalog, db))
        .transpose()?;
    let databases = catalog.databases.len();
    let data = tables
        .into_iter()
        .map(|t| (t.database, t.table, t.rows))
        .collect();
    let (tables, rows) = engine.restore_snapshot(catalog, data)?;
    Ok(RestoreSummary {
        changes,
        was_encrypted,
        databases,
        tables,
        rows,
    })
}

pub(crate) fn restore_backup(
    target_db: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    backup_key: Option<&MasterKey>,
    force: bool,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    ensure!(
        reference.is_none() || (!force && !allow_plaintext),
        "schema migration requires an encrypted archive and a new target"
    );
    let source = File::open(backup_path)
        .with_context(|| format!("failed to open backup `{}`", backup_path.display()))?;
    ensure!(
        source.metadata()?.is_file(),
        "expected a regular backup file"
    );
    let mut reader = BufReader::new(source);
    let mut magic = [0; 8];
    reader
        .read_exact(&mut magic)
        .context("truncated backup header")?;
    let staged = Output::database(target_db, force)?;
    let summary = {
        let storage = RedbStorage::initialize_encrypted(staged.file.reopen()?, target_db_key)?;
        let engine = Engine::open(Arc::new(storage))?;
        let summary = match &magic {
            MAGIC | V3_MAGIC | V2_MAGIC => restore_stream(
                &engine,
                &mut reader,
                backup_key.context("missing backup key")?,
                magic,
                reference,
            )?,
            LEGACY_MAGIC => {
                restore_legacy(&engine, &mut reader, backup_key, allow_plaintext, reference)?
            }
            _ => bail!("invalid backup header"),
        };
        ensure!(reader.read(&mut [0])? == 0, "trailing bytes after backup");
        summary
    };
    RedbStorage::verify_staged(staged.file.path(), target_db_key)?;
    staged.publish()?;
    Ok(summary)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrateSummary {
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
}

fn prepare_staging_dir(target_dir: &Path) -> Result<tempfile::TempDir> {
    ensure!(
        !target_dir.try_exists()?,
        "target directory `{}` already exists",
        target_dir.display()
    );
    let parent = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent directory `{}`", parent.display()))?;
    let staged = tempfile::Builder::new()
        .prefix(".hpql-stage-")
        .tempdir_in(parent)
        .context("failed to create staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(staged)
}

fn publish_staging_dir(staged: tempfile::TempDir, target_dir: &Path) -> Result<()> {
    let staged_path = staged.keep();
    if let Err(err) = std::fs::rename(&staged_path, target_dir) {
        let _ = std::fs::remove_dir_all(&staged_path);
        return Err(err).with_context(|| {
            format!(
                "failed to publish `{}` -> `{}`",
                staged_path.display(),
                target_dir.display()
            )
        });
    }
    if let Some(parent) = target_dir.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Restores a backup archive into a fresh multi-database directory (`system.hpqldb` + `databases/*.hpqldb`).
pub(crate) fn restore_backup_multi_db(
    target_dir: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    backup_key: Option<&MasterKey>,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    ensure!(
        reference.is_none() || !allow_plaintext,
        "schema migration requires an encrypted archive"
    );
    let source = File::open(backup_path)
        .with_context(|| format!("failed to open backup `{}`", backup_path.display()))?;
    ensure!(
        source.metadata()?.is_file(),
        "expected a regular backup file"
    );
    let mut reader = BufReader::new(source);
    let mut magic = [0; 8];
    reader
        .read_exact(&mut magic)
        .context("truncated backup header")?;
    let staged = prepare_staging_dir(target_dir)?;
    let summary = {
        let storage = MultiDbStorage::open_encrypted(staged.path(), target_db_key, 128 << 20)?;
        let engine = Engine::open(Arc::new(storage))?;
        let summary = match &magic {
            MAGIC | V3_MAGIC | V2_MAGIC => restore_stream(
                &engine,
                &mut reader,
                backup_key.context("missing backup key")?,
                magic,
                reference,
            )?,
            LEGACY_MAGIC => {
                restore_legacy(&engine, &mut reader, backup_key, allow_plaintext, reference)?
            }
            _ => bail!("invalid backup header"),
        };
        ensure!(reader.read(&mut [0])? == 0, "trailing bytes after backup");
        summary
    };
    MultiDbStorage::verify_staged_dir(staged.path(), target_db_key)?;
    publish_staging_dir(staged, target_dir)?;
    Ok(summary)
}

/// Streams a legacy single-file `.hpqldb` database into a verified multi-DB directory
/// (`system.hpqldb` + `databases/<db>.hpqldb`), leaving the source file untouched.
pub(crate) fn migrate_single_to_multi_db(
    from_file: &Path,
    to_dir: &Path,
    key: &MasterKey,
) -> Result<MigrateSummary> {
    ensure!(
        from_file.is_file(),
        "source `{}` must be an existing legacy .hpqldb file",
        from_file.display()
    );
    let staged = prepare_staging_dir(to_dir)?;
    let (databases, tables, rows) = {
        let src_engine = Engine::open(Arc::new(RedbStorage::open_existing(from_file, key)?))?;
        let snapshot = src_engine.snapshot()?;
        let db_count = snapshot.catalog().databases.len();
        let dst_storage = MultiDbStorage::open_encrypted(staged.path(), key, 128 << 20)?;
        let dst_engine = Engine::open(Arc::new(dst_storage))?;
        let (tables, rows) = dst_engine.migrate_from_snapshot(&snapshot)?;
        (db_count, tables, rows)
    };
    MultiDbStorage::verify_staged_dir(staged.path(), key)?;
    publish_staging_dir(staged, to_dir)?;
    Ok(MigrateSummary {
        databases,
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
mod tests;

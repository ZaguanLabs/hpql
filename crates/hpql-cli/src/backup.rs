#![forbid(unsafe_code)]

//! Authenticated streaming archives (`HPQLBAK5`, `HPQLDIF1`, `HPQLIDX1`) and
//! backward compatibility with `HPQLBAK4`/`3`/`2`/`1`.

mod diff;
mod format;
mod legacy;
mod schema;
mod stream;

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use hpql_core::HpqlError;
use hpql_crypto::{MasterKey, PageCipher, random_archive_id};
use hpql_engine::catalog::DatabaseMeta;
use hpql_engine::{Catalog, Engine, RowMap, exec::Snapshot};
use hpql_storage::{MultiDbStorage, RedbStorage};
use serde::{Deserialize, Serialize};

use crate::output::Output;

pub(crate) use diff::{create_diff_backup, merge_backups};

use diff::restore_from_cursor;
use format::{
    BACKUP_AAD_ID, BATCH_BYTES, BATCH_ROWS, DIFF_MAGIC, INDEX_MAGIC, LEGACY_MAGIC, MAGIC,
    MasterFooter, StateHasher, V2_MAGIC, V3_MAGIC, V4_MAGIC, V5_DOMAIN, decode,
    encode_canonical_row_into, row_digest, v5_aad,
};
use stream::{ArchiveCursor, DiffReader, IndexWriter, MasterReader, StreamWriter};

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
    pub index_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiffBackupSummary {
    pub databases: usize,
    pub tables: usize,
    pub unchanged_tables: usize,
    pub patched_tables: usize,
    pub replaced_tables: usize,
    pub upserts: usize,
    pub deletes: usize,
    pub total_rows: usize,
    pub bytes: u64,
    pub index_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeSummary {
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
    pub bytes: u64,
    pub index_bytes: Option<u64>,
    pub diffs_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoreSummary {
    pub(crate) changes: Option<schema::Changes>,
    pub was_encrypted: bool,
    pub databases: usize,
    pub tables: usize,
    pub rows: usize,
}

fn storage_error(error: impl std::fmt::Display) -> HpqlError {
    HpqlError::Storage(error.to_string())
}

#[cfg(test)]
pub(crate) fn create_backup(
    engine: &Engine,
    output: &Path,
    encrypt_key: Option<&MasterKey>,
) -> Result<BackupSummary> {
    create_backup_with_options(engine, output, encrypt_key, None, true)
}

pub(crate) fn create_backup_with_options(
    engine: &Engine,
    output: &Path,
    encrypt_key: Option<&MasterKey>,
    write_index: Option<&Path>,
    compress: bool,
) -> Result<BackupSummary> {
    ensure!(
        encrypt_key.is_some() || write_index.is_none(),
        "`--write-index` requires an encrypted backup"
    );
    if let Some(idx) = write_index {
        ensure!(
            idx != output,
            "output path and `--write-index` path must be distinct"
        );
    }

    let mut staged = Output::new(output)?;
    let mut staged_index = write_index.map(Output::new).transpose()?;
    let snapshot = engine.snapshot()?;
    let mut out = BufWriter::new(staged.file.as_file_mut());

    let (tables, rows, index_bytes) = if let Some(key) = encrypt_key {
        if let Some(idx_stage) = staged_index.as_mut() {
            let mut idx_out = BufWriter::new(idx_stage.file.as_file_mut());
            let (tables, rows) =
                write_stream(&snapshot, &mut out, key, Some(&mut idx_out), compress)?;
            idx_out.flush()?;
            drop(idx_out);
            let idx_len = idx_stage.file.as_file().metadata()?.len();
            (tables, rows, Some(idx_len))
        } else {
            let (tables, rows) = write_stream::<_, File>(&snapshot, &mut out, key, None, compress)?;
            (tables, rows, None)
        }
    } else {
        let (tables, rows) = write_plain(&snapshot, &mut out)?;
        (tables, rows, None)
    };

    out.flush()?;
    drop(out);
    let bytes = staged.file.as_file().metadata()?.len();
    staged.publish()?;
    if let Some(idx_stage) = staged_index {
        idx_stage.publish()?;
    }

    Ok(BackupSummary {
        encrypted: encrypt_key.is_some(),
        databases: snapshot.catalog().databases.len(),
        tables,
        rows,
        bytes,
        index_bytes,
    })
}

// RustCrypto STREAM binds order, header AAD (`HPQLBAK5 || archive_id`), and the final flag
// to each authentication tag. Catalog determines table order; rows are positional & sorted by PK.
fn write_stream<W: Write, I: Write>(
    snapshot: &Snapshot,
    out: &mut W,
    key: &MasterKey,
    index_out: Option<&mut I>,
    compress: bool,
) -> Result<(usize, usize)> {
    let archive_id = random_archive_id()?;
    let (nonce, stream) = key.archive_encryptor_with_domain(V5_DOMAIN)?;
    out.write_all(MAGIC)?;
    out.write_all(&archive_id)?;
    out.write_all(&nonce)?;

    let mut writer = StreamWriter::new(out, stream, v5_aad(&archive_id).to_vec(), compress);
    let catalog_json = serde_json::to_vec(snapshot.catalog())?;
    writer.write_next(&catalog_json)?;

    let mut index_writer = index_out
        .map(|io| IndexWriter::create(io, key, archive_id, &catalog_json, compress))
        .transpose()?;
    let mut hasher = StateHasher::new(&catalog_json);
    let mut counts = (0usize, 0usize);
    let mut batch = Vec::with_capacity(BATCH_BYTES.min(64 * 1024));
    let mut canonical = Vec::with_capacity(256);

    for (db, meta) in &snapshot.catalog().databases {
        for (table_name, table_def) in &meta.tables {
            hasher.begin_table(db, table_name)?;
            if let Some(idx) = &mut index_writer {
                idx.begin_table();
            }
            batch.clear();
            let mut n = 0usize;
            let mut visitor_err: Option<anyhow::Error> = None;

            let visit_res = snapshot.visit_rows_with_keys(db, table_name, |pk, row| {
                let step = (|| -> Result<()> {
                    encode_canonical_row_into(table_def, &row, &mut canonical)?;
                    let digest = row_digest(&canonical);
                    hasher.feed_row(pk, &digest)?;
                    if let Some(idx) = &mut index_writer {
                        idx.push(pk, digest)?;
                    }
                    if n > 0 && (n == BATCH_ROWS || batch.len() + canonical.len() > BATCH_BYTES) {
                        writer.write_next(&batch)?;
                        batch.clear();
                        n = 0;
                    }
                    batch.extend_from_slice(&canonical);
                    n += 1;
                    counts.1 += 1;
                    Ok(())
                })();
                if let Err(err) = step {
                    visitor_err = Some(err);
                    return Err(storage_error("backup stream aborted"));
                }
                Ok(())
            });
            if let Some(err) = visitor_err {
                return Err(err);
            }
            visit_res?;

            if !batch.is_empty() {
                writer.write_next(&batch)?;
                batch.clear();
            }
            writer.write_next(&[])?;
            hasher.end_table()?;
            if let Some(idx) = &mut index_writer {
                idx.end_table()?;
            }
            counts.0 += 1;
        }
    }

    let state_hash = hasher.finish()?;
    let footer = postcard::to_allocvec(&MasterFooter {
        tables: counts.0,
        rows: counts.1,
        state_hash,
    })?;
    let _ = writer.finish(&footer)?;
    if let Some(idx) = index_writer {
        let _ = idx.finish(state_hash)?;
    }
    Ok(counts)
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
    ensure!(reader.read(&mut [0])? == 0, "trailing bytes after backup");
    Ok(RestoreSummary {
        changes,
        was_encrypted,
        databases,
        tables,
        rows,
    })
}

fn restore_into_engine(
    engine: &Engine,
    mut reader: BufReader<File>,
    magic: [u8; 8],
    apply: &[PathBuf],
    backup_key: Option<&MasterKey>,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    match &magic {
        MAGIC | V4_MAGIC | V3_MAGIC | V2_MAGIC => {
            let key = backup_key.context("missing backup key")?;
            let mut cursor = ArchiveCursor::Master(Box::new(MasterReader::from_reader(
                Box::new(reader),
                magic,
                key,
            )?));
            for diff_path in apply {
                let diff = DiffReader::open_path(diff_path, key)?;
                cursor = cursor.apply_diff(diff)?;
            }
            restore_from_cursor(engine, cursor, reference)
        }
        LEGACY_MAGIC => {
            ensure!(
                apply.is_empty(),
                "`--apply` is not supported with legacy `HPQLBAK1` archives"
            );
            restore_legacy(engine, &mut reader, backup_key, allow_plaintext, reference)
        }
        DIFF_MAGIC => bail!(
            "cannot restore a diff archive (`HPQLDIF1`) directly; pass the master backup and `--apply <diff>`"
        ),
        INDEX_MAGIC => bail!(
            "cannot restore from a snapshot index (`HPQLIDX1`); pass the master backup archive"
        ),
        _ => bail!("invalid backup header"),
    }
}

#[cfg(test)]
pub(crate) fn restore_backup(
    target_db: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    backup_key: Option<&MasterKey>,
    force: bool,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    restore_backup_chain(
        target_db,
        target_db_key,
        backup_path,
        &[],
        backup_key,
        force,
        allow_plaintext,
        reference,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_backup_chain(
    target_db: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    apply: &[PathBuf],
    backup_key: Option<&MasterKey>,
    force: bool,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    ensure!(
        reference.is_none() || (!force && !allow_plaintext),
        "schema migration requires an encrypted archive and a new target"
    );
    ensure!(
        apply.is_empty() || !allow_plaintext,
        "`--apply` requires encrypted archives"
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
        restore_into_engine(
            &engine,
            reader,
            magic,
            apply,
            backup_key,
            allow_plaintext,
            reference,
        )?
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
#[cfg(test)]
pub(crate) fn restore_backup_multi_db(
    target_dir: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    backup_key: Option<&MasterKey>,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    restore_backup_multi_db_chain(
        target_dir,
        target_db_key,
        backup_path,
        &[],
        backup_key,
        allow_plaintext,
        reference,
    )
}

/// Restores a master backup archive plus optional `HPQLDIF1` diff chain into a fresh
/// multi-database directory (`system.hpqldb` + `databases/*.hpqldb`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_backup_multi_db_chain(
    target_dir: &Path,
    target_db_key: &MasterKey,
    backup_path: &Path,
    apply: &[PathBuf],
    backup_key: Option<&MasterKey>,
    allow_plaintext: bool,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    ensure!(
        reference.is_none() || !allow_plaintext,
        "schema migration requires an encrypted archive"
    );
    ensure!(
        apply.is_empty() || !allow_plaintext,
        "`--apply` requires encrypted archives"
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
        restore_into_engine(
            &engine,
            reader,
            magic,
            apply,
            backup_key,
            allow_plaintext,
            reference,
        )?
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

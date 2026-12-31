//! Differential/incremental backup creation (`HPQLDIF1`), single-pass streaming chain restore,
//! and offline synthetic master consolidation (`backup-merge`).

use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use hpql_core::HpqlError;
use hpql_crypto::{MasterKey, random_archive_id};
use hpql_engine::Engine;
use hpql_engine::catalog::DatabaseMeta;

use crate::output::Output;

use super::format::{
    BATCH_BYTES, BATCH_ROWS, DIFF_DOMAIN, DIFF_MAGIC, DiffFooter, DiffOpRef, MAGIC, MasterFooter,
    StateHasher, TableDeltaMode, V5_DOMAIN, decode_canonical_row_values, diff_aad,
    encode_canonical_row_into, row_digest, same_row_layout, v5_aad, values_to_row_map,
};
use super::schema;
use super::stream::{ArchiveCursor, BaseDigestSource, IndexWriter, StreamWriter};
use super::{DiffBackupSummary, MergeSummary, RestoreSummary};

fn storage_error(error: impl std::fmt::Display) -> HpqlError {
    HpqlError::Storage(error.to_string())
}

fn ensure_distinct_outputs(output: &Path, write_index: Option<&Path>) -> Result<()> {
    if let Some(idx) = write_index {
        ensure!(
            idx != output,
            "output path and `--write-index` path must be distinct"
        );
    }
    Ok(())
}

/// Creates an encrypted `HPQLDIF1` differential or incremental backup by streaming-merging
/// `engine.snapshot()` against `base` (either a full archive/chain or a compact `.hpqlidx`)
/// in O(1) memory.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn create_diff_backup(
    engine: &Engine,
    output: &Path,
    base: &Path,
    base_apply: &[PathBuf],
    backup_key: &MasterKey,
    write_index: Option<&Path>,
    compress: bool,
) -> Result<DiffBackupSummary> {
    ensure_distinct_outputs(output, write_index)?;
    let mut staged = Output::new(output)?;
    let mut staged_index = write_index.map(Output::new).transpose()?;

    let (
        databases,
        tables,
        unchanged_tables,
        patched_tables,
        replaced_tables,
        total_upserts,
        total_deletes,
        total_rows,
    ) = {
        let mut base_source = BaseDigestSource::open(base, base_apply, backup_key)?;
        let snapshot = engine.snapshot()?;
        let catalog = snapshot.catalog();
        let catalog_json = serde_json::to_vec(catalog)?;

        let archive_id = random_archive_id()?;
        let base_archive_id = base_source.archive_id();
        let (nonce, stream) = backup_key.archive_encryptor_with_domain(DIFF_DOMAIN)?;

        let mut out = BufWriter::new(staged.file.as_file_mut());
        out.write_all(DIFF_MAGIC)?;
        out.write_all(&archive_id)?;
        out.write_all(&base_archive_id)?;
        out.write_all(&nonce)?;
        let mut writer = StreamWriter::new(
            out,
            stream,
            diff_aad(&archive_id, &base_archive_id).to_vec(),
            compress,
        );
        writer.write_next(&catalog_json)?;

        let mut index_writer = if let Some(idx_stage) = staged_index.as_mut() {
            let idx_out = BufWriter::new(idx_stage.file.as_file_mut());
            Some(IndexWriter::create(
                idx_out,
                backup_key,
                archive_id,
                &catalog_json,
                compress,
            )?)
        } else {
            None
        };

        let mut target_hasher = StateHasher::new(&catalog_json);
        let mut tables = 0usize;
        let mut unchanged_tables = 0usize;
        let mut replaced_tables = 0usize;
        let mut patched_tables = 0usize;
        let mut total_upserts = 0usize;
        let mut total_deletes = 0usize;
        let mut total_rows = 0usize;
        let mut batch = Vec::with_capacity(BATCH_BYTES.min(64 * 1024));

        for (db, meta) in &catalog.databases {
            for (table_name, table_def) in &meta.tables {
                let can_patch = base_source
                    .catalog()
                    .databases
                    .get(db)
                    .and_then(|d| d.tables.get(table_name))
                    .is_some_and(|base_tbl| same_row_layout(base_tbl, table_def));
                let mode = if can_patch {
                    TableDeltaMode::Patch
                } else {
                    TableDeltaMode::Replace
                };
                writer.write_next(&postcard::to_allocvec(&mode)?)?;
                target_hasher.begin_table(db, table_name)?;
                if let Some(idx) = &mut index_writer {
                    idx.begin_table();
                }
                batch.clear();
                let mut batch_count = 0usize;
                let mut canonical = Vec::with_capacity(256);

                match mode {
                    TableDeltaMode::Replace => {
                        if base_source.skip_to_table(db, table_name)? {
                            while base_source.next_digest()?.is_some() {}
                        }
                        let mut visitor_err: Option<anyhow::Error> = None;
                        let visit_res = snapshot.visit_rows_with_keys(db, table_name, |pk, row| {
                            let step = (|| -> Result<()> {
                                encode_canonical_row_into(table_def, &row, &mut canonical)?;
                                let digest = row_digest(&canonical);
                                target_hasher.feed_row(pk, &digest)?;
                                if let Some(idx) = &mut index_writer {
                                    idx.push(pk, digest)?;
                                }
                                if batch_count > 0
                                    && (batch_count == BATCH_ROWS
                                        || batch.len() + canonical.len() > BATCH_BYTES)
                                {
                                    writer.write_next(&batch)?;
                                    batch.clear();
                                    batch_count = 0;
                                }
                                batch.extend_from_slice(&canonical);
                                batch_count += 1;
                                total_upserts += 1;
                                total_rows += 1;
                                Ok(())
                            })();
                            if let Err(err) = step {
                                visitor_err = Some(err);
                                return Err(storage_error("diff replace aborted"));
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
                        replaced_tables += 1;
                    }
                    TableDeltaMode::Patch => {
                        ensure!(
                            base_source.skip_to_table(db, table_name)?,
                            "base archive missing expected table `{db}.{table_name}`"
                        );
                        let mut pending_base = base_source.next_digest()?;
                        let mut table_upserts = 0usize;
                        let mut table_deletes = 0usize;
                        let mut op_buf = Vec::with_capacity(256);

                        let emit_op = |writer: &mut StreamWriter<BufWriter<&mut File>>,
                                       batch: &mut Vec<u8>,
                                       batch_count: &mut usize,
                                       op_buf: &mut Vec<u8>,
                                       op: &DiffOpRef<'_>|
                         -> Result<()> {
                            op_buf.clear();
                            let buf = std::mem::take(op_buf);
                            *op_buf =
                                postcard::to_extend(op, buf).context("failed to encode diff op")?;
                            if *batch_count > 0
                                && (*batch_count == BATCH_ROWS
                                    || batch.len() + op_buf.len() > BATCH_BYTES)
                            {
                                writer.write_next(batch)?;
                                batch.clear();
                                *batch_count = 0;
                            }
                            batch.extend_from_slice(op_buf);
                            *batch_count += 1;
                            Ok(())
                        };

                        let mut visitor_err: Option<anyhow::Error> = None;
                        let visit_res =
                            snapshot.visit_rows_with_keys(db, table_name, |curr_pk, row| {
                                let step = (|| -> Result<()> {
                                    while let Some((base_pk, _)) = pending_base.as_ref() {
                                        if base_pk.as_slice() < curr_pk {
                                            let (del_pk, _) =
                                                pending_base.take().expect("checked Some");
                                            emit_op(
                                                &mut writer,
                                                &mut batch,
                                                &mut batch_count,
                                                &mut op_buf,
                                                &DiffOpRef::Delete { pk: &del_pk },
                                            )?;
                                            table_deletes += 1;
                                            total_deletes += 1;
                                            pending_base = base_source.next_digest()?;
                                        } else {
                                            break;
                                        }
                                    }

                                    encode_canonical_row_into(table_def, &row, &mut canonical)?;
                                    let digest = row_digest(&canonical);
                                    target_hasher.feed_row(curr_pk, &digest)?;
                                    if let Some(idx) = &mut index_writer {
                                        idx.push(curr_pk, digest)?;
                                    }
                                    total_rows += 1;

                                    let needs_upsert = match pending_base.as_ref() {
                                        Some((base_pk, base_digest))
                                            if base_pk.as_slice().cmp(curr_pk)
                                                == Ordering::Equal =>
                                        {
                                            let changed = *base_digest != digest;
                                            pending_base = base_source.next_digest()?;
                                            changed
                                        }
                                        _ => true,
                                    };
                                    if needs_upsert {
                                        emit_op(
                                            &mut writer,
                                            &mut batch,
                                            &mut batch_count,
                                            &mut op_buf,
                                            &DiffOpRef::Upsert {
                                                pk: curr_pk,
                                                row: &canonical,
                                            },
                                        )?;
                                        table_upserts += 1;
                                        total_upserts += 1;
                                    }
                                    Ok(())
                                })();
                                if let Err(err) = step {
                                    visitor_err = Some(err);
                                    return Err(storage_error("diff patch aborted"));
                                }
                                Ok(())
                            });
                        if let Some(err) = visitor_err {
                            return Err(err);
                        }
                        visit_res?;

                        while let Some((del_pk, _)) = pending_base.take() {
                            emit_op(
                                &mut writer,
                                &mut batch,
                                &mut batch_count,
                                &mut op_buf,
                                &DiffOpRef::Delete { pk: &del_pk },
                            )?;
                            table_deletes += 1;
                            total_deletes += 1;
                            pending_base = base_source.next_digest()?;
                        }

                        if !batch.is_empty() {
                            writer.write_next(&batch)?;
                            batch.clear();
                        }
                        writer.write_next(&[])?;
                        if table_upserts == 0 && table_deletes == 0 {
                            unchanged_tables += 1;
                        } else {
                            patched_tables += 1;
                        }
                    }
                }

                target_hasher.end_table()?;
                if let Some(idx) = &mut index_writer {
                    idx.end_table()?;
                }
                tables += 1;
            }
        }

        let base_state_hash = base_source.finish()?;
        let target_state_hash = target_hasher.finish()?;
        let footer = postcard::to_allocvec(&DiffFooter {
            tables,
            unchanged_tables,
            replaced_tables,
            patched_tables,
            upserts: total_upserts,
            deletes: total_deletes,
            total_rows,
            base_state_hash,
            target_state_hash,
        })?;
        let mut out = writer.finish(&footer)?;
        out.flush()?;
        if let Some(idx) = index_writer {
            let mut idx_out = idx.finish(target_state_hash)?;
            idx_out.flush()?;
        }
        (
            catalog.databases.len(),
            tables,
            unchanged_tables,
            patched_tables,
            replaced_tables,
            total_upserts,
            total_deletes,
            total_rows,
        )
    };

    let bytes = staged.file.as_file().metadata()?.len();
    let index_bytes = staged_index
        .as_ref()
        .map(|s| s.file.as_file().metadata().map(|m| m.len()))
        .transpose()?;
    staged.publish()?;
    if let Some(stage) = staged_index {
        stage.publish()?;
    }

    Ok(DiffBackupSummary {
        databases,
        tables,
        unchanged_tables,
        patched_tables,
        replaced_tables,
        upserts: total_upserts,
        deletes: total_deletes,
        total_rows,
        bytes,
        index_bytes,
    })
}

/// Restores a verified [`ArchiveCursor`] (either a standalone master or a `master + diff1 + ...`
/// chain) directly into a fresh staging [`Engine`] in a single streaming pass.
pub(super) fn restore_from_cursor(
    engine: &Engine,
    mut cursor: ArchiveCursor,
    reference: Option<&DatabaseMeta>,
) -> Result<RestoreSummary> {
    let archive_catalog = cursor.catalog().clone();
    let mut target_catalog = archive_catalog.clone();
    let changes = reference
        .map(|db| schema::reconcile(&mut target_catalog, db))
        .transpose()?;
    let databases = target_catalog.databases.len();
    let mut current_table: Option<(String, String)> = None;

    let (tables, rows) = engine.restore_batches(target_catalog, |db, table| -> Result<_> {
        let need_open = match &current_table {
            Some((cur_db, cur_tbl)) => cur_db != db || cur_tbl != table,
            None => true,
        };
        if need_open {
            ensure!(
                cursor.skip_to_table(db, table)?,
                "table `{db}.{table}` missing from archive stream"
            );
            current_table = Some((db.to_owned(), table.to_owned()));
        }
        let table_def = archive_catalog
            .databases
            .get(db)
            .and_then(|d| d.tables.get(table))
            .with_context(|| format!("table `{db}.{table}` missing from archive catalog"))?;

        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        while batch.len() < BATCH_ROWS && (batch.is_empty() || batch_bytes < BATCH_BYTES) {
            let Some(row) = cursor.next_row()? else {
                break;
            };
            batch_bytes = batch_bytes.saturating_add(row.bytes.len());
            let vals = decode_canonical_row_values(table_def, &row.bytes)?;
            batch.push(values_to_row_map(table_def, vals)?);
        }
        if batch.is_empty() {
            current_table = None;
            Ok(None)
        } else {
            Ok(Some(batch))
        }
    })?;

    // Authenticate and verify every remaining frame, footer, base hash, and target state hash
    // BEFORE the caller stages/publishes the database.
    let _verified_state_hash = cursor.finish()?;

    Ok(RestoreSummary {
        changes,
        was_encrypted: true,
        databases,
        tables,
        rows,
    })
}

fn write_cursor_to_v5(
    mut cursor: ArchiveCursor,
    out_file: &mut File,
    idx_file: Option<&mut File>,
    output_key: &MasterKey,
    compress: bool,
) -> Result<(usize, usize, usize)> {
    let catalog = cursor.catalog().clone();
    let catalog_json = cursor.catalog_json().to_vec();

    let new_archive_id = random_archive_id()?;
    let (nonce, stream) = output_key.archive_encryptor_with_domain(V5_DOMAIN)?;

    let mut out = BufWriter::new(out_file);
    out.write_all(MAGIC)?;
    out.write_all(&new_archive_id)?;
    out.write_all(&nonce)?;
    let mut writer = StreamWriter::new(out, stream, v5_aad(&new_archive_id).to_vec(), compress);
    writer.write_next(&catalog_json)?;

    let mut index_writer = idx_file
        .map(|f| {
            IndexWriter::create(
                BufWriter::new(f),
                output_key,
                new_archive_id,
                &catalog_json,
                compress,
            )
        })
        .transpose()?;

    let mut tables = 0usize;
    let mut rows = 0usize;
    let mut batch = Vec::with_capacity(BATCH_BYTES.min(64 * 1024));

    for (db, meta) in &catalog.databases {
        for table_name in meta.tables.keys() {
            ensure!(
                cursor.skip_to_table(db, table_name)?,
                "table `{db}.{table_name}` missing from merged archive stream"
            );
            if let Some(idx) = &mut index_writer {
                idx.begin_table();
            }
            batch.clear();
            let mut batch_count = 0usize;

            while let Some(row) = cursor.next_row()? {
                if let Some(idx) = &mut index_writer {
                    idx.push(&row.pk, row.digest)?;
                }
                if batch_count > 0
                    && (batch_count == BATCH_ROWS || batch.len() + row.bytes.len() > BATCH_BYTES)
                {
                    writer.write_next(&batch)?;
                    batch.clear();
                    batch_count = 0;
                }
                batch.extend_from_slice(&row.bytes);
                batch_count += 1;
                rows += 1;
            }
            if !batch.is_empty() {
                writer.write_next(&batch)?;
                batch.clear();
            }
            writer.write_next(&[])?;
            if let Some(idx) = &mut index_writer {
                idx.end_table()?;
            }
            tables += 1;
        }
    }

    let verified_state_hash = cursor.finish()?;
    let footer = postcard::to_allocvec(&MasterFooter {
        tables,
        rows,
        state_hash: verified_state_hash,
    })?;
    let mut out = writer.finish(&footer)?;
    out.flush()?;
    if let Some(idx) = index_writer {
        let mut idx_out = idx.finish(verified_state_hash)?;
        idx_out.flush()?;
    }
    Ok((catalog.databases.len(), tables, rows))
}

/// Folds a master backup plus one or more `HPQLDIF1` diff archives into a standalone
/// `HPQLBAK5` master archive in pure streaming I/O (zero database open, zero index rebuild).
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_backups(
    master: &Path,
    apply: &[PathBuf],
    output: &Path,
    input_key: &MasterKey,
    output_key: &MasterKey,
    write_index: Option<&Path>,
    compress: bool,
) -> Result<MergeSummary> {
    ensure!(
        !apply.is_empty(),
        "`backup-merge` requires at least one `--apply <diff>` archive"
    );
    ensure_distinct_outputs(output, write_index)?;

    let mut staged = Output::new(output)?;
    let mut staged_index = write_index.map(Output::new).transpose()?;
    let cursor = ArchiveCursor::open_chain(master, apply, input_key)?;
    let (databases, tables, rows) = write_cursor_to_v5(
        cursor,
        staged.file.as_file_mut(),
        staged_index.as_mut().map(|s| s.file.as_file_mut()),
        output_key,
        compress,
    )?;

    let bytes = staged.file.as_file().metadata()?.len();
    let index_bytes = staged_index
        .as_ref()
        .map(|s| s.file.as_file().metadata().map(|m| m.len()))
        .transpose()?;
    staged.publish()?;
    if let Some(stage) = staged_index {
        stage.publish()?;
    }

    Ok(MergeSummary {
        databases,
        tables,
        rows,
        bytes,
        index_bytes,
        diffs_applied: apply.len(),
    })
}

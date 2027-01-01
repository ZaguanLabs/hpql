'use strict';

const { DatabaseSync } = require('node:sqlite');
const { performance } = require('node:perf_hooks');

/**
 * Pure-Rust native SQLite3-to-HPQL database migrator (bypasses `node:sqlite`, V8 allocations,
 * and N-API per-row boundary crossings via `Database.prototype.importSqliteNative`).
 */
function importSqliteNative(sqlitePath, targetPathOrDb, options = {}) {
  const { Database } = require('./index.cjs');
  const ownedTarget = typeof targetPathOrDb === 'string';
  const openOptions = options.openOptions ?? {
    encryption: { mode: 'none' },
    durability: 'none',
    strictIndexes: false,
    cacheBytes: 0,
    searchCacheBytes: 0,
  };
  const dst = ownedTarget ? Database.open(targetPathOrDb, openOptions) : targetPathOrDb;
  const prevDurability = !ownedTarget ? dst.durability : null;
  if (prevDurability !== null && prevDurability !== 'none') {
    dst.setDurability('none');
  }

  try {
    const nativeOpts = {
      flushBytes: options.flushBytes,
      batchRows: options.batchRows ?? options.chunkSize,
      compact: options.compact !== false,
    };
    return dst.importSqliteNative(sqlitePath, nativeOpts);
  } finally {
    if (ownedTarget) {
      dst.close();
    } else if (prevDurability !== null && prevDurability !== 'none') {
      dst.setDurability(prevDurability);
    }
  }
}

/**
 * Non-blocking async version of {@link importSqliteNative} executing the pure-Rust SQLite3
 * B-tree + WAL reader and parallel BulkLoader entirely on a background worker thread.
 */
async function importSqliteNativeAsync(sqlitePath, targetPathOrDb, options = {}) {
  const { Database } = require('./index.cjs');
  const ownedTarget = typeof targetPathOrDb === 'string';
  const openOptions = options.openOptions ?? {
    encryption: { mode: 'none' },
    durability: 'none',
    strictIndexes: false,
    cacheBytes: 0,
    searchCacheBytes: 0,
  };
  const dst = ownedTarget ? Database.open(targetPathOrDb, openOptions) : targetPathOrDb;
  const prevDurability = !ownedTarget ? dst.durability : null;
  if (prevDurability !== null && prevDurability !== 'none') {
    dst.setDurability('none');
  }

  try {
    const nativeOpts = {
      flushBytes: options.flushBytes,
      batchRows: options.batchRows ?? options.chunkSize,
      compact: options.compact !== false,
    };
    return await dst.importSqliteNativeAsync(sqlitePath, nativeOpts);
  } finally {
    if (ownedTarget) {
      dst.close();
    } else if (prevDurability !== null && prevDurability !== 'none') {
      dst.setDurability(prevDurability);
    }
  }
}

/**
 * Streaming SQLite-to-HPQL database migrator.
 *
 * Uses the pure-Rust native SQLite3 B-tree + WAL reader by default (5-10x faster than
 * `node:sqlite` + N-API row crossing). Pass `{ engine: 'node:sqlite' }` to force the
 * `node:sqlite` JS fallback path (which also creates indexes & virtual tables before bulk load).
 */
function importSqlite(sqlitePath, targetPathOrDb, options = {}) {
  if (options.engine !== 'node:sqlite') {
    return importSqliteNative(sqlitePath, targetPathOrDb, options);
  }
  return importSqliteViaNodeSqlite(sqlitePath, targetPathOrDb, options);
}

function importSqliteViaNodeSqlite(sqlitePath, targetPathOrDb, options = {}) {
  const { Database } = require('./index.cjs');
  const t0 = performance.now();
  const batchRows = Math.max(100, Number(options.batchRows ?? options.chunkSize ?? 16384));
  const flushBytes = Math.max(1024 * 1024, Number(options.flushBytes ?? 128 * 1024 * 1024));
  const shouldCompact = options.compact !== false;

  const src = new DatabaseSync(sqlitePath, { readOnly: true });
  const ownedTarget = typeof targetPathOrDb === 'string';
  const openOptions = options.openOptions
    ? { ...options.openOptions, durability: 'none' }
    : { encryption: { mode: 'none' }, durability: 'none', strictIndexes: false };
  const dst = ownedTarget ? Database.open(targetPathOrDb, openOptions) : targetPathOrDb;
  const prevDurability = !ownedTarget ? dst.durability : null;
  if (prevDurability !== null && prevDurability !== 'none') {
    dst.setDurability('none');
  }

  let tableCount = 0;
  let indexCount = 0;
  let triggerCount = 0;
  let totalRows = 0;

  try {
    const masterRows = src
      .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'")
      .all();

    const rawTables = [];
    const virtualTables = [];
    const virtualTableNames = new Set();
    const indexes = [];
    const triggers = [];

    for (const row of masterRows) {
      if (row.type === 'table') {
        if (/^\s*CREATE\s+VIRTUAL\s+TABLE\b/i.test(row.sql)) {
          virtualTables.push(row);
          virtualTableNames.add(row.name);
        } else {
          rawTables.push(row);
        }
      } else if (row.type === 'index') {
        indexes.push(row);
      } else if (row.type === 'trigger') {
        triggers.push(row);
      }
    }

    const isShadowTable = (name) => {
      for (const vtab of virtualTableNames) {
        if (
          name === `${vtab}_data` ||
          name === `${vtab}_idx` ||
          name === `${vtab}_content` ||
          name === `${vtab}_docsize` ||
          name === `${vtab}_config` ||
          name === `${vtab}_segments` ||
          name === `${vtab}_segdir` ||
          name === `${vtab}_stat`
        ) {
          return true;
        }
      }
      return false;
    };

    const physicalTables = rawTables.filter((t) => !isShadowTable(t.name));
    const quoteIdent = (name) => `"${name.replace(/"/g, '""')}"`;

    const copyTableRows = (tbl, loader, { isVirtual }) => {
      const quotedName = quoteIdent(tbl.name);
      const dstInfo = dst.querySql(`PRAGMA table_info(${quotedName})`);
      const srcInfo = src.prepare(`PRAGMA table_info(${quotedName})`).all();
      const dstCols = dstInfo.map((c) => c.name);
      const srcCols = srcInfo.map((c) => c.name);
      if (srcCols.length === 0) {
        return;
      }
      const withoutRowid = !isVirtual && /\bWITHOUT\s+ROWID\b/i.test(tbl.sql);
      const srcColsLower = new Set(srcCols.map((c) => c.toLowerCase()));
      const hasSrcPk = srcInfo.some((c) => c.pk > 0);
      const needsSyntheticRowid =
        ((isVirtual || (!withoutRowid && !hasSrcPk)) && !srcColsLower.has('rowid')) ||
        (dstCols.length === srcCols.length + 1 &&
          dstCols[0] === 'rowid' &&
          !srcColsLower.has('rowid'));
      const rowidAlias = !srcColsLower.has('rowid')
        ? 'rowid'
        : !srcColsLower.has('_rowid_')
          ? '_rowid_'
          : !srcColsLower.has('oid')
            ? 'oid'
            : null;

      const qCols = srcCols.map(quoteIdent).join(', ');
      const orderClause = withoutRowid || !rowidAlias ? '' : ` ORDER BY ${rowidAlias} ASC`;
      const selectSql =
        needsSyntheticRowid && rowidAlias
          ? `SELECT ${rowidAlias}, ${qCols} FROM ${quotedName}${orderClause}`
          : `SELECT ${qCols} FROM ${quotedName}${orderClause}`;

      let stmt;
      try {
        stmt = src.prepare(selectSql);
      } catch (err) {
        if (isVirtual && /cannot read from a contentless/i.test(String(err && err.message))) {
          return;
        }
        throw err;
      }
      stmt.setReturnArrays(true);
      const batch = [];
      try {
        for (const row of stmt.iterate()) {
          batch.push(row);
          totalRows += 1;
          if (batch.length >= batchRows) {
            loader.extend(tbl.name, batch);
            batch.length = 0;
            if (loader.bufferedBytes >= flushBytes) {
              loader.flushChunk();
            }
          }
        }
      } catch (err) {
        if (isVirtual && /cannot read from a contentless/i.test(String(err && err.message))) {
          return;
        }
        throw err;
      }
      if (batch.length > 0) {
        loader.extend(tbl.name, batch);
        batch.length = 0;
        if (loader.bufferedBytes >= flushBytes) {
          loader.flushChunk();
        }
      }
    };

    // 1. Create physical tables, secondary/partial/expression indexes, and virtual tables BEFORE BulkLoader
    //    so BulkLoader populates all indexes and FTS5 postings in a single parallel sorted pass.
    //    Retry tables whose REFERENCES target appears later in sqlite_master.
    let pendingTables = physicalTables.slice();
    while (pendingTables.length > 0) {
      const nextPending = [];
      let madeProgress = false;
      let lastErr = null;
      for (const tbl of pendingTables) {
        try {
          dst.executeSql(tbl.sql);
          tableCount += 1;
          madeProgress = true;
        } catch (err) {
          if (/references unknown target/i.test(String(err && err.message))) {
            lastErr = err;
            nextPending.push(tbl);
          } else {
            throw err;
          }
        }
      }
      if (!madeProgress) {
        throw lastErr;
      }
      pendingTables = nextPending;
    }
    for (const idx of indexes) {
      if (virtualTableNames.has(idx.tbl_name) || isShadowTable(idx.tbl_name)) continue;
      dst.executeSql(idx.sql);
      indexCount += 1;
    }
    const readableVirtualTables = [];
    for (const vtab of virtualTables) {
      dst.executeSql(vtab.sql);
      tableCount += 1;
      if (!/\bcontent\s*=\s*(?:''|"")/i.test(vtab.sql)) {
        readableVirtualTables.push(vtab);
      }
    }

    // 2. Stream all physical & readable virtual table rows in a single BulkLoader pass
    if (physicalTables.length > 0 || readableVirtualTables.length > 0) {
      const loader = dst.bulkLoader();
      loader._native.setSkipFkChecks(true);
      for (const tbl of physicalTables) {
        copyTableRows(tbl, loader, { isVirtual: false });
      }
      for (const vtab of readableVirtualTables) {
        copyTableRows(vtab, loader, { isVirtual: true });
      }
      loader.finish();
    }

    // 3. Create triggers AFTER bulk load so triggers do not fire on migrated rows
    for (const trg of triggers) {
      dst.executeSql(trg.sql);
      triggerCount += 1;
    }

    if (prevDurability !== null && prevDurability !== 'none') {
      dst.setDurability(prevDurability);
    }
    if (shouldCompact && dst.segmentCount() > 1) {
      dst.compact();
    }
    dst.checkpoint();

    return {
      tables: tableCount,
      indexes: indexCount,
      triggers: triggerCount,
      rows: totalRows,
      durationMs: performance.now() - t0,
    };
  } finally {
    if (prevDurability !== null && prevDurability !== 'none' && !dst.isClosed) {
      try {
        if (dst.durability !== prevDurability) {
          dst.setDurability(prevDurability);
        }
      } catch (_) {}
    }
    src.close();
    if (ownedTarget) {
      dst.close();
    }
  }
}

module.exports = { importSqlite, importSqliteNative, importSqliteNativeAsync };

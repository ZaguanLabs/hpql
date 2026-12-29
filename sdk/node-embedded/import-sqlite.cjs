'use strict';

const { DatabaseSync } = require('node:sqlite');
const { performance } = require('node:perf_hooks');

/**
 * Streaming SQLite-to-HPQL database migrator using Node's built-in `node:sqlite` (`DatabaseSync`)
 * and `@hpql/embedded`'s high-speed `BulkLoader`.
 *
 * Migrates user tables, FTS5 virtual tables, rows (in chunks), secondary/partial/expression
 * indexes, and `CREATE TRIGGER` definitions into a `.hpqldb` file or open `Database` handle.
 */
function importSqlite(sqlitePath, targetPathOrDb, options = {}) {
  const { Database } = require('./index.cjs');
  const t0 = performance.now();
  const chunkSize = Math.max(100, Number(options.chunkSize ?? 5000));
  const shouldCompact = options.compact !== false;

  const src = new DatabaseSync(sqlitePath, { readOnly: true });
  const ownedTarget = typeof targetPathOrDb === 'string';
  const dst = ownedTarget
    ? Database.open(targetPathOrDb, options.openOptions ?? { encryption: { mode: 'none' }, durability: 'normal' })
    : targetPathOrDb;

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

    // Filter out internal FTS5 / virtual shadow tables (`<vtab>_data`, `_idx`, `_content`, `_docsize`, `_config`, ...).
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
      const needsSyntheticRowid =
        dstCols.length === srcCols.length + 1 && dstCols[0] === 'rowid' && !srcCols.includes('rowid');
      const withoutRowid = !isVirtual && /\bWITHOUT\s+ROWID\b/i.test(tbl.sql);

      const qCols = srcCols.map(quoteIdent).join(', ');
      const orderClause = withoutRowid ? '' : ' ORDER BY rowid ASC';
      const selectSql = needsSyntheticRowid
        ? `SELECT rowid, ${qCols} FROM ${quotedName}${orderClause}`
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
          if (batch.length >= chunkSize) {
            loader.extend(tbl.name, batch);
            loader.flushChunk();
            batch.length = 0;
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
        loader.flushChunk();
        batch.length = 0;
      }
    };

    // 1. Create all physical tables first
    for (const tbl of physicalTables) {
      dst.executeSql(tbl.sql);
      tableCount += 1;
    }

    // 2. Stream all physical table rows via BulkLoader (preserving rowid order for non-WITHOUT ROWID tables)
    if (physicalTables.length > 0) {
      const loader = dst.bulkLoader();
      for (const tbl of physicalTables) {
        copyTableRows(tbl, loader, { isVirtual: false });
      }
      loader.finish();
    }

    // 3. Create secondary, partial, and expression indexes on physical tables
    for (const idx of indexes) {
      if (virtualTableNames.has(idx.tbl_name) || isShadowTable(idx.tbl_name)) continue;
      dst.executeSql(idx.sql);
      indexCount += 1;
    }

    // 4. Create virtual tables (e.g. FTS5) after bulk load; copy rows only for non-contentless virtual tables
    const readableVirtualTables = [];
    for (const vtab of virtualTables) {
      dst.executeSql(vtab.sql);
      tableCount += 1;
      // Contentless FTS5 tables (`content = ''` / `content = ""`) cannot be read via SELECT in SQLite.
      if (!/\bcontent\s*=\s*(?:''|"")/i.test(vtab.sql)) {
        readableVirtualTables.push(vtab);
      }
    }
    if (readableVirtualTables.length > 0) {
      const vtabLoader = dst.bulkLoader();
      for (const vtab of readableVirtualTables) {
        copyTableRows(vtab, vtabLoader, { isVirtual: true });
      }
      vtabLoader.finish();
    }

    // 5. Create triggers after physical tables, indexes, and virtual tables all exist
    for (const trg of triggers) {
      dst.executeSql(trg.sql);
      triggerCount += 1;
    }

    if (shouldCompact) {
      dst.compact();
      dst.checkpoint();
    }

    return {
      tables: tableCount,
      indexes: indexCount,
      triggers: triggerCount,
      rows: totalRows,
      durationMs: performance.now() - t0,
    };
  } finally {
    src.close();
    if (ownedTarget) {
      dst.close();
    }
  }
}

module.exports = { importSqlite };

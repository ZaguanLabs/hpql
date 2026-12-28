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

    const tables = [];
    const ftsTables = new Set();
    const indexes = [];
    const triggers = [];

    for (const row of masterRows) {
      if (row.type === 'table') {
        if (/USING\s+fts5/i.test(row.sql)) {
          ftsTables.add(row.name);
        }
        tables.push(row);
      } else if (row.type === 'index') {
        indexes.push(row);
      } else if (row.type === 'trigger') {
        triggers.push(row);
      }
    }

    // Filter out internal FTS5 shadow tables (`<fts>_data`, `_idx`, `_content`, `_docsize`, `_config`).
    const userTables = tables.filter((t) => {
      for (const fts of ftsTables) {
        if (
          t.name === `${fts}_data` ||
          t.name === `${fts}_idx` ||
          t.name === `${fts}_content` ||
          t.name === `${fts}_docsize` ||
          t.name === `${fts}_config`
        ) {
          return false;
        }
      }
      return true;
    });

    // 1. Create all tables & FTS5 virtual tables
    for (const tbl of userTables) {
      dst.executeSql(tbl.sql);
      tableCount += 1;
    }

    // 2. Stream all rows via BulkLoader
    const loader = dst.bulkLoader();
    for (const tbl of userTables) {
      const dstInfo = dst.querySql(`PRAGMA table_info("${tbl.name.replace(/"/g, '""')}")`);
      const srcInfo = src.prepare(`PRAGMA table_info("${tbl.name.replace(/"/g, '""')}")`).all();
      const dstCols = dstInfo.map((c) => c.name);
      const srcCols = srcInfo.map((c) => c.name);
      const needsSyntheticRowid =
        dstCols.length === srcCols.length + 1 && dstCols[0] === 'rowid' && !srcCols.includes('rowid');

      const qCols = srcCols.map((c) => `"${c.replace(/"/g, '""')}"`).join(', ');
      const selectSql = needsSyntheticRowid
        ? `SELECT rowid, ${qCols} FROM "${tbl.name.replace(/"/g, '""')}" ORDER BY rowid ASC`
        : `SELECT ${qCols} FROM "${tbl.name.replace(/"/g, '""')}"`;

      const stmt = src.prepare(selectSql);
      stmt.setReturnArrays(true);
      const batch = [];
      for (const row of stmt.iterate()) {
        batch.push(row);
        totalRows += 1;
        if (batch.length >= chunkSize) {
          loader.extend(tbl.name, batch);
          loader.flushChunk();
          batch.length = 0;
        }
      }
      if (batch.length > 0) {
        loader.extend(tbl.name, batch);
        loader.flushChunk();
        batch.length = 0;
      }
    }
    loader.finish();

    // 3. Create secondary, partial, and expression indexes
    for (const idx of indexes) {
      if (ftsTables.has(idx.tbl_name)) continue;
      dst.executeSql(idx.sql);
      indexCount += 1;
    }

    // 4. Create triggers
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

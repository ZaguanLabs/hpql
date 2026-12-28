#!/usr/bin/env node
/**
 * Benchmark comparing @hpql/embedded (N-API) against Node's built-in node:sqlite (DatabaseSync)
 * on bulk ingest, point reads, index range scans, full-text search, and on-disk footprint.
 */

import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';

import { Database } from '../index.mjs';

const NUM_ROWS = Number(process.env.BENCH_ROWS ?? 25_000);
const POINT_READS = Number(process.env.BENCH_READS ?? 10_000);
const RANGE_SCANS = Number(process.env.BENCH_SCANS ?? 2_000);
const FTS_QUERIES = Number(process.env.BENCH_FTS ?? 500);

function sqliteBytes(basePath) {
  let total = 0;
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      total += statSync(basePath + suffix).size;
    } catch {}
  }
  return total;
}

function makeDoc(i) {
  const words = [
    'parseSyntaxTree',
    'compressBlockLz4',
    'verifyAuthToken',
    'scheduleWorkerPool',
    'renderMarkdownChunk',
    'compactSegmentFooter',
    'executeGraphTraverse',
    'indexUnicodeTrigram',
  ];
  return `${words[i % words.length]} module_${i % 200} doc_${i} payload_data_${(i * 17) % 997}`;
}

const dir = mkdtempSync(join(tmpdir(), 'hpql-vs-sqlite-node-'));

try {
  // ---------------- @hpql/embedded ----------------
  const hpqlPath = join(dir, 'bench.hpqldb');
  const hdb = Database.open(hpqlPath, {
    encryption: { mode: 'none' },
    durability: 'normal',
    cacheBytes: 8 * 1024 * 1024,
  });
  hdb.executeBatch(`
    TABLE docs {
      id i64 PRIMARY KEY,
      bucket i64,
      title str,
      body str,
      INDEX idx_bucket (bucket, id) INCLUDE (title),
      FULLTEXT INDEX idx_fts (title WEIGHT 4, body WEIGHT 1)
    };
  `);

  const tBulkH0 = performance.now();
  const loader = hdb.bulkLoader();
  const chunk = [];
  for (let i = 0; i < NUM_ROWS; i++) {
    chunk.push([i, i % 100, `Item_${i}`, makeDoc(i)]);
    if (chunk.length === 2500) {
      loader.extend('docs', chunk);
      loader.flushChunk();
      chunk.length = 0;
    }
  }
  if (chunk.length > 0) loader.extend('docs', chunk);
  loader.finish();
  hdb.compact();
  const hpqlBulkMs = performance.now() - tBulkH0;

  const hPointStmt = hdb.prepare('GET docs WHERE id = $id SELECT id, title, body;');
  const tPtH0 = performance.now();
  for (let i = 0; i < POINT_READS; i++) {
    hPointStmt.queryOne({ id: (i * 2654435761) % NUM_ROWS });
  }
  const hpqlPointMs = performance.now() - tPtH0;

  const hPointPosStmt = hdb.prepare('GET docs WHERE id = $1 SELECT id, title, body;');
  const tPtHPos0 = performance.now();
  for (let i = 0; i < POINT_READS; i++) {
    hPointPosStmt.queryOneValues([(i * 2654435761) % NUM_ROWS]);
  }
  const hpqlPointPosMs = performance.now() - tPtHPos0;

  const hRangeStmt = hdb.prepare(
    'GET docs WHERE bucket = $b ORDER BY id ASC LIMIT 20 SELECT id, title;'
  );
  const tRngH0 = performance.now();
  for (let i = 0; i < RANGE_SCANS; i++) {
    hRangeStmt.query({ b: i % 100 });
  }
  const hpqlRangeMs = performance.now() - tRngH0;

  const hRangePosStmt = hdb.prepare(
    'GET docs WHERE bucket = $1 ORDER BY id ASC LIMIT 20 SELECT id, title;'
  );
  const tRngHPos0 = performance.now();
  for (let i = 0; i < RANGE_SCANS; i++) {
    hRangePosStmt.queryValues([i % 100]);
  }
  const hpqlRangePosMs = performance.now() - tRngHPos0;

  const ftsTerms = ['syntax tree', 'compress lz4', 'auth token', 'worker pool', 'graph traverse'];
  const tFtsH0 = performance.now();
  for (let i = 0; i < FTS_QUERIES; i++) {
    hdb.ftsSearch('docs', 'idx_fts', ftsTerms[i % ftsTerms.length], 20);
  }
  const hpqlFtsMs = performance.now() - tFtsH0;

  hdb.checkpoint();
  const hpqlBytes = statSync(hpqlPath).size;
  hdb.close();

  // ---------------- node:sqlite (DatabaseSync) ----------------
  const sqPath = join(dir, 'bench.sqlite');
  const sdb = new DatabaseSync(sqPath);
  sdb.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA cache_size = -8192;
    CREATE TABLE docs (
      id INTEGER PRIMARY KEY,
      bucket INTEGER NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL
    );
    CREATE INDEX idx_bucket ON docs (bucket, id, title);
    CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, content='docs', content_rowid='id');
  `);

  const tBulkS0 = performance.now();
  const sIns = sdb.prepare('INSERT INTO docs (id, bucket, title, body) VALUES (?, ?, ?, ?)');
  sdb.exec('BEGIN');
  for (let i = 0; i < NUM_ROWS; i++) {
    sIns.run(i, i % 100, `Item_${i}`, makeDoc(i));
  }
  sdb.exec("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')");
  sdb.exec('COMMIT');
  const sqBulkMs = performance.now() - tBulkS0;

  const sPointStmt = sdb.prepare('SELECT id, title, body FROM docs WHERE id = ?');
  const tPtS0 = performance.now();
  for (let i = 0; i < POINT_READS; i++) {
    sPointStmt.get((i * 2654435761) % NUM_ROWS);
  }
  const sqPointMs = performance.now() - tPtS0;

  const sPointArrStmt = sdb.prepare('SELECT id, title, body FROM docs WHERE id = ?');
  sPointArrStmt.setReturnArrays(true);
  const tPtSArr0 = performance.now();
  for (let i = 0; i < POINT_READS; i++) {
    sPointArrStmt.get((i * 2654435761) % NUM_ROWS);
  }
  const sqPointArrMs = performance.now() - tPtSArr0;

  const sRangeStmt = sdb.prepare(
    'SELECT id, title FROM docs WHERE bucket = ? ORDER BY id ASC LIMIT 20'
  );
  const tRngS0 = performance.now();
  for (let i = 0; i < RANGE_SCANS; i++) {
    sRangeStmt.all(i % 100);
  }
  const sqRangeMs = performance.now() - tRngS0;

  const sRangeArrStmt = sdb.prepare(
    'SELECT id, title FROM docs WHERE bucket = ? ORDER BY id ASC LIMIT 20'
  );
  sRangeArrStmt.setReturnArrays(true);
  const tRngSArr0 = performance.now();
  for (let i = 0; i < RANGE_SCANS; i++) {
    sRangeArrStmt.all(i % 100);
  }
  const sqRangeArrMs = performance.now() - tRngSArr0;

  const sFtsStmt = sdb.prepare(
    'SELECT rowid, bm25(docs_fts) AS score FROM docs_fts WHERE docs_fts MATCH ? ORDER BY score LIMIT 20'
  );
  const sqTerms = ['parseSyntaxTree', 'compressBlockLz4', 'verifyAuthToken', 'scheduleWorkerPool', 'executeGraphTraverse'];
  const tFtsS0 = performance.now();
  for (let i = 0; i < FTS_QUERIES; i++) {
    sFtsStmt.all(sqTerms[i % sqTerms.length]);
  }
  const sqFtsMs = performance.now() - tFtsS0;

  sdb.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  const sqBytes = sqliteBytes(sqPath);
  sdb.close();

  const fmt = (ms, ops) => `${ms.toFixed(1)} ms (${Math.round((ops / ms) * 1000).toLocaleString()}/s)`;
  console.log(`\n@hpql/embedded vs node:sqlite (DatabaseSync) — ${NUM_ROWS.toLocaleString()} rows`);
  console.log('='.repeat(86));
  console.log(
    `${'Benchmark'.padEnd(24)} ${'@hpql/embedded'.padEnd(28)} ${'node:sqlite'.padEnd(28)}`
  );
  console.log('-'.repeat(86));
  console.log(
    `${'Bulk ingest + FTS'.padEnd(24)} ${fmt(hpqlBulkMs, NUM_ROWS).padEnd(28)} ${fmt(sqBulkMs, NUM_ROWS).padEnd(28)}`
  );
  console.log(
    `${`Point reads obj (${POINT_READS})`.padEnd(26)} ${fmt(hpqlPointMs, POINT_READS).padEnd(28)} ${fmt(sqPointMs, POINT_READS).padEnd(28)}`
  );
  console.log(
    `${`Point reads arr (${POINT_READS})`.padEnd(26)} ${fmt(hpqlPointPosMs, POINT_READS).padEnd(28)} ${fmt(sqPointArrMs, POINT_READS).padEnd(28)}`
  );
  console.log(
    `${`Range scans obj (${RANGE_SCANS})`.padEnd(26)} ${fmt(hpqlRangeMs, RANGE_SCANS).padEnd(28)} ${fmt(sqRangeMs, RANGE_SCANS).padEnd(28)}`
  );
  console.log(
    `${`Range scans arr (${RANGE_SCANS})`.padEnd(26)} ${fmt(hpqlRangePosMs, RANGE_SCANS).padEnd(28)} ${fmt(sqRangeArrMs, RANGE_SCANS).padEnd(28)}`
  );
  console.log(
    `${`FTS queries (${FTS_QUERIES})`.padEnd(24)} ${fmt(hpqlFtsMs, FTS_QUERIES).padEnd(28)} ${fmt(sqFtsMs, FTS_QUERIES).padEnd(28)}`
  );
  console.log(
    `${'Disk footprint'.padEnd(24)} ${(hpqlBytes / (1024 * 1024)).toFixed(2).padEnd(28)} ${(sqBytes / (1024 * 1024)).toFixed(2).padEnd(28)} MiB`
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}

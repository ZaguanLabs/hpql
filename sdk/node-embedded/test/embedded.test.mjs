import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';

import {
  Database,
  HpqlError,
  PreparedSql,
  importSqlite,
  importSqliteNative,
  importSqliteNativeAsync,
} from '../index.mjs';

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'hpql-node-test-'));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function withTempDirAsync(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'hpql-node-test-'));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('@hpql/embedded', () => {
  it('supports CRUD, typed JS values (Uint8Array, Float32Array, BigInt, null), prepared statements, and queryEach', () => {
    const db = Database.inMemory();
    db.executeBatch(`
      TABLE items {
        id i64 PRIMARY KEY,
        name str,
        active bool,
        score f64,
        raw bytes,
        embedding vec<f32, 3>,
        note str?,
        INDEX idx_active (active)
      };
    `);

    const blob = new Uint8Array([1, 2, 3, 255]);
    const vec = new Float32Array([0.5, 0.25, 0.75]);
    db.execute(
      'PUT items { id: $id, name: $name, active: $active, score: $score, raw: $raw, embedding: $vec, note: $note };',
      { id: 1, name: 'alpha', active: true, score: 9.5, raw: blob, vec, note: null }
    );
    db.execute(
      'PUT items { id: $id, name: $name, active: $active, score: $score, raw: $raw, embedding: $vec, note: $note };',
      { id: 2, name: 'beta', active: true, score: 4.25, raw: new Uint8Array([9]), vec, note: 'hi' }
    );

    const stmt = db.prepare('GET items WHERE id = $id SELECT id, name, active, score, raw, embedding, note;');
    const row = stmt.queryOne({ id: 1 });
    assert.ok(row);
    assert.equal(row.id, 1);
    assert.equal(row.name, 'alpha');
    assert.equal(row.active, true);
    assert.equal(row.score, 9.5);
    assert.ok(row.raw instanceof Uint8Array);
    assert.deepEqual(Array.from(row.raw), [1, 2, 3, 255]);
    assert.ok(row.embedding instanceof Float32Array);
    assert.deepEqual(Array.from(row.embedding), [0.5, 0.25, 0.75]);
    assert.equal(row.note, null);

    // BigInt beyond JS MAX_SAFE_INTEGER round-trips losslessly
    const bigId = 9007199254740999n;
    db.execute(
      'PUT items { id: $id, name: $name, active: false, score: 1.0, raw: $raw, embedding: $vec, note: null };',
      { id: bigId, name: 'huge', raw: new Uint8Array([]), vec }
    );
    const bigRow = stmt.queryOne({ id: bigId });
    assert.equal(bigRow.id, bigId);

    // queryEach with early stop
    const allStmt = db.prepare('GET items SCAN ORDER BY id ASC SELECT id, name;');
    const visited = [];
    const count = allStmt.queryEach((r) => {
      visited.push(r.name);
      if (visited.length === 2) return false;
    });
    assert.equal(count, 2);
    assert.deepEqual(visited, ['alpha', 'beta']);

    db.close();
    assert.equal(db.isClosed, true);
  });

  it('supports sync and async transactions with commit and rollback', async () => {
    const db = Database.inMemory();
    db.execute('TABLE accounts { id i64 PRIMARY KEY, balance i64 };');
    db.execute('PUT accounts { id: 1, balance: 100 };');
    db.execute('PUT accounts { id: 2, balance: 50 };');

    db.transaction((tx) => {
      tx.execute('UPDATE accounts WHERE id = 1 SET balance = 80;');
      tx.execute('UPDATE accounts WHERE id = 2 SET balance = 70;');
    });
    assert.equal(db.queryOne('GET accounts WHERE id = 1 SELECT balance;').balance, 80);

    // Rollback on thrown error
    assert.throws(() => {
      db.transaction((tx) => {
        tx.execute('UPDATE accounts WHERE id = 1 SET balance = 0;');
        throw new Error('abort');
      });
    });
    assert.equal(db.queryOne('GET accounts WHERE id = 1 SELECT balance;').balance, 80);

    // Async transaction runs on worker pool
    await db.writeTransactionAsync(async (tx) => {
      await tx.executeAsync('UPDATE accounts WHERE id = 1 SET balance = 95;');
      const r = await tx.queryOneAsync('GET accounts WHERE id = 1 SELECT balance;');
      assert.equal(r.balance, 95);
    });
    assert.equal(db.queryOne('GET accounts WHERE id = 1 SELECT balance;').balance, 95);
    db.close();
  });

  it('supports BulkLoader, FTS (code, trigram, unicode_cjk + non-int PKs), and graph traverse', async () => {
    await withTempDirAsync(async (dir) => {
      const dbPath = join(dir, 'app.hpqldb');
      const db = Database.open(dbPath, {
        encryption: { mode: 'none' },
        durability: 'normal',
      });

      db.executeBatch(`
        TABLE docs {
          slug str PRIMARY KEY,
          tag str,
          body str,
          FULLTEXT INDEX idx_tri (body WEIGHT 1) TOKENIZER trigram,
          FULLTEXT INDEX idx_cjk (body WEIGHT 1) TOKENIZER unicode_cjk
        };
        TABLE edges {
          rowid i64 PRIMARY KEY,
          src i64,
          dst i64,
          kind str,
          INDEX idx_src (src) INCLUDE (dst, kind)
        };
      `);

      const loader = db.bulkLoader();
      loader.extend('docs', [
        ['doc-url', 'net', 'Connect to https://api.example.com/v3/oauth_token at Café'],
        ['doc-cjk', 'intl', 'Rustで高性能データベース構築と全文検索'],
      ]);
      loader.extend('edges', [
        [1, 10, 20, 'calls'],
        [2, 20, 30, 'calls'],
        [3, 10, 40, 'imports'],
      ]);
      const inserted = await loader.finishAsync();
      assert.equal(inserted, 5);

      const triHits = await db.ftsSearchAsync('docs', 'idx_tri', 'v3/oauth_tok', 5);
      assert.equal(triHits.length, 1);
      assert.equal(triHits[0].pk, 'doc-url');

      const cjkRes = await db.ftsSearchRowsAsync('docs', 'idx_cjk', 'データベース', {
        limit: 5,
        filterSql: 'tag = $t',
        params: { t: 'intl' },
        selectCols: ['slug', 'tag'],
      });
      assert.equal(cjkRes.hits.length, 1);
      assert.equal(cjkRes.rows[0].slug, 'doc-cjk');

      const plan = db.prepareTraverseI64('edges', 'src', 'dst', 'kind');
      const reached = await plan.executeAsync(10, { allowedKind: 'calls', maxHops: 2 });
      assert.deepEqual(reached, [
        { node: 20, hop: 1 },
        { node: 30, hop: 2 },
      ]);

      await db.checkpointAsync();
      db.close();
    });
  });

  it('distinguishes Syntax, Constraint, Conflict, Corrupt, and Storage error codes cleanly', () => {
    withTempDir((dir) => {
      const db = Database.inMemory();
      db.execute('TABLE users { id i64 PRIMARY KEY, email str UNIQUE };');
      db.execute("PUT users { id: 1, email: 'a@example.com' };");

      // SYNTAX
      assert.throws(
        () => db.execute('NOT VALID HPQL ???'),
        (err) => err instanceof HpqlError && err.code === 'SYNTAX'
      );

      // CONSTRAINT (duplicate UNIQUE / PK)
      assert.throws(
        () => db.execute("PUT users { id: 2, email: 'a@example.com' };"),
        (err) => err instanceof HpqlError && err.code === 'CONSTRAINT'
      );

      // CONFLICT (concurrent MVCC write conflict)
      const tx1 = db.beginTransaction();
      const tx2 = db.beginTransaction();
      assert.equal(tx1.queryOne('GET users WHERE id = 1 SELECT email;').email, 'a@example.com');
      assert.equal(tx2.queryOne('GET users WHERE id = 1 SELECT email;').email, 'a@example.com');
      tx1.execute("UPDATE users WHERE id = 1 SET email = 'b@example.com';");
      tx1.commit();
      tx2.execute("UPDATE users WHERE id = 1 SET email = 'c@example.com';");
      assert.throws(
        () => tx2.commit(),
        (err) => err instanceof HpqlError && err.code === 'CONFLICT'
      );
      tx2.rollback();

      // STORAGE (missing file with createIfMissing: false)
      assert.throws(
        () => Database.open(join(dir, 'does-not-exist.hpqldb'), { createIfMissing: false }),
        (err) => err instanceof HpqlError && err.code === 'STORAGE'
      );

      // CORRUPT (tampered block/header on disk)
      const encPath = join(dir, 'corrupt.hpqldb');
      const key = Database.generateEncryptionKey();
      const fdb = Database.open(encPath, { encryption: { mode: 'key', key } });
      fdb.execute('TABLE t { id i64 PRIMARY KEY, v str };');
      fdb.execute("PUT t { id: 1, v: 'secret-value-payload' };");
      fdb.checkpoint();
      fdb.close();

      // Tamper bytes inside the file (data block / superblock area)
      const raw = readFileSync(encPath);
      assert.equal(raw.includes(Buffer.from('secret-value-payload')), false);
      const tampered = Buffer.from(raw);
      for (let i = 4096; i < Math.min(tampered.length, 16384); i++) {
        tampered[i] ^= 0xff;
      }
      writeFileSync(encPath, tampered);

      assert.throws(
        () => Database.open(encPath, { encryption: { mode: 'key', key } }),
        (err) => err instanceof HpqlError && (err.code === 'CORRUPT' || err.code === 'CRYPTO')
      );

      db.close();
    });
  });

  it('does not block the Node.js event loop during async bulk finish, query, and compact', async () => {
    await withTempDirAsync(async (dir) => {
      const dbPath = join(dir, 'nonblock.hpqldb');
      const db = Database.open(dbPath, {
        encryption: { mode: 'none' },
        durability: 'normal',
        cacheBytes: 4 * 1024 * 1024,
      });
      db.execute('TABLE rows { id i64 PRIMARY KEY, grp i64, body str, INDEX idx_grp (grp) };');

      // Stage 20,000 rows across chunks
      const loader = db.bulkLoader();
      const batch = [];
      for (let i = 0; i < 20_000; i++) {
        batch.push([i, i % 50, `payload_row_${i}_abcdefghijklmnopqrstuvwxyz_0123456789`]);
      }
      loader.extend('rows', batch);

      let ticks = 0;
      const timer = setInterval(() => {
        ticks += 1;
      }, 2);

      try {
        await loader.finishAsync();
        const stmt = db.prepare('GET rows WHERE grp = $g SELECT id, body;');
        const results = await Promise.all([
          stmt.queryAsync({ g: 1 }),
          stmt.queryAsync({ g: 2 }),
          stmt.queryAsync({ g: 3 }),
          db.compactAsync(),
        ]);
        assert.equal(results[0].length, 400);
        // Ensure event loop stayed responsive during native work
        await new Promise((r) => setTimeout(r, 15));
        assert.ok(ticks >= 3, `expected event loop timer ticks >= 3, got ${ticks}`);
      } finally {
        clearInterval(timer);
        db.close();
      }
    });
  });

  it('supports savepoints, composite PKs, partial indexes, UNION, CTEs, and window functions', () => {
    const db = Database.inMemory({ strictIndexes: true });
    db.execute(`
      TABLE roles {
        user_id str,
        role_id str,
        priority i64,
        deleted_at i64?,
        PRIMARY KEY (user_id, role_id),
        INDEX idx_active (user_id, priority DESC) WHERE deleted_at IS NULL
      };
    `);

    db.transaction((tx) => {
      tx.execute("PUT roles { user_id: 'u1', role_id: 'admin', priority: 10, deleted_at: NULL };");
      tx.withSavepoint('sp_ok', (inner) => {
        inner.execute("PUT roles { user_id: 'u1', role_id: 'editor', priority: 5, deleted_at: NULL };");
      });
      assert.throws(() => {
        tx.withSavepoint('sp_fail', (inner) => {
          inner.execute("PUT roles { user_id: 'u1', role_id: 'viewer', priority: 1, deleted_at: NULL };");
          // Duplicate composite PK triggers constraint error & savepoint rollback!
          inner.execute("PUT roles { user_id: 'u1', role_id: 'admin', priority: 99, deleted_at: NULL };");
        });
      });
      tx.execute("PUT roles { user_id: 'u2', role_id: 'owner', priority: 20, deleted_at: NULL };");
    });

    const ranked = db.query(`
      WITH active AS (
        GET roles WHERE user_id = 'u1' AND deleted_at IS NULL SELECT user_id, role_id, priority
        UNION ALL
        GET roles WHERE user_id = 'u2' AND deleted_at IS NULL SELECT user_id, role_id, priority
      )
      GET active
      ORDER BY user_id ASC, priority DESC
      SELECT user_id, role_id, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY priority DESC) AS rn;
    `);
    assert.deepEqual(
      ranked.map((r) => [r.user_id, r.role_id, r.rn]),
      [
        ['u1', 'admin', 1],
        ['u1', 'editor', 2],
        ['u2', 'owner', 1],
      ]
    );
    db.close();
  });

  it('supports Issue #12 polish: positional params, returnArrays/queryValues, safeIntegers, prepared async tx, and atomic executeMany', async () => {
    const db = Database.inMemory({ strictIndexes: true, safeIntegers: false });
    db.execute(`
      TABLE items {
        id i64 PRIMARY KEY,
        bucket i64,
        label str,
        INDEX idx_bucket (bucket, id) INCLUDE (label)
      };
    `);

    const ins = db.prepare('PUT items { id: $1, bucket: $2, label: $3 };');
    const getById = db.prepare('GET items WHERE id = $1 SELECT id, label;');
    const getBucket = db.prepare(
      'GET items WHERE bucket = $1 ORDER BY id ASC SELECT id, label;'
    );

    // 1. Atomic executeManyAsync with mixed prepared & raw statements + positional params
    const batchOut = await db.executeManyAsync(
      [
        { stmt: ins, params: [1, 10, 'alpha'] },
        { stmt: ins, params: [2, 10, 'beta'] },
        { stmt: 'PUT items { id: $1, bucket: $2, label: $3 };', params: [3, 20, 'gamma'] },
      ],
      { atomic: true }
    );
    assert.equal(batchOut.length, 3);
    assert.equal(batchOut[0].kind, 'rows');

    // Atomic batch rolls back ALL writes on error (duplicate PK on item #2)
    await assert.rejects(
      () =>
        db.executeManyAsync(
          [
            { stmt: ins, params: [99, 10, 'should_rollback'] },
            { stmt: ins, params: [1, 10, 'dup_pk'] },
          ],
          { atomic: true }
        ),
      (err) => err.code === 'CONSTRAINT'
    );
    assert.equal(getById.queryOne([99]), null);

    // 2. Positional params + returnArrays / queryValues / queryValuesAsync / queryOneValues
    assert.deepEqual(getById.queryOneValues([1]), [1, 'alpha']);
    assert.deepEqual(await getById.queryOneValuesAsync([2]), [2, 'beta']);
    assert.deepEqual(getBucket.queryValues([10]), [
      [1, 'alpha'],
      [2, 'beta'],
    ]);
    assert.deepEqual(await getBucket.queryValuesAsync([10]), [
      [1, 'alpha'],
      [2, 'beta'],
    ]);
    assert.deepEqual(
      db.queryValues('GET items WHERE bucket = $1 ORDER BY id ASC SELECT id, label;', [10]),
      [
        [1, 'alpha'],
        [2, 'beta'],
      ]
    );

    // 3. safeIntegers per-query and per-database
    const safeRow = getById.queryOne([1], { safeIntegers: true });
    assert.equal(typeof safeRow.id, 'bigint');
    assert.equal(safeRow.id, 1n);
    const safeArr = await getById.queryValuesAsync([2], { safeIntegers: true });
    assert.deepEqual(safeArr, [[2n, 'beta']]);

    const safeDb = Database.inMemory({ safeIntegers: true });
    safeDb.execute('TABLE nums { id i64 PRIMARY KEY, v i64 };');
    safeDb.execute('PUT nums { id: 1, v: 42 };');
    assert.equal(safeDb.queryOne('GET nums WHERE id = 1 SELECT id, v;').v, 42n);
    assert.deepEqual(safeDb.queryValues('GET nums WHERE id = 1 SELECT id, v;'), [[1n, 42n]]);
    safeDb.close();

    // 4. Prepared async queries & executions + executeManyAsync inside Transaction
    await db.transactionAsync(async (tx) => {
      await tx.executePreparedAsync(ins, [4, 10, 'delta']);
      const rowsInTx = await tx.queryPreparedAsync(getBucket, [10]);
      assert.equal(rowsInTx.length, 3);
      const oneInTx = await tx.queryOnePreparedAsync(getById, [4]);
      assert.deepEqual(oneInTx, { id: 4, label: 'delta' });
      const valsInTx = await tx.queryValuesPreparedAsync(getById, [4], { safeIntegers: true });
      assert.deepEqual(valsInTx, [[4n, 'delta']]);
      const txBatch = await tx.executeManyAsync([
        { stmt: ins, params: [5, 10, 'epsilon'] },
        { stmt: getById, params: [5] },
      ], { returnArrays: true });
      assert.deepEqual(txBatch[1].rows, [[5, 'epsilon']]);
    });
    assert.equal(getBucket.queryValues([10]).length, 4);

    db.close();
  });

  it('supports Issue #14 SQLite-SQL compatibility mode (DDL, FTS5, PRAGMAs, sqlite_master, PreparedSql, async tx) and streaming importSqlite', async () => {
    await withTempDirAsync(async (dir) => {
      // Part A: Direct SQLite-SQL compatibility mode
      const db = Database.inMemory({ strictIndexes: true });
      const n = await db.executeSqlBatchAsync(`
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE threads (
          id TEXT PRIMARY KEY,
          project_id TEXT NOT NULL,
          title TEXT NOT NULL,
          payload TEXT,
          deleted_at TEXT
        );
        CREATE INDEX idx_threads_proj_title ON threads (project_id, lower(title)) WHERE deleted_at IS NULL;

        CREATE TABLE audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          thread_id TEXT NOT NULL,
          action TEXT NOT NULL
        );

        CREATE TRIGGER trg_threads_ins AFTER INSERT ON threads
        BEGIN
          INSERT INTO audit (thread_id, action) VALUES (NEW.id, 'inserted');
        END;

        CREATE VIRTUAL TABLE messages_fts USING fts5(title, body, tokenize='trigram');
      `);
      assert.ok(n >= 7);

      // PRAGMAs & sqlite_master introspection
      assert.equal(db.queryOneSql('PRAGMA journal_mode').journal_mode, 'wal');
      assert.equal(db.queryOneSql('PRAGMA synchronous').synchronous, 1);
      assert.equal(db.queryOneSql('PRAGMA busy_timeout').busy_timeout, 5000);
      const tinfo = db.querySql('PRAGMA table_info(threads)');
      assert.deepEqual(
        tinfo.map((c) => c.name),
        ['id', 'project_id', 'title', 'payload', 'deleted_at']
      );
      const schemaRows = db.querySql(
        "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index', 'trigger') ORDER BY name ASC"
      );
      const schemaNames = schemaRows.map((r) => r.name);
      assert.ok(schemaNames.includes('threads'));
      assert.ok(schemaNames.includes('idx_threads_proj_title'));
      assert.ok(schemaNames.includes('trg_threads_ins'));

      // PreparedSql + positional params + executeManyAsync + async tx with savepoint
      const insThread = db.prepareSql(
        'INSERT INTO threads (id, project_id, title, payload, deleted_at) VALUES (?, ?, ?, ?, ?)'
      );
      assert.ok(insThread instanceof PreparedSql);
      const insFts = db.prepareSql('INSERT INTO messages_fts (title, body) VALUES (?, ?)');
      const getByLower = db.prepareSql(
        'SELECT id, title FROM threads WHERE project_id = ? AND lower(title) = ? AND deleted_at IS NULL'
      );

      await db.executeManyAsync(
        [
          { stmt: insThread, params: ['t1', 'p1', 'Auth OAuth Token', '{"tags":["auth","sec"]}', null] },
          { stmt: insThread, params: ['t2', 'p1', 'Database Migration', '{"tags":["db"]}', null] },
          { stmt: insFts, params: ['OAuth Flow', 'Refreshing oauth_token_v3 credentials'] },
          { stmt: insFts, params: ['Migration', 'Streaming SQLite bulk import pipeline'] },
        ],
        { atomic: true }
      );

      assert.deepEqual(getByLower.queryOneValues(['p1', 'auth oauth token']), [
        't1',
        'Auth OAuth Token',
      ]);
      assert.equal(
        (await db.queryOneSqlAsync("SELECT count(*) AS c FROM audit")).c,
        2
      );

      // JSON1 + json_each + FTS5 MATCH + bm25()
      const ftsHits = await db.querySqlAsync(
        'SELECT rowid, title, bm25(messages_fts) AS rank FROM messages_fts WHERE messages_fts MATCH ? ORDER BY rank LIMIT 5',
        ['oauth_token']
      );
      assert.equal(ftsHits.length, 1);
      assert.equal(ftsHits[0].title, 'OAuth Flow');
      assert.equal(typeof ftsHits[0].rank, 'number');

      const tagRows = db.querySql(
        "SELECT t.id, je.value AS tag FROM threads t, json_each(t.payload, '$.tags') je WHERE t.id = ? ORDER BY je.value ASC",
        ['t1']
      );
      assert.deepEqual(
        tagRows.map((r) => r.tag),
        ['auth', 'sec']
      );

      // Async transaction with prepared SQL + savepoint rollback
      await db.transactionAsync(async (tx) => {
        await tx.executePreparedSqlAsync(insThread, ['t3', 'p1', 'Kept', '{}', null]);
        await assert.rejects(async () => {
          await tx.withSavepointAsync('sp1', async (inner) => {
            await inner.executePreparedSqlAsync(insThread, ['t4', 'p1', 'RolledBack', '{}', null]);
            throw new Error('rollback savepoint');
          });
        });
        const cnt = await tx.queryOneSqlAsync('SELECT count(*) AS c FROM threads');
        assert.equal(cnt.c, 3);
      });

      assert.equal(db.queryOneSql('SELECT changes() AS c').c >= 1, true);
      db.executeSql('VACUUM');
      db.close();

      // Part B: Streaming importSqlite from a real node:sqlite database file
      const sqPath = join(dir, 'source.sqlite');
      const hpqlPath = join(dir, 'migrated.hpqldb');

      const src = new DatabaseSync(sqPath);
      src.exec(`
        CREATE TABLE accounts (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX idx_accounts_email_lower ON accounts (lower(email)) WHERE active = 1;

        CREATE TABLE notes (
          title TEXT NOT NULL,
          body TEXT NOT NULL
        );

        CREATE TABLE account_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          account_id TEXT NOT NULL
        );

        CREATE TRIGGER trg_account_log AFTER INSERT ON accounts
        BEGIN
          INSERT INTO account_log (account_id) VALUES (NEW.id);
        END;

        CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tokenize='trigram');
      `);
      src.prepare('INSERT INTO accounts (id, email, active) VALUES (?, ?, ?)').run('a1', 'Alice@Example.COM', 1);
      src.prepare('INSERT INTO accounts (id, email, active) VALUES (?, ?, ?)').run('a2', 'Bob@Example.COM', 0);
      src.prepare('INSERT INTO notes (title, body) VALUES (?, ?)').run('Note 1', 'Implicit rowid row');
      src.prepare('INSERT INTO docs_fts (title, body) VALUES (?, ?)').run('Guide', 'Welcome to streaming_sqlite_importer');
      src.close();

      const stats = importSqlite(sqPath, hpqlPath);
      assert.equal(stats.tables, 4);
      assert.equal(stats.indexes, 1);
      assert.equal(stats.triggers, 1);
      // 2 accounts + 2 account_log (from trigger in SQLite) + 1 notes + 1 docs_fts = 6
      assert.equal(stats.rows, 6);

      const migrated = Database.open(hpqlPath, { encryption: { mode: 'none' } });
      const foundAcc = migrated.queryOneSql(
        'SELECT id, email FROM accounts WHERE lower(email) = ? AND active = 1',
        ['alice@example.com']
      );
      assert.deepEqual(foundAcc, { id: 'a1', email: 'Alice@Example.COM' });

      const foundNotes = migrated.querySql('SELECT rowid, title, body FROM notes');
      assert.equal(foundNotes.length, 1);
      assert.equal(foundNotes[0].title, 'Note 1');

      const ftsMigrated = migrated.querySql(
        'SELECT title FROM docs_fts WHERE docs_fts MATCH ?',
        ['sqlite_importer']
      );
      assert.deepEqual(ftsMigrated, [{ title: 'Guide' }]);

      // Migrated trigger fires on new inserts into the migrated HPQL database!
      migrated.executeSql('INSERT INTO accounts (id, email, active) VALUES (?, ?, ?)', [
        'a3',
        'Carol@Example.COM',
        1,
      ]);
      assert.equal(migrated.queryOneSql('SELECT count(*) AS c FROM account_log').c, 3);
      migrated.close();
    });
  });

  it('supports Issues #17-#21: backslash literals, DDL comments, unary +, tuple keyset pagination, param LIMIT/OFFSET, INSERT SELECT, writable CTEs, transactional DDL/RENAME/DEFAULT CURRENT_TIMESTAMP, pragma_* TVFs, trigger OLD/NEW.rowid, and FTS5 delete-all/rebuild', async () => {
    const db = Database.inMemory({ strictIndexes: true });

    // Transactional Effect-style migration with comments, DEFAULT CURRENT_TIMESTAMP, RENAME TO, pragma_table_info
    await db.writeTransactionAsync(async (tx) => {
      await tx.executeSqlAsync(`
        CREATE TABLE effect_sql_migrations (
          migration_id INTEGER PRIMARY KEY NOT NULL,
          -- inline comment inside CREATE TABLE
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          /* block comment */
          name VARCHAR(255) NOT NULL
        )
      `);
      await tx.executeSqlAsync(
        'INSERT INTO effect_sql_migrations (migration_id, name) VALUES (?, ?)',
        [1, '001_initial']
      );

      await tx.executeSqlAsync(`
        CREATE TABLE items_next (
          id INTEGER PRIMARY KEY,
          grp INTEGER NOT NULL,
          path TEXT NOT NULL DEFAULT '\\'
        )
      `);
      await tx.executeSqlAsync(
        "INSERT INTO items_next (id, grp, path) VALUES (1, 10, 'C:\\a\\b'), (2, 10, 'C:\\c\\d'), (3, 20, 'C:\\e\\f')"
      );
      await tx.executeSqlAsync('ALTER TABLE items_next RENAME TO items');
      await tx.executeSqlAsync('CREATE INDEX idx_items_grp_id ON items (grp ASC, id ASC)');

      const cols = await tx.querySqlAsync("SELECT name FROM pragma_table_info('items') ORDER BY cid");
      assert.deepEqual(
        cols.map((c) => c.name),
        ['id', 'grp', 'path']
      );
    });

    // Rollback of transactional DDL leaves no trace
    await assert.rejects(async () => {
      await db.writeTransactionAsync(async (tx) => {
        await tx.executeSqlAsync('CREATE TABLE ephemeral_tx (id INTEGER PRIMARY KEY)');
        throw new Error('rollback ddl');
      });
    });
    assert.throws(() => db.querySql('SELECT * FROM ephemeral_tx'));

    // Backslash literal + unary +col
    assert.equal(
      db.queryOneSql("SELECT replace(path, '\\', '/') AS p FROM items WHERE +id = ?", [1]).p,
      'C:/a/b'
    );

    // Row-value tuple keyset pagination + parameterized LIMIT / OFFSET
    const keysetStmt = db.prepareSql(
      'SELECT id FROM items WHERE (grp, id) > (?, ?) ORDER BY grp ASC, id ASC LIMIT ? OFFSET ?'
    );
    assert.deepEqual(keysetStmt.queryValues([10, 1, 2, 0]), [[2], [3]]);

    // INSERT INTO ... SELECT + writable CTEs
    db.executeSql('CREATE TABLE items_bak (id INTEGER PRIMARY KEY, grp INTEGER NOT NULL, path TEXT NOT NULL)');
    db.executeSql('INSERT INTO items_bak (id, grp, path) SELECT id, grp, path FROM items');
    db.executeSql(`
      WITH target AS (SELECT id FROM items_bak WHERE grp = 10)
      UPDATE items_bak SET grp = 99 WHERE id IN (SELECT id FROM target)
    `);
    assert.equal(db.queryOneSql('SELECT COUNT(*) AS c FROM items_bak WHERE grp = 99').c, 2);

    // pragma_* TVFs
    assert.equal(db.queryOneSql('SELECT name FROM pragma_database_list').name, 'main');
    const bytesRow = db.queryOneSql(
      'SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) AS b'
    );
    assert.ok(bytesRow.b >= 4096);

    // Trigger OLD.rowid / NEW.rowid on TEXT PK + FTS5 'delete-all' / 'rebuild'
    db.executeSqlBatch(`
      CREATE TABLE msgs (message_id TEXT PRIMARY KEY, body TEXT NOT NULL, streaming INTEGER NOT NULL DEFAULT 0);
      CREATE VIRTUAL TABLE msgs_fts USING fts5(body, tokenize='trigram');
      CREATE TRIGGER tr_ins AFTER INSERT ON msgs WHEN NEW.streaming = 0 BEGIN
        INSERT INTO msgs_fts (rowid, body) VALUES (NEW.rowid, NEW.body);
      END;
      CREATE TRIGGER tr_del AFTER DELETE ON msgs WHEN OLD.streaming = 0 BEGIN
        DELETE FROM msgs_fts WHERE rowid = OLD.rowid;
      END;
    `);
    db.executeSql("INSERT INTO msgs (message_id, body, streaming) VALUES ('m1', 'hello_trigram_sync', 0)");
    assert.equal(
      db.querySql('SELECT body FROM msgs_fts WHERE msgs_fts MATCH ? LIMIT ?', ['trigram_sync', 5]).length,
      1
    );
    db.executeSql("INSERT INTO msgs_fts(msgs_fts) VALUES ('rebuild')");
    assert.equal(
      db.querySql('SELECT body FROM msgs_fts WHERE msgs_fts MATCH ?', ['trigram_sync']).length,
      1
    );
    db.executeSql("DELETE FROM msgs WHERE message_id = 'm1'");
    assert.equal(
      db.querySql('SELECT body FROM msgs_fts WHERE msgs_fts MATCH ?', ['trigram_sync']).length,
      0
    );
    db.executeSql("INSERT INTO msgs_fts (rowid, body) VALUES (7, 'to_clear_all')");
    db.executeSql("INSERT INTO msgs_fts(msgs_fts) VALUES ('delete-all')");
    assert.equal(db.queryOneSql('SELECT COUNT(*) AS c FROM msgs_fts').c, 0);

    db.close();
  });

  it('supports Issues #22-#24: trigger WHEN subqueries, tableless INSERT SELECT WHERE ON CONFLICT, nested WITH subqueries, CROSS JOIN, window ROWS frames, and explicit-ID sequence batching', () => {
    const db = Database.inMemory({ strictIndexes: true });

    // #22.1 Trigger WHEN subquery + #22.2 tableless INSERT SELECT WHERE ON CONFLICT inside trigger
    db.executeSqlBatch(`
      CREATE TABLE items (id INTEGER PRIMARY KEY, grp INTEGER NOT NULL);
      CREATE TABLE counts (id INTEGER PRIMARY KEY, cnt INTEGER NOT NULL);

      CREATE TRIGGER trg_inc AFTER INSERT ON items
      WHEN EXISTS (SELECT 1 FROM counts WHERE id = new.grp)
      BEGIN
        UPDATE counts SET cnt = cnt + 1 WHERE id = new.grp;
      END;

      CREATE TRIGGER trg_init AFTER INSERT ON items
      WHEN NOT EXISTS (SELECT 1 FROM counts WHERE id = new.grp)
      BEGIN
        INSERT INTO counts (id, cnt)
        SELECT new.grp, 1
        WHERE NOT EXISTS (SELECT 1 FROM counts WHERE id = new.grp)
        ON CONFLICT (id) DO UPDATE SET cnt = cnt + 1;
      END;
    `);
    db.executeSql('INSERT INTO items (id, grp) VALUES (1, 10), (2, 10), (3, 20)');
    assert.deepEqual(db.querySql('SELECT id, cnt FROM counts ORDER BY id ASC'), [
      { id: 10, cnt: 2 },
      { id: 20, cnt: 1 },
    ]);

    // #22.3 Nested WITH inside scalar subquery
    db.executeSqlBatch(`
      CREATE TABLE t (id INTEGER PRIMARY KEY, val INTEGER NOT NULL DEFAULT 0);
      INSERT INTO t (id) VALUES (1), (2), (3);
      UPDATE t SET val = COALESCE((WITH c AS (SELECT id FROM t) SELECT COUNT(*) FROM c), 0);
    `);
    assert.deepEqual(
      db.querySql('SELECT val FROM t ORDER BY id ASC').map((r) => r.val),
      [3, 3, 3]
    );

    // #23.1 CROSS JOIN without ON
    db.executeSqlBatch(`
      CREATE TABLE a (id INTEGER PRIMARY KEY);
      CREATE TABLE b (y TEXT PRIMARY KEY);
      INSERT INTO a (id) VALUES (1), (2);
      INSERT INTO b (y) VALUES ('x'), ('y');
    `);
    assert.deepEqual(
      db.querySql('SELECT a.id, b.y FROM a CROSS JOIN b ORDER BY a.id ASC, b.y ASC'),
      [
        { id: 1, y: 'x' },
        { id: 1, y: 'y' },
        { id: 2, y: 'x' },
        { id: 2, y: 'y' },
      ]
    );

    // #23.2 Window ROWS frame clauses
    db.executeSqlBatch(`
      CREATE TABLE w (id INTEGER PRIMARY KEY, v INTEGER NOT NULL);
      INSERT INTO w (id, v) VALUES (1, 10), (2, 20), (3, 30);
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT id,
               SUM(v) OVER (ORDER BY id ASC ROWS UNBOUNDED PRECEDING) AS rs,
               COUNT(*) OVER (ORDER BY id ASC ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) AS sc
        FROM w ORDER BY id ASC
      `),
      [
        { id: 1, rs: 10, sc: 2 },
        { id: 2, rs: 30, sc: 3 },
        { id: 3, rs: 60, sc: 2 },
      ]
    );

    // #24 Explicit-ID AUTO_INCREMENT sequence batching
    db.executeSql('CREATE TABLE seq_t (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)');
    const insExp = db.prepareSql('INSERT INTO seq_t (id, name) VALUES (?, ?)');
    for (let i = 1; i <= 150; i++) {
      insExp.execute([i, `row_${i}`]);
    }
    db.executeSql("INSERT INTO seq_t (name) VALUES ('auto_151')");
    assert.equal(db.queryOneSql("SELECT id FROM seq_t WHERE name = 'auto_151'").id, 151);

    db.close();
  });

  it('supports Issues #25-#28: immediate reopen after db.close() with live prepared statements, SQLite built-ins/0-1 bools/JSON-to-TEXT, projection subqueries, CTE FTS5 MATCH, EXPLAIN QUERY PLAN rows, BEFORE triggers + RAISE, and large batch INSERTs', () => {
    // #28: PreparedStatement / PreparedSql / TraversePlan hold Weak<Database>, so db.close()
    // immediately drops the OS file lock even while wrappers remain strongly referenced in JS!
    withTempDir((dir) => {
      const dbPath = join(dir, 'repro-close.hpqldb');
      const db1 = Database.open(dbPath, { encryption: { mode: 'none' } });
      db1.execute('TABLE edges { id i64 PRIMARY KEY, src i64, dst i64, INDEX idx_src (src) };');
      const sqlStmt = db1.prepareSql('SELECT 1 AS one');
      const hpqlStmt = db1.prepare('GET edges WHERE src = $1 SELECT dst;');
      const travPlan = db1.prepareTraverseI64('edges', 'src', 'dst');
      assert.deepEqual(sqlStmt.query(), [{ one: 1 }]);
      assert.deepEqual(hpqlStmt.query([1]), []);
      assert.deepEqual(travPlan.execute(1, { maxHops: 2, fanOut: 10, maxVisited: 100 }), []);

      db1.close();

      // Reopening immediately MUST succeed while sqlStmt, hpqlStmt, travPlan are still in scope!
      const db2 = Database.open(dbPath, { encryption: { mode: 'none' } });
      assert.deepEqual(db2.querySql('SELECT 2 AS two'), [{ two: 2 }]);
      db2.close();

      // Using stale wrappers after db1.close() fails cleanly with STORAGE error
      assert.throws(() => sqlStmt.query(), (err) => err.code === 'STORAGE');
      assert.throws(() => hpqlStmt.query([1]), (err) => err.code === 'STORAGE');
      assert.throws(() => travPlan.execute(1, { maxHops: 2, fanOut: 10, maxVisited: 100 }), (err) => err.code === 'STORAGE');
    });

    // #25-#27 in SQLite mode via @hpql/embedded
    const db = Database.inMemory({ strictIndexes: true });

    // #27: char(), multi-arg MAX/MIN, changes(), strict 0/1 booleans, JSON1-to-TEXT
    const builtins = db.queryOneSql(
      "SELECT char() AS c0, char(65, 66) AS ab, char(10) AS lf, max(1, 5) AS mx, max(1, NULL) AS mxn, min('b', 'a') AS mn"
    );
    assert.deepEqual(builtins, { c0: '', ab: 'AB', lf: '\n', mx: 5, mxn: null, mn: 'a' });

    db.executeSqlBatch(`
      CREATE TABLE kv (id TEXT PRIMARY KEY, v TEXT NOT NULL);
      INSERT INTO kv (id, v) SELECT 'a', json_set('{"x":1}', '$.y', 2);
    `);
    const boolRow = db.queryOneSql(
      "SELECT v, (v = 'nope') AS eq0, (v IS NOT NULL) AS nn, MAX(v = 'nope') AS max_eq0 FROM kv"
    );
    assert.equal(typeof boolRow.v, 'string');
    assert.deepEqual(JSON.parse(boolRow.v), { x: 1, y: 2 });
    assert.strictEqual(boolRow.eq0, 0);
    assert.strictEqual(boolRow.nn, 1);
    assert.strictEqual(boolRow.max_eq0, 0);

    db.executeSql("UPDATE kv SET v = 'z' WHERE id = 'missing'");
    db.executeSql("INSERT INTO kv (id, v) SELECT 'b', 'created' WHERE changes() = 0");
    assert.equal(db.queryOneSql("SELECT v FROM kv WHERE id = 'b'").v, 'created');

    // #26: projection subqueries in SELECT/RETURNING, FTS5 MATCH inside MATERIALIZED CTE, EXPLAIN QUERY PLAN rows
    const proj = db.queryOneSql(
      "SELECT id, EXISTS (SELECT 1 FROM kv WHERE v = 'nope') AS ex0, EXISTS (SELECT 1 FROM kv WHERE id = 'b') AS ex1 FROM kv WHERE id = 'a'"
    );
    assert.strictEqual(proj.ex0, 0);
    assert.strictEqual(proj.ex1, 1);
    const ret = db.queryOneSql(
      "UPDATE kv SET v = 'updated' WHERE id = 'b' RETURNING id, EXISTS (SELECT 1 FROM kv) AS has_any"
    );
    assert.deepEqual(ret, { id: 'b', has_any: 1 });

    db.executeSqlBatch(`
      CREATE TABLE m (id INTEGER PRIMARY KEY, body TEXT);
      CREATE VIRTUAL TABLE ms USING fts5(body, content='m', content_rowid='rowid', tokenize='trigram');
      INSERT INTO m (id, body) VALUES (1, 'hello trigram cte');
      INSERT INTO ms (rowid, body) VALUES (1, 'hello trigram cte');
    `);
    const cteHits = db.querySql(
      'WITH few_hits AS MATERIALIZED (SELECT ms.rowid AS rowid FROM ms WHERE ms MATCH ? LIMIT ?) SELECT * FROM few_hits',
      ['trigram', 5]
    );
    assert.deepEqual(cteHits, [{ rowid: 1 }]);

    const eqp = db.querySql('EXPLAIN QUERY PLAN SELECT * FROM kv WHERE id = ?', ['a']);
    assert.ok(eqp.length >= 1);
    assert.equal(eqp[0].id, 1);
    assert.equal(eqp[0].parent, 0);
    assert.equal(eqp[0].notused, 0);
    assert.equal(typeof eqp[0].detail, 'string');

    // #25: CREATE TEMP TRIGGER ... BEFORE INSERT/DELETE + RAISE(ABORT, ...) + 1,560-row batch INSERT
    db.executeSqlBatch(`
      CREATE TABLE guarded (id TEXT PRIMARY KEY, val INTEGER NOT NULL);
      CREATE TEMP TRIGGER reject_insert
      BEFORE INSERT ON guarded
      WHEN EXISTS (SELECT 1 FROM guarded WHERE id = NEW.id)
      BEGIN
        SELECT RAISE(ABORT, 'Existing item must be reused');
      END;
      CREATE TRIGGER reject_delete BEFORE DELETE ON guarded
      BEGIN
        SELECT RAISE(ABORT, 'delete failed');
      END;
    `);
    db.executeSql("INSERT INTO guarded (id, val) VALUES ('g1', 1)");
    assert.throws(
      () => db.executeSql("INSERT INTO guarded (id, val) VALUES ('g1', 2)"),
      /Existing item must be reused/
    );
    assert.throws(
      () => db.executeSql("DELETE FROM guarded WHERE id = 'g1'"),
      /delete failed/
    );

    db.executeSql(
      'CREATE TABLE batch_t (c1 INTEGER PRIMARY KEY, c2 INTEGER, c3 INTEGER, c4 INTEGER, c5 INTEGER, c6 INTEGER, c7 INTEGER, c8 INTEGER, c9 INTEGER, c10 INTEGER, c11 INTEGER, c12 INTEGER, c13 INTEGER, c14 TEXT)'
    );
    const placeholders = [];
    const bindParams = [];
    for (let i = 1; i <= 1560; i++) {
      placeholders.push('(?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
      bindParams.push(i, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, `r_${i}`);
    }
    db.executeSql(
      `INSERT INTO batch_t (c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14) VALUES ${placeholders.join(',')}`,
      bindParams
    );
    assert.equal(db.queryOneSql('SELECT COUNT(*) AS c FROM batch_t').c, 1560);

    db.close();
  });

  it('supports Issues #29-#32: writeOnly AUTOINCREMENT tx, unary NOT on 0/1, multi-anchor/deep recursive CTEs, JSON1 aggregates, correlated json_each in UPDATE, aggregate subqueries, derived JOINs, and hidden rowid on TEXT PK', () => {
    const db = Database.inMemory({ strictIndexes: true });

    // #29: beginTransaction({ writeOnly: true }) + AUTOINCREMENT commit + NOT json_valid()
    db.executeSql('CREATE TABLE auto_t (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)');
    const tx = db.beginTransaction({ writeOnly: true });
    tx.executeSql("INSERT INTO auto_t (body) VALUES ('{\"ok\":1}')");
    tx.executeSql("INSERT INTO auto_t (body) VALUES ('bad')");
    tx.commit();
    assert.deepEqual(
      db.querySql('SELECT id, NOT json_valid(body) AS bad FROM auto_t ORDER BY id'),
      [
        { id: 1, bad: 0 },
        { id: 2, bad: 1 },
      ]
    );

    // #30: multi-anchor recursive CTE, >1000 depth, json_group_array / json_group_object
    const multi = db.querySql(
      'WITH RECURSIVE r(x) AS (SELECT 1 UNION SELECT 2 UNION SELECT x + 2 FROM r WHERE x < 5) SELECT x FROM r ORDER BY x'
    );
    assert.deepEqual(
      multi.map((r) => r.x),
      [1, 2, 3, 4, 5, 6]
    );
    assert.equal(
      db.queryOneSql(
        'WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 1200) SELECT COUNT(*) AS c FROM n'
      ).c,
      1200
    );
    db.executeSql('CREATE TABLE j (k TEXT, v INTEGER)');
    assert.deepEqual(
      db.queryOneSql('SELECT json_group_array(v) AS a, json_group_object(k, v) AS o FROM j'),
      { a: '[]', o: '{}' }
    );
    db.executeSql("INSERT INTO j VALUES ('a', 1), ('b', 2)");
    assert.deepEqual(
      db.queryOneSql('SELECT json_group_array(v) AS a, json_group_object(k, v) AS o FROM j'),
      { a: '[1,2]', o: '{"a":1,"b":2}' }
    );

    // #31: correlated json_each in UPDATE, subquery in aggregate, derived table CROSS JOIN
    db.executeSqlBatch(`
      CREATE TABLE links (id TEXT PRIMARY KEY, scopes TEXT, consumed_at TEXT);
      INSERT INTO links VALUES ('l1', '["read","write"]', NULL);
    `);
    const upd = db.queryOneSql(
      `UPDATE links SET consumed_at = 'now'
       WHERE id = 'l1' AND (0 OR EXISTS (
         SELECT 1 FROM json_each('["read"]') AS req
         WHERE req.value IN (SELECT value FROM json_each(links.scopes))
       ))
       RETURNING id, consumed_at`
    );
    assert.deepEqual(upd, { id: 'l1', consumed_at: 'now' });

    assert.equal(
      db.queryOneSql(
        'SELECT SUM(CASE WHEN id = 1 THEN (SELECT id FROM auto_t WHERE id = 1) ELSE 0 END) AS s FROM auto_t'
      ).s,
      1
    );
    const derived = db.querySql(
      'SELECT visible.* FROM (SELECT 1 WHERE (SELECT count(*) FROM auto_t) > 0) CROSS JOIN (SELECT id FROM auto_t ORDER BY id) AS visible'
    );
    assert.deepEqual(derived, [{ id: 1 }, { id: 2 }]);

    // #32: hidden monotonic rowid on TEXT PRIMARY KEY + FTS5 join
    db.executeSqlBatch(`
      CREATE TABLE m (name TEXT PRIMARY KEY, seq INTEGER);
      INSERT INTO m VALUES ('zzz', 1), ('aaa', 2);
      CREATE VIRTUAL TABLE m_fts USING fts5(name, content='m', content_rowid='rowid', tokenize='trigram');
      CREATE TRIGGER m_ai AFTER INSERT ON m BEGIN
        INSERT INTO m_fts(rowid, name) VALUES (NEW.rowid, NEW.name);
      END;
      INSERT INTO m VALUES ('trigram_first', 3), ('trigram_second', 4);
    `);
    assert.deepEqual(db.querySql('SELECT rowid, name, seq FROM m ORDER BY rowid'), [
      { rowid: 1, name: 'zzz', seq: 1 },
      { rowid: 2, name: 'aaa', seq: 2 },
      { rowid: 3, name: 'trigram_first', seq: 3 },
      { rowid: 4, name: 'trigram_second', seq: 4 },
    ]);
    assert.deepEqual(
      Object.keys(db.queryOneSql("SELECT * FROM m WHERE name = 'zzz'")),
      ['name', 'seq']
    );
    const ftsHits = db.querySql(
      'SELECT m.name FROM m INNER JOIN (SELECT rowid FROM m_fts WHERE m_fts MATCH ?) h ON m.rowid = h.rowid ORDER BY m.rowid DESC',
      ['trigram']
    );
    assert.deepEqual(ftsHits, [{ name: 'trigram_second' }, { name: 'trigram_first' }]);

    db.close();
  });

  it('supports Issues #33-#35: transactional CREATE+INSERT rowid, JOIN ON tbl.rowid, subqueries in JOIN ON/ORDER BY/OFFSET, LEFT JOIN without ON, pragma_data_version, and ON CONFLICT DO UPDATE WHERE', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // #33.1: Transactional CREATE TABLE + INSERT must not reset hidden _rowid sequence
    const tx1 = db.beginTransaction();
    tx1.executeSql('CREATE TABLE m (name TEXT PRIMARY KEY, seq INTEGER)');
    tx1.executeSql("INSERT INTO m (name, seq) VALUES ('first', 1)");
    tx1.commit();
    db.executeSql("INSERT INTO m (name, seq) VALUES ('second', 2)");
    assert.deepEqual(db.querySql('SELECT rowid, name, seq FROM m ORDER BY rowid'), [
      { rowid: 1, name: 'first', seq: 1 },
      { rowid: 2, name: 'second', seq: 2 },
    ]);

    // #33.2: JOIN ON m.rowid = hits.rowid (hidden-rowid table on right side)
    assert.deepEqual(
      db.querySql(
        'WITH hits(rowid) AS (SELECT 1) SELECT hits.rowid, m.name FROM hits JOIN m ON m.rowid = hits.rowid'
      ),
      [{ rowid: 1, name: 'first' }]
    );

    // #34: subqueries in JOIN ON, ORDER BY, OFFSET; LEFT JOIN without ON; pragma_data_version
    db.executeSqlBatch(`
      CREATE TABLE t (id TEXT PRIMARY KEY, grp TEXT, ord INTEGER);
      INSERT INTO t VALUES ('a', 'g1', 1), ('b', 'g1', 2);
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT l.id, r.id AS tail_id
        FROM t l
        LEFT JOIN t r ON r.id = (
          SELECT id FROM t WHERE grp = l.grp ORDER BY ord DESC LIMIT 1
        )
        ORDER BY l.id
      `),
      [
        { id: 'a', tail_id: 'b' },
        { id: 'b', tail_id: 'b' },
      ]
    );
    assert.deepEqual(
      db.querySql('SELECT id FROM t ORDER BY (SELECT ord FROM t x WHERE x.id = t.id) DESC'),
      [{ id: 'b' }, { id: 'a' }]
    );
    assert.deepEqual(
      db.querySql('SELECT ord FROM t ORDER BY ord DESC LIMIT 1 OFFSET (SELECT 1)'),
      [{ ord: 1 }]
    );
    assert.deepEqual(
      db.querySql(
        'WITH a AS (SELECT 1 AS x), b AS (SELECT 2 AS y WHERE 0) SELECT a.x, b.y FROM a LEFT JOIN b'
      ),
      [{ x: 1, y: null }]
    );
    const dv1 = db.queryOneSql('SELECT data_version FROM pragma_data_version').data_version;
    assert.ok(typeof dv1 === 'number' && dv1 >= 1);
    db.executeSql("INSERT INTO t VALUES ('c', 'g1', 3)");
    const dv2 = db.queryOneSql('SELECT data_version FROM pragma_data_version').data_version;
    assert.ok(dv2 > dv1);

    // #35: ON CONFLICT DO UPDATE ... WHERE guard
    db.executeSql('CREATE TABLE items (id TEXT PRIMARY KEY, provider_turn_id TEXT, status TEXT, payload TEXT)');
    db.executeSql("INSERT INTO items VALUES ('i1', NULL, 'running', 'old')");
    const tx2 = db.beginTransaction();
    const r1 = tx2.executeSql(`
      INSERT INTO items (id, provider_turn_id, status, payload)
      VALUES ('i1', 'pt1', 'running', 'new')
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        payload = excluded.payload
      WHERE provider_turn_id IS excluded.provider_turn_id
    `);
    const c1 = tx2.querySql('SELECT changes() AS c');
    tx2.commit();
    assert.equal(r1.affected, 0);
    assert.deepEqual(c1, [{ c: 0 }]);
    assert.deepEqual(db.queryOneSql("SELECT * FROM items WHERE id = 'i1'"), {
      id: 'i1',
      provider_turn_id: null,
      status: 'running',
      payload: 'old',
    });

    db.close();
  });

  it('supports Issues #36-#39: UPDATE Halloween fix, JOIN partial index & bool expr index fixes, O(log N) probe join, JOIN USING, total_changes(), JSON intermediate paths, deep parser nesting, and SAVEPOINT/ROLLBACK AUTOINCREMENT rollback', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // #36: UPDATE Halloween problem (LIMIT 1 claim updates only 1 row)
    db.executeSqlBatch(`
      CREATE TABLE outbox (effect_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL, ord INTEGER NOT NULL);
      INSERT INTO outbox VALUES ('a1', 't1', 'pending', 1), ('b1', 't2', 'pending', 2);
    `);
    const claimed = db.querySql(`
      UPDATE outbox SET status = 'running'
      WHERE effect_id = COALESCE((
        SELECT c.effect_id FROM outbox AS c
        WHERE c.status = 'pending'
        ORDER BY c.ord ASC LIMIT 1
      ), NULL)
      RETURNING effect_id, thread_id
    `);
    assert.deepEqual(claimed, [{ effect_id: 'a1', thread_id: 't1' }]);
    assert.deepEqual(db.querySql('SELECT effect_id, status FROM outbox ORDER BY ord'), [
      { effect_id: 'a1', status: 'running' },
      { effect_id: 'b1', status: 'pending' },
    ]);

    // #37: JOIN skips partial index + boolean expression index matches = 1 and = 0
    db.executeSqlBatch(`
      CREATE TABLE parents (provider_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL);
      CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, flag INTEGER, completed_at TEXT);
      CREATE INDEX runs_partial_idx ON runs (thread_id) WHERE flag IS NOT NULL;
      CREATE INDEX runs_open_idx ON runs (thread_id, (completed_at IS NULL));
      INSERT INTO parents VALUES ('p1', 't1');
      INSERT INTO runs VALUES ('r1', 't1', NULL, NULL), ('r2', 't1', NULL, '2026-01-01');
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT r.run_id, p.thread_id
        FROM parents p
        JOIN runs r ON r.run_id = 'r1' AND r.thread_id = p.thread_id
        WHERE p.provider_id = 'p1'
        LIMIT 1
      `),
      [{ run_id: 'r1', thread_id: 't1' }]
    );
    assert.deepEqual(
      db.querySql("SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) = 1"),
      [{ run_id: 'r1' }]
    );
    assert.deepEqual(
      db.querySql("SELECT run_id FROM runs WHERE thread_id = 't1' AND (completed_at IS NULL) = 0"),
      [{ run_id: 'r2' }]
    );

    // #38: O(log N) probe join + filtered MAX on 200-row recursive skip-scan
    db.executeSqlBatch(`
      CREATE TABLE ev (seq INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL, payload TEXT NOT NULL);
      CREATE INDEX ev_stream_seq ON ev (stream, seq DESC);
    `);
    const insTx = db.beginTransaction();
    for (let i = 1; i <= 200; i++) {
      insTx.executeSql('INSERT INTO ev (stream, payload) VALUES (?, ?)', ['s' + (i % 60), 'p' + i]);
    }
    insTx.commit();
    const t0 = performance.now();
    const rec = db.querySql(`
      WITH RECURSIVE heads(stream, seq) AS (
        SELECT e.stream, e.seq FROM ev e WHERE e.seq = (SELECT MAX(seq) FROM ev)
        UNION ALL
        SELECT e.stream, e.seq
        FROM heads h
        JOIN ev e ON e.seq = (
          SELECT MAX(e2.seq) FROM ev e2 WHERE e2.seq < h.seq
        )
        WHERE h.seq > 150
      )
      SELECT COUNT(*) AS cnt FROM heads
    `);
    const elapsedMs = performance.now() - t0;
    assert.deepEqual(rec, [{ cnt: 51 }]);
    assert.ok(elapsedMs < 100, `expected <100ms, got ${elapsedMs.toFixed(1)}ms`);

    // #39: JOIN USING, total_changes(), json_set/insert intermediate paths, deep nesting, SAVEPOINT AUTOINCREMENT rollback
    db.executeSqlBatch(`
      CREATE TABLE jt (thread_id TEXT PRIMARY KEY);
      CREATE TABLE js (thread_id TEXT PRIMARY KEY);
      INSERT INTO jt VALUES ('t1');
      INSERT INTO js VALUES ('t1');
    `);
    assert.deepEqual(db.querySql('SELECT jt.thread_id FROM jt JOIN js USING (thread_id)'), [
      { thread_id: 't1' },
    ]);

    const dvRow = db.queryOneSql(
      'SELECT data_version AS dataVersion, total_changes() AS writes FROM pragma_data_version'
    );
    assert.ok(dvRow.dataVersion >= 1);
    assert.ok(dvRow.writes >= 200);

    const jres = db.queryOneSql(`
      SELECT json_set('{"id":"x"}', '$.a.b.c', 'new') AS s,
             json_insert('{"id":"x"}', '$.a.b.c', 'new') AS i,
             json_replace('{"id":"x"}', '$.a.b.c', 'new') AS r
    `);
    assert.deepEqual(JSON.parse(jres.s), { id: 'x', a: { b: { c: 'new' } } });
    assert.deepEqual(JSON.parse(jres.i), { id: 'x', a: { b: { c: 'new' } } });
    assert.deepEqual(JSON.parse(jres.r), { id: 'x' });

    assert.equal(
      db.queryOneSql(
        "SELECT replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(replace('abc', 'a', 'A'), 'b', 'B'), 'c', 'C'), 'd', 'D'), 'e', 'E'), 'f', 'F'), 'g', 'G'), 'h', 'H'), 'i', 'I'), 'j', 'J'), 'k', 'K'), 'l', 'L'), 'm', 'M'), 'n', 'N'), 'o', 'O'), 'p', 'P'), 'q', 'Q') AS v"
      ).v,
      'ABC'
    );

    db.executeSql('CREATE TABLE ev_rb (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL)');
    const tx = db.beginTransaction();
    tx.executeSql("INSERT INTO ev_rb (id) VALUES ('a')");
    tx.savepoint('sp1');
    tx.executeSql("INSERT INTO ev_rb (id) VALUES ('b')");
    tx.executeSql("INSERT INTO ev_rb (id) VALUES ('c')");
    tx.rollbackToSavepoint('sp1');
    tx.releaseSavepoint('sp1');
    tx.executeSql("INSERT INTO ev_rb (id) VALUES ('d')");
    tx.commit();
    assert.deepEqual(db.querySql('SELECT seq, id FROM ev_rb ORDER BY seq'), [
      { seq: 1, id: 'a' },
      { seq: 2, id: 'd' },
    ]);
    assert.equal(db.lastChanges, 1);
    assert.ok(db.totalChanges >= dvRow.writes + 2);
    assert.equal(db.lastInsertRowid, 2);

    db.close();
  });

  it('supports Issues #40-#41: UTF-8 strip_kw_prefix, UPDATE/ON CONFLICT SET pre-row snapshot, UPDATE/DELETE AS alias correlated subqueries, Unicode length(), uncapped FTS5 MATCH, and derived JOIN COALESCE subquery IN list', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // #41 Bug 1: UTF-8 literal prefix must not panic
    assert.deepEqual(db.querySql("SELECT 'RÉSUMÉ ÇA' GLOB '*[rR]*' AS m"), [{ m: 1 }]);

    // #41 Bug 2: UPDATE SET and ON CONFLICT DO UPDATE SET evaluate against pre-UPDATE row
    db.executeSql('CREATE TABLE t_set (id TEXT PRIMARY KEY, a INT, b INT)');
    db.executeSql("INSERT INTO t_set VALUES ('1', 10, 20)");
    assert.deepEqual(
      db.querySql("UPDATE t_set SET a = 99, b = a WHERE id = '1' RETURNING a, b"),
      [{ a: 99, b: 10 }]
    );

    db.executeSql('CREATE TABLE t_up (id TEXT PRIMARY KEY, proj TEXT, tid TEXT)');
    db.executeSql("INSERT INTO t_up VALUES ('1', 'p1', 'th1')");
    assert.deepEqual(
      db.querySql(`
        INSERT INTO t_up VALUES ('1', 'p2', NULL)
        ON CONFLICT (id) DO UPDATE SET
          proj = excluded.proj,
          tid = CASE WHEN excluded.proj != t_up.proj THEN excluded.tid ELSE COALESCE(excluded.tid, t_up.tid) END
        RETURNING proj, tid
      `),
      [{ proj: 'p2', tid: null }]
    );

    // #41 Bug 3: UPDATE/DELETE AS alias bound inside correlated subqueries
    db.executeSqlBatch(`
      CREATE TABLE n (node_id TEXT PRIMARY KEY, status TEXT);
      CREATE TABLE i (id TEXT PRIMARY KEY, node_id TEXT);
      INSERT INTO n VALUES ('n1', 'old');
      INSERT INTO i VALUES ('i1', 'n1');
    `);
    db.executeSql(
      "UPDATE n AS item SET status = 'new' WHERE item.node_id = 'n1' AND EXISTS (SELECT 1 FROM i WHERE i.node_id = item.node_id)"
    );
    assert.deepEqual(db.querySql('SELECT * FROM n'), [{ node_id: 'n1', status: 'new' }]);
    assert.deepEqual(
      db.querySql(
        "DELETE FROM n AS node WHERE node.node_id IN ('n1') AND EXISTS (SELECT 1 FROM i WHERE i.node_id = node.node_id) RETURNING 1 AS one"
      ),
      [{ one: 1 }]
    );
    assert.deepEqual(db.querySql('SELECT * FROM n'), []);

    // #40 Bug 1: length(TEXT) returns Unicode char count; length(BLOB) & octet_length return bytes
    assert.deepEqual(
      db.querySql(
        'SELECT length(?) AS char_len, length(CAST(? AS BLOB)) AS byte_len, octet_length(?) AS octets',
        ['RÉSUMÉ', 'RÉSUMÉ', 'RÉSUMÉ']
      ),
      [{ char_len: 6, byte_len: 8, octets: 8 }]
    );

    // #40 Bug 2: FTS5 MATCH without LIMIT does not truncate at 10,000 rows
    db.executeSql("CREATE VIRTUAL TABLE cjk USING fts5(text, content='', contentless_delete=1)");
    const tx = db.beginTransaction();
    for (let k = 1; k <= 12000; k++) {
      tx.executeSql('INSERT INTO cjk (rowid, text) VALUES (?, ?)', [k, k === 1 ? 'deploy 部署' : '部署']);
    }
    tx.commit();
    const hits = db.querySql(`SELECT rowid FROM cjk WHERE cjk MATCH '"部署"' ORDER BY rowid DESC`);
    assert.equal(hits.length, 12000);
    assert.equal(hits[0].rowid, 12000);
    assert.equal(hits.at(-1).rowid, 1);

    // #40 Bug 3: Correlated scalar subquery inside COALESCE(...) NOT IN (...) on derived-table JOIN
    db.executeSqlBatch(`
      CREATE TABLE sub (thread_id TEXT, child_thread_id TEXT);
      CREATE TABLE t_join (thread_id TEXT PRIMARY KEY);
      CREATE TABLE nodes (node_id TEXT PRIMARY KEY, thread_id TEXT);
      INSERT INTO sub VALUES ('p1', 'c1');
      INSERT INTO t_join VALUES ('c1');
      INSERT INTO nodes VALUES ('n1', 'c1');
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT t_join.thread_id
        FROM (SELECT DISTINCT child_thread_id FROM sub WHERE thread_id = 'p1') AS child
        CROSS JOIN t_join ON t_join.thread_id = child.child_thread_id
        WHERE COALESCE((SELECT nodes.node_id FROM nodes WHERE nodes.thread_id = t_join.thread_id LIMIT 1), '') NOT IN ('x')
      `),
      [{ thread_id: 'c1' }]
    );

    db.close();
  });

  it('supports Issues #42-#43: FTS5 NEAR(...) proximity syntax and O(L + R) CTE/derived probe join + unused CTE pruning', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // #42: FTS5 NEAR("a" "b" "c", N) proximity queries (trigram + unicode61)
    db.executeSql(
      "CREATE VIRTUAL TABLE fts USING fts5(text, content='', contentless_delete=1, tokenize='trigram')"
    );
    db.executeSql('INSERT INTO fts (rowid, text) VALUES (1, ?)', [
      'run** *************the** *************app',
    ]);
    assert.deepEqual(
      db.querySql('SELECT rowid FROM fts WHERE fts MATCH ?', ['"run" "the" "app"']),
      [{ rowid: 1 }]
    );
    assert.deepEqual(
      db.querySql('SELECT rowid FROM fts WHERE fts MATCH ?', ['NEAR("run" "the" "app", 51)']),
      [{ rowid: 1 }]
    );
    assert.deepEqual(
      db.querySql('SELECT rowid FROM fts WHERE fts MATCH ?', ['NEAR("run" "the" "app", 37)']),
      [{ rowid: 1 }]
    );
    assert.deepEqual(
      db.querySql('SELECT rowid FROM fts WHERE fts MATCH ?', ['NEAR("run" "the" "app", 36)']),
      []
    );

    // #43: O(L + R) hash-probe join on CTE right-hand side (20 runs x 900 items) + unused CTE pruning
    db.executeSqlBatch(`
      CREATE TABLE items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT, type TEXT);
      CREATE INDEX items_run_ord ON items (run_id, ordinal);
      CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT, ordinal INT);
    `);
    const tx = db.beginTransaction();
    for (let r = 1; r <= 20; r++) {
      tx.executeSql('INSERT INTO runs VALUES (?, ?, ?)', ['r' + r, 't1', r]);
    }
    for (let i = 1; i <= 900; i++) {
      tx.executeSql('INSERT INTO items VALUES (?, ?, ?, ?, ?)', [
        'i' + i,
        't1',
        'r' + (((i - 1) % 20) + 1),
        i,
        i <= 20 ? 'user_message' : 'tool_call',
      ]);
    }
    tx.commit();

    const t0 = performance.now();
    const rows = db.querySql(`
      WITH eligible AS (
        SELECT item.rowid AS item_rowid, item.ordinal, item.type
        FROM items AS item
        WHERE item.thread_id = 't1'
      )
      SELECT start.ordinal
      FROM runs AS recent_run
      CROSS JOIN eligible AS start ON start.item_rowid = (
        SELECT first_input.rowid FROM items AS first_input
        WHERE first_input.run_id = recent_run.run_id AND first_input.type = 'user_message'
        ORDER BY first_input.ordinal LIMIT 1
      )
      WHERE recent_run.thread_id = 't1'
      ORDER BY recent_run.ordinal DESC LIMIT 10
    `);
    const elapsedMs = performance.now() - t0;
    assert.deepEqual(
      rows.map((r) => r.ordinal),
      [20, 19, 18, 17, 16, 15, 14, 13, 12, 11]
    );
    assert.ok(elapsedMs < 100, `expected <100ms for 20x900 CTE probe join, got ${elapsedMs.toFixed(1)}ms`);

    const pruned = db.queryOneSql(`
      WITH RECURSIVE
        unused_cte(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM unused_cte WHERE n < 200000),
        used_cte(v) AS (SELECT 42)
      SELECT v FROM used_cte
    `);
    assert.deepEqual(pruned, { v: 42 });

    db.close();
  });

  it('supports Issue #44: correlated EXISTS over derived tables and MIN/MAX/AVG window functions', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // Bug 1: Correlated EXISTS over a derived table
    db.executeSqlBatch(`
      CREATE TABLE counts (thread_id TEXT, run_key TEXT, item_count INT, PRIMARY KEY (thread_id, run_key)) WITHOUT ROWID;
      CREATE TABLE items (id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT);
      INSERT INTO counts VALUES ('t1', 'r1', 20);
      INSERT INTO items VALUES ('i1', 't1', 'r1', 1);
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT counts.run_key AS run_id
        FROM counts
        WHERE counts.thread_id = 't1'
          AND EXISTS (
            SELECT 1
            FROM (SELECT run_id, ordinal FROM items WHERE thread_id = 't1') AS item
            WHERE item.run_id = counts.run_key AND item.ordinal >= 0
          )
      `),
      [{ run_id: 'r1' }]
    );

    // Feature 2: MIN, MAX, AVG window functions
    db.executeSqlBatch(`
      CREATE TABLE tw (id TEXT PRIMARY KEY, run_id TEXT, ord INT);
      INSERT INTO tw VALUES ('1', 'r1', 10), ('2', 'r1', 20);
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT id,
          MAX(CASE WHEN ord = 10 THEN ord ELSE 0 END) OVER (PARTITION BY run_id ORDER BY ord) AS seg,
          MIN(ord) OVER (PARTITION BY run_id ORDER BY ord) AS min_ord,
          AVG(ord) OVER (PARTITION BY run_id ORDER BY ord) AS avg_ord
        FROM tw
        ORDER BY ord
      `),
      [
        { id: '1', seg: 10, min_ord: 10, avg_ord: 10 },
        { id: '2', seg: 10, min_ord: 10, avg_ord: 15 },
      ]
    );

    db.close();
  });

  it('supports Issue #45: outer expr folding to PK_LOOKUP, EXISTS early-exit, and reverse index scan streaming', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // 1. Outer expression constant folding: pk = json_extract(outer.col, '$.messageId')
    db.executeSqlBatch(`
      CREATE TABLE msgs (message_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
      CREATE INDEX msgs_thread ON msgs (thread_id);
      CREATE TABLE items (turn_item_id TEXT PRIMARY KEY, thread_id TEXT, payload_json TEXT);
      CREATE INDEX items_thread ON items (thread_id);
    `);
    const tx1 = db.beginTransaction();
    for (let i = 1; i <= 600; i++) {
      tx1.executeSql('INSERT INTO msgs VALUES (?, ?, ?)', ['m' + i, 't1', `{"text":"hello ${i}"}`]);
      tx1.executeSql('INSERT INTO items VALUES (?, ?, ?)', ['i' + i, 't1', `{"messageId":"m${i}"}`]);
    }
    tx1.commit();

    const tFold = performance.now();
    const foldRows = db.querySql(`
      SELECT item.turn_item_id,
        CASE WHEN EXISTS (
          SELECT 1 FROM msgs AS msg
          WHERE msg.message_id = json_extract(item.payload_json, '$.messageId')
            AND msg.thread_id = 't1'
        ) THEN 1 ELSE 0 END AS found
      FROM items AS item
      WHERE item.thread_id = 't1'
    `);
    const foldMs = performance.now() - tFold;
    assert.equal(foldRows.length, 600);
    assert.ok(foldRows.every((r) => r.found === 1));
    assert.ok(foldMs < 100, `expected <100ms for 600 folded PK lookups, got ${foldMs.toFixed(1)}ms`);

    // 2 & 3. EXISTS LIMIT 1 early-exit + reverse index scan for ORDER BY trailing_col DESC LIMIT K
    db.executeSqlBatch(`
      CREATE TABLE events (id TEXT PRIMARY KEY, thread_id TEXT, run_id TEXT, ordinal INT, type TEXT, payload_json TEXT);
      CREATE INDEX events_thread_ord ON events (thread_id, ordinal);
      CREATE INDEX events_run_ord ON events (run_id, ordinal);
    `);
    const tx2 = db.beginTransaction();
    for (let i = 1; i <= 600; i++) {
      tx2.executeSql('INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)', [
        'i' + i,
        't1',
        'r1',
        i,
        i === 1 ? 'command_execution' : 'assistant_message',
        `{"text":"hello ${i}"}`,
      ]);
    }
    tx2.commit();

    const qRev = `
      SELECT ordinal FROM events AS e
      WHERE e.thread_id = 't1' AND e.type = 'assistant_message'
        AND EXISTS (
          SELECT 1 FROM events AS w
          WHERE w.thread_id = 't1' AND w.run_id = e.run_id AND w.type = 'command_execution' AND w.ordinal < e.ordinal
        )
      ORDER BY ordinal DESC LIMIT 75
    `;
    const eqp = db.querySql('EXPLAIN QUERY PLAN ' + qRev).map((r) => r.detail).join('\n');
    assert.match(eqp, /events_thread_ord/);
    assert.match(eqp, /STREAM PAGE Desc/);
    assert.doesNotMatch(eqp, /\bSORT\b/);

    const tRev = performance.now();
    const revRows = db.querySql(qRev);
    const revMs = performance.now() - tRev;
    assert.equal(revRows.length, 75);
    assert.equal(revRows[0].ordinal, 600);
    assert.equal(revRows[74].ordinal, 526);
    assert.ok(revMs < 100, `expected <100ms for reverse stream + EXISTS early-exit, got ${revMs.toFixed(1)}ms`);

    db.close();
  });

  it('supports Issues #46-#47: SQLite INTEGER/rowid numeric-string affinity coercion and importSqlite with contentless FTS5', () => {
    // Issue #46: INTEGER/rowid affinity coercion against numeric string parameters
    const db = Database.inMemory({ strictIndexes: false });
    db.executeSql('CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER)');
    db.executeSql("INSERT INTO t (id, n) VALUES ('a', 1), ('b', 2), ('c', 3)");

    assert.deepEqual(db.querySql('SELECT id FROM t WHERE n > ? ORDER BY n', ['1']), [{ id: 'b' }, { id: 'c' }]);
    assert.deepEqual(db.querySql('SELECT id FROM t WHERE n = ?', ['2']), [{ id: 'b' }]);
    assert.deepEqual(db.querySql('SELECT id FROM t WHERE rowid > ? ORDER BY rowid', ['1']), [
      { id: 'b' },
      { id: 'c' },
    ]);
    assert.deepEqual(db.querySql('SELECT id FROM t WHERE rowid = ?', ['2']), [{ id: 'b' }]);

    // Cursor pagination with CAST(rowid AS TEXT) + PreparedSql + UPDATE WHERE rowid = ?
    const page1 = db.querySql('SELECT id, CAST(rowid AS TEXT) AS cursor FROM t ORDER BY rowid LIMIT 1');
    assert.deepEqual(page1, [{ id: 'a', cursor: '1' }]);
    const stmtNext = db.prepareSql('SELECT id FROM t WHERE rowid > ? ORDER BY rowid');
    assert.deepEqual(stmtNext.query([page1[0].cursor]), [{ id: 'b' }, { id: 'c' }]);

    const upd = db.executeSql('UPDATE t SET n = 20 WHERE rowid = ?', ['2']);
    assert.equal(upd.affected, 1);
    assert.deepEqual(db.queryOneSql('SELECT n FROM t WHERE id = ?', ['b']), { n: 20 });
    assert.deepEqual(db.queryOneSql("SELECT 1 = '1' AS eq"), { eq: 0 });
    db.close();

    // Issue #47: importSqlite handles contentless FTS5 virtual tables, shadow tables, WITHOUT ROWID, and rowid ordering
    withTempDir((dir) => {
      const sqPath = join(dir, 'fts-contentless.sqlite');
      const hpqlPath = join(dir, 'fts-contentless.hpqldb');

      const src = new DatabaseSync(sqPath);
      src.exec(`
        CREATE TABLE docs (id TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE INDEX idx_docs_body ON docs (body);
        CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
        CREATE VIRTUAL TABLE docs_fts USING fts5(body, content = '', contentless_delete = 1, tokenize = 'trigram');
        CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
          INSERT INTO docs_fts (rowid, body) VALUES (NEW.rowid, NEW.body);
        END;
      `);
      // Insert in reverse PK order so rowid order ('z' -> 1, 'a' -> 2) differs from TEXT PK order
      src.prepare('INSERT INTO docs (id, body) VALUES (?, ?)').run('z', 'first inserted doc');
      src.prepare('INSERT INTO docs (id, body) VALUES (?, ?)').run('a', 'second inserted doc');
      src.prepare('INSERT INTO kv (k, v) VALUES (?, ?)').run('k1', 'v1');
      src.close();

      const stats = importSqlite(sqPath, hpqlPath);
      assert.equal(stats.tables, 3); // docs, kv, docs_fts
      assert.equal(stats.indexes, 1); // idx_docs_body
      assert.equal(stats.triggers, 1); // docs_ai
      assert.equal(stats.rows, 5); // 2 docs + 1 kv + 2 contentless docs_fts rows (#77)

      const migrated = Database.open(hpqlPath, { encryption: { mode: 'none' } });
      // #77: contentless docs_fts rows populated during import are immediately searchable
      assert.deepEqual(
        migrated.querySql('SELECT body FROM docs_fts WHERE docs_fts MATCH ?', ['first inserted']),
        [{ body: 'first inserted doc' }]
      );
      // Implicit rowid order preserved ('z' before 'a')
      const docsOrdered = migrated.querySql('SELECT id, rowid FROM docs ORDER BY rowid ASC');
      assert.deepEqual(
        docsOrdered.map((r) => r.id),
        ['z', 'a']
      );
      assert.deepEqual(migrated.querySql('SELECT k, v FROM kv'), [{ k: 'k1', v: 'v1' }]);

      // No leaked FTS5 shadow tables in sqlite_master
      const tblNames = migrated
        .querySql("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map((r) => r.name);
      assert.ok(!tblNames.some((n) => n.startsWith('docs_fts_')), `unexpected shadow tables: ${tblNames}`);

      // Trigger fires on new inserts and populates docs_fts cleanly
      migrated.executeSql('INSERT INTO docs (id, body) VALUES (?, ?)', ['m', 'fresh_trigram_signal']);
      const hits = migrated.querySql('SELECT body FROM docs_fts WHERE docs_fts MATCH ?', ['trigram_signal']);
      assert.deepEqual(hits, [{ body: 'fresh_trigram_signal' }]);
      migrated.close();
    });
  });

  it('supports Issue #48: extendAsync, parallel bulk FTS5 INSERT SELECT, and pure-Rust SQLite3 B-tree + WAL native importer (with node:sqlite parity)', async () => {
    // 1. #48.1 & #48.4: loader.extendAsync + parallel expression indexes + bulk INSERT INTO <fts5> SELECT
    {
      const db = Database.inMemory({ strictIndexes: false });
      db.executeSqlBatch(`
        CREATE TABLE ev (id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, deleted_at TEXT);
        CREATE INDEX idx_ev_kind ON ev (json_extract(payload_json, '$.kind'));
        CREATE INDEX idx_ev_live ON ev (json_extract(payload_json, '$.kind')) WHERE deleted_at IS NULL;
        CREATE VIRTUAL TABLE ev_fts USING fts5(body, content='', contentless_delete=1, tokenize='trigram');
      `);
      const batch = [];
      for (let i = 1; i <= 1500; i++) {
        batch.push([
          `id-${String(10000 - i).padStart(5, '0')}`,
          JSON.stringify({ kind: i % 3 === 0 ? 'special' : 'normal', text: i === 777 ? 'hypernova_signal_777' : `row_${i}` }),
          i % 6 === 0 ? '2026-01-01' : null,
          null,
        ]);
      }
      const loader = db.bulkLoader();
      await loader.extendAsync('ev', batch);
      await loader.finishAsync();

      assert.equal(
        db.queryOneSql("SELECT COUNT(*) AS c FROM ev WHERE json_extract(payload_json, '$.kind') = 'special'").c,
        500
      );
      assert.equal(
        db.queryOneSql("SELECT COUNT(*) AS c FROM ev WHERE deleted_at IS NULL AND json_extract(payload_json, '$.kind') = 'special'").c,
        250
      );
      // Bulk FTS5 rebuild via INSERT INTO <fts5> SELECT
      const ftsRes = db.executeSql(
        "INSERT INTO ev_fts (rowid, body) SELECT rowid, json_extract(payload_json, '$.text') FROM ev"
      );
      assert.equal(ftsRes.affected, 1500);
      const hits = db.querySql("SELECT rowid FROM ev_fts WHERE ev_fts MATCH 'hypernova_signal'");
      assert.deepEqual(hits, [{ rowid: 777 }]);
      db.close();
    }

    // 2. #48.2 & #48.5: Pure-Rust native SQLite3 importer (sync + async) AND node:sqlite fallback
    //    on a rich WAL-mode SQLite DB with uncheckpointed WAL frames, >18KB overflow rows,
    //    WITHOUT ROWID composite PKs, rowid deletion gaps, ALTER TABLE ADD COLUMN DEFAULT,
    //    FK child-before-parent, expression/partial indexes, all 3 FTS5 flavors, and triggers.
    await withTempDirAsync(async (dir) => {
      const sqPath = join(dir, 'rich.sqlite');
      const src = new DatabaseSync(sqPath);
      src.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA wal_autocheckpoint = 0;
        PRAGMA foreign_keys = OFF;

        -- FK child created BEFORE parent in sqlite_master!
        CREATE TABLE child_items (
          id INTEGER PRIMARY KEY,
          parent_id INTEGER NOT NULL REFERENCES parents(id),
          label TEXT NOT NULL
        );
        CREATE TABLE parents (
          id INTEGER PRIMARY KEY,
          name TEXT NOT NULL
        );

        -- TEXT PRIMARY KEY with deleted rows (rowid gaps) + large overflow JSON + ALTER TABLE ADD COLUMN
        CREATE TABLE articles (
          slug TEXT PRIMARY KEY,
          tag TEXT NOT NULL,
          deleted_at TEXT,
          payload_json TEXT NOT NULL
        );
        CREATE INDEX idx_art_kind ON articles (json_extract(payload_json, '$.kind'));
        CREATE INDEX idx_art_live ON articles (json_extract(payload_json, '$.kind')) WHERE deleted_at IS NULL;
        CREATE INDEX idx_art_tag_l ON articles (lower(tag));

        -- WITHOUT ROWID composite PK in non-prefix reversed column order + REAL storing int & float
        CREATE TABLE wr_metrics (
          a TEXT NOT NULL,
          b INTEGER NOT NULL,
          c TEXT NOT NULL,
          score REAL NOT NULL,
          PRIMARY KEY (c, a)
        ) WITHOUT ROWID;

        -- PK-less table + explicit rowid INTEGER PRIMARY KEY table
        CREATE TABLE log_entries (msg TEXT NOT NULL, sev INTEGER NOT NULL);
        CREATE TABLE explicit_rid (rowid INTEGER PRIMARY KEY, val TEXT NOT NULL);

        -- All 3 FTS5 flavors: standalone, external-content, and contentless
        CREATE VIRTUAL TABLE standalone_fts USING fts5(title, body, meta UNINDEXED);
        CREATE VIRTUAL TABLE ext_fts USING fts5(tag, payload_json, content='articles');
        CREATE VIRTUAL TABLE cl_fts USING fts5(body, content='', contentless_delete=1, tokenize='trigram');

        CREATE TABLE trigger_log (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL);
        CREATE TRIGGER articles_ai AFTER INSERT ON articles BEGIN
          INSERT INTO trigger_log (slug) VALUES (NEW.slug);
          INSERT INTO cl_fts (rowid, body) VALUES (NEW.rowid, NEW.payload_json);
        END;
      `);

      const bigBlob = 'X'.repeat(18_500);
      src.exec(`
        INSERT INTO parents VALUES (10, 'root-parent');
        INSERT INTO child_items VALUES (1, 10, 'first-child');

        INSERT INTO articles (slug, tag, deleted_at, payload_json) VALUES
          ('z-first', 'Alpha', NULL, '{"kind":"news","pad":"${bigBlob}","id":1}'),
          ('m-deleted', 'Beta', NULL, '{"kind":"drop","id":2}'),
          ('a-third', 'ALPHA', '2026-01-01', '{"kind":"news","id":3}'),
          ('k-deleted', 'Beta', NULL, '{"kind":"drop","id":4}'),
          ('b-fifth', 'Gamma', NULL, '{"kind":"guide","id":5}');
        DELETE FROM articles WHERE slug IN ('m-deleted', 'k-deleted');
        ALTER TABLE articles ADD COLUMN extra TEXT DEFAULT 'backfilled';

        INSERT INTO wr_metrics (a, b, c, score) VALUES
          ('a1', 100, 'c2', 5),
          ('a2', 200, 'c1', 3.25);

        INSERT INTO log_entries (msg, sev) VALUES ('boot', 1), ('ready', 2);
        INSERT INTO explicit_rid (rowid, val) VALUES (42, 'answer'), (99, 'ninety-nine');

        INSERT INTO standalone_fts (rowid, title, body, meta) VALUES
          (7, 'Rocket Guide', 'Propulsion telemetry calibration', 'unindexed-tag'),
          (11, 'Ocean Atlas', 'Deep bathymetry sonar charts', 'unindexed-sea');
        INSERT INTO ext_fts (ext_fts) VALUES ('rebuild');
      `);

      // Checkpoint once, then add MORE rows in WAL-only frames (wal_autocheckpoint=0)
      // while keeping `src` open so the -wal file contains live uncheckpointed committed frames!
      src.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      src.exec(`
        INSERT INTO articles (slug, tag, deleted_at, payload_json, extra) VALUES
          ('wal-only', 'Delta', NULL, '{"kind":"wal_news","id":6}', 'explicit-wal');
        INSERT INTO child_items VALUES (2, 10, 'wal-child');
        INSERT INTO standalone_fts (rowid, title, body, meta) VALUES
          (25, 'WAL Dispatch', 'Uncheckpointed wal_frame_token signal', 'wal-meta');
      `);

      const verifyMigrated = (hpqlPath, label, expectedExactRowids) => {
        const db = Database.open(hpqlPath, { encryption: { mode: 'none' }, strictIndexes: false });
        try {
          assert.equal(db.segmentCount(), 1, `${label}: expected single compacted segment`);

          // FK child + parent (including WAL-only child!)
          assert.deepEqual(db.querySql('SELECT id, parent_id, label FROM child_items ORDER BY id'), [
            { id: 1, parent_id: 10, label: 'first-child' },
            { id: 2, parent_id: 10, label: 'wal-child' },
          ]);

          // Articles: rowid order, overflow >18KB payload, ALTER TABLE ADD COLUMN default, WAL-only row
          const arts = db.querySql('SELECT rowid, slug, extra, length(payload_json) AS plen FROM articles ORDER BY rowid ASC');
          assert.deepEqual(
            arts.map((r) => r.slug),
            ['z-first', 'a-third', 'b-fifth', 'wal-only']
          );
          if (expectedExactRowids) {
            assert.deepEqual(
              arts.map((r) => r.rowid),
              [1, 3, 5, 6]
            );
          }
          assert.equal(arts[0].extra, 'backfilled');
          assert.equal(arts[3].extra, 'explicit-wal');
          assert.ok(arts[0].plen > 18_500, `${label}: expected >18.5KB overflow payload preserved`);

          // Expression & partial indexes
          assert.equal(
            db.queryOneSql("SELECT COUNT(*) AS c FROM articles WHERE json_extract(payload_json, '$.kind') = 'news'").c,
            2
          );
          assert.equal(
            db.queryOneSql("SELECT COUNT(*) AS c FROM articles WHERE deleted_at IS NULL AND json_extract(payload_json, '$.kind') = 'news'").c,
            1
          );
          assert.equal(
            db.queryOneSql("SELECT COUNT(*) AS c FROM articles WHERE lower(tag) = 'alpha'").c,
            2
          );
          assert.deepEqual(
            db.querySql("SELECT slug FROM articles WHERE json_extract(payload_json, '$.kind') = 'wal_news'"),
            [{ slug: 'wal-only' }]
          );

          // WITHOUT ROWID composite PK column order + REAL coercion
          assert.deepEqual(db.querySql('SELECT a, b, c, score FROM wr_metrics ORDER BY c, a'), [
            { a: 'a2', b: 200, c: 'c1', score: 3.25 },
            { a: 'a1', b: 100, c: 'c2', score: 5 },
          ]);

          // PK-less + explicit rowid INTEGER PRIMARY KEY
          assert.deepEqual(db.querySql('SELECT rowid, msg, sev FROM log_entries ORDER BY rowid'), [
            { rowid: 1, msg: 'boot', sev: 1 },
            { rowid: 2, msg: 'ready', sev: 2 },
          ]);
          assert.deepEqual(db.querySql('SELECT rowid, val FROM explicit_rid ORDER BY rowid'), [
            { rowid: 42, val: 'answer' },
            { rowid: 99, val: 'ninety-nine' },
          ]);

          // Standalone FTS5 (including WAL-only doc!) + External-content FTS5
          assert.deepEqual(
            db.querySql("SELECT rowid, title, meta FROM standalone_fts WHERE standalone_fts MATCH 'telemetry'"),
            [{ rowid: 7, title: 'Rocket Guide', meta: 'unindexed-tag' }]
          );
          assert.deepEqual(
            db.querySql("SELECT rowid, title FROM standalone_fts WHERE standalone_fts MATCH 'wal_frame_token'"),
            [{ rowid: 25, title: 'WAL Dispatch' }]
          );
          assert.deepEqual(
            db.querySql("SELECT rowid FROM ext_fts WHERE ext_fts MATCH 'wal_news'"),
            [{ rowid: 6 }]
          );

          // Trigger did NOT fire during bulk migration (only the 5 rows inserted in SQLite before migration!)
          const logBefore = db.queryOneSql('SELECT COUNT(*) AS c FROM trigger_log').c;
          assert.equal(logBefore, 6); // 5 initial + 1 wal-only in SQLite's trigger_log, NOT duplicated!

          // Post-migration INSERT fires trigger and populates contentless cl_fts!
          db.executeSql(
            "INSERT INTO articles (slug, tag, deleted_at, payload_json, extra) VALUES ('post-mig', 'Post', NULL, '{\"kind\":\"post_signal_xyz\"}', 'ok')"
          );
          assert.equal(db.queryOneSql('SELECT COUNT(*) AS c FROM trigger_log').c, 7);
          assert.equal(
            db.querySql("SELECT rowid FROM cl_fts WHERE cl_fts MATCH 'post_signal_xyz'").length,
            1
          );
        } finally {
          db.close();
        }
      };

      try {
        const outDefault = join(dir, 'out-default.hpqldb');
        const outAsync = join(dir, 'out-async.hpqldb');
        const outJs = join(dir, 'out-js.hpqldb');

        const sNative = importSqlite(sqPath, outDefault);
        assert.equal(sNative.indexes, 3);
        assert.equal(sNative.triggers, 1);
        assert.ok(sNative.rows >= 20);

        const sAsync = await importSqliteNativeAsync(sqPath, outAsync);
        assert.equal(sAsync.tables, sNative.tables);
        assert.equal(sAsync.indexes, sNative.indexes);
        assert.equal(sAsync.triggers, sNative.triggers);
        assert.equal(sAsync.rows, sNative.rows);

        const sJs = importSqlite(sqPath, outJs, { engine: 'node:sqlite' });
        assert.equal(sJs.tables, sNative.tables);
        assert.equal(sJs.indexes, sNative.indexes);
        assert.equal(sJs.triggers, sNative.triggers);

        verifyMigrated(outDefault, 'importSqlite(native)', true);
        verifyMigrated(outAsync, 'importSqliteNativeAsync', true);
        verifyMigrated(outJs, 'importSqlite(node:sqlite)', false);
      } finally {
        src.close();
      }
    });
  });

  it('supports Issue #49: uncorrelated CTE/derived/UNION subquery caching and INDEXED BY + streaming MIN/MAX index seek', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // 1. Uncorrelated IN (WITH ... UNION ALL ...) cached once in SubqueryCache across 1,000 outer rows
    db.executeSqlBatch(`
      CREATE TABLE threads (thread_id TEXT PRIMARY KEY, deleted_at TEXT);
      CREATE TABLE ev_a (id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
      CREATE TABLE ev_b (id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
      CREATE INDEX idx_eva_status ON ev_a (status);
      CREATE INDEX idx_evb_status ON ev_b (status);
    `);
    const loader1 = db.bulkLoader();
    const threads = [];
    const evA = [];
    const evB = [];
    for (let i = 1; i <= 1000; i++) {
      threads.push([`th-${String(i).padStart(4, '0')}`, i % 20 === 0 ? '2026-01-01' : null, null]);
      evA.push([i, `th-${String(i).padStart(4, '0')}`, i === 13 || i === 55 ? 'pending' : 'done']);
      evB.push([i, `th-${String(i).padStart(4, '0')}`, i === 77 ? 'pending' : 'done']);
    }
    loader1.extend('threads', threads);
    loader1.extend('ev_a', evA);
    loader1.extend('ev_b', evB);
    loader1.finish();

    const tSub = performance.now();
    const matchedThreads = db.querySql(`
      SELECT thread_id FROM threads
      WHERE deleted_at IS NULL
        AND thread_id IN (
          WITH a AS (SELECT thread_id FROM ev_a WHERE status = 'pending'),
               b AS (SELECT thread_id FROM ev_b WHERE status = 'pending')
          SELECT thread_id FROM a
          UNION ALL
          SELECT thread_id FROM b
        )
      ORDER BY thread_id
    `);
    const subMs = performance.now() - tSub;
    assert.deepEqual(
      matchedThreads.map((r) => r.thread_id),
      ['th-0013', 'th-0055', 'th-0077']
    );
    assert.ok(subMs < 100, `expected <100ms for cached CTE+UNION IN subquery, got ${subMs.toFixed(1)}ms`);

    // 2. INDEXED BY + streaming MAX(sequence) / MIN(sequence) across 20,000 events
    db.executeSqlBatch(`
      CREATE TABLE orchestration_events (
        event_id TEXT PRIMARY KEY,
        application_event_version INTEGER NOT NULL,
        aggregate_kind TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        sequence INTEGER
      );
      CREATE INDEX idx_orch_events_stream_version
        ON orchestration_events (aggregate_kind, stream_id);
      CREATE INDEX idx_orchestration_events_application_sequence
        ON orchestration_events (application_event_version, sequence);
    `);
    const loader2 = db.bulkLoader();
    const evRows = [];
    for (let i = 1; i <= 20_000; i++) {
      evRows.push([
        `ev-${String(i).padStart(6, '0')}`,
        i % 2 === 0 ? 2 : 1,
        i % 5 === 0 ? 'project' : 'thread',
        `stream-${i % 100}`,
        i <= 10 || i > 19_990 ? null : i,
        null,
      ]);
    }
    loader2.extend('orchestration_events', evRows);
    loader2.finish();

    const qHinted = `
      SELECT MAX(sequence) AS sequence
      FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
      WHERE application_event_version = 2 AND aggregate_kind = 'thread'
    `;
    const eqp = db
      .querySql(`EXPLAIN QUERY PLAN ${qHinted}`)
      .map((r) => r.detail)
      .join('\n');
    assert.match(eqp, /idx_orchestration_events_application_sequence/);
    assert.match(eqp, /STREAM MIN_MAX Desc/);

    const tMax = performance.now();
    const maxRow = db.queryOneSql(qHinted);
    const maxMs = performance.now() - tMax;
    assert.deepEqual(maxRow, { sequence: 19_988 });
    assert.ok(maxMs < 20, `expected <20ms for streaming MAX(sequence), got ${maxMs.toFixed(2)}ms`);

    // Also works automatically WITHOUT INDEXED BY and via PreparedSql
    const autoRow = db.queryOneSql(`
      SELECT MAX(sequence) AS sequence
      FROM orchestration_events
      WHERE application_event_version = 2 AND aggregate_kind = 'thread'
    `);
    assert.deepEqual(autoRow, { sequence: 19_988 });

    const psMin = db.prepareSql(`
      SELECT MIN(sequence) AS sequence
      FROM orchestration_events INDEXED BY idx_orchestration_events_application_sequence
      WHERE application_event_version = ? AND aggregate_kind = ?
    `);
    assert.deepEqual(psMin.queryOne([2, 'thread']), { sequence: 12 });

    // Unknown INDEXED BY index raises error cleanly
    assert.throws(
      () => db.querySql('SELECT MAX(sequence) FROM orchestration_events INDEXED BY idx_no_such_index'),
      /no such index/i
    );

    db.close();
  });

  it('supports Issue #50: pushes uncorrelated IN (SELECT ...) into INDEX_MULTI_SCAN / PK_MULTI_LOOKUP with multi-column IN expansion', () => {
    const db = Database.inMemory({ strictIndexes: false });
    db.executeSqlBatch(`
      CREATE TABLE turn_items (
        turn_item_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        type TEXT NOT NULL,
        status TEXT NOT NULL
      );
      CREATE INDEX turn_items_thread_type_idx ON turn_items (thread_id, type);
      CREATE INDEX turn_items_active_run_idx ON turn_items (status, thread_id);
      CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        status TEXT NOT NULL
      );
    `);

    const loader = db.bulkLoader();
    const runs = [];
    for (let r = 1; r <= 500; r++) {
      runs.push([`run-${String(r).padStart(4, '0')}`, r % 5 === 0 ? 'running' : 'completed', null]);
    }
    const items = [];
    for (let i = 1; i <= 25_000; i++) {
      items.push([
        `ti-${String(i).padStart(6, '0')}`,
        `th-${String((i % 500) + 1).padStart(4, '0')}`,
        `run-${String((i % 500) + 1).padStart(4, '0')}`,
        i % 4 === 0 ? 'assistant_message' : i % 4 === 1 ? 'tool_call' : i % 4 === 2 ? 'user_message' : 'notification',
        'completed',
        null,
      ]);
    }
    // 10 active threads -> 10 * 2 = 20 composite (thread_id, type) prefixes
    for (let k = 1; k <= 10; k++) {
      items.push([
        `ti-act-${k}`,
        `th-${String(k).padStart(4, '0')}`,
        `run-${String(k).padStart(4, '0')}`, // run-0005 & run-0010 are 'running', rest 'completed'
        k <= 3 ? 'user_message' : k <= 5 ? 'notification' : 'tool_call',
        k <= 5 ? 'pending' : 'running',
        null,
      ]);
    }
    loader.extend('runs', runs);
    loader.extend('turn_items', items);
    loader.finish();

    const q = `
      SELECT item.thread_id
      FROM turn_items AS item INDEXED BY turn_items_thread_type_idx
      JOIN runs AS run ON run.run_id = item.run_id
      WHERE item.thread_id IN (
        SELECT DISTINCT thread_id FROM turn_items INDEXED BY turn_items_active_run_idx
        WHERE status IN ('pending', 'running', 'waiting')
      )
        AND item.type IN ('user_message', 'notification')
        AND item.status = 'pending'
        AND run.status IN ('completed', 'interrupted', 'failed', 'cancelled')
      ORDER BY item.thread_id
    `;
    const eqp = db
      .querySql(`EXPLAIN QUERY PLAN ${q}`)
      .map((r) => r.detail)
      .join('\n');
    assert.match(eqp, /INDEX_MULTI_SCAN USING turn_items_thread_type_idx \(prefixes=20\)/);

    const t0 = performance.now();
    const res = db.querySql(q);
    const ms = performance.now() - t0;
    assert.deepEqual(
      res.map((r) => r.thread_id),
      ['th-0001', 'th-0002', 'th-0003', 'th-0004']
    );
    assert.ok(ms < 25, `expected <25ms for pushed INDEX_MULTI_SCAN across 25k items, got ${ms.toFixed(2)}ms`);

    // Empty subquery short-circuits cleanly
    assert.deepEqual(
      db.querySql(`
        SELECT item.thread_id FROM turn_items AS item INDEXED BY turn_items_thread_type_idx
        WHERE item.thread_id IN (SELECT thread_id FROM turn_items WHERE status = 'nonexistent')
      `),
      []
    );

    db.close();
  });

  it('supports Issue #51: resolves INDEXED BY sqlite_autoindex_<table>_<n> to PK and anonymous UNIQUE constraints', () => {
    const db = Database.inMemory({ strictIndexes: false });
    db.executeSqlBatch(`
      CREATE TABLE nodes (
        node_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX nodes_thread_idx ON nodes (thread_id);
      CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        tenant TEXT NOT NULL,
        slug TEXT NOT NULL,
        UNIQUE (tenant, slug)
      );
      INSERT INTO nodes VALUES ('n1', 't1', '{"root":true}'), ('n2', 't1', '{"root":false}');
      INSERT INTO runs VALUES ('r1', 't1', '{"rootNodeId":"n1"}');
      INSERT INTO users VALUES (1, 'a@ex.com', 'ten', 's1'), (2, 'b@ex.com', 'ten', 's2');
    `);

    const q = `
      SELECT payload_json FROM nodes
      INDEXED BY sqlite_autoindex_nodes_1
      WHERE thread_id = ?
        AND node_id IN (
          SELECT json_extract(payload_json, '$.rootNodeId')
          FROM runs
          WHERE thread_id = ? AND run_id = ?
        )
      ORDER BY node_id ASC
    `;
    const eqp = db
      .querySql(`EXPLAIN QUERY PLAN ${q}`, ['t1', 't1', 'r1'])
      .map((r) => r.detail)
      .join('\n');
    assert.match(eqp, /PK_MULTI_LOOKUP \(keys=1\)/);
    assert.deepEqual(db.querySql(q, ['t1', 't1', 'r1']), [{ payload_json: '{"root":true}' }]);

    const ps = db.prepareSql(q);
    assert.deepEqual(ps.query(['t1', 't1', 'r1']), [{ payload_json: '{"root":true}' }]);

    // INTEGER PRIMARY KEY table: _1 = inline UNIQUE (__uq_email), _2 = table UNIQUE (uq_users_1)
    assert.deepEqual(
      db.querySql("SELECT id FROM users INDEXED BY sqlite_autoindex_users_1 WHERE email = 'b@ex.com'"),
      [{ id: 2 }]
    );
    assert.deepEqual(
      db.querySql("SELECT id FROM users INDEXED BY sqlite_autoindex_users_2 WHERE tenant = 'ten' AND slug = 's1'"),
      [{ id: 1 }]
    );
    assert.throws(
      () => db.querySql('SELECT id FROM nodes INDEXED BY sqlite_autoindex_nodes_99'),
      /no such index/i
    );

    db.close();
  });

  it('supports Issues #52-#56: NOT MATERIALIZED CTE flattening & LEFT JOIN streaming, aggregate FILTER (WHERE), MIN/MAX wrappers & WHERE scalar subquery folding, join empty-LHS/RHS pushdown/unique-PK reorder, and UPDATE untouched index skipping', () => {
    const db = Database.inMemory({ strictIndexes: false });
    db.executeSqlBatch(`
      CREATE TABLE workspaces (workspace_id TEXT PRIMARY KEY);
      CREATE TABLE threads (
        thread_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
        updated_at TEXT NOT NULL,
        deleted_at TEXT,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX threads_live_kind_idx ON threads ((json_extract(payload_json, '$.kind')), updated_at) WHERE deleted_at IS NULL;
      CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL REFERENCES threads(thread_id),
        status TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX runs_thread_status_idx ON runs (thread_id, status);
      CREATE TABLE messages (
        message_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX messages_thread_idx ON messages (thread_id);
      CREATE TABLE items (
        turn_item_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        run_id TEXT,
        ordinal INTEGER NOT NULL,
        type TEXT NOT NULL,
        status TEXT NOT NULL,
        inline_work_output INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX items_window_ordinal_idx ON items (thread_id, ordinal, turn_item_id, run_id, type, inline_work_output);
      CREATE INDEX items_thread_type_idx ON items (thread_id, type, ordinal DESC);
      CREATE INDEX items_active_run_idx ON items (thread_id, run_id, status, updated_at, turn_item_id) WHERE status IN ('pending', 'running', 'waiting');
      INSERT INTO workspaces VALUES ('w1');
    `);

    const tx = db.beginTransaction();
    for (let t = 0; t < 10; t++) {
      tx.executeSql(
        'INSERT INTO threads VALUES (?, ?, ?, NULL, ?)',
        [`t${t}`, 'w1', `2026-01-${String(t + 1).padStart(2, '0')}`, JSON.stringify({ kind: 'chat' })]
      );
    }
    for (let r = 0; r < 10; r++) {
      tx.executeSql(
        'INSERT INTO runs VALUES (?, ?, ?, ?)',
        [`r${r}`, `t${r}`, r === 9 ? 'rolled_back' : r === 1 ? 'running' : 'completed', JSON.stringify({ userMessageId: `m${r}` })]
      );
      tx.executeSql(
        'INSERT INTO messages VALUES (?, ?, ?)',
        [`m${r}`, `t${r}`, JSON.stringify({ id: `m${r}`, ok: true })]
      );
    }
    for (let i = 0; i < 300; i++) {
      tx.executeSql(
        'INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)',
        [
          `ti-${String(i).padStart(4, '0')}`,
          't1',
          i % 10 === 9 ? 'r9' : 'r1',
          i < 200 ? i : 1000000 + (i - 200),
          i % 30 === 0 ? 'user_message' : i === 5 ? 'secret_request' : 'tool_call',
          i === 5 ? 'waiting' : 'completed',
          `2026-01-01T00:${String(i % 60).padStart(2, '0')}:00Z`,
          JSON.stringify({ idx: i, pad: 'p'.repeat(512) }),
        ]
      );
    }
    tx.commit();

    // #53: Aggregate FILTER (WHERE ...) + TOTAL()
    const [pageMeta] = db.querySql(`
      WITH filtered AS (SELECT thread_id, updated_at FROM threads WHERE deleted_at IS NULL),
      page AS (SELECT thread_id, updated_at FROM filtered ORDER BY updated_at DESC LIMIT 3 OFFSET 2)
      SELECT
        COUNT(*) FILTER (WHERE updated_at > (SELECT MAX(updated_at) FROM page)) AS prev_c,
        COUNT(*) FILTER (WHERE updated_at < (SELECT MIN(updated_at) FROM page)) AS next_c,
        TOTAL(1) FILTER (WHERE 0) AS zero_total
      FROM filtered
    `);
    assert.deepEqual(pageMeta, { prev_c: 2, next_c: 5, zero_total: 0 });

    // #54: Wrapped MIN/MAX + folded WHERE scalar subqueries
    const q54 = `
      WITH bounds AS (SELECT 1000000 AS base)
      SELECT COALESCE(MAX(ordinal) + 1, 0) AS next_ord
      FROM items
      WHERE thread_id = ?
        AND ordinal BETWEEN (SELECT COALESCE(base, 0) FROM bounds)
                        AND (SELECT COALESCE(base, 0) FROM bounds) + 999999
    `;
    const eqp54 = db.querySql(`EXPLAIN QUERY PLAN ${q54}`, ['t1']).map((r) => r.detail).join('\n');
    assert.match(eqp54, /INDEX_RANGE_SCAN USING items_window_ordinal_idx/);
    assert.match(eqp54, /STREAM MIN_MAX Desc/);
    assert.deepEqual(db.querySql(q54, ['t1']), [{ next_ord: 1000100 }]);

    // #55: getRunMessage unique RHS PK reorder + correlated CROSS JOIN empty-LHS / partial index RHS
    const q55 = `
      SELECT message.payload_json
      FROM messages AS message
      JOIN runs AS run ON message.message_id = json_extract(run.payload_json, '$.userMessageId')
      WHERE run.thread_id = ? AND run.run_id = ? AND message.thread_id = ?
    `;
    const eqp55 = db.querySql(`EXPLAIN QUERY PLAN ${q55}`, ['t3', 'r3', 't3']).map((r) => r.detail).join('\n');
    assert.match(eqp55, /REORDER INNER JOIN runs PK_LOOKUP -> messages/);
    assert.deepEqual(db.querySql(q55, ['t3', 'r3', 't3']), [{ payload_json: '{"id":"m3","ok":true}' }]);

    const secrets = db.querySql(`
      SELECT t.thread_id, (
        SELECT secret.turn_item_id
        FROM runs r INDEXED BY runs_thread_status_idx
        CROSS JOIN items secret INDEXED BY items_active_run_idx
        WHERE r.thread_id = t.thread_id
          AND r.status IN ('preparing', 'starting', 'running', 'waiting')
          AND secret.thread_id = t.thread_id AND secret.run_id = r.run_id
          AND secret.status IN ('pending', 'running', 'waiting')
          AND secret.type = 'secret_request' AND secret.status = 'waiting'
        ORDER BY secret.updated_at DESC, secret.turn_item_id DESC
        LIMIT 1
      ) AS sec
      FROM threads t
      ORDER BY t.thread_id ASC
    `);
    assert.equal(secrets.find((r) => r.thread_id === 't1').sec, 'ti-0005');
    assert.equal(secrets.find((r) => r.thread_id === 't0').sec, null);

    // #56: UPDATE touching only updated_at skips untouched JSON expression index + preserves consistency
    db.executeSql("UPDATE threads SET updated_at = '2026-09-09' WHERE thread_id = 't1'");
    assert.equal(
      db.queryOneSql("SELECT updated_at FROM threads WHERE json_extract(payload_json, '$.kind') = 'chat' AND thread_id = 't1'").updated_at,
      '2026-09-09'
    );

    // #52: AS NOT MATERIALIZED CTE flattening + streaming LEFT JOIN + AS MATERIALIZED barrier
    const q52 = `
      WITH eligible_scan AS NOT MATERIALIZED (
        SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id, item.type
        FROM items AS item INDEXED BY items_window_ordinal_idx
        LEFT JOIN runs AS run ON run.run_id = item.run_id
        WHERE item.thread_id = 't1'
          AND item.inline_work_output >= 0
          AND (run.status IS NULL OR run.status <> 'rolled_back')
      ), window_items AS NOT MATERIALIZED (
        SELECT item_rowid, ordinal, turn_item_id, run_id, type FROM eligible_scan
      )
      SELECT item_rowid, ordinal, turn_item_id, run_id, type
      FROM window_items
      WHERE ordinal >= 0
      ORDER BY ordinal DESC, turn_item_id DESC
      LIMIT 10
    `;
    const eqp52 = db.querySql(`EXPLAIN QUERY PLAN ${q52}`).map((r) => r.detail).join('\n');
    assert.match(eqp52, /INDEX_RANGE_SCAN USING items_window_ordinal_idx/);
    assert.match(eqp52, /STREAM PAGE LEFT_PK_JOIN Desc/);
    const rows52 = db.querySql(q52);
    assert.equal(rows52.length, 10);
    assert.equal(rows52[0].ordinal, 1000098);
    assert.ok(rows52.every((r) => r.run_id !== 'r9'));

    db.close();
  });

  it('supports Issues #57-#58: dead PK LEFT JOIN elimination, expr/subquery PK probes in streaming LEFT JOIN, derived flattening, JOIN <NOT MATERIALIZED CTE> inlining, need_cursor=false, and subquery selective decoding', () => {
    const db = Database.inMemory({ strictIndexes: false });
    db.executeSqlBatch(`
      CREATE TABLE runs (run_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, ordinal INTEGER NOT NULL, status TEXT NOT NULL);
      CREATE INDEX runs_thread_ord_idx ON runs (thread_id, ordinal DESC);
      CREATE TABLE nodes (node_id TEXT PRIMARY KEY, root_node_id TEXT);
      CREATE TABLE run_attempts (attempt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, root_node_id TEXT NOT NULL, attempt_ordinal INTEGER NOT NULL, status TEXT NOT NULL);
      CREATE INDEX run_attempts_run_root_idx ON run_attempts (run_id, root_node_id, attempt_ordinal DESC);
      CREATE TABLE turn_item_counts (thread_id TEXT NOT NULL, run_key TEXT NOT NULL, item_count INTEGER NOT NULL, PRIMARY KEY (thread_id, run_key));
      CREATE TABLE turn_items (
        turn_item_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, run_id TEXT, node_id TEXT,
        ordinal INTEGER NOT NULL, type TEXT NOT NULL, inline_work_output INTEGER NOT NULL DEFAULT 0, payload_json TEXT NOT NULL
      );
      CREATE INDEX items_window_ordinal_idx ON turn_items (thread_id, ordinal, turn_item_id, run_id, type, inline_work_output);
      CREATE INDEX items_run_ordinal_idx ON turn_items (run_id, ordinal);
    `);
    const pad = JSON.stringify({ body: 'x'.repeat(2048) });
    const tx = db.beginTransaction();
    for (let r = 0; r < 10; r++) {
      tx.executeSql('INSERT INTO runs VALUES (?, ?, ?, ?)', [`r${r}`, 't1', r, r === 9 ? 'rolled_back' : 'completed']);
      tx.executeSql('INSERT INTO nodes VALUES (?, ?)', [`n${r}`, `root${r}`]);
      tx.executeSql('INSERT INTO run_attempts VALUES (?, ?, ?, 1, ?)', [`att-${r}`, `r${r}`, `root${r}`, `ok-${r}`]);
      tx.executeSql('INSERT INTO turn_item_counts VALUES (?, ?, ?)', ['t1', `r${r}`, r % 2 === 0 ? 200 : 10]);
    }
    for (let i = 0; i < 400; i++) {
      const r = Math.floor(i / 40);
      tx.executeSql('INSERT INTO turn_items VALUES (?, ?, ?, ?, ?, ?, 1, ?)', [
        `ti-${String(i).padStart(4, '0')}`,
        't1',
        `r${r}`,
        `n${r}`,
        i,
        i % 40 === 0 ? 'user_message' : 'tool_call',
        pad,
      ]);
    }
    tx.commit();

    // Gap 1: dead attempt + node LEFT JOINs eliminated
    const q1 = `
      WITH eligible_scan AS NOT MATERIALIZED (
        SELECT item.rowid AS item_rowid, item.ordinal, item.turn_item_id, item.run_id, item.type, attempt.status AS attempt_status
        FROM turn_items AS item INDEXED BY items_window_ordinal_idx
        LEFT JOIN runs AS run ON run.run_id = item.run_id
        LEFT JOIN nodes AS node ON ? = 1 AND node.node_id = item.node_id
        LEFT JOIN run_attempts AS attempt ON ? = 1 AND attempt.attempt_id = (
          SELECT attempt_id FROM run_attempts WHERE run_id = item.run_id AND root_node_id = COALESCE(node.root_node_id, item.node_id) ORDER BY attempt_ordinal DESC LIMIT 1
        )
        WHERE item.thread_id = 't1' AND (run.status IS NULL OR run.status <> 'rolled_back')
      )
      SELECT item_rowid, ordinal, turn_item_id FROM eligible_scan WHERE ordinal >= 0 ORDER BY ordinal DESC, turn_item_id DESC LIMIT 5
    `;
    const eqp1 = db.querySql(`EXPLAIN QUERY PLAN ${q1}`, [1, 1]).map((r) => r.detail).join('\n');
    assert.match(eqp1, /STREAM PAGE LEFT_PK_JOIN Desc/);
    assert.doesNotMatch(eqp1, /JOIN Left nodes/);
    assert.doesNotMatch(eqp1, /JOIN Left run_attempts/);
    assert.deepEqual(db.querySql(q1, [1, 1]).map((r) => r.ordinal), [359, 358, 357, 356, 355]);

    // Gap 2: streaming LEFT JOIN with expr/subquery PK probe when attempt_status IS selected
    const q2 = q1.replace('SELECT item_rowid, ordinal, turn_item_id', 'SELECT ordinal, attempt_status');
    const eqp2 = db.querySql(`EXPLAIN QUERY PLAN ${q2}`, [1, 1]).map((r) => r.detail).join('\n');
    assert.match(eqp2, /STREAM PAGE LEFT_PK_JOIN Desc/);
    assert.equal(db.querySql(q2, [1, 1])[0].attempt_status, 'ok-8');
    assert.equal(db.querySql(q2, [1, 0])[0].attempt_status, null);

    // Gap 3: derived subquery flattening inside EXISTS
    const cands = db.querySql(`
      SELECT counts.run_key AS run_id FROM turn_item_counts AS counts
      WHERE counts.thread_id = 't1' AND counts.item_count > 150
        AND EXISTS (
          SELECT 1 FROM (
            SELECT item.run_id, item.ordinal FROM turn_items AS item INDEXED BY items_run_ordinal_idx
            LEFT JOIN runs AS run ON run.run_id = item.run_id
            LEFT JOIN nodes AS node ON node.node_id = item.node_id
            WHERE item.thread_id = 't1' AND (run.status IS NULL OR run.status <> 'rolled_back')
          ) AS item
          WHERE item.run_id = counts.run_key AND item.ordinal >= 0
        )
      ORDER BY counts.run_key ASC
    `);
    assert.deepEqual(cands.map((r) => r.run_id), ['r0', 'r2', 'r4', 'r6', 'r8']);

    // Gap 4: CROSS JOIN <NOT MATERIALIZED CTE> RHS inlining + #58 need_cursor=false on ScalarSubquery LIMIT 1
    const q4 = `
      WITH eligible AS NOT MATERIALIZED (
        SELECT item.rowid AS item_rowid, item.ordinal, item.type
        FROM turn_items AS item
        LEFT JOIN runs AS run ON run.run_id = item.run_id
        LEFT JOIN nodes AS node ON node.node_id = item.node_id
        WHERE item.thread_id = 't1' AND (run.status IS NULL OR run.status <> 'rolled_back')
      ), run_starts AS (
        SELECT start.ordinal, start.type
        FROM runs AS recent_run
        CROSS JOIN eligible AS start ON start.item_rowid = (
          SELECT first_input.rowid FROM turn_items AS first_input
          WHERE first_input.run_id = recent_run.run_id AND first_input.type IN ('user_message', 'notification')
          ORDER BY first_input.ordinal LIMIT 1
        )
        WHERE recent_run.thread_id = 't1'
        ORDER BY recent_run.ordinal DESC
        LIMIT 4
      )
      SELECT ordinal, type FROM run_starts
    `;
    const eqp4 = db.querySql(`EXPLAIN QUERY PLAN ${q4}`).map((r) => r.detail).join('\n');
    assert.doesNotMatch(eqp4, /CTE eligible/);
    const eqp4Direct = db
      .querySql(
        `EXPLAIN QUERY PLAN
         WITH eligible AS NOT MATERIALIZED (
           SELECT item.rowid AS item_rowid, item.ordinal, item.type
           FROM turn_items AS item
           LEFT JOIN runs AS run ON run.run_id = item.run_id
           LEFT JOIN nodes AS node ON node.node_id = item.node_id
           WHERE item.thread_id = 't1' AND (run.status IS NULL OR run.status <> 'rolled_back')
         )
         SELECT start.ordinal, start.type
         FROM runs AS recent_run
         CROSS JOIN eligible AS start ON start.item_rowid = (
           SELECT first_input.rowid FROM turn_items AS first_input
           WHERE first_input.run_id = recent_run.run_id AND first_input.type IN ('user_message', 'notification')
           ORDER BY first_input.ordinal LIMIT 1
         )
         WHERE recent_run.thread_id = 't1'
         ORDER BY recent_run.ordinal DESC
         LIMIT 4`
      )
      .map((r) => r.detail)
      .join('\n');
    assert.match(eqp4Direct, /JOIN Inner turn_items PROBE __uq___hpql_rowid/);
    assert.doesNotMatch(eqp4Direct, /JOIN Left nodes/);
    assert.deepEqual(db.querySql(q4).map((r) => r.ordinal), [320, 280, 240, 200]);

    db.close();
  });

  it('supports Issues #66, #68, #69, #70: correlated outer .rowid, INDEXED BY order, SQLite UNIQUE error format, omitted ? -> NULL, and zeroblob(n)', () => {
    const db = Database.inMemory({ strictIndexes: false });

    // Issue #66: correlated outer-alias .rowid / ._rowid_ / .oid in nested subqueries & UPDATE RETURNING
    db.executeSqlBatch(`
      CREATE TABLE outbox (effect_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, status TEXT NOT NULL);
      INSERT INTO outbox VALUES ('e1', 't1', 'pending'), ('e2', 't1', 'pending'), ('e3', 't2', 'pending');
    `);
    assert.deepEqual(
      db.querySql(`
        SELECT c.effect_id
        FROM outbox AS c
        WHERE c.status = 'pending'
          AND NOT EXISTS (
            SELECT 1 FROM outbox AS a
            WHERE a.thread_id = c.thread_id AND a.rowid < c.rowid
          )
        ORDER BY c.rowid ASC
      `),
      [{ effect_id: 'e1' }, { effect_id: 'e3' }]
    );

    const claimSql = `
      UPDATE outbox
      SET status = 'running'
      WHERE effect_id = COALESCE((
        SELECT c.effect_id
        FROM outbox AS c
        WHERE c.status = 'pending'
          AND NOT EXISTS (
            SELECT 1 FROM outbox AS a
            WHERE a.thread_id = c.thread_id AND a.rowid < c.rowid
          )
        ORDER BY c.rowid ASC
        LIMIT 1
      ), NULL)
      RETURNING effect_id
    `;
    assert.deepEqual(db.querySql(claimSql), [{ effect_id: 'e1' }]);
    const claimPrep = db.prepareSql(claimSql);
    assert.deepEqual(claimPrep.query(), [{ effect_id: 'e3' }]);

    // Issue #69: exact SQLite3 UNIQUE constraint failed message (no "storage error: " prefix)
    db.executeSqlBatch(`
      CREATE TABLE receipts (command_id TEXT PRIMARY KEY, payload TEXT);
      CREATE TABLE pairs (a TEXT NOT NULL, b TEXT NOT NULL, PRIMARY KEY (a, b));
      CREATE TABLE users_uq (id INTEGER PRIMARY KEY, email TEXT UNIQUE);
      INSERT INTO receipts VALUES ('c1', 'a');
      INSERT INTO pairs VALUES ('x', 'y');
      INSERT INTO users_uq VALUES (1, 'a@ex.com');
    `);
    assert.throws(
      () => db.executeSql("INSERT INTO receipts VALUES ('c1', 'b')"),
      (err) =>
        err instanceof HpqlError &&
        err.code === 'CONSTRAINT' &&
        err.message === 'UNIQUE constraint failed: receipts.command_id'
    );
    assert.throws(
      () => db.executeSql("INSERT INTO pairs VALUES ('x', 'y')"),
      (err) =>
        err instanceof HpqlError &&
        err.code === 'CONSTRAINT' &&
        err.message === 'UNIQUE constraint failed: pairs.a, pairs.b'
    );
    assert.throws(
      () => db.executeSql("INSERT INTO users_uq VALUES (2, 'a@ex.com')"),
      (err) =>
        err instanceof HpqlError &&
        err.code === 'CONSTRAINT' &&
        err.message === 'UNIQUE constraint failed: users_uq.email'
    );

    // Issue #70: omitted '?' binds to NULL + zeroblob(n)
    assert.deepEqual(db.querySql('SELECT ? AS p'), [{ p: null }]);
    assert.deepEqual(db.querySql('SELECT ? AS a, ? AS b', ['ok']), [{ a: 'ok', b: null }]);
    assert.deepEqual(db.prepareSql('SELECT ? AS p').query(), [{ p: null }]);
    assert.deepEqual(db.querySql('SELECT length(zeroblob(1024)) AS n'), [{ n: 1024 }]);
    assert.deepEqual(db.querySql('SELECT length(zeroblob(0)) AS z0, length(zeroblob(-5)) AS zn, zeroblob(NULL) AS znull'), [
      { z0: 0, zn: 0, znull: null },
    ]);
    const zb = db.queryOneSql('SELECT zeroblob(4) AS b').b;
    assert.ok(zb instanceof Uint8Array || Buffer.isBuffer(zb));
    assert.deepEqual(Array.from(zb), [0, 0, 0, 0]);

    db.close();
  });

  it('fixes GitHub issues #72-#80 across native HPQL, BulkLoader, FTS, symlinks, importSqliteNative, and EXPLAIN', async () => {
    // #72: expression index seek on JSON boolean compared to integer 1
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch(`
        TABLE t {
          id str PRIMARY KEY,
          tid str,
          p str,
          INDEX idx (tid, (json_extract(p, '$.b'))) WHERE json_valid(p) = 1
        };
      `);
      db.execute(`PUT t { id: 's1', tid: 't1', p: '{"b":true}' };`);
      assert.deepEqual(
        db.query("GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = 1 SELECT id;"),
        [{ id: 's1' }]
      );
      assert.deepEqual(
        db.query("GET t WHERE tid = 't1' AND json_valid(p) = 1 AND json_extract(p, '$.b') = true SELECT id;"),
        [{ id: 's1' }]
      );
      db.close();
    }

    // #73 + #75 comment: autocommit changes() and executeMany({ atomic: false }) reset + native rowid error
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch(`TABLE kv { id str PRIMARY KEY, v str };`);
      const out = db.execute("PUT kv { id: '1', v: 'a' };");
      assert.equal(out.affected, 1);
      assert.equal(db.lastChanges, 1);
      assert.equal(db.query("GET json_each('[null]') SELECT changes() AS c;")[0].c, 1);

      db.transaction((tx) => {
        tx.execute("PUT kv { id: 'seed', v: '0' };");
      });
      const u = db.prepare('UPDATE kv WHERE id = $1 SET v = $2');
      const p = db.prepare(
        'PUT kv (id, v) FROM GET json_each(\'[null]\') WHERE changes() = 0 SELECT $1, $2 ON CONFLICT (id) UPDATE { v: VALUES(v) }'
      );
      db.executeMany(
        [
          { stmt: u, params: ['k_new', 'val'] },
          { stmt: p, params: ['k_new', 'val'] },
        ],
        { atomic: false }
      );
      assert.deepEqual(db.query("GET kv WHERE id = 'k_new' SELECT v;"), [{ v: 'val' }]);
      assert.throws(() => db.query('GET kv SCAN SELECT rowid, id;'));
      db.close();
    }

    // #74: BulkLoader evaluates GENERATED ALWAYS AS (...) STORED (omitted or null)
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch(
        'TABLE m { id str PRIMARY KEY, body str, g str? GENERATED ALWAYS AS (body) STORED, FULLTEXT INDEX ft (g WEIGHT 1) TOKENIZER trigram };'
      );
      const loader = db.bulkLoader();
      loader.extend('m', [
        ['1', 'hello_omitted'],
        ['2', 'hello_null', null],
      ]);
      loader.finish();
      assert.deepEqual(db.query("GET m WHERE id = '1' SELECT g;"), [{ g: 'hello_omitted' }]);
      assert.deepEqual(db.query("GET m WHERE id = '2' SELECT g;"), [{ g: 'hello_null' }]);
      assert.equal(db.ftsSearch('m', 'ft', 'omitted', { limit: 5 }).length, 1);
      assert.equal(db.ftsSearch('m', 'ft', 'null', { limit: 5 }).length, 1);
      db.close();
    }

    // #75: PK_RANGE_SCAN with empty-string exclusive lower bound (WHERE id > '')
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch('TABLE ob { id str PRIMARY KEY };');
      db.execute("PUT ob { id: 'a' }, { id: 'e1' }, { id: 'z' };");
      assert.deepEqual(
        db.query("GET ob WHERE id > '' ORDER BY id LIMIT 10 SELECT id;").map((r) => r.id),
        ['a', 'e1', 'z']
      );
      assert.deepEqual(
        db.query("GET ob SCAN WHERE id > '' ORDER BY id LIMIT 10 SELECT id;").map((r) => r.id),
        ['a', 'e1', 'z']
      );
      db.close();
    }

    // #76: bound LIMIT $2 STREAM PAGE + ftsSearchRowsAsync narrow selectCols + SQLite FTS5 JOIN
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch('TABLE items { id str PRIMARY KEY, tid str, ord i64, INDEX by_t (tid, ord, id) };');
      const plan = db.explain('GET items WHERE tid = $1 ORDER BY ord DESC, id DESC LIMIT $2 SELECT id;', ['t1', 25]);
      assert.match(plan, /STREAM PAGE Desc/);
      assert.ok(!plan.includes('SORT'));

      db.executeBatch(`
        TABLE msgs {
          message_id str PRIMARY KEY,
          thread_id str,
          body str,
          INDEX cov (message_id) INCLUDE (thread_id),
          FULLTEXT INDEX ft (body WEIGHT 1)
        };
      `);
      const pad = 'x'.repeat(1500);
      const loader = db.bulkLoader();
      const rows = [];
      for (let i = 0; i < 100; i++) {
        rows.push([`m${i}`, `t${i % 5}`, i % 2 === 0 ? `auth_token item_${i} ${pad}` : `other ${i} ${pad}`]);
      }
      loader.extend('msgs', rows);
      loader.finish();
      const ftsRes = await db.ftsSearchRowsAsync('msgs', 'ft', 'auth_token', {
        limit: 25,
        selectCols: ['message_id', 'thread_id'],
      });
      assert.equal(ftsRes.rows.length, 25);
      assert.deepEqual(ftsRes.columns, ['message_id', 'thread_id']);
      db.close();
    }

    // #77: symlinked Database.open (RW & RO) + importSqliteNative contentless FTS5
    await withTempDirAsync(async (dir) => {
      const real = join(dir, 'real.hpqldb');
      const link = join(dir, 'link.hpqldb');
      const db0 = Database.open(real, { encryption: { mode: 'none' } });
      db0.executeBatch('TABLE t { id i64 PRIMARY KEY }; PUT t { id: 1 };');
      db0.close();
      symlinkSync(real, link);

      const rw = Database.open(link, { encryption: { mode: 'none' } });
      rw.execute('PUT t { id: 2 };');
      rw.close();

      const ro = Database.open(link, { encryption: { mode: 'none' }, readOnly: true });
      assert.equal(ro.query('GET t SCAN SELECT COUNT(*) AS c;')[0].c, 2);
      ro.close();

      const sqPath = join(dir, 'cl.sqlite');
      const hpPath = join(dir, 'cl.hpqldb');
      const sdb = new DatabaseSync(sqPath);
      sdb.exec(`
        CREATE TABLE msgs (message_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL);
        CREATE VIRTUAL TABLE msgs_fts USING fts5(text, content='', contentless_delete=1, tokenize='trigram remove_diacritics 1');
        CREATE TRIGGER msgs_ai AFTER INSERT ON msgs BEGIN
          INSERT INTO msgs_fts(rowid, text) VALUES (new.rowid, json_extract(new.payload_json, '$.text'));
        END;
        INSERT INTO msgs VALUES ('m1', '{"text":"authentication_token_refresh"}');
      `);
      sdb.close();

      importSqliteNative(sqPath, hpPath);
      const hdb = Database.open(hpPath, { encryption: { mode: 'none' }, strictIndexes: false });
      assert.deepEqual(
        hdb.querySql(`SELECT m.message_id FROM msgs_fts s JOIN msgs m ON m.rowid = s.rowid WHERE msgs_fts MATCH '"authentication_token"'`),
        [{ message_id: 'm1' }]
      );
      hdb.close();
    });

    // #78, #79, #80: native ergonomics, EXPLAIN, Greek/Vietnamese trigram, strictIndexes/depth/CASE/printf
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch(`
        TABLE m {
          id str PRIMARY KEY,
          seq i64 AUTO_INCREMENT,
          meta str,
          body str,
          INDEX by_seq (seq),
          FULLTEXT INDEX ft (body WEIGHT 1) TOKENIZER trigram
        };
      `);
      db.execute(`PUT m { id: '1', meta: '{"a":{"b":"ok"}}', body: 'Λόγος λος łódź øresund đặng ħamza ıstanbul điện' };`);
      db.execute(`PUT m { id: '2', meta: '{"a":{"b":"two"}}', body: 'second' };`);

      // #78
      assert.match(db.explain("UPDATE m WHERE id = '1' SET body = 'x';"), /ACCESS m: PK_LOOKUP/);
      assert.match(db.explain("DELETE m WHERE id = '1';"), /ACCESS m: PK_LOOKUP/);
      assert.deepEqual(db.query("GET m WHERE id = '1' SELECT meta -> '$.a' ->> '$.b' AS v, seq;"), [{ v: 'ok', seq: 1 }]);
      assert.equal(db.query("GET m WHERE id = '2' SELECT seq;")[0].seq, 2);
      db.execute("UPDATE m WHERE id = '1' SET meta = json_set(meta, '$.a.c', 99);");
      assert.equal(db.query("GET m WHERE id = '1' SELECT meta ->> '$.a.c' AS c;")[0].c, 99);
      assert.deepEqual(
        db.query("GET m SCAN SELECT json_group_array(id ORDER BY seq DESC) AS arr, json_group_object(id, seq ORDER BY seq ASC) AS obj;"),
        [{ arr: ['2', '1'], obj: { 1: 1, 2: 2 } }]
      );
      assert.equal(db.query(`GET json_tree('{"x":[1,2]}') SELECT COUNT(*) AS c;`)[0].c, 4);
      assert.deepEqual(
        db.query("GET m WHERE (seq, id) < (GET m WHERE id = '2' SELECT seq, id) SELECT id;"),
        [{ id: '1' }]
      );
      db.executeBatch("CREATE TEMP TABLE scratch { id i64 PRIMARY KEY, j json }; PUT scratch { id: 1, j: '{\"k\":\"Hello\"}' };");
      assert.equal(db.query("GET scratch WHERE id = 1 SELECT j ->> '$.k' AS v;")[0].v, 'Hello');

      // #79
      for (const q of ['λόγος', 'λογος', 'λοσ', 'dang', 'dien', 'đien']) {
        assert.equal(db.ftsSearch('m', 'ft', q, { limit: 5 }).length, 1, `missing trigram hit for ${q}`);
      }

      // #80
      assert.equal(db.query("GET json_each('[null]') SELECT printf('%.*c', 5, '[') AS s;")[0].s, '[[[[[');
      assert.equal(
        db.query("GET m WHERE id = '1' SELECT CASE json_type(meta, '$.a.b') WHEN 'text' THEN 'ok' ELSE 'no' END AS k;")[0].k,
        'ok'
      );
      const deep = '{"a":' + '['.repeat(1001) + ']'.repeat(1001) + ',"b":"ok"}';
      assert.equal(db.query('GET json_each(\'[null]\') SELECT json_valid($1) AS v;', [deep])[0].v, 0);
      db.close();
    }

    // #81: PUT ... FROM GET with >1000 rows omitting non-PK AUTO_INCREMENT
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch('TABLE t { id str PRIMARY KEY, seq i64 AUTO_INCREMENT, v str };');
      db.execute(
        "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 3 SELECT i + 1) PUT t (id, v) FROM GET n SELECT 'small-' || i, '1'"
      );
      db.execute(
        "WITH RECURSIVE n(i) AS (GET json_each('[null]') SELECT 1 UNION ALL GET n WHERE i < 1201 SELECT i + 1) PUT t (id, v) FROM GET n SELECT 'big-' || i, '1'"
      );
      assert.deepEqual(
        db.query('GET t SCAN SELECT COUNT(*) AS c, MIN(seq) AS mn, MAX(seq) AS mx;'),
        [{ c: 1204, mn: 1, mx: 1204 }]
      );
      db.close();
    }

    // #82: Database.explain() accepts correlated indexed subqueries (including json_each TVF) under strictIndexes
    {
      const db = Database.inMemory({ strictIndexes: true });
      db.executeBatch(`
        TABLE items {
          id str PRIMARY KEY,
          thread_id str,
          run_id str?,
          ordinal i64,
          INDEX by_run_ord (run_id, ordinal),
          INDEX by_thread_ord (thread_id, ordinal DESC, id DESC)
        };
      `);
      const q = `
        GET items
        WHERE thread_id = $1
          AND ordinal >= (
            GET json_each($2) AS wanted
            SELECT MIN((
              GET items
              WHERE run_id = wanted.value
              SELECT MIN(ordinal)
            ))
          )
        ORDER BY ordinal DESC
        LIMIT 5
        SELECT id
      `;
      assert.deepEqual(db.query(q, ['t1', '["r1"]']), []);
      const plan = db.explain(q, ['t1', '["r1"]']);
      assert.match(plan, /ACCESS items: INDEX_SCAN USING by_run_ord/);
      db.close();
    }
  });
});

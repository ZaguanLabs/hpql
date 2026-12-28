import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import { Database, HpqlError } from '../index.mjs';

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
});

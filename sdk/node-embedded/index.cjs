'use strict';

const native = require('./native-loader.cjs');

const ERROR_CODE_RE = /^\[HPQL_([A-Z_]+)\]\s*/;

class HpqlError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'HpqlError';
    this.code = code;
  }
}

function wrapError(err) {
  if (err instanceof HpqlError) return err;
  const msg = err && typeof err.message === 'string' ? err.message : String(err);
  const match = ERROR_CODE_RE.exec(msg);
  if (match) {
    return new HpqlError(match[1], msg.slice(match[0].length));
  }
  return new HpqlError('STORAGE', msg);
}

function syncWrap(fn) {
  try {
    return fn();
  } catch (err) {
    throw wrapError(err);
  }
}

async function asyncWrap(promise) {
  try {
    return await promise;
  } catch (err) {
    throw wrapError(err);
  }
}

function normalizeOpenOptions(options) {
  if (!options) return undefined;
  const out = {};
  if (options.encryption) {
    const enc = options.encryption;
    if (enc.mode === 'none') {
      out.encryptionMode = 'none';
    } else if (enc.mode === 'key') {
      out.encryptionMode = 'key';
      out.encryptionKey = enc.key instanceof Uint8Array ? enc.key : new Uint8Array(enc.key);
    } else if (enc.mode === 'keyFile') {
      out.encryptionMode = 'keyFile';
      out.encryptionKeyFile = enc.path;
    } else if (enc.mode === 'passphrase') {
      out.encryptionMode = 'passphrase';
      out.encryptionPassphrase = enc.passphrase;
    } else {
      throw new HpqlError('CRYPTO', `unknown encryption mode: ${enc.mode}`);
    }
  }
  if (options.cacheBytes !== undefined) out.cacheBytes = options.cacheBytes;
  if (options.searchCacheBytes !== undefined) out.searchCacheBytes = options.searchCacheBytes;
  if (options.durability !== undefined) out.durability = options.durability;
  if (options.strictIndexes !== undefined) out.strictIndexes = options.strictIndexes;
  if (options.database !== undefined) out.database = options.database;
  if (options.createIfMissing !== undefined) out.createIfMissing = options.createIfMissing;
  if (options.readOnly !== undefined) out.readOnly = options.readOnly;
  if (options.autoCompactSegments !== undefined && options.autoCompactSegments !== null) {
    out.autoCompactSegments = options.autoCompactSegments;
  }
  return out;
}

function normalizeFtsOptions(optionsOrLimit) {
  if (typeof optionsOrLimit === 'number') {
    return { limit: optionsOrLimit };
  }
  const opts = optionsOrLimit || { limit: 25 };
  const out = { limit: opts.limit ?? 25 };
  if (opts.mode !== undefined) out.mode = opts.mode;
  if (opts.minShouldMatch !== undefined) out.minShouldMatch = opts.minShouldMatch;
  if (opts.maxPostingsPerTerm !== undefined && opts.maxPostingsPerTerm !== null) {
    out.maxPostingsPerTerm = opts.maxPostingsPerTerm;
  }
  return out;
}

class PreparedStatement {
  constructor(nativeStmt) {
    this._native = nativeStmt;
  }

  get usesCoveringIndex() {
    return this._native.usesCoveringIndex;
  }

  get usesIndexCount() {
    return this._native.usesIndexCount;
  }

  execute(params) {
    return syncWrap(() => this._native.execute(params));
  }

  executeAsync(params) {
    return asyncWrap(this._native.executeAsync(params));
  }

  query(params) {
    return syncWrap(() => this._native.query(params));
  }

  queryAsync(params) {
    return asyncWrap(this._native.queryAsync(params));
  }

  queryOne(params) {
    const rows = this.query(params);
    return rows.length > 0 ? rows[0] : null;
  }

  async queryOneAsync(params) {
    const rows = await this.queryAsync(params);
    return rows.length > 0 ? rows[0] : null;
  }

  queryEach(paramsOrCb, maybeCb) {
    const hasParams = typeof paramsOrCb !== 'function';
    const params = hasParams ? paramsOrCb : undefined;
    const cb = hasParams ? maybeCb : paramsOrCb;
    return syncWrap(() => this._native.queryEach(params, cb));
  }
}

class Transaction {
  constructor(nativeTx) {
    this._native = nativeTx;
  }

  execute(statement, params) {
    return syncWrap(() => this._native.execute(statement, params));
  }

  executeAsync(statement, params) {
    return asyncWrap(this._native.executeAsync(statement, params));
  }

  executePrepared(stmt, params) {
    return syncWrap(() => this._native.executePrepared(stmt._native, params));
  }

  query(statement, params) {
    return syncWrap(() => this._native.query(statement, params));
  }

  queryAsync(statement, params) {
    return asyncWrap(this._native.queryAsync(statement, params));
  }

  queryOne(statement, params) {
    const rows = this.query(statement, params);
    return rows.length > 0 ? rows[0] : null;
  }

  async queryOneAsync(statement, params) {
    const rows = await this.queryAsync(statement, params);
    return rows.length > 0 ? rows[0] : null;
  }

  bulkInsertPositional(table, rows) {
    return syncWrap(() => this._native.bulkInsertPositional(table, rows));
  }

  bulkUpdateByPk(table, setCols, updates) {
    return syncWrap(() => this._native.bulkUpdateByPk(table, setCols, updates));
  }

  savepoint(name) {
    return syncWrap(() => this._native.savepoint(name));
  }

  releaseSavepoint(name) {
    return syncWrap(() => this._native.releaseSavepoint(name));
  }

  rollbackToSavepoint(name) {
    return syncWrap(() => this._native.rollbackToSavepoint(name));
  }

  withSavepoint(name, fn) {
    this.savepoint(name);
    try {
      const result = fn(this);
      this.releaseSavepoint(name);
      return result;
    } catch (err) {
      try {
        this.rollbackToSavepoint(name);
        this.releaseSavepoint(name);
      } catch (_) {}
      throw err;
    }
  }

  async withSavepointAsync(name, fn) {
    this.savepoint(name);
    try {
      const result = await fn(this);
      this.releaseSavepoint(name);
      return result;
    } catch (err) {
      try {
        this.rollbackToSavepoint(name);
        this.releaseSavepoint(name);
      } catch (_) {}
      throw err;
    }
  }

  commit() {
    return syncWrap(() => this._native.commit());
  }

  commitAsync() {
    return asyncWrap(this._native.commitAsync());
  }

  rollback() {
    return syncWrap(() => this._native.rollback());
  }

  rollbackAsync() {
    return asyncWrap(this._native.rollbackAsync());
  }
}

class BulkLoader {
  constructor(nativeLoader) {
    this._native = nativeLoader;
  }

  push(table, values) {
    syncWrap(() => this._native.push(table, values));
    return this;
  }

  extend(table, rows) {
    syncWrap(() => this._native.extend(table, rows));
    return this;
  }

  get bufferedRows() {
    return syncWrap(() => this._native.bufferedRows);
  }

  get bufferedBytes() {
    return syncWrap(() => this._native.bufferedBytes);
  }

  flushChunk() {
    return syncWrap(() => this._native.flushChunk());
  }

  flushChunkAsync() {
    return asyncWrap(this._native.flushChunkAsync());
  }

  finish() {
    return syncWrap(() => this._native.finish());
  }

  finishAsync() {
    return asyncWrap(this._native.finishAsync());
  }
}

class TraversePlan {
  constructor(nativePlan) {
    this._native = nativePlan;
  }

  execute(start, opts = {}) {
    return syncWrap(() =>
      this._native.execute(
        Number(start),
        opts.allowedKind ?? null,
        opts.maxHops ?? 2,
        opts.fanOut ?? 16,
        opts.maxVisited ?? 64
      )
    );
  }

  executeAsync(start, opts = {}) {
    return asyncWrap(
      this._native.executeAsync(
        Number(start),
        opts.allowedKind ?? null,
        opts.maxHops ?? 2,
        opts.fanOut ?? 16,
        opts.maxVisited ?? 64
      )
    );
  }
}

class Database {
  constructor(nativeDb) {
    this._native = nativeDb;
  }

  static open(path, options) {
    return syncWrap(() => new Database(native.NativeDatabase.open(path, normalizeOpenOptions(options))));
  }

  static inMemory(options) {
    return syncWrap(() => new Database(native.NativeDatabase.inMemory(normalizeOpenOptions(options))));
  }

  static generateEncryptionKey() {
    return native.generateEncryptionKey();
  }

  close() {
    return syncWrap(() => this._native.close());
  }

  get isClosed() {
    return this._native.isClosed;
  }

  get isReadOnly() {
    return syncWrap(() => this._native.isReadOnly);
  }

  get databaseName() {
    return syncWrap(() => this._native.databaseName);
  }

  get strictIndexes() {
    return syncWrap(() => this._native.strictIndexes);
  }

  get durability() {
    return syncWrap(() => this._native.getDurability());
  }

  setDurability(durability) {
    return syncWrap(() => this._native.setDurability(durability));
  }

  segmentCount() {
    return syncWrap(() => this._native.segmentCount());
  }

  get autoCompactSegments() {
    return syncWrap(() => this._native.getAutoCompactSegments() ?? null);
  }

  setAutoCompactSegments(maxSegments) {
    return syncWrap(() => this._native.setAutoCompactSegments(maxSegments ?? null));
  }

  execute(statement, params) {
    return syncWrap(() => this._native.execute(statement, params));
  }

  executeAsync(statement, params) {
    return asyncWrap(this._native.executeAsync(statement, params));
  }

  executeBatch(script) {
    return syncWrap(() => this._native.executeBatch(script));
  }

  executeBatchAsync(script) {
    return asyncWrap(this._native.executeBatchAsync(script));
  }

  query(statement, params) {
    return syncWrap(() => this._native.query(statement, params));
  }

  queryAsync(statement, params) {
    return asyncWrap(this._native.queryAsync(statement, params));
  }

  queryOne(statement, params) {
    const rows = this.query(statement, params);
    return rows.length > 0 ? rows[0] : null;
  }

  async queryOneAsync(statement, params) {
    const rows = await this.queryAsync(statement, params);
    return rows.length > 0 ? rows[0] : null;
  }

  explain(statement, params) {
    return syncWrap(() => this._native.explain(statement, params));
  }

  prepare(statement) {
    return syncWrap(() => new PreparedStatement(this._native.prepare(statement)));
  }

  beginTransaction(options = {}) {
    return syncWrap(() => new Transaction(this._native.beginTransaction(Boolean(options.writeOnly))));
  }

  transaction(fn) {
    const tx = this.beginTransaction({ writeOnly: false });
    try {
      const result = fn(tx);
      tx.commit();
      return result;
    } catch (err) {
      try {
        tx.rollback();
      } catch (_) {}
      throw wrapError(err);
    }
  }

  writeTransaction(fn) {
    const tx = this.beginTransaction({ writeOnly: true });
    try {
      const result = fn(tx);
      tx.commit();
      return result;
    } catch (err) {
      try {
        tx.rollback();
      } catch (_) {}
      throw wrapError(err);
    }
  }

  async transactionAsync(fn) {
    const tx = this.beginTransaction({ writeOnly: false });
    try {
      const result = await fn(tx);
      await tx.commitAsync();
      return result;
    } catch (err) {
      try {
        await tx.rollbackAsync();
      } catch (_) {}
      throw wrapError(err);
    }
  }

  async writeTransactionAsync(fn) {
    const tx = this.beginTransaction({ writeOnly: true });
    try {
      const result = await fn(tx);
      await tx.commitAsync();
      return result;
    } catch (err) {
      try {
        await tx.rollbackAsync();
      } catch (_) {}
      throw wrapError(err);
    }
  }

  bulkLoader() {
    return syncWrap(() => new BulkLoader(this._native.bulkLoader()));
  }

  bulkInsertPositional(table, rows) {
    return syncWrap(() => this._native.bulkInsertPositional(table, rows));
  }

  ftsSearch(table, indexName, query, optionsOrLimit = 25) {
    const opts = normalizeFtsOptions(optionsOrLimit);
    return syncWrap(() => this._native.ftsSearch(table, indexName, query, opts));
  }

  ftsSearchAsync(table, indexName, query, optionsOrLimit = 25) {
    const opts = normalizeFtsOptions(optionsOrLimit);
    return asyncWrap(this._native.ftsSearchAsync(table, indexName, query, opts));
  }

  ftsSearchRows(table, indexName, query, options = {}) {
    const ftsOpts = normalizeFtsOptions(options);
    return syncWrap(() =>
      this._native.ftsSearchRows(
        table,
        indexName,
        query,
        ftsOpts,
        options.filterSql ?? null,
        options.params ?? null,
        options.selectCols ?? null
      )
    );
  }

  ftsSearchRowsAsync(table, indexName, query, options = {}) {
    const ftsOpts = normalizeFtsOptions(options);
    return asyncWrap(
      this._native.ftsSearchRowsAsync(
        table,
        indexName,
        query,
        ftsOpts,
        options.filterSql ?? null,
        options.params ?? null,
        options.selectCols ?? null
      )
    );
  }

  prepareTraverseI64(table, sourceCol, targetCol, kindCol) {
    return syncWrap(
      () => new TraversePlan(this._native.prepareTraverseI64(table, sourceCol, targetCol, kindCol ?? null))
    );
  }

  search(table, request) {
    return syncWrap(() => JSON.parse(this._native.searchJson(table, JSON.stringify(request))));
  }

  flush() {
    return syncWrap(() => this._native.flush());
  }

  flushAsync() {
    return asyncWrap(this._native.flushAsync()).then(() => undefined);
  }

  checkpoint() {
    return syncWrap(() => this._native.checkpoint());
  }

  checkpointAsync() {
    return asyncWrap(this._native.checkpointAsync()).then(() => undefined);
  }

  compact() {
    return syncWrap(() => this._native.compact());
  }

  compactAsync() {
    return asyncWrap(this._native.compactAsync());
  }

  compactMinor() {
    return syncWrap(() => this._native.compactMinor());
  }

  compactMinorAsync() {
    return asyncWrap(this._native.compactMinorAsync());
  }

  refreshSnapshot() {
    return syncWrap(() => this._native.refreshSnapshot());
  }

  refreshSnapshotAsync() {
    return asyncWrap(this._native.refreshSnapshotAsync());
  }
}

module.exports = {
  Database,
  PreparedStatement,
  Transaction,
  BulkLoader,
  TraversePlan,
  HpqlError,
};

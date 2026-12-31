export type HpqlValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | Float32Array
  | Record<string, unknown>
  | unknown[];

export type HpqlParams = Record<string, HpqlValue | undefined> | HpqlValue[];
export type HpqlRow = Record<string, HpqlValue>;

export interface QueryOptions {
  returnArrays?: boolean;
  safeIntegers?: boolean;
}

export interface ExecuteManyOptions extends QueryOptions {
  atomic?: boolean;
}

export interface BatchStatementItem {
  stmt: PreparedStatement | PreparedSql | string;
  params?: HpqlParams;
}

export interface ImportSqliteOptions {
  chunkSize?: number;
  batchRows?: number;
  flushBytes?: number;
  compact?: boolean;
  engine?: 'native' | 'node:sqlite';
  openOptions?: OpenOptions;
}

export interface ImportSqliteNativeOptions {
  flushBytes?: number;
  batchRows?: number;
  compact?: boolean;
}

export interface ImportSqliteStats {
  tables: number;
  indexes: number;
  triggers: number;
  rows: number;
  durationMs: number;
}

export function importSqlite(
  sqlitePath: string,
  targetPathOrDb: string | Database,
  options?: ImportSqliteOptions
): ImportSqliteStats;

export function importSqliteNative(
  sqlitePath: string,
  targetPathOrDb: string | Database,
  options?: ImportSqliteOptions
): ImportSqliteStats;

export function importSqliteNativeAsync(
  sqlitePath: string,
  targetPathOrDb: string | Database,
  options?: ImportSqliteOptions
): Promise<ImportSqliteStats>;

export type HpqlErrorCode =
  | 'CORRUPT'
  | 'CONFLICT'
  | 'COMMIT_OUTCOME_UNKNOWN'
  | 'CONSTRAINT'
  | 'STORAGE'
  | 'SYNTAX'
  | 'UNINDEXED'
  | 'TYPE_MISMATCH'
  | 'TX_STATE'
  | 'CRYPTO'
  | 'RESOURCE_LIMIT'
  | 'AUTH'
  | 'PERMISSION'
  | 'RESNAPSHOT'
  | 'WIRE';

export class HpqlError extends Error {
  readonly code: HpqlErrorCode;
  constructor(code: HpqlErrorCode, message: string);
}

export type Durability = 'full' | 'normal' | 'none';

export type EncryptionConfig =
  | { mode: 'none' }
  | { mode: 'key'; key: Uint8Array }
  | { mode: 'keyFile'; path: string }
  | { mode: 'passphrase'; passphrase: string };

export interface OpenOptions {
  encryption?: EncryptionConfig;
  cacheBytes?: number;
  searchCacheBytes?: number;
  durability?: Durability;
  strictIndexes?: boolean;
  database?: string;
  createIfMissing?: boolean;
  readOnly?: boolean;
  autoCompactSegments?: number | null;
  safeIntegers?: boolean;
}

export type ExecOutcome =
  | { kind: 'message'; message: string }
  | { kind: 'explain'; plan: string }
  | {
      kind: 'rows';
      columns: string[];
      rows: HpqlRow[] | HpqlValue[][];
      nextCursor: string | null;
      affected: number;
      lastInsertId: number | bigint | null;
    };

export interface FtsSearchOptions {
  limit?: number;
  mode?: 'and' | 'or';
  minShouldMatch?: number;
  maxPostingsPerTerm?: number | null;
  earlyStop?: boolean;
}

export interface FtsSearchRowsOptions extends FtsSearchOptions, QueryOptions {
  filterSql?: string;
  params?: HpqlParams;
  selectCols?: string[];
}

export interface FtsHit {
  rowid: number | bigint;
  pk: HpqlValue;
  score: number;
}

export interface FtsSearchRowsResult {
  hits: FtsHit[];
  columns: string[];
  rows: HpqlRow[];
}

export interface TraverseOptions {
  allowedKind?: string | null;
  maxHops?: number;
  fanOut?: number;
  maxVisited?: number;
}

export interface TraverseHit {
  node: number | bigint;
  hop: number;
}

export class PreparedStatement {
  readonly usesCoveringIndex: boolean;
  readonly usesIndexCount: boolean;
  execute(params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeAsync(params?: HpqlParams, options?: QueryOptions): Promise<ExecOutcome>;
  query<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): T[];
  queryAsync<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): Promise<T[]>;
  queryOne<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneAsync<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): Promise<T | null>;
  queryValues(params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesAsync(params?: HpqlParams, options?: QueryOptions): Promise<HpqlValue[][]>;
  queryOneValues(params?: HpqlParams, options?: QueryOptions): HpqlValue[] | null;
  queryOneValuesAsync(params?: HpqlParams, options?: QueryOptions): Promise<HpqlValue[] | null>;
  queryEach<T = HpqlRow>(cb: (row: T) => boolean | void, options?: QueryOptions): number;
  queryEach<T = HpqlRow>(
    params: HpqlParams | undefined,
    cb: (row: T) => boolean | void,
    options?: QueryOptions
  ): number;
}

export class PreparedSql {
  readonly usesCoveringIndex: boolean;
  readonly usesIndexCount: boolean;
  execute(params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeAsync(params?: HpqlParams, options?: QueryOptions): Promise<ExecOutcome>;
  query<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): T[];
  queryAsync<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): Promise<T[]>;
  queryOne<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneAsync<T = HpqlRow>(params?: HpqlParams, options?: QueryOptions): Promise<T | null>;
  queryValues(params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesAsync(params?: HpqlParams, options?: QueryOptions): Promise<HpqlValue[][]>;
  queryOneValues(params?: HpqlParams, options?: QueryOptions): HpqlValue[] | null;
  queryOneValuesAsync(params?: HpqlParams, options?: QueryOptions): Promise<HpqlValue[] | null>;
}

export class Transaction {
  execute(statement: string, params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeAsync(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<ExecOutcome>;
  executePrepared(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): ExecOutcome;
  executePreparedAsync(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<ExecOutcome>;
  executeMany(items: BatchStatementItem[], options?: QueryOptions): ExecOutcome[];
  executeManyAsync(items: BatchStatementItem[], options?: QueryOptions): Promise<ExecOutcome[]>;
  query<T = HpqlRow>(statement: string, params?: HpqlParams, options?: QueryOptions): T[];
  queryAsync<T = HpqlRow>(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOne<T = HpqlRow>(statement: string, params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneAsync<T = HpqlRow>(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValues(statement: string, params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesAsync(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  queryPrepared<T = HpqlRow>(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): T[];
  queryPreparedAsync<T = HpqlRow>(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOnePrepared<T = HpqlRow>(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): T | null;
  queryOnePreparedAsync<T = HpqlRow>(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValuesPrepared(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): HpqlValue[][];
  queryValuesPreparedAsync(
    stmt: PreparedStatement,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  executeSql(sql: string, params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeSqlAsync(sql: string, params?: HpqlParams, options?: QueryOptions): Promise<ExecOutcome>;
  querySql<T = HpqlRow>(sql: string, params?: HpqlParams, options?: QueryOptions): T[];
  querySqlAsync<T = HpqlRow>(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOneSql<T = HpqlRow>(sql: string, params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneSqlAsync<T = HpqlRow>(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValuesSql(sql: string, params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesSqlAsync(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  executePreparedSql(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): ExecOutcome;
  executePreparedSqlAsync(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<ExecOutcome>;
  queryPreparedSql<T = HpqlRow>(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): T[];
  queryPreparedSqlAsync<T = HpqlRow>(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOnePreparedSql<T = HpqlRow>(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): T | null;
  queryOnePreparedSqlAsync<T = HpqlRow>(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValuesPreparedSql(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): HpqlValue[][];
  queryValuesPreparedSqlAsync(
    stmt: PreparedSql,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  bulkInsertPositional(table: string, rows: HpqlValue[][]): number;
  bulkUpdateByPk(
    table: string,
    setCols: string[],
    updates: Array<[HpqlValue, HpqlValue[]]>
  ): number;
  savepoint(name: string): void;
  releaseSavepoint(name: string): void;
  rollbackToSavepoint(name: string): void;
  withSavepoint<T>(name: string, fn: (tx: Transaction) => T): T;
  withSavepointAsync<T>(name: string, fn: (tx: Transaction) => Promise<T> | T): Promise<T>;
  commit(): void;
  commitAsync(): Promise<void>;
  rollback(): void;
  rollbackAsync(): Promise<void>;
}

export class BulkLoader {
  push(table: string, values: HpqlValue[]): this;
  extend(table: string, rows: HpqlValue[][]): this;
  extendAsync(table: string, rows: HpqlValue[][]): Promise<void>;
  readonly bufferedRows: number;
  readonly bufferedBytes: number;
  flushChunk(): number;
  flushChunkAsync(): Promise<number>;
  finish(): number;
  finishAsync(): Promise<number>;
}

export class TraversePlan {
  execute(start: number | bigint, opts?: TraverseOptions): TraverseHit[];
  executeAsync(start: number | bigint, opts?: TraverseOptions): Promise<TraverseHit[]>;
}

export class Database {
  static open(path: string, options?: OpenOptions): Database;
  static inMemory(options?: OpenOptions): Database;
  static generateEncryptionKey(): Uint8Array;

  close(): void;
  readonly isClosed: boolean;
  readonly isReadOnly: boolean;
  readonly databaseName: string;
  readonly strictIndexes: boolean;
  readonly lastChanges: number;
  readonly totalChanges: number;
  readonly lastInsertRowid: number | bigint;
  readonly durability: Durability;
  setDurability(durability: Durability): void;
  segmentCount(): number;
  readonly autoCompactSegments: number | null;
  setAutoCompactSegments(maxSegments: number | null): void;

  execute(statement: string, params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeAsync(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<ExecOutcome>;
  executeMany(items: BatchStatementItem[], options?: ExecuteManyOptions): ExecOutcome[];
  executeManyAsync(
    items: BatchStatementItem[],
    options?: ExecuteManyOptions
  ): Promise<ExecOutcome[]>;
  executeBatch(script: string): number;
  executeBatchAsync(script: string): Promise<number>;
  query<T = HpqlRow>(statement: string, params?: HpqlParams, options?: QueryOptions): T[];
  queryAsync<T = HpqlRow>(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOne<T = HpqlRow>(statement: string, params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneAsync<T = HpqlRow>(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValues(statement: string, params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesAsync(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  queryOneValues(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): HpqlValue[] | null;
  queryOneValuesAsync(
    statement: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[] | null>;
  explain(statement: string, params?: HpqlParams): string;
  prepare(statement: string): PreparedStatement;
  prepareSql(sql: string): PreparedSql;
  executeSql(sql: string, params?: HpqlParams, options?: QueryOptions): ExecOutcome;
  executeSqlAsync(sql: string, params?: HpqlParams, options?: QueryOptions): Promise<ExecOutcome>;
  executeSqlBatch(script: string): number;
  executeSqlBatchAsync(script: string): Promise<number>;
  querySql<T = HpqlRow>(sql: string, params?: HpqlParams, options?: QueryOptions): T[];
  querySqlAsync<T = HpqlRow>(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T[]>;
  queryOneSql<T = HpqlRow>(sql: string, params?: HpqlParams, options?: QueryOptions): T | null;
  queryOneSqlAsync<T = HpqlRow>(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<T | null>;
  queryValuesSql(sql: string, params?: HpqlParams, options?: QueryOptions): HpqlValue[][];
  queryValuesSqlAsync(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[][]>;
  queryOneValuesSql(sql: string, params?: HpqlParams, options?: QueryOptions): HpqlValue[] | null;
  queryOneValuesSqlAsync(
    sql: string,
    params?: HpqlParams,
    options?: QueryOptions
  ): Promise<HpqlValue[] | null>;

  beginTransaction(options?: { writeOnly?: boolean }): Transaction;
  transaction<T>(fn: (tx: Transaction) => T): T;
  writeTransaction<T>(fn: (tx: Transaction) => T): T;
  transactionAsync<T>(fn: (tx: Transaction) => Promise<T> | T): Promise<T>;
  writeTransactionAsync<T>(fn: (tx: Transaction) => Promise<T> | T): Promise<T>;

  bulkLoader(): BulkLoader;
  bulkInsertPositional(table: string, rows: HpqlValue[][]): number;

  ftsSearch(
    table: string,
    indexName: string,
    query: string,
    optionsOrLimit?: number | FtsSearchOptions
  ): FtsHit[];
  ftsSearchAsync(
    table: string,
    indexName: string,
    query: string,
    optionsOrLimit?: number | FtsSearchOptions
  ): Promise<FtsHit[]>;
  ftsSearchRows(
    table: string,
    indexName: string,
    query: string,
    options?: FtsSearchRowsOptions
  ): FtsSearchRowsResult;
  ftsSearchRowsAsync(
    table: string,
    indexName: string,
    query: string,
    options?: FtsSearchRowsOptions
  ): Promise<FtsSearchRowsResult>;

  prepareTraverseI64(
    table: string,
    sourceCol: string,
    targetCol: string,
    kindCol?: string | null
  ): TraversePlan;

  search(table: string, request: Record<string, unknown>): Record<string, unknown>;

  flush(): void;
  flushAsync(): Promise<void>;
  checkpoint(): void;
  checkpointAsync(): Promise<void>;
  compact(): boolean;
  compactAsync(): Promise<boolean>;
  compactMinor(): boolean;
  compactMinorAsync(): Promise<boolean>;
  refreshSnapshot(): boolean;
  refreshSnapshotAsync(): Promise<boolean>;
  importSqliteNative(sqlitePath: string, options?: ImportSqliteNativeOptions): ImportSqliteStats;
  importSqliteNativeAsync(
    sqlitePath: string,
    options?: ImportSqliteNativeOptions
  ): Promise<ImportSqliteStats>;
}

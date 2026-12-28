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

export type HpqlParams = Record<string, HpqlValue | undefined>;
export type HpqlRow = Record<string, HpqlValue>;

export type HpqlErrorCode =
  | 'CORRUPT'
  | 'CONFLICT'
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
}

export type ExecOutcome =
  | { kind: 'message'; message: string }
  | { kind: 'explain'; plan: string }
  | {
      kind: 'rows';
      columns: string[];
      rows: HpqlRow[];
      nextCursor: string | null;
      affected: number;
      lastInsertId: number | bigint | null;
    };

export interface FtsSearchOptions {
  limit?: number;
  mode?: 'and' | 'or';
  minShouldMatch?: number;
  maxPostingsPerTerm?: number | null;
}

export interface FtsSearchRowsOptions extends FtsSearchOptions {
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
  execute(params?: HpqlParams): ExecOutcome;
  executeAsync(params?: HpqlParams): Promise<ExecOutcome>;
  query<T extends HpqlRow = HpqlRow>(params?: HpqlParams): T[];
  queryAsync<T extends HpqlRow = HpqlRow>(params?: HpqlParams): Promise<T[]>;
  queryOne<T extends HpqlRow = HpqlRow>(params?: HpqlParams): T | null;
  queryOneAsync<T extends HpqlRow = HpqlRow>(params?: HpqlParams): Promise<T | null>;
  queryEach<T extends HpqlRow = HpqlRow>(cb: (row: T) => boolean | void): number;
  queryEach<T extends HpqlRow = HpqlRow>(
    params: HpqlParams | undefined,
    cb: (row: T) => boolean | void
  ): number;
}

export class Transaction {
  execute(statement: string, params?: HpqlParams): ExecOutcome;
  executeAsync(statement: string, params?: HpqlParams): Promise<ExecOutcome>;
  executePrepared(stmt: PreparedStatement, params?: HpqlParams): ExecOutcome;
  query<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): T[];
  queryAsync<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): Promise<T[]>;
  queryOne<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): T | null;
  queryOneAsync<T extends HpqlRow = HpqlRow>(
    statement: string,
    params?: HpqlParams
  ): Promise<T | null>;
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
  readonly durability: Durability;
  setDurability(durability: Durability): void;
  segmentCount(): number;
  readonly autoCompactSegments: number | null;
  setAutoCompactSegments(maxSegments: number | null): void;

  execute(statement: string, params?: HpqlParams): ExecOutcome;
  executeAsync(statement: string, params?: HpqlParams): Promise<ExecOutcome>;
  executeBatch(script: string): number;
  executeBatchAsync(script: string): Promise<number>;
  query<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): T[];
  queryAsync<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): Promise<T[]>;
  queryOne<T extends HpqlRow = HpqlRow>(statement: string, params?: HpqlParams): T | null;
  queryOneAsync<T extends HpqlRow = HpqlRow>(
    statement: string,
    params?: HpqlParams
  ): Promise<T | null>;
  explain(statement: string, params?: HpqlParams): string;
  prepare(statement: string): PreparedStatement;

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
}

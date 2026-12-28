import { chunks, encodeSearch, tableIdentifier, type ChangePage, type SearchEstimate, type SearchRequest, type SearchResult, type SearchOptions } from "./search.js";
import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";

import {
  FRAME_HEADER_LEN,
  HANDSHAKE_PREAMBLE,
  MAX_PAYLOAD_LEN,
  Opcode,
  type WireFrame,
  decodeValue,
  encodeFrame,
  encodeJsonFrame,
  encodeParam,
  parseJsonPreserveBigInt,
  tryDecodeFrame,
} from "./protocol.js";

const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_IO_TIMEOUT_MS = 30_000;

export interface HpqlConfig {
  /** Unix domain socket path (preferred for co-located Next.js / Node / Bun servers). */
  socketPath?: string;
  /** TCP hostname (used when `socketPath` is omitted). */
  host?: string;
  /** TCP port (default: 7432). */
  port?: number;
  /** Opt into plaintext TCP (trusted private networks only). Default: false (TLS 1.3). */
  insecure?: boolean;
  /** Path to custom PEM CA certificate for TLS 1.3 verification. */
  caCertPath?: string;
  /** Database user name. */
  username: string;
  /** Database password. */
  password: string;
  /** Default logical database to use. */
  database?: string;
  /** Connect and request I/O timeout in milliseconds (default: 30000). */
  timeoutMs?: number;
}

export interface HpqlRowsResult<T = Record<string, unknown>> {
  kind: "rows";
  columns: string[];
  rows: T[];
  nextCursor: string | null;
  affected: number;
  lastInsertId: number | bigint | null;
}

export interface HpqlMessageResult {
  kind: "message" | "explain";
  text: string;
}

export type HpqlResult<T = Record<string, unknown>> =
  | HpqlRowsResult<T>
  | HpqlMessageResult;

export interface HpqlServerMetrics {
  uptime_secs: number;
  max_connections: number;
  active_connections: number;
  accepted_connections: number;
  rejected_connections: number;
  auth_failures: number;
  session_timeouts: number;
  active_transactions: number;
  oldest_transaction_secs: number;
  transaction_timeouts: number;
  max_transaction_secs: number;
  transaction_idle_secs: number;
  min_free_disk_bytes: number;
  available_disk_bytes: number | null;
  disk_rejected_writes: number;
  max_concurrent_queries: number;
  busy_slots: number;
  admission_timeouts: number;
  statements: number;
  statement_errors: number;
  resource_limit_errors: number;
  transaction_conflicts: number;
  slow_query_ms: number;
  slow_statements: number;
  suppressed_slow_logs: number;
  response_write_errors: number;
}

export interface HpqlHealthStatus {
  ready: boolean;
  version?: string;
  degraded_databases?: string[];
  metrics?: HpqlServerMetrics;
}

export type LimitKind = "work" | "memory" | "frame" | "deadline" | "other";

export class HpqlError extends Error {
  readonly code: number;

  get limitKind(): LimitKind | undefined {
    if (this.code !== 413) return undefined;
    if (this.category !== undefined) return this.category;
    // Compatibility with servers predating limit_kind.
    if (this.message.includes("work limit")) return "work";
    if (this.message.includes("memory limit")) return "memory";
    if (this.message.includes("frame limit")) return "frame";
    if (this.message.includes("deadline")) return "deadline";
    return "other";
  }
  constructor(code: number, message: string, private readonly category?: LimitKind) {
    super(message);
    this.name = "HpqlError";
    this.code = code;
  }
}

export class HpqlClient {
  private socket: net.Socket | tls.TLSSocket;
  private rxBuf: Buffer = Buffer.alloc(0);
  private pendingFrames: WireFrame[] = [];
  private waiters: Array<{
    resolve: (f: WireFrame) => void;
    reject: (e: Error) => void;
  }> = [];
  private closedError: Error | null = null;
  private poisoned = false;
  private nextStreamId = 1;
  private readonly ioTimeoutMs: number;
  private opChain: Promise<unknown> = Promise.resolve();
  readonly serverVersion: string;
  readonly sessionId: number;
  readonly database: string;

  private constructor(
    socket: net.Socket | tls.TLSSocket,
    serverVersion: string,
    sessionId: number,
    database: string,
    ioTimeoutMs: number,
  ) {
    this.socket = socket;
    this.serverVersion = serverVersion;
    this.sessionId = sessionId;
    this.database = database;
    this.ioTimeoutMs = ioTimeoutMs;
  }

  static async connect(config: HpqlConfig): Promise<HpqlClient> {
    const connectTimeoutMs = Math.max(100, config.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS);
    const ioTimeoutMs = Math.max(100, config.timeoutMs ?? DEFAULT_IO_TIMEOUT_MS);
    const socket = await openSocket(config, connectTimeoutMs);
    const client = new HpqlClient(
      socket,
      "",
      0,
      config.database ?? "default",
      ioTimeoutMs,
    );
    client.attachListeners();

    try {
      await client.writeRaw(HANDSHAKE_PREAMBLE);
      const authFrame = encodeJsonFrame(0, Opcode.AuthRequest, {
        username: config.username,
        password: config.password,
        database: config.database ?? null,
      });
      await client.writeRaw(authFrame);

      const reply = await client.nextFrame(connectTimeoutMs);
      if (reply.opcode === Opcode.Error) {
        const err = JSON.parse(reply.payload.toString("utf8")) as {
          code: number;
          message: string;
          limit_kind?: LimitKind;
        };
        socket.destroy();
        throw new HpqlError(err.code, err.message, err.limit_kind);
      }
      if (reply.opcode !== Opcode.AuthOk) {
        socket.destroy();
        throw new HpqlError(500, `Unexpected auth opcode: ${reply.opcode}`);
      }
      const ok = JSON.parse(reply.payload.toString("utf8")) as {
        server_version: string;
        session_id: number;
        database: string;
      };
      return Object.assign(client, {
        serverVersion: ok.server_version,
        sessionId: ok.session_id,
        database: ok.database,
      });
    } catch (err) {
      socket.destroy();
      throw err;
    }
  }

  isBroken(): boolean {
    return (
      this.poisoned ||
      this.closedError !== null ||
      this.socket.destroyed ||
      !this.socket.writable
    );
  }

  private poison(err: Error): void {
    this.poisoned = true;
    this.failAll(err);
    this.socket.destroy();
  }

  private failAll(err: Error): void {
    if (!this.closedError) {
      this.closedError = err;
    }
    while (this.waiters.length > 0) {
      this.waiters.shift()?.reject(this.closedError);
    }
  }

  private attachListeners(): void {
    this.socket.on("data", (chunk: Buffer) => {
      if (this.closedError) return;
      if (this.rxBuf.length + chunk.length > FRAME_HEADER_LEN + MAX_PAYLOAD_LEN) {
        this.poison(new Error("HPQL incoming frame buffer exceeded 16 MiB limit"));
        return;
      }
      this.rxBuf =
        this.rxBuf.length === 0 ? chunk : Buffer.concat([this.rxBuf, chunk]);
      try {
        while (true) {
          const decoded = tryDecodeFrame(this.rxBuf);
          if (!decoded) break;
          this.rxBuf = decoded.remaining;
          const waiter = this.waiters.shift();
          if (waiter) {
            waiter.resolve(decoded.frame);
          } else {
            this.pendingFrames.push(decoded.frame);
          }
        }
      } catch (err) {
        this.poison(err instanceof Error ? err : new Error(String(err)));
      }
    });

    const onClose = (err?: Error) => {
      this.failAll(err ?? new Error("Connection closed"));
    };
    this.socket.on("error", onClose);
    this.socket.on("close", () => onClose());
  }

  private writeRaw(buf: Buffer): Promise<void> {
    if (this.closedError) return Promise.reject(this.closedError);
    return new Promise((resolve, reject) => {
      this.socket.write(buf, (err) => (err ? reject(err) : resolve()));
    });
  }

  private nextFrame(timeoutMs: number): Promise<WireFrame> {
    const queued = this.pendingFrames.shift();
    if (queued) return Promise.resolve(queued);
    if (this.closedError) return Promise.reject(this.closedError);
    return new Promise((resolve, reject) => {
      const entry = {
        resolve: (frame: WireFrame) => {
          clearTimeout(timer);
          resolve(frame);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(entry);
        if (idx >= 0) this.waiters.splice(idx, 1);
        const err = new Error(`HPQL request timed out after ${timeoutMs}ms`);
        this.poison(err);
        reject(err);
      }, timeoutMs);
      this.waiters.push(entry);
    });
  }

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.opChain.then(fn, fn);
    this.opChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async ping(): Promise<void> {
    return this.runSerialized(async () => {
      if (this.isBroken()) {
        throw new Error("HPQL connection is closed or poisoned");
      }
      const nonce = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
      this.poisoned = true;
      try {
        await this.writeRaw(encodeFrame(0, Opcode.Ping, nonce));
        const reply = await this.nextFrame(this.ioTimeoutMs);
        if (
          reply.streamId !== 0 ||
          reply.opcode !== Opcode.Pong ||
          !reply.payload.equals(nonce)
        ) {
          const err = new Error("Invalid Pong response");
          this.poison(err);
          throw err;
        }
        this.poisoned = false;
      } catch (err) {
        if (this.poisoned) {
          this.poison(err instanceof Error ? err : new Error(String(err)));
        }
        throw err;
      }
    });
  }

  /** Checks server readiness; setting `metrics: true` requires global ADMIN or METRICS grants. */
  async health(metrics = false): Promise<HpqlHealthStatus> {
    return this.runSerialized(async () => {
      if (this.isBroken()) {
        throw new Error("HPQL connection is closed or poisoned");
      }
      const reqPayload = metrics ? Buffer.from([1]) : Buffer.alloc(0);
      this.poisoned = true;
      let reply: WireFrame;
      try {
        await this.writeRaw(encodeFrame(0, Opcode.Health, reqPayload));
        reply = await this.nextFrame(this.ioTimeoutMs);
      } catch (err) {
        this.poison(err instanceof Error ? err : new Error(String(err)));
        throw err;
      }
      if (reply.streamId !== 0) {
        const err = new Error(`Unexpected health stream id: ${reply.streamId}`);
        this.poison(err);
        throw err;
      }
      if (reply.opcode === Opcode.Error) {
        this.poisoned = false;
        const err = JSON.parse(reply.payload.toString("utf8")) as {
          code: number;
          message: string;
          limit_kind?: LimitKind;
        };
        throw new HpqlError(err.code, err.message, err.limit_kind);
      }
      if (reply.opcode !== Opcode.HealthStatus) {
        const err = new Error(`Unexpected health opcode: ${reply.opcode}`);
        this.poison(err);
        throw err;
      }
      this.poisoned = false;
      return JSON.parse(reply.payload.toString("utf8")) as HpqlHealthStatus;
    });
  }

  /** Atomically bulk-inserts a batch of rows into `table` in a single transaction (`Opcode::BulkInsert`). */
  async bulkInsert(
    table: string,
    rows: ReadonlyArray<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<number> {
    return this.runSerialized(async () => {
      if (this.isBroken()) {
        throw new Error("HPQL connection is closed or poisoned");
      }
      const streamId = this.nextStreamId;
      this.nextStreamId = (this.nextStreamId + 1) >>> 0 || 1;
      const encodedRows = rows.map((row) => {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(row)) {
          out[k] = encodeParam(v);
        }
        return out;
      });
      const frame = encodeJsonFrame(streamId, Opcode.BulkInsert, {
        table,
        rows: encodedRows,
      });
      signal?.throwIfAborted();
      const cancel = () => this.poison(new Error("Bulk insert cancelled"));
      signal?.addEventListener("abort", cancel, { once: true });
      this.poisoned = true;
      let reply: WireFrame;
      try {
        await this.writeRaw(frame);
        reply = await this.nextFrame(this.ioTimeoutMs);
      } catch (err) {
        this.poison(err instanceof Error ? err : new Error(String(err)));
        throw err;
      } finally {
        signal?.removeEventListener("abort", cancel);
      }
      if (reply.streamId !== streamId) {
        const err = new Error(
          `Stream ID mismatch: expected ${streamId}, got ${reply.streamId}`,
        );
        this.poison(err);
        throw err;
      }
      if (reply.opcode === Opcode.Error) {
        this.poisoned = false;
        const err = JSON.parse(reply.payload.toString("utf8")) as {
          code: number;
          message: string;
          limit_kind?: LimitKind;
        };
        throw new HpqlError(err.code, err.message, err.limit_kind);
      }
      if (reply.opcode !== Opcode.ResultSet) {
        const err = new Error(`Unexpected bulk insert opcode: ${reply.opcode}`);
        this.poison(err);
        throw err;
      }
      this.poisoned = false;
      const body = parseJsonPreserveBigInt(
        reply.payload.toString("utf8"),
      ) as Record<string, unknown>;
      if ("Rows" in body && typeof body.Rows === "object" && body.Rows !== null) {
        const affected = (body.Rows as { affected?: number | bigint }).affected ?? 0;
        return Number(affected);
      }
      return 0;
    });
  }

  async query<T = Record<string, unknown>>(
    statement: string,
    params: Record<string, unknown> = {},
    signal?: AbortSignal,
  ): Promise<HpqlResult<T>> {
    return this.sendQuery<T>(statement, params, signal);
  }

  private sendQuery<T>(
    statement: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
    timings?: { queued: number; started: number; sent: number; request: number; response: number },
  ): Promise<HpqlResult<T>> {
    return this.runSerialized(async () => {
      if (timings) timings.started = performance.now();
      if (this.isBroken()) {
        throw new Error("HPQL connection is closed or poisoned");
      }
      const streamId = this.nextStreamId;
      this.nextStreamId = (this.nextStreamId + 1) >>> 0 || 1;
      const encodedParams: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(params)) {
        encodedParams[k] = encodeParam(v);
      }

      const frame = encodeJsonFrame(streamId, Opcode.Query, {
        tx_id: 0,
        statement,
        params: encodedParams,
      });
      if (timings) {
        timings.sent = performance.now();
        timings.request = frame.byteLength;
      }
      signal?.throwIfAborted();
      const cancel = () => this.poison(new Error("Query cancelled"));
      signal?.addEventListener("abort", cancel, { once: true });
      this.poisoned = true;
      let reply: WireFrame;
      try {
        await this.writeRaw(frame);
        reply = await this.nextFrame(this.ioTimeoutMs);
      } catch (err) {
        this.poison(err instanceof Error ? err : new Error(String(err)));
        throw err;
      } finally {
        signal?.removeEventListener("abort", cancel);
      }

      if (timings) timings.response = reply.payload.byteLength + FRAME_HEADER_LEN;
      if (reply.streamId !== streamId) {
        const err = new Error(
          `Stream ID mismatch: expected ${streamId}, got ${reply.streamId}`,
        );
        this.poison(err);
        throw err;
      }
      if (reply.opcode === Opcode.Error) {
        this.poisoned = false;
        const err = JSON.parse(reply.payload.toString("utf8")) as {
          code: number;
          message: string;
          limit_kind?: LimitKind;
        };
        throw new HpqlError(err.code, err.message, err.limit_kind);
      }
      if (reply.opcode !== Opcode.ResultSet) {
        const err = new Error(`Unexpected response opcode: ${reply.opcode}`);
        this.poison(err);
        throw err;
      }
      this.poisoned = false;

      const body = parseJsonPreserveBigInt(
        reply.payload.toString("utf8"),
      ) as Record<string, unknown>;
      if ("Message" in body && typeof body.Message === "string") {
        return { kind: "message", text: body.Message };
      }
      if ("Explain" in body && typeof body.Explain === "string") {
        return { kind: "explain", text: body.Explain };
      }
      if ("Rows" in body && typeof body.Rows === "object" && body.Rows !== null) {
        const r = body.Rows as {
          columns: string[];
          rows: Array<{ values: unknown[] }>;
          next_cursor: string | null;
          affected: number;
          last_insert_id?: number | bigint | null;
        };
        const hydrated = r.rows.map((row) => {
          const obj: Record<string, unknown> = {};
          for (let i = 0; i < r.columns.length; i++) {
            const col = r.columns[i] ?? `col_${i}`;
            obj[col] = decodeValue(row.values[i]);
          }
          return obj as T;
        });
        return {
          kind: "rows",
          columns: r.columns,
          rows: hydrated,
          nextCursor: r.next_cursor,
          affected: r.affected,
          lastInsertId: r.last_insert_id ?? null,
        };
      }

      throw new HpqlError(500, "Malformed ResultSet payload");
    });
  }

  async queryRows<T = Record<string, unknown>>(
    statement: string,
    params: Record<string, unknown> = {},
  ): Promise<T[]> {
    const res = await this.query<T>(statement, params);
    if (res.kind !== "rows") {
      throw new HpqlError(500, `Expected rows result, got ${res.kind}`);
    }
    return res.rows;
  }

  private packedSearch = false;

  get supportsPackedSearch(): boolean {
    return this.packedSearch;
  }

  async search(table: string, request: SearchRequest, options: SearchOptions = {}): Promise<SearchResult> {
    options.signal?.throwIfAborted();
    const start = options.onMetrics ? performance.now() : 0;
    const r = encodeSearch(request, this.packedSearch && options.packed !== false);
    const timings = options.onMetrics
      ? { queued: performance.now(), started: 0, sent: 0, request: 0, response: 0 }
      : undefined;
    const res = await this.sendQuery<{result: SearchResult}>(
      "SEARCH " + tableIdentifier(table) + " $r;", { r }, options.signal, timings,
    );
    if (res.kind !== "rows" || !res.rows[0]?.result) throw new HpqlError(500, "Invalid search response");
    const result = res.rows[0].result;
    this.packedSearch = result.packed_supported;
    if (timings) options.onMetrics?.({
      packed: r.packed_f32_le !== undefined,
      requestBytes: timings.request,
      responseBytes: timings.response,
      encodeMs: timings.queued - start + (timings.sent - timings.started),
      queueMs: timings.started - timings.queued,
      engineMs: result.engine_us / 1000,
      elapsedMs: performance.now() - start,
    });
    return result;
  }

  /** Estimate on this connection using one representative input and no scoring. */
  async estimateSearch(table: string, request: SearchRequest, options: SearchOptions = {}):
      Promise<SearchEstimate & {boundary: string}> {
    const part = { ...request, inputs: request.inputs.slice(0, 1), estimate_only: true };
    const result = await this.search(table, part, {signal: options.signal, packed: options.packed});
    if (!result.estimate) throw new HpqlError(400, "SEARCH estimate unavailable");
    return { ...result.estimate, boundary: result.boundary };
  }

  async changes(table: string, request: { since?: string; through?: string; limit?: number } = {}): Promise<ChangePage> {
    const rows = await this.queryRows<{result: ChangePage}>("CHANGES " + tableIdentifier(table) + " $r;", {r: request});
    if (!rows[0]?.result) throw new HpqlError(500, "Invalid changes response");
    return rows[0].result;
  }

  async explain(statement: string): Promise<string> {
    const res = await this.query(`EXPLAIN ${statement}`);
    if (res.kind !== "explain") {
      throw new HpqlError(500, "Expected explain plan");
    }
    return res.text;
  }

  /** Creates a named savepoint inside an active transaction (`SAVEPOINT <name>;`). */
  async savepoint(name: string, signal?: AbortSignal): Promise<void> {
    await this.query(`SAVEPOINT ${tableIdentifier(name)};`, {}, signal);
  }

  /** Releases a named savepoint inside an active transaction (`RELEASE SAVEPOINT <name>;`). */
  async releaseSavepoint(name: string, signal?: AbortSignal): Promise<void> {
    await this.query(`RELEASE SAVEPOINT ${tableIdentifier(name)};`, {}, signal);
  }

  /** Rolls back an active transaction to a named savepoint (`ROLLBACK TO SAVEPOINT <name>;`). */
  async rollbackToSavepoint(name: string, signal?: AbortSignal): Promise<void> {
    await this.query(`ROLLBACK TO SAVEPOINT ${tableIdentifier(name)};`, {}, signal);
  }

  /** Runs `fn(this)` inside a named savepoint, releasing on success or rolling back to it on error. */
  async withSavepoint<T>(
    name: string,
    fn: (client: HpqlClient) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    const ident = tableIdentifier(name);
    await this.query(`SAVEPOINT ${ident};`, {}, signal);
    try {
      const value = await fn(this);
      signal?.throwIfAborted();
      await this.query(`RELEASE SAVEPOINT ${ident};`);
      return value;
    } catch (err) {
      try {
        await this.query(`ROLLBACK TO SAVEPOINT ${ident};`);
      } catch {
        // Keep original error; connection poisoning will discard broken sessions.
      }
      throw err;
    }
  }

  async close(): Promise<void> {
    if (!this.isBroken()) {
      try {
        await this.writeRaw(encodeFrame(0, Opcode.Close, Buffer.alloc(0)));
      } catch {
        // Ignore write errors on already-closed sockets.
      }
    }
    this.failAll(new Error("Connection closed"));
    this.socket.end();
    this.socket.destroy();
  }
}

export interface HpqlPoolConfig extends HpqlConfig {
  /** Maximum concurrent connections in the pool (default: 10). */
  maxConnections?: number;
}

/**
 * Lightweight async connection pool for Node.js, Bun, and Next.js servers.
 */
export class HpqlPool {
  private readonly config: HpqlConfig;
  private readonly maxConnections: number;
  private idle: HpqlClient[] = [];
  private activeCount = 0;
  private closed = false;
  private waiters: Array<{
    resolve: (c: HpqlClient) => void;
    reject: (e: Error) => void;
  }> = [];

  constructor(config: HpqlPoolConfig) {
    this.config = config;
    this.maxConnections = Math.max(1, config.maxConnections ?? 10);
  }

  private spawnForWaiter(): void {
    if (this.closed) return;
    while (this.waiters.length > 0 && this.activeCount < this.maxConnections) {
      const waiter = this.waiters.shift();
      if (!waiter) break;
      this.activeCount++;
      void HpqlClient.connect(this.config).then(
        (client) => {
          if (this.closed) {
            this.activeCount = Math.max(0, this.activeCount - 1);
            void client.close();
            waiter.reject(new HpqlError(503, "HPQL pool closed"));
            return;
          }
          waiter.resolve(client);
        },
        (err: unknown) => {
          this.activeCount = Math.max(0, this.activeCount - 1);
          waiter.reject(err instanceof Error ? err : new Error(String(err)));
          this.spawnForWaiter();
        },
      );
    }
  }

  private async acquire(signal?: AbortSignal): Promise<HpqlClient> {
    signal?.throwIfAborted();
    if (this.closed) {
      throw new HpqlError(503, "HPQL pool is closed");
    }
    while (this.idle.length > 0) {
      const existing = this.idle.pop()!;
      if (existing.isBroken()) {
        this.activeCount = Math.max(0, this.activeCount - 1);
        void existing.close();
        continue;
      }
      return existing;
    }

    if (this.activeCount < this.maxConnections) {
      this.activeCount++;
      try {
        const client = await HpqlClient.connect(this.config);
        if (this.closed) {
          this.activeCount = Math.max(0, this.activeCount - 1);
          void client.close();
          throw new HpqlError(503, "HPQL pool closed");
        }
        return client;
      } catch (err) {
        this.activeCount = Math.max(0, this.activeCount - 1);
        this.spawnForWaiter();
        throw err;
      }
    }

    return new Promise((resolve, reject) => {
      const cancel = () => {
        const pos = this.waiters.indexOf(waiter);
        if (pos >= 0) this.waiters.splice(pos, 1);
        if (pos >= 0) reject(signal?.reason);
      };
      const cleanup = () => signal?.removeEventListener("abort", cancel);
      const waiter = {
        resolve: (client: HpqlClient) => { cleanup(); resolve(client); },
        reject: (err: Error) => { cleanup(); reject(err); },
      };
      this.waiters.push(waiter);
      signal?.addEventListener("abort", cancel, { once: true });
    });
  }

  private release(client: HpqlClient, broken = false): void {
    if (this.closed || broken || client.isBroken()) {
      this.activeCount = Math.max(0, this.activeCount - 1);
      void client.close();
      this.spawnForWaiter();
      return;
    }
    const next = this.waiters.shift();
    if (next) {
      next.resolve(client);
    } else {
      this.idle.push(client);
    }
  }

  async query<T = Record<string, unknown>>(
    statement: string,
    params: Record<string, unknown> = {},
  ): Promise<HpqlResult<T>> {
    const client = await this.acquire();
    try {
      const res = await client.query<T>(statement, params);
      this.release(client, false);
      return res;
    } catch (err) {
      const isProtocolErr = !(err instanceof HpqlError) || client.isBroken();
      this.release(client, isProtocolErr);
      throw err;
    }
  }

  async queryRows<T = Record<string, unknown>>(
    statement: string,
    params: Record<string, unknown> = {},
  ): Promise<T[]> {
    const res = await this.query<T>(statement, params);
    if (res.kind !== "rows") {
      throw new HpqlError(500, `Expected rows result, got ${res.kind}`);
    }
    return res.rows;
  }

  async health(metrics = false): Promise<HpqlHealthStatus> {
    const client = await this.acquire();
    try {
      const res = await client.health(metrics);
      this.release(client, false);
      return res;
    } catch (err) {
      const isProtocolErr = !(err instanceof HpqlError) || client.isBroken();
      this.release(client, isProtocolErr);
      throw err;
    }
  }

  async bulkInsert(
    table: string,
    rows: ReadonlyArray<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<number> {
    const client = await this.acquire(signal);
    try {
      const affected = await client.bulkInsert(table, rows, signal);
      this.release(client, false);
      return affected;
    } catch (err) {
      const isProtocolErr = !(err instanceof HpqlError) || client.isBroken();
      this.release(client, isProtocolErr);
      throw err;
    }
  }

  async changes(
    table: string,
    request: { since?: string; through?: string; limit?: number } = {},
  ): Promise<ChangePage> {
    const client = await this.acquire();
    try {
      const page = await client.changes(table, request);
      this.release(client, false);
      return page;
    } catch (err) {
      const isProtocolErr = !(err instanceof HpqlError) || client.isBroken();
      this.release(client, isProtocolErr);
      throw err;
    }
  }

  async search(table: string, request: SearchRequest, options: SearchOptions = {}): Promise<SearchResult> {
    const start = options.onMetrics ? performance.now() : 0;
    const client = await this.acquire(options.signal);
    try {
      if (!options.onMetrics) return await client.search(table, request, options);
      const wait = performance.now() - start;
      return await client.search(table, request, { ...options, onMetrics: m => {
        options.onMetrics?.({ ...m, queueMs: m.queueMs + wait, elapsedMs: m.elapsedMs + wait });
      }});
    } finally {
      this.release(client);
    }
  }

  async estimateSearch(table: string, request: SearchRequest, options: SearchOptions = {}):
      Promise<SearchEstimate & {boundary: string}> {
    const client = await this.acquire(options.signal);
    try {
      return await client.estimateSearch(table, request, options);
    } finally {
      this.release(client);
    }
  }

  /** Reserve one connection and always discard a failed transaction. */
  async transaction<T>(fn: (client: HpqlClient) => Promise<T>, signal?: AbortSignal): Promise<T> {
    const client = await this.acquire(signal);
    let broken = false;
    try {
      await client.query("BEGIN;", {}, signal);
      const value = await fn(client);
      signal?.throwIfAborted();
      await client.query("COMMIT;");
      return value;
    } catch (err) {
      try { await client.query("ROLLBACK;"); } catch { broken = true; }
      throw err;
    } finally {
      this.release(client, broken);
    }
  }

  /** A shared snapshot across size-limited requests. One outstanding page at a time. */
  async searchBatches(table: string, request: SearchRequest, options: SearchOptions = {}): Promise<SearchResult[]> {
    return this.transaction(async client => {
      const results: SearchResult[] = [];
      let pageSize = 128;
      let boundary: string | undefined;
      if (request.inputs.length > 1) {
        try {
          const estimate = await client.estimateSearch(table, request, options);
          pageSize = Math.max(1, estimate.suggested_inputs);
          boundary = estimate.boundary;
        } catch (error) {
          // Older SEARCH servers reject the new field. Estimates are advisory.
          if (!(error instanceof HpqlError) || error.code !== 400) throw error;
        }
      }
      const page = async (part: SearchRequest): Promise<void> => {
        try {
          const result = await client.search(table, part, options);
          boundary ??= result.boundary;
          if (boundary !== result.boundary) throw new Error("Search snapshot changed");
          results.push(result);
        } catch (error) {
          if (!(error instanceof HpqlError) || !["work", "memory", "frame"].includes(error.limitKind ?? "") ||
              part.inputs.length < 2) throw error;
          const mid = Math.floor(part.inputs.length / 2);
          await page({ ...part, inputs: part.inputs.slice(0, mid) });
          await page({ ...part, inputs: part.inputs.slice(mid) });
        }
      };
      const packed = () => client.supportsPackedSearch && options.packed !== false;
      for (const part of chunks(request, packed, pageSize)) await page(part);
      return results;
    }, options.signal);
  }

  async close(): Promise<void> {
    this.closed = true;
    const err = new HpqlError(503, "HPQL pool closed");
    while (this.waiters.length > 0) {
      this.waiters.shift()?.reject(err);
    }
    const toClose = this.idle.splice(0, this.idle.length);
    await Promise.all(toClose.map((c) => c.close()));
    this.activeCount = 0;
  }
}

function openSocket(
  config: HpqlConfig,
  timeoutMs: number,
): Promise<net.Socket | tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let sock: net.Socket | tls.TLSSocket;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(new Error(`HPQL connect timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const done = (err?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        sock.destroy();
        reject(err);
      } else {
        resolve(sock);
      }
    };

    if (config.socketPath) {
      sock = net.createConnection({ path: config.socketPath }, () => done());
      sock.once("error", done);
      return;
    }

    const host = config.host ?? "127.0.0.1";
    const port = config.port ?? 7432;

    if (config.insecure) {
      sock = net.createConnection({ host, port }, () => {
        sock.setNoDelay(true);
        done();
      });
      sock.once("error", done);
      return;
    }

    const tlsOpts: tls.ConnectionOptions = {
      host,
      port,
      minVersion: "TLSv1.3",
      servername: host,
    };
    if (config.caCertPath) {
      tlsOpts.ca = fs.readFileSync(config.caCertPath);
    }
    sock = tls.connect(tlsOpts, () => {
      sock.setNoDelay(true);
      done();
    });
    sock.once("error", done);
  });
}

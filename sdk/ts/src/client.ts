import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";

import {
  HANDSHAKE_PREAMBLE,
  Opcode,
  type WireFrame,
  decodeValue,
  encodeFrame,
  encodeJsonFrame,
  encodeParam,
  tryDecodeFrame,
} from "./protocol.js";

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
}

export interface HpqlRowsResult<T = Record<string, unknown>> {
  kind: "rows";
  columns: string[];
  rows: T[];
  nextCursor: string | null;
  affected: number;
  lastInsertId: number | null;
}

export interface HpqlMessageResult {
  kind: "message" | "explain";
  text: string;
}

export type HpqlResult<T = Record<string, unknown>> =
  | HpqlRowsResult<T>
  | HpqlMessageResult;

export class HpqlError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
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
  private nextStreamId = 1;
  readonly serverVersion: string;
  readonly sessionId: number;
  readonly database: string;

  private constructor(
    socket: net.Socket | tls.TLSSocket,
    serverVersion: string,
    sessionId: number,
    database: string,
  ) {
    this.socket = socket;
    this.serverVersion = serverVersion;
    this.sessionId = sessionId;
    this.database = database;
  }

  static async connect(config: HpqlConfig): Promise<HpqlClient> {
    const socket = await openSocket(config);
    const client = new HpqlClient(socket, "", 0, config.database ?? "default");
    client.attachListeners();

    await client.writeRaw(HANDSHAKE_PREAMBLE);
    const authFrame = encodeJsonFrame(0, Opcode.AuthRequest, {
      username: config.username,
      password: config.password,
      database: config.database ?? null,
    });
    await client.writeRaw(authFrame);

    const reply = await client.nextFrame();
    if (reply.opcode === Opcode.Error) {
      const err = JSON.parse(reply.payload.toString("utf8")) as {
        code: number;
        message: string;
      };
      socket.destroy();
      throw new HpqlError(err.code, err.message);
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
  }

  private attachListeners(): void {
    this.socket.on("data", (chunk: Buffer) => {
      this.rxBuf = Buffer.concat([this.rxBuf, chunk]);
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
    });

    const onClose = (err?: Error) => {
      this.closedError = err ?? new Error("Connection closed");
      while (this.waiters.length > 0) {
        this.waiters.shift()?.reject(this.closedError);
      }
    };
    this.socket.on("error", onClose);
    this.socket.on("close", () => onClose());
  }

  private writeRaw(buf: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      this.socket.write(buf, (err) => (err ? reject(err) : resolve()));
    });
  }

  private nextFrame(): Promise<WireFrame> {
    const queued = this.pendingFrames.shift();
    if (queued) return Promise.resolve(queued);
    if (this.closedError) return Promise.reject(this.closedError);
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  async ping(): Promise<void> {
    const nonce = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
    await this.writeRaw(encodeFrame(0, Opcode.Ping, nonce));
    const reply = await this.nextFrame();
    if (reply.opcode !== Opcode.Pong || !reply.payload.equals(nonce)) {
      throw new HpqlError(500, "Invalid Pong response");
    }
  }

  async query<T = Record<string, unknown>>(
    statement: string,
    params: Record<string, unknown> = {},
  ): Promise<HpqlResult<T>> {
    const streamId = this.nextStreamId++;
    const encodedParams: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(params)) {
      encodedParams[k] = encodeParam(v);
    }

    const frame = encodeJsonFrame(streamId, Opcode.Query, {
      tx_id: 0,
      statement,
      params: encodedParams,
    });
    await this.writeRaw(frame);

    const reply = await this.nextFrame();
    if (reply.opcode === Opcode.Error) {
      const err = JSON.parse(reply.payload.toString("utf8")) as {
        code: number;
        message: string;
      };
      throw new HpqlError(err.code, err.message);
    }
    if (reply.opcode !== Opcode.ResultSet) {
      throw new HpqlError(500, `Unexpected response opcode: ${reply.opcode}`);
    }

    const body = JSON.parse(reply.payload.toString("utf8")) as Record<
      string,
      unknown
    >;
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
        last_insert_id?: number | null;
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

  async explain(statement: string): Promise<string> {
    const res = await this.query(`EXPLAIN ${statement}`);
    if (res.kind !== "explain") {
      throw new HpqlError(500, "Expected explain plan");
    }
    return res.text;
  }

  async close(): Promise<void> {
    try {
      await this.writeRaw(encodeFrame(0, Opcode.Close, Buffer.alloc(0)));
    } catch {
      // Ignore write errors on already-closed sockets.
    }
    this.socket.end();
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
  private waiters: Array<(c: HpqlClient) => void> = [];

  constructor(config: HpqlPoolConfig) {
    this.config = config;
    this.maxConnections = Math.max(1, config.maxConnections ?? 10);
  }

  private async acquire(): Promise<HpqlClient> {
    const existing = this.idle.pop();
    if (existing) return existing;

    if (this.activeCount < this.maxConnections) {
      this.activeCount++;
      try {
        return await HpqlClient.connect(this.config);
      } catch (err) {
        this.activeCount--;
        throw err;
      }
    }

    return new Promise((resolve) => {
      this.waiters.push(resolve);
    });
  }

  private release(client: HpqlClient, broken = false): void {
    if (broken) {
      this.activeCount--;
      void client.close();
      return;
    }
    const next = this.waiters.shift();
    if (next) {
      next(client);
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
      const isProtocolErr = !(err instanceof HpqlError);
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

  async close(): Promise<void> {
    const toClose = this.idle.splice(0, this.idle.length);
    await Promise.all(toClose.map((c) => c.close()));
    this.activeCount = 0;
  }
}

function openSocket(config: HpqlConfig): Promise<net.Socket | tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    if (config.socketPath) {
      const sock = net.createConnection({ path: config.socketPath }, () =>
        resolve(sock),
      );
      sock.once("error", reject);
      return;
    }

    const host = config.host ?? "127.0.0.1";
    const port = config.port ?? 7432;

    if (config.insecure) {
      const sock = net.createConnection({ host, port }, () => {
        sock.setNoDelay(true);
        resolve(sock);
      });
      sock.once("error", reject);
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
    const sock = tls.connect(tlsOpts, () => {
      sock.setNoDelay(true);
      resolve(sock);
    });
    sock.once("error", reject);
  });
}

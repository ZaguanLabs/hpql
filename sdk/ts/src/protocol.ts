// HPQL/1 binary wire protocol framing and value encoding (zero dependencies).

export const HANDSHAKE_PREAMBLE = Buffer.from([
  0x48, 0x50, 0x51, 0x4c, // "HPQL"
  0x00, 0x01,             // version 1 (u16 BE)
  0x00, 0x00,             // reserved
]);

export const FRAME_HEADER_LEN = 10;
export const MAX_PAYLOAD_LEN = 16 * 1024 * 1024;

const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;

export const Opcode = {
  AuthRequest: 0x01,
  AuthOk: 0x02,
  Ping: 0x03,
  Pong: 0x04,
  Close: 0x05,
  Health: 0x07,
  HealthStatus: 0x08,
  Query: 0x13,
  ResultSet: 0x14,
  BulkInsert: 0x16,
  TxBegin: 0x20,
  TxStarted: 0x21,
  TxCommit: 0x22,
  TxRollback: 0x23,
  TxOk: 0x24,
  Error: 0xff,
} as const;

export type OpcodeValue = (typeof Opcode)[keyof typeof Opcode];

export interface WireFrame {
  streamId: number;
  opcode: number;
  flags: number;
  payload: Buffer;
}

export function encodeFrame(
  streamId: number,
  opcode: number,
  payload: Buffer,
  flags = 0,
): Buffer {
  if (payload.length > MAX_PAYLOAD_LEN) {
    throw new Error(
      `HPQL frame payload ${payload.length} exceeds limit ${MAX_PAYLOAD_LEN}`,
    );
  }
  const buf = Buffer.allocUnsafe(FRAME_HEADER_LEN + payload.length);
  buf.writeUInt32LE(payload.length, 0);
  buf.writeUInt32LE(streamId >>> 0, 4);
  buf.writeUInt8(opcode, 8);
  buf.writeUInt8(flags, 9);
  payload.copy(buf, FRAME_HEADER_LEN);
  return buf;
}

export function stringifyWithBigInt(value: unknown): string {
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => stringifyWithBigInt(item)).join(",") + "]";
  }
  const entries: string[] = [];
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v === undefined) continue;
    entries.push(`${JSON.stringify(k)}:${stringifyWithBigInt(v)}`);
  }
  return "{" + entries.join(",") + "}";
}

export function encodeJsonFrame(
  streamId: number,
  opcode: number,
  data: unknown,
): Buffer {
  return encodeFrame(
    streamId,
    opcode,
    Buffer.from(stringifyWithBigInt(data), "utf8"),
  );
}

export function parseJsonPreserveBigInt(raw: string): unknown {
  return JSON.parse(
    raw,
    (_key: string, value: unknown, context?: { source?: string }) => {
      if (
        typeof value === "number" &&
        context?.source &&
        !Number.isSafeInteger(value) &&
        /^-?\d+$/.test(context.source)
      ) {
        return BigInt(context.source);
      }
      return value;
    },
  );
}

export function tryDecodeFrame(
  buffer: Buffer,
): { frame: WireFrame; remaining: Buffer } | null {
  if (buffer.length < FRAME_HEADER_LEN) {
    return null;
  }
  const payloadLen = buffer.readUInt32LE(0);
  if (payloadLen > MAX_PAYLOAD_LEN) {
    throw new Error(
      `HPQL frame payload ${payloadLen} exceeds limit ${MAX_PAYLOAD_LEN}`,
    );
  }
  const totalLen = FRAME_HEADER_LEN + payloadLen;
  if (buffer.length < totalLen) {
    return null;
  }
  const streamId = buffer.readUInt32LE(4);
  const opcode = buffer.readUInt8(8);
  const flags = buffer.readUInt8(9);
  const payload = Buffer.from(buffer.subarray(FRAME_HEADER_LEN, totalLen));
  const remaining = Buffer.from(buffer.subarray(totalLen));
  return { frame: { streamId, opcode, flags, payload }, remaining };
}

function formatDecimalDigits(mantissa: string, scale: number): string {
  const trimmed = mantissa.trim();
  if (scale <= 0) return trimmed;
  const neg = trimmed.startsWith("-");
  const digits = trimmed.replace(/^[-+]/, "");
  const sign = neg ? "-" : "";
  if (digits.length <= scale) {
    return `${sign}0.${"0".repeat(scale - digits.length)}${digits}`;
  }
  const split = digits.length - scale;
  return `${sign}${digits.slice(0, split)}.${digits.slice(split)}`;
}

/**
 * Encodes a JS parameter value into HPQL's tagged wire Value format.
 */
export function encodeParam(val: unknown): unknown {
  if (val === null || val === undefined) return "Null";
  if (typeof val === "boolean") return { Bool: val };
  if (typeof val === "bigint") {
    if (val < I64_MIN || val > I64_MAX) {
      return { Str: val.toString() };
    }
    return { I64: val };
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new RangeError(`Non-finite numeric parameter is not supported: ${val}`);
    }
    return Number.isSafeInteger(val) ? { I64: val } : { F64: val };
  }
  if (typeof val === "string") return { Str: val };
  if (val instanceof Float32Array) {
    if (!val.length || !val.every(Number.isFinite)) throw new RangeError("Invalid Float32Array");
    return { VecF32: Array.from(val) };
  }
  if (val instanceof Uint8Array) return { Bytes: Array.from(val) };
  if (
    Array.isArray(val) &&
    val.length > 0 &&
    val.every((x) => typeof x === "number" && Number.isFinite(x))
  ) {
    return { VecF32: val };
  }
  return { Json: stringifyWithBigInt(val) };
}

/**
 * Unwraps HPQL's tagged wire Value into native JS values (recursively handling NestedRows).
 */
export function decodeValue(raw: unknown): unknown {
  if (raw === "Null" || raw === null || raw === undefined) return null;
  if (typeof raw !== "object") return raw;
  const obj = raw as Record<string, unknown>;
  if ("Bool" in obj) return obj.Bool;
  if ("I32" in obj) return obj.I32;
  if ("I64" in obj) return obj.I64;
  if ("F64" in obj) return obj.F64;
  if ("Str" in obj) return obj.Str;
  if ("Uuid" in obj) return obj.Uuid;
  if ("Timestamp" in obj) return obj.Timestamp;
  if ("Date" in obj) return obj.Date;
  if ("Decimal" in obj && typeof obj.Decimal === "object" && obj.Decimal !== null) {
    const d = obj.Decimal as { mantissa?: number | bigint | string; scale?: number };
    if (d.mantissa !== undefined && typeof d.scale === "number") {
      return formatDecimalDigits(String(d.mantissa), d.scale);
    }
  }
  if ("Bytes" in obj && Array.isArray(obj.Bytes)) {
    return new Uint8Array(obj.Bytes as number[]);
  }
  if ("Json" in obj && typeof obj.Json === "string") {
    try {
      return parseJsonPreserveBigInt(obj.Json);
    } catch {
      return obj.Json;
    }
  }
  if ("VecF32" in obj) return obj.VecF32;
  if ("NestedRows" in obj && Array.isArray(obj.NestedRows)) {
    return (obj.NestedRows as Array<{ values: unknown[] }>).map((r) =>
      r.values.map(decodeValue),
    );
  }
  return raw;
}

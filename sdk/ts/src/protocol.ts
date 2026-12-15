// HPQL/1 binary wire protocol framing and value encoding (zero dependencies).

export const HANDSHAKE_PREAMBLE = Buffer.from([
  0x48, 0x50, 0x51, 0x4c, // "HPQL"
  0x00, 0x01,             // version 1 (u16 BE)
  0x00, 0x00,             // reserved
]);

export const FRAME_HEADER_LEN = 10;

export const Opcode = {
  AuthRequest: 0x01,
  AuthOk: 0x02,
  Ping: 0x03,
  Pong: 0x04,
  Close: 0x05,
  Query: 0x13,
  ResultSet: 0x14,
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
  const buf = Buffer.allocUnsafe(FRAME_HEADER_LEN + payload.length);
  buf.writeUInt32LE(payload.length, 0);
  buf.writeUInt32LE(streamId, 4);
  buf.writeUInt8(opcode, 8);
  buf.writeUInt8(flags, 9);
  payload.copy(buf, FRAME_HEADER_LEN);
  return buf;
}

export function encodeJsonFrame(
  streamId: number,
  opcode: number,
  data: unknown,
): Buffer {
  return encodeFrame(streamId, opcode, Buffer.from(JSON.stringify(data), "utf8"));
}

export function tryDecodeFrame(
  buffer: Buffer,
): { frame: WireFrame; remaining: Buffer } | null {
  if (buffer.length < FRAME_HEADER_LEN) {
    return null;
  }
  const payloadLen = buffer.readUInt32LE(0);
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

/**
 * Encodes a JS parameter value into HPQL's tagged wire Value format.
 */
export function encodeParam(val: unknown): unknown {
  if (val === null || val === undefined) return "Null";
  if (typeof val === "boolean") return { Bool: val };
  if (typeof val === "bigint") return { I64: Number(val) };
  if (typeof val === "number") {
    return Number.isInteger(val) ? { I64: val } : { F64: val };
  }
  if (typeof val === "string") return { Str: val };
  if (val instanceof Uint8Array) return { Bytes: Array.from(val) };
  if (Array.isArray(val) && val.every((x) => typeof x === "number")) {
    return { VecF32: val };
  }
  return { Json: JSON.stringify(val) };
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
  if ("Bytes" in obj && Array.isArray(obj.Bytes)) {
    return new Uint8Array(obj.Bytes as number[]);
  }
  if ("Json" in obj && typeof obj.Json === "string") {
    try {
      return JSON.parse(obj.Json);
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

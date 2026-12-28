import assert from "node:assert/strict";
import net from "node:net";
import {
  FRAME_HEADER_LEN,
  MAX_PAYLOAD_LEN,
  Opcode,
  decodeValue,
  encodeFrame,
  encodeJsonFrame,
  encodeParam,
  parseJsonPreserveBigInt,
  tryDecodeFrame,
} from "../src/protocol.js";
import { HpqlError, HpqlPool } from "../src/client.js";
import { getHpqlPool, resetHpqlPool } from "../src/next.js";

assert.equal(new HpqlError(413, "query work limit exceeded").limitKind, "work");
assert.equal(new HpqlError(413, "shared query memory limit exceeded").limitKind, "memory");
assert.equal(new HpqlError(413, "quota", "work").limitKind, "work");
assert.equal(new HpqlError(413, "background search busy").limitKind, "other");
assert.equal(new HpqlError(400, "query work limit exceeded").limitKind, undefined);

// 1. Oversized frame header (4 GiB) rejected immediately before buffering/OOM.
{
  const hdr = Buffer.alloc(FRAME_HEADER_LEN);
  hdr.writeUInt32LE(0xffffffff, 0);
  hdr.writeUInt32LE(1, 4);
  hdr.writeUInt8(Opcode.ResultSet, 8);
  assert.throws(() => tryDecodeFrame(hdr), /exceeds limit/);
}

// 2. Empty array encodes as JSON, non-empty finite numeric array as VecF32.
assert.deepEqual(encodeParam([]), { Json: "[]" });
assert.deepEqual(encodeParam([1.5, 2.5]), { VecF32: [1.5, 2.5] });
assert.deepEqual(encodeParam(new Float32Array([1.5, 2.5])), { VecF32: [1.5, 2.5] });
assert.throws(() => encodeParam(new Float32Array([NaN])), /Float32Array/);

// 3. Exact BigInt (> 2^53) and Decimal preserve full precision.
{
  const big = 9007199254740993n;
  const frame = encodeJsonFrame(1, Opcode.Query, { val: encodeParam(big) });
  const decoded = tryDecodeFrame(frame);
  assert.ok(decoded);
  const jsonText = decoded.frame.payload.toString("utf8");
  assert.ok(jsonText.includes("9007199254740993"), jsonText);
  const parsed = parseJsonPreserveBigInt(jsonText) as { val: unknown };
  assert.equal(decodeValue(parsed.val), big);

  const decRaw = parseJsonPreserveBigInt(
    '{"Decimal":{"mantissa":-123456789012345678901234,"scale":6}}',
  );
  assert.equal(decodeValue(decRaw), "-123456789012345678.901234");
}

// 4. Next.js pool registry separates distinct configs and reuses identical ones.
{
  const a1 = getHpqlPool({ host: "127.0.0.1", username: "u1", password: "p1", database: "db1" });
  const a2 = getHpqlPool({ host: "127.0.0.1", username: "u1", password: "p1", database: "db1" });
  const b1 = getHpqlPool({ host: "127.0.0.1", username: "u1", password: "p1", database: "db2" });
  assert.equal(a1, a2);
  assert.notEqual(a1, b1);
  await resetHpqlPool();
}

// 5. HpqlPool wakes waiting acquirer when active connection breaks (no deadlock).
{
  let connCount = 0;
  const controller = new AbortController();
  const server = net.createServer((sock) => {
    const id = ++connCount;
    let buf: Buffer = Buffer.alloc(0);
    let handshakeDone = false;
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, Buffer.from(chunk)]);
      if (!handshakeDone) {
        if (buf.length < 8) return;
        buf = buf.subarray(8);
        handshakeDone = true;
      }
      while (true) {
        const res = tryDecodeFrame(buf);
        if (!res) break;
        buf = res.remaining;
        if (res.frame.opcode === Opcode.AuthRequest) {
          sock.write(
            encodeJsonFrame(0, Opcode.AuthOk, {
              server_version: "test",
              session_id: id,
              database: "default",
            }),
          );
        } else if (res.frame.opcode === Opcode.Health) {
          const wantMetrics = res.frame.payload.length === 1 && res.frame.payload[0] === 1;
          sock.write(
            encodeJsonFrame(0, Opcode.HealthStatus, {
              ready: true,
              version: "test",
              ...(wantMetrics ? { metrics: { uptime_secs: 42 } } : {}),
            }),
          );
        } else if (res.frame.opcode === Opcode.BulkInsert) {
          const req = JSON.parse(res.frame.payload.toString("utf8")) as {
            table: string;
            rows: unknown[];
          };
          sock.write(
            encodeJsonFrame(res.frame.streamId, Opcode.ResultSet, {
              Rows: { columns: [], rows: [], next_cursor: null, affected: req.rows.length },
            }),
          );
        } else if (res.frame.opcode === Opcode.Query) {
          if (res.frame.payload.includes("SEARCH")) {
            controller.abort();
            continue;
          }
          if (id === 1) {
            // Abruptly destroy first connection mid-query to trigger broken release.
            sock.destroy();
            return;
          }
          sock.write(
            encodeJsonFrame(res.frame.streamId, Opcode.ResultSet, {
              Message: "RECOVERED",
            }),
          );
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  const pool = new HpqlPool({
    host: "127.0.0.1",
    port: addr.port,
    insecure: true,
    username: "u",
    password: "p",
    maxConnections: 1,
    timeoutMs: 2000,
  });

  const p1 = pool.query("SELECT 1;").catch((err) => err);
  const p2 = pool.query("SELECT 2;");
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.ok(r1 instanceof Error);
  assert.deepEqual(r2, { kind: "message", text: "RECOVERED" });
  assert.equal(connCount, 2);
  // Abort an in-flight query while another borrower waits for this slot.
  const interrupted = pool.search("docs", { inputs: [{id:"p", vector:[1]}], limit: 1 }, { signal: controller.signal });
  const queued = pool.query("SELECT 3;");
  await assert.rejects(interrupted, /cancelled/);
  assert.deepEqual(await queued, { kind: "message", text: "RECOVERED" });
  assert.equal(connCount, 3);

  const health = await pool.health(true);
  assert.equal(health.ready, true);
  assert.equal(health.version, "test");
  assert.equal(health.metrics?.uptime_secs, 42);
  const inserted = await pool.bulkInsert("users", [
    { id: 1, name: "Alice" },
    { id: 2, name: "Bob" },
  ]);
  assert.equal(inserted, 2);

  await pool.transaction(async (tx) => {
    await tx.withSavepoint("sp1", async () => {
      await tx.query("PUT users { id: 3, name: 'Carol' };");
    });
    await assert.rejects(
      tx.withSavepoint("sp2", async () => {
        throw new Error("rollback_sp2");
      }),
      /rollback_sp2/,
    );
    await assert.rejects(tx.savepoint("bad;name"), /Invalid table name/);
  });

  await pool.close();
  server.close();
}

assert.equal(MAX_PAYLOAD_LEN, 16 * 1024 * 1024);
assert.throws(
  () => encodeFrame(1, Opcode.Query, Buffer.alloc(MAX_PAYLOAD_LEN + 1)),
  /exceeds limit/,
);
console.log("TypeScript SDK unit hardening tests PASSED!");

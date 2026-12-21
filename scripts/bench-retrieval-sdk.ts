// Run via scripts/bench-retrieval.py --sdk on an isolated synthetic database.
import { strict as assert } from "node:assert";
import { HpqlPool, type SearchMetrics } from "../sdk/ts/src/index.js";

const pool = new HpqlPool({
  socketPath: process.env.HPQL_SOCKET!,
  database: "fixture",
  username: process.env.HPQL_USER!,
  password: process.env.HPQL_PASSWORD!,
  maxConnections: 1,
});
const count = Number(process.argv[2]);
const request = {
  column: "v",
  limit: 5,
  inputs: Array.from({ length: 32 }, (_, i) => ({
    id: String(i),
    vector: Float32Array.from({ length: 384 }, (_, j) => Math.sin(i + j)),
  })),
};
const median = (data: number[]) =>
  Number(data.sort((a, b) => a - b)[Math.floor(data.length / 2)]!.toFixed(4));
try {
  const oracle = (await pool.search("passages", request)).results;
  const report = [];
  for (const packed of [false, true]) {
    const samples: SearchMetrics[] = [];
    for (let i = 0; i < count + 5; i++) {
      const result = await pool.search("passages", request, {
        packed,
        onMetrics: (m) => { if (i >= 5) samples.push(m); },
      });
      assert.deepEqual(result.results, oracle);
    }
    assert(samples.every(m => m.packed === packed));
    report.push({
      packed, count,
      request_bytes: median(samples.map(m => m.requestBytes)),
      response_bytes: median(samples.map(m => m.responseBytes)),
      encode_ms: median(samples.map(m => m.encodeMs)),
      queue_ms: median(samples.map(m => m.queueMs)),
      engine_ms: median(samples.map(m => m.engineMs)),
      elapsed_ms: median(samples.map(m => m.elapsedMs)),
    });
  }
  console.log(JSON.stringify(report));
} finally {
  await pool.close();
}

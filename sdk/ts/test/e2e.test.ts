import assert from "node:assert/strict";
import { HpqlClient, HpqlError, getHpqlPool, resetHpqlPool } from "../src/index.js";

const socketPath = process.env.HPQL_TEST_SOCKET;
if (!socketPath) {
  throw new Error("HPQL_TEST_SOCKET env var must be set");
}

const config = {
  socketPath,
  username: "root",
  password: process.env.HPQL_TEST_PASSWORD ?? "ts-test-password",
};

const client = await HpqlClient.connect(config);
await client.ping();
const health = await client.health(true);
assert.equal(health.ready, true);
assert.ok(health.metrics && health.metrics.max_connections > 0);
await client.query("CREATE DATABASE giggin;");
await client.query("USE giggin;");

await client.query(`
  TABLE users {
    id i64 PRIMARY KEY,
    email str UNIQUE,
    name str
  };
`);
await client.query(`
  TABLE orders {
    id i64 PRIMARY KEY,
    user_id i64 REFERENCES users(id) ON DELETE CASCADE,
    status str,
    total_cents i64,
    INDEX idx_user (user_id)
  };
`);
await client.query(`
  TABLE products {
    id i64 PRIMARY KEY,
    name str,
    embedding vec<f32, 3>,
    VECTOR INDEX idx_emb (embedding) USING HNSW METRIC cosine
  };
`);

await client.query(
  "PUT users { id: 1, email: $email, name: $name };",
  { email: "stig@giggin.es", name: "Stig" },
);
await client.query(
  "PUT orders { id: 10, user_id: 1, status: 'paid', total_cents: 4500 };",
);
await client.query(
  "PUT products { id: 1, name: 'Acoustic Guitar', embedding: [1.0, 0.0, 0.0] };",
);
await client.query(
  "PUT products { id: 2, name: 'Drum Kit', embedding: [0.0, 1.0, 0.0] };",
);
const bulkAdded = await client.bulkInsert("users", [
  { id: 2, email: "bulk1@giggin.es", name: "Bulk One" },
  { id: 3, email: "bulk2@giggin.es", name: "Bulk Two" },
]);
assert.equal(bulkAdded, 2);

// 1. Parameterized nested FK query
const users = await client.queryRows<{
  id: number;
  name: string;
  orders: unknown[][];
}>(
  "GET users WHERE email = $email SELECT id, name, orders(WHERE status = 'paid') { id, total_cents };",
  { email: "stig@giggin.es" },
);
assert.equal(users.length, 1);
assert.equal(users[0]?.name, "Stig");
assert.equal(users[0]?.orders.length, 1);
assert.deepEqual(users[0]?.orders[0], [10, 4500]);

// 2. Native Vector DB search from TypeScript
const hits = await client.queryRows<{ id: number; name: string; _distance: number }>(
  "GET products NEAR(embedding, $vec, LIMIT 1) SELECT id, name, _distance;",
  { vec: [0.98, 0.02, 0.0] },
);
assert.equal(hits.length, 1);
assert.equal(hits[0]?.name, "Acoustic Guitar");

const query = {
  column: "embedding", limit: 2, group_by: "name",
  inputs: [{id:"left",vector: new Float32Array([1,0,0])}, {id:"right",vector: new Float32Array([0,1,0])}],
};
const first = await client.search("products", query);
const packed = await client.search("products", query);
assert.deepEqual(first.results, packed.results);
assert.deepEqual(first.results.map(r => r.hits[0]?.id), [1,2]);
await client.close();

// 3. Next.js HMR-safe singleton pool with 50 concurrent queries
const pool1 = getHpqlPool({ ...config, database: "giggin", maxConnections: 8 });
const pool2 = getHpqlPool({ ...config, database: "giggin", maxConnections: 8 });
assert.equal(pool1, pool2);

const batch = await Promise.all(
  Array.from({ length: 50 }, () =>
    pool1.queryRows<{ id: number; name: string }>(
      "GET users WHERE email = $email SELECT id, name;",
      { email: "stig@giggin.es" },
    ),
  ),
);
assert.equal(batch.length, 50);
assert.equal(batch[49]?.[0]?.name, "Stig");

const pages = await pool1.searchBatches("products", {
  ...query, inputs: Array.from({length: 129}, (_, i) => ({id:String(i),vector:[1,0,0]}))
});
assert.equal(pages.length, 2);
assert.equal(pages[0]?.boundary, pages[1]?.boundary);
const solo = getHpqlPool({...config,database:"giggin",maxConnections:1});
const abort = new AbortController();
await assert.rejects(solo.transaction(async tx => {
  await tx.query("DELETE products WHERE id=1;");
  abort.abort();
  await tx.search("products", query, {signal:abort.signal});
}));
assert.equal((await solo.search("products",query)).results[0]?.hits[0]?.id, 1);
// A single request exceeds the default comparison allowance. Use the
// estimate to avoid sending it during pagination.
await solo.query("TABLE wide {id i64 PRIMARY KEY, v vec<f32,128>, VECTOR INDEX idx(v) USING HNSW METRIC cosine};");
const coords = new Float32Array(128).fill(1);
for (let offset = 0; offset < 640; offset += 64) {
  const block = Array.from({ length: 64 }, (_, i) => "{id:" + (offset+i) + ",v:$v}").join(",");
  await solo.query("PUT wide " + block + ";", {v: coords});
}
const oversized = {
  column: "v", limit: 1, inputs: Array.from({length: 128}, (_, i) => ({id:String(i),vector:coords})),
};
const estimate = await solo.estimateSearch("wide", oversized);
assert.equal(estimate.exact_scope, true);
assert.equal(estimate.rows, 640);
assert.equal(estimate.work_per_input, 640 * 128);
assert.equal(estimate.work_limit, 10_000_000);
assert(estimate.suggested_inputs >= 64 && estimate.suggested_inputs < 128);
await assert.rejects(solo.search("wide", oversized),
  error => error instanceof HpqlError && error.limitKind === "work");
const wide = await solo.searchBatches("wide", oversized);
assert.equal(wide[0]?.results.length, estimate.suggested_inputs);
assert.equal(wide.length, 2);
assert.equal(wide[0]?.boundary, wide[1]?.boundary);
assert.equal(wide.flatMap(p => p.results).length, 128);
assert(wide.every(p => p.results.every(r => r.hits[0]?.id === 0)));
// Even a tiny scope can exceed statement memory with many deep lists.
const deep = {
  ...query, lexical: {column:"name", depth:80, max_depth:4096},
  inputs: Array.from({length:128}, (_,i) => ({id:String(i),vector:[1,0,0],text:"guitar"})),
};
const coldText = await solo.estimateSearch("products", deep);
assert.equal(coldText.lexical_preparation, "cold");
assert.equal(coldText.cache_admission, "unknown");
assert.equal(coldText.cold_work_lower_bound, coldText.eligible_text_bytes! + 6);
assert.equal(coldText.single_input_exceeds_work_limit, false);
await assert.rejects(solo.search("products", deep),
  error => error instanceof HpqlError && error.limitKind === "memory");
const smallPages = await solo.searchBatches("products", deep);
assert(smallPages.length > 1);
const warmText = await solo.estimateSearch("products", deep);
assert.equal(warmText.lexical_preparation, "reusable");
assert.equal(warmText.cache_admission, "hit");
assert.equal(warmText.lexical_work_lower_bound, 0);
assert.equal(smallPages[0]?.scope_cache_limit_bytes, warmText.scope_cache_limit_bytes);
assert.equal(smallPages.at(-1)?.text_rows_reused, 2);
assert.equal(smallPages.at(-1)?.scope_miss_reason, null);
assert.equal(new Set(smallPages.map(page => page.boundary)).size, 1);
assert.equal(smallPages.flatMap(page => page.results).length, 128);
assert(smallPages.every(page => page.results.every(r =>
  !r.vector_truncated && !r.text_truncated && r.depth_used === 80 && r.hits[0]?.id === 1)));
await resetHpqlPool();
console.log("TypeScript + Next.js SDK E2E test PASSED (nested FK + vector + 50x pool)!");

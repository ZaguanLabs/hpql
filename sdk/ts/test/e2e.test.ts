import assert from "node:assert/strict";
import { HpqlClient, getHpqlPool, resetHpqlPool } from "../src/index.js";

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

await resetHpqlPool();
console.log("TypeScript + Next.js SDK E2E test PASSED (nested FK + vector + 50x pool)!");

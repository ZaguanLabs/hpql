/**
 * Next.js App Router / Server Components / Server Actions helper.
 *
 * Uses a `globalThis` pool registry keyed by normalized configuration so
 * `next dev` HMR reloads reuse the same `HpqlPool` per endpoint/user/database
 * without leaking connections or mixing distinct credentials/databases.
 */

import { createHash } from "node:crypto";
import { HpqlPool, type HpqlPoolConfig } from "./client.js";

const GLOBAL_KEY = "__hpql_next_pools__";

interface GlobalWithHpql {
  [GLOBAL_KEY]?: Map<string, HpqlPool>;
}

function poolCacheKey(config: HpqlPoolConfig): string {
  const pwHash = createHash("sha256").update(config.password).digest("hex");
  return JSON.stringify({
    socketPath: config.socketPath ?? null,
    host: config.socketPath ? null : (config.host ?? "127.0.0.1"),
    port: config.socketPath ? null : (config.port ?? 7432),
    insecure: Boolean(config.insecure),
    caCertPath: config.caCertPath ?? null,
    username: config.username,
    pwHash,
    database: config.database ?? "default",
    maxConnections: Math.max(1, config.maxConnections ?? 10),
    timeoutMs: config.timeoutMs ?? null,
  });
}

/**
 * Returns a process-wide HMR-safe [`HpqlPool`] for the given configuration.
 */
export function getHpqlPool(config: HpqlPoolConfig): HpqlPool {
  const g = globalThis as GlobalWithHpql;
  if (!g[GLOBAL_KEY]) {
    g[GLOBAL_KEY] = new Map<string, HpqlPool>();
  }
  const key = poolCacheKey(config);
  let pool = g[GLOBAL_KEY].get(key);
  if (!pool) {
    pool = new HpqlPool(config);
    g[GLOBAL_KEY].set(key, pool);
  }
  return pool;
}

/**
 * Closes and clears all global Next.js pools (useful in tests or graceful shutdown).
 */
export async function resetHpqlPool(): Promise<void> {
  const g = globalThis as GlobalWithHpql;
  const pools = g[GLOBAL_KEY];
  if (pools) {
    await Promise.all(Array.from(pools.values(), (pool) => pool.close()));
    pools.clear();
    delete g[GLOBAL_KEY];
  }
}

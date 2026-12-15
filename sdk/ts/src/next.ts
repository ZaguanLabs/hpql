/**
 * Next.js App Router / Server Components / Server Actions helper.
 *
 * Uses a `globalThis` singleton so `next dev` HMR reloads reuse the same
 * `HpqlPool` instead of leaking connections.
 */

import { HpqlPool, type HpqlPoolConfig } from "./client.js";

const GLOBAL_KEY = "__hpql_next_pool__";

interface GlobalWithHpql {
  [GLOBAL_KEY]?: HpqlPool;
}

/**
 * Returns a process-wide HMR-safe [`HpqlPool`] for Next.js server code.
 */
export function getHpqlPool(config: HpqlPoolConfig): HpqlPool {
  const g = globalThis as GlobalWithHpql;
  if (!g[GLOBAL_KEY]) {
    g[GLOBAL_KEY] = new HpqlPool(config);
  }
  return g[GLOBAL_KEY];
}

/**
 * Closes and clears the global Next.js pool (useful in tests or graceful shutdown).
 */
export async function resetHpqlPool(): Promise<void> {
  const g = globalThis as GlobalWithHpql;
  if (g[GLOBAL_KEY]) {
    await g[GLOBAL_KEY].close();
    delete g[GLOBAL_KEY];
  }
}

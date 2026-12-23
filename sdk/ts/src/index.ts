export {
  HpqlClient,
  HpqlError,
  HpqlPool,
  type HpqlConfig,
  type HpqlHealthStatus,
  type HpqlMessageResult,
  type HpqlPoolConfig,
  type HpqlResult,
  type HpqlRowsResult,
  type HpqlServerMetrics,
  type LimitKind,
} from "./client.js";
export { getHpqlPool, resetHpqlPool } from "./next.js";
export type { Scalar, SearchInput, SearchRequest, SearchOptions, SearchMetrics, SearchEstimate, SearchTimings, SearchHit, SearchResult, ChangePage } from "./search.js";

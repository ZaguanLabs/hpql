import { MAX_PAYLOAD_LEN, stringifyWithBigInt } from "./protocol.js";

export type Scalar = string | number | bigint | boolean;
export interface SearchInput {
  id: string;
  vector?: Float32Array | readonly number[];
  profile?: Scalar;
  text?: string;
}

export interface SearchRequest {
  column?: string;
  inputs: readonly SearchInput[];
  limit: number;
  filter?: Record<string, Scalar>;
  valid_at?: number | bigint;
  valid_from?: string;
  valid_to?: string;
  group_by?: string;
  /** Target rows per selected family including hits and corrections. Requires cost and group_by. */
  family_limit?: number;
  dependencies?: ReadonlyArray<{table: string; source_id: string; source_version: string; version: string; filter?: Record<string, Scalar>}>;
  version?: string;
  profile_column?: string;
  max_distance?: number;
  mode?: "exact" | "approximate" | "auto";
  allow_approximate?: boolean;
  degree?: number;
  effort?: number;
  build_effort?: number;
  background?: boolean;
  timeout_ms?: number;
  lexical?: { column: string; phrase?: boolean; keep_punctuation?: boolean; depth?: number; max_depth?: number; rrf_k?: number };
  cost?: { column: string; profile: string; budget: number; required?: string };
  fields?: readonly string[];
  max_per_group?: number;
}

export interface SearchHit {
  id: Scalar;
  version: Scalar | null;
  group: Scalar;
  distance: number | null;
  text_rank: number | null;
  vector_rank: number | null;
  score: number | null;
  fields: Record<string, Scalar>;
}

export interface SearchTimings {
  selection_us: number;
  dependencies_us: number;
  scoring_us: number;
  collection_us: number;
  lexical_us: number;
  fetch_us: number;
}

export interface SearchEstimate {
  eligible_text_bytes: number | null;
  cold_work_lower_bound: number | null;
  lexical_work_lower_bound: number | null;
  lexical_preparation: "none" | "excluded" | "cold" | "partial" | "reusable";
  cache_admission: "unknown" | "hit" | "disabled" | "bypassed" | "oversized";
  scope_cache_limit_bytes: number;
  single_input_exceeds_work_limit: boolean;
  rows: number;
  work_per_input: number;
  fixed_work: number;
  memory_per_input: number;
  work_limit: number | null;
  memory_limit: number | null;
  suggested_inputs: number;
  exact_scope: boolean;
}

export interface SearchResult {
  timings: SearchTimings;
  scope_cached: boolean;
  scope_cache_limit_bytes: number;
  scope_admitted: boolean;
  scope_miss_reason: string | null;
  postings_bytes: number;
  text_rows_reused: number;
  text_rows_indexed: number;
  text_rows_fetched: number;
  family_rows_fetched: number;
  family_plan: string | null;
  fallback_reason: string | null;
  scope_bytes: number;
  dependency_checks: number;
  dependency_reused: number;
  dependency_rejections: number;
  eligibility_deferred: boolean;
  estimate: SearchEstimate | null;
  boundary: string;
  packed_supported: boolean;
  plan: string;
  generation: number | null;
  eligible_keys: number;
  vectors_visited: number;
  vectors_scored: number;
  whole_index_passes: number;
  rows_fetched: number;
  work_charged: number;
  index_bytes: number;
  graph_bytes: number;
  building_rows: number | null;
  indexed_vectors: number;
  build_comparisons: number;
  engine_us: number;
  results: Array<{
    input_id: string;
    hits: SearchHit[];
    corrections: SearchHit[];
    context: SearchHit[];
    used_cost: number;
    omitted: number;
    incomplete: boolean;
    vector_truncated: boolean;
    text_truncated: boolean;
    depth_used: number;
  }>;
}

export interface SearchMetrics {
  packed: boolean;
  requestBytes: number;
  responseBytes: number;
  encodeMs: number;
  queueMs: number;
  engineMs: number;
  elapsedMs: number;
}

export interface SearchOptions {
  /** Per-request counts and timings. No table names, text or vectors. */
  onMetrics?: (metrics: SearchMetrics) => void;
  signal?: AbortSignal;
  /** Disable little-endian packed coordinates for diagnostics. */
  packed?: boolean;
}

export interface ChangePage {
  events: Array<{
    event: { id: Scalar; commit: string; ordinal: number; operation: "insert" | "update" | "delete"; old_version: Scalar | null; new_version: Scalar | null };
    cursor: string;
    end: boolean;
  }>;
  next: string;
  through: string;
  oldest: string;
  retention: number;
  lag: number;
  backlog: number;
  boundary: string;
}

export function tableIdentifier(table: string): string {
  if (!/^[a-zA-Z_][a-zA-Z_0-9]{0,127}$/.test(table)) throw new TypeError("Invalid table name");
  return "`" + table + "`";
}

export function encodeSearch(req: SearchRequest, packed: boolean) {
  const dim = req.inputs[0]?.vector?.length ?? 0;
  if (!req.inputs.length || req.inputs.length > 128) throw new RangeError("Expected 1..128 inputs");
  if (req.max_distance !== undefined && !Number.isFinite(req.max_distance)) throw new RangeError("Invalid distance");
  if (dim * req.inputs.length * 4 > MAX_PAYLOAD_LEN) throw new RangeError("Vectors exceed frame limit");
  const buffer = packed && dim ? Buffer.alloc(dim * req.inputs.length * 4) : undefined;
  const inputs = req.inputs.map(({ vector, ...rest }, i) => {
    if ((vector?.length ?? 0) !== dim) throw new RangeError("Mixed vector dimensions");
    const values = vector ? Float32Array.from(vector) : undefined;
    values?.forEach((v, j) => {
      if (!Number.isFinite(v)) throw new RangeError("Non-finite vector component");
      buffer?.writeFloatLE(v, (i * dim + j) * 4);
    });
    return { ...rest, vector: buffer || !values ? undefined : Array.from(values) };
  });
  return { ...req, inputs, packed_f32_le: buffer?.toString("base64") };
}

/** Split on both input count and the actual escaped JSON payload size. */
export function* chunks(
  req: SearchRequest,
  usePacked: () => boolean = () => false,
  pageSize = 128,
): Generator<SearchRequest> {
  const seen = new Set<string>();
  if (!req.inputs.length) throw new RangeError("Expected search inputs");
  for (const input of req.inputs) {
    if (seen.has(input.id)) throw new TypeError("Duplicate input ID");
    seen.add(input.id);
  }
  for (let i = 0; i < req.inputs.length;) {
    let count = Math.min(128, Math.max(1, pageSize), req.inputs.length - i);
    for (;;) {
      const part = { ...req, inputs: req.inputs.slice(i, i + count) };
      const packed = usePacked();
      const rawBytes = (part.inputs[0]?.vector?.length ?? 0) * count * 4;
      const minimum = packed ? Math.ceil(rawBytes / 3) * 4 : rawBytes;
      if (minimum <= MAX_PAYLOAD_LEN &&
          Buffer.byteLength(JSON.stringify(stringifyWithBigInt(encodeSearch(part, packed)))) + 1024 < MAX_PAYLOAD_LEN) {
        yield part;
        i += count;
        break;
      }
      if (count === 1) throw new RangeError("One input exceeds the HPQL frame limit");
      count = Math.floor(count / 2);
    }
  }
}

# Retrieval, evidence and change processing

Use `GET … NEAR` for one ordered result set. Use `SEARCH` for a batch of independent queries over the same eligible rows. Both use the current session's read boundary. Existing `NEAR` clients always receive exact results, including on an index declared with `USING HNSW`.

For .LIFE, keep SQLite authoritative while evaluating HPQL as a disposable index. [The replay](../scripts/life-replay.py) demonstrates that arrangement. [The measurements](RETRIEVAL_BENCHMARKS.md) cover the default-limit regression, large exact searches, grouping, graph quality, SDK costs and concurrent capture.

## Starting with exact retrieval

A passage represents one version of a source under one embedding profile. A source may have multiple passages, spans and generated descriptions. Give all copies of the same evidence a common family ID. Store a new passage or a separate indexed vector column for each embedding. Use distinct profiles for changes in model, normalization, language preprocessing or embedding dimension.

```hpql
TABLE sources {
  id i64 PRIMARY KEY, version i64, owner_id i64, visible bool,
  body str, event_day i64?, recorded_day i64?,
  INDEX by_owner (owner_id, event_day)
};

TABLE passages {
  id i64 PRIMARY KEY, source_id i64 REFERENCES sources(id) ON DELETE CASCADE,
  source_version i64, owner_id i64, profile_id str, kind str,
  eligible bool, family i64, body str, start_offset i64, end_offset i64,
  correction bool, cost i64, valid_from i64?, valid_to i64?,
  v vec<f32,384>,
  INDEX scope (owner_id, profile_id, eligible, kind),
  INDEX by_family (family),
  INDEX by_source (source_id, source_version),
  VECTOR INDEX semantic (v) USING HNSW METRIC cosine
};
```

With a vector bound as `$q`, inspect a simple filter and see its actual cost.

```hpql
EXPLAIN ANALYZE GET passages
  WHERE owner_id=$owner AND profile_id=$profile AND eligible=true
  NEAR(v,$q,LIMIT 5) SELECT id, _distance;
```

The plan can use a primary key, secondary index prefix, multiple keys, a visible row scan or the packed vector blocks. Competing equality prefixes can trigger small index probes. Residual filters and TTL affect eligibility. For joins and subqueries the executor can score more rows and delay the limit until the relational predicates are resolved. It never retries a widening flat scan.

`EXPLAIN` plans the statement. `EXPLAIN ANALYZE GET` executes a read without returning its rows. Its JSON text includes `plan`, `boundary`, `work_charged`, the encoded result size in `bytes_returned`, and `vector` statistics. No query coordinates, projected text or predicate values appear in those counters. A locking read is rejected.

| Counter | Meaning |
| --- | --- |
| `eligible_keys` | Eligible documents in SEARCH or rows reaching distance evaluation in NEAR. When `eligibility_deferred` is true this is the count before source checks |
| `vectors_visited` | Vector entries examined, including entries skipped before scoring |
| `vectors_scored` | Actual distance evaluations across inputs, including graph rescoring |
| `whole_index_passes` | Unrestricted packed scans. A scoped search can still score the full corpus. Compare `vectors_scored` with `indexed_vectors` and the input count |
| `rows_fetched` | Base candidates read by the vector operator. Dependency lookups and joined rows are separate work |
| `generation` | In-process vector index revision. It can change on metadata edits and restart |
| `work_charged` | Work at collection time, including component comparisons. Unbounded embedded calls can return null |

`BEGIN` pins the row view and immutable vector blocks together. Updates copy changed blocks as needed. Readers overlay private deletes and replacements. Commit publishes durable rows and vector edits before another vector snapshot can start. Do not retain open transactions during model inference. Expiry still follows wall time.

### Scoped exact search

For a simple indexed equality or `IN`, a bounded `NEAR` read can resolve secondary keys directly to slots on matching vector blocks. It rechecks the predicate and fetches the winners plus a lookahead row for pagination. A changed directory, an explicit transaction, TTL, or a more complex expression can require the ordinary row path.

`SEARCH` probes up to 129 secondary keys. It favors the indexed row path for at most 128 matches. For broad predicates, `PACKED_SCOPE EXACT` selects slots by equality, non-null group and half-open validity interval. This is still exhaustive when one owner covers the whole index. Each block keeps short scalar fields aligned with the vectors. A repeated value only needs one copy per block. The projection covers up to 32 leading columns and includes strings up to 256 bytes each with a total of 512 bytes per row. Long strings remain in the base row. A missing lexical value is read from the base row only after scope, time and parent checks pass. An excluded long passage does not change the text plan or enter the document frequencies. Requested output fields come from the original rows. The projection limits never shorten a passage.

`fallback_reason` explains a row plan or a slower family lookup. A primary-key lookup (`primary_key`) or small index prefix (`selective_prefix`) can be cheaper than scanning vector slots. Other reasons include `transaction_writes`, `ttl`, `nullable_vector`, `missing_scalar_projection` and `text_only`. `missing_family_index` means the selected groups were resolved by scanning the eligible slots. See `family_plan` for the access method.

`rows_fetched` counts base-row reads, including `text_rows_fetched` for missing lexical fields and `family_rows_fetched` for packed family expansion. The same row can be read once to build postings and again for evidence. The indexed family count includes siblings rejected by the remaining predicates. Parent checks are separate.

For more than 256 indexed vectors, a pure scoped vector query can defer source checks until a candidate could enter a result list. It keeps scanning after each rejected row. A rejected candidate can never displace a valid winner. Hybrid search checks the whole scope before computing document frequencies. The counters `dependency_checks` and `dependency_rejections` count candidates checked and rejected. A single check can consult multiple parents.

The shared search cache retains up to 16 prepared scopes and a separate set of immutable posting segments under **one byte allowance**. Configure `--search-cache-mb` or `HPQL_SEARCH_CACHE_MB` on the daemon, or call `Engine::set_search_cache_bytes` before sharing the engine. The default is 64 MiB. Zero disables admission. This is separate from the storage cache and statement memory. Active readers may retain evicted entries. Index construction still has to fit the statement budget. Reopening starts cold.

| Packed search field | Meaning |
| --- | --- |
| `scope_cache_limit_bytes` | Configured shared allowance, in bytes |
| `scope_bytes`, `postings_bytes` | Estimated standalone scope footprint including the referenced segments, and the portion attributable to those segments. Shared segments count once against the cache. Separate parent metadata also draws from the cache allowance |
| `scope_cached`, `scope_admitted` | The entire scope was a hit, and the scope was present or admitted at lookup or build time. Other requests may evict it |
| `scope_miss_reason` | `cold` on a new admitted scope, `oversized` if its estimated footprint exceeds the allowance, `disabled` at zero, `ttl` for expiring dependencies, or `snapshot_changed` when concurrent publication or an older snapshot prevents admission. Null for hits and plans that bypass the scope cache. Check `fallback_reason` on row plans |
| `text_rows_reused`, `text_rows_indexed` | Eligible non-null text revisions read from existing postings and tokenized on this request. Only missing inline bodies contribute to `text_rows_fetched` |
| `dependency_reused` | Positive parent checks reused while building a different scope. A full scope hit skips this step entirely |

### Parent changes and reuse

A hybrid search can reuse successful checks for the same dependency rules on unchanged vector blocks. Each block contains at most 128 slots. Passage writes invalidate prepared scopes for that table and replace the identities of the affected blocks. A fresh reader still applies the current filters and validity bounds.

HPQL keeps a reverse lookup for one set of dependency rules. It covers every projected parent key, including references to missing or rejected parents. Before publishing a write, HPQL checks the staged keys against this lookup. An unrelated source insert can leave the entire scope intact. A matching key invalidates the scope and clears the successful checks for every passage referencing that key. The next search checks those passages and previously rejected candidates again before computing BM25 statistics. This also handles a missing parent being created or a hidden parent becoming visible.

For example, withdrawing one parent of three passages in a fully eligible 109,500-row archive yields three `dependency_checks` and 109,497 `dependency_reused` on the next full search. A complete scope hit after an unrelated write reports `scope_cached: true` and zero for both counters. Family expansion can use the same verified membership when resolving siblings on the pinned projection.

The reverse lookup uses up to 8 MiB within the shared allowance. Construction runs after scoring and evidence collection and can be skipped under memory or work pressure. If the lookup is absent, belongs to different rules or exceeds the bounded write-time lookup budget, HPQL invalidates conservatively. Expiring sources and old snapshots bypass shared verification. A pinned reader continues to see its original row and vector view. A private write takes the row path and cannot populate shared entries.

`timings` gives engine microseconds in `selection_us`, `dependencies_us`, `scoring_us`, `collection_us`, `lexical_us` and `fetch_us`. Compare first and repeated requests. The flat and graph paths include heap work in scoring. The row path includes base reads in selection. Tiny steps may round to zero. Planning, scheduling and encoding can make the sum differ from total engine time and client latency.

## Batched nearest matches

The HPQL/1 statement is `SEARCH passages $r;`. Bind `r` as a JSON object or a JSON string. The first row's `result` field holds the response. `TRACK`, `CHANGES`, `HISTORY` and `TRAVERSE` use the same bound request convention. These statements require an updated server. No syntax for a SQL-style nearest join is needed.

This example runs on a Next.js server with an existing config and a list of changed passages. Pass a trusted owner from the authenticated session.

```ts
import { getHpqlPool } from "@hpql/client/next";
import type { SearchRequest } from "@hpql/client";

const pool = getHpqlPool(config);
const request: SearchRequest = {
  column: "v",
  inputs: changed.map(p => ({
    id: String(p.id), vector: new Float32Array(p.embedding), profile: "e5-v1",
  })),
  filter: { owner_id: ownerId, profile_id: "e5-v1", eligible: true, kind: "condition" },
  group_by: "family",
  version: "source_version",
  fields: ["source_id", "start_offset", "end_offset"],
  dependencies: [{
    table: "sources", source_id: "source_id", source_version: "source_version",
    version: "version", filter: { visible: true },
  }],
  limit: 5,
  background: true,
  timeout_ms: 5000,
};
const pages = await pool.searchBatches("passages", request, {
  signal: AbortSignal.timeout(30_000),
});
for (const { boundary, results } of pages) {
  for (const { input_id, hits, corrections, incomplete } of results) {
    if (incomplete) continue;
    await queueCandidates({ boundary, input_id, hits, corrections });
  }
}
```

- Send 1–128 unique, nonempty string input IDs per statement. The response preserves input order and includes empty lists. The result limit is 1–1,024 per input. The default mode is `exact`.
- All inputs share equality filters. When the table has `owner_id` or `profile_id`, bind that column explicitly. Each input must also identify the same profile. Use `profile_column` for a custom profile column on tables without `profile_id`. Split different profiles or owners into separate requests.
- These checks complement table grants. They cannot authenticate the owner supplied by an application. Do not let an untrusted client choose the owner, visibility filters or dependency rules. Only trusted consumers should have table-wide `READ`.
- Null group keys are skipped. With `group_by`, the default cap is one winning row per distinct group. Without it the primary key identifies a group. `max_per_group` raises the cap. Equal distances sort by group and then primary key. A group can occupy 100 nearest rows and still consume just one slot. `max_distance` limits the vector component, inclusively.
- Cosine is one minus similarity. Distance to a zero vector, including another zero vector, is one. L2 is Euclidean distance. Dot distance is the negative dot product. Smaller distances rank first. The engine validates finite coordinates and uses f64 accumulation over f32 storage.
- `version` names a scalar column. Hits carry `id`, `group`, optional version and distance, component ranks and score, and the requested scalar `fields`. Missing or null projected fields are omitted. Supported scalar values include booleans, integers, strings, UUIDs, dates and timestamps. Fetch full evidence selectively by ID, checking visibility and revision again.
- `boundary` identifies this read snapshot. It is shared inside one transaction and cannot resume a later transaction. Use a change cursor for durable checkpoints.
- `background: true` admits one such SEARCH per engine. A busy slot returns 413. Retry with backoff. The worker periodically sleeps for about one millisecond after a millisecond of work at cooperative checkpoints. Foreground capture latency can still rise. Keep nightly concurrency low.
- Server `timeout_ms` is a cooperative per-request deadline. Pair it with a client timeout for queueing, transfer and decoding. Network cancellation can close a socket before the server observes the disconnect.

### Planning a batch

Use `pool.estimateSearch("passages", request)` or the same method on the TypeScript client. The Rust client and both Python clients expose `estimate_search`. This sends the first input with `estimate_only: true`, validates the scope and dimension, and returns a read boundary without scoring or fetching hits. The Rust response contains the plan under `estimate`. An estimate issued outside a transaction may see a different snapshot from a subsequent search.

| Estimate | Interpretation |
| --- | --- |
| `rows`, `exact_scope` | Projected hybrid plans check the current scalar filters and dependencies. For vector-only plans the count can precede source checks. Missing metadata can require a conservative table count |
| `work_per_input` | Estimated component comparisons, normally rows × dimension. Text-only search uses the row count as a proxy |
| `eligible_text_bytes` | UTF-8 bytes from the verified projection, including long passages. Null when unavailable or inapplicable |
| `cold_work_lower_bound` | One input’s comparisons plus eligible text bytes with no reuse. Null when eligibility is uncertain |
| `lexical_work_lower_bound` | Bytes of eligible text missing from the current postings. This is shared by the batch. Null when excluded or inapplicable |
| `lexical_preparation` | `cold`, `partial`, `reusable`, `none` for vector-only, or `excluded` if text preparation could not be estimated |
| `cache_admission`, `scope_cache_limit_bytes` | `hit`, `disabled`, `bypassed`, `oversized` when even the slots and IDs exceed the allowance, or `unknown` when the working set has yet to be built. Admission can change between calls |
| `fixed_work`, `memory_per_input` | Planning allowances for selecting the scope and per-input buffers. Token counts, postings traversal, source checks, row decoding, output size and shared memory contention can cost more |
| `work_limit`, `memory_limit` | Statement ceilings in work units and bytes, or null for unbounded embedded execution |
| `single_input_exceeds_work_limit` | The estimated comparisons plus remaining lexical bytes alone exceed the ceiling. False leaves room for other charges to cause a work error |
| `suggested_inputs` | Advisory page size after reserving the remaining lexical bytes once, capped at 128. Zero warns that even one input may exceed the current budget |

`pool.searchBatches` estimates multi-input requests inside one transaction, checks each page against that boundary, and also splits by input count and payload. On a work, memory or frame error it bisects the affected page when possible. A single oversized input fails without a partial answer. Check `HpqlError.limitKind` in TypeScript, `limit_kind` in Python or `limit_kind()` in Rust. Deadline and admission failures need separate handling. A cancelled in-flight query discards its connection. `onMetrics` reports frame sizes, queue time, encoding, engine and elapsed time. Pool acquisition is included for `pool.search`. On other clients keep all pages on one connection in a transaction.

A 10,000 × 384 scope needs about 3.84 million comparisons per input. Two vector inputs fit the default 10 million work units in the synthetic condition fixture. A cold hybrid search covering 9,948,000 bytes of text needs at least 13,788,000 units even for one input. Preflight can read parent rows to verify eligibility. It does not tokenize passages or populate the index. A 109,500 × 384 scope needs roughly 42 million per input. Splitting cannot make that single search fit. Narrow eligibility or use a separately provisioned instance for that work. The server charges every comparison even when an eligible foreground batch uses spare cores. One foreground batch per process may use up to six scoring threads on bounded tiles. Concurrent batches and background work use the requesting thread. Grouping and parent checks remain ordered on the pinned view.

## Ranking evidence and corrections

Add `text` to each input. A lexical-only query omits the vector column and coordinates. For hybrid queries supply both. A typical request fragment is shown below.

```json
{
  "lexical": {"column":"body","depth":80,"max_depth":320,"rrf_k":60,"keep_punctuation":true},
  "group_by":"family",
  "max_per_group":2,
  "cost":{"column":"cost","profile":"tokenizer-v1","budget":1200,"required":"correction"},
  "valid_at":42,
  "valid_from":"valid_from",
  "valid_to":"valid_to"
}
```

Packed hybrid search stores variable-length gaps between token positions in immutable segments with document ends. Every string has a process-local revision and UTF-8 length on the vector snapshot. A text change creates a new revision even when the primary key, application version and length remain the same. A filter change, a new day or a withdrawal can reuse postings for unchanged eligible revisions. The reader intersects each segment with its verified rows, computes document frequencies and average length over the entire eligible set, and checks phrase positions within one document. Null and empty bodies still count toward the document total. Independent per-segment BM25 rankings would give different results. The row path builds a temporary index for each request.

BM25 uses k1 = 1.2 and b = 0.75. Terms are lowercased and split on non-alphanumerics. With `keep_punctuation`, whitespace delimits terms, so `v1.2` remains intact. Set `phrase: true` for adjacent ordered tokens. Use an equality filter for exact identifier matching. Unicode lowercasing does not translate or stem text.

The vector and BM25 lists each contribute up to `depth` candidates, default 80, maximum 4,096. Reciprocal rank fusion sums `1 / (rrf_k + rank)` over one-based component ranks. The default constant is 60. Higher scores win. A lexical hit may have no vector rank or distance, even with a distance bound. Fusion and diversification operate inside the candidate union. Each input reports `vector_truncated`, `text_truncated` and `depth_used`. A component is truncated only when another qualifying candidate exists beyond that depth. A full list alone is insufficient. If fewer than `limit` winners survive grouping, set `max_depth` to allow geometric widening up to that cap (at most 4,096). The engine retains the bounded component lists and reuses their scores. Omitting `max_depth` keeps a fixed depth. If one family owns the first 100 rows, depth 80 can return only that family. A cap of 104 can recover four more. Check truncation even when `incomplete` is false. That flag concerns required evidence and cost. The exhaustive distinct-group guarantee applies to pure exact vector retrieval.

### Family expansion and corrections

Rank five families and resolve evidence for all five on the same snapshot with one `SEARCH`. Index the group column first, for example `INDEX by_family (family)`. Include the same source checks used at ranking time. The following example uses the earlier schema and a trusted owner.

```ts
const packet = await pool.search("passages", {
  column: "v",
  inputs: [{ id: "now", vector: embedding, profile: "e5-v1" }],
  filter: { owner_id: ownerId, profile_id: "e5-v1", eligible: true },
  group_by: "family",
  limit: 5,
  family_limit: 3,
  cost: { column: "cost", profile: "tokenizer-v1", budget: 1200, required: "correction" },
  dependencies: [{
    table: "sources", source_id: "source_id", source_version: "source_version",
    version: "version", filter: { visible: true },
  }],
  fields: ["source_id", "source_version", "kind", "body", "correction"],
});
```

- `hits` holds ranked rows. A required reversal that already won appears here once. `corrections` holds other required rows from the selected families, including those outside both shortlists. The engine checks required rows before spending the remaining budget on optional material.
- Set `family_limit` from 1 to 1,024 to fill the remaining places in each returned family with optional `context` in family and primary-key order. The target includes hits and corrections. With five winners and three eligible rows per family, the three lists together can contain 15 rows. The option requires `group_by` and `cost`. Without it, `context` stays empty and the existing cost request automatically uses indexed correction lookup when possible.
- `limit` bounds the ranked hits. Required rows take precedence over the optional family target. The separate correction list is bounded by `limit` by default, or `limit × family_limit` with expansion. If a required row cannot fit, `incomplete` is true. Withhold affected claims. A response can contain corrections without a funded winner.
- Store nonnegative i64 costs under the caller's tokenizer profile. `used_cost` covers all three lists for **one input**. `omitted` counts considered rows excluded by cost or result caps. It excludes unexamined candidates beyond lexical depth. Apply the final shared prompt budget across inputs in the application and recheck current evidence before publication.
- Family lookup respects the original equality filters, validity, owner, profile, revision and visibility. A condition-only filter still excludes reversals recorded as a different kind. Use a scope that admits the evidence or follow condition selection with a broader authorized read on the same transaction. On a packed plan, `family_plan` reports the secondary index, primary key or a scan of eligible slots. Row plans use `ELIGIBLE_ROWS`.

### Source revision checks

A dependency binds a target's source ID and saved revision to a live source primary key and version column. All dependencies must pass on the same snapshot. The engine checks `READ` on each source, TTL, source filters and matching owners where present. Missing, stale or withdrawn sources invalidate hits and edges immediately on fresh reads. Use monotonically increasing revisions and never recycle source identities.

Keep the primary key for forward lookup and an index on `(source_id, source_version)` for reverse cleanup. A worker consumes source changes to remove stale derivatives and schedule replacements. Deduplicate using both input identities, versions, operation and search profile. Remove displaced candidates when replacing a match set. Recheck permissions, source versions, corrections and visibility in the publishing transaction. Discard or retry on conflict. Invalidate application caches on withdrawal. A previously delivered result cannot be recalled by HPQL.

## Committed changes

```hpql
TRACK sources $r;
CHANGES sources $r;
HISTORY sources $r;
```

Enable tracking with `{"retention":100000,"version":"version","visible":"visible","history":true}`. Tracking is opt-in and requires DDL in autocommit. The retention count is in row events per table. History defaults off. Keep a non-null scalar revision and a boolean visibility field. Enabling tracking on an existing table establishes a baseline without synthesizing inserts. Tracking serializes changes to a table's journal head and can increase conflicts between writers.

1. In one transaction read `CHANGES` with `{}` and bootstrap from the current rows. Persist the returned `through` cursor with the bootstrap. This cursor is scoped to the table and database.
2. On the next run send `{"since":"<saved cursor>","limit":500}`. Save the first page's `through` for that run. Subsequent requests set `since` to the last durable `next` and reuse that `through`. The page size can be 1–10,000.
3. Each item in `events` includes a cursor, `end` flag and an event with operation, ID, old and new version, commit ID and zero-based ordinal. The ordinal and end marker apply within this table. One commit can cross pages. Save queued work and `next` atomically, publishing the completed boundary only at `end`. Partial cursors are valid for `since` only.
4. Stop when `backlog` reaches zero. `lag` also counts arrivals beyond the run. `oldest` is the minimum retained resume cursor. `CHANGES` reads committed events, including in an open transaction. Rolled-back changes do not appear. Process inserts, updates and deletes idempotently. TTL follows the clock, so periodically reconcile expired rows and dependencies even if no feed events arrive.
5. On error 410, rebuild the consumer from a new snapshot. A missing tracker, expired cursor, different scope or reset epoch requires resnapshotting. Never skip to the newest cursor to suppress the error.

**Retention and recovery.** The journal and optional before-images share the table's storage transaction and encryption. Reopening the same database preserves tracking. Logical backups and migrations contain live table rows and omit internal tracking state, graph data and history. After restoring, re-enable tracking and bootstrap all consumers before serving. A byte-for-byte filesystem rollback requires an explicit tracker reset to invalidate cursors. Keep an independent archival policy for originals and secure or expire older backups containing withdrawn data.

`{"reset":true,"retention":100000}` replaces the tracker, deletes retained history and changes the epoch. Include all desired settings when resetting. `{"disable":true}` deletes tracking state. Dropping historical columns or configured fields requires disabling the affected tracker. Permanent row deletion purges that key's before-images. Retained events still record IDs and versions until they age out.

## Time and relationships

`HISTORY` requires both READ and DDL on the table. Supply `{"id":1,"as_of":"<through>","fields":["body","recorded_day","event_day"]}`. It returns a scalar projection of the retained version, or a null row for a missing or excluded source. History checks current visibility, retention, TTL and owner continuity. A concurrent change can require a new transaction. A commit cursor describes what HPQL knew. Keep the author's recording time, reported event bounds and their precision as separate fields.

`SEARCH`, `HISTORY` and `TRAVERSE` accept `valid_at`, `valid_from` and `valid_to` together. The latter two name columns. A start is inclusive and an end exclusive. Null endpoints are open. Use the same unit for the query and both bounds, either stored integer units, date days or timestamp microseconds. Preserve unknown or approximate dates in application metadata.

Store each relationship as an ordinary row with two indexed endpoints, type, status, version, validity and supporting references. For `TRAVERSE edges $r;` an example request is

```json
{
  "start":12,"source":"from_id","target":"to_id","direction":"out",
  "filter":{"owner_id":1,"status":"accepted"},
  "kind":"kind","types":["supports","corrects"],
  "max_hops":2,"fan_out":8,"max_visited":120
}
```

Breadth-first traversal follows `in`, `out` or `both`. Index each traversed endpoint first in its index. Specify the owner and status when the corresponding columns exist. Apply the same `dependencies` rules as SEARCH when source revisions authorize the edges. The query returns the first path to each discovered node, edge IDs, visited row count, boundary and a truncation flag for fan-out or work caps. Hop counts range from 1 to 16, fan-out from 1 to 1,024 and visited edges from 1 to 100,000. Cycles do not expand again. Resolve endpoint records and evidence under their own current permissions. Keep hypotheses labelled separately.

## Choosing an index

The default exact path scans packed blocks with cached norms for broad queries and bounded candidate heaps per input. Filtered, grouped, temporal and hybrid queries can use the packed scope plan or the row path. Total work includes all comparisons across inputs. For example 32 × 10,000 × 384 coordinates alone cost 122,880,000 units. Use small pages on a shared transaction under the default ten million units.

`mode: "approximate"` requests a layered HNSW graph for an unfiltered vector query without TTL, grouping, dependencies, cost rules or pending vector edits. Other shapes use exact search. `degree` defaults to 8 and accepts 2–48. `build_effort` defaults to 64 and ranges from degree to 512. `effort` controls the shortlist, at least 16 and the result limit, up to 4,096. Finalists are rescored in full precision. Missing candidates cannot be recovered by rescoring.

A cold explicit request builds on its immutable generation. A second builder gets a resource error. Deadlines and work limits apply during construction. A complete graph replaces the old graph atomically. Mutations invalidate it for new readers. Pinned readers can finish on the earlier generation. Reopen rebuilds vector blocks from rows and leaves the graph cold. There is no persistent graph or incremental graph replay. `mode: "auto"` can use a compatible ready graph only with `allow_approximate: true`, positive effort and at least 100,000 entries. Inspect `plan`, `build_comparisons`, `index_bytes` and `graph_bytes`. During a build, another exact SEARCH on the same generation can inspect `building_rows` against `indexed_vectors`. Null means no build was observed. The byte counts are estimates. Allow separate memory for packed blocks, key directories, retained generations, builds, queries and the redb cache.

## Rollout for .LIFE

Run the disposable replay and shadow the current reader first. Compare originals, conditions and both at equal context budgets using held-out, permissioned examples. Measure distinct helpful sources, missed reversals, repeats, silence, incorrect suggestions, evidence opened and inference cost per change. A synthetic embedding fixture cannot establish real relevance. Block serving on missed source revisions, owner leakage, ignored withdrawals or unprocessed changes. Enable read-only recall first, then Dream. Retain the SQLite reader as a fallback and reconcile lag before each transition. Moving the original journal needs a separate migration and restore exercise.

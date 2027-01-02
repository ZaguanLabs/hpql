# Full-text, vector, graph and change queries

| Goal | Use |
| --- | --- |
| Weighted term matches, prefixes, substrings or token proximity | Persistent `FULLTEXT INDEX` and `fts_match` or embedded FTS helpers. For SQLite `MATCH`, see [FTS5](sqlite-compat.md). |
| One exact nearest-neighbor query with relational predicates | `GET ... NEAR(...)` |
| Multiple inputs, distinct groups, lexical/vector fusion, revision checks or approximate search | `SEARCH` |
| Bounded paths over edge rows | `TRAVERSE` |
| Maintain a derived index or look up a retained version | `TRACK`, `CHANGES`, `HISTORY` |

## A two-dimensional fixture

Run the following on an empty database. In a real schema choose the dimension used by the embedding model. Keep model version and preprocessing in the profile identity.

```hpql
TABLE passages {
  id i64 PRIMARY KEY, owner_id i64, profile_id str, family i64, body str,
  version i64, visible bool, v vec<f32, 2>,
  INDEX scope (owner_id, profile_id, visible),
  INDEX by_family (family),
  FULLTEXT INDEX words (body WEIGHT 1) TOKENIZER code,
  VECTOR INDEX semantic (v) USING HNSW METRIC cosine
};
PUT passages { id: 1, owner_id: 7, profile_id: 'p1', family: 10, body: 'blue sky',
               version: 1, visible: true, v: [1.0, 0.0] },
             { id: 2, owner_id: 7, profile_id: 'p1', family: 20, body: 'grey clouds',
               version: 1, visible: true, v: [0.0, 1.0] };
GET fts_match('passages', 'sky', 10) SELECT id, body;
GET passages WHERE owner_id = 7 AND profile_id = 'p1' AND visible = true
  NEAR(v, [1.0, 0.0], LIMIT 1) SELECT id, _distance;
```

Both reads find ID 1. The cosine distance is zero. For application queries use `NEAR(v, $q, LIMIT 5)` with a finite vector of the declared dimension. This inner limit requires an integer literal. Smaller distances win for cosine (one minus similarity), L2 (Euclidean) and dot (negative dot product). `USING HNSW` alone leaves `GET ... NEAR` exact.

**BM25F.** Use `code` for identifiers, `trigram` for substring search (folding diacritics across Latin Extended, Vietnamese, Greek including tonos/dialytika/final sigma `ς`→`σ` and polytonic Greek, and Cyrillic) or `unicode_cjk` for CJK bigrams and Latin text. An index can weight multiple fields, e.g. `FULLTEXT INDEX words (title WEIGHT 4, body WEIGHT 1) TOKENIZER code`. Supported single primary keys include `i32`, `i64`, `str`, `uuid` and `uuid7`. In embedded hits use `pk` for the application key. A query string such as `NEAR("blue" "sky", 5)` tests token proximity.

The literal table name in `fts_match('passages', $text, 10)` identifies the indexed table. Joining `fts_match` with its base table (`LIMIT n`) uses an early-stopping direct point-lookup fast path with selective column decoding. A cap inside `fts_match` can exclude rows before an outer filter. For filtered top results use [embedded FTS row helpers](embedded-rust-and-node.md) with a bound filter or scoped `SEARCH`; passing narrow `select_cols` / `selectCols` with a PK-only selection or a covering `INDEX (pk) INCLUDE (...)` avoids decoding large body columns. Derive owner, visibility and allowed sources from the authenticated application session. Table grants alone do not enforce per-owner access.

## Bind a structured request

`SEARCH passages $r;`, `TRACK passages $r;`, `CHANGES passages $r;`, `HISTORY passages $r;` and `TRAVERSE edges $r;` each take **one** JSON parameter. Bind `r` to an object or serialized JSON string. Read the first row's `result`, decoding JSON if the driver returns text. Use a fixed or validated table name. The CLI has no binding channel.

- Rust embedded has `search`, `estimate_search`, `track`, `changes`, `history`, `traverse` on `Database`. Node embedded has `db.search("passages", request)` and generic `db.queryOne("CHANGES passages $r;", { r: {} })?.result`.
- [Server clients](server-sdks-and-retrieval.md) have search and estimate helpers (`hpql/php-client` also exposes `track`, `history`, `traverse`, and `changes`). Use a bound query when a helper is absent. With Python, `client.query_rows("HISTORY passages $r;", {"r": request})[0]["result"]` works on a connected session. Keep all related reads on the same transaction handle.

## Hybrid or batched SEARCH

Bind this request to `SEARCH passages $r;` against the fixture. The first hit in `results[0].hits` should have `id: 1` and `version: 1`.

```json
{
  "column": "v",
  "inputs": [{"id":"q", "vector":[1,0], "profile":"p1", "text":"sky"}],
  "filter": {"owner_id":7, "profile_id":"p1", "visible":true},
  "lexical": {"column":"body", "depth":10, "max_depth":40},
  "group_by": "family",
  "version": "version",
  "fields": ["body"],
  "limit": 2
}
```

- Send 1–128 distinct nonempty string input IDs per statement, with a limit of 1–1,024 hits per input. The output preserves input order and includes empty lists. Match using `input_id`.
- All inputs share equality filters. When present, include `owner_id` and `profile_id` in the filter and match each input's `profile`. Split different scopes. Use `profile_column` for a custom profile column on tables without `profile_id`.
- For pure vector retrieval omit `lexical` and input `text`. For lexical only, omit `column` at the top level and each input's `vector`, keeping `lexical.column`. Lexical ranking uses BM25 over eligible text. Set `phrase` or `keep_punctuation` in `lexical` when needed.
- Hybrid search fuses component ranks with reciprocal rank fusion. Higher `score` wins. A lexical hit may lack a distance. `max_distance` limits the vector component. Inspect `text_truncated`, `vector_truncated` and `depth_used`. Increase `depth` or allow widening via `max_depth` (up to 4,096) if grouping leaves too few results.
- `group_by` skips null keys and defaults to one winner per group. Set `max_per_group` for more. Pure exact vector search can find distinct groups beyond a lexical shortlist. Project scalar `fields` and recheck versions and visibility before using the underlying evidence.
- To reject stale derivatives, store `source_id` and `source_version` on each passage. Add `"dependencies":[{"table":"sources","source_id":"source_id","source_version":"source_version","version":"version","filter":{"visible":true}}]` when `sources` has the corresponding primary key, revision and visibility columns. Grant read access to both tables. Index the source pair for cleanup.
- For token budgets, add columns for nonnegative costs and required corrections. Example request fragment `"cost":{"column":"cost","profile":"tok-v1","budget":1200,"required":"correction"}`. Inspect `hits`, `corrections`, `context`, `used_cost` and `omitted` per input. Withhold conclusions if `incomplete` indicates missing required evidence. With `cost` and `group_by`, `family_limit` expands selected families. Index the group column and keep corrections in scope.
- For temporal filters on `SEARCH`, `HISTORY` and `TRAVERSE`, pass `valid_at`, `valid_from` and `valid_to` together. The latter two name columns. Use matching units and an inclusive start, exclusive end. Null endpoints are open.

For example, in Node.js with the fixture loaded and the JSON above assigned to `request`, inspect both the plan and the component ranks. A missing component rank can be null.

```js
const search = db.search("passages", request);
console.log(search.plan);
for (const { input_id, hits } of search.results) {
  for (const { id, group, text_rank, vector_rank, fields } of hits) {
    console.log(input_id, id, group, text_rank, vector_rank, fields.body);
  }
}
```

### Plan and bound work

Use `EXPLAIN ANALYZE GET ... NEAR(...)` for actual read counters. Compare `eligible_keys`, `vectors_visited`, `vectors_scored`, `rows_fetched`, `whole_index_passes` and `work_charged`. For `SEARCH`, inspect `plan`, `fallback_reason`, `scope_cached` and `timings`. Even a small result can require scoring every eligible vector for each input.

Estimate with one input and `"estimate_only":true`. For large batches use small pages inside one short transaction. A `boundary` identifies that snapshot only. TypeScript `pool.searchBatches` estimates, pins the snapshot and reduces page size for work, memory or frame limits. Packed f32 input is negotiated by supporting SDKs. Bound background work with `background:true` and `timeout_ms` plus a client timeout.

For approximate results request `"mode":"approximate"` on an unfiltered vector-only search. Grouping, TTL, dependencies, cost rules or pending edits can force exact fallback. Check the returned plan and compare recall with exact results. Graph controls include `degree` (2–48), `build_effort` (degree to 512) and `effort` (at least 16 and the result limit, up to 4,096).

An explicit approximate request can build a cold graph. Writes invalidate it for new readers and reopening starts cold. Budget time and memory for construction. `"mode":"auto"` can use a compatible ready graph with `allow_approximate:true`, positive `effort` and at least 100,000 entries. Inspect `build_comparisons`, `graph_bytes` and `index_bytes`.

## Track changes and read history

1. Enable tracking once in autocommit with DDL permission. For the fixture bind `{"retention":1000,"version":"version","visible":"visible","history":true}` to `TRACK passages $r;`. Retention counts row events. Existing rows form a baseline without synthetic inserts.
2. In one transaction call `CHANGES passages $r;` with `{}` and read the initial rows. Persist this baseline and the returned `through` cursor together. On the fixture, commit `UPDATE passages WHERE id = 1 SET version = 2, body = 'bright sky';` afterward.
3. Request `{"since":"<saved cursor>","limit":500}`. Pin the first page's `through` for this run. Persist work and `next` atomically, then send `since: next` with that fixed `through` until `backlog` is zero. Limits are 1–10,000. `lag` also counts newer arrivals. One commit can cross pages. Each event wrapper has `cursor`, `event` and `end`. Publish a complete commit only at `end`. Partial cursors work only for `since`.
4. With READ and DDL privileges, bind `{"id":1,"as_of":"<baseline through>","fields":["body","version"]}` to `HISTORY passages $r;`. Expect `row.body` to be `blue sky`. History must be enabled and retained. Visibility, owner continuity, TTL and hard deletion can make the historical row unavailable.

For example, given the baseline `since` cursor and the committed update, inspect one Node.js page. Expect an update for ID 1 from version 1 to 2.

```js
const page = db.queryOne("CHANGES passages $r;", { r: { since, limit: 500 } }).result;
for (const { cursor, end, event } of page.events) {
  console.log(cursor, end, event.operation, event.id, event.old_version, event.new_version);
}
console.log(page.next, page.through, page.backlog);
```

Process events idempotently and reconcile clock-driven expiry separately. On 410 / `Resnapshot`, rebuild the consumer from a new baseline. A cursor belongs to one database, table and tracker epoch. Logical restores omit tracking state and history. Re-enable tracking and bootstrap consumers. `reset` and `disable` discard retained state.

If working directly with the Rust `hpql-engine` crate, `engine.subscribe_live(database, table, capacity)` creates a bounded in-process subscription. Poll `try_recv()` or `recv_timeout(duration)` and handle `LiveMessage::ResnapshotRequired { dropped }` by refreshing from a snapshot. Use `TRACK` and `CHANGES` for durable resume across restarts or from a wire client.

## Traverse a graph

```hpql
TABLE edges {
  id i64 PRIMARY KEY, from_id i64, to_id i64, kind str,
  owner_id i64, status str,
  INDEX outgoing (from_id), INDEX incoming (to_id)
};
PUT edges { id: 9, from_id: 1, to_id: 2, kind: 'supports', owner_id: 7, status: 'accepted' };
```

Bind this to `TRAVERSE edges $r;` to reach node 2 via edge 9.

```json
{
  "start":1, "source":"from_id", "target":"to_id", "direction":"out",
  "filter":{"owner_id":7,"status":"accepted"}, "kind":"kind", "types":["supports"],
  "max_hops":2, "fan_out":8, "max_visited":120
}
```

Breadth-first traversal follows `out`, `in` or `both`. Index each traversed endpoint first. Include owner and status filters when those columns exist. Apply source dependencies when relevant. Bound hops (1–16), fan-out (1–1,024) and visited edges (1–100,000). Check truncation before claiming completeness. Resolve discovered nodes under their own permissions. The embedded integer traversal helpers are useful for simpler repeated walks without these extra filters.

// Synthetic ten-year journal. Run via scripts/bench-retrieval.py --life.
// Regenerate the same seeded corpus on reopen to verify against an independent
// scalar dot product. Neither the oracle nor fixture generation is timed.
import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { unlinkSync, writeFileSync } from "node:fs";
import { HpqlPool, HpqlError, type SearchRequest, type SearchResult } from "../sdk/ts/src/index.js";

const [phase, iterations, cli, tmp, mode] = process.argv.slice(2);
const prose = mode === "prose";
const archive = mode === "uniform" || mode === "common";
const count = Number(iterations);
const pool = new HpqlPool({
  socketPath: process.env.HPQL_SOCKET!, username: "root", database: "fixture",
  password: process.env.HPQL_PASSWORD!, maxConnections: 1,
});
const families = 36_500;
const dimensions = 384;
let seed = 8129;
function sample() {
  seed ^= seed << 13;
  seed ^= seed >>> 17;
  seed ^= seed << 5;
  return (seed >>> 24) - 128;
}
const inputs = Array.from({length: 32}, (_, i) => ({
  id: String(i), profile: 1, vector: Float32Array.from({ length: dimensions }, sample),
}));
const rowSeed = seed;
const grouped: SearchRequest = {
  column: "v", limit: 5, group_by: "family", inputs: [inputs[0]!],
  filter: { owner_id: 1, profile_id: 1 },
};
const dependencies = [{
  table: "originals", source_id: "family", source_version: "revision",
  version: "rev", filter: { visible: true },
}];
const verified = {
  ...grouped, dependencies, valid_at: 3650, valid_from: "lo", valid_to: "hi",
  version: "revision", fields: ["kind"],
};
const hybrid = {
  ...verified, inputs: [{ ...inputs[0]!, text: "part-23" }],
  lexical: { column: "body", keep_punctuation: true, depth: 80 },
};
const narrow = { ...grouped, filter: { ...grouped.filter, kind: "condition" } };
const batch = { ...narrow, inputs };
const condition = (i: number) => i < 30_000 && i % 3 === 0;
const family = (i: number) => 1 + Math.floor(i / 3);
const search = (r: SearchRequest) => pool.search("passages", r);
const near = () => pool.queryRows<{id: number}>(
  "GET passages NEAR(v,$q,LIMIT 5) SELECT id, _distance;", { q: Array.from(inputs[0]!.vector) },
);

function load(table: string, rows: number, row: (i: number) => object) {
  const file = tmp + "/journal.ndjson";
  for (let start = 0; start < rows; start += 2500) {
    const data = Array.from({ length: Math.min(2500, rows - start) }, (_, i) => JSON.stringify(row(start + i)));
    writeFileSync(file, data.join("\n") + "\n", { flag: "wx", mode: 0o600 });
    try {
      execFileSync(cli!, ["-d", "fixture", "import", "ndjson", "--table", table,
        "--input", file, "--chunk-size", "1000"], { stdio: ["ignore", "ignore", "inherit"] });
    } finally {
      unlinkSync(file);
    }
  }
}

const label = (i: number) => "part-" + i % 97;
// Ten synthetic UTF-8 length bins from the .LIFE retest. Use a separate
// generator so the vocabulary never changes the vector corpus.
const lengths = [69,135,153,200,431,802,1388,2160,2267,2343];
const terms = Array.from({length:6400},(_,i) => (i%2 ? "n" : "jo") + i.toString(36).padStart(4,"0"));
let wordSeed = 42811;
function draw() {
  wordSeed ^= wordSeed << 13;
  wordSeed ^= wordSeed >>> 17;
  wordSeed ^= wordSeed << 5;
  return wordSeed >>> 0;
}
function body(i: number) {
  if (archive) {
    const n = lengths[(i+9)%10]!;
    let text = "";
    while (text.length < n) {
      const vocabulary = mode === "common" && draw()%5 !== 0 ? 64 : terms.length;
      text += " " + terms[draw()%vocabulary];
    }
    const end = i === 0 ? " aurora fjord" : i === 1 ? " withdrawn plan" : " ";
    return text.slice(0,n-end.length) + end;
  }
  if (!prose || condition(i)) return label(i);
  const filler = " After dinner I had time to look for the missing part and make a note for later.";
  return (label(i) + filler.repeat(9)).slice(0, i < 43_800 ? 128 : 619);
}

async function setup() {
  await pool.query("TABLE originals {id i64 PRIMARY KEY, rev i64, owner_id i64, visible bool};");
  await pool.query("TABLE passages {id i64 PRIMARY KEY, owner_id i64, profile_id i64, family i64, kind str, revision i64, lo i64, hi i64, body str, cue str, units i64, reversal bool, v vec<f32,384>, INDEX by_family(family), INDEX scope(owner_id,profile_id,kind), VECTOR INDEX idx(v) USING HNSW METRIC dot};");
  if (archive) await pool.query("TABLE activity {id i64 PRIMARY KEY, active bool};");
  load("originals", families, i => ({ id: i + 1, rev: 1, owner_id: 1, visible: true }));
  load("passages", families * 3, i => ({
    id: i + 1, family: family(i), owner_id: 1, profile_id: 1, revision: 1,
    kind: condition(i) ? "condition" : "passage", lo: 1, hi: 4000,
    body: body(i), cue: label(i), units:4, reversal:i%3===1, v: Array.from({ length: dimensions }, archive && i === 0 ? () => 127 : sample),
  }));
}

type Entry = { id: number, score: number };
function oracle() {
  const all: Entry[] = [];
  const distinct: Entry[] = [];
  const saved = inputs.map((): Entry[] => []);
  for (let i = 0; i < families * 3; i++) {
    const v = Int8Array.from({ length: dimensions }, sample);
    const score = (q: Float32Array) => {
      let dot = 0;
      for (let k = 0; k < dimensions; k++) dot += v[k]! * q[k]!;
      return { id: i + 1, score: dot };
    };
    const item = score(inputs[0]!.vector);
    all.push(item);
    if (!(i % 3)) distinct.push(item);
    else if (item.score > distinct.at(-1)!.score) distinct[distinct.length - 1] = item;
    if (condition(i)) inputs.forEach(({ vector }, j) => saved[j]!.push(score(vector)));
  }
  const top = (rows: Entry[]) => rows.sort((a,b) => b.score - a.score || a.id - b.id).slice(0, 5).map(x => x.id);
  return { flat: top(all), grouped: top(distinct), saved: saved.map(top) };
}

function stats(r: SearchResult) {
  const { plan, eligible_keys, scope_cached, scope_bytes, dependency_checks, dependency_reused, dependency_rejections,
    scope_cache_limit_bytes, scope_admitted, scope_miss_reason, postings_bytes, text_rows_reused,
    text_rows_indexed, text_rows_fetched, family_rows_fetched, family_plan, fallback_reason,
    vectors_scored, rows_fetched, work_charged, engine_us, timings } = r;
  return { plan, eligible_keys, scope_cached, scope_bytes, dependency_checks, dependency_reused, dependency_rejections,
    scope_cache_limit_bytes, scope_admitted, scope_miss_reason, postings_bytes, text_rows_reused,
    text_rows_indexed, text_rows_fetched, family_rows_fetched, family_plan, fallback_reason,
    vectors_scored, rows_fetched, work_charged, engine_us, timings };
}
const winners = (r: SearchResult) => r.results.map(input => input.hits.map(h => h.id));
const estimate = async (request: SearchRequest) => {
  const { boundary, ...plan } = await pool.estimateSearch("passages", request);
  assert(boundary);
  return plan;
};
async function defaults(truth: ReturnType<typeof oracle>) {
  const full = await estimate(grouped);
  const conditions = await estimate(batch);
  assert.equal(full.suggested_inputs, 0);
  assert.equal(conditions.suggested_inputs, 2);
  for (const run of [near, () => search(grouped), () => search(batch)]) {
    await assert.rejects(run(), e => e instanceof HpqlError && e.code === 413 && e.limitKind === "work");
  }
  const start = performance.now();
  const pages = await pool.searchBatches("passages", batch);
  const elapsed_ms = performance.now() - start;
  assert.equal(new Set(pages.map(r => r.boundary)).size, 1);
  assert.equal(pages.length, 16);
  assert.deepEqual(pages.flatMap(winners), truth.saved);
  assert.deepEqual(pages.flatMap(p => p.results.map(r => r.input_id)), inputs.map(i => i.id));
  return { full, conditions, rejected_by_work_limit: ["near", "owner_group", "batch"],
    split: { pages: pages.length, elapsed_ms, one_boundary: true, positions_checked: 160, first: stats(pages[0]!) } };
}

async function measure<T>(operation: () => Promise<T>, check: (r: T) => void) {
  const times: number[] = [];
  const first = await operation();
  check(first);
  let last = first;
  for (let i = 0; i < count; i++) {
    const start = performance.now();
    last = await operation();
    times.push(performance.now() - start);
    check(last);
  }
  times.sort((a, b) => a - b);
  const ms = (p: number) => Number(times[Math.ceil(count * p) - 1]!.toFixed(4));
  return { first, last, latency: { n: count, p50_ms: ms(0.5), p95_ms: ms(0.95), p99_ms: ms(0.99) } };
}

async function raised(truth: ReturnType<typeof oracle>) {
  const control = await measure(near, rows => assert.deepEqual(rows.map(row => Number(row.id)), truth.flat));
  const results: Record<string, unknown> = { near: control.latency };
  const budgeted = { ...verified, fields:["reversal"],
    cost: { column:"units", required:"reversal", profile:"fixture", budget:60 } };
  const shapes: Record<string, SearchRequest> = {
    owner_only: { ...grouped, group_by: undefined }, owner_group: grouped, verified, hybrid,
    narrow, narrow_verified: { ...narrow, dependencies },
    narrow_hybrid: { ...hybrid, filter: narrow.filter }, batch, batch_verified: { ...batch, dependencies },
    dream_background: { ...batch, dependencies, background:true },
    whole_budget: budgeted, family_packet: { ...budgeted, family_limit:3 },
  };
  for (const [name, req] of Object.entries(shapes)) {
    const plan = await estimate(req);
    const expected = req.filter?.kind ? truth.saved.slice(0, req.inputs.length)
      : [req.group_by ? truth.grouped : truth.flat];
    const { first, last, latency } = await measure(() => search(req), r => {
      assert.equal(r.vectors_scored, plan.rows * req.inputs.length);
      assert.equal(r.fallback_reason, null);
      const missing = prose && name === "hybrid" && !r.scope_cached ? 65_700 : 0;
      assert.equal(r.text_rows_fetched, missing);
      if (req.cost) {
        assert.equal(r.family_plan, "INDEX_SCAN USING by_family");
        assert.equal(r.family_rows_fetched, 15);
        assert.equal(r.rows_fetched, 15);
        const packet = r.results[0]!;
        assert(!packet.incomplete);
        assert.deepEqual(packet.hits.map(h => Number(h.id)).sort(), [...truth.grouped].sort());
        const rows = [...packet.hits, ...packet.corrections, ...packet.context];
        assert.equal(rows.filter(h => h.fields.reversal).length, 5);
        assert.equal(packet.used_cost, rows.length * 4);
        if (req.family_limit) {
          assert.equal(packet.used_cost, 60);
          const ids = truth.grouped.flatMap(id => {
            const start = 3 * Math.floor((id-1)/3);
            return [start+1, start+2, start+3];
          });
          assert.deepEqual(rows.map(h => Number(h.id)).sort(), ids.sort());
        }
        return;
      }
      assert.equal(r.rows_fetched, req.limit * req.inputs.length + missing);
      if (req.lexical) {
        assert.equal(new Set(r.results[0]!.hits.map(h => h.group)).size, 5);
        assert.equal(r.results[0]!.vector_truncated, true);
      } else assert.deepEqual(winners(r), expected);
    });
    results[name] = { ...latency, estimate: plan, first: stats(first), last: stats(last) };
  }
  const conditions = { ...hybrid, filter: narrow.filter };
  const baseline = await search(conditions);
  const cue = await search({ ...conditions, lexical:{ ...hybrid.lexical, column:"cue" } });
  assert.deepEqual(cue.results, baseline.results);
  for (const bytes of [256, 257]) {
    const value = label(families * 3 - 1) + " ";
    await pool.query("UPDATE passages WHERE id=$id SET body=$body;",
      {id:families * 3, body:value.padEnd(bytes,"x")});
    const { first, last, latency } = await measure(() => search(conditions), r => {
      assert.deepEqual(r.results, baseline.results);
      assert.equal(r.rows_fetched, 5);
      assert.equal(r.text_rows_fetched, 0);
    });
    results["outside" + bytes] = { ...latency, first: stats(first), last: stats(last) };
  }
  return results;
}

async function archiveRun() {
  const full = { ...verified,
    inputs: [{id:"now",profile:1,text:"aurora fjord",vector:new Float32Array(dimensions).fill(1)}],
    lexical:{column:"body", phrase:true, depth:80} };
  const subset = { ...full, filter:narrow.filter };
  if (phase === "default") {
    const plan = await estimate(subset);
    assert.equal(plan.rows,10_000);
    assert.equal(plan.lexical_preparation,"cold");
    assert.equal(plan.single_input_exceeds_work_limit,true);
    assert.equal(plan.suggested_inputs,0);
    await assert.rejects(search(subset), e => e instanceof HpqlError && e.code === 413 && e.limitKind === "work");
    return { plan, rejected_by_work_limit:true };
  }
  const record: Record<string,unknown> = { lengths, cold:await estimate(full) };
  async function run(name:string,req:SearchRequest,reads:number,changed:number,phrase=true) {
    const start = performance.now();
    const first = await search(req);
    const first_ms = performance.now()-start;
    assert.equal(first.scope_admitted,true);
    assert.equal(first.text_rows_fetched,reads);
    assert.equal(first.text_rows_indexed,changed);
    assert.equal(first.text_rows_reused,first.eligible_keys-changed);
    const winner = first.results[0]!.hits[0]!;
    assert.equal(winner.id,1);
    assert.equal(winner.text_rank,phrase ? 1 : null);
    const { last,latency } = await measure(() => search(req), r => {
      assert(r.scope_cached);
      assert.equal(r.text_rows_fetched,0);
      assert.deepEqual(r.results,first.results);
    });
    record[name] = {first_ms,...latency,first:stats(first),last:stats(last)};
    return first.results;
  }
  const baseline = await run("archive",full,65_700,109_500);
  record.warm = await estimate(full);
  const conditions = await run("conditions",subset,0,0);
  assert.deepEqual(await run("next_day",{...subset,valid_at:3651},0,0),conditions);
  await pool.query("PUT activity {id:1,active:true};");
  assert.deepEqual(await run("other_table",full,0,0),baseline);
  const packet = { ...full, fields:["reversal","units"], family_limit:3,
    cost:{column:"units",profile:"fixture",budget:60,required:"reversal"} };
  const evidence = await search(packet);
  assert.equal(evidence.results[0]!.used_cost,60);
  const insertStart = performance.now();
  await pool.query("PUT originals {id:36501,rev:1,owner_id:2,visible:true};");
  const insert_ms = performance.now() - insertStart;
  const start = performance.now();
  const untouched = await search(packet);
  const first_ms = performance.now() - start;
  assert.deepEqual(untouched.results,evidence.results);
  assert.equal(untouched.dependency_checks,0);
  assert.equal(untouched.text_rows_fetched,0);
  record.unreferenced_parent = {insert_ms,first_ms,...stats(untouched)};
  await pool.query("UPDATE passages WHERE id=109500 SET body=$text;",{text:"other ".repeat(110)});
  assert.deepEqual(await run("excluded_edit",subset,0,0),conditions);
  record.partial = await estimate(full);
  assert.deepEqual(await run("archive_after_edit",full,1,1),baseline);
  await pool.query("UPDATE passages WHERE id=1 SET body=$text;",{text:"revised ".repeat(110)+" aurora rain fjord"});
  await run("phrase_edit",subset,1,1,false);
  // Isolate the subsequent parent change from the partially checked block.
  await search(full);
  await pool.query("UPDATE originals WHERE id=1 SET visible=false;");
  const withdrawn = await search(full);
  assert.equal(withdrawn.text_rows_fetched,0);
  assert.equal(withdrawn.dependency_checks,3);
  assert.equal(withdrawn.dependency_reused,109_497);
  assert(withdrawn.results[0]!.hits.every(h=>h.group!==1 && h.text_rank === null));
  record.withdrawn = stats(withdrawn);
  return record;
}

try {
  if (phase === "default") await setup();
  if (archive) {
    console.log(JSON.stringify(await archiveRun()));
  } else {
    // Rewind the row generator after loading the default-limit instance.
    seed = rowSeed;
    const truth = oracle();
    console.log(JSON.stringify(phase === "default" ? await defaults(truth) : await raised(truth)));
  }
} finally {
  await pool.close();
}

// Resolve the binding in the caller's project or the HPQL source checkout.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const sdk = 'sdk/node-embedded/package.json';
const require = createRequire(resolve(existsSync(sdk) ? sdk : 'package.json'));
const { Database } = require('@hpql/embedded');

function examples(file, language = 'hpql') {
  const source = readFileSync(new URL(`../${file}.md`, import.meta.url), 'utf8');
  const blocks = [...source.matchAll(/^```(\w+)\r?\n([\s\S]*?)^```\s*$/gm)]
    .filter(([, tag]) => tag === language)
    .map(([, , code]) => code);
  assert.ok(blocks.length, `Missing ${language} examples in ${file}`);
  return blocks;
}

const db = Database.inMemory();
try {
  for (const script of examples('SKILL')) db.executeBatch(script);
  assert.match(db.explain('GET orders WHERE user_id = 1 ORDER BY id DESC LIMIT 20 SELECT id, status;'),
    /\bby_user\b/);
  const user = db.queryOne(
    "GET users WHERE email = $email SELECT name, orders(WHERE status = 'paid') { id, total_cents };",
    { email: 'dev@example.org' },
  );
  assert.equal(user.name, 'Dee');
  assert.deepEqual(user.orders, [[10, 500]]);
  const page = db.execute('GET orders WHERE user_id = 1 ORDER BY id DESC LIMIT 1 SELECT id;');
  assert.deepEqual(page.rows, [{ id: 11 }]);
  assert.ok(page.nextCursor);
  assert.deepEqual(db.queryValues(
    'GET orders WHERE user_id = 1 ORDER BY id DESC AFTER $cursor LIMIT 1 SELECT id;',
    { cursor: page.nextCursor },
  ), [[10]]);

  for (const script of examples('references/language-and-sql')) db.executeBatch(script);
  assert.deepEqual(db.queryValues('GET lines SCAN SELECT subtotal;'), [[110]]);
  assert.throws(() => db.execute('PUT lines { qty: 0, cents: 100 };'), { code: 'CONSTRAINT' });
  assert.throws(() => db.execute('DELETE orders WHERE id = 10;'), { code: 'CONSTRAINT' });
  assert.equal(db.queryOne('GET users WHERE id = 2 SELECT id;'), null);

  for (const sql of examples('references/sqlite-compat', 'sql')) db.executeSqlBatch(sql);
  assert.deepEqual(db.queryValuesSql('SELECT rowid FROM docs_fts WHERE docs_fts MATCH ?', ['sky']), [[7]]);

  const guide = 'references/retrieval';
  for (const script of examples(guide)) db.executeBatch(script);
  const [search, walk] = examples(guide, 'json').map(code => JSON.parse(code));
  const { hits } = db.search('passages', search).results[0];
  assert.deepEqual(hits.map(hit => [hit.id, hit.group]), [[1, 10], [2, 20]]);
  assert.equal(hits[0].distance, 0);
  assert.equal(hits[0].text_rank, 1);
  assert.equal(hits[0].vector_rank, 1);
  const graph = db.queryOne('TRAVERSE edges $r;', { r: walk }).result;
  assert.deepEqual(graph.paths, [{ nodes: [1, 2], edges: [9] }]);

  db.queryOne('TRACK passages $r;', {
    r: { retention: 1000, version: 'version', visible: 'visible', history: true },
  });
  const { through } = db.queryOne('CHANGES passages $r;', { r: {} }).result;
  db.execute("UPDATE passages WHERE id = 1 SET version = 2, body = 'bright sky';");
  const poll = since => db.queryOne('CHANGES passages $r;', { r: { since } }).result;
  const changes = poll(through);
  assert.equal(changes.events.length, 1);
  assert.equal(changes.events[0].event.new_version, 2);
  assert.deepEqual(poll(changes.next).events, []);
  const previous = db.queryOne('HISTORY passages $r;', {
    r: { id: 1, as_of: through, fields: ['body', 'version'] },
  }).result;
  assert.deepEqual(previous.row, { body: 'blue sky', version: 1 });
  console.log('HPQL native, SQLite, search, graph and change feed examples passed.');
} finally {
  db.close();
}

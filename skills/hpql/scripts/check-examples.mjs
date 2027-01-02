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
  assert.match(db.explain('GET orders WHERE user_id = $1 ORDER BY id DESC LIMIT $2 SELECT id, status;', [1, 20]), /STREAM PAGE Desc/);
  assert.match(db.explain('UPDATE users WHERE id = 1 SET name = \'Dee\';'), /ACCESS users: PK_LOOKUP/);
  assert.match(db.explain('DELETE users WHERE id = 999;'), /ACCESS users: PK_LOOKUP/);
  assert.deepEqual(
    db.query("GET events_demo WHERE (seq, id) < (GET events_demo WHERE id = 'e2' SELECT seq, id) SELECT id, seq, meta ->> '$.kind' AS kind_text, CASE meta ->> '$.kind' WHEN 'ok' THEN 1 ELSE 0 END AS is_ok;"),
    [{ id: 'e1', seq: 1, kind_text: 'ok', is_ok: 1 }],
  );
  assert.deepEqual(
    db.queryOne('GET events_demo SCAN SELECT json_group_array(id ORDER BY seq DESC) AS ids, json_group_object(id, seq ORDER BY seq ASC) AS by_id;'),
    { ids: ['e2', 'e1'], by_id: { e1: 1, e2: 2 } },
  );
  assert.equal(db.query('GET json_tree(\'{"a":[1,2]}\') SELECT fullkey;').length, 4);

  // Composite-PK cursor pagination (#83)
  db.execute('PUT users { id: 2, email: \'two@example.org\', name: \'Two\' }, { id: 3, email: \'three@example.org\', name: \'Three\' };');
  db.execute('PUT memberships { org_id: 1, user_id: 1 }, { org_id: 1, user_id: 2 }, { org_id: 1, user_id: 3 };');
  const compP0 = db.execute('GET memberships SCAN LIMIT 2 SELECT org_id, user_id;');
  assert.equal(compP0.rows.length, 2);
  assert.ok(compP0.nextCursor);
  const compP1 = db.execute('GET memberships SCAN AFTER $1 LIMIT 2 SELECT org_id, user_id;', [compP0.nextCursor]);
  assert.deepEqual(compP1.rows, [{ org_id: 1, user_id: 3 }]);
  assert.equal(compP1.nextCursor, null);

  // Schema introspection (#85): SHOW CREATE TABLE, SHOW TRIGGERS, SHOW COLUMNS enum, and _hpql_* views
  const statusCol = db.query('SHOW COLUMNS FROM orders;').find(c => c.column === 'status');
  assert.equal(statusCol?.type, "enum('pending', 'paid')");
  assert.match(db.queryOne('SHOW CREATE TABLE orders;').create_table, /TABLE orders \{/);
  assert.equal(db.query('SHOW TRIGGERS ON orders;').length, 1);
  for (const script of examples('references/health-and-shutdown')) db.executeBatch(script);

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

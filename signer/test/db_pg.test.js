// The PostgreSQL side against a fake pg Client: the SQL it sends, the parameters, the mapping of the rows.  The real thing (the signer's role, RLS)
// is tests/run_signer_pg_test.sh.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PgDb } from '../lib/db_pg.js';

class FakeClient {
  static all = [];
  static script = () => ({ rows: [] });

  constructor(opts) {
    this.opts = opts;
    this.log = [];
    this.h = {};
    FakeClient.all.push(this);
  }

  on(ev, fn) { this.h[ev] = fn; }

  async connect() { this.connected = true; }

  async end() { this.ended = true; }

  async query(text, params) {
    this.log.push([text.replace(/\s+/g, ' ').trim(), params]);
    return FakeClient.script(text, params, this);
  }
}

async function open(schema, script) {
  FakeClient.all = [];
  FakeClient.script = script ?? ((text) => (/to_regclass/.test(text) ? { rows: [{ ok: true }] } : { rows: [] }));
  const fatal = [];
  const db = new PgDb({ Client: FakeClient, conn: { database: 'x' }, schema, onFatal: (e) => fatal.push(e) });
  await db.open();
  const [main, listener] = FakeClient.all;
  main.log.length = 0;
  return { db, main, listener, fatal };
}
const last = (c) => c.log[c.log.length - 1];

test('open: schema, the tables are checked, LISTEN karidns_changes on a connection of its own', async () => {
  FakeClient.all = [];
  FakeClient.script = (text) => (/to_regclass/.test(text) ? { rows: [{ ok: true }] } : { rows: [] });
  const db = new PgDb({ Client: FakeClient, conn: { database: 'x' }, schema: 'karidns' });
  await db.open();
  const [main, listener] = FakeClient.all;
  assert.equal(main.opts.database, 'x');
  assert.equal(main.log[0][0], 'SET search_path TO "karidns"');
  assert.equal(listener.log[0][0], 'SET search_path TO "karidns"');
  assert.deepEqual(main.log.filter(([t, p]) => /to_regclass/.test(t) && p).map(([, p]) => p[0]), ['karidns_signer_state', 'karidns_key_requests', 'karidns_changes']);
  assert.equal(last(listener)[0], 'LISTEN karidns_changes');
  // 0.7: the column signed_generation (and karidns_zone_state) are looked for; with them there is nothing to warn about
  assert.ok(main.log.some(([t]) => /attname = 'signed_generation'/.test(t) && /to_regclass\('karidns_zone_state'\) IS NOT NULL/.test(t)));
  assert.equal(db.hasGeneration, true);
  assert.equal(db.missingGeneration, null);
  const t = await open(undefined);
  assert.ok(!FakeClient.all.some((c) => c.log.some(([q]) => /search_path/.test(q))));
  void t;
});

test('open: a missing table is explained, with the schema', async () => {
  FakeClient.all = [];
  FakeClient.script = (text, params) => (/to_regclass/.test(text) ? { rows: [{ ok: params[0] !== 'karidns_key_requests' }] } : { rows: [] });
  const db = new PgDb({ Client: FakeClient, conn: {}, schema: 'ks' });
  await assert.rejects(db.open(), /table karidns_key_requests does not exist \(apply db\/karidns_ext\.pgsql\.sql in the schema ks\)/);
  const db2 = new PgDb({ Client: FakeClient, conn: {} });
  await assert.rejects(db2.open(), /does not exist \(apply db\/karidns_ext\.pgsql\.sql\)$/);
});

test('open: a database without karidns_signer_state.signed_generation (0.6): the older rule, and the warning names the file to apply', async () => {
  FakeClient.all = [];
  FakeClient.script = (text) => (/to_regclass/.test(text) ? { rows: [{ ok: !/signed_generation/.test(text) }] } : { rows: [] });
  const db = new PgDb({ Client: FakeClient, conn: {}, schema: 'ks' });
  await db.open();
  assert.equal(db.hasGeneration, false);
  assert.match(db.missingGeneration, /karidns_signer_state has no column signed_generation \(a database made before 0\.7: apply db\/karidns_ext\.pgsql\.sql again in the schema ks; the signer uses it from its next catch-up scan\)/);
  assert.match(db.missingGeneration, /misses a writer whose transaction began before a signature and committed after it/);
});

test('a connection error is fatal', async () => {
  const { main, listener, fatal } = await open(undefined);
  main.h.error(new Error('connection lost'));
  listener.h.error(new Error('connection lost too'));
  assert.equal(fatal.length, 2);
});

test('zone lock: an advisory lock per schema and zone, the schema as the server resolves it', async () => {
  // 0.7 (external audit F-48): the key took the configured spelling, so `schema` unset and `schema = public` locked the same zone under two keys
  for (const schema of ['ks', undefined]) {
    const { db, main } = await open(schema);
    FakeClient.script = () => ({ rows: [{ ok: true }] });
    assert.equal(await db.tryLock(42), true);
    assert.deepEqual(last(main), ["SELECT pg_try_advisory_lock(hashtextextended('karidns-signer:' || coalesce(current_schema(), '') || ':' || $1::text, 0)) AS ok", [42]]);
    await db.unlock(42);
    assert.deepEqual(last(main), ["SELECT pg_advisory_unlock(hashtextextended('karidns-signer:' || coalesce(current_schema(), '') || ':' || $1::text, 0))", [42]]);
    FakeClient.script = () => ({ rows: [{ ok: false }] });
    assert.equal(await db.tryLock(43), false);
  }
});

test('metadata and keys', async () => {
  const { db, main } = await open();
  FakeClient.script = () => ({ rows: [{ kind: 'PRESIGNED', content: '1' }, { kind: 'NSEC3PARAM', content: '1 0 0 -' }, { kind: 'X-KARIDNS-SIGNER', content: '1' }] });
  assert.deepEqual(await db.getMeta(5), { signer: true, presigned: true, nsec3param: '1 0 0 -' });
  assert.deepEqual(last(main)[1], [5]);
  FakeClient.script = () => ({ rows: [{ kind: 'X-KARIDNS-SIGNER', content: '0' }, { kind: 'PRESIGNED', content: '0' }] });
  assert.deepEqual(await db.getMeta(5), { signer: false, presigned: false, nsec3param: null });
  FakeClient.script = () => ({ rows: [{ id: 1, flags: 257, active: true, published: true, content: 'A' }, { id: 2, flags: 256, active: false, published: null, content: 'B' }, { id: 3, flags: 256, active: null, published: false, content: 'C' }] });
  assert.deepEqual((await db.getKeys(5)).map((k) => [k.flags, k.active, k.published]), [[257, true, true], [256, false, true], [256, false, false]]);
});

test('insertKeys: one statement with arrays, and the transaction id as the write id', async () => {
  const { db, main } = await open();
  FakeClient.script = () => ({ rows: [{ xid: '9001', ids: '12,13' }] });
  const w = await db.insertKeys(7, [{ flags: 257, content: 'K1' }, { flags: 256, content: 'K2' }], 5);
  assert.deepEqual(w, { xid: '9001', seq_first: null, seq_last: null, ids: [12, 13] });
  const [text, params] = last(main);
  assert.match(text, /k AS \(INSERT INTO cryptokeys \(domain_id, flags, active, published, content\) SELECT \$1, f, true, true, c FROM unnest\(\$2::int\[\], \$3::text\[\]\) AS t\(f, c\) WHERE \(SELECT go FROM ok\) RETURNING id\)/);
  // review W1-L1: the note goes into the pending request in the same statement as the keys (all or none)
  assert.match(text, /n AS \(UPDATE karidns_key_requests SET message = coalesce\(\$6::text, \$5::text \|\| \(SELECT ids FROM ids\)\), state = CASE WHEN \$6::text IS NULL THEN state ELSE 'done' END, done_at = CASE WHEN \$6::text IS NULL THEN done_at ELSE now\(\) END WHERE id = \$4 AND state = 'pending' AND \(SELECT go FROM ok\) RETURNING 1\)/);
  // 0.7 (F-49): only while the request is pending and names no stored keys
  assert.match(text, /ok AS \(SELECT \$4::bigint IS NULL OR EXISTS \(SELECT 1 FROM r WHERE state = 'pending' AND strpos\(coalesce\(message, ''\), \$5::text\) = 0\) AS go\)/);
  assert.deepEqual(params, [7, [257, 256], ['K1', 'K2'], 5, 'stored keys: cryptokeys ', null]);
  // 0.7 (F-49): a request of kind add is answered by the statement that inserts its key
  await db.insertKeys(7, [{ flags: 256, content: 'K3' }], 6, 'key 1 added');
  assert.deepEqual(last(main)[1].slice(3), [6, 'stored keys: cryptokeys ', 'key 1 added']);
  // a retry after a commit whose reply was lost: nothing inserted, the ids of the note
  FakeClient.script = () => ({ rows: [{ xid: '9002', ids: null, go: false, msg: 'stored keys: cryptokeys 12,13' }] });
  assert.deepEqual(await db.insertKeys(7, [{ flags: 257, content: 'K1' }], 5), { xid: null, seq_first: null, seq_last: null, ids: [12, 13], already: true });
  FakeClient.script = () => ({ rows: [] });
  assert.deepEqual(await db.insertKeys(7, []), { xid: null, seq_first: null, seq_last: null, ids: [] });
  assert.equal(last(main)[1][3], null, 'no request: nothing is noted');
  FakeClient.script = (t) => (/strpos/.test(t) ? { rows: [{ message: 'stored keys: cryptokeys 12,13' }] } : { rows: [] });
  assert.equal(await db.storedKeysNote(7), 'stored keys: cryptokeys 12,13');
  assert.deepEqual(last(main), ["SELECT message FROM karidns_key_requests WHERE domain_id = $1 AND kind = 'enable' AND strpos(message, $2::text) > 0 ORDER BY id DESC LIMIT 1", [7, 'stored keys: cryptokeys ']]);
  FakeClient.script = () => ({ rows: [] });
  assert.equal(await db.storedKeysNote(7), null);
});

test('key requests and state', async () => {
  const { db, main } = await open();
  FakeClient.script = () => ({ rows: [{ id: 1, domainId: 2, zone: 'a.test', kind: 'enable', algorithm: 13, bits: null, keyType: 'csk', nsec: null }] });
  assert.equal((await db.pendingRequests(10))[0].zone, 'a.test');
  assert.deepEqual(last(main)[1], [10]);
  await db.finishRequest(3, 'done', 'ok');
  // 0.7 (F-17): a failure keeps the note of the keys an earlier step stored (the SQL is run against PostgreSQL by tests/run_signer_pg_sql_test.sh)
  assert.deepEqual(last(main), [`UPDATE karidns_key_requests SET state = $2::text, message = CASE WHEN $2::text = 'failed' AND strpos(coalesce($3::text, ''), $4::text) = 0 AND substring(message from $5::text) IS NOT NULL THEN $6::text || substring(message from $5::text) || $7::text || coalesce($3::text, '') ELSE $3::text END, done_at = now() WHERE id = $1 AND state = 'pending'`,
    [3, 'done', 'ok', 'stored keys: cryptokeys ', '(stored keys: cryptokeys [0-9]+(,[0-9]+)*)', 'the zone is not signed, the new keys are kept (', '; a new enable request of the zone signs with them): ']]);
  FakeClient.script = () => ({ rows: [{ domainId: 2, zone: 'a.test', attempts: 1 }] });
  assert.equal((await db.dueZones(1700000000, 8)).length, 1);
  assert.deepEqual(last(main)[1], [1700000000, 8]);
  await db.recordSuccess(2, { signedAt: 10, serial: 5, minExpire: 99, nextDue: 50, durationMs: 7 });
  // 0.7 (F-69): signed_at from the server's clock, the one of karidns_changes.changed_at (not the signer's signedAt)
  assert.deepEqual(last(main)[1], [2, 5, 99, 50, 7, null]);
  assert.match(last(main)[0], /VALUES \(\$1, to_timestamp\(extract\(epoch FROM now\(\)\)::bigint \+ 1\), \$2,/);
  assert.match(last(main)[0], /ON CONFLICT \(domain_id\) DO UPDATE SET signed_at = excluded\.signed_at/);
  // 0.7: the generation the signature left (karidns-zone import --signer), written and replaced with the row (null: the import gave none)
  await db.recordSuccess(2, { signedAt: 10, serial: 6, minExpire: 99, nextDue: 50, durationMs: 7, generation: 42 });
  assert.deepEqual(last(main)[1], [2, 6, 99, 50, 7, 42]);
  assert.match(last(main)[0], /last_duration_ms, signed_generation\) VALUES \(.*, \$5, \$6::bigint\)/);
  assert.match(last(main)[0], /last_duration_ms = excluded\.last_duration_ms, signed_generation = excluded\.signed_generation$/);
  db.hasGeneration = false;                       // (a database without the column: the statement of 0.6)
  await db.recordSuccess(2, { signedAt: 10, serial: 6, minExpire: 99, nextDue: 50, durationMs: 7, generation: 42 });
  assert.deepEqual(last(main)[1], [2, 6, 99, 50, 7]);
  assert.doesNotMatch(last(main)[0], /signed_generation/);
  db.hasGeneration = true;
  await db.dropState(2);
  assert.deepEqual(last(main), ['DELETE FROM karidns_signer_state WHERE domain_id = $1', [2]]);
});

test('recordFailure: attempts + 1 and the backoff for the new count, in one statement (review W1-L2)', async () => {
  const { db, main } = await open();
  FakeClient.script = (t) => (/RETURNING attempts/.test(t) ? { rows: [{ attempts: 3 }] } : { rows: [] });
  assert.equal(await db.recordFailure(4, { error: 'boom', nextDue: (n) => 1000 + n, durationMs: 3 }), 3);
  // the read and the write are one statement: no SELECT first (the zone's lock is not held any more when the result is recorded)
  assert.equal(main.log.length, 1);
  const [text, params] = last(main);
  assert.match(text, /^INSERT INTO karidns_signer_state AS s .* VALUES \(\$1, to_timestamp\(\(\$2::float8\[\]\)\[1\]\), 1, \$3, \$4\) ON CONFLICT \(domain_id\) DO UPDATE SET attempts = s\.attempts \+ 1, next_due = to_timestamp\(\(\$2::float8\[\]\)\[least\(s\.attempts \+ 1, 16\)\]\),.* RETURNING attempts$/);
  assert.deepEqual(params, [4, Array.from({ length: 16 }, (_, i) => 1001 + i), 'boom', 3]);
  FakeClient.script = (t) => (/RETURNING attempts/.test(t) ? { rows: [{ attempts: 1 }] } : { rows: [] });
  assert.equal(await db.recordFailure(4, { error: 'again', nextDue: (n) => n }), 1);
  assert.deepEqual(last(main)[1].slice(2), ['again', null]);
});

test('markDue goes in chunks, never later than it is', async () => {
  const { db, main } = await open();
  await db.markDue(Array.from({ length: 12001 }, (_, i) => i + 1), 1234);
  assert.equal(main.log.length, 3);
  assert.equal(main.log[0][1][0].length, 5000);
  assert.equal(main.log[2][1][0].length, 2001);
  assert.equal(main.log[0][1][1], 1234);
  assert.match(main.log[0][0], /least\(karidns_signer_state\.next_due, excluded\.next_due\)/);
  assert.match(main.log[0][0], /FROM domains d WHERE d\.id = ANY/);
});

test('catch-up and signer zones', async () => {
  const { db, main } = await open();
  let n = 0;
  let gen = true;                                 // what the look for signed_generation answers
  FakeClient.script = (t) => (/attname = 'signed_generation'/.test(t) ? { rows: [{ ok: gen }] }
    : { rows: ++n === 1 ? [{ id: 1 }, { id: 2 }] : n === 2 ? [{ id: 2 }, { id: 3 }] : [{ id: 4 }] });
  assert.deepEqual((await db.catchUp()).sort(), [1, 2, 3, 4]);
  // 0.7: every scan looks for the column again (a column added while the signer runs is used from the next scan on)
  assert.match(main.log.shift()[0], /attname = 'signed_generation'/);
  assert.match(main.log[0][0], /NOT EXISTS \(SELECT 1 FROM karidns_signer_state/);
  // 0.7: changed since the signature = another generation than signed_generation; the time rule only for a row without it
  assert.match(main.log[1][0], /WHERE s\.signed_generation IS NOT NULL AND coalesce\(\(SELECT z\.generation FROM karidns_zone_state z WHERE z\.domain_id = s\.domain_id\), 0\) <> s\.signed_generation UNION /);
  assert.match(main.log[1][0], /WHERE s\.signed_generation IS NULL AND s\.signed_at IS NOT NULL AND c\.changed_at > extract\(epoch FROM s\.signed_at\)/);
  assert.match(main.log[2][0], /split_part\(r\.content, ' ', 3\)::bigint END <> s\.signed_serial/);
  // 0.7 (F-16): no out-of-range cast of a long word, and a disabled SOA row is not the zone's
  assert.match(main.log[2][0], /~ '\^\[0-9\]\{1,10\}\$'/);
  assert.match(main.log[2][0], /AND NOT coalesce\(r\.disabled, false\)/);
  main.log.length = 0;
  gen = false;                                    // (a database without the column: the time rule for every row, as before 0.7, and the warning)
  n = 0;
  await db.catchUp();
  assert.equal(db.hasGeneration, false);
  assert.match(db.missingGeneration, /the signer uses it from its next catch-up scan/);
  main.log.shift();
  assert.match(main.log[1][0], /^SELECT DISTINCT s\.domain_id AS id FROM karidns_signer_state s JOIN karidns_changes c ON c\.domain_id = s\.domain_id WHERE s\.signed_at IS NOT NULL AND c\.changed_at > extract\(epoch FROM s\.signed_at\)$/);
  gen = true;                                     // the column was added while the signer ran: the next scan uses it
  await db.catchUp();
  assert.equal(db.hasGeneration, true);
  assert.equal(db.missingGeneration, null);
  main.log.length = 0;
  FakeClient.script = () => ({ rows: [{ id: 9, name: 'z.test' }] });
  assert.deepEqual(await db.signerZones(Array.from({ length: 5001 }, (_, i) => i)), [{ id: 9, name: 'z.test' }, { id: 9, name: 'z.test' }]);
  assert.equal(main.log.length, 2);
});

test('the change log: the cursor is the xmin of a snapshot, rows are handed out once', async () => {
  const { db, main } = await open();
  FakeClient.script = () => ({ rows: [{ x: '500' }] });
  assert.equal(await db.changesStart(), '500');
  assert.match(last(main)[0], /pg_snapshot_xmin\(pg_current_snapshot\(\)\)::text/);
  const rows1 = [{ xmin: '510', seq: '1', domainId: 4, xid: '505' }, { xmin: '510', seq: '2', domainId: 5, xid: '512' }];
  FakeClient.script = () => ({ rows: rows1 });
  let r = await db.changesSince('500');
  assert.deepEqual(r.rows, [{ domainId: 4, seq: 1, xid: '505' }, { domainId: 5, seq: 2, xid: '512' }]);
  assert.equal(r.cursor, '510');
  assert.equal(r.gap, false);
  assert.deepEqual(last(main)[1], ['500']);
  // the next poll sees the rows of the open transaction (xid >= cursor) again, and one new one: only the new one is new
  FakeClient.script = () => ({ rows: [{ xmin: '513', seq: '2', domainId: 5, xid: '512' }, { xmin: '513', seq: '3', domainId: 6, xid: '513' }] });
  r = await db.changesSince('510');
  assert.deepEqual(r.rows, [{ domainId: 6, seq: 3, xid: '513' }]);
  // once the cursor passes a row's transaction it is forgotten
  assert.ok(db.seen.has('3') && !db.seen.has('1'));
  FakeClient.script = () => ({ rows: [{ xmin: '600', seq: null, domainId: null, xid: null }] });
  r = await db.changesSince('513');
  assert.deepEqual(r.rows, []);
  assert.equal(db.seen.size, 0);
  assert.equal(r.cursor, '600');
});

test('0.7: the change log is read in pages, the cursor moves when a drain ends, a pruned log is a gap (external audit F-50)', async () => {
  const { db, main } = await open();
  db.changesPage = 2;
  let log = [{ seq: 1, xid: '505', d: 4 }, { seq: 2, xid: '506', d: 5 }, { seq: 3, xid: '507', d: 6 }];
  let xmin = '510';
  FakeClient.script = (text, p) => {
    if (/min\(seq\)/.test(text)) return { rows: [{ mn: log.length ? String(Math.min(...log.map((r) => r.seq))) : null, below: log.some((r) => BigInt(r.xid) < BigInt(p[0])) }] };
    const w = log.filter((r) => BigInt(r.xid) >= BigInt(p[0]) && r.seq > Number(p[1])).slice(0, p[2]);
    return { rows: w.length ? w.map((r) => ({ xmin, seq: String(r.seq), domainId: r.d, xid: r.xid })) : [{ xmin, seq: null, domainId: null, xid: null }] };
  };
  let r = await db.changesSince('500');
  assert.match(main.log.at(-2)[0], /WHERE xid >= \$1::xid8 AND seq > \$2::bigint ORDER BY seq LIMIT \$3/);
  assert.deepEqual(main.log.at(-2)[1], ['500', '0', 2]);
  assert.deepEqual([r.rows.map((x) => x.seq), r.more, r.cursor, r.gap], [[1, 2], true, '500', false], 'a full page: more, the cursor stays');
  xmin = '520';
  r = await db.changesSince('500');
  assert.deepEqual(last(main)[1], ['500', '2', 2], 'the next page starts after the last seq');
  assert.deepEqual([r.rows.map((x) => x.seq), r.more, r.cursor], [[3], false, '510'], 'the drain ends: the xmin of its first page');
  r = await db.changesSince('510');
  assert.deepEqual([r.rows, r.more, r.cursor, r.gap], [[], false, '520', false]);
  // the log was pruned past the cursor: rows, none below it, the first seq is not 1
  log = [{ seq: 40, xid: '525', d: 7 }];
  xmin = '530';
  r = await db.changesSince('520');
  assert.deepEqual([r.rows.map((x) => x.seq), r.gap], [[40], true]);
  r = await db.changesSince('999');
  assert.equal(r.gap, true, 'a cursor from the future');
});

test('waiting for a change: a notification wakes it, so does the timeout, close releases every waiter', async () => {
  const { db, listener } = await open();
  const t0 = Date.now();
  const w = db.waitForChange(60000);
  listener.h.notification({ channel: 'karidns_changes' });
  await w;
  assert.ok(Date.now() - t0 < 5000);
  await db.waitForChange(10);
  const w2 = db.waitForChange(60000);
  await db.close();
  await w2;
  assert.ok(listener.ended);
  assert.equal(db.c, null);
  await db.close();
});

test('queries run one after the other, and a failed one does not stop the queue', async () => {
  const { db } = await open();
  const order = [];
  FakeClient.script = async (t, p) => {
    order.push(`start ${p[0]}`);
    await new Promise((r) => setTimeout(r, p[0] === 1 ? 20 : 1));
    order.push(`end ${p[0]}`);
    if (p[0] === 2) throw new Error('query failed');
    return { rows: [{ ok: true }] };
  };
  const results = await Promise.allSettled([db.query('x', [1]), db.query('x', [2]), db.query('x', [3])]);
  assert.deepEqual(order, ['start 1', 'end 1', 'start 2', 'end 2', 'start 3', 'end 3']);
  assert.deepEqual(results.map((r) => r.status), ['fulfilled', 'rejected', 'fulfilled']);
});

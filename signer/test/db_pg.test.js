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
  // 0.7: the column signed_generation (and karidns_zone_state) are looked for
  assert.ok(main.log.some(([t]) => /attname = 'signed_generation'/.test(t) && /to_regclass\('karidns_zone_state'\) IS NOT NULL/.test(t)));
  // 0.8: the column last_warning: without it the signer works and says what to apply
  assert.equal(db.noNotice, null);
  const old = await open(undefined, (text) => (/last_warning/.test(text) ? { rows: [{ ok: false }] } : /to_regclass/.test(text) ? { rows: [{ ok: true }] } : { rows: [] }));
  assert.match(old.db.noNotice, /no column last_warning: apply db\/karidns_ext\.pgsql\.sql again/);
  await old.db.recordNotice(2, 'careful');
  assert.equal(old.main.log.length, 0);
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

test('open: a database without karidns_signer_state.signed_generation (made before 0.7): the signer refuses to start and names the file to apply', async () => {
  FakeClient.all = [];
  FakeClient.script = (text) => (/to_regclass/.test(text) ? { rows: [{ ok: !/signed_generation/.test(text) }] } : { rows: [] });
  const db = new PgDb({ Client: FakeClient, conn: {}, schema: 'ks' });
  await assert.rejects(db.open(), /karidns_signer_state has no column signed_generation, or karidns_zone_state is missing \(a database made before 0\.7\): apply db\/karidns_ext\.pgsql\.sql again in the schema ks$/);
});

test('a statement and the wait for a lock have an end; a server that does not answer at all ends the connection and is fatal', async () => {
  FakeClient.all = [];
  FakeClient.script = (text) => (/to_regclass/.test(text) ? { rows: [{ ok: true }] } : { rows: [] });
  const fatal = [];
  const db = new PgDb({ Client: FakeClient, conn: { database: 'x' }, onFatal: (e) => fatal.push(e.message) });
  await db.open();
  const [main, listener] = FakeClient.all;
  const sent = main.log.map(([t]) => t);
  assert.ok(sent.includes('SET statement_timeout = 900000') && sent.includes('SET lock_timeout = 60000'), sent.join('; '));
  for (const c of [main, listener]) assert.deepEqual([c.opts.database, c.opts.keepAlive, c.opts.keepAliveInitialDelayMillis, c.opts.query_timeout], ['x', true, 60000, 960000]);
  FakeClient.script = () => { throw new Error('canceling statement due to statement timeout'); };
  await assert.rejects(db.dropState(1), /statement timeout/);
  assert.deepEqual([fatal, main.ended], [[], undefined], 'an error of the server: the connection stays');
  FakeClient.script = () => { throw new Error('Query read timeout'); };
  await assert.rejects(db.dropState(1), /Query read timeout/);
  assert.deepEqual([fatal, main.ended], [['the database did not answer in time'], true]);
  main.end = async () => { throw new Error('gone'); };                    // (nobody waits for the end)
  await assert.rejects(db.dropState(1), /Query read timeout/);
  // the end of the connections waits for the server too: not without an end
  assert.deepEqual([main.opts.connectionTimeoutMillis, listener.opts.connectionTimeoutMillis], [60000, 60000]);
  db.limits.end = 50;
  let destroyed = 0;
  listener.end = () => new Promise(() => {});
  for (const c of [main, listener]) c.connection = { stream: { destroy: () => { destroyed++; } } };
  await db.close();
  assert.equal(destroyed, 2);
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
  // the same kind twice (upper(kind) matches both spellings): any row that is 1 counts, in either order (the loader, catchUp and the views read it so)
  for (const rows of [[{ kind: 'X-KARIDNS-SIGNER', content: '1' }, { kind: 'X-KARIDNS-SIGNER', content: '0' }, { kind: 'PRESIGNED', content: '1' }, { kind: 'PRESIGNED', content: '0' }],
    [{ kind: 'X-KARIDNS-SIGNER', content: '0' }, { kind: 'X-KARIDNS-SIGNER', content: '1' }, { kind: 'PRESIGNED', content: '0' }, { kind: 'PRESIGNED', content: '1' }]]) {
    FakeClient.script = () => ({ rows });
    assert.deepEqual(await db.getMeta(5), { signer: true, presigned: true, nsec3param: null });
  }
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
  // 0.7 (F-69): signed_at from the server's clock (not the signer's signedAt)
  assert.deepEqual(last(main)[1], [2, 5, 99, 50, 7, null]);
  assert.match(last(main)[0], /VALUES \(\$1, to_timestamp\(extract\(epoch FROM now\(\)\)::bigint \+ 1\), \$2,/);
  assert.match(last(main)[0], /ON CONFLICT \(domain_id\) DO UPDATE SET signed_at = excluded\.signed_at/);
  // 0.7: the generation the signature left (karidns-zone import --signer), written and replaced with the row (null: the import gave none)
  await db.recordSuccess(2, { signedAt: 10, serial: 6, minExpire: 99, nextDue: 50, durationMs: 7, generation: 42 });
  assert.deepEqual(last(main)[1], [2, 6, 99, 50, 7, 42]);
  assert.match(last(main)[0], /last_duration_ms, signed_generation\) VALUES \(.*, \$5, \$6::bigint\)/);
  assert.match(last(main)[0], /last_duration_ms = excluded\.last_duration_ms, signed_generation = excluded\.signed_generation$/);
  await db.recordNotice(2, 'careful');
  assert.deepEqual(last(main), ['UPDATE karidns_signer_state SET last_warning = $2 WHERE domain_id = $1 AND last_warning IS DISTINCT FROM $2', [2, 'careful']]);
  await db.dropState(2);
  assert.deepEqual(last(main), ['DELETE FROM karidns_signer_state WHERE domain_id = $1', [2]]);
});

test('the state of a signature and its reload request are one statement; what the servers have applied, a row per server', async () => {
  const { db, main } = await open();
  FakeClient.script = (text) => (/INSERT INTO karidns_reload_requests/.test(text) ? { rows: [{ g: '12' }] } : /FROM karidns_zone_state/.test(text) ? { rows: [{ g: '9' }] }
    : /last_warning/.test(text) ? { rows: [{ domainId: '2', zone: 'a.test', generation: '7', serial: '4', warning: 'x' }] } : { rows: [{ server_id: 'ns1', generation: '11', ok: false, failed_zones: 'a.test.: x' }] });
  assert.equal(await db.recordSigned(2, 5, 42, 'a.test'), 12);
  assert.match(last(main)[0], /^WITH s AS \(INSERT INTO karidns_signer_state .*signed_generation = excluded\.signed_generation RETURNING domain_id\) INSERT INTO karidns_reload_requests/s);
  assert.deepEqual(last(main)[1], [2, 5, 42, 'a.test']);
  assert.equal(await db.requestReload('a.test'), 12);
  assert.deepEqual(last(main)[1], ['a.test']);
  assert.equal(await db.zoneGeneration(2), 9);
  assert.deepEqual(await db.reloadsWaiting('note'), [{ domainId: 2, zone: 'a.test', generation: 7, serial: 4, warning: 'x' }]);
  db.noNotice = 'no column';
  assert.deepEqual(await db.reloadsWaiting('note'), []);
  db.noRequests = true;
  assert.equal(await db.requestReload('a.test'), null);
  assert.equal(await db.recordSigned(2, 5, 42, 'a.test'), null);
  assert.deepEqual(last(main)[1], [2, 5, 42]);
  assert.deepEqual(await db.serverStatus(), [{ serverId: 'ns1', generation: 11, ok: false, failedZones: 'a.test.: x' }]);
  assert.match(last(main)[0], /FROM karidns_server_status/);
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
  FakeClient.script = () => ({ rows: ++n === 1 ? [{ id: 1 }, { id: 2 }] : n === 2 ? [{ id: 2 }, { id: 3 }] : [{ id: 4 }] });
  assert.deepEqual((await db.catchUp()).sort(), [1, 2, 3, 4]);
  assert.match(main.log[0][0], /NOT EXISTS \(SELECT 1 FROM karidns_signer_state/);
  // 0.7: changed since the signature = no signed_generation (a row of before 0.7) or another generation, for a zone that was signed; no comparison of times
  assert.match(main.log[1][0], /WHERE s\.signed_serial IS NOT NULL AND \(s\.signed_generation IS NULL OR coalesce\(\(SELECT z\.generation FROM karidns_zone_state z WHERE z\.domain_id = s\.domain_id\), 0\) <> s\.signed_generation\)$/);
  assert.doesNotMatch(main.log[1][0], /changed_at|signed_at/);
  assert.match(main.log[2][0], /split_part\(r\.content, ' ', 3\)::bigint END <> s\.signed_serial/);
  // 0.7 (F-16): no out-of-range cast of a long word, and a disabled SOA row is not the zone's
  assert.match(main.log[2][0], /~ '\^\[0-9\]\{1,10\}\$'/);
  assert.match(main.log[2][0], /AND r\.disabled = false AND lower\(r\.name\)/);   // (R3 sandbox-drivers#1: a NULL disabled is a disabled row, as the loader reads it)
  assert.doesNotMatch(main.log[2][0], /coalesce\(r\.disabled/);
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
  assert.match(main.log.at(-2)[0], /WHERE xid >= \$1::xid8 AND seq > \$2::bigint AND \(NOT \(SELECT ok FROM k\) OR seq > \$4::bigint OR .* ORDER BY seq LIMIT \$3/);
  assert.deepEqual(main.log.at(-2)[1], ['500', '0', 2, '0', null, null], 'nothing handed out before: every row (hw 0, no snapshot)');
  assert.deepEqual([r.rows.map((x) => x.seq), r.more, r.cursor, r.gap], [[1, 2], true, '500', false], 'a full page: more, the cursor stays');
  xmin = '520';
  r = await db.changesSince('500');
  assert.deepEqual(last(main)[1], ['500', '2', 2, '0', null, null], 'the next page starts after the last seq');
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

// the parameters of the last read of the change log (the gap check may come after it)
const cq = (c) => c.log.filter(([t]) => /pg_snapshot_xip/.test(t)).at(-1)[1];

// a fake karidns_changes that applies the visibility rules: rows of transactions in `open` are not seen, the snapshot is xmin:xmax:xip
function snapLog() {
  const s = { log: [], open: new Set(), next: 600, queries: 0, served: 0, ident: 'S:1:0/1', epoch: 'E1' };
  s.xmin = () => String(s.open.size ? Math.min(...[...s.open].map(Number)) : s.next);
  s.snap = () => `${s.xmin()}:${s.next}:${[...s.open].sort().join(',')}`;
  const seenBy = (snap, xid) => {
    const [xn, xx, xip] = snap.split(':');
    const x = BigInt(xid);
    return x < BigInt(xn) || (x < BigInt(xx) && !xip.split(',').includes(xid));
  };
  s.script = (text, p) => {
    if (/min\(seq\)/.test(text)) return { rows: [{ mn: '1', below: true }] };
    s.queries++;
    const ok = p[5] !== null && p[5] === s.ident;                // (the kept position is used only on the server it was read on)
    const w = s.log.filter((r) => !s.open.has(r.xid) && BigInt(r.xid) >= BigInt(p[0]) && r.seq > Number(p[1])
      && (!ok || r.seq > Number(p[3]) || (p[4] !== null && !seenBy(p[4], r.xid)))).slice(0, p[2]);
    s.served += w.length;
    const xmin = s.xmin(), snap = s.snap(), ident = s.ident, epoch = s.epoch;
    return { rows: w.length ? w.map((r) => ({ xmin, snap, ident, epoch, ok, seq: String(r.seq), domainId: r.d, xid: r.xid })) : [{ xmin, snap, ident, epoch, ok, seq: null, domainId: null, xid: null }] };
  };
  return s;
}

test('0.7: a long transaction holds the cursor, but the rows handed out are not read again (external audit F-50)', async () => {
  const { db, main } = await open();
  const s = snapLog();
  FakeClient.script = s.script;
  // xid 600 is open and took seq 1; 601 and 602 committed (seq 2, 3)
  s.open.add('600');
  s.log.push({ seq: 1, xid: '600', d: 10 }, { seq: 2, xid: '601', d: 11 }, { seq: 3, xid: '602', d: 12 });
  s.next = 603;
  let r = await db.changesSince('600');
  assert.deepEqual([r.rows.map((x) => x.seq), r.cursor], [[2, 3], '600'], 'the committed rows; the cursor stays at the open transaction');
  s.served = 0;
  for (let i = 0; i < 3; i++) {
    r = await db.changesSince(r.cursor);
    assert.deepEqual(r.rows, []);
    assert.deepEqual(cq(main).slice(3), ['3', '600:603:600', 'S:1:0/1'], 'the next drain names what was handed out: seq up to 3, the snapshot and the server it was read on');
  }
  assert.equal(s.served, 0, 'polls while the transaction stays open read no row again (before: seq 2 and 3 at every poll)');
  assert.match(main.log.filter(([t]) => /pg_snapshot_xip/.test(t)).at(-1)[0], /pg_control_checkpoint\(\)/, 'the identity is read with the snapshot');
  // crash recovery (it ends with a checkpoint), a restart, a failover: the identity of the server changed, so the kept position is not used
  s.ident = 'S:1:0/2';
  s.served = 0;
  r = await db.changesSince(r.cursor);
  assert.equal(s.served, 2, 'another identity: every row from the cursor again (seq 2 and 3)');
  assert.equal(db.done.ident, 'S:1:0/2');
  s.served = 0;
  r = await db.changesSince(r.cursor);
  assert.equal(s.served, 0, '...and kept again for it');
  // a new commit is read, once
  s.log.push({ seq: 4, xid: '603', d: 13 });
  s.next = 604;
  r = await db.changesSince(r.cursor);
  assert.deepEqual(r.rows.map((x) => x.seq), [4]);
  // the open transaction commits: its row (seq 1, below everything handed out) is read, because the snapshot had seen it running
  s.open.delete('600');
  s.served = 0;
  r = await db.changesSince(r.cursor);
  assert.deepEqual([r.rows.map((x) => x.seq), r.cursor, s.served], [[1], '604', 1]);
  // a drain that ends in a gap forgets what it knew: the next one reads every row from its cursor
  db.done = { cursor: '604', hw: '4', snap: '604:604:' };
  FakeClient.script = (text, p) => (/min\(seq\)/.test(text) ? { rows: [{ mn: '7', below: false }] } : s.script(text, p));
  r = await db.changesSince('604');
  assert.equal(r.gap, true);
  assert.equal(db.done, null);
  // a hot standby: the snapshot is not given (in recovery its xip is empty), so nothing is kept and every look reads every row
  assert.match(main.log.filter(([t]) => /pg_snapshot_xip/.test(t)).at(-1)[0], /CASE WHEN pg_is_in_recovery\(\) THEN NULL ELSE pg_current_snapshot\(\)::text END/);
  FakeClient.script = (text, p) => {
    const r = s.script(text, p);
    for (const row of r.rows) row.snap = null;
    return r;
  };
  db.done = null;
  await db.changesSince('604');
  assert.equal(db.done, null, 'a look on a standby keeps nothing');
  await db.changesSince('604');
  assert.deepEqual(cq(main).slice(3), ['0', null, null], '...so the next one reads every row');
  // a role that may not call pg_control_checkpoint(): no identity, nothing is kept
  FakeClient.script = s.script;
  s.ident = null;
  await db.changesSince('604');
  assert.equal(db.done, null, 'no identity: nothing kept');
  s.ident = 'S:1:0/2';
  // a cursor that is not the one the last drain ended at uses nothing of it
  db.done = { cursor: '1', hw: '4', snap: '1:1:' };
  FakeClient.script = s.script;
  await db.changesSince('604');
  assert.deepEqual(cq(main).slice(3), ['0', null, null]);
  // another life of the server (crash recovery, a restart, a failover: the epoch changed): the xids of lost commits may be given out again below the
  // cursor, where no gap check sees them; the look is a gap (the daemon makes its catch-up scan) and the cursor becomes this server's, even when lower
  r = await db.changesSince('604');
  assert.equal(r.gap, false, 'the same life: no gap');
  s.epoch = 'E2';
  r = await db.changesSince('604');
  assert.deepEqual([r.gap, r.cursor], [true, '604'], 'a new life with the xmin at the cursor: a gap all the same');
  s.epoch = 'E3';
  s.next = 590;
  r = await db.changesSince('604');
  assert.deepEqual([r.gap, r.cursor], [true, '590'], 'a new life whose xmin is below the cursor: the cursor goes down to it');
  r = await db.changesSince(r.cursor);
  assert.equal(r.gap, false, '...and the next look goes on from there');
  // a seq handed out in the old life and given out again in the new one (a lost commit) is handed out again, not dropped by `seen`
  s.open.add('594');                                             // (an open transaction keeps the cursor below 595, so `seen` keeps seq 50)
  s.log = [{ seq: 50, xid: '595', d: 20 }];
  s.next = 596;
  r = await db.changesSince(r.cursor);
  assert.deepEqual([r.rows.map((x) => x.seq), r.cursor], [[50], '594']);
  s.epoch = 'E4';
  s.open.clear();
  s.log = [{ seq: 50, xid: '594', d: 21 }];                       // the same seq, now another zone's (the commit of the old life was lost)
  s.next = 595;
  r = await db.changesSince(r.cursor);
  assert.equal(r.gap, true);
  assert.deepEqual(r.rows.map((x) => [x.seq, x.domainId]), [[50, 21]], 'a new life forgets what was handed out');
  assert.equal(db.done, null);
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

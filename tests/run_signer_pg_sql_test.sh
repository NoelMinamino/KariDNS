#!/bin/sh
# run_signer_pg_sql_test.sh - the SQL of karidns-signer's PostgreSQL side (signer/lib/db_pg.js) against a real server, with the npm package `pg`
# (0.7, external audit F-16, F-17, F-48, F-49, F-50, F-69).  signer/test/db_pg.test.js checks the statements against a fake client; this runs them:
#   - catchUp() with an SOA whose third word has 21 digits (disabled, and enabled) answers instead of failing with "out of range for type bigint"
#     (the scan runs first in every pass of the daemon), and a disabled SOA row is not compared;
#   - the advisory lock of a zone is the same for an instance without `schema` and one with `schema = public` (current_schema());
#   - finishRequest(failed) keeps the note of the keys an earlier step stored, and storedKeysNote() finds it; insertKeys() with an answer finishes
#     a request of kind add in the statement that inserts its key;
#   - recordSuccess() takes signed_at from the server's clock (the one of karidns_changes.changed_at), not from the signer's;
#   - the change log is read in pages (more, the cursor moves when a drain ends, every row once) and a log pruned past the cursor is a gap;
#   - (0.7) recordSuccess() stores the generation the signature left (signed_generation), and catchUp() names a zone whose writer's transaction began before the
#     signature and committed after it with the serial as signed: by the times (changed_at = the writer's now()) that edit is older than signed_at;
#   - (0.7) a statement that waits for a lock, or runs too long, ends in an error and the connection goes on; a server that does not answer at all (a proxy that forwards nothing any more) ends
#     the connection and is fatal (limits made small here).
# SKIP (exit 0, with the reason) without node 22, signer/node_modules/pg (npm ci in signer/) or a PostgreSQL server (tests/db/pg_lib.sh).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

NODE=${NODE:-node}
command -v "$NODE" >/dev/null 2>&1 || { echo "SKIP: node is not installed"; exit 0; }
"$NODE" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)' || { echo "SKIP: node 22 or newer is needed"; exit 0; }
[ -d signer/node_modules/pg ] || { echo "SKIP: signer/node_modules/pg is missing (run npm ci in signer/)"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_sigsql.XXXXXX") || exit 1
chmod 755 "$T"
. "$ROOT/tests/db/pg_lib.sh"
cleanup() { pg_cleanup; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP
pg_setup sigsql || exit 0

pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { echo "  [FAIL] cannot create the schema"; exit 1; }
pq "INSERT INTO domains (name, type) VALUES ('a.test', 'NATIVE');
    INSERT INTO records (domain_id, name, type, content, ttl, disabled) SELECT id, 'a.test', 'SOA', 'ns1.a.test h.a.test 5 7200 3600 1209600 300', 300, false FROM domains WHERE name = 'a.test';
    INSERT INTO records (domain_id, name, type, content, ttl, disabled) SELECT id, 'a.test', 'SOA', 'ns1.a.test h.a.test 123456789012345678901 7200 3600 1209600 300', 300, true FROM domains WHERE name = 'a.test';
    INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, next_due, signed_generation) SELECT d.id, now() + interval '1 hour', 5, now() + interval '1 day', z.generation FROM domains d JOIN karidns_zone_state z ON z.domain_id = d.id WHERE d.name = 'a.test'" > /dev/null || { echo "  [FAIL] cannot fill the database"; exit 1; }

# the server as psql reaches it: node's pg does not read psql's defaults (it would try TCP localhost:5432); the UNIX socket
# directory and port of the server, as run_signer_pg_test.sh names them
PGSOCK=$(pq "SHOW unix_socket_directories" | cut -d, -f1)
PGPORT_=$(pq "SHOW port")
# and the role psql connects as (su -m keeps USER=root in the environment, which pg would take as the role)
PGROLE_=$(pq "SELECT current_user")
cat > "$T/t.mjs" <<EOF
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import { createRequire } from 'node:module';
import { PgDb } from '$ROOT/signer/lib/db_pg.js';
const pg = createRequire('$ROOT/signer/package.json')('pg');
let pass = 0, fails = 0;
const check = async (d, fn) => { try { await fn(); pass++; console.log('  [ OK ] ' + d); } catch (e) { fails++; console.log('  [FAIL] ' + d + ': ' + e.message.replace(/\s+/g, ' ').slice(0, 400)); } };
const conn = { host: '$PGSOCK', port: $PGPORT_, user: '$PGROLE_', database: '$PGDB' };
const db = new PgDb({ Client: pg.Client, conn, schema: undefined });
const db2 = new PgDb({ Client: pg.Client, conn, schema: 'public' });
await db.open();
await db2.open();
const q = async (t, p) => (await db.c.query(t, p)).rows;
const A = (await q("SELECT id FROM domains WHERE name = 'a.test'"))[0].id;
await check('catchUp answers with an SOA of 21 digits (a disabled row): no out-of-range cast', async () => assert.deepEqual(await db.catchUp(), []));
await q("UPDATE records SET disabled = false WHERE content LIKE '% 123456789012345678901 %'");
// (the state as if the signer had signed this version: the serial rule alone speaks)
await q('UPDATE karidns_signer_state s SET signed_generation = z.generation FROM karidns_zone_state z WHERE z.domain_id = s.domain_id');
await check('...and with such an enabled row (not a serial: not compared, no error)', async () => assert.deepEqual(await db.catchUp(), []));
await q("UPDATE records SET disabled = true WHERE content LIKE '% 123456789012345678901 %'");
await q("UPDATE records SET disabled = true WHERE content LIKE '% 5 7200 %'");
await q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (\$1, 'a.test', 'SOA', 'ns1.a.test h.a.test 6 7200 3600 1209600 300', 300, false)", [A]);
await q("DELETE FROM karidns_changes");
await check('a changed serial of the enabled SOA is still found (the disabled rows are not)', async () => assert.deepEqual(await db.catchUp(), [A]));
await check('the zone lock: schema unset and schema = public are one lock', async () => {
  assert.equal(await db.tryLock(A), true);
  assert.equal(await db2.tryLock(A), false);
  await db.unlock(A);
  assert.equal(await db2.tryLock(A), true);
  await db2.unlock(A);
});
await q("INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (\$1, 'enable', 13, 'csk')", [A]);
let req = (await q("SELECT max(id)::int AS m FROM karidns_key_requests"))[0].m;
const w = await db.insertKeys(A, [{ flags: 257, content: 'Private-key-format: v1.3' }], req);
await check('finishRequest(failed) keeps the note of the stored keys in front of the new message', async () => {
  await db.finishRequest(req, 'failed', 'the zone kept changing while it was signed');
  const r = (await q('SELECT state, message FROM karidns_key_requests WHERE id = \$1', [req]))[0];
  assert.equal(r.state, 'failed');
  assert.equal(r.message, 'the zone is not signed, the new keys are kept (stored keys: cryptokeys ' + w.ids.join(',') + '; a new enable request of the zone signs with them): the zone kept changing while it was signed');
  assert.equal(await db.storedKeysNote(A), r.message);
});
await q("INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (\$1, 'add', 13, 'zsk')", [A]);
req = (await q("SELECT max(id)::int AS m FROM karidns_key_requests"))[0].m;
await check('insertKeys with an answer: the add request is done in the statement of its key', async () => {
  await db.insertKeys(A, [{ flags: 256, content: 'Private-key-format: v1.3' }], req, 'key 9 (algorithm 13, flags 256) added');
  const r = (await q('SELECT state, message, done_at IS NOT NULL AS d FROM karidns_key_requests WHERE id = \$1', [req]))[0];
  assert.deepEqual(r, { state: 'done', message: 'key 9 (algorithm 13, flags 256) added', d: true });
  await db.finishRequest(req, 'done', 'again');
  assert.equal((await q('SELECT message FROM karidns_key_requests WHERE id = \$1', [req]))[0].message, 'key 9 (algorithm 13, flags 256) added', 'a done request is not written again');
});
await check('a retry after a commit whose reply was lost inserts no second key (add: done; enable: the note names them)', async () => {
  const n = async () => Number((await q('SELECT count(*)::int AS n FROM cryptokeys'))[0].n);
  const k = await n();
  const w2 = await db.insertKeys(A, [{ flags: 256, content: 'Private-key-format: v1.3' }], req, 'again');
  assert.deepEqual([w2.already, w2.ids], [true, []]);
  await q("INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (\$1, 'enable', 13, 'csk')", [A]);
  const r5 = (await q("SELECT max(id)::int AS m FROM karidns_key_requests"))[0].m;
  const w5 = await db.insertKeys(A, [{ flags: 257, content: 'K5' }], r5);
  const again = await db.insertKeys(A, [{ flags: 257, content: 'K5' }], r5);
  assert.deepEqual([again.already, again.ids], [true, w5.ids]);
  assert.equal(await n(), k + 1);
  await db.finishRequest(r5, 'failed', null);
  assert.equal((await q('SELECT message FROM karidns_key_requests WHERE id = \$1', [r5]))[0].message,
    'the zone is not signed, the new keys are kept (stored keys: cryptokeys ' + w5.ids[0] + '; a new enable request of the zone signs with them): ', 'a missing message: as on SQLite3');
});
await check("recordSuccess: signed_at from the server's clock, not the signer's", async () => {
  await db.recordSuccess(A, { signedAt: 1, serial: 6, minExpire: null, nextDue: 2000000000, durationMs: 1 });
  const r = (await q('SELECT abs(extract(epoch FROM signed_at) - extract(epoch FROM now())) < 5 AS near, signed_serial FROM karidns_signer_state WHERE domain_id = \$1', [A]))[0];
  assert.deepEqual(r, { near: true, signed_serial: '6' });
});
await check('the change log in pages: more, every row once, the cursor moves when the drain ends', async () => {
  db.changesPage = 2;
  let cursor = await db.changesStart();
  const before = Number((await q('SELECT coalesce(max(seq), 0)::text AS m FROM karidns_changes'))[0].m);
  for (let i = 0; i < 5; i++) await q('UPDATE records SET ttl = ttl + 1 WHERE domain_id = \$1 AND NOT disabled', [A]);
  const got = [];
  const mores = [];
  for (let i = 0; i < 10; i++) {
    const r = await db.changesSince(cursor);
    got.push(...r.rows.map((x) => x.seq));
    mores.push(r.more);
    assert.equal(r.gap, false);
    if (!r.more) { assert.notEqual(r.cursor, cursor); cursor = r.cursor; break; }
    assert.equal(r.cursor, cursor, 'the cursor stays within a drain');
  }
  assert.deepEqual(mores, [true, true, false]);
  const all = (await q('SELECT seq::text FROM karidns_changes WHERE seq > \$1 ORDER BY seq', [before])).map((x) => Number(x.seq));
  assert.deepEqual(got, all);
  assert.equal(all.length, 5);
  const again = await db.changesSince(cursor);
  assert.deepEqual(again.rows, [], 'nothing twice');
  db.cursor = again.cursor;
});
await check('0.7: while a long transaction holds the xmin, a look reads none of the rows it handed out; the long one is read when it commits (F-50)', async () => {
  db.changesPage = 10000;
  const o = new pg.Client(conn);
  await o.connect();
  const orig = db.c.query.bind(db.c);
  let served = 0;                                            // the rows of the change log the server sent
  db.c.query = async (t, p) => { const r = await orig(t, p); if (/pg_snapshot_xip/.test(t)) served += r.rows.filter((x) => x.seq != null).length; return r; };
  try {
    // (another zone: a writer of a zone holds the lock of its karidns_zone_state row until it ends)
    const C = (await q("INSERT INTO domains (name, type) VALUES ('c.test', 'NATIVE') RETURNING id"))[0].id;
    await o.query('BEGIN');
    await o.query("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (\$1, 'www.c.test', 'A', '192.0.2.3', 300, false)", [C]);   // open: holds the xmin, its log row is not seen
    const oseq = Number((await o.query('SELECT max(seq)::text AS m FROM karidns_changes')).rows[0].m);
    let cursor = await db.changesStart();
    for (let i = 0; i < 2; i++) await q('UPDATE records SET ttl = ttl + 1 WHERE domain_id = \$1 AND NOT disabled', [A]);
    let r = await db.changesSince(cursor);
    assert.equal(r.rows.length, 2, 'the two committed rows');
    assert.equal(r.cursor, cursor, 'the open transaction holds the cursor');
    cursor = r.cursor;
    served = 0;
    for (let i = 0; i < 3; i++) {
      r = await db.changesSince(cursor);
      assert.deepEqual(r.rows, []);
      cursor = r.cursor;
    }
    assert.equal(served, 0, 'the server sent none of them again (before: both, at every look)');
    await q('UPDATE records SET ttl = ttl + 1 WHERE domain_id = \$1 AND NOT disabled', [A]);
    served = 0;
    r = await db.changesSince(cursor);
    assert.deepEqual([r.rows.length, served], [1, 1], 'a new commit: read once');
    cursor = r.cursor;
    await o.query('COMMIT');
    served = 0;
    r = await db.changesSince(cursor);
    assert.deepEqual([r.rows.map((x) => x.seq), served], [[oseq], 1], 'the long transaction committed: its row (a lower seq) and nothing else');
    db.cursor = r.cursor;
  } finally {
    db.c.query = orig;
    await o.end();
  }
});
await check('a change log pruned past the cursor is a gap', async () => {
  const cursor = await db.changesStart();
  await q('UPDATE records SET ttl = ttl + 1 WHERE domain_id = \$1 AND NOT disabled', [A]);
  await q('DELETE FROM karidns_changes WHERE seq < (SELECT max(seq) FROM karidns_changes)');
  const c2 = await db.changesStart();
  await q('UPDATE records SET ttl = ttl + 1 WHERE domain_id = \$1 AND NOT disabled', [A]);
  await q('DELETE FROM karidns_changes WHERE seq < (SELECT max(seq) FROM karidns_changes)');
  assert.equal((await db.changesSince(c2)).gap, true);
  void cursor;
});
await check('0.7: a writer whose transaction began before the signature and committed after it (the serial as signed) is a change for catchUp (signed_generation)', async () => {
  const B = (await q("INSERT INTO domains (name, type) VALUES ('b.test', 'NATIVE') RETURNING id"))[0].id;
  await q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (\$1, 'b.test', 'SOA', 'ns1.b.test h.b.test 1 7200 3600 1209600 300', 300, false)", [B]);
  await q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (\$1, 'X-KARIDNS-SIGNER', '1')", [B]);
  const w = new pg.Client(conn);
  const s = new pg.Client(conn);
  await w.connect();
  await s.connect();
  try {
    await w.query('BEGIN');
    await w.query('SELECT now()');                               // the writer's transaction has begun: its now() (the changed_at of its rows) is fixed
    // the signature as karidns-zone import --signer makes it: REPEATABLE READ, the write, the generation read in the transaction, COMMIT; then recordSuccess()
    await s.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE');
    await s.query("UPDATE records SET content = 'ns1.b.test h.b.test 2 7200 3600 1209600 300' WHERE domain_id = \$1 AND type = 'SOA'", [B]);
    const g = Number((await s.query('SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = \$1), 0)::text AS g', [B])).rows[0].g);
    await s.query('COMMIT');
    await db.recordSuccess(B, { signedAt: 1, serial: 2, minExpire: null, nextDue: 2000000000, durationMs: 1, generation: g });
    assert.ok(!(await db.catchUp()).includes(B), 'signed at the generation it has: not a change');
    await w.query("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (\$1, 'www.b.test', 'A', '192.0.2.2', 300, false)", [B]);
    await w.query('COMMIT');
    const r = (await q('SELECT ((SELECT max(c.changed_at) FROM karidns_changes c WHERE c.domain_id = s.domain_id) <= extract(epoch FROM s.signed_at)) AS older FROM karidns_signer_state s WHERE s.domain_id = \$1', [B]))[0];
    assert.equal(r.older, true, 'by the times the edit is older than the signature (the case of the defect)');
    assert.ok((await db.catchUp()).includes(B), 'the generation moved past signed_generation: the zone is signed again');
    assert.equal(Number((await q('SELECT signed_generation::text AS g FROM karidns_signer_state WHERE domain_id = \$1', [B]))[0].g), g);
  } finally {
    await w.end();
    await s.end();
  }
});
await check('0.7: the waits have an end: a lock, a long statement, a server that does not answer', async () => {
  const inTime = (p) => Promise.race([p, new Promise((r, f) => setTimeout(() => f(new Error('no end after 8 s')), 8000))]);
  let silent = false;
  const proxy = net.createServer({ allowHalfOpen: true }, (a) => {      // (one that hangs does not end its side when the client does)
    const b = net.connect('$PGSOCK/.s.PGSQL.$PGPORT_');
    for (const [x, y] of [[a, b], [b, a]]) { x.on('data', (d) => { if (!silent) y.write(d); }); x.on('error', () => {}); x.on('close', () => y.destroy()); }
  });
  await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
  const fatal = [];
  const d3 = new PgDb({ Client: pg.Client, conn: { ...conn, host: '127.0.0.1', port: proxy.address().port }, onFatal: (e) => fatal.push(e.message) });
  d3.limits = { statement: 1500, lock: 500, answer: 1000, end: 1000 };
  const o = new pg.Client(conn);
  await o.connect();
  try {
    await d3.open();
    await d3.markDue([A], 1);
    await o.query('BEGIN; SELECT 1 FROM karidns_signer_state FOR UPDATE');
    await assert.rejects(inTime(d3.markDue([A], 2)), /lock timeout/);
    await o.query('ROLLBACK');
    await d3.markDue([A], 2);
    await assert.rejects(inTime(d3.query('SELECT pg_sleep(20)')), /statement timeout/);
    assert.equal((await d3.getMeta(A)).signer, false);
    assert.deepEqual(fatal, []);
    silent = true;
    await assert.rejects(inTime(d3.getMeta(A)), /Query read timeout/);
    assert.deepEqual(fatal.slice(0, 1), ['the database did not answer in time']);
    await assert.rejects(inTime(d3.getMeta(A)), /closed|not queryable|terminated/i);      // (at once: nothing waits behind it)
    await inTime(d3.close());                                                              // (the connection that listens too: the daemon ends)
    const d4 = new PgDb({ Client: pg.Client, conn: { ...conn, host: '127.0.0.1', port: proxy.address().port }, onFatal: () => {} });
    d4.limits = d3.limits;
    await assert.rejects(inTime(d4.open()), /timeout/);                                    // (nor at the start)
  } finally {
    await o.end();
    proxy.close();
    await inTime(d3.close()).catch(() => {});
  }
});
await check('0.8: a database of 0.7 (no karidns_signer_state.last_warning): the signer opens it and says what to apply; karidns_ext.pgsql.sql applied again gives the column, and the warning is kept', async () => {
  await q('ALTER TABLE karidns_signer_state DROP COLUMN last_warning');
  const d5 = new PgDb({ Client: pg.Client, conn, schema: undefined });
  await d5.open();
  assert.match(d5.noNotice, /apply db\/karidns_ext\.pgsql\.sql again/);
  await d5.recordNotice(A, 'careful');
  await d5.close();
  await q(fs.readFileSync('$ROOT/db/karidns_ext.pgsql.sql', 'utf8'));
  const d6 = new PgDb({ Client: pg.Client, conn, schema: undefined });
  await d6.open();
  assert.equal(d6.noNotice, null);
  const said = async () => (await q('SELECT last_warning AS w FROM karidns_signer_state WHERE domain_id = \$1', [A]))[0].w;
  await d6.recordNotice(A, 'careful');
  assert.equal(await said(), 'careful');
  await d6.recordNotice(A, null);
  assert.equal(await said(), null);
  await d6.close();
});
await db.close();
await db2.close();
console.log('');
console.log('=== run_signer_pg_sql_test: ' + fails + ' failed, ' + pass + ' passed ===');
process.exit(fails ? 1 : 0);
EOF
if [ -n "$PG_AS" ]; then
    su -m "$PG_AS" -c "$NODE $T/t.mjs"
else
    "$NODE" "$T/t.mjs"
fi

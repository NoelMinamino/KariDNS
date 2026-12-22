// The webhooks (0.8): the addresses a destination may have (ssrf.js), the request (send), the events of the audit log and the queue (webhooks.js, store.js) on SQLite3, and
// the API of the destinations.  PostgreSQL: the statements against a fake transaction here, the functions themselves in tests/run_webadmin_webhooks_pg_test.sh and
// tests/run_db_auth_rls_test.sh.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { deploy, cast, sqlite } from './helpers.js';
import { parseConfig } from '../lib/config.js';
import { Guard, hostOf, isPublic, parseAllow } from '../lib/ssrf.js';
import { WebhookWorker, backoff, eventsOf, makeEvent, newSecret, send, signature, testEvent } from '../lib/webhooks.js';
import { unwrapSecret } from '../lib/crypto.js';
import { iso } from '../lib/db.js';
import * as S from '../lib/store.js';

const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

// ---------------------------------------------------------------- addresses
test('ssrf: which addresses are public', () => {
  const bad = ['0.0.0.0', '0.1.2.3', '10.0.0.1', '100.64.0.1', '100.127.255.255', '127.0.0.1', '127.9.9.9', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.0.0.8', '192.0.2.1', '192.88.99.1',
    '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.7', '203.0.113.9', '224.0.0.1', '239.1.1.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', '::7f00:1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1', 'ff02::1', '100::1', '2001::1', '2001:db8::1', '2002:7f00:1::', '2002:a00:1::1', '3fff::1', '64:ff9b::7f00:1', '64:ff9b::a00:1',
    '64:ff9b::1', '64:ff9b::', '64:ff9b:1::1', '4000::1'];
  for (const a of bad) assert.equal(isPublic(a), false, a);
  for (const a of ['1.1.1.1', '9.9.9.9', '100.63.255.255', '100.128.0.1', '172.15.0.1', '172.32.0.1', '192.0.1.1', '198.17.0.1', '223.255.255.255', '2606:4700::1111', '2001:4860:4860::8888', '64:ff9b::101:101']) assert.equal(isPublic(a), true, a);
});

test('ssrf: webhook-allow', () => {
  assert.deepEqual(parseAllow('Hook.Internal.example., 10.1.0.0/16 ,192.168.7.9, FD00:1::/32,::ffff:10.9.9.9'), [
    { host: 'hook.internal.example' }, { net: '10.1.0.0', bits: 16 }, { net: '192.168.7.9', bits: 32 }, { net: 'fd00:1::', bits: 32 }, { net: '10.9.9.9', bits: 32 }]);
  for (const v of ['10.0.0.0/33', 'fd00::/129', '::ffff:10.0.0.0/104', '10.1/16', 'a b', 'http://x', '*.example.test', '10.0.0', '999.1.1.1', '-x.test', '0x7f']) assert.throws(() => parseAllow(v), /expected/, v);
  const head = 'listen = 127.0.0.1:1\n';
  const s = parseConfig(`${head}webhook-allow = hook.test, 127.0.0.0/8\nwebhook-allow-http = yes\nwebhook-queue = 5\n`).settings;
  assert.deepEqual([s['webhook-allow'].length, s['webhook-allow-http'], s['webhook-queue']], [2, true, 5]);
  const d = parseConfig(head).settings;
  assert.deepEqual([d['webhook-allow'], d['webhook-allow-http'], d['webhook-queue']], [[], false, 1000]);
  for (const q of ['0', '100001', 'x']) assert.throws(() => parseConfig(`webhook-queue = ${q}`), /webhook-queue: expected/);
});

test('ssrf: checkUrl, before anything is connected', () => {
  const g = new Guard();
  assert.equal(g.checkUrl('https://hook.example.test/a?b=c'), null);
  assert.equal(g.checkUrl('https://1.1.1.1:8443/'), null);
  for (const [u, why] of [['nonsense', /not a URL/], ['ftp://x.test/', /only https/], ['file:///etc/passwd', /only https/], ['http://hook.example.test/', /webhook-allow-http is off/], ['https://u:p@x.test/', /user name/],
    ['https://x.test/#a', /fragment/], ['https://a!b.test/', /not a host name/],
    // every way to write an address of this machine or of the network
    ...['127.0.0.1', '2130706433', '0x7f.1', '127.1', '127.0.0.1.', '[::1]', '[::ffff:127.0.0.1]', '[::ffff:a00:1]', '10.0.0.1', '169.254.169.254', '100.64.1.1', '[fe80::1]', '[fd00::1]', '0', '255.255.255.255', '[::]']
      .map((h) => [`https://${h}/`, /not a public one and not in webhook-allow/])]) assert.match(g.checkUrl(u) ?? 'null', why, u);
  const a = new Guard({ allow: parseAllow('10.1.0.0/16, 127.0.0.1, fd00::/8, 0.0.0.0/0, ::/0, hook.test'), http: true });
  for (const u of ['https://10.1.2.3/', 'http://127.0.0.1:81/', 'http://hook.test/', 'https://[fd00::5]/']) assert.equal(a.checkUrl(u), null, u);
  for (const u of ['https://0.0.0.0/', 'https://224.0.0.1/', 'https://255.255.255.255/', 'https://[ff02::1]/', 'https://[::]/']) assert.match(a.checkUrl(u), /not a public one/, u);       // never, whatever is allowed
  assert.match(new Guard({ allow: parseAllow('10.0.0.0/8'), http: true }).checkUrl('http://1.1.1.1/'), /plain http is allowed to the entries of webhook-allow only/);
  assert.deepEqual([hostOf(new URL('https://X.test./')), hostOf(new URL('https://[::ffff:1.2.3.4]/'))], [{ name: 'x.test' }, { address: '1.2.3.4' }]);
});

test('ssrf: the lookup of the connection answers with checked addresses only', async () => {
  const ask = (url, addresses, { allow = '', http: plain = false, all = true, err = null } = {}) => new Promise((resolve) => {
    const g = new Guard({ allow: parseAllow(allow), http: plain, lookup: (h, o, cb) => { assert.equal(o.all, true); cb(err, addresses.map((address) => ({ address, family: net.isIPv6(address) ? 6 : 4 }))); } });
    g.resolver(new URL(url))(new URL(url).hostname, { all }, (e, a, f) => resolve(e ? e.message : all ? a : [a, f]));
  });
  assert.deepEqual(await ask('https://h.test/', ['1.1.1.1', '2606:4700::1111']), [{ address: '1.1.1.1', family: 4 }, { address: '2606:4700::1111', family: 6 }]);
  assert.deepEqual(await ask('https://h.test/', ['1.1.1.1'], { all: false }), ['1.1.1.1', 4]);
  assert.equal(await ask('https://h.test/', ['10.0.0.1']), 'h.test has the address 10.0.0.1, which is not a public one and not in webhook-allow of the configuration file');
  assert.match(await ask('https://h.test/', ['1.1.1.1', '127.0.0.1']), /has the address 127\.0\.0\.1/, 'one bad address refuses the name');
  assert.match(await ask('https://h.test/', ['::ffff:127.0.0.1']), /has the address 127\.0\.0\.1/);
  assert.match(await ask('https://h.test/', ['junk']), /which is not a public one/);
  assert.equal(await ask('https://h.test/', []), 'h.test has no address');
  assert.equal(await ask('https://h.test/', [], { err: new Error('ENOTFOUND h.test') }), 'ENOTFOUND h.test');
  assert.deepEqual(await ask('https://h.test/', ['10.0.0.1'], { allow: 'h.test' }), [{ address: '10.0.0.1', family: 4 }]);
  assert.match(await ask('https://h.test/', ['0.0.0.0'], { allow: 'h.test' }), /which is not/);
  assert.match(await ask('https://other.test/', ['10.0.0.1'], { allow: 'h.test' }), /which is not/);
  assert.deepEqual(await ask('https://h.test/', ['10.0.0.1'], { allow: '10.0.0.0/8' }), [{ address: '10.0.0.1', family: 4 }]);
  assert.equal(await ask('http://h.test/', ['1.1.1.1'], { allow: '10.0.0.0/8', http: true }), 'h.test has the address 1.1.1.1, which is not in webhook-allow of the configuration file', 'plain http does not go to the Internet');
});

test('ssrf: a network of one family allows nothing of the other (::/0 is not 127.0.0.1)', async () => {
  const v6 = new Guard({ allow: parseAllow('::/0'), http: true, lookup: (h, o, cb) => cb(null, [{ address: '10.0.0.1', family: 4 }]) });
  for (const a of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254']) {
    assert.equal(v6.addressAllowed(a), false, a);
    for (const h of [a, `[::ffff:${a}]`]) assert.match(v6.checkUrl(`https://${h}/`) ?? 'null', /not a public one/, h);
  }
  assert.match(v6.checkUrl('http://1.1.1.1/') ?? 'null', /plain http is allowed to the entries/);
  assert.match(await new Promise((r) => { v6.resolver(new URL('https://h.test/'))('h.test', { all: true }, (e) => r(e?.message ?? 'null')); }), /has the address 10\.0\.0\.1/);
  assert.deepEqual([v6.addressAllowed('::1'), v6.addressAllowed('fd00::1'), v6.addressAllowed('1.1.1.1')], [true, true, true]);
  const v4 = new Guard({ allow: parseAllow('0.0.0.0/0') });
  assert.deepEqual([v4.addressAllowed('127.0.0.1'), v4.addressAllowed('::1'), v4.addressAllowed('fd00::1')], [true, false, false]);
});

// ---------------------------------------------------------------- the request
async function receiver(fn) {
  const got = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ method: req.method, url: req.url, headers: req.headers, body }); fn(res, got.length, req); });
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
  return { got, port: server.address().port, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}
const LOCAL = new Guard({ allow: parseAllow('127.0.0.1'), http: true, lookup: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) });

test('send: the status is the result; a redirect is not followed, a long answer is cut, a slow one ends', async () => {
  const r = await receiver((res, n, req) => {
    if (req.url === '/redirect') { res.writeHead(302, { Location: '/ok' }); res.end(); }
    else if (req.url === '/endless') { res.writeHead(200); const t = setInterval(() => res.write('x'.repeat(65536)), 2); res.on('close', () => clearInterval(t)); }
    else if (req.url === '/half') { res.writeHead(200, { 'Content-Length': 100 }); res.write('x'); setTimeout(() => res.destroy(), 20); }
    else if (req.url === '/stall') { res.writeHead(204); res.end(); }
    else if (req.url !== '/silent') { res.writeHead(200); res.end('fine'); }
  });
  const held = [];
  const silent = net.createServer((s) => { held.push(s); s.on('error', () => {}); });                    // takes a connection and says nothing: a TLS handshake that never ends
  await new Promise((done) => { silent.listen(0, '127.0.0.1', done); });
  try {
    const go = (path, o = {}) => send({ url: `http://hook.test:${r.port}${path}`, headers: { 'X-A': 'b' }, body: '{"é":1}', guard: LOCAL, ...o });
    assert.deepEqual(await go('/ok?x=1'), { status: 200 });
    assert.deepEqual([r.got[0].method, r.got[0].url, r.got[0].body, r.got[0].headers['x-a'], r.got[0].headers['content-type'], r.got[0].headers['content-length'], r.got[0].headers['user-agent'], r.got[0].headers.host],
      ['POST', '/ok?x=1', '{"é":1}', 'b', 'application/json', '8', 'KariDNS-Webhook', `hook.test:${r.port}`]);
    assert.deepEqual(await go('/redirect'), { status: 302 });
    assert.equal(r.got.length, 2, 'the target of the redirect was not asked');
    assert.deepEqual(await go('/endless'), { status: 200 });
    assert.deepEqual(await go('/half'), { status: 200 });
    assert.deepEqual(await go('/stall'), { status: 204 });
    assert.deepEqual(await go('/silent', { totalMs: 100 }), { error: 'no answer within 0.1 s' });
    assert.deepEqual(await send({ url: `https://127.0.0.1:${silent.address().port}/`, headers: {}, body: '', guard: LOCAL, connectMs: 100 }), { error: 'no connection within 0.1 s' });
    assert.match((await send({ url: 'http://127.0.0.1:1/', headers: {}, body: '', guard: LOCAL })).error, /ECONNREFUSED/);
    const n = r.got.length;
    assert.match((await send({ url: `http://127.0.0.1:${r.port}/ok`, headers: {}, body: '', guard: new Guard() })).error, /^not sent: only https/);
    assert.match((await send({ url: `https://hook.test:${r.port}/ok`, headers: {}, body: '', guard: new Guard({ lookup: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) }) })).error, /^hook\.test has the address 127\.0\.0\.1/);
    assert.equal(r.got.length, n, 'nothing was connected');
  } finally {
    await r.close();
    held.forEach((s) => s.destroy());
    await new Promise((done) => { silent.close(done); });
  }
});

test('the signature, the secret, the waits, the events', () => {
  assert.match(newSecret(), /^whsec_[A-Za-z0-9_-]{43}$/);
  assert.equal(signature('s', 'id', '123', '{}'), `v1=${crypto.createHmac('sha256', 's').update('id.123.{}').digest('hex')}`);
  assert.deepEqual([1, 2, 3, 7, 8, 20].map((n) => backoff(30, n, () => 0)), [30, 60, 120, 1920, 3600, 3600]);
  assert.equal(backoff(30, 1, () => 1), 27);
  const g = (o) => ({ zone: 'a.test', at: 1000, db_role: 'r', principal_id: null, principal_name: null, change_set: null, first: null, last: null, signer: false, version: null, ...o });
  assert.deepEqual(eventsOf(g()), ['zone.changed_outside']);
  for (const o of [{ principal_id: 1 }, { change_set: 'x' }, { version: { version: 2 } }]) assert.deepEqual(eventsOf(g(o)), ['zone.changed']);
  assert.deepEqual(eventsOf(g({ first: 'I', last: 'I' })), ['zone.created']);
  assert.deepEqual(eventsOf(g({ first: 'D', last: 'D' })), ['zone.deleted']);
  assert.deepEqual(eventsOf(g({ first: 'D', last: 'I' })), ['zone.deleted', 'zone.created']);
  assert.deepEqual(eventsOf(g({ first: 'I', last: 'D' })), ['zone.created', 'zone.deleted']);
  const v = { version: 3, kind: 'edit', comment: 'c', serial_before: 1, serial_after: 2, generation_before: 4, generation_after: 5 };
  const e = makeEvent('zone.changed', g({ version: v, principal_id: 1, principal_name: 'root', change_set: 'cs' }), 'main', 'ID');
  assert.deepEqual(JSON.parse(e.body), { api: 1, id: 'ID', type: 'zone.changed', time: '1970-01-01T00:00:01Z', dataset: 'main', zone: 'a.test', actor: { principal_id: 1, principal: 'root', db_role: 'r' }, change_set: 'cs', signer: false, version: v });
  assert.equal(JSON.parse(makeEvent('zone.deleted', g({ version: v }), 'main').body).version, null);
  assert.deepEqual(JSON.parse(testEvent({ id: 4, name: 'n' }, 0, 'T').body), { api: 1, id: 'T', type: 'webhook.test', time: '1970-01-01T00:00:00Z', webhook: { id: 4, name: 'n' } });
});

// ---------------------------------------------------------------- a deployment with a worker that is run by hand and a receiver that is a function
async function rig({ settings, answer = () => ({ status: 200 }) } = {}) {
  let clock = Date.parse('2026-01-01T00:00:00Z');
  const d = await deploy({ settings, now: () => clock });
  const c = await cast(d);
  const sent = [];
  const worker = new WebhookWorker(d.app, { post: async (p) => { const e = { ...p, event: JSON.parse(p.body) }; sent.push(e); return answer(e, sent.length); } });
  const settle = async () => { await worker.tick(); while (worker.busy.size) await Promise.all([...worker.busy]); };
  const hook = async (o = {}) => d.backend.tx({ write: true }, (tx) => S.createWebhook(tx, { name: `h${Math.random()}`, url: 'https://hook.example.test/', events: ['zone.created', 'zone.changed', 'zone.deleted', 'zone.changed_outside'], ...o }, () => 'unset', null, clock));
  // (the secret is tied to the id, so it is made after it)
  const { wrapSecret } = await import('../lib/crypto.js');
  const ready = async (o) => { const id = await hook(o); await d.backend.tx({ write: true }, (tx) => S.updateWebhook(tx, id, { secret: wrapSecret(d.app.key, id, `secret-${id}`, 'webhook') }, clock)); return id; };
  const other = new sqlite.DatabaseSync(d.config.settings['sqlite-file']);          // somebody else's connection: psql, a script, the signer
  other.exec('PRAGMA busy_timeout = 2000; PRAGMA foreign_keys = ON');
  const asRole = (role, sql) => other.exec(`BEGIN; INSERT INTO karidns_audit_actor (id, db_role) VALUES (1, '${role}'); ${sql}; DELETE FROM karidns_audit_actor; COMMIT`);
  await settle();                                                                   // (the cursor is made)
  return { d, c, sent, worker, settle, hook, ready, other, asRole, advance: (ms) => { clock += ms; }, rows: (id) => d.backend.tx({}, (tx) => S.listDeliveries(tx, { webhookId: id, limit: 1000 })),
    types: () => sent.splice(0).map((s) => `${s.event.type} ${s.event.zone}`), close: async () => { other.close(); await d.close(); } };
}

test('SQLite3: the audit log becomes events: created, changed, deleted, changed outside; a rename; what is no event', async () => {
  const r = await rig();
  try {
    const id = await r.ready();
    await r.settle();
    assert.deepEqual(r.types(), [], 'the zones that were there before are no news');
    const write = (o, sql) => r.d.backend.tx({ write: true, ...o }, async (tx) => { for (const s of [].concat(sql)) await tx.run(s); });
    const A = { principal: r.c.root, name: 'root' };
    await write({ ...A, changeSet: 'cs-1' }, ["INSERT INTO domains (name, type) VALUES ('New.test', 'NATIVE')", "INSERT INTO records (domain_id, name, type, content) SELECT id, name, 'NS', 'ns1.new.test' FROM domains WHERE name = 'New.test'"]);
    await write({ ...A, changeSet: 'cs-2' }, ["UPDATE records SET content = '192.0.2.99' WHERE name = 'www.other.test'", "UPDATE records SET content = '192.0.2.98' WHERE name = 'www.example.test'",
      "INSERT INTO karidns_zone_versions (domain_id, version, kind, change_set, comment, serial_before, serial_after, generation_before, generation_after) VALUES (1, 1, 'edit', 'cs-2', 'why', 10, 11, 7, 8)"]);
    await write({ ...A, changeSet: 'cs-3' }, "DELETE FROM domains WHERE name = 'slave.test'");
    await r.settle();
    const events = r.sent.map((s) => s.event);
    assert.deepEqual(r.types().sort(), ['zone.changed example.test', 'zone.changed other.test', 'zone.created new.test', 'zone.deleted slave.test'], 'one per zone and transaction');
    const ch = events.find((e) => e.zone === 'example.test');
    assert.deepEqual([ch.actor, ch.change_set, ch.dataset, ch.version], [{ principal_id: r.c.root, principal: 'root', db_role: 'karidns-webadmin' }, 'cs-2', 'main',
      { version: 1, kind: 'edit', comment: 'why', serial_before: 10, serial_after: 11, generation_before: 7, generation_after: 8 }]);
    assert.equal(events.find((e) => e.zone === 'slave.test').version, null);

    // others: SQL, karidns-zone with a version of its own (no change set), PowerDNS's bookkeeping, the signer's tables
    r.other.exec("UPDATE records SET ttl = 77 WHERE name = 'www.other.test'");
    r.asRole('karidns-zone:op', "UPDATE records SET ttl = 78 WHERE name = 'www.example.test'; INSERT INTO karidns_zone_versions (domain_id, version, kind, db_role, generation_before, generation_after) VALUES (1, 2, 'import', 'karidns-zone:op', 8, 9)");
    r.other.exec("UPDATE domains SET last_check = 5, notified_serial = 6; INSERT INTO karidns_signer_state (domain_id) VALUES (1)");
    await r.settle();
    assert.deepEqual(r.sent.map((s) => [s.event.type, s.event.zone, s.event.actor.db_role, s.event.version?.version ?? null]).sort(),
      [['zone.changed', 'example.test', 'karidns-zone:op', 2], ['zone.changed_outside', 'other.test', null, null]]);
    r.types();
    r.other.exec("UPDATE domains SET name = 'renamed.test' WHERE name = 'other.test'; UPDATE domains SET type = 'MASTER' WHERE name = 'example.test'");
    await r.settle();
    assert.deepEqual(r.types().sort(), ['zone.changed_outside example.test', 'zone.created renamed.test', 'zone.deleted other.test']);
    // the same writer, far apart in time: two changes
    r.other.exec("UPDATE records SET ttl = 79 WHERE name = 'www.example.test'; UPDATE karidns_audit_log SET at = '2020-01-01T00:00:00Z' WHERE id = (SELECT max(id) FROM karidns_audit_log); UPDATE records SET ttl = 80 WHERE name = 'www.example.test'");
    await r.settle();
    assert.deepEqual(r.types(), ['zone.changed_outside example.test', 'zone.changed_outside example.test']);
    assert.ok((await r.rows(id)).every((x) => x.state === 'delivered' && x.attempts === 1 && x.status === 200 && x.finished_at && x.next_attempt_at === null));
  } finally {
    await r.close();
  }
});

test('SQLite3: a re-sign is sent only where it was asked for; DNSSEC records changed with other data are a change like any other', async () => {
  const r = await rig();
  try {
    await r.ready();
    const yes = await r.ready({ include_signer: true });
    const resign = `DELETE FROM records WHERE type = 'RRSIG'; INSERT INTO records (domain_id, name, type, content) VALUES (1, 'www.example.test', 'RRSIG', 'A 13 x'), (1, 'ent.example.test', NULL, NULL);
      UPDATE records SET content = 'ns1.example.test hostmaster.example.test 11 7200 3600 1209600 300' WHERE type = 'SOA' AND domain_id = 1; UPDATE records SET auth = 1, ordername = 'www' WHERE name = 'www.example.test';
      INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'PRESIGNED', '1')`;
    r.asRole('karidns-zone:signer', resign);
    await r.settle();
    assert.deepEqual(r.sent.map((s) => [s.headers['X-KariDNS-Event'], s.event.signer]), [['zone.changed_outside', true]]);
    assert.equal((await r.rows(yes)).length, 1);
    r.types();
    r.asRole('karidns-zone:x', `${resign.replace("'PRESIGNED'", "'ALSO-NOTIFY'")}`);
    await r.settle();
    assert.deepEqual(r.sent.map((s) => s.event.signer), [false, false]);
    r.types();
    r.other.exec("UPDATE records SET content = 'a b 12 1 1 1 1' WHERE type = 'SOA' AND domain_id = 1");        // the serial alone: nobody signed
    await r.settle();
    assert.deepEqual(r.types(), ['zone.changed_outside example.test', 'zone.changed_outside example.test']);
  } finally {
    await r.close();
  }
});

test('the cursor: disabled destinations, a zone file older than the cursor, another process, a long log, no audit log', async () => {
  const r = await rig();
  try {
    const cursor = async () => (await r.d.backend.tx({}, (tx) => tx.get('SELECT last_id FROM auth.webhook_cursor'))).last_id;
    const top = () => r.other.prepare('SELECT max(id) AS m FROM karidns_audit_log').get().m;
    const id = await r.ready({ enabled: false });
    r.other.exec("UPDATE records SET ttl = 1 WHERE name = 'www.example.test'");
    await r.settle();
    assert.equal(await cursor(), top());
    await r.d.backend.tx({ write: true }, (tx) => S.updateWebhook(tx, id, { enabled: true }, 0));
    await r.settle();
    assert.deepEqual(r.types(), [], 'what happened while it was off is not sent later');
    await r.d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.webhook_cursor SET last_id = 999999'));
    await r.settle();
    assert.equal(await cursor(), top());
    // two processes read the same news: one queues them
    r.other.exec("UPDATE records SET ttl = 2 WHERE name = 'www.example.test'");
    const news = await S.webhookNews(r.d.backend);
    assert.equal(news.groups.length, 1);
    assert.equal((await r.d.backend.tx({ write: true }, (tx) => S.webhookPoll(tx, news))).groups.length, 1);
    assert.deepEqual(await r.d.backend.tx({ write: true }, (tx) => S.webhookPoll(tx, news)), { groups: [], more: false });
    // more rows than one read takes: still one event
    r.other.exec("WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000) INSERT INTO records (domain_id, name, type, content) SELECT 1, 'h' || i || '.example.test', 'A', '192.0.2.1' FROM n");
    await r.settle();
    assert.deepEqual(r.types(), ['zone.changed_outside example.test']);
    // the triggers, then the table, are not there: said once
    r.other.exec('DROP TRIGGER karidns_audit_domains_ins');
    await r.settle();
    await r.settle();
    r.other.exec('DROP TABLE karidns_audit_log');
    await r.settle();
    assert.equal(r.d.log.lines.filter((l) => /no audit triggers/.test(l)).length, 1);
  } finally {
    await r.close();
  }
});

test('the queue: headers and signature, the retries and their times, the last attempt, the bound, the history', async () => {
  let reply = { status: 500 };
  const r = await rig({ settings: { 'webhook-queue': 2 }, answer: () => reply });
  try {
    r.d.app.random = () => 0;
    const id = await r.ready({ max_attempts: 3, retry_seconds: 10 });
    const touch = (n) => r.other.exec(`UPDATE records SET ttl = ${n} WHERE name = 'www.example.test'`);
    touch(1);
    await r.settle();
    assert.equal(r.sent.length, 1);
    const [one] = r.sent;
    const h = one.headers;
    assert.deepEqual([h['X-KariDNS-Event'], h['X-KariDNS-Delivery'], h['X-KariDNS-Timestamp']], ['zone.changed_outside', one.event.id, String(Date.parse('2026-01-01T00:00:00Z') / 1000)]);
    assert.equal(h['X-KariDNS-Signature'], signature(`secret-${id}`, one.event.id, h['X-KariDNS-Timestamp'], one.body));
    let [row] = await r.rows(id);
    assert.deepEqual([row.state, row.attempts, row.status, row.error, row.next_attempt_at, row.finished_at], ['pending', 1, 500, 'the answer was HTTP 500', '2026-01-01T00:00:10Z', null]);
    r.advance(9000);
    await r.settle();
    assert.equal(r.sent.length, 1, 'not yet');
    r.advance(1000);
    reply = { status: 302 };
    await r.settle();
    [row] = await r.rows(id);
    assert.deepEqual([r.sent.length, row.error, row.next_attempt_at], [2, 'the answer was HTTP 302 (a redirect is not followed)', '2026-01-01T00:00:30Z']);
    assert.deepEqual([r.sent[1].headers['X-KariDNS-Delivery'], r.sent[1].body], [one.event.id, one.body], 'the same event');
    r.advance(20000);
    reply = { error: `no\nroute ${'x'.repeat(600)}` };
    await r.settle();
    [row] = await r.rows(id);
    assert.deepEqual([row.state, row.attempts, row.status, row.error.length, row.error.slice(0, 8), row.finished_at], ['failed', 3, null, 500, 'no route', '2026-01-01T00:00:30Z']);
    assert.ok(r.d.log.lines.some((l) => l.startsWith(`warn webhooks: zone.changed_outside ${one.event.id} was not delivered to destination ${id} after 3 attempt(s): no route`)));

    // SQLite3 keeps whole seconds: the next attempt is never earlier than its wait
    r.advance(700);
    reply = { status: 500 };
    touch(2);
    await r.settle();
    assert.equal((await r.rows(id))[0].next_attempt_at, '2026-01-01T00:00:41Z');
    reply = { status: 200 };
    r.advance(10300);
    await r.settle();
    assert.equal((await r.rows(id))[0].state, 'delivered');

    // the bound: two wait, the others are never sent: one row says how many
    reply = { status: 503 };
    r.other.exec("INSERT INTO domains (name, type) VALUES ('b1.test', 'NATIVE'), ('b2.test', 'NATIVE'), ('b3.test', 'NATIVE'), ('b4.test', 'NATIVE')");
    await r.settle();
    const rows = await r.rows(id);
    assert.deepEqual(rows.slice(0, 3).map((x) => [x.type, x.zone, x.state, x.attempts > 0]), [['webhook.overflow', null, 'failed', false], ['zone.created', 'b2.test', 'pending', true], ['zone.created', 'b1.test', 'pending', true]]);
    assert.deepEqual([rows.length, rows[0].error], [5, 'not sent: the queue of this destination was full (webhook-queue): 2 event(s)']);
    assert.deepEqual(rows[0].event, { api: 1, id: rows[0].event_id, type: 'webhook.overflow', time: iso(r.d.app.now()), webhook: { id }, dropped: 2 });
    assert.ok(r.d.log.lines.includes(`warn webhooks: 2 event(s) were not sent, the queue of their destination was full (webhook-queue = 2): 2 to destination ${id}`));

    // the history: the number of finished rows, then the age
    await r.d.backend.tx({ write: true }, (tx) => S.webhookPrune(tx, r.d.app.now(), 1));
    assert.deepEqual((await r.rows(id)).map((x) => x.state).sort(), ['failed', 'pending', 'pending']);
    r.advance(7 * 86400000 + 1000);
    await r.d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.webhooks SET enabled = 0'));
    await r.settle();
    assert.deepEqual((await r.rows(id)).map((x) => [x.zone, x.state]), [['b2.test', 'pending'], ['b1.test', 'pending']], 'the finished one is gone; what waits for a disabled destination stays, however old');
    // the age of a delivery is counted from its end, not from the day it was queued
    reply = { status: 200 };
    await r.d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.webhooks SET enabled = 1'));
    await r.settle();
    await r.d.backend.tx({ write: true }, (tx) => S.webhookPrune(tx, r.d.app.now(), 100));
    assert.deepEqual((await r.rows(id)).map((x) => x.state), ['delivered', 'delivered']);
    r.advance(7 * 86400000 + 1000);
    await r.d.backend.tx({ write: true }, (tx) => S.webhookPrune(tx, r.d.app.now(), 100));
    assert.deepEqual(await r.rows(id), []);
  } finally {
    await r.close();
  }
});

test('the destinations take turns: four that do not answer, with a long backlog, do not keep a fifth waiting', async () => {
  const gates = [];
  const r = await rig({ answer: (e) => (e.url === 'https://healthy.test/' ? { status: 200 } : new Promise((go) => { gates.push(() => go({ error: 'no answer within 10 s' })); })) });
  try {
    const now = r.d.app.now();
    const put = (id, n, at) => r.d.backend.tx({ write: true }, (tx) => S.webhookEnqueue(tx, Array.from({ length: n }, (_, i) => ({ webhook_id: id, event_id: `${id}-${i}`, type: 'zone.changed', zone: 'a.test', body: '{}', state: 'pending', error: null, at }))));
    for (let i = 0; i < 4; i++) await put(await r.ready({ url: `https://dead${i}.test/` }), 20, now - 3600000);
    await put(await r.ready({ url: 'https://healthy.test/' }), 5, now);
    await r.worker.tick();
    assert.deepEqual(r.sent.map((s) => new URL(s.url).hostname), ['dead0.test', 'dead1.test', 'dead2.test', 'dead3.test'], 'every place is taken');
    // one attempt after the other ends (its time is over); before each, what the free place started has settled
    for (let ended = 0; ended < 40; ended++) {
      const n = r.sent.length;
      gates.shift()();
      while (r.sent.length === n || gates.length < 4) await sleep(1);
    }
    const order = r.sent.map((s) => new URL(s.url).hostname);
    const at = order.flatMap((h, i) => (h === 'healthy.test' ? [i] : []));
    assert.equal(at.length, 5, 'all of its five were sent');
    assert.equal(at[0], 4, 'the first place that is free is its');
    for (let i = 1; i < 5; i++) assert.ok(at[i] - at[i - 1] <= 5, `at most one of each other destination between two of its own: ${order.join(' ')}`);
    for (let i = 0; i < 4; i++) assert.ok(order.filter((h) => h === `dead${i}.test`).length >= 10, 'the others have their turns too');
    r.worker.stopped = true;
    while (r.worker.busy.size) { gates.splice(0).forEach((g) => g()); await sleep(1); }
  } finally {
    await r.close();
  }
});

test('SQLite3: a bulk import is read in bounded batches, with the event loop free between them; what a full queue does not take is one row', async () => {
  const r = await rig({ settings: { 'webhook-queue': 300 } });
  try {
    const ids = [await r.ready(), await r.ready({ events: ['zone.created'] }), await r.ready({ events: ['zone.deleted'] })];
    const cursor = async () => (await r.d.backend.tx({}, (tx) => tx.get('SELECT last_id FROM auth.webhook_cursor'))).last_id;
    const pending = async (id) => (await r.d.backend.tx({}, (tx) => S.getWebhook(tx, id))).pending;
    const bulk = (p, n) => r.other.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${n}) INSERT INTO domains (name, type) SELECT '${p}' || i || '.test', 'NATIVE' FROM n`);
    const from = await cursor();
    bulk('z', 450);
    const seen = [];
    let turns = 0;
    let on = true;
    const count = () => { turns++; if (on) setImmediate(count); };
    setImmediate(count);
    for (let more = true; more;) {
      const t = turns;
      more = await r.worker.poll();
      seen.push([more, await cursor() - from, await pending(ids[0]), turns > t]);
    }
    on = false;
    assert.deepEqual(seen, [[true, 200, 200, true], [true, 400, 300, true], [false, 450, 300, true]]);
    const zones = (await r.rows(ids[0])).map((x) => x.zone);
    assert.equal(new Set(zones).size, 300, 'no event twice, none lost before the queue was full');
    await r.worker.recordDropped();
    for (const id of ids.slice(0, 2)) {
      const failed = (await r.rows(id)).filter((x) => x.state === 'failed');
      assert.deepEqual(failed.map((x) => [x.type, x.event.dropped]), [['webhook.overflow', 150]]);
    }
    assert.equal((await r.rows(ids[2])).length, 0);
    assert.equal(r.d.log.lines.filter((l) => /queue of their destination was full/.test(l)).length, 1);
    assert.ok(r.d.log.lines.includes(`warn webhooks: 300 event(s) were not sent, the queue of their destination was full (webhook-queue = 300): 150 to destination ${ids[0]}, 150 to destination ${ids[1]}`));

    // tick(): the whole import, sent while it is read; still one row a destination, however many batches it took
    r.sent.length = 0;
    r.worker.dispatch = async () => {};
    bulk('y', 1000);
    await r.worker.tick();
    delete r.worker.dispatch;
    assert.deepEqual((await r.rows(ids[0])).filter((x) => x.state === 'failed').map((x) => x.event.dropped), [1000, 150]);
    // the database is away when the numbers are written: they are kept for the next time
    const { tx } = r.d.backend;
    r.worker.dropped.set(ids[0], 7);
    r.d.backend.tx = async () => { throw new Error('the database is away'); };
    await r.worker.tick();
    r.d.backend.tx = tx;
    await r.worker.recordDropped();
    assert.equal((await r.rows(ids[0]))[0].event.dropped, 7);
    assert.equal(r.worker.dropped.size, 0);
    await r.d.backend.tx({ write: true }, (t) => t.run("DELETE FROM auth.webhook_deliveries"));

    // a batch ends before the row that begins the next group, and a rename (two groups) is never cut in two; rows of a group that is there go on to it
    r.other.exec("BEGIN; UPDATE domains SET type = 'MASTER' WHERE name GLOB 'z*' AND CAST(substr(name, 2) AS INTEGER) <= 199; UPDATE domains SET name = 'renamed.test' WHERE name = 'z300.test'; UPDATE domains SET master = 'x' WHERE name = 'z1.test'; UPDATE domains SET name = 'again.test' WHERE name = 'z301.test'; COMMIT");
    const one = await S.webhookNews(r.d.backend);
    assert.deepEqual([one.groups.length, one.more, one.groups.slice(-2).map((g) => [g.zone, g.first])], [201, true, [['z300.test', 'D'], ['renamed.test', 'I']]]);
    await r.d.backend.tx({ write: true }, (t) => S.webhookPoll(t, one));
    const two = await S.webhookNews(r.d.backend);
    assert.deepEqual([two.groups.map((g) => [g.zone, g.first]), two.more], [[['z301.test', 'D'], ['again.test', 'I']], false]);
  } finally {
    await r.close();
  }
});

test('attempts that end without a connection (no secret opens) do not hold the event loop, nor start more than there are places', async () => {
  const r = await rig();
  try {
    const now = r.d.app.now();
    for (let i = 0; i < 6; i++) {
      const id = await r.hook({ max_attempts: 1 });
      await r.d.backend.tx({ write: true }, (tx) => S.webhookEnqueue(tx, Array.from({ length: 50 }, (_, k) => ({ webhook_id: id, event_id: `${k}`, type: 'zone.changed', zone: 'a.test', body: '{}', state: 'pending', error: null, at: now }))));
    }
    let turns = 0;
    let most = 0;
    let on = true;
    const count = () => { turns++; most = Math.max(most, r.worker.busy.size); if (on) setImmediate(count); };
    setImmediate(count);
    await r.settle();
    on = false;
    assert.equal((await r.d.backend.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM auth.webhook_deliveries WHERE state = 'failed'"))).n, 300);
    assert.ok(turns >= 300 / 4, `the event loop went round ${turns} times in 300 attempts`);
    assert.ok(most <= 8, `${most} attempts were busy at once`);                         // (four that run, and those that have ended and look for the next)
  } finally {
    await r.close();
  }
});

test('at most four attempts at once, one per destination; a lease that ended is taken again; stop() waits', async () => {
  const gates = [];
  let most = 0;
  let now = 0;
  const per = new Map();
  const r = await rig({ answer: async (e) => {
    const to = e.url;
    now++;
    per.set(to, (per.get(to) ?? 0) + 1);
    assert.equal(per.get(to), 1, 'one per destination');
    most = Math.max(most, now);
    await new Promise((go) => { gates.push(go); });
    now--;
    per.set(to, per.get(to) - 1);
    return { status: 200 };
  } });
  try {
    for (let i = 0; i < 6; i++) await r.ready({ name: `n${i}`, url: `https://h${i}.test/` });
    r.other.exec("UPDATE records SET ttl = 9 WHERE name IN ('www.example.test', 'www.other.test')");
    await r.worker.tick();
    await r.worker.tick();
    while (r.sent.length < 12 || gates.length) { gates.splice(0).forEach((g) => g()); await sleep(5); }
    while (r.worker.busy.size) await Promise.all([...r.worker.busy]);
    assert.equal(most, 4);
    assert.equal(new Set(r.sent.map((s) => `${s.url} ${s.event.id}`)).size, 12);

    // a process that died in an attempt: its lease keeps the delivery for a minute, then it is made again with the attempt counted
    r.other.exec("UPDATE records SET ttl = 10 WHERE name = 'www.example.test'");
    assert.equal(await r.worker.poll(), false);
    const at = r.d.app.now();
    const taken = await S.webhookClaim(r.d.backend, at, at + 60000, 1);
    assert.equal(taken.length, 1);
    assert.equal((await S.webhookClaim(r.d.backend, at, at + 60000, 9)).filter((x) => x.webhook_id === taken[0].webhook_id).length, 0);
    const again = (await S.webhookClaim(r.d.backend, at + 60001, at + 120000, 9)).find((x) => x.id === taken[0].id);
    assert.equal(again.attempts, 2);
    // the first attempt ends after all: it does not write over the second
    await r.d.backend.tx({ write: true }, (tx) => S.webhookResult(tx, { id: taken[0].id, attempts: 1, state: 'delivered', status: 200, error: null, nextMs: at, nowMs: at }));
    assert.equal((await r.rows(taken[0].webhook_id))[0].state, 'pending');

    // start() repeats by itself; stop() waits for the attempt that runs and starts no other
    r.advance(200000);
    const before = r.sent.length;
    r.worker.start();
    while (r.sent.length < before + 4) await sleep(5);
    let stopped = false;
    const p = r.worker.stop().then(() => { stopped = true; });
    await sleep(30);
    assert.equal(stopped, false);
    gates.splice(0).forEach((g) => g());
    await p;
    assert.equal(r.sent.length, before + 4);
    await r.worker.dispatch();
    assert.equal(r.sent.length, before + 4);
    r.other.exec("UPDATE records SET ttl = 11 WHERE name = 'www.example.test'");
    await r.worker.tick();
  } finally {
    await r.close();
  }
});

test('the worker says a problem once, a secret that does not open is a failed attempt, and the real lookup is the default', async () => {
  const r = await rig();
  try {
    const id = await r.hook();
    r.other.exec("UPDATE records SET ttl = 9 WHERE name = 'www.example.test'");
    await r.settle();
    assert.match((await r.rows(id))[0].error, /^not sent: the secret does not open with totp-key-file/);
    assert.equal(r.sent.length, 0);
    const tx = r.d.backend.tx;
    r.d.backend.tx = async () => { throw new Error('the database is away'); };
    await r.worker.tick();
    await r.worker.tick();
    r.worker.launch({ id: 1, webhook_id: id, event_id: 'E', secret: '' });
    while (r.worker.busy.size) await Promise.all([...r.worker.busy]);
    r.d.backend.tx = tx;
    assert.deepEqual(r.d.log.lines.filter((l) => /is away/.test(l)), ['warn webhooks: the database is away', 'warn webhooks: delivery E: the database is away']);
    await r.settle();
    // the timer: start() runs again by itself until it is stopped
    const w = new WebhookWorker(r.d.app);
    assert.equal(typeof w.guard().lookup, 'function');
    let ticks = 0;
    w.tick = async () => { ticks++; };
    const real = globalThis.setTimeout;
    globalThis.setTimeout = (fn, ms, ...a) => real(fn, ms === 2000 ? 1 : ms, ...a);
    try { w.start(); while (ticks < 3) await sleep(2); } finally { globalThis.setTimeout = real; }
    await w.stop();
    // more to read: tick() goes on until there is none, or it is stopped
    const m = new WebhookWorker(r.d.app);
    let polls = 0;
    m.poll = async () => { polls++; if (polls === 5) m.stopped = true; return true; };
    await m.tick();
    assert.equal(polls, 5);
    // a dataset the service does not serve
    const u = new WebhookWorker(r.d.app);
    r.other.exec("UPDATE records SET ttl = 12 WHERE name = 'www.example.test'");
    const ds = r.d.app.datasetOfSchema;
    r.d.app.datasetOfSchema = () => undefined;
    await u.poll();
    r.d.app.datasetOfSchema = ds;
    assert.equal((await r.rows(id)).length, 1);
  } finally {
    await r.close();
  }
});

// ---------------------------------------------------------------- the API
test('the API: who may, the fields, the secret shown once, the audit, the deliveries', async () => {
  const d = await deploy({ settings: { 'webhook-allow': 'hook.internal.test, 10.1.0.0/16' } });
  try {
    await cast(d);
    const root = await d.login('root', 'correct horse battery');
    const dom = await d.login('dom', 'dom password 12345');
    const asRoot = d.as(root);
    const tok = await asRoot('POST', '/tokens', { body: { name: 't', password: 'correct horse battery' } });
    const { token } = tok.body;
    assert.equal((await d.request('GET', '/auth/me', { token })).status, 200, JSON.stringify(tok.body));
    for (const [m, p, body] of [['GET', '/webhooks'], ['POST', '/webhooks', { name: 'x', url: 'https://h.example.test/' }], ['GET', '/webhooks/1'], ['PATCH', '/webhooks/1', { enabled: false }], ['DELETE', '/webhooks/1'],
      ['POST', '/webhooks/1/secret'], ['GET', '/webhooks/1/deliveries'], ['POST', '/webhooks/1/test']]) {
      assert.equal((await d.as(dom)(m, p, { body })).status, 403, `${m} ${p} as a domain master`);
      assert.equal((await d.request(m, p, { token, body })).status, 403, `${m} ${p} with a global master's token`);
      if (p !== '/webhooks') assert.equal((await asRoot(m, p, { body })).status, 404, `${m} ${p}`);
    }
    const made = await asRoot('POST', '/webhooks', { body: { name: 'ops', url: 'https://hook.example.test/in?k=1', events: ['zone.deleted', 'zone.created', 'zone.deleted'] } });
    assert.equal(made.status, 201, made.text);
    const id = made.body.webhook.id;
    assert.equal(made.headers.get('location'), `/api/v1/webhooks/${id}`);
    assert.match(made.body.secret, /^whsec_/);
    const { created_at: ca, updated_at: ua, ...w } = made.body.webhook;
    assert.ok(ca && ua);
    assert.deepEqual(w, { id, name: 'ops', url: 'https://hook.example.test/in?k=1', enabled: true, events: ['zone.created', 'zone.deleted'], include_signer: false, max_attempts: 8, retry_seconds: 30, retention_days: 7, pending: 0, created_by: 1 });
    const stored = async () => (await d.backend.tx({}, (tx) => S.webhookSecrets(tx)))[0].secret;
    assert.equal(unwrapSecret(d.app.key, id, await stored(), 'webhook'), made.body.secret);

    for (const [body, re] of [[{ url: 'https://127.0.0.1/' }, /not a public one/], [{ url: 'http://hook.internal.test/' }, /webhook-allow-http is off/], [{ url: 'https://[::1]/' }, /not a public one/], [{ url: 'https://a b/' }, /ASCII/],
      [{ events: [] }, /elements/], [{ events: ['zone.other'] }, /one of zone\.created/], [{ max_attempts: 21 }, /1 to 20/], [{ retry_seconds: 0 }, /1 to 3600/], [{ retention_days: 91 }, /1 to 90/], [{ secret: 'mine' }, /not known/], [{}, /nothing to change/],
      [{ allow: '10.0.0.0/8' }, /not known/]]) {
      const x = await asRoot('PATCH', `/webhooks/${id}`, { body });
      assert.equal(x.status, 400, JSON.stringify(body));
      assert.match(x.text, re);
    }
    const up = await asRoot('PATCH', `/webhooks/${id}`, { body: { url: 'https://10.1.2.3/', include_signer: true, enabled: false, max_attempts: 2, retry_seconds: 5, retention_days: 1, name: 'ops2' } });
    assert.deepEqual([up.status, up.body.webhook.url, up.body.webhook.include_signer, up.body.webhook.enabled, up.body.webhook.name, up.body.secret], [200, 'https://10.1.2.3/', true, false, 'ops2', undefined]);
    assert.equal((await asRoot('POST', '/webhooks', { body: { name: 'ops2', url: 'https://h.example.test/' } })).status, 409, 'the name is unique');

    assert.equal((await asRoot('POST', `/webhooks/${id}/test`)).status, 409, 'disabled');
    await asRoot('PATCH', `/webhooks/${id}`, { body: { enabled: true } });
    const t = await asRoot('POST', `/webhooks/${id}/test`);
    assert.equal(t.status, 202);
    const worker = new WebhookWorker(d.app, { post: async (p) => { assert.equal(p.guard.checkUrl(p.url), null); return { status: 404 }; } });
    await worker.tick();
    while (worker.busy.size) await Promise.all([...worker.busy]);
    const list = await asRoot('GET', `/webhooks/${id}/deliveries?state=failed`);
    assert.deepEqual(list.body.deliveries.map((x) => [x.event_id, x.type, x.zone, x.state, x.attempts, x.status, x.event.webhook.name]), [[t.body.event_id, 'webhook.test', null, 'failed', 1, 404, 'ops2']]);
    d.app.settings['webhook-queue'] = 1;
    assert.equal((await asRoot('POST', `/webhooks/${id}/test`)).status, 202);
    assert.equal((await asRoot('POST', `/webhooks/${id}/test`)).status, 409, 'full');
    const p1 = await asRoot('GET', `/webhooks/${id}/deliveries?limit=1`);
    assert.equal(p1.body.deliveries[0].state, 'pending');
    const p2 = await asRoot('GET', `/webhooks/${id}/deliveries?limit=1&cursor=${p1.body.next_cursor}`);
    assert.deepEqual([p2.body.deliveries[0].state, p2.body.next_cursor], ['failed', null]);

    const rot = await asRoot('POST', `/webhooks/${id}/secret`);
    assert.equal(rot.status, 200);
    assert.notEqual(rot.body.secret, made.body.secret);
    assert.equal(unwrapSecret(d.app.key, id, await stored(), 'webhook'), rot.body.secret);
    assert.deepEqual((await asRoot('GET', '/webhooks')).body.webhooks.map((x) => [x.id, x.pending, 'secret' in x]), [[id, 1, false]]);
    assert.equal((await asRoot('GET', `/webhooks/${id}`)).body.webhook.name, 'ops2');

    for (let i = 0; i < 49; i++) await d.backend.tx({ write: true }, (tx) => S.createWebhook(tx, { name: `n${i}`, url: 'https://h.test/', events: ['zone.changed'] }, () => 'x', null, 0));
    assert.equal((await asRoot('POST', '/webhooks', { body: { name: 'one too many', url: 'https://h.example.test/' } })).status, 409);
    const l1 = await asRoot('GET', '/webhooks?limit=30');
    const l2 = await asRoot('GET', `/webhooks?limit=30&cursor=${l1.body.next_cursor}`);
    assert.deepEqual([l1.body.webhooks.length, l2.body.webhooks.length, l2.body.next_cursor], [30, 20, null]);
    assert.equal((await asRoot('DELETE', `/webhooks/${id}`)).status, 204);
    assert.equal(await d.backend.tx({}, async (tx) => (await tx.get('SELECT count(*) AS n FROM auth.webhook_deliveries')).n), 0, 'its deliveries go with it');
    const audit = await d.backend.tx({}, (tx) => tx.all("SELECT op, principal_name, before, after FROM auth.karidns_auth_audit WHERE table_name = 'webhooks' AND row_id = $1 ORDER BY id", [id]));
    assert.deepEqual([audit[0].op, audit.at(-1).op, audit[0].principal_name], ['I', 'D', 'root']);
    for (const a of audit) for (const j of [a.before, a.after]) if (j) assert.equal(JSON.parse(j).secret, '<redacted>');
    assert.ok(!d.log.lines.some((l) => l.includes('whsec_')));
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------- PostgreSQL: the statements
test('PostgreSQL: the worker calls the functions of the schema only', async () => {
  const log = [];
  const answer = [];
  const tx = { dialect: 'pg', A: 'karidns_auth.', ts: (ms) => new Date(ms), all: async (q, p = []) => { log.push([q, p]); return answer.shift() ?? []; }, get: async (q, p = []) => { log.push([q, p]); return { n: 1 }; }, run: async (q, p = []) => { log.push([q, p]); return { changes: 1 }; } };
  const backend = { dialect: 'pg', tx: async (o, fn) => { log.push([o.write ? 'write' : 'read', []]); return fn(tx); } };
  assert.deepEqual(await S.webhookNews(backend), { any: true, unaudited: false });
  answer.push([{ e: { zone: 'a.test', at: '2026-01-01T00:00:00.5+00:00', first: null } }, { e: { more: true } }]);
  assert.deepEqual(await S.webhookPoll(tx, {}), { groups: [{ zone: 'a.test', at: Date.parse('2026-01-01T00:00:00.500Z'), first: null }], more: true });
  answer.push([{ id: 1, events: 'zone.created,zone.changed', include_signer: true, pending: '3' }]);
  assert.deepEqual(await S.webhookTargets(tx), [{ id: 1, events: ['zone.created', 'zone.changed'], include_signer: true, pending: 3 }]);
  await S.webhookEnqueue(tx, Array.from({ length: 1001 }, () => ({ webhook_id: 1, at: 0 })));
  await S.webhookClaim(backend, 1, 2, 4);
  await S.webhookResult(tx, { id: 1, attempts: 2, state: 'failed', status: null, error: 'x', nextMs: 5, nowMs: 6 });
  await S.webhookPrune(tx, 7, 8);
  assert.deepEqual(log.map(([q]) => q), ["SELECT set_config('statement_timeout', '300000', true)", 'SELECT e FROM karidns_auth.webhook_poll($1) AS e', 'SELECT id, events, include_signer, pending FROM karidns_auth.webhook_targets()',
    'SELECT karidns_auth.webhook_enqueue($1::jsonb) AS n', 'SELECT karidns_auth.webhook_enqueue($1::jsonb) AS n', 'write', 'SELECT * FROM karidns_auth.webhook_claim($1, $2, $3::integer)',
    'SELECT karidns_auth.webhook_result($1, $2::integer, $3, $4::integer, $5, $6, $7) AS n', 'SELECT karidns_auth.webhook_prune($1, $2::integer) AS n']);
  assert.deepEqual([JSON.parse(log[3][1][0]).length, JSON.parse(log[4][1][0])], [1000, [{ webhook_id: 1, at: '1970-01-01T00:00:00.000Z' }]]);
});

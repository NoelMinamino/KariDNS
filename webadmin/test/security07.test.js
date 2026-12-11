// The findings of the external audit of 0.7 (WebAdmin), each as the request that showed it: the coarse authorization before the names of a body are converted
// and the bound on their number, $GENERATE wherever it stands, the lock of an account against the password and code checks of a session, a TOTP code accepted
// once, POST /grants that tells nothing before the authority, the audit page of hidden rows, the path after its dot segments, and the smaller ones (a zone
// created by a global master that also holds a subdomain grant, /version, a concurrent PATCH and DELETE of a zone, TYPE6 in a template, the key set of a provider).

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { deploy, cast, makeRun, ok, exit, applyDoc, entry } from './helpers.js';
import { idnRun, isIdnCall } from './idn_fake.js';
import { hotp, totpStep, base32Decode } from '../lib/crypto.js';
import { newSession } from '../lib/session.js';
import { parseTemplate, templateZoneText } from '../lib/templates.js';
import { checkEndpoint, OidcError, Oidc } from '../lib/oidc.js';
import { MAX_IDN_SLOTS } from '../lib/idn.js';
import * as S from '../lib/store.js';
import { FakeIdp } from './fakeidp.js';

const KZ = '/opt/karidns-zone';
const code = (b32, ms, step = 0) => hotp(base32Decode(b32), totpStep(ms / 1000) + step);
const is = (r, status, type) => {
  assert.equal(r.status, status, JSON.stringify(r.body));
  if (type) assert.equal(r.body.type, `urn:karidns:api:${type}`, JSON.stringify(r.body));
};
const withDeploy = (opts, fn) => async () => {
  const d = await deploy(opts);
  try { await fn(d); } finally { await d.close(); }
};
// a scripted karidns-zone: idn from the table of idn_fake.js, apply answers with `diff`
const tools = (diff = []) => makeRun((c) => {
  if (isIdnCall(c)) return idnRun(c.input);
  if (c.file !== KZ) return exit(0, { stdout: 'OK\n' });
  return ok(applyDoc({ apply: c.argv.includes('--dry-run') ? { dry_run: true, diff } : { dry_run: false, committed: true, created: c.argv.includes('--create'), generation: 0, diff } }));
});
const nobody = async (d) => {
  await d.makeUser('nobody', 'nobody password 1234');
  return d.as(await d.login('nobody', 'nobody password 1234'));
};

// ---------------------------------------------------------------------------------------------------------------------------------- F-10
test('names of a body are converted only after the coarse authorization, and at most MAX_IDN_SLOTS of them', async () => {
  const t = tools();
  const d = await deploy({ run: t.run, settings: { 'karidns-zone': KZ } });
  try {
    await cast(d);
    const n = await nobody(d);
    const idnCalls = () => t.calls.filter(isIdnCall).length;
    const rrsets = Array.from({ length: 50 }, () => ({ name: 'ウェブ.example.test', type: 'A', changetype: 'REPLACE', ttl: 300, records: [{ content: '192.0.2.1' }] }));
    // a principal without grants: the creation of a zone (global masters) and a change set of a zone it has no grant on
    is(await n('POST', '/datasets/main/zones', { body: { name: '例え.test', rrsets } }), 403, 'forbidden');
    is(await n('PATCH', '/datasets/main/zones/example.test/rrsets', { body: { rrsets } }), 404, 'not-found');
    is(await n('POST', '/templates', { body: { name: 't', records: [{ owner: 'ウェブ', type: 'A', content: '192.0.2.1' }] } }), 403, 'forbidden');
    is(await n('POST', '/grants', { body: { principal: 1, role: 'domain_master', zone: '例え.test', policy: 1 } }), 403, 'escalation');
    assert.equal(idnCalls(), 0, 'karidns-zone idn did not run for a refused principal');
    // the bound: more names than any route takes is a 400 before the tool runs, for anybody
    const root = d.as(await d.login('root', 'correct horse battery'));
    const many = Array.from({ length: MAX_IDN_SLOTS + 1 }, (_, i) => ({ name: `ウェブ${i}.example.test` }));
    is(await root('POST', '/datasets/main/zones', { body: { name: 'x.test', rrsets: many } }), 400, 'bad-request');
    assert.equal(idnCalls(), 0);
    // a zone in Unicode in the path is still converted before the authorization that needs it (a domain master of 例え.test reaches its zone)
    const dom = d.as(await d.login('dom', 'dom password 12345'));
    is(await dom('PATCH', `/datasets/main/zones/${encodeURIComponent('例え.test')}/rrsets`, { body: { rrsets } }), 404, 'not-found');
    assert.equal(idnCalls(), 1, 'one run for the path, none for the body');
  } finally { await d.close(); }
});

// ---------------------------------------------------------------------------------------------------------------------------------- F-09
test('karidns-zone gets --max-records for every zone text; $GENERATE at the start of a line is refused early', async () => {
  const t = tools([entry('www.example.test.', 'A', null, ['300 A 192.0.2.1'])]);
  const d = await deploy({ run: t.run, settings: { 'karidns-zone': KZ } });
  try {
    await cast(d);
    const dom = d.as(await d.login('dom', 'dom password 12345'));
    for (const line of ['$GENERATE 1-100000 h$ A 192.0.2.1', '  $generate 1-100000 h$ A 192.0.2.1']) {
      const r = await dom('POST', '/datasets/main/zones/example.test/import', { body: { zone_text: `$ORIGIN example.test.\r\n${line}\n`, dry_run: true } });
      is(r, 400, 'bad-request');
      assert.match(r.body.detail, /\$GENERATE is not accepted/);
    }
    assert.equal(t.calls.length, 0);
    // the other spellings (refused by the zone parser, as BIND does) and the word in a comment go to the tool, with the bound
    for (const line of ['($GENERATE 1-100000 h$ A 192.0.2.1)', '"$GENERATE" 1-100000 h$ A 192.0.2.1', 'www 300 TXT "a" ; $generate in a comment']) {
      is(await dom('POST', '/datasets/main/zones/example.test/import', { body: { zone_text: `$ORIGIN example.test.\n${line}\n`, dry_run: true } }), 200);
    }
    assert.ok(t.calls.length >= 3 && t.calls.every((c) => c.argv.join(' ').includes('--max-records 20000')), JSON.stringify(t.calls.map((c) => c.argv)));
  } finally { await d.close(); }
  // the refusal of karidns-zone for a text over the bound is a 422 with its code
  const over = makeRun(() => exit(1, { stdout: JSON.stringify({ ...applyDoc(), result: 'fail', apply: undefined,
    messages: [{ severity: 'error', code: 'zone.limits', text: 'standard input: 20001 records, more than --max-records 20000 (the WebAdmin\'s max-input-records); nothing was written', file: 'standard input', line: null }] }) }));
  const d2 = await deploy({ run: over.run, settings: { 'karidns-zone': KZ } });
  try {
    await cast(d2);
    const dom = d2.as(await d2.login('dom', 'dom password 12345'));
    const r = await dom('POST', '/datasets/main/zones/example.test/import', { body: { zone_text: '$ORIGIN example.test.\nwww 300 A 192.0.2.1\n', dry_run: true } });
    is(r, 422, 'zone-checks-failed');
    assert.equal(r.body.errors[0].code, 'zone.limits');
  } finally { await d2.close(); }
});

// ---------------------------------------------------------------------------------------------------------------------------------- F-36
test('a network locked out of the account: the password check of a session and the TOTP code checks fail even when right', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const s = await d.login('dom', 'dom password 12345');
  const dom = d.as(s);
  // TOTP on for dom (before the lock)
  const enrol = await dom('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
  const conf = await dom('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t), password: 'dom password 12345' } });
  is(conf, 200);
  const dom2 = d.as({ cookie: /karidns_session=([^;]+)/.exec(conf.headers.get('set-cookie'))[1], csrf: conf.body.csrf });
  // a session that has not done its TOTP step (as after a sign-in with a provider)
  const half = await d.backend.tx({ principal: 2, write: true }, (tx) => newSession(d.app, tx, 2, { totpOk: false, client: 'test' }));
  const pending = d.as({ cookie: half.value, csrf: half.csrf });
  for (let i = 0; i < 10; i++) await d.request('POST', '/auth/login', { body: { user: 'dom', password: 'not the password' } });
  assert.equal(d.app.lockouts.locked(2, '127.0.0.1'), true);
  clock.t += 31000;
  is(await pending('POST', '/auth/totp', { body: { action: 'verify', code: code(enrol.body.secret, clock.t) } }), 403, 'wrong-code');
  is(await dom2('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'another password 123' } }), 403, 'wrong-password');
  is(await dom2('POST', '/auth/totp', { body: { action: 'disable', password: 'dom password 12345', code: code(enrol.body.secret, clock.t) } }), 403, 'wrong-password');
  // the lock ends: the same checks work (the password is still the old one)
  d.app.lockouts.succeed(2, '127.0.0.1');
  is(await pending('POST', '/auth/totp', { body: { action: 'verify', code: code(enrol.body.secret, clock.t) } }), 200);
  is(await dom2('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'another password 123' } }), 200);
}));

test('a user without a password (a linked identity): TOTP disable while the network is locked is a wrong code', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  const pol = await d.makePolicy({ name: 'p' });
  const id = await d.makeUser('idp-user', null, { grants: [{ role: 'domain_master', zone: 'example.test', policyId: pol, schema: '' }] });
  await d.backend.tx({ write: true }, (tx) => tx.run('INSERT INTO auth.credentials (principal_id, oidc_issuer, oidc_subject) VALUES ($1, $2, $3)', [id, 'https://idp.example.test', 'sub-1']));
  const s = await d.backend.tx({ principal: id, write: true }, (tx) => newSession(d.app, tx, id, { totpOk: true, client: 'test' }));
  const u = d.as({ cookie: s.value, csrf: s.csrf });
  const enrol = await u('POST', '/auth/totp', { body: { action: 'enroll' } });
  const conf = await u('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t) } });
  is(conf, 200);
  const u2 = d.as({ cookie: /karidns_session=([^;]+)/.exec(conf.headers.get('set-cookie'))[1], csrf: conf.body.csrf });
  for (let i = 0; i < 10; i++) d.app.lockouts.fail(id, '127.0.0.1');
  clock.t += 31000;
  is(await u2('POST', '/auth/totp', { body: { action: 'disable', code: code(enrol.body.secret, clock.t) } }), 403, 'wrong-code');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- F-37
test('a TOTP code is accepted once, also by concurrent logins (RFC 6238 section 5.2)', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  const enrol = await dom('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
  is(await dom('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t), password: 'dom password 12345' } }), 200);
  const body = { user: 'dom', password: 'dom password 12345', totp: code(enrol.body.secret, clock.t, 1) };
  const rs = await Promise.all([1, 2, 3].map(() => d.request('POST', '/auth/login', { body })));
  assert.deepEqual(rs.map((r) => r.status).sort(), [200, 401, 401]);
  is(await d.request('POST', '/auth/login', { body }), 401, 'invalid-credentials');
  // the verify step of a session takes the same rule: two at once, one wins
  clock.t += 60000;
  const halves = await Promise.all([1, 2].map(() => d.backend.tx({ principal: 2, write: true }, (tx) => newSession(d.app, tx, 2, { totpOk: false, client: 'test' }))));
  const c2 = code(enrol.body.secret, clock.t);
  const vs = await Promise.all(halves.map((h) => d.as({ cookie: h.value, csrf: h.csrf })('POST', '/auth/totp', { body: { action: 'verify', code: c2 } })));
  assert.deepEqual(vs.map((r) => r.status).sort(), [200, 403]);
}));

test('recordLoginSuccess: the TOTP secret is replaced only when it is still the one the code was checked against', withDeploy({}, async (d) => {
  await cast(d);
  await d.backend.tx({ write: true }, (tx) => S.setTotp(tx, 2, 'old-wrapped', true));
  assert.equal(await d.backend.tx({ principal: 2, write: true }, (tx) => S.recordLoginSuccess(tx, 2, 'new-wrapped', 'not-it')), false);
  assert.equal(await d.backend.tx({ principal: 2, write: true }, (tx) => S.recordLoginSuccess(tx, 2, 'new-wrapped', 'old-wrapped')), true);
  assert.equal((await d.backend.tx({}, (tx) => S.getCredentials(tx, 2))).totp_secret, 'new-wrapped');
  assert.equal(await d.backend.tx({ principal: 2, write: true }, (tx) => S.recordLoginSuccess(tx, 2)), true);
}));

// ---------------------------------------------------------------------------------------------------------------------------------- F-38
test('POST /grants: the authority first, then one 404 for a principal or policy that is missing or not seen', withDeploy({}, async (d) => {
  const c = await cast(d);
  const n = await nobody(d);
  const g = (as, principal, policy) => as('POST', '/grants', { body: { principal, role: 'domain_master', zone: 'example.test', policy } });
  for (const [p, q] of [[c.root, c.all], [9999, c.all], [c.root, 9999]]) is(await g(n, p, q), 403, 'escalation');
  // a dataset that is not there answers as one without a grant (it told which dataset names exist)
  for (const dataset of ['main', 'nothere']) is(await n('POST', '/grants', { body: { principal: c.root, role: 'domain_master', dataset, zone: 'example.test', policy: c.all } }), 403, 'escalation');
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  const missing = await g(dom, c.dom, 9999);
  const unseen = await g(dom, c.dom, c.all);
  is(missing, 404, 'not-found');
  is(unseen, 404, 'not-found');
  assert.equal(missing.body.detail, unseen.body.detail);
  is(await g(dom, 9999, c.web), 404, 'not-found');
  // a policy it sees that is wider than its own: escalation
  const wide = await d.makePolicy({ name: 'wide', allowed_types: ['A', 'MX'] });
  await d.backend.tx({ write: true }, (tx) => S.createGrant(tx, { principalId: c.sub, grantedBy: null, role: 'subdomain_master', schema: '', zone: 'example.test', suffix: 'w.example.test', policyId: wide }));
  is(await dom('GET', `/rr-policies/${wide}`), 200);
  is(await g(dom, c.dom, wide), 403, 'escalation');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- F-39
test('GET /audit: no cursor of a hidden row; nothing for a principal that may read no audit row', withDeploy({}, async (d) => {
  await cast(d);
  await d.backend.tx({ write: true }, async (tx) => {
    for (let i = 0; i < 2100; i++) await tx.run("INSERT INTO karidns_audit_log (at, db_role, table_name, op, zone_name, row_id) VALUES ('2026-12-01T10:00:00Z', 'x', 'records', 'I', 'other.test', ?)", [i]);
    for (let i = 0; i < 3; i++) await tx.run("INSERT INTO karidns_audit_log (at, db_role, table_name, op, zone_name, row_id) VALUES ('2026-12-01T09:00:00Z', 'x', 'records', 'I', 'example.test', ?)", [i]);
  });
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  const r = await dom('GET', '/audit');
  is(r, 200);
  assert.ok(r.body.audit.length >= 3 && r.body.audit.every((a) => a.zone === 'example.test.'), JSON.stringify(r.body.audit.map((a) => a.zone)));
  assert.equal(r.body.next_cursor, null);
  const p = await dom('GET', '/audit?limit=2');
  assert.ok(p.body.next_cursor);
  const at = JSON.parse(Buffer.from(p.body.next_cursor, 'base64url').toString());
  assert.equal(at.i, p.body.audit[1].id, 'the cursor names the last row shown');
  const n = await nobody(d);
  for (const q of ['/audit', '/audit?zone=other.test', '/audit?zone=nothere.test']) assert.deepEqual((await n('GET', q)).body, { api: 1, audit: [], next_cursor: null });
  is(await n('GET', '/audit?zone=a..b'), 400, 'bad-request');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- F-42
test('a path whose dot segments leave /api/v1/ is a 404', withDeploy({}, async (d) => {
  const port = d.server.address().port;
  const get = (p) => new Promise((resolve, reject) => {
    const q = http.request({ host: '127.0.0.1', port, path: p, method: 'GET' }, (s) => { s.resume(); s.on('end', () => resolve(s.statusCode)); });
    q.on('error', reject);
    q.end();
  });
  assert.equal(await get('/api/v1/../../123456/health'), 404);
  assert.equal(await get('/api/v1/../../123456/version'), 404);
  assert.equal(await get('/api/v1/x/../health'), 200, 'a dot segment that stays inside is the route it names');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- F-70
test('a global master that also holds a subdomain grant with max_rr on the new zone creates it', async () => {
  const diff = [entry('new.test.', 'SOA', null, ['3600 SOA ns1.new.test. hostmaster.new.test. 2026110800 7200 3600 1209600 300']), entry('new.test.', 'NS', null, ['3600 NS ns1.new.test.']),
    entry('www.new.test.', 'A', null, ['300 A 192.0.2.1'])];
  const t = tools(diff);
  const d = await deploy({ run: t.run, settings: { 'karidns-zone': KZ } });
  try {
    const c = await cast(d);
    const lim = await d.makePolicy({ name: 'lim', allowed_types: ['A'], max_rr: 10 });
    await d.backend.tx({ write: true }, (tx) => S.createGrant(tx, { principalId: c.root, grantedBy: null, role: 'subdomain_master', schema: '', zone: 'new.test', suffix: 'www.new.test', policyId: lim }));
    const root = d.as(await d.login('root', 'correct horse battery'));
    const r = await root('POST', '/datasets/main/zones', { body: { name: 'new.test', soa: { mname: 'ns1.new.test', rname: 'hostmaster.new.test' }, nameservers: ['ns1.new.test'], dry_run: true,
      rrsets: [{ name: 'www.new.test', type: 'A', changetype: 'REPLACE', ttl: 300, records: [{ content: '192.0.2.1' }] }] } });
    is(r, 200);
    assert.equal(r.body.allowed, true);
  } finally { await d.close(); }
});

test('/version names only the datasets of the principal, as /datasets', withDeploy({}, async (d) => {
  await cast(d);
  const n = await nobody(d);
  assert.deepEqual((await n('GET', '/version')).body.datasets, []);
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  assert.deepEqual((await dom('GET', '/version')).body.datasets, ['main']);
}));

test('PATCH and DELETE of a zone wait for the lock of the zone and read the zone there', withDeploy({}, async (d) => {
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const pause = () => new Promise((r) => { setTimeout(r, 100); });
  // a PATCH while the zone is deleted under the lock: 404, not a 500
  let release = await d.app.locks.acquire('main/other.test');
  const patch = root('PATCH', '/datasets/main/zones/other.test', { body: { views: [] } });
  await pause();
  await d.backend.tx({ write: true }, (tx) => S.deleteZone(tx, '', 2, 'other.test'));
  release();
  is(await patch, 404, 'not-found');
  // two deletions at once: one deletes, the other finds no zone
  release = await d.app.locks.acquire('main/example.test');
  const dels = [1, 2].map(() => root('DELETE', '/datasets/main/zones/example.test', { body: { confirm: 'example.test' } }));
  await pause();
  release();
  const rs = await Promise.all(dels);
  assert.deepEqual(rs.map((r) => r.status).sort(), [200, 404], JSON.stringify(rs.map((r) => r.body)));
}));

test('a template takes no SOA, also not as TYPE6; TYPE2 at the apex is its NS', () => {
  const types = new Set(['A', 'NS', 'SOA']);
  for (const type of ['SOA', 'TYPE6', 'type06']) assert.throws(() => parseTemplate({ name: 't', records: [{ owner: '@', type, content: '\\# 0' }] }, { create: true, types }), /SOA of a zone made from a template/);
  assert.ok(!templateZoneText([{ owner: '@', type: 'TYPE2', ttl: null, content: 'ns1.example.test.' }]).text.includes('@ IN NS ns.nameserver.invalid.'));
});

test('provider documents: no name of this machine for an https issuer that is not one itself', () => {
  for (const bad of ['https://localhost/jwks', 'https://localhost:8443/token', 'https://a.localhost/x', 'https://LOCALHOST./x']) {
    assert.throws(() => checkEndpoint(bad, 'https://idp.example.test'), OidcError, bad);
  }
  assert.equal(checkEndpoint('https://localhost:9443/jwks', 'https://localhost:9443'), 'https://localhost:9443/jwks');
});

test('a failed refresh of the key set: every caller that waited for it gets the keys held, not only the first', async () => {
  const idp = await new FakeIdp().start();
  let now = 1_800_000_000_000;
  try {
    const o = new Oidc({ now: () => now });
    o.configure([{ name: 'i', issuer: idp.issuer, clientId: 'c', clientSecret: 's', scopes: ['openid'], label: 'I', mfa: 'totp' }]);
    const p = o.get('i');
    const keys = await p.keys();
    assert.ok(keys.length > 0);
    idp.mode['/jwks'] = 'status:500';
    now += 24 * 3600 * 1000 + 1000;                    // (the key set is a day old: fetched again, and the fetch fails)
    const all = await Promise.all([p.keys({ refetch: true }), p.keys({ refetch: true }), p.keys({ refetch: true })]);
    for (const k of all) assert.equal(k, keys);
  } finally { await idp.stop(); }
});

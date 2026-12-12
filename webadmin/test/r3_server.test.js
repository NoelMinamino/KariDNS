// The server findings of the 0.7 review round 3, PR 5 (js-server#1 to #4, H7-A1, A3, A4, A5, D1, D2, M-4): each test fails with its fix reverted.  The statements of the audit
// paging on PostgreSQL are in pg_paths.test.js and it.mjs (a real PostgreSQL), the wait for a busy database in db.test.js, the metadata of the versions list in api_versions.test.js.

import test from 'node:test';
import assert from 'node:assert/strict';
import { deploy, cast } from './helpers.js';
import { hotp, totpStep, base32Decode } from '../lib/crypto.js';
import { canonicalIp, addressOfNode } from '../lib/ip.js';
import { parseConfig } from '../lib/config.js';
import { clientAddress } from '../lib/http.js';
import { Buckets, Recent, rateKey } from '../lib/ratelimit.js';
import * as S from '../lib/store.js';

const withDeploy = (opts, fn) => async () => {
  const d = await deploy(opts);
  try {
    await fn(d);
  } finally {
    await d.close();
  }
};
const problem = (r, status, type) => {
  assert.equal(r.status, status, JSON.stringify(r.body));
  assert.equal(r.body.type, `urn:karidns:api:${type}`, JSON.stringify(r.body));
};
const code = (b32, ms) => hotp(base32Decode(b32), totpStep(ms / 1000));
const SQLITE = 'database = sqlite3\nsqlite-file = /tmp/z\nauth-file = /tmp/a\nlisten = 127.0.0.1:8053\npublic-origin = http://127.0.0.1:8053\n';

// ---------------------------------------------------------------------------------------------------------------------------------- H7-A4: addresses
test('canonicalIp: one text for every way to write an address; what is no address is null', () => {
  const same = (list, want) => { for (const a of list) assert.equal(canonicalIp(a), want, a); };
  same(['2001:DB8::1', '2001:db8:0:0:0:0:0:1', '2001:0db8:0000:0000:0000:0000:0000:0001', ' 2001:db8::1 '], '2001:db8::1');
  same(['::ffff:192.0.2.1', '::FFFF:C000:201', '::ffff:c000:0201', '192.0.2.1'], '192.0.2.1');
  same(['::1', '0:0:0:0:0:0:0:1'], '::1');
  same(['::'], '::');
  for (const bad of ['', 'abc', '192.0.2', '192.0.2.256', '01.2.3.4', '[::1]', 'fe80::1%em0', '1:2:3:4:5:6:7:8:9', '2001:db8::1/64', undefined]) assert.equal(canonicalIp(bad), null, String(bad));
});

test('trusted-proxy is kept in the canonical form, a name that is no address is refused, a repeated address is kept once (H7-A4)', () => {
  assert.deepEqual(parseConfig(`${SQLITE}trusted-proxy = 2001:DB8::1, ::ffff:192.0.2.7, 192.0.2.7, local, 2001:db8:0:0:0:0:0:1`).settings['trusted-proxy'], ['2001:db8::1', '192.0.2.7', 'local']);
  assert.throws(() => parseConfig(`${SQLITE}trusted-proxy = 192.0.2.7, 192.0.2.999`), /expected a list of IP addresses.*192\.0\.2\.999/);
  assert.throws(() => parseConfig(`${SQLITE}trusted-proxy = 192.0.2.1/24`), /expected a list of IP addresses/);
});

test('the client address: a peer and X-Forwarded-For in any form are compared with the proxy in the canonical one (H7-A4)', () => {
  const req = (peer, xff) => ({ socket: { remoteAddress: peer }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } });
  const trusted = parseConfig(`${SQLITE}trusted-proxy = 2001:DB8::1, ::ffff:192.0.2.7`).settings['trusted-proxy'];
  // the kernel's text of the peer, in the other forms
  assert.equal(clientAddress(req('2001:db8::1', '198.51.100.9'), trusted), '198.51.100.9');
  assert.equal(clientAddress(req('2001:0DB8:0:0:0:0:0:1', '198.51.100.9'), trusted), '198.51.100.9');
  assert.equal(clientAddress(req('::ffff:192.0.2.7', '198.51.100.9'), trusted), '198.51.100.9');
  assert.equal(clientAddress(req('192.0.2.7', '198.51.100.9'), trusted), '198.51.100.9');
  // a proxy behind the proxy, written as it likes; the client in another form is given in the canonical one
  assert.equal(clientAddress(req('192.0.2.7', '2001:DB8:AA::5, 2001:0db8:0:0:0:0:0:1'), trusted), '2001:db8:aa::5');
  assert.equal(clientAddress(req('192.0.2.7', '::FFFF:198.51.100.9'), trusted), '198.51.100.9');
  // a zone id of a link-local peer is not part of the address; an untrusted peer is its own client
  assert.equal(clientAddress(req('fe80::1%em0', '198.51.100.9'), trusted), 'fe80::1');
  assert.equal(clientAddress(req('2001:db8::2', '198.51.100.9'), trusted), '2001:db8::2');
});

test('an entry of X-Forwarded-For with a port is the address without it: IPv4 `a.b.c.d:port`, IPv6 `[addr]:port`; a bare IPv6 address is never host:port (review L5 of PR 452)', () => {
  const same = (list, want) => { for (const a of list) assert.equal(addressOfNode(a), want, a); };
  same(['203.0.113.5:54321', '203.0.113.5', ' 203.0.113.5:1 ', '203.0.113.5:65535'], '203.0.113.5');
  same(['[2001:db8::1]:54321', '[2001:DB8:0:0:0:0:0:1]:443', '[2001:db8::1]', '[2001:db8:0:0::1%eth0]:443', '[2001:db8::1%eth0]', '2001:db8::1', '2001:db8::1%eth0'], '2001:db8::1');
  same(['[::ffff:192.0.2.1]:8080', '[::ffff:192.0.2.1]', '::ffff:192.0.2.1', '192.0.2.1:8080'], '192.0.2.1');
  // a bare IPv6 address that ends in digits after a colon, or starts with digits, is no host:port
  assert.equal(addressOfNode('2001:db8::1:80'), '2001:db8::1:80');
  assert.equal(addressOfNode('1::2'), '1::2');
  assert.equal(addressOfNode('::1'), '::1');
  assert.equal(addressOfNode('[::1]:65535'), '::1');
  // a port that is no number of 1 to 65535, text after the bracket, a half bracket, a second port: no address (null); undefined and '' too
  for (const bad of ['203.0.113.5:', '203.0.113.5:0', '203.0.113.5:65536', '203.0.113.5:99999', '203.0.113.5:80x', '203.0.113.5:080000', '203.0.113.5:80:90', '203.0.113.5:-1', '01.2.3.4:80',
                     '[2001:db8::1]:', '[2001:db8::1]:0', '[2001:db8::1]:65536', '[2001:db8::1]:80x', '[2001:db8::1]x', '[2001:db8::1', '2001:db8::1]', '[]:80', '[2001:db8::zz]:80',
                     'local', 'abc:80', '', undefined]) assert.equal(addressOfNode(bad), null, String(bad));
  // brackets belong to an IPv6 address only; a zone id is a zone id (RFC 6874 characters, at the end of the address) and nothing else
  for (const bad of ['[192.0.2.1]:80', '[192.0.2.1]', '[2001:db8::1%eth0]:99999', '2001:db8::1%x:99999', '[2001:db8::1%]:80', '192.0.2.1%eth0', '[2001:db8::1%a%b]'])
    assert.equal(addressOfNode(bad), null, bad);
});

test('an entry that is no address stays as it was written, the zone id of a bare IPv6 address is dropped (docs/karidns-api.md)', () => {
  const req = (peer, xff) => ({ socket: { remoteAddress: peer }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } });
  const trusted = parseConfig(`${SQLITE}trusted-proxy = 192.0.2.7`).settings['trusted-proxy'];
  for (const raw of ['[192.0.2.1]:80', '[2001:db8::1%eth0]:99999', '2001:db8::1%x:99999']) assert.equal(clientAddress(req('192.0.2.7', raw), trusted), raw);
  assert.equal(clientAddress(req('192.0.2.7', '2001:db8::1%eth0'), trusted), '2001:db8::1');
  // B1: a long run of ':' without '%' must finish in linear time, not backtrack O(n^2) (32k colons took ~600 ms before)
  const colons = ':'.repeat(32000);
  const t0 = performance.now();
  assert.equal(addressOfNode(colons), null);
  assert.equal(addressOfNode(`${colons}%eth0`), null);
  assert.ok(performance.now() - t0 < 250, 'linear time on 32 KB of colons');
});

test('the client address: entries with a port are compared as addresses, for the proxies and for the client (review L5 of PR 452)', () => {
  const req = (peer, xff) => ({ socket: { remoteAddress: peer }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } });
  const trusted = parseConfig(`${SQLITE}trusted-proxy = 2001:DB8::1, 192.0.2.7`).settings['trusted-proxy'];
  // the client, with its port, in every form
  assert.equal(clientAddress(req('192.0.2.7', '203.0.113.5:54321'), trusted), '203.0.113.5');
  assert.equal(clientAddress(req('192.0.2.7', '[2001:db8:aa::5]:54321'), trusted), '2001:db8:aa::5');
  assert.equal(clientAddress(req('192.0.2.7', '[2001:DB8:AA:0:0:0:0:5%eth0]:443'), trusted), '2001:db8:aa::5');
  assert.equal(clientAddress(req('192.0.2.7', '[::ffff:198.51.100.9]:8080'), trusted), '198.51.100.9');
  // the proxies behind the first one, with their ports, are skipped as the proxies they are
  assert.equal(clientAddress(req('192.0.2.7', '203.0.113.5:1000, 192.0.2.7:443, [2001:db8::1]:8443'), trusted), '203.0.113.5');
  assert.equal(clientAddress(req('192.0.2.7', '[2001:db8:aa::5]:1000, [2001:DB8::1]:8443'), trusted), '2001:db8:aa::5');
  // an entry whose port is no port is no address: kept as written, never equal to a proxy (so a proxy that is written with a bad port is the client, as before for any text)
  assert.equal(clientAddress(req('192.0.2.7', '203.0.113.5, 192.0.2.7:99999'), trusted), '192.0.2.7:99999');
  assert.equal(clientAddress(req('192.0.2.7', '203.0.113.5:'), trusted), '203.0.113.5:');
  // a bare IPv6 client is not cut at its last group
  assert.equal(clientAddress(req('192.0.2.7', '2001:db8:aa::1:80'), trusted), '2001:db8:aa::1:80');
  // the peer itself, in any form (a kernel does not write a port, a socket library may)
  assert.equal(clientAddress(req('192.0.2.7:4444', '203.0.113.5'), trusted), '203.0.113.5');
  assert.equal(clientAddress(req('203.0.113.9:4444', '198.51.100.1'), trusted), '203.0.113.9');
});

test('the logins of one client share their bucket whatever source port the proxy writes into X-Forwarded-For (review L5 of PR 452)', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1' } }, async (d) => {
  await cast(d);
  const login = (ip) => d.request('POST', '/auth/login', { body: { user: 'nobody', password: 'x' }, headers: { 'X-Forwarded-For': ip } });
  for (let i = 1; i <= 3; i++) problem(await login(`192.0.2.1:${40000 + i}`), 401, 'invalid-credentials');
  problem(await login('192.0.2.1:50000'), 429, 'rate-limited');
  problem(await login('192.0.2.1'), 429, 'rate-limited');
  // an IPv6 /64 with the ports
  for (let i = 1; i <= 3; i++) problem(await login(`[2001:db8:1:2::${i}]:${40000 + i}`), 401, 'invalid-credentials');
  problem(await login('[2001:db8:1:2:aaaa::9]:1'), 429, 'rate-limited');
  problem(await login('2001:db8:1:2::77'), 429, 'rate-limited');
  problem(await login('[2001:db8:1:3::1]:1'), 401, 'invalid-credentials');           // another /64
}));

// ---------------------------------------------------------------------------------------------------------------------------------- H7-A3: the key of a client
test('rateKey: an IPv4 address is its own key, an IPv6 address is its /64', () => {
  assert.equal(rateKey('192.0.2.1'), '192.0.2.1');
  assert.equal(rateKey('2001:db8:1:2::1'), rateKey('2001:db8:1:2:ffff:ffff:ffff:ffff'));
  assert.notEqual(rateKey('2001:db8:1:2::1'), rateKey('2001:db8:1:3::1'));
  assert.equal(rateKey('2001:db8:1:2::1'), '2001:db8:1:2::/64');
  assert.equal(rateKey('::1'), '0:0:0:0::/64');
  assert.equal(rateKey('local'), 'local');
  assert.equal(rateKey(undefined), 'undefined');
});

test('a bucket can be looked at without taking from it', () => {
  let t = 0;
  const b = new Buckets({ rate: 1, burst: 2, now: () => t });
  assert.equal(b.peek('k'), 0, 'an unknown key has its burst');
  assert.equal(b.map.size, 0, 'and peek remembers nothing');
  assert.equal(b.take('k') + b.take('k'), 0);
  assert.equal(b.peek('k'), 1, 'empty: wait a second');
  assert.equal(b.peek('k'), 1, 'peek took nothing');
  t = 1000;
  assert.equal(b.peek('k'), 0);
  assert.equal(b.take('k'), 0);
  assert.equal(b.take('k'), 1);
  t = 100000;
  assert.equal(b.peek('k'), 0, 'never above the burst');
});

test('the logins of one IPv6 /64 share their buckets, however many addresses it has (H7-A3)', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1' } }, async (d) => {
  await cast(d);
  const login = (ip) => d.request('POST', '/auth/login', { body: { user: 'nobody', password: 'x' }, headers: { 'X-Forwarded-For': ip } });
  for (let i = 1; i <= 3; i++) problem(await login(`2001:db8:1:2::${i}`), 401, 'invalid-credentials');
  problem(await login('2001:db8:1:2:aaaa::9'), 429, 'rate-limited');
  problem(await login('2001:db8:1:3::1'), 401, 'invalid-credentials');           // another /64
  // an IPv4 address has a key of its own
  for (let i = 1; i <= 3; i++) problem(await login('192.0.2.1'), 401, 'invalid-credentials');
  problem(await login('192.0.2.1'), 429, 'rate-limited');
  problem(await login('192.0.2.2'), 401, 'invalid-credentials');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- js-server#3
test('bad credentials: a client without tokens left is refused before the database is asked; good credentials take nothing (js-server#3)', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1' } }, async (d) => {
  await cast(d);
  const xff = (ip) => ({ 'X-Forwarded-For': ip });
  const good = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' }, headers: xff('192.0.2.50') });
  const cookie = /karidns_session=([^;]+)/.exec(good.headers.get('set-cookie'))[1];
  let txs = 0;
  const tx = d.backend.tx.bind(d.backend);
  d.backend.tx = (...a) => { txs++; return tx(...a); };
  const bad = (ip, extra = {}) => d.request('GET', '/auth/me', { cookie: 'x'.repeat(43), headers: xff(ip), ...extra });
  // many requests with a good session take no token: ten of them, the bucket holds 3
  for (let i = 0; i < 10; i++) assert.equal((await d.request('GET', '/auth/me', { cookie, headers: xff('192.0.2.50') })).status, 200);
  txs = 0;
  for (let i = 0; i < 3; i++) problem(await bad('2001:db8:9:9::1'), 401, 'unauthenticated');
  assert.equal(txs, 3, 'each of the first three looked in the database');
  // the fourth, from another address of the /64, and a bad bearer token, are refused without a transaction
  const r = await bad('2001:db8:9:9::77');
  problem(r, 429, 'rate-limited');
  assert.match(r.headers.get('retry-after'), /^\d+$/);
  problem(await d.request('GET', '/auth/me', { token: 'kdt_1_x', headers: xff('2001:db8:9:9::78') }), 429, 'rate-limited');
  assert.equal(txs, 3, 'no transaction for a refused client');
  // another client is not held back, and the good session of the first address still works
  problem(await bad('192.0.2.51'), 401, 'unauthenticated');
  assert.equal((await d.request('GET', '/auth/me', { cookie, headers: xff('192.0.2.50') })).status, 200);
}));

test('a credential that worked lately is not refused with the bad ones of its client (M2 of the review of PR 5): a flood of made-up cookies from one /64 cannot lock out its real users', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1' } }, async (d) => {
  await cast(d);
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;                                   // (the buckets keep the real time: they stay empty while this clock moves)
  const xff = (ip) => ({ 'X-Forwarded-For': ip });
  const login = async (ip) => {
    const r = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' }, headers: xff(ip) });
    return /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie'))[1];
  };
  const cookie = await login('2001:db8:7:7::1');
  const cookie2 = await login('2001:db8:7:7::2');                // a session that has not been used since: it is not in the memory of good credentials
  const me = (c, ip, extra = {}) => d.request('GET', '/auth/me', { cookie: c, headers: xff(ip), ...extra });
  assert.equal((await me(cookie, '2001:db8:7:7::1')).status, 200);        // (it is remembered from here on)
  let txs = 0;
  const tx = d.backend.tx.bind(d.backend);
  d.backend.tx = (...a) => { txs++; return tx(...a); };
  // the flood: three made-up cookies from the /64 empty the bucket of the client
  for (let i = 0; i < 3; i++) problem(await me('y'.repeat(43), `2001:db8:7:7::${100 + i}`), 401, 'unauthenticated');
  txs = 0;
  problem(await me('z'.repeat(43), '2001:db8:7:7::200'), 429, 'rate-limited');
  assert.equal(txs, 0, 'a made-up cookie of a client without tokens is refused before the database');
  // ... and the real user of the same /64 goes on (it was 429 before the memory of good credentials)
  assert.equal((await me(cookie, '2001:db8:7:7::1')).status, 200);
  assert.ok(txs >= 1, 'a remembered credential is looked up in the database, which decides');
  // a good credential that was not used lately waits with the bad ones
  problem(await me(cookie2, '2001:db8:7:7::2'), 429, 'rate-limited');
  // the memory is short: after a minute the same cookie is a stranger to it
  clock.t += 61000;
  problem(await me(cookie, '2001:db8:7:7::1'), 429, 'rate-limited');
  assert.equal(d.app.recentAuth.map.size, 0, 'the entry that had run out was dropped');
}));

test('the memory of good credentials never lets a credential in: the database decides, a refusal there takes a token and forgets it (M2)', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1' } }, async (d) => {
  await cast(d);
  const xff = (ip) => ({ 'X-Forwarded-For': ip });
  const r = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' }, headers: xff('192.0.2.9') });
  const cookie = /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie'))[1];
  const csrf = r.body.csrf;
  const tok = (await d.as({ cookie, csrf })('POST', '/tokens', { body: { name: 'ci', password: 'correct horse battery' }, headers: xff('192.0.2.9') })).body.token;
  assert.equal((await d.request('GET', '/auth/me', { token: tok, headers: xff('192.0.2.9') })).status, 200);
  assert.equal((await d.request('GET', '/auth/me', { cookie, headers: xff('192.0.2.9') })).status, 200);
  assert.equal(d.app.recentAuth.map.size, 2, 'the cookie and the token');
  // the session ends by a delete in the database (an administrator, another instance): the entry is still there, the database says no, and the entry goes
  await d.backend.tx({ write: true }, (tx) => tx.run('DELETE FROM auth.sessions'));
  problem(await d.request('GET', '/auth/me', { cookie, headers: xff('192.0.2.9') }), 401, 'unauthenticated');
  assert.equal(d.app.recentAuth.map.size, 1);
  // the token is revoked: the same
  await d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.api_tokens SET revoked_at = $1', [tx.ts(Date.now())]));
  problem(await d.request('GET', '/auth/me', { token: tok, headers: xff('192.0.2.9') }), 401, 'unauthenticated');
  assert.equal(d.app.recentAuth.map.size, 0);
  // a logout forgets the cookie at once
  const again = await d.login('root', 'correct horse battery');
  assert.equal((await d.as(again)('GET', '/auth/me')).status, 200);
  assert.equal(d.app.recentAuth.map.size, 1);
  assert.equal((await d.as(again)('POST', '/auth/logout')).status, 204);
  assert.equal(d.app.recentAuth.map.size, 0);
}));

test('Recent: a bounded memory with a short life, the oldest goes first, a key added again is the newest', () => {
  let t = 1000;
  const r = new Recent({ max: 3, ttlMs: 100, now: () => t });
  for (const k of ['a', 'b', 'c']) r.add(k);
  r.add('a');                                                     // a is the newest now; b is the oldest
  r.add('d');
  assert.deepEqual([...r.map.keys()], ['c', 'a', 'd']);
  assert.equal(r.has('b'), false, 'the oldest was dropped for the fourth');
  assert.equal(r.has('a'), true);
  t += 99;
  assert.equal(r.has('d'), true);
  t += 1;
  assert.equal(r.has('d'), false, 'its life is over');
  assert.equal(r.map.has('d'), false, 'and it is forgotten');
  r.add('e');
  r.delete('e');
  assert.equal(r.has('e'), false);
  const dflt = new Recent();
  assert.deepEqual([dflt.max, dflt.ttlMs], [1024, 60000]);
  dflt.add('x');
  assert.equal(dflt.has('x'), true);
});

// ---------------------------------------------------------------------------------------------------------------------------------- js-server#4
const tighten = (d, mode) => d.app.setConfig({ ...d.config, settings: { ...d.app.settings, 'require-totp': mode } });

test('require-totp is judged at every request of a session: a stricter mode and a promotion hold at once (js-server#4)', withDeploy({}, async (d) => {
  const { all } = await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  assert.equal((await root('GET', '/principals')).status, 200);
  assert.equal((await dom('GET', '/datasets')).status, 200);
  // SIGHUP: require-totp = global.  The session of the global master is the session of one who has still to enrol; the one of the domain master is not touched
  tighten(d, 'global');
  problem(await root('GET', '/principals'), 403, 'totp-required');
  const me = await root('GET', '/auth/me');
  assert.equal(me.status, 200);
  assert.deepEqual([me.body.session.totp_ok, me.body.session.totp_step], [false, 'enrol']);
  assert.equal((await dom('GET', '/datasets')).status, 200);
  // the step is done: the session is replaced by one that has done it, and it is good under every mode that follows
  const enrol = await root('POST', '/auth/totp', { body: { action: 'enroll', password: 'correct horse battery' } });
  assert.equal(enrol.status, 200);
  const done = await root('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, Date.now()), password: 'correct horse battery' } });
  assert.equal(done.status, 200);
  const root2 = d.as({ cookie: /karidns_session=([^;]+)/.exec(done.headers.get('set-cookie'))[1], csrf: done.body.csrf });
  assert.equal((await root2('GET', '/principals')).status, 200);
  tighten(d, 'all');
  assert.equal((await root2('GET', '/principals')).status, 200, 'TOTP is on: the code was asked at the sign-in');
  problem(await dom('GET', '/datasets'), 403, 'totp-required');
  // a promotion: the domain master becomes a global master, with require-totp = global
  tighten(d, 'global');
  assert.equal((await dom('GET', '/datasets')).status, 200, 'a domain master has nothing to enrol for under global');
  const domId = (await d.backend.tx({}, (tx) => S.principalByName(tx, 'dom'))).id;
  await d.backend.tx({ write: true }, (tx) => S.createGrant(tx, { principalId: domId, grantedBy: null, schema: null, zone: null, suffix: null, role: 'global_master', policyId: all }));
  problem(await dom('GET', '/principals'), 403, 'totp-required');
  assert.equal((await dom('GET', '/auth/me')).body.session.totp_step, 'enrol');
  // and under none it holds again (the session said the step was done)
  tighten(d, 'none');
  assert.equal((await dom('GET', '/principals')).status, 200);
}));

test('require-totp: an API token is exempt from the interactive step; a user of a provider that answers for the second factor is not asked for it (js-server#4)', withDeploy({}, async (d) => {
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const tok = (await root('POST', '/tokens', { body: { name: 'ci', password: 'correct horse battery' } })).body.token;
  d.app.oidc.configure([{ name: 'idp', issuer: 'https://idp.example.test', clientId: 'c', clientSecret: 's', scopes: ['openid'], label: 'Example', mfa: 'idp' },
    { name: 'plain', issuer: 'https://plain.example.test', clientId: 'c', clientSecret: 's', scopes: ['openid'], label: 'Plain', mfa: 'totp' }]);
  const rootId = (await d.backend.tx({}, (tx) => S.principalByName(tx, 'root'))).id;
  tighten(d, 'global');
  problem(await root('GET', '/principals'), 403, 'totp-required');
  assert.equal((await d.request('GET', '/principals', { token: tok })).status, 200, 'a token has no TOTP step');
  // linked to the provider that says it asked for two factors: a session that the PASSWORD made has not passed one (M1 of the review of PR 5: it was taken for done because the
  // account is linked to such a provider), the session of the provider's own sign-in has (handlers/oidc.js, tested in oidc.test.js)
  await d.backend.tx({ write: true }, (tx) => S.setOidc(tx, rootId, 'https://idp.example.test', 'subject-1'));
  problem(await root('GET', '/principals'), 403, 'totp-required');
  // ... and to one that does not
  await d.backend.tx({ write: true }, (tx) => S.setOidc(tx, rootId, 'https://plain.example.test', 'subject-1'));
  problem(await root('GET', '/principals'), 403, 'totp-required');
}));

// M1 of the review of PR 5: the second factor is a fact about THE SESSION (sessions.mfa_ok), not about the account
test('mfa_ok: a password-only session is no better for what the account has later: a link to an mfa = idp provider, TOTP turned on in another tab (js-server#4)', withDeploy({}, async (d) => {
  await cast(d);
  const rootPw = d.as(await d.login('root', 'correct horse battery'));
  const domPw = d.as(await d.login('dom', 'dom password 12345'));
  const ids = Object.fromEntries(await Promise.all(['root', 'dom'].map(async (n) => [n, (await d.backend.tx({}, (tx) => S.principalByName(tx, n))).id])));
  const mfa = async (name) => (await d.backend.tx({}, (tx) => tx.get('SELECT mfa_ok FROM auth.sessions WHERE principal_id = $1', [ids[name]]))).mfa_ok;
  assert.equal(await mfa('root'), 0, 'a password sign-in has passed no second factor');
  // path 1: the user is linked to a provider with mfa = idp after the session was made, and require-totp becomes strict
  d.app.oidc.configure([{ name: 'idp', issuer: 'https://idp.example.test', clientId: 'c', clientSecret: 's', scopes: ['openid'], label: 'Example', mfa: 'idp' }]);
  await d.backend.tx({ write: true }, (tx) => S.setOidc(tx, ids.root, 'https://idp.example.test', 'subject-1'));
  tighten(d, 'global');
  problem(await rootPw('GET', '/principals'), 403, 'totp-required');
  // path 2: a password-only session (a thief's) of dom exists; the owner turns TOTP on elsewhere; require-totp becomes strict.  (Here the TOTP is switched on in the
  // database: the confirmation of the API ends the other sessions, below)
  assert.equal((await domPw('GET', '/datasets')).status, 200, 'not owed under global: dom is no global master');
  await d.backend.tx({ write: true }, (tx) => S.setTotp(tx, ids.dom, 'x', true));
  tighten(d, 'all');
  problem(await domPw('GET', '/datasets'), 403, 'totp-required');
  assert.equal((await domPw('GET', '/auth/me')).body.session.totp_step, 'verify', 'the step is the code, as the account has TOTP on');
  // under none the session is as good as it was
  tighten(d, 'none');
  assert.equal((await domPw('GET', '/datasets')).status, 200);
}));

test('mfa_ok: a TOTP code at the sign-in, a verification and a confirmation make a session that passes; a password change keeps what the session had (js-server#4)', withDeploy({ settings: { 'require-totp': 'none' } }, async (d) => {
  await cast(d);
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  const step = () => { clock.t += 31000; return clock.t; };          // (a code is used once: the next one is of the next step)
  const sessions = async () => (await d.backend.tx({}, (tx) => tx.all('SELECT mfa_ok, totp_ok FROM auth.sessions s JOIN auth.principals p ON p.id = s.principal_id WHERE p.name = $1 ORDER BY s.rowid', ['dom']))).map((r) => `${r.totp_ok}${r.mfa_ok}`);
  // T: the owner's session enrols and confirms; S: a session made by the password only, before.  Confirming ends S (as a disable does) and the new session passed a factor
  const S1 = await d.login('dom', 'dom password 12345');
  const T = await d.login('dom', 'dom password 12345');
  assert.deepEqual(await sessions(), ['10', '10']);
  const enrol = await d.as(T)('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
  const secret = enrol.body.secret;
  const done = await d.as(T)('POST', '/auth/totp', { body: { action: 'confirm', code: code(secret, clock.t), password: 'dom password 12345' } });
  assert.equal(done.status, 200, JSON.stringify(done.body));
  problem(await d.as(S1)('GET', '/datasets'), 401, 'unauthenticated');
  problem(await d.as(T)('GET', '/datasets'), 401, 'unauthenticated');
  const T2 = { cookie: /karidns_session=([^;]+)/.exec(done.headers.get('set-cookie'))[1], csrf: done.body.csrf };
  assert.deepEqual(await sessions(), ['11'], 'the confirmation left one session, and it passed the factor');
  // the sign-in with the code
  step();
  const L = await d.login('dom', 'dom password 12345', { totp: code(secret, clock.t) });
  assert.equal(L.status, 200, JSON.stringify(L.body));
  assert.deepEqual(await sessions(), ['11', '11']);
  // a password change keeps what its session had (it is no second factor, and no reason to lose the one that was shown)
  const ch = await d.as(L)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'a new password 123', all: false } });
  assert.equal(ch.status, 200, JSON.stringify(ch.body));
  assert.deepEqual(await sessions(), ['11', '11']);
  const L2 = { cookie: /karidns_session=([^;]+)/.exec(ch.headers.get('set-cookie'))[1], csrf: ch.body.csrf };
  tighten(d, 'all');
  assert.equal((await d.as(L2)('GET', '/datasets')).status, 200, 'the session that was replaced by a password change still has its factor');
  assert.equal((await d.as(T2)('GET', '/datasets')).status, 200);
  // a session with no factor of a user with TOTP on, the sign-in of a provider (no code asked on the way): verify makes the factor
  await d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.sessions SET mfa_ok = 0 WHERE principal_id = (SELECT id FROM auth.principals WHERE name = $1)', ['dom']));
  problem(await d.as(L2)('GET', '/datasets'), 403, 'totp-required');
  step();
  const v = await d.as(L2)('POST', '/auth/totp', { body: { action: 'verify', code: code(secret, clock.t) } });
  assert.equal(v.status, 200, JSON.stringify(v.body));
  const V = { cookie: /karidns_session=([^;]+)/.exec(v.headers.get('set-cookie'))[1], csrf: v.body.csrf };
  assert.equal((await d.as(V)('GET', '/datasets')).status, 200);
  // a password change of a session that has no factor does not give it one
  await d.backend.tx({ write: true }, (tx) => tx.run('UPDATE auth.sessions SET mfa_ok = 0 WHERE principal_id = (SELECT id FROM auth.principals WHERE name = $1)', ['dom']));
  tighten(d, 'none');
  const ch2 = await d.as(V)('POST', '/auth/password', { body: { current: 'a new password 123', new: 'a third password 12', all: false } });
  assert.equal(ch2.status, 200, JSON.stringify(ch2.body));
  const V2 = { cookie: /karidns_session=([^;]+)/.exec(ch2.headers.get('set-cookie'))[1], csrf: ch2.body.csrf };
  tighten(d, 'all');
  problem(await d.as(V2)('GET', '/datasets'), 403, 'totp-required');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- H7-A1
test('the password change replaces the session that made it and, unless all is false, ends the others (H7-A1); the lockout of another network stays (H7-A2)', withDeploy({}, async (d) => {
  await cast(d);
  const a = await d.login('dom', 'dom password 12345');
  const b = await d.login('dom', 'dom password 12345');
  const c = await d.login('dom', 'dom password 12345');
  const tok = (await d.as(a)('POST', '/tokens', { body: { name: 'ci', password: 'dom password 12345' } })).body.token;
  const domId = (await d.backend.tx({}, (tx) => S.principalByName(tx, 'dom'))).id;
  for (let i = 0; i < 10; i++) d.app.lockouts.fail(domId, '198.51.100.7');
  // all omitted: the default is to end the others
  const r = await d.as(a)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'a new password 123' } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.password, 'changed');
  assert.match(r.body.csrf, /^[A-Za-z0-9_-]{43}$/);
  assert.match(r.headers.get('set-cookie'), /^karidns_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/api\/; Max-Age=43200$/);
  problem(await d.as(a)('GET', '/auth/me'), 401, 'unauthenticated');          // the cookie that made the change is worth nothing
  problem(await d.as(b)('GET', '/auth/me'), 401, 'unauthenticated');
  problem(await d.as(c)('GET', '/auth/me'), 401, 'unauthenticated');
  const a2 = { cookie: /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie'))[1], csrf: r.body.csrf };
  assert.equal((await d.as(a2)('GET', '/auth/me')).status, 200, 'the new one is the person\'s');
  problem(await d.request('GET', '/auth/me', { token: tok }), 401, 'unauthenticated');          // (R4-4: the API tokens are revoked unless tokens is false)
  assert.equal(d.app.lockouts.locked(domId, '198.51.100.7'), true, 'a lock of another network is not the person\'s to clear');
  // all: false keeps the other sessions, and still replaces this one
  const e = await d.login('dom', 'a new password 123');
  const f = await d.login('dom', 'a new password 123');
  const r2 = await d.as(e)('POST', '/auth/password', { body: { current: 'a new password 123', new: 'yet another one 12', all: false } });
  assert.equal(r2.status, 200);
  problem(await d.as(e)('GET', '/auth/me'), 401, 'unauthenticated');
  assert.equal((await d.as(f)('GET', '/auth/me')).status, 200);
  assert.equal((await d.as(a2)('GET', '/auth/me')).status, 200);
  assert.equal((await d.as({ cookie: /karidns_session=([^;]+)/.exec(r2.headers.get('set-cookie'))[1], csrf: r2.body.csrf })('GET', '/auth/me')).status, 200);
  // tokens: false keeps them
  const tok3 = (await d.as(f)('POST', '/tokens', { body: { name: 'ci3', password: 'yet another one 12' } })).body.token;
  const r3 = await d.as(f)('POST', '/auth/password', { body: { current: 'yet another one 12', new: 'a third password 12', tokens: false } });
  assert.equal(r3.status, 200);
  assert.equal((await d.request('GET', '/auth/me', { token: tok3 })).status, 200);
  // the session count is exact: the old ones are gone from the table, not only refused
  assert.equal((await d.backend.tx({}, (tx) => tx.get('SELECT count(*) AS n FROM auth.sessions WHERE principal_id = $1', [domId]))).n, 1);
}));

// ---------------------------------------------------------------------------------------------------------------------------------- H7-A5
test('a new scrypt-ln gives a new dummy hash (H7-A5)', withDeploy({}, async (d) => {
  const first = await d.app.dummyHash();
  assert.match(first, /ln=10,/);
  assert.equal(await d.app.dummyHash(), first, 'the same hash while the cost is the same');
  d.app.setConfig({ ...d.config, settings: { ...d.app.settings, 'scrypt-ln': 11 } });
  assert.match(await d.app.dummyHash(), /ln=11,/);
  d.app.setConfig({ ...d.config, settings: { ...d.app.settings, 'scrypt-ln': 11, 'rate-api': 500 } });
  const same = await d.app.dummyHash();
  d.app.setConfig({ ...d.config, settings: { ...d.app.settings, 'rate-api': 400 } });
  assert.equal(await d.app.dummyHash(), same, 'other settings keep it');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- H7-D1, H7-D2
// The zone's lock is held by the test while the request is made: the request has to wait for it, and what it finds when it gets it is the zone as it is then.
const holdLock = async (d, zone = 'example.test') => d.app.locks.acquire(`main/${zone}`);
const stillWaiting = (p) => Promise.race([p.then(() => false), new Promise((r) => { setTimeout(() => r(true), 150); })]);
const deleteZoneRows = (d) => d.backend.tx({ write: true }, (tx) => S.deleteZone(tx, '', 1, 'example.test'));

test('metadata: written under the zone\'s lock, with the zone read in the same transaction: a zone deleted meanwhile is a 404 and no row (H7-D1)', withDeploy({}, async (d) => {
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const url = '/datasets/main/zones/example.test/metadata/ALSO-NOTIFY';
  const release = await holdLock(d);
  const put = root('PUT', url, { body: { content: ['192.0.2.9:5353'] } });
  const waiting = await stillWaiting(put);
  await deleteZoneRows(d);
  release();
  assert.equal(waiting, true, 'the request waits for the lock of the zone');
  problem(await put, 404, 'not-found');
  assert.equal((await d.backend.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM domainmetadata WHERE kind = 'ALSO-NOTIFY'"))).n, 0);
  // the same for the removal of a kind
  problem(await root('DELETE', url), 404, 'not-found');
}));

test('a key request: the checks and the insert are under the zone\'s lock and in one transaction (H7-D2)', withDeploy({}, async (d) => {
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const url = '/datasets/main/zones/example.test/dnssec/requests';
  const release = await holdLock(d);
  const post = root('POST', url, { body: { kind: 'enable' } });
  const waiting = await stillWaiting(post);
  await deleteZoneRows(d);
  release();
  assert.equal(waiting, true, 'the request waits for the lock of the zone');
  problem(await post, 404, 'not-found');
  assert.equal((await d.backend.tx({}, (tx) => tx.get('SELECT count(*) AS n FROM karidns_key_requests'))).n, 0);
  // the checks are the zone's as it is: a zone that is signed elsewhere gets no request
  problem(await root('POST', '/datasets/main/zones/other.test/dnssec/requests', { body: { kind: 'add' } }), 409, 'presigned-zone');
}));

// ---------------------------------------------------------------------------------------------------------------------------------- M-4
test('a record with disabled NULL is not served, so it is not counted for max_rr and gives no DS (M-4)', withDeploy({}, async (d) => {
  await cast(d);
  await d.backend.tx({ write: true }, async (tx) => {
    await tx.run("INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, 'n1.example.test', 'A', '192.0.2.201', 300, 0, NULL), (1, 'n2.example.test', 'A', '192.0.2.202', 300, 0, 0), (1, 'n3.example.test', 'A', '192.0.2.203', 300, 0, 1)");
    await tx.run("INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, 'example.test', 'DNSKEY', '257 3 13 AAAA', 300, 0, NULL), (1, 'example.test', 'DNSKEY', '256 3 13 BBBB', 300, 0, 0)");
  });
  const count = (name) => d.backend.tx({}, (tx) => S.countUnder(tx, '', 1, name));
  assert.equal(await count('n1.example.test'), 0, 'NULL is not enabled');
  assert.equal(await count('n2.example.test'), 1);
  assert.equal(await count('n3.example.test'), 0);
  assert.deepEqual(await d.backend.tx({}, (tx) => S.dnskeyRecords(tx, '', 1, 'example.test')), [{ ttl: 300, content: '256 3 13 BBBB' }]);
}));

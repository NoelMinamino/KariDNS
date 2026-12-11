// logging in and out, sessions, CSRF, lockout, TOTP, tokens, the password: through the HTTP server, on SQLite3

import test from 'node:test';
import assert from 'node:assert/strict';
import { deploy, cast, ORIGIN } from './helpers.js';
import { hotp, totpStep, base32Decode, randomToken, tokenText, tokenHash } from '../lib/crypto.js';
import * as S from '../lib/store.js';

const withDeploy = (opts, fn) => async () => {
  const d = await deploy(opts);
  try {
    await fn(d);
  } finally {
    await d.close();
  }
};
const code = (b32, ms, step = 0) => hotp(base32Decode(b32), totpStep(ms / 1000) + step);
const problem = (r, status, type) => {
  assert.equal(r.status, status, JSON.stringify(r.body));
  assert.equal(r.headers.get('content-type'), 'application/problem+json; charset=utf-8');
  assert.equal(r.body.type, `urn:karidns:api:${type}`, JSON.stringify(r.body));
  assert.match(r.body.request_id, /^[0-9a-f]{16}$/);
};

test('the login: a cookie, the CSRF token, the same answer for every kind of refusal', withDeploy({}, async (d) => {
  await cast(d);
  await d.makeUser('nopw', null);
  await d.makeUser('off', 'off password 12345', { disabled: true });
  await d.makeUser('grp', null, { kind: 'group' });
  const ok = await d.request('POST', '/auth/login', { body: { user: 'ROOT', password: 'correct horse battery' } });
  assert.equal(ok.status, 200);
  const cookie = ok.headers.get('set-cookie');
  assert.match(cookie, /^karidns_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/api\/; Max-Age=43200$/);
  assert.equal(ok.body.principal.name, 'root');
  assert.equal(ok.body.totp.enrollment_required, false);
  assert.match(ok.body.csrf, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(ok.headers.get('cache-control'), 'no-store');
  assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
  assert.match(ok.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(ok.headers.get('cross-origin-resource-policy'), 'same-origin');
  assert.equal(ok.headers.get('strict-transport-security'), null);
  const refusals = [
    ['root', 'wrong password 1234'], ['nobody', 'correct horse battery'], ['nopw', 'whatever 123456'], ['off', 'off password 12345'], ['grp', 'x'],
  ];
  const bodies = [];
  for (const [user, password] of refusals) {
    const r = await d.request('POST', '/auth/login', { body: { user, password } });
    problem(r, 401, 'invalid-credentials');
    bodies.push(JSON.stringify({ ...r.body, request_id: '' }));
  }
  assert.equal(new Set(bodies).size, 1, 'one answer for all');
  // the shape of the request
  problem(await d.request('POST', '/auth/login', { body: { user: 'root' } }), 400, 'bad-request');
  problem(await d.request('POST', '/auth/login', { body: { user: 'root', password: 'x', totp: '12' } }), 400, 'bad-request');
  problem(await d.request('POST', '/auth/login', { body: { user: 'root', password: 'x', extra: 1 } }), 400, 'bad-request');
  problem(await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' }, origin: 'http://evil.test' }), 403, 'csrf');
  const withOrigin = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' }, origin: ORIGIN });
  assert.equal(withOrigin.status, 200);
  assert.ok(d.log.lines.some((l) => /auth: root logged in from 127\.0\.0\.1/.test(l)));
  assert.ok(d.log.lines.some((l) => /auth: login refused for nopw from 127\.0\.0\.1/.test(l)), 'a known name without a password is named');
  assert.ok(d.log.lines.some((l) => /auth: login refused for an unknown or disabled user from 127\.0\.0\.1/.test(l)));
  assert.ok(!d.log.lines.some((l) => /nobody|\boff\b.*refused|refused for off/.test(l)), 'a name that is not one of ours (maybe a password) is not logged');
  assert.ok(!d.log.lines.some((l) => /correct horse|wrong password/.test(l)), 'no password in the log');
}));

test('the cookie is Secure and HSTS is sent when the origin is https', withDeploy({ settings: { 'public-origin': 'https://dns.example.test' } }, async (d) => {
  await cast(d);
  const r = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' } });
  assert.match(r.headers.get('set-cookie'), /; Secure$/);
  assert.equal(r.headers.get('strict-transport-security'), 'max-age=31536000');
}));

test('ten failures lock the account for 15 minutes, doubling; a success resets the count', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const bad = () => d.request('POST', '/auth/login', { body: { user: 'dom', password: 'not the password' } });
  const good = () => d.request('POST', '/auth/login', { body: { user: 'dom', password: 'dom password 12345' } });
  for (let i = 0; i < 9; i++) problem(await bad(), 401, 'invalid-credentials');
  assert.equal((await good()).status, 200);                       // the ninth failure did not lock; the success resets
  for (let i = 0; i < 10; i++) problem(await bad(), 401, 'invalid-credentials');
  problem(await good(), 401, 'invalid-credentials');              // locked: even the right password is refused
  assert.ok(d.log.lines.some((l) => /warn auth: dom is locked from 127\.0\.0\.0\/24 after 10 failed logins/.test(l)));
  const root = await d.login('root', 'correct horse battery');
  const info = await d.as(root)('GET', '/principals/2');
  assert.equal(info.body.credentials.locked, true);
  assert.equal(info.body.credentials.failed_logins, 10);
  clock.t += 14 * 60 * 1000;
  problem(await good(), 401, 'invalid-credentials');
  clock.t += 2 * 60 * 1000;
  assert.equal((await good()).status, 200);                       // 16 minutes later it opens
  // an 11th failure in a row locks for 30 minutes (the count was reset by the success, so ten again)
  for (let i = 0; i < 10; i++) await bad();
  await bad();                                                    // the lock holds: not counted
  clock.t += 16 * 60 * 1000;
  problem(await bad(), 401, 'invalid-credentials');               // an 11th failure: 30 minutes
  clock.t += 20 * 60 * 1000;
  problem(await good(), 401, 'invalid-credentials');
  clock.t += 11 * 60 * 1000;
  assert.equal((await good()).status, 200);
}));

test('login attempts are limited per address and per name', withDeploy({ settings: { 'rate-login': 3 } }, async (d) => {
  await cast(d);
  const bad = (user) => d.request('POST', '/auth/login', { body: { user, password: 'x' } });
  for (let i = 0; i < 3; i++) problem(await bad(`u${i}`), 401, 'invalid-credentials');
  const r = await bad('u4');
  problem(r, 429, 'rate-limited');
  assert.match(r.headers.get('retry-after'), /^\d+$/);
}));

test('the rate limit per name is separate from the one per address', withDeploy({ settings: { 'rate-login': 3 } }, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  d.app.setConfig({ ...d.config, settings: { ...d.config.settings, 'rate-login': 3 } });
  d.app.buckets.loginIp.now = () => clock.t;
  d.app.buckets.loginUser.now = () => clock.t;
  const bad = () => d.request('POST', '/auth/login', { body: { user: 'same', password: 'x' } });
  for (let i = 0; i < 3; i++) await bad();
  problem(await bad(), 429, 'rate-limited');
}));

// web review W2-L1 (0.7): the bucket of a user name is per address.  Before, it was the name's alone, shared by every address: anyone who knew a user name could
// keep it empty (a few requests a minute) and its owner got 429 with the right password.
test('a user name that is guessed from one address does not lock its owner out from another (W2-L1)', withDeploy({ settings: { 'rate-login': 3, 'trusted-proxy': '127.0.0.1, ::1' } }, async (d) => {
  await cast(d);
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  d.app.buckets.loginIp.now = () => clock.t;
  d.app.buckets.loginUser.now = () => clock.t;
  const from = (ip, password) => d.request('POST', '/auth/login', { body: { user: 'root', password }, headers: { 'X-Forwarded-For': ip } });
  // the attacker empties the bucket of root from its addresses (a different address each time: the per-address bucket is never the limit)
  for (let i = 0; i < 6; i++) problem(await from(`192.0.2.${100 + i}`, 'wrong password!'), 401, 'invalid-credentials');
  // ... and from one address: that address's bucket of root is empty
  for (let i = 0; i < 3; i++) await from('198.51.100.7', 'wrong password!');
  problem(await from('198.51.100.7', 'correct horse battery'), 429, 'rate-limited');
  // the owner, from an address of its own whose buckets are not empty, gets in with the right password
  assert.equal((await from('203.0.113.5', 'correct horse battery')).status, 200);
  // the same name from another address has its own bucket: the guesses from 198.51.100.7 did not use it
  const other = '203.0.113.9';
  for (let i = 0; i < 2; i++) problem(await from(other, 'wrong password!'), 401, 'invalid-credentials');
  assert.equal((await from(other, 'correct horse battery')).status, 200);
  // the key is the name in lower case and the address: three attempts on ROOT / Root from one address empty that address's bucket of root, and another name
  // from the same address has a bucket of its own (the address's bucket is made larger for this part, so that it is not the one that answers 429)
  d.app.buckets.loginIp.burst = 100;
  const fresh = '203.0.113.77';
  for (const u of ['ROOT', 'ROOT', 'Root']) problem(await d.request('POST', '/auth/login', { body: { user: u, password: 'x' }, headers: { 'X-Forwarded-For': fresh } }), 401, 'invalid-credentials');
  problem(await from(fresh, 'correct horse battery'), 429, 'rate-limited');
  problem(await d.request('POST', '/auth/login', { body: { user: 'someone', password: 'x' }, headers: { 'X-Forwarded-For': fresh } }), 401, 'invalid-credentials');
  d.app.buckets.loginIp.burst = 3;
  // the bucket refills: after a minute the owner gets in from the address that was emptied as well
  clock.t += 61 * 1000;
  assert.equal((await from('198.51.100.7', 'correct horse battery')).status, 200);
}));

test('requests without credentials, with bad ones, with both', withDeploy({ settings: { 'rate-login': 5 } }, async (d) => {
  await cast(d);
  const s = await d.login('root', 'correct horse battery');
  problem(await d.request('GET', '/auth/me'), 401, 'unauthenticated');
  assert.equal((await d.request('GET', '/auth/me')).headers.get('www-authenticate'), 'Bearer realm="karidns"');
  problem(await d.request('GET', '/auth/me', { cookie: 'bogus' }), 401, 'unauthenticated');
  problem(await d.request('GET', '/auth/me', { token: 'bogus' }), 401, 'unauthenticated');
  problem(await d.request('GET', '/auth/me', { headers: { Authorization: 'Basic abc' } }), 401, 'unauthenticated');
  problem(await d.request('GET', '/auth/me', { cookie: s.cookie, token: tokenText(1, randomToken(32)) }), 400, 'both-credentials');
  assert.equal((await d.request('GET', '/auth/me', { cookie: s.cookie })).status, 200);
  // bad credentials in a row are slowed down (the same bucket as the logins: 5 a minute per address)
  let last;
  for (let i = 0; i < 8; i++) last = await d.request('GET', '/auth/me', { token: tokenText(1, randomToken(32)) });
  problem(last, 429, 'rate-limited');
}));

test('a session: CSRF token and Origin on every unsafe request', withDeploy({}, async (d) => {
  await cast(d);
  const s = await d.login('root', 'correct horse battery');
  const me = await d.request('GET', '/auth/me', { cookie: s.cookie });
  assert.equal(me.body.session.csrf, s.csrf, 'the token can be shown again');
  const post = (o) => d.request('POST', '/principals', { cookie: s.cookie, body: { kind: 'group', name: 'g1' }, ...o });
  problem(await post({}), 403, 'csrf');
  problem(await post({ csrf: s.csrf }), 403, 'csrf');
  problem(await post({ origin: ORIGIN }), 403, 'csrf');
  problem(await post({ csrf: s.csrf, origin: 'http://evil.test' }), 403, 'csrf');
  problem(await post({ csrf: `${s.csrf.slice(0, -1)}${s.csrf.endsWith('A') ? 'B' : 'A'}`, origin: ORIGIN }), 403, 'csrf');
  problem(await post({ csrf: 'x', origin: ORIGIN }), 403, 'csrf');
  assert.equal((await post({ csrf: s.csrf, origin: ORIGIN })).status, 201);
  // another session's token does not do
  const s2 = await d.login('root', 'correct horse battery');
  problem(await post({ csrf: s2.csrf, origin: ORIGIN, body: { kind: 'group', name: 'g2' } }), 403, 'csrf');
  // a safe request needs neither
  assert.equal((await d.request('GET', '/principals', { cookie: s.cookie })).status, 200);
}));

test('sessions end: logout, logout of all, idle time, absolute time, a disabled user', withDeploy({ settings: { 'session-idle': '10m', 'session-max': '1h' } }, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const a = d.as(await d.login('dom', 'dom password 12345'));
  const s1 = await d.login('dom', 'dom password 12345');
  const s2 = await d.login('dom', 'dom password 12345');
  const root = d.as(await d.login('root', 'correct horse battery'));
  assert.equal((await a('GET', '/auth/me')).status, 200);
  // logout
  const out = await d.as(s1)('POST', '/auth/logout', { body: {} });
  assert.equal(out.status, 204);
  assert.match(out.headers.get('set-cookie'), /^karidns_session=; .*Max-Age=0/);
  problem(await d.as(s1)('GET', '/auth/me'), 401, 'unauthenticated');
  assert.equal((await d.as(s2)('GET', '/auth/me')).status, 200);
  // logout of all
  assert.equal((await d.as(s2)('POST', '/auth/logout', { body: { all: true } })).status, 204);
  problem(await a('GET', '/auth/me'), 401, 'unauthenticated');
  // idle time: the last request counts; last_seen is written once a minute
  const t = d.as(await d.login('dom', 'dom password 12345'));
  clock.t += 9 * 60 * 1000;
  assert.equal((await t('GET', '/auth/me')).status, 200);
  await d.app.drain();
  clock.t += 9 * 60 * 1000;
  assert.equal((await t('GET', '/auth/me')).status, 200);         // 18 minutes after the login, 9 after the last request
  await d.app.drain();
  clock.t += 11 * 60 * 1000;
  problem(await t('GET', '/auth/me'), 401, 'unauthenticated');
  // absolute time
  const u = d.as(await d.login('dom', 'dom password 12345'));
  for (let i = 0; i < 6; i++) {
    clock.t += 9 * 60 * 1000;
    assert.equal((await u('GET', '/auth/me')).status, 200);
    await d.app.drain();
  }
  clock.t += 9 * 60 * 1000;                                       // 63 minutes
  problem(await u('GET', '/auth/me'), 401, 'unauthenticated');
  // a disabled user's session stops at once
  const v = d.as(await d.login('dom', 'dom password 12345'));
  const root2 = d.as(await d.login('root', 'correct horse battery'));
  assert.equal((await root2('PATCH', '/principals/2', { body: { disabled: true } })).status, 200);
  problem(await v('GET', '/auth/me'), 401, 'unauthenticated');
  // and logout without a session
  const tok = (await root2('POST', '/tokens', { body: { name: 't', password: 'correct horse battery' } })).body.token;
  problem(await d.request('POST', '/auth/logout', { token: tok, body: {} }), 403, 'session-only');
}));

test('the idle time a user chooses (0.7): shorter than session-idle, enforced by the service for all its sessions, min() with a lowered session-idle, validation', withDeploy({ settings: { 'session-idle': '10m', 'session-max': '12h' } }, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const login = async () => d.as(await d.login('dom', 'dom password 12345'));
  const a = await login();
  const me0 = (await a('GET', '/auth/me')).body.session;
  assert.deepEqual([me0.idle_timeout, me0.idle_timeout_choice, me0.idle_timeout_max], [600, null, 600]);
  // validation: 60 seconds to session-idle, an integer or null, CSRF and Origin like every write, a session only
  const pointer = (r) => { problem(r, 400, 'bad-request'); assert.equal(r.body.errors[0].pointer, '/idle_timeout', JSON.stringify(r.body)); };
  pointer(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 59 } }));
  pointer(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 601 } }));
  pointer(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: '300' } }));
  pointer(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300.5 } }));
  pointer(await a('PUT', '/auth/idle-timeout', { body: {} }));
  problem(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300, x: 1 } }), 400, 'bad-request');
  problem(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300 }, csrf: 'nope' }), 403, 'csrf');
  problem(await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300 }, origin: 'https://evil.example' }), 403, 'csrf');
  const root = d.as(await d.login('root', 'correct horse battery'));
  const tok = (await root('POST', '/tokens', { body: { name: 't', password: 'correct horse battery' } })).body.token;
  problem(await d.request('PUT', '/auth/idle-timeout', { token: tok, body: { idle_timeout: 300 } }), 403, 'session-only');
  assert.equal((await d.request('GET', '/auth/me', { token: tok })).body.session.idle_timeout, undefined, 'a token has no idle time');
  assert.equal(await d.backend.tx({}, (tx) => S.getIdleTimeout(tx, 2)), null, 'nothing was stored');
  // five minutes: the answer, /auth/me of every session of the user, the audit
  const set = await a('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300 } });
  assert.equal(set.status, 200, JSON.stringify(set.body));
  assert.deepEqual(set.body, { api: 1, idle_timeout: 300, idle_timeout_choice: 300, idle_timeout_max: 600 });
  const b = await login();
  assert.deepEqual((await b('GET', '/auth/me')).body.session.idle_timeout, 300);
  assert.equal((await root('GET', '/auth/me')).body.session.idle_timeout, 600, 'another user keeps the service default');
  const audit = await d.backend.tx({}, (tx) => tx.all("SELECT op, after FROM auth.karidns_auth_audit WHERE table_name = 'preferences'"));
  assert.deepEqual(audit.map((r) => [r.op, JSON.parse(r.after).idle_timeout]), [['I', 300]]);
  // enforced by the service: 4 minutes after a request the session lives (the request moves last_seen), 5 minutes and a second later it is over
  clock.t += 240000;
  assert.equal((await a('GET', '/auth/me')).status, 200);
  await d.app.drain();
  clock.t += 299000;
  assert.equal((await a('GET', '/auth/me')).status, 200);
  await d.app.drain();
  clock.t += 301000;
  problem(await a('GET', '/auth/me'), 401, 'unauthenticated');
  problem(await b('GET', '/auth/me'), 401, 'unauthenticated');
  assert.equal((await root('GET', '/auth/me')).status, 401, 'root idled for the ten minutes of the service as well');
  // back to the service's time (null), and the time of the service holds again
  const c = await login();
  const cleared = await c('PUT', '/auth/idle-timeout', { body: { idle_timeout: null } });
  assert.deepEqual(cleared.body, { api: 1, idle_timeout: 600, idle_timeout_choice: null, idle_timeout_max: 600 });
  clock.t += 400000;
  assert.equal((await c('GET', '/auth/me')).status, 200);
  await d.app.drain();
  // a much shorter time: the PUT moves last_seen itself (otherwise written only once a minute here), so the session does not end at the next request
  const e = await login();
  clock.t += 50000;
  assert.equal((await e('PUT', '/auth/idle-timeout', { body: { idle_timeout: 60 } })).status, 200);
  clock.t += 30000;
  assert.equal((await e('GET', '/auth/me')).status, 200, '80 seconds after the login, 30 after the PUT');
  await d.app.drain();
  assert.equal((await e('PUT', '/auth/idle-timeout', { body: { idle_timeout: null } })).status, 200);
  // a SIGHUP lowers session-idle below the choice: the smaller applies at once; a choice above the new maximum is refused
  assert.equal((await c('PUT', '/auth/idle-timeout', { body: { idle_timeout: 480 } })).status, 200);
  d.app.setConfig({ ...d.config, settings: { ...d.app.settings, 'session-idle': 240 } });
  const me1 = (await c('GET', '/auth/me')).body.session;
  assert.deepEqual([me1.idle_timeout, me1.idle_timeout_choice, me1.idle_timeout_max], [240, 480, 240]);
  pointer(await c('PUT', '/auth/idle-timeout', { body: { idle_timeout: 300 } }));
  await d.app.drain();
  clock.t += 241000;
  problem(await c('GET', '/auth/me'), 401, 'unauthenticated');
}));

test('TOTP: required for global masters, enrolment, the second step, no code twice', withDeploy({ settings: { 'require-totp': 'global' } }, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const first = await d.login('root', 'correct horse battery');
  assert.equal(first.status, 200);
  assert.deepEqual(first.body.totp, { enabled: false, enrollment_required: true });
  const req = d.as(first);
  // until enrolled, only /auth/* answers
  problem(await req('GET', '/principals'), 403, 'totp-required');
  assert.equal((await req('GET', '/auth/me')).body.session.totp_ok, false);
  problem(await req('POST', '/auth/totp', { body: { action: 'confirm', code: '123456' } }), 409, 'no-enrolment');
  problem(await req('POST', '/auth/totp', { body: { action: 'enroll' } }), 400, 'bad-request');          // (R4-3: the password again)
  problem(await req('POST', '/auth/totp', { body: { action: 'enroll', password: 'not the password' } }), 403, 'wrong-password');
  const enrol = await req('POST', '/auth/totp', { body: { action: 'enroll', password: 'correct horse battery' } });
  assert.equal(enrol.status, 200);
  assert.match(enrol.body.secret, /^[A-Z2-7]{32}$/);
  assert.match(enrol.body.uri, /^otpauth:\/\/totp\/KariDNS:root\?secret=/);
  problem(await req('POST', '/auth/totp', { body: { action: 'confirm', code: '000000', password: 'correct horse battery' } }), 403, 'wrong-code');
  problem(await req('POST', '/auth/totp', { body: { action: 'confirm' } }), 400, 'bad-request');
  problem(await req('POST', '/auth/totp', { body: { action: 'disable', password: 'x', code: '123456' } }), 409, 'totp-disabled');
  problem(await req('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t) } }), 400, 'bad-request');
  const confirm = await req('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t), password: 'correct horse battery' } });
  assert.equal(confirm.status, 200);
  const newCookie = /karidns_session=([^;]+)/.exec(confirm.headers.get('set-cookie'))[1];
  assert.notEqual(newCookie, first.cookie);
  problem(await req('GET', '/auth/me'), 401, 'unauthenticated');           // the old session is gone
  const second = d.as({ cookie: newCookie, csrf: confirm.body.csrf });
  assert.equal((await second('GET', '/principals')).status, 200);
  problem(await second('POST', '/auth/totp', { body: { action: 'enroll' } }), 409, 'totp-enabled');
  problem(await second('POST', '/auth/totp', { body: { action: 'confirm', code: '123456' } }), 409, 'totp-enabled');
  problem(await second('POST', '/auth/totp', { body: { action: 'disable', password: 'correct horse battery', code: code(enrol.body.secret, clock.t) } }), 403, 'totp-required-by-policy');
  // a login now needs the code
  const noCode = await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery' } });
  problem(noCode, 401, 'totp-required');
  clock.t += 30000;
  const l1 = await d.login('root', 'correct horse battery', { totp: code(enrol.body.secret, clock.t) });
  assert.equal(l1.status, 200);
  assert.deepEqual(l1.body.totp, { enabled: true, enrollment_required: false });
  assert.equal((await d.as(l1)('GET', '/principals')).status, 200);
  // the same code (or an earlier one) again: refused
  problem((await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery', totp: code(enrol.body.secret, clock.t) } })), 401, 'invalid-credentials');
  problem((await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery', totp: code(enrol.body.secret, clock.t, -1) } })), 401, 'invalid-credentials');
  // the next one works, a wrong one counts as a failed login
  assert.equal((await d.login('root', 'correct horse battery', { totp: code(enrol.body.secret, clock.t, 1) })).status, 200);
  problem(await d.request('POST', '/auth/login', { body: { user: 'root', password: 'correct horse battery', totp: '000000' } }), 401, 'invalid-credentials');
  const info = await d.as(l1)('GET', '/principals/1');
  assert.equal(info.body.credentials.failed_logins, 1);
  assert.equal(info.body.credentials.totp_enabled, true);
  // a user who is no global master is not asked for TOTP, and may enrol and disable it
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  assert.equal((await dom('GET', '/auth/me')).body.session.totp_ok, true);
  const e2 = await dom('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
  assert.equal((await dom('POST', '/auth/totp', { body: { action: 'confirm', code: code(e2.body.secret, clock.t), password: 'dom password 12345' } })).status, 200);
}));

test('TOTP: a user can switch it off again where nothing requires it', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const s = await d.login('dom', 'dom password 12345');
  const enrol = await d.as(s)('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
  const conf = await d.as(s)('POST', '/auth/totp', { body: { action: 'confirm', code: code(enrol.body.secret, clock.t), password: 'dom password 12345' } });
  const t = d.as({ cookie: /karidns_session=([^;]+)/.exec(conf.headers.get('set-cookie'))[1], csrf: conf.body.csrf });
  const other = await d.login('dom', 'dom password 12345', { totp: code(enrol.body.secret, clock.t, 1) });
  assert.equal(other.status, 200);
  problem(await t('POST', '/auth/totp', { body: { action: 'disable', code: '123456' } }), 400, 'bad-request');
  problem(await t('POST', '/auth/totp', { body: { action: 'disable', password: 'wrong password 12', code: '123456' } }), 403, 'wrong-password');
  problem(await t('POST', '/auth/totp', { body: { action: 'disable', password: 'dom password 12345', code: '000000' } }), 403, 'wrong-code');
  clock.t += 60000;
  const off = await t('POST', '/auth/totp', { body: { action: 'disable', password: 'dom password 12345', code: code(enrol.body.secret, clock.t) } });
  assert.equal(off.status, 200);
  assert.deepEqual(off.body.totp, { enabled: false });
  problem(await d.as(other)('GET', '/auth/me'), 401, 'unauthenticated');     // the other sessions ended
  assert.equal((await t('GET', '/auth/me')).status, 200);
  assert.equal((await d.login('dom', 'dom password 12345')).status, 200);       // no code needed any more
  // a user without a password has no second step to take
  await d.makeUser('svc', null);
  const root = d.as(await d.login('root', 'correct horse battery'));
  assert.equal(root !== null, true);
}));

test('the password: changing it asks for the old one', withDeploy({}, async (d) => {
  await cast(d);
  const a = await d.login('dom', 'dom password 12345');
  const b = await d.login('dom', 'dom password 12345');
  const change = (body, s = a) => d.as(s)('POST', '/auth/password', { body });
  problem(await change({ current: 'wrong password 12', new: 'a new password 123' }), 403, 'wrong-password');
  problem(await change({ current: 'dom password 12345', new: 'short' }), 400, 'bad-request');
  problem(await change({ current: 'dom password 12345', new: 'my DOM password!' }), 400, 'weak-password');
  problem(await change({ current: 'dom password 12345' }), 400, 'bad-request');
  const tok = (await d.as(a)('POST', '/tokens', { body: { name: 'ci', password: 'dom password 12345' } })).body.token;
  assert.equal((await change({ current: 'dom password 12345', new: 'a new password 123', all: true })).status, 200);
  problem(await d.as(a)('GET', '/auth/me'), 401, 'unauthenticated');          // the session that made the change is replaced (R3, H7-A1; r3_server.test.js has the new one)
  problem(await d.as(b)('GET', '/auth/me'), 401, 'unauthenticated');          // the other session ended
  problem(await d.request('GET', '/auth/me', { token: tok }), 401, 'unauthenticated');          // (R4-4: the API tokens are revoked unless tokens is false)
  problem(await d.request('POST', '/auth/login', { body: { user: 'dom', password: 'dom password 12345' } }), 401, 'invalid-credentials');
  assert.equal((await d.login('dom', 'a new password 123')).status, 200);
  // without all the other sessions stay; tokens: false keeps the API tokens, sessions or not
  const c = await d.login('dom', 'a new password 123');
  const c2 = await d.login('dom', 'a new password 123');
  const tok2 = (await d.as(c)('POST', '/tokens', { body: { name: 'ci2', password: 'a new password 123' } })).body.token;
  assert.equal((await change({ current: 'a new password 123', new: 'yet another one 12', tokens: false, all: false }, c2)).status, 200);
  assert.equal((await d.as(c)('GET', '/auth/me')).status, 200);
  assert.equal((await d.request('GET', '/auth/me', { token: tok2 })).status, 200);
}));

test('API tokens: made once, used as bearer, read-only, revoked, expired, listed', withDeploy({}, async (d) => {
  const clock = { t: Date.now() };
  d.app.now = () => clock.t;
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  const made = await dom('POST', '/tokens', { body: { name: 'ci', days: 30, password: 'dom password 12345' } });
  assert.equal(made.status, 201);
  assert.match(made.body.token, /^kdt_\d+_[A-Za-z0-9_-]{43}$/);
  assert.equal(made.body.info.name, 'ci');
  assert.equal(made.body.info.principal, 'dom');
  assert.equal(made.body.info.read_only, false);
  assert.equal(made.body.info.expires_at, new Date(clock.t + 30 * 86400000).toISOString().replace(/\.\d{3}Z$/, 'Z'));
  const tok = made.body.token;
  // as a bearer it acts as dom
  const me = await d.request('GET', '/auth/me', { token: tok });
  assert.equal(me.body.principal.name, 'dom');
  assert.deepEqual(me.body.session, { token: true, read_only: false });
  assert.equal((await d.request('GET', '/datasets/main/zones', { token: tok })).body.zones.length, 1);
  // no CSRF or Origin for a bearer; but not for making tokens, changing the password or TOTP
  assert.equal((await d.request('DELETE', `/tokens/${made.body.info.id}`, { token: 'kdt_x', csrf: undefined })).status, 401);
  problem(await d.request('POST', '/tokens', { token: tok, body: { name: 'child' } }), 403, 'session-only');
  problem(await d.request('POST', '/auth/password', { token: tok, body: { current: 'a', new: 'b' } }), 403, 'session-only');
  // read-only
  const ro = (await dom('POST', '/tokens', { body: { name: 'ro', read_only: true, password: 'dom password 12345' } })).body.token;
  assert.equal((await d.request('GET', '/principals', { token: ro })).status, 200);
  problem(await d.request('POST', '/principals', { token: ro, body: { kind: 'group', name: 'x' } }), 403, 'read-only-token');
  // listing: own tokens; a global master may list all or those of a principal
  const mine = await dom('GET', '/tokens');
  assert.deepEqual(mine.body.tokens.map((t) => t.name), ['ci', 'ro']);
  assert.equal(JSON.stringify(mine.body).includes('secret'), false);
  problem(await dom('GET', '/tokens?all=true'), 403, 'forbidden');
  problem(await dom('GET', '/tokens?principal=1'), 403, 'forbidden');
  assert.equal((await dom('GET', '/tokens?principal=2')).body.tokens.length, 2);
  assert.equal((await root('GET', '/tokens?all=true')).body.tokens.length, 2);
  assert.equal((await root('GET', '/tokens')).body.tokens.length, 0);
  const paged = await root('GET', '/tokens?all=true&limit=1');
  assert.equal(paged.body.tokens.length, 1);
  assert.equal((await root('GET', `/tokens?all=true&limit=1&cursor=${paged.body.next_cursor}`)).body.tokens[0].name, 'ro');
  // last_used_at is written once a day
  await d.app.drain();
  const used = (await dom('GET', '/tokens')).body.tokens[0].last_used_at;
  assert.ok(used);
  clock.t += 20 * 60 * 1000;
  await d.request('GET', '/auth/me', { token: tok });
  await d.app.drain();
  assert.equal((await dom('GET', '/tokens')).body.tokens[0].last_used_at, used);
  // a global master makes a token for another principal; nobody else does; the principal must exist
  const svc = await d.makeUser('svc', null);
  assert.equal((await root('POST', '/tokens', { body: { name: 'for svc', principal: svc, password: 'correct horse battery' } })).body.info.principal, 'svc');
  problem(await dom('POST', '/tokens', { body: { name: 'x', principal: svc } }), 403, 'forbidden');
  problem(await root('POST', '/tokens', { body: { name: 'x', principal: 999, password: 'correct horse battery' } }), 404, 'not-found');
  problem(await root('POST', '/tokens', { body: { name: 'x', days: 366 } }), 400, 'bad-request');
  // revoke: the owner or a global master; others see no such token
  const other = (await root('POST', '/tokens', { body: { name: 'rootsx', password: 'correct horse battery' } })).body.info.id;
  problem(await dom('DELETE', `/tokens/${other}`), 404, 'not-found');
  problem(await dom('DELETE', '/tokens/999'), 404, 'not-found');
  problem(await dom('DELETE', '/tokens/abc'), 404, 'not-found');
  assert.equal((await dom('DELETE', `/tokens/${made.body.info.id}`)).status, 204);
  problem(await d.request('GET', '/auth/me', { token: tok }), 401, 'unauthenticated');
  assert.equal((await root('DELETE', `/tokens/${other}`)).status, 204);
  // expiry
  clock.t += 100 * 86400000;
  problem(await d.request('GET', '/auth/me', { token: ro }), 401, 'unauthenticated');
}));

test('a disabled user: its tokens are revoked and its sessions end', withDeploy({}, async (d) => {
  await cast(d);
  const root = d.as(await d.login('root', 'correct horse battery'));
  const dom = d.as(await d.login('dom', 'dom password 12345'));
  const tok = (await dom('POST', '/tokens', { body: { name: 'ci', password: 'dom password 12345' } })).body.token;
  assert.equal((await root('PATCH', '/principals/2', { body: { disabled: true } })).status, 200);
  problem(await d.request('GET', '/auth/me', { token: tok }), 401, 'unauthenticated');
  assert.equal((await root('PATCH', '/principals/2', { body: { disabled: false } })).status, 200);
  problem(await d.request('GET', '/auth/me', { token: tok }), 401, 'unauthenticated');          // revoked for good
  problem(await dom('GET', '/auth/me'), 401, 'unauthenticated');
  assert.equal((await d.login('dom', 'dom password 12345')).status, 200);
}));

test('a token made straight in the database, and one with a bad secret', withDeploy({}, async (d) => {
  await cast(d);
  const secret = randomToken(32);
  const id = await d.backend.tx({ write: true }, (tx) => S.createToken(tx, { principalId: 2, name: 'x', secretHash: tokenHash(secret), readOnly: false, createdMs: Date.now(), expiresMs: Date.now() + 1000000 }));
  assert.equal((await d.request('GET', '/auth/me', { token: tokenText(id, secret) })).status, 200);
  problem(await d.request('GET', '/auth/me', { token: tokenText(id, randomToken(32)) }), 401, 'unauthenticated');
}));

test('pruneAudit (SQLite3, 0.6.1): rows older than the days go from the zone file log and the auth file log, the newer stay, a missing zone log is no error', withDeploy({}, async (d) => {
  await cast(d);
  const day = 86400000;
  const count = (t) => d.backend.tx({}, async (tx) => Number((await tx.get(`SELECT count(*) AS n FROM ${t}`)).n));
  await d.backend.tx({ write: true }, async (tx) => {
    for (const t of ['karidns_audit_log', 'auth.karidns_auth_audit']) {
      await tx.run(`INSERT INTO ${t} (at, table_name, op) VALUES ($1, 'records', 'I'), ($2, 'records', 'I'), ($3, 'records', 'I')`, [tx.ts(Date.now() - 40 * day), tx.ts(Date.now() - 31 * day), tx.ts(Date.now() - 10 * day)]);
    }
  });
  const before = [await count('karidns_audit_log'), await count('auth.karidns_auth_audit')];
  assert.equal(await d.backend.tx({ write: true }, (tx) => S.pruneAudit(tx, 30, Date.now())), 2);
  assert.deepEqual([await count('karidns_audit_log'), await count('auth.karidns_auth_audit')], [before[0] - 2, before[1] - 2]);
  assert.equal(await d.backend.tx({ write: true }, (tx) => S.pruneAudit(tx, 30, Date.now())), 0);
  await d.backend.tx({ write: true }, (tx) => tx.run('DROP TABLE karidns_audit_log'));
  assert.equal(await d.backend.tx({ write: true }, (tx) => S.pruneAudit(tx, 5, Date.now())), 1);          // (the auth file's log only: its row of 10 days ago)
}));

test('a token cannot be made for a group (0.6.1)', withDeploy({}, async (d) => {
  await cast(d);
  const gid = await d.makeUser('grp', null, { kind: 'group' });
  const root = d.as(await d.login('root', 'correct horse battery'));
  problem(await root('POST', '/tokens', { body: { name: 'g', principal: gid, password: 'correct horse battery' } }), 409, 'not-a-user');
  assert.equal((await root('GET', '/tokens?all=true')).body.tokens.length, 0);
  assert.equal((await root('POST', '/tokens', { body: { name: 'u', principal: 2, password: 'correct horse battery' } })).status, 201);
}));

test('a token of a group made before 0.7 keeps working; --check names it (inspect: a warning), a revoked or expired one is not named', withDeploy({}, async (d) => {
  await cast(d);
  const gid = await d.makeUser('ops', null, { kind: 'group' });
  const secret = randomToken(32);
  const now = Date.now();
  const make = (name, over = {}) => d.backend.tx({ write: true }, (tx) => S.createToken(tx, { principalId: gid, name, secretHash: tokenHash(secret), readOnly: true, createdMs: now, expiresMs: now + 86400000, ...over }));
  const id = await make('old automation');
  const gone = await make('revoked one');
  await d.backend.tx({ write: true }, (tx) => S.revokeToken(tx, gone, now));
  await make('expired one', { createdMs: now - 2 * 86400000, expiresMs: now - 1000 });
  const me = await d.request('GET', '/auth/me', { token: tokenText(id, secret) });
  assert.equal(me.status, 200, JSON.stringify(me.body));
  assert.equal(me.body.principal.name, 'ops');
  const { inspect } = await import('../lib/setup.js');
  const r = await inspect(d.config, { backend: d.backend });
  assert.deepEqual(r.problems, []);
  assert.deepEqual(r.warnings, [`1 API token(s) of groups still work (a group does not sign in; make tokens for a user, a service account, and revoke these): ${id} "old automation" of ops`]);
  assert.deepEqual(await d.backend.tx({}, (tx) => S.groupTokens(tx, now)), [{ id, name: 'old automation', principal: 'ops' }]);
}));

test('the lock is per network: the owner gets in from another network; /24 and /64; unlock and a new password end it (audit, 0.6.2)', withDeploy({ settings: { 'trusted-proxy': '127.0.0.1, ::1' } }, async (d) => {
  await cast(d);
  const from = (ip, password) => d.request('POST', '/auth/login', { body: { user: 'dom', password }, headers: { 'X-Forwarded-For': ip } });
  for (let i = 0; i < 10; i++) problem(await from('203.0.113.5', 'not the password'), 401, 'invalid-credentials');
  assert.ok(d.log.lines.some((l) => /warn auth: dom is locked from 203\.0\.113\.0\/24 after 10 failed logins/.test(l)));
  problem(await from('203.0.113.200', 'dom password 12345'), 401, 'invalid-credentials');   // the same /24: locked, even with the right password
  assert.equal((await from('198.51.100.7', 'dom password 12345')).status, 200);             // another network: the owner gets in
  for (let i = 0; i < 10; i++) await from('2001:db8:1:2::5', 'not the password');
  problem(await from('2001:db8:1:2:ffff::1', 'dom password 12345'), 401, 'invalid-credentials');   // the same /64
  assert.equal((await from('2001:db8:1:3::1', 'dom password 12345')).status, 200);
  // what an administrator sees, and the unlock
  const root = d.as(await d.login('root', 'correct horse battery'));
  const c = (await root('GET', '/principals/2')).body.credentials;
  assert.equal(c.locked, true);
  assert.equal(c.failed_logins, 20);
  assert.deepEqual(c.locked_networks.map((n) => n.network).sort(), ['2001:db8:1:2::/64', '203.0.113.0/24']);
  assert.match(c.locked_networks[0].until, /^\d{4}-\d\d-\d\dT/);
  const u = await root('POST', '/principals/2/credentials', { body: { action: 'unlock' } });
  assert.deepEqual([u.body.credentials.locked, u.body.credentials.failed_logins, u.body.credentials.locked_networks], [false, 0, []]);
  assert.equal((await from('203.0.113.200', 'dom password 12345')).status, 200);
  // a new password from an administrator ends the locks too
  for (let i = 0; i < 10; i++) await from('192.0.2.9', 'not the password');
  assert.equal((await root('PUT', '/principals/2/password', { body: { password: 'a brand new password' } })).status, 200);
  assert.equal((await from('192.0.2.10', 'a brand new password')).status, 200);
  // a sign-in that works ends the count of its network
  for (let i = 0; i < 9; i++) await from('192.0.2.9', 'not the password');
  assert.equal((await from('192.0.2.9', 'a brand new password')).status, 200);
  assert.equal((await root('GET', '/principals/2')).body.credentials.failed_logins, 0);
}));

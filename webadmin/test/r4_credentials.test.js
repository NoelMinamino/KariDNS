// The credential lifecycle after the review of 2026-12-11 (R4-2, R4-3, R4-4, R4-6, R4-10): what a token may not do, what asks for the password again, what a
// password change and a promotion revoke, and the compare-and-swap of the credential state between the authentication of an action and its commit.

import test from 'node:test';
import assert from 'node:assert/strict';
import { deploy, cast, ORIGIN } from './helpers.js';
import { ROUTES } from '../lib/routes.js';
import { newSession } from '../lib/session.js';
import { hashPassword, hotp, totpStep, base32Decode } from '../lib/crypto.js';
import * as S from '../lib/store.js';

const type = (r) => r.body?.type?.replace('urn:karidns:api:', '');
const ROOT_PW = 'correct horse battery';

// Every route of the table is in one of these lists: a route added later fails the first test until it is put in one (and, if it touches credentials, sessions,
// tokens or global power, until someone decided whether a token may call it).
const SESSION_ONLY = new Set([
  'POST /auth/logout', 'POST /auth/totp', 'POST /auth/password', 'PUT /auth/idle-timeout', 'POST /tokens',
  'POST /principals', 'PUT /principals/:id/password', 'POST /principals/:id/credentials', 'PUT /principals/:id/oidc', 'DELETE /principals/:id/oidc',
  // 0.8: a stolen token must not send the changes of the zones elsewhere, nor make the service connect anywhere
  'GET /webhooks', 'POST /webhooks', 'GET /webhooks/:id', 'PATCH /webhooks/:id', 'DELETE /webhooks/:id', 'POST /webhooks/:id/secret', 'GET /webhooks/:id/deliveries', 'POST /webhooks/:id/test',
]);
// a token is refused for some bodies only (in the handler): a grant of global_master, a member of a group that holds one, enabling again a principal that holds one
const SESSION_ONLY_FOR = new Set(['POST /grants', 'POST /principals/:id/members', 'PATCH /principals/:id']);
const NO_AUTH = new Set(['GET /health', 'POST /auth/login', 'GET /auth/providers', 'GET /auth/oidc/:name/start', 'GET /auth/oidc/:name/callback']);

// a session of root and a read-write token of root (made with the password, R4-4)
async function rootToken(d) {
  const s = await d.login('root', ROOT_PW);
  const t = await d.as(s)('POST', '/tokens', { body: { name: 'ci', password: ROOT_PW } });
  assert.equal(t.status, 201, t.text);
  return { s, token: t.body.token };
}
const fill = (p, ids) => p.replace(':id', String(ids.id)).replace(':mid', '999999').replace(':ds', 'main').replace(':zone', 'example.test').replace(':n', '1')
  .replace(':kind', 'ALSO-NOTIFY').replace(':name', 'none');

test('R4-2: every route of the table is classified; a token gets 403 session-only on each session-only route, a session does not', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const { s, token } = await rootToken(d);
    for (const r of ROUTES) {
      const key = `${r.method} ${r.path}`;
      const listed = SESSION_ONLY.has(key) || SESSION_ONLY_FOR.has(key) || NO_AUTH.has(key);
      if (r.sessionOnly || r.sessionOnlyFor) assert.ok(SESSION_ONLY.has(key) || SESSION_ONLY_FOR.has(key), `${key} refuses tokens but is not in the lists of this test`);
      if (!listed) {
        // a route that a token may call: the token is not refused as a token (whatever else the empty body earns it)
        const p = fill(r.path, { id: 999999 });
        const got = await d.request(r.method, p, { token, body: r.method === 'GET' || r.method === 'DELETE' ? undefined : {} });
        assert.notEqual(type(got), 'session-only', `${key} refuses a token`);
        continue;
      }
      if (!SESSION_ONLY.has(key)) continue;
      assert.equal(r.sessionOnly, true, `${key} must be marked sessionOnly in routes.js`);
      const p = fill(r.path, { id: c.dom });
      const byToken = await d.request(r.method, p, { token, body: r.method === 'GET' ? undefined : {} });
      assert.deepEqual([byToken.status, type(byToken)], [403, 'session-only'], `${key} with a token`);
      assert.match(byToken.body.detail, /login session/);
    }
    // ... and with the session the same routes are not refused as such (the bodies are empty: a 400 is fine)
    for (const key of SESSION_ONLY) {
      if (key === 'POST /auth/logout') continue;
      const [m, path] = key.split(' ');
      const r = await d.as(s)(m, fill(path, { id: c.dom }), { body: m === 'GET' ? undefined : {} });
      assert.notEqual(type(r), 'session-only', key);
    }
  } finally {
    await d.close();
  }
});

test('R4-2: a token makes no principal, sets no password, resets no TOTP, links no identity; a session does', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const { s, token } = await rootToken(d);
    const tok = (m, p, body) => d.request(m, p, { token, body });
    assert.equal(type(await tok('POST', '/principals', { kind: 'user', name: 'evil', password: 'evil password 1234' })), 'session-only');
    assert.equal(await d.backend.tx({}, (tx) => S.principalByName(tx, 'evil')), undefined);
    assert.equal(type(await tok('PUT', `/principals/${c.dom}/password`, { password: 'taken over 12345' })), 'session-only');
    assert.equal((await d.login('dom', 'dom password 12345')).status, 200);
    assert.equal(type(await tok('POST', `/principals/${c.dom}/credentials`, { action: 'unlock' })), 'session-only');
    assert.equal(type(await tok('DELETE', `/principals/${c.dom}/oidc`)), 'session-only');
    assert.equal(type(await tok('PUT', `/principals/${c.dom}/oidc`, { issuer: 'https://idp.example.test', subject: 'x' })), 'session-only');
    // the session may
    assert.equal((await d.as(s)('POST', '/principals', { body: { kind: 'user', name: 'newbie', password: 'a fresh password 1' } })).status, 201);
    assert.equal((await d.as(s)('PUT', `/principals/${c.dom}/password`, { body: { password: 'a new password 12345' } })).status, 200);
  } finally {
    await d.close();
  }
});

// M1 (decided 2026-12-11): enabling again a principal that holds global_master (itself or through its groups), the rule of memberAdd
test('R4-2: enabling again a principal that holds global_master needs a session; other fields and other principals take a token', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const { s, token } = await rootToken(d);
    const tok = (m, p, body) => d.request(m, p, { token, body });
    const as = d.as(s);
    const disabled = async (id) => (await d.backend.tx({}, (tx) => S.getPrincipal(tx, id))).disabled;
    // a disabled global group with a member
    const g = (await as('POST', '/principals', { body: { kind: 'group', name: 'sleepers' } })).body.principal.id;
    assert.equal((await as('POST', '/grants', { body: { principal: g, role: 'global_master', policy: c.all } })).status, 201);
    assert.equal((await as('POST', `/principals/${g}/members`, { body: { member: c.dom } })).status, 201);
    assert.equal((await tok('PATCH', `/principals/${g}`, { disabled: true })).status, 200, 'disabling stays open to a token');
    const r1 = await tok('PATCH', `/principals/${g}`, { disabled: false, display_name: 'woken' });
    assert.deepEqual([r1.status, type(r1), await disabled(g), (await d.backend.tx({}, (tx) => S.getPrincipal(tx, g))).display_name], [403, 'session-only', true, null]);
    // a disabled user with a global_master grant of its own
    const u = await d.makeUser('sleeper', 'sleeper password 1', { grants: [{ role: 'global_master', policyId: c.all }] });
    assert.equal((await tok('PATCH', `/principals/${u}`, { disabled: true })).status, 200);
    const r2 = await tok('PATCH', `/principals/${u}`, { disabled: false });
    assert.deepEqual([r2.status, type(r2), await disabled(u)], [403, 'session-only', true]);
    // the other fields, an enabled one, and a principal without global power: a token as before
    assert.equal((await tok('PATCH', `/principals/${g}`, { display_name: 'still asleep' })).status, 200);
    assert.equal((await tok('PATCH', `/principals/${c.dom}`, { disabled: false })).status, 200, 'enabled already: nothing to give');
    const plain = (await as('POST', '/principals', { body: { kind: 'group', name: 'plainers' } })).body.principal.id;
    assert.equal((await as('POST', `/principals/${plain}/members`, { body: { member: c.sub } })).status, 201);
    assert.equal((await tok('PATCH', `/principals/${plain}`, { disabled: true })).status, 200);
    assert.equal((await tok('PATCH', `/principals/${plain}`, { disabled: false })).status, 200);
    // a session can
    assert.equal((await as('PATCH', `/principals/${g}`, { body: { disabled: false } })).status, 200);
    assert.equal((await as('PATCH', `/principals/${u}`, { body: { disabled: false } })).status, 200);
    assert.deepEqual([await disabled(g), await disabled(u)], [false, false]);
  } finally {
    await d.close();
  }
});

// L4 of the review of M1: the token's check is made under the lock of the credential state, so a disable by an administrator that commits while the PATCH waits for
// the lock is seen (and not undone: a member of an enabled global group counts as a global master before and after, so the promotion check alone does not see it).
// SQLite3 runs one write at a time; the disable is put into the PATCH's transaction just before it takes the lock (the read of the closure), where on PostgreSQL the
// other transaction's commit becomes visible.
test('R4-2: a token re-enabling a user disabled at the same time by an administrator is refused under the lock', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const { s, token } = await rootToken(d);
    const as = d.as(s);
    const g = (await as('POST', '/principals', { body: { kind: 'group', name: 'awake' } })).body.principal.id;
    assert.equal((await as('POST', '/grants', { body: { principal: g, role: 'global_master', policy: c.all } })).status, 201);
    assert.equal((await as('POST', `/principals/${g}/members`, { body: { member: c.dom } })).status, 201);
    const orig = d.backend.tx.bind(d.backend);
    const log = [];
    let armed = true;
    d.backend.tx = (opts, fn) => orig(opts, (tx) => fn(new Proxy(tx, {
      get(t, k) {
        if (k === 'all' || k === 'get' || k === 'run') {
          return async (sql, ...a) => {
            if (armed && /FROM \S*principal_closure c WHERE c\.group_id = \$1$/.test(sql.replace(/\s+/g, ' '))) {
              armed = false;
              await S.updatePrincipal(t, c.dom, { disabled: true });            // the administrator's disable, committed before the lock is had
            }
            log.push(sql.replace(/\s+/g, ' '));
            return t[k](sql, ...a);
          };
        }
        const v = t[k];
        return typeof v === 'function' ? v.bind(t) : v;
      },
    })));
    let r;
    try {
      r = await d.request('PATCH', `/principals/${c.dom}`, { token, body: { disabled: false } });
    } finally {
      d.backend.tx = orig;
    }
    assert.deepEqual([r.status, type(r)], [403, 'session-only']);
    assert.ok(!log.some((q) => /^UPDATE \S*principals SET/.test(q)), 'the principal is not written');
  } finally {
    await d.close();
  }
});

test('R4-2: a global_master grant, and a member of a group that holds one (directly, through groups, or disabled), need a session; other grants and groups take a token', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const { s, token } = await rootToken(d);
    const u = await d.makeUser('plain', 'plain password 123');
    const tok = (m, p, body) => d.request(m, p, { token, body });
    const r1 = await tok('POST', '/grants', { principal: u, role: 'global_master', policy: c.all });
    assert.deepEqual([r1.status, type(r1)], [403, 'session-only']);
    assert.equal((await d.backend.tx({}, (tx) => S.effectiveGrants(tx, u))).length, 0);
    // a domain master grant by a token is still fine
    assert.equal((await tok('POST', '/grants', { principal: u, role: 'domain_master', dataset: 'main', zone: 'other.test', policy: c.web })).status, 201);
    // groups
    const admins = await d.makeUser('admins', null, { kind: 'group', grants: [{ role: 'global_master', policyId: c.all }] });
    const inner = await d.makeUser('inner', null, { kind: 'group' });
    const off = await d.makeUser('off', null, { kind: 'group', disabled: true, grants: [{ role: 'global_master', policyId: c.all }] });
    const team = await d.makeUser('team', null, { kind: 'group' });
    assert.equal((await d.as(s)('POST', `/principals/${admins}/members`, { body: { member: inner } })).status, 201);
    for (const g of [admins, inner, off]) {
      const r = await tok('POST', `/principals/${g}/members`, { member: u });
      assert.deepEqual([r.status, type(r)], [403, 'session-only'], `group ${g}`);
    }
    assert.deepEqual(await d.backend.tx({}, (tx) => S.groupsOf(tx, u)), []);
    assert.equal((await tok('POST', `/principals/${team}/members`, { member: u })).status, 201);
    // the session may do all of it
    assert.equal((await d.as(s)('POST', `/principals/${off}/members`, { body: { member: u } })).status, 201);
    assert.equal((await d.as(s)('POST', '/grants', { body: { principal: u, role: 'global_master', policy: c.all } })).status, 201);
  } finally {
    await d.close();
  }
});

test('R4-2: one\'s own password is changed with /auth/password, not with PUT /principals/<self>/password (409 self)', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const s = await d.login('root', ROOT_PW);
    const r = await d.as(s)('PUT', `/principals/${c.root}/password`, { body: { password: 'a password without the old one' } });
    assert.deepEqual([r.status, type(r)], [409, 'self']);
    assert.match(r.body.detail, /\/auth\/password/);
    assert.equal((await d.login('root', ROOT_PW)).status, 200);
    assert.equal((await d.as(s)('GET', '/auth/me')).status, 200);
  } finally {
    await d.close();
  }
});

// a session of a user that has no password (it signs in with an identity provider), made at the time of the clock
async function oidcSession(d, name) {
  const id = await d.makeUser(name, null);
  await d.backend.tx({ write: true }, (tx) => S.setOidc(tx, id, 'https://idp.example.test', `sub-${name}`));
  const sess = await d.backend.tx({ write: true }, (tx) => newSession(d.app, tx, id, { totpOk: true, mfaOk: false, client: 'test' }));
  return { id, cookie: sess.value, csrf: sess.csrf };
}

test('R4-3: TOTP enrolment and confirmation ask for the password (with the limits of reauth); without a password a sign-in younger than 10 minutes', async () => {
  let clock = Date.parse('2026-12-11T10:00:00Z');
  const d = await deploy({ now: () => clock, settings: { 'session-idle': 7200 } });
  try {
    await cast(d);
    const s = await d.login('dom', 'dom password 12345');
    const as = d.as(s);
    const noPw = await as('POST', '/auth/totp', { body: { action: 'enroll' } });
    assert.deepEqual([noPw.status, type(noPw), noPw.body.errors?.[0]?.pointer], [400, 'bad-request', '/password']);
    assert.equal(type(await as('POST', '/auth/totp', { body: { action: 'enroll', password: 'wrong password 123' } })), 'wrong-password');
    const e = await as('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
    assert.equal(e.status, 200, e.text);
    const code = hotp(base32Decode(e.body.secret), totpStep(clock / 1000));
    const noPw2 = await as('POST', '/auth/totp', { body: { action: 'confirm', code } });
    assert.deepEqual([noPw2.status, type(noPw2)], [400, 'bad-request']);
    assert.equal(type(await as('POST', '/auth/totp', { body: { action: 'confirm', code, password: 'wrong password 123' } })), 'wrong-password');
    assert.equal((await as('POST', '/auth/totp', { body: { action: 'confirm', code, password: 'dom password 12345' } })).status, 200);
    // the password check is a reauth(): a wrong password counts towards the lock of the account from this network
    const s2 = await d.login('sub', 'sub password 12345');
    for (let i = 0; i < 10; i++) await d.as(s2)('POST', '/auth/totp', { body: { action: 'enroll', password: 'nope nope nope 1' } });
    assert.equal(type(await d.as(s2)('POST', '/auth/totp', { body: { action: 'enroll', password: 'sub password 12345' } })), 'wrong-password');
    assert.equal((await d.login('sub', 'sub password 12345')).status, 401);

    // no password: the session must be younger than 10 minutes
    const o = await oidcSession(d, 'oidcuser');
    const oas = (m, p, o2) => d.request(m, p, { cookie: o.cookie, csrf: o.csrf, origin: ORIGIN, ...o2 });
    const me = await oas('GET', '/auth/me');
    assert.equal(me.body.session.reauth, 'sign-in');
    assert.equal(me.body.session.reauth_until, new Date(clock + 600000).toISOString());
    assert.equal((await d.as(s2)('GET', '/auth/me')).body.session.reauth, 'password');
    assert.equal(type(await oas('POST', '/auth/totp', { body: { action: 'enroll', password: 'something 12345' } })), 'bad-request');
    clock += 9 * 60000;
    assert.equal((await oas('POST', '/auth/totp', { body: { action: 'enroll' } })).status, 200);
    clock += 2 * 60000;
    const late = await oas('POST', '/auth/totp', { body: { action: 'enroll' } });
    assert.deepEqual([late.status, type(late)], [403, 'reauth-required']);
    const late2 = await oas('POST', '/auth/totp', { body: { action: 'confirm', code: '123456' } });
    assert.deepEqual([late2.status, type(late2)], [403, 'reauth-required']);
    // a session from the future (the clock stepped back) is no recent sign-in
    // (one second back: a longer step would also empty the rate buckets of ratelimit.js, which is not what this checks)
    const f = await oidcSession(d, 'oidcuser2');
    clock -= 1000;
    const fut = await d.request('POST', '/auth/totp', { cookie: f.cookie, csrf: f.csrf, origin: ORIGIN, body: { action: 'enroll' } });
    assert.equal(type(fut), 'reauth-required');
  } finally {
    await d.close();
  }
});

test('R4-3: a stolen session before the TOTP step cannot enrol and lock the owner out', async () => {
  const d = await deploy({ settings: { 'require-totp': 'global' } });
  try {
    await cast(d);
    const thief = await d.login('root', ROOT_PW);          // (the cookie is all the thief has: not the password)
    assert.equal(thief.body.totp.enrollment_required, true);
    const r = await d.as(thief)('POST', '/auth/totp', { body: { action: 'enroll' } });
    assert.equal(type(r), 'bad-request');
    assert.equal((await d.backend.tx({}, (tx) => S.getCredentials(tx, 1))).totp_secret, null);
    const owner = await d.login('root', ROOT_PW);
    assert.equal(owner.status, 200);
  } finally {
    await d.close();
  }
});

test('R4-4: a token is made with the password (or a recent sign-in); not for a disabled user; the lifetime stays at most 365 days', async () => {
  let clock = Date.parse('2026-12-11T10:00:00Z');
  const d = await deploy({ now: () => clock, settings: { 'session-idle': 7200 } });
  try {
    const c = await cast(d);
    const s = await d.login('root', ROOT_PW);
    const as = d.as(s);
    const n0 = await as('POST', '/tokens', { body: { name: 'a' } });
    assert.deepEqual([n0.status, type(n0), n0.body.errors?.[0]?.pointer], [400, 'bad-request', '/password']);
    assert.equal(type(await as('POST', '/tokens', { body: { name: 'a', password: 'wrong password 123' } })), 'wrong-password');
    assert.equal(type(await as('POST', '/tokens', { body: { name: 'a', password: ROOT_PW, days: 366 } })), 'bad-request');
    assert.equal((await as('POST', '/tokens', { body: { name: 'a', password: ROOT_PW, days: 365 } })).status, 201);
    // for another user: refused when that user is disabled
    const off = await d.makeUser('svc', null, { disabled: true });
    const r = await as('POST', '/tokens', { body: { name: 'svc', principal: off, password: ROOT_PW } });
    assert.deepEqual([r.status, type(r)], [409, 'disabled']);
    assert.equal((await d.backend.tx({}, (tx) => S.listTokens(tx, { principalId: off, limit: 10 }))).length, 0);
    assert.equal((await as('POST', '/tokens', { body: { name: 'dom', principal: c.dom, password: ROOT_PW } })).status, 201);
    // no password: a sign-in younger than 10 minutes
    const o = await oidcSession(d, 'oidcuser');
    const oas = (m, p, o2) => d.request(m, p, { cookie: o.cookie, csrf: o.csrf, origin: ORIGIN, ...o2 });
    assert.equal((await oas('POST', '/tokens', { body: { name: 'o' } })).status, 201);
    clock += 10 * 60000;
    const late = await oas('POST', '/tokens', { body: { name: 'o2' } });
    assert.deepEqual([late.status, type(late)], [403, 'reauth-required']);
    assert.match(late.body.detail, /sign in again/);
  } finally {
    await d.close();
  }
});

test('R4-4: a password change revokes the user\'s tokens unless tokens is false', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const s = await d.login('dom', 'dom password 12345');
    const t1 = (await d.as(s)('POST', '/tokens', { body: { name: 't1', password: 'dom password 12345' } })).body.token;
    assert.equal((await d.request('GET', '/auth/me', { token: t1 })).status, 200);
    const ch = await d.as(s)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'second password 678' } });
    assert.equal(ch.status, 200);
    assert.equal((await d.request('GET', '/auth/me', { token: t1 })).status, 401);
    const s2 = await d.login('dom', 'second password 678');
    const t2 = (await d.as(s2)('POST', '/tokens', { body: { name: 't2', password: 'second password 678' } })).body.token;
    assert.equal((await d.as(s2)('POST', '/auth/password', { body: { current: 'second password 678', new: 'third password abcde', tokens: false } })).status, 200);
    assert.equal((await d.request('GET', '/auth/me', { token: t2 })).status, 200);
  } finally {
    await d.close();
  }
});

test('R4-10: a principal made a global master loses its tokens (direct grant, a group granted, added to a global group, a global group enabled again); audited', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const s = await d.login('root', ROOT_PW);
    const as = d.as(s);
    const { token: rootTok } = await rootToken(d);
    const tokenOf = async (name, pw) => {
      const u = await d.login(name, pw);
      const t = await d.as(u)('POST', '/tokens', { body: { name: 'mine', password: pw } });
      assert.equal(t.status, 201, t.text);
      return t.body.token;
    };
    const alive = async (t) => (await d.request('GET', '/auth/me', { token: t })).status === 200;
    // a direct grant
    const domTok = await tokenOf('dom', 'dom password 12345');
    const subTok = await tokenOf('sub', 'sub password 12345');
    assert.equal((await as('POST', '/grants', { body: { principal: c.dom, role: 'global_master', policy: c.all } })).status, 201);
    assert.deepEqual([await alive(domTok), await alive(subTok), await alive(rootTok)], [false, true, true]);
    assert.ok(d.log.lines.some((l) => /root granted global_master to principal \d+: global master now, their API tokens revoked: dom/.test(l)), d.log.lines.join('\n'));
    const audit = await d.backend.tx({}, (tx) => tx.all("SELECT op, after FROM auth.karidns_auth_audit WHERE table_name = 'api_tokens' AND op = 'U'"));
    assert.ok(audit.some((r) => JSON.parse(r.after).revoked_at !== null && JSON.parse(r.after).principal_id === c.dom), JSON.stringify(audit));
    // a grant to a group the user is in (through another group)
    const u1 = await d.makeUser('u1', 'u1 password 12345');
    const outer = await d.makeUser('outer', null, { kind: 'group' });
    const mid = await d.makeUser('mid', null, { kind: 'group' });
    assert.equal((await as('POST', `/principals/${outer}/members`, { body: { member: mid } })).status, 201);
    assert.equal((await as('POST', `/principals/${mid}/members`, { body: { member: u1 } })).status, 201);
    const u1Tok = await tokenOf('u1', 'u1 password 12345');
    assert.equal((await as('POST', '/grants', { body: { principal: outer, role: 'global_master', policy: c.all } })).status, 201);
    assert.equal(await alive(u1Tok), false);
    // added to a global group
    const u2 = await d.makeUser('u2', 'u2 password 12345');
    const u2Tok = await tokenOf('u2', 'u2 password 12345');
    assert.equal((await as('POST', `/principals/${mid}/members`, { body: { member: u2 } })).status, 201);
    assert.equal(await alive(u2Tok), false);
    // a disabled global group enabled again
    const u3 = await d.makeUser('u3', 'u3 password 12345');
    const sleeping = await d.makeUser('sleeping', null, { kind: 'group', disabled: true, grants: [{ role: 'global_master', policyId: c.all }] });
    assert.equal((await as('POST', `/principals/${sleeping}/members`, { body: { member: u3 } })).status, 201);
    const u3Tok = await tokenOf('u3', 'u3 password 12345');
    assert.equal(await alive(u3Tok), true);
    assert.equal((await as('PATCH', `/principals/${sleeping}`, { body: { disabled: false } })).status, 200);
    assert.equal(await alive(u3Tok), false);
    // a member that is a global master already keeps its tokens; a grant that is no global_master revokes nothing
    const rootTok2 = await tokenOf('root', ROOT_PW);
    assert.equal((await as('POST', `/principals/${mid}/members`, { body: { member: c.root } })).status, 201);
    assert.equal(await alive(rootTok2), true);
    const u4 = await d.makeUser('u4', 'u4 password 12345');
    const u4Tok = await tokenOf('u4', 'u4 password 12345');
    assert.equal((await as('POST', '/grants', { body: { principal: u4, role: 'domain_master', dataset: 'main', zone: 'other.test', policy: c.web } })).status, 201);
    assert.equal(await alive(u4Tok), true);
  } finally {
    await d.close();
  }
});

// R4-6: `change` runs in a transaction of its own just before the next write transaction of the request (the commit of the action), i.e. after the request
// authenticated the action (SQLite3 runs one transaction at a time, so this is where a concurrent change would land).  -> a function that disarms it.
function before(d, change) {
  const orig = d.backend.tx.bind(d.backend);
  let armed = true;
  d.backend.tx = async (opts, fn) => {
    if (armed && opts.write) {
      armed = false;
      await orig({ write: true }, change);
    }
    return orig(opts, fn);
  };
  return () => { d.backend.tx = orig; };
}

test('R4-6: a login whose password is reset, or whose user is disabled, before its session is written gets no session', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const other = await hashPassword('reset by the admin 1', { ln: 10 });
    let undo = before(d, (tx) => S.setPassword(tx, c.dom, other, Date.now()));
    const r = await d.login('dom', 'dom password 12345');
    undo();
    assert.deepEqual([r.status, type({ body: r.body }), r.cookie], [401, 'invalid-credentials', undefined]);
    assert.equal((await d.backend.tx({}, (tx) => tx.all('SELECT 1 FROM auth.sessions WHERE principal_id = $1', [c.dom]))).length, 0);
    undo = before(d, (tx) => S.updatePrincipal(tx, c.sub, { disabled: true }));
    const r2 = await d.login('sub', 'sub password 12345');
    undo();
    assert.equal(r2.status, 401);
    assert.equal((await d.backend.tx({}, (tx) => tx.all('SELECT 1 FROM auth.sessions WHERE principal_id = $1', [c.sub]))).length, 0);
  } finally {
    await d.close();
  }
});

test('R4-6: a password change does not overwrite a reset made after its password check; its session must still exist', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const s = await d.login('dom', 'dom password 12345');
    const other = await hashPassword('reset by the admin 1', { ln: 10 });
    const undo = before(d, async (tx) => { await S.setPassword(tx, c.dom, other, Date.now() + 1); await S.deleteSessionsOf(tx, c.dom); });
    const r = await d.as(s)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'the thief password 1' } });
    undo();
    assert.deepEqual([r.status, type(r)], [403, 'wrong-password']);
    assert.equal((await d.login('dom', 'the thief password 1')).status, 401);
    assert.equal((await d.login('dom', 'reset by the admin 1')).status, 200);
  } finally {
    await d.close();
  }
});

test('R4-6: a token authenticated just before a reset, a disable or the end of its session is not made', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const other = await hashPassword('reset by the admin 1', { ln: 10 });
    const tokens = () => d.backend.tx({}, (tx) => tx.all('SELECT id FROM auth.api_tokens'));
    const cases = [
      ['a reset', (tx) => S.setPassword(tx, c.dom, other, Date.now() + 1), 'wrong-password'],
      ['a disable', (tx) => S.updatePrincipal(tx, c.dom, { disabled: true }), 'wrong-password'],
      ['the end of the session', (tx) => S.deleteSessionsOf(tx, c.dom), 'wrong-password'],
    ];
    for (const [what, change, want] of cases) {
      await d.backend.tx({ write: true }, (tx) => S.updatePrincipal(tx, c.dom, { disabled: false }));
      const pw = (await d.login('dom', 'dom password 12345')).status === 200 ? 'dom password 12345' : 'reset by the admin 1';
      const s = await d.login('dom', pw);
      const undo = before(d, change);
      const r = await d.as(s)('POST', '/tokens', { body: { name: 'late', password: pw } });
      undo();
      assert.deepEqual([r.status, type(r)], [403, want], what);
      assert.equal((await tokens()).length, 0, what);
    }
    // a user without a password: its session ends meanwhile -> 401, no token
    const o = await oidcSession(d, 'oidcuser');
    const undo = before(d, (tx) => S.deleteSessionsOf(tx, o.id));
    const r = await d.request('POST', '/tokens', { cookie: o.cookie, csrf: o.csrf, origin: ORIGIN, body: { name: 'late' } });
    undo();
    assert.deepEqual([r.status, type(r)], [401, 'unauthenticated']);
    assert.equal((await tokens()).length, 0);
  } finally {
    await d.close();
  }
});

test('R4-6: a TOTP enrolment or confirmation whose session was ended (reset-totp, a new password) between its check and its commit writes nothing', async () => {
  const d = await deploy({ settings: { 'require-totp': 'global' } });
  try {
    const c = await cast(d);
    const s = await d.login('root', ROOT_PW);
    let undo = before(d, (tx) => S.deleteSessionsOf(tx, c.root));
    const r = await d.as(s)('POST', '/auth/totp', { body: { action: 'enroll', password: ROOT_PW } });
    undo();
    assert.deepEqual([r.status, type(r)], [403, 'wrong-password']);
    assert.equal((await d.backend.tx({}, (tx) => S.getCredentials(tx, c.root))).totp_secret, null);
    const s2 = await d.login('root', ROOT_PW);
    const e = await d.as(s2)('POST', '/auth/totp', { body: { action: 'enroll', password: ROOT_PW } });
    const code = hotp(base32Decode(e.body.secret), totpStep(Date.now() / 1000));
    undo = before(d, (tx) => S.deleteSessionsOf(tx, c.root));
    const r2 = await d.as(s2)('POST', '/auth/totp', { body: { action: 'confirm', code, password: ROOT_PW } });
    undo();
    assert.equal(r2.status, 403);
    assert.equal((await d.backend.tx({}, (tx) => S.getCredentials(tx, c.root))).totp_enabled, false);
    // another enrolment in between: the code of the old secret confirms nothing
    const s3 = await d.login('root', ROOT_PW);
    const e3 = await d.as(s3)('POST', '/auth/totp', { body: { action: 'enroll', password: ROOT_PW } });
    const code3 = hotp(base32Decode(e3.body.secret), totpStep(Date.now() / 1000));
    undo = before(d, (tx) => S.setTotp(tx, c.root, 'another pending secret', false));
    const r3 = await d.as(s3)('POST', '/auth/totp', { body: { action: 'confirm', code: code3, password: ROOT_PW } });
    undo();
    assert.equal(r3.status, 403);
    assert.equal((await d.backend.tx({}, (tx) => S.getCredentials(tx, c.root))).totp_enabled, false);
  } finally {
    await d.close();
  }
});

test('R4-6: the TOTP step of a sign-in (verify) writes no session after a reset of the password made between the code check and the commit', async () => {
  let clock = Date.parse('2026-12-11T10:00:00Z');
  const d = await deploy({ now: () => clock });
  try {
    const c = await cast(d);
    const s = await d.login('dom', 'dom password 12345');
    const e = await d.as(s)('POST', '/auth/totp', { body: { action: 'enroll', password: 'dom password 12345' } });
    assert.equal((await d.as(s)('POST', '/auth/totp', { body: { action: 'confirm', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)), password: 'dom password 12345' } })).status, 200);
    // a session before its TOTP step, as a sign-in with a provider makes it
    const half = await d.backend.tx({ write: true }, (tx) => newSession(d.app, tx, c.dom, { totpOk: false, client: 'test' }));
    clock += 31000;
    const other = await hashPassword('reset by the admin 1', { ln: 10 });
    const undo = before(d, async (tx) => { await S.setPassword(tx, c.dom, other, clock); await S.deleteSessionsOf(tx, c.dom); });
    const r = await d.request('POST', '/auth/totp', { cookie: half.value, csrf: half.csrf, origin: ORIGIN, body: { action: 'verify', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)) } });
    undo();
    assert.deepEqual([r.status, type(r), r.headers.get('set-cookie')], [403, 'wrong-code', null]);
    assert.equal((await d.backend.tx({}, (tx) => tx.all('SELECT 1 FROM auth.sessions WHERE principal_id = $1', [c.dom]))).length, 0);
  } finally {
    await d.close();
  }
});

test('R4-6: a login or a sign-in with a provider writes no session when TOTP was turned on between the first read and the commit', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const turnOn = (id) => async (tx) => { await S.setTotp(tx, id, 'a secret confirmed meanwhile', true); await S.deleteSessionsOf(tx, id); };
    const undo = before(d, turnOn(c.dom));
    const r = await d.login('dom', 'dom password 12345');
    undo();
    assert.deepEqual([r.status, type({ body: r.body }), r.cookie], [401, 'invalid-credentials', undefined]);
    assert.equal((await d.backend.tx({}, (tx) => tx.all('SELECT 1 FROM auth.sessions WHERE principal_id = $1', [c.dom]))).length, 0);
    // N4: a pending enrolment of the user's own (a new secret, TOTP still off) in between is no reason to refuse
    const undo2 = before(d, (tx) => S.setTotp(tx, c.sub, 'a pending secret', false));
    const r2 = await d.login('sub', 'sub password 12345');
    undo2();
    assert.equal(r2.status, 200, JSON.stringify(r2.body));
  } finally {
    await d.close();
  }
});

// R4-3, R4-4 (L2 of the review of the fix): a session that replaces another keeps the time of the sign-in, so that the 10 minutes of an account without a password are
// not made new by a TOTP confirmation, the TOTP step or a password change
const cookieOf = (r) => /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1];
test('R4-3, R4-4: replacing a session (TOTP confirmation, the TOTP step, a password change) keeps the time of the sign-in', async () => {
  let clock = Date.parse('2026-12-11T10:00:00Z');
  const d = await deploy({ now: () => clock, settings: { 'session-idle': 7200 } });
  try {
    await cast(d);
    const t0 = clock;
    const o = await oidcSession(d, 'oidcuser');
    const req = (s) => (m, p, o2) => d.request(m, p, { cookie: s.cookie, csrf: s.csrf, origin: ORIGIN, ...o2 });
    clock += 8 * 60000;
    const e = await req(o)('POST', '/auth/totp', { body: { action: 'enroll' } });
    assert.equal(e.status, 200, e.text);
    const conf = await req(o)('POST', '/auth/totp', { body: { action: 'confirm', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)) } });
    assert.equal(conf.status, 200, conf.text);
    const s1 = { cookie: cookieOf(conf), csrf: conf.body.csrf };
    const me = await req(s1)('GET', '/auth/me');
    assert.deepEqual([me.body.session.signed_in_at, me.body.session.reauth_until], [new Date(t0).toISOString(), new Date(t0 + 600000).toISOString()]);
    clock += 3 * 60000;                                   // 11 minutes after the sign-in, 3 after the confirmation
    const tok = await req(s1)('POST', '/tokens', { body: { name: 'late' } });
    assert.deepEqual([tok.status, type(tok)], [403, 'reauth-required']);
    // the TOTP step of a new sign-in: 5 minutes later the replacement is still the sign-in's age
    const t1 = clock;
    const half = await d.backend.tx({ write: true }, (tx) => newSession(d.app, tx, o.id, { totpOk: false, client: 'test' }));
    clock += 5 * 60000;
    const v = await d.request('POST', '/auth/totp', { cookie: half.value, csrf: half.csrf, origin: ORIGIN, body: { action: 'verify', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)) } });
    assert.equal(v.status, 200, v.text);
    const s2 = { cookie: cookieOf(v), csrf: v.body.csrf };
    assert.equal((await req(s2)('GET', '/auth/me')).body.session.signed_in_at, new Date(t1).toISOString());
    clock += 6 * 60000;
    assert.equal(type(await req(s2)('POST', '/tokens', { body: { name: 'late' } })), 'reauth-required');
    // a password change: the new session has the sign-in time of the old one
    const t2 = clock;
    const s = await d.login('dom', 'dom password 12345');
    clock += 60000;
    const pw = await d.as(s)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'another secret 4567' } });
    assert.equal(pw.status, 200, pw.text);
    assert.equal((await req({ cookie: cookieOf(pw), csrf: pw.body.csrf })('GET', '/auth/me')).body.session.signed_in_at, new Date(t2).toISOString());
  } finally {
    await d.close();
  }
});

// H1 of the review of the fix: a replacement session keeps the time of the sign-in (created_at) but is seen now (last_seen): a person who has worked longer than the
// idle time and then changes the password, confirms TOTP or does the TOTP step is not signed out by the next request
test('R4-3, R4-4: a replacement session made after more than the idle time of work is not idle', async () => {
  let clock = Date.parse('2026-12-11T10:00:00Z');
  const d = await deploy({ now: () => clock });
  try {
    const c = await cast(d);
    const idle = d.app.settings['session-idle'] * 1000;
    const req = (s) => (m, p, o2) => d.request(m, p, { cookie: s.cookie, csrf: s.csrf, origin: ORIGIN, ...o2 });
    const work = async (s) => { for (let t = 0; t < idle + 60000; t += idle / 3) { clock += idle / 3; assert.equal((await req(s)('GET', '/auth/me')).status, 200); } };
    // a password change
    let s = await d.login('dom', 'dom password 12345');
    s = { cookie: s.cookie, csrf: s.csrf };
    await work(s);
    const pw = await req(s)('POST', '/auth/password', { body: { current: 'dom password 12345', new: 'another secret 4567' } });
    assert.equal(pw.status, 200, pw.text);
    s = { cookie: cookieOf(pw), csrf: pw.body.csrf };
    clock += 60000;
    assert.equal((await req(s)('GET', '/auth/me')).status, 200, 'the session after the password change is alive');
    // a TOTP confirmation
    await work(s);
    const e = await req(s)('POST', '/auth/totp', { body: { action: 'enroll', password: 'another secret 4567' } });
    const conf = await req(s)('POST', '/auth/totp', { body: { action: 'confirm', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)), password: 'another secret 4567' } });
    assert.equal(conf.status, 200, conf.text);
    s = { cookie: cookieOf(conf), csrf: conf.body.csrf };
    clock += 60000;
    assert.equal((await req(s)('GET', '/auth/me')).status, 200, 'the session after the confirmation is alive');
    // the TOTP step of a session that waited (seen meanwhile) longer than the idle time since its sign-in
    const half = await d.backend.tx({ write: true }, (tx) => newSession(d.app, tx, c.dom, { totpOk: false, client: 'test' }));
    await work({ cookie: half.value, csrf: half.csrf });
    const v = await d.request('POST', '/auth/totp', { cookie: half.value, csrf: half.csrf, origin: ORIGIN, body: { action: 'verify', code: hotp(base32Decode(e.body.secret), totpStep(clock / 1000)) } });
    assert.equal(v.status, 200, v.text);
    clock += 60000;
    assert.equal((await req({ cookie: cookieOf(v), csrf: v.body.csrf })('GET', '/auth/me')).status, 200, 'the session after the TOTP step is alive');
  } finally {
    await d.close();
  }
});

// L1 of the review of the fix: a promotion takes the locks of the credential state of everyone it could promote before it changes anything (the memberships lock of
// a trigger, the row of a principal), as a disable or a password set takes that lock first: on PostgreSQL the other order is a deadlock.  The locks are no-ops on
// SQLite3; what is checked here is the order of the statements: the closure of the principal is read (to lock it) before the membership or the principal is written.
test('R4-10: a promotion reads the closure to lock it before it writes the membership, the grant or the principal', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const s = await d.login('root', ROOT_PW);
    const as = d.as(s);
    const g = (await as('POST', '/principals', { body: { kind: 'group', name: 'masters2' } })).body.principal.id;
    assert.equal((await as('POST', '/grants', { body: { principal: g, role: 'global_master', policy: c.all } })).status, 201);
    const orig = d.backend.tx.bind(d.backend);
    const log = [];
    d.backend.tx = (opts, fn) => orig(opts, (tx) => fn(new Proxy(tx, {
      get(t, k) {
        if (k === 'all' || k === 'get' || k === 'run') return (sql, ...a) => { log.push(sql.replace(/\s+/g, ' ')); return t[k](sql, ...a); };
        const v = t[k];
        return typeof v === 'function' ? v.bind(t) : v;
      },
    })));
    const order = (write) => {
      const closure = log.findIndex((q) => /FROM \S*principal_closure c WHERE c\.group_id = \$1$/.test(q));
      const w = log.findIndex((q) => write.test(q));
      return [closure >= 0, w > closure];
    };
    try {
      assert.equal((await as('POST', `/principals/${g}/members`, { body: { member: c.dom } })).status, 201);
      assert.deepEqual(order(/INSERT INTO \S*memberships/), [true, true], log.join('\n'));
      log.length = 0;
      assert.equal((await as('PATCH', `/principals/${g}`, { body: { disabled: true } })).status, 200);
      log.length = 0;
      assert.equal((await as('PATCH', `/principals/${g}`, { body: { disabled: false } })).status, 200);
      assert.deepEqual(order(/UPDATE \S*principals/), [true, true], log.join('\n'));
      log.length = 0;
      assert.equal((await as('POST', '/grants', { body: { principal: c.sub, role: 'global_master', policy: c.all } })).status, 201);
      assert.deepEqual(order(/INSERT INTO \S*grants/), [true, true], log.join('\n'));
    } finally {
      d.backend.tx = orig;
    }
  } finally {
    await d.close();
  }
});

test('R4-6 on PostgreSQL: the actions take the advisory lock of the credential state first, in the order of the ids, in one statement; SQLite3 takes none', async () => {
  const log = [];
  const tx = { dialect: 'pg', all: async (sql, params) => { log.push([sql, params]); return []; } };
  await S.lockCredentials(tx, [7, 3, 7, 2147483650, 2]);
  assert.deepEqual(log.map((l) => l[1]), [[S.CREDENTIAL_LOCK, [2, 3, 7]]]);
  assert.match(log[0][0], /^SELECT pg_advisory_xact_lock\(\$1::integer, k\) FROM unnest\(\$2::integer\[\]\) AS u\(k\) ORDER BY k$/);
  await S.lockCredentials(tx, []);
  assert.equal(log.length, 1, 'no statement for no ids');
  const sq = { dialect: 'sqlite', all: async () => { throw new Error('no statement on SQLite3'); } };
  await S.lockCredentials(sq, [1]);
});

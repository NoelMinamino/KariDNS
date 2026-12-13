// The findings of the reviews of 2026-12-13 in the WebAdmin: what an administrator's repair of an account ends, what a session may do after TOTP was switched off, the
// bounds of one page, one export at a time, the limit of the code at the sign-in, the precondition of the SOA, and what a subdomain master is told of the zone.

import test from 'node:test';
import assert from 'node:assert/strict';
import { deploy, cast, ORIGIN } from './helpers.js';
import { newSession } from '../lib/session.js';
import { hotp, totpStep, base32Decode } from '../lib/crypto.js';
import { tokenHash, tokenText, randomToken } from '../lib/crypto.js';
import * as S from '../lib/store.js';

const type = (r) => r.body?.type?.replace('urn:karidns:api:', '');
const ROOT_PW = 'correct horse battery';
const DOM_PW = 'dom password 12345';
const ISS = 'https://idp.example.test';

// a token of a principal, made straight in the database; -> its text
async function tokenOf(d, principalId, name = 't') {
  const secret = randomToken(32);
  const now = d.app.now();
  const id = await d.backend.tx({ write: true }, (tx) => S.createToken(tx, { principalId, name, secretHash: tokenHash(secret), readOnly: false, createdMs: now, expiresMs: now + 86400000 }));
  return tokenText(id, secret);
}
const works = async (d, token) => (await d.request('GET', '/auth/me', { token })).status;

// TOTP switched on for the session of a user with a password; -> { secret, s: the new session, code(step) }
async function enrol(d, s, password) {
  const e = await d.as(s)('POST', '/auth/totp', { body: { action: 'enroll', password } });
  assert.equal(e.status, 200, e.text);
  const secret = base32Decode(e.body.secret);
  const code = (off = 0) => hotp(secret, totpStep(d.app.now() / 1000) + off);
  const c = await d.as(s)('POST', '/auth/totp', { body: { action: 'confirm', code: code(), password } });
  assert.equal(c.status, 200, c.text);
  return { secret, code, s: { cookie: /karidns_session=([^;]+)/.exec(c.headers.get('set-cookie'))[1], csrf: c.body.csrf } };
}

// ---------------------------------------------------------------------------------------------------------------------------------- R4-11
test('R4-11: a changed and a removed identity link and reset-totp revoke the API tokens of the user; a first link, the same link and the user\'s own confirmation do not', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    d.app.oidc.byIssuer = (i) => (i === ISS ? { name: 'corp', label: 'Corp' } : undefined);
    const root = d.as(await d.login('root', ROOT_PW));
    const link = (subject) => root('PUT', `/principals/${c.dom}/oidc`, { body: { issuer: ISS, subject } });
    const other = await tokenOf(d, c.sub);

    const t1 = await tokenOf(d, c.dom);
    assert.equal((await link('a')).status, 200);
    assert.equal(await works(d, t1), 200, 'the first link takes nothing away');
    assert.equal((await link('a')).status, 200);
    assert.equal(await works(d, t1), 200, 'the same link again is no change');
    assert.equal((await link('b')).status, 200);
    assert.equal(await works(d, t1), 401, 'another identity');

    const t2 = await tokenOf(d, c.dom);
    assert.equal((await root('DELETE', `/principals/${c.dom}/oidc`)).status, 204);
    assert.equal(await works(d, t2), 401, 'the link removed');

    const t3 = await tokenOf(d, c.dom);
    await enrol(d, await d.login('dom', DOM_PW), DOM_PW);
    assert.equal(await works(d, t3), 200, 'the user\'s own confirmation of TOTP keeps the tokens');
    assert.equal((await root('POST', `/principals/${c.dom}/credentials`, { body: { action: 'unlock' } })).status, 200);
    assert.equal(await works(d, t3), 200, 'an unlock keeps them');
    assert.equal((await root('POST', `/principals/${c.dom}/credentials`, { body: { action: 'reset-totp' } })).status, 200);
    assert.equal(await works(d, t3), 401, 'reset-totp');
    assert.equal(await works(d, other), 200, 'the tokens of other users stay');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- R4-13
test('R4-13: switching TOTP off takes the second-factor mark from the session that stays: a user made a global master afterwards has to enrol again', async () => {
  const d = await deploy({ settings: { 'require-totp': 'global' } });
  try {
    const c = await cast(d);
    const t = await enrol(d, await d.login('dom', DOM_PW), DOM_PW);
    const grant = () => d.backend.tx({ write: true }, (tx) => S.createGrant(tx, { principalId: c.dom, role: 'global_master', schema: null, zone: null, suffix: null, policyId: c.all, grantedBy: null }));
    const off = await d.as(t.s)('POST', '/auth/totp', { body: { action: 'disable', password: DOM_PW, code: t.code(1) } });
    assert.equal(off.status, 200, off.text);
    assert.equal((await d.as(t.s)('GET', '/no-such-route')).status, 404, 'the session stays');
    assert.equal((await d.as(t.s)('GET', '/datasets')).status, 200, 'and owes nothing while TOTP is not required');
    await grant();
    const r = await d.as(t.s)('GET', '/datasets');
    assert.deepEqual([r.status, type(r)], [403, 'totp-required']);
    const me = await d.as(t.s)('GET', '/auth/me');
    assert.equal(me.body.session.totp_step, 'enrol');
  } finally {
    await d.close();
  }
});

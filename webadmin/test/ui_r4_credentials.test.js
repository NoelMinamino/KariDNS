// The screens of the credential rules of the review of 2026-12-11 (R4-2, R4-3, R4-4) on the fake DOM: TOTP set-up and a new API token ask for the password (or,
// without one, a recent sign-in and "sign in again"), the box that revokes the tokens on a password change is ticked, one's own page has no password form, and the
// refusal of a token on a session-only route has a message of its own.

import test from 'node:test';
import assert from 'node:assert/strict';
import { bootApp, reply, problem } from './ui_boot.js';
import en from '../ui/i18n/en.js';

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const ENROLL = { api: 1, secret: SECRET, uri: `otpauth://totp/KariDNS:alice?secret=${SECRET}&issuer=KariDNS`, message: 'x' };
const CREDS = (over = {}) => ({ password: true, totp_enabled: false, failed_logins: 0, locked: false, locked_networks: [], oidc: null, ...over });
const account = (over = {}) => ({
  'GET /principals/7': () => reply(200, { principal: { id: 7, kind: 'user', name: 'alice', display_name: 'Alice A.', email: null, disabled: false }, groups: [], credentials: CREDS() }),
  'GET /tokens': () => reply(200, { tokens: [], next_cursor: null }),
  'GET /auth/providers': () => reply(200, { providers: [] }),
  ...over,
});
const errorOf = (input) => input.parentNode.querySelector('p.error')?.textContent;

test('R4-3: TOTP set-up asks for the password first; enroll and confirm carry it; a wrong one is said at the field; it is not kept after the screen', async () => {
  const bodies = [];
  const ui = await bootApp({
    me: { session: { reauth: 'password', signed_in_at: '2026-12-11T10:00:00Z' } }, hash: '#/account/totp',
    routes: account({
      'POST /auth/totp': (b) => {
        bodies.push(b);
        if (b.password !== 'the password') return problem(403, 'wrong-password');
        return b.action === 'enroll' ? reply(200, ENROLL) : reply(200, { api: 1, csrf: 'csrf-2', expires_at: 'x', totp: { enabled: true, enrollment_required: false } });
      },
    }),
  });
  assert.equal(ui.q('h1').textContent, 'Set up two-step verification');
  assert.equal(ui.q('svg'), null, 'no key before the password');
  assert.match(ui.text(), /Enter your password to set up two-step verification/);
  await ui.submit(ui.q('form'));
  assert.equal(errorOf(ui.input('password')), en['account.pw-need-current']);
  assert.equal(ui.count('POST', '/auth/totp'), 0);
  ui.type(ui.input('password'), 'wrong');
  await ui.submit(ui.q('form'));
  assert.equal(errorOf(ui.input('password')), en['api.wrong-password']);
  assert.equal(ui.input('password').value, '', 'the field is emptied');
  ui.type(ui.input('password'), 'the password');
  await ui.submit(ui.q('form'));
  assert.ok(ui.q('svg'), 'the QR code after the password');
  assert.equal(ui.input('password'), undefined);
  ui.type(ui.input('code'), '123456');
  await ui.submit(ui.qa('form')[0]);
  assert.deepEqual(bodies, [{ action: 'enroll', password: 'wrong' }, { action: 'enroll', password: 'the password' }, { action: 'confirm', code: '123456', password: 'the password' }]);
  assert.match(ui.text(), /Two-step verification is on/);
  // a confirmation refused for the password (it was changed meanwhile) starts again from the first step
  const again = await bootApp({
    me: { session: { reauth: 'password' } }, hash: '#/account/totp',
    routes: account({ 'POST /auth/totp': (b) => (b.action === 'enroll' ? reply(200, ENROLL) : problem(403, 'wrong-password')) }),
  });
  again.type(again.input('password'), 'the password');
  await again.submit(again.q('form'));
  again.type(again.input('code'), '123456');
  await again.submit(again.qa('form')[0]);
  assert.equal(again.q('svg'), null, 'the key is gone');
  assert.match(again.text(), new RegExp(en['api.wrong-password']));
  await again.click(again.button(/^Try again$/));
  assert.ok(again.input('password'), 'the password is asked again');
  // leaving the screen after the key was shown: coming back asks for the password again (nothing was kept)
  const left = await bootApp({ me: { session: { reauth: 'password' } }, hash: '#/account/totp', routes: account({ 'POST /auth/totp': () => reply(200, ENROLL) }) });
  left.type(left.input('password'), 'the password');
  await left.submit(left.q('form'));
  assert.ok(left.q('svg'));
  await left.go('#/account');
  await left.go('#/account/totp');
  assert.ok(left.input('password'));
  assert.equal(left.q('svg'), null);
});

test('R4-3: an account without a password enrols at once; a sign-in that is too old gets "sign in again", which signs out', async () => {
  const ok = await bootApp({ me: { session: { reauth: 'sign-in', reauth_until: '2026-12-11T10:10:00Z' } }, hash: '#/account/totp', routes: account({ 'POST /auth/totp': () => reply(200, ENROLL) }) });
  assert.ok(ok.q('svg'));
  assert.deepEqual(ok.last('POST', '/auth/totp').body, { action: 'enroll' });
  const late = await bootApp({ me: { session: { reauth: 'sign-in' } }, hash: '#/account/totp', routes: account({ 'POST /auth/totp': () => problem(403, 'reauth-required') }) });
  assert.match(late.text(), new RegExp(en['api.reauth-required'].replace(/[.:]/g, '.')));
  assert.equal(late.button(/^Try again$/), null, 'no "try again": it would fail the same way');
  await late.click(late.button(/^Sign in again$/));
  assert.equal(late.count('POST', '/auth/logout'), 1);
  assert.equal(late.q('h1').textContent, 'Sign in');
});

test('R4-4: a new token asks for the password, which is not kept in the form; without a password the hint and "sign in again"', async () => {
  let answer = () => reply(201, { token: 'kdt_1_secret', info: { id: 1, name: 'ci' } });
  const ui = await bootApp({ me: { session: { reauth: 'password' } }, hash: '#/account', routes: account({ 'POST /tokens': (b) => answer(b) }) });
  const form = ui.qa('form').find((f) => f.querySelector('input[name=days]'));
  const pw = ui.input('password', form);
  assert.ok(pw, 'the token form has a password field');
  assert.equal(pw.getAttribute('autocomplete'), 'current-password');
  ui.type(ui.input('name', form), 'ci');
  await ui.submit(form);
  assert.equal(errorOf(pw), en['account.pw-need-current']);
  assert.equal(ui.count('POST', '/tokens'), 0);
  answer = () => problem(403, 'wrong-password');
  ui.type(pw, 'wrong');
  await ui.submit(form);
  assert.equal(errorOf(pw), en['api.wrong-password']);
  answer = () => reply(201, { token: 'kdt_1_secret', info: { id: 1, name: 'ci' } });
  ui.type(pw, 'the password');
  await ui.submit(form);
  assert.deepEqual(ui.last('POST', '/tokens').body, { name: 'ci', read_only: false, days: 90, password: 'the password' });
  assert.equal(pw.value, '');
  assert.equal(ui.q('code.token').textContent, 'kdt_1_secret');

  const oidc = await bootApp({ me: { session: { reauth: 'sign-in' } }, hash: '#/account', routes: account({ 'POST /tokens': () => problem(403, 'reauth-required') }) });
  const f2 = oidc.qa('form').find((f) => f.querySelector('input[name=days]'));
  assert.equal(oidc.input('password', f2), undefined, 'no password field');
  assert.match(f2.textContent, /within 10 minutes of signing in/);
  oidc.type(oidc.input('name', f2), 'ci');
  await oidc.submit(f2);
  assert.deepEqual(oidc.last('POST', '/tokens').body, { name: 'ci', read_only: false, days: 90 });
  assert.match(f2.textContent, /Sign in again: this needs a sign-in less than 10 minutes old/);
  await oidc.click(oidc.button(/^Sign in again$/, f2));
  assert.equal(oidc.count('POST', '/auth/logout'), 1);
  // a sign-out that fails says so (the page stays)
  const down = await bootApp({ me: { session: { reauth: 'sign-in' } }, hash: '#/account', routes: account({ 'POST /tokens': () => problem(403, 'reauth-required'), 'POST /auth/logout': () => problem(500, 'internal') }) });
  const f3 = down.qa('form').find((f) => f.querySelector('input[name=days]'));
  down.type(down.input('name', f3), 'ci');
  await down.submit(f3);
  await down.click(down.button(/^Sign in again$/, f3));
  assert.equal(down.count('POST', '/auth/logout'), 1);
  assert.equal(down.env.document.body.children.find((c) => c.getAttribute('aria-live') === 'assertive').textContent, en['api.internal']);
});

test('R4-4: the box "revoke my API tokens" of the password change is ticked', async () => {
  const ui = await bootApp({ me: { session: { reauth: 'password' } }, hash: '#/account', routes: account() });
  assert.equal(ui.input('tokens').checked, true);
});

test('R4-2: one\'s own page has no password form (the account changes it, with the current one); a session-only refusal has its message', async () => {
  const U = (id, name) => ({ id, kind: 'user', name, display_name: null, email: null, disabled: false });
  const routes = {
    'GET /datasets': () => reply(200, { datasets: [{ name: 'main', driver: 'sqlite3', views: [] }] }),
    'GET /rr-policies': () => reply(200, { policies: [], next_cursor: null }),
    'GET /grants': () => reply(200, { grants: [], next_cursor: null }),
    'GET /auth/providers': () => reply(200, { providers: [] }),
    'GET /principals/7': () => reply(200, { principal: U(7, 'alice'), groups: [], credentials: CREDS() }),
    'GET /principals/2': () => reply(200, { principal: U(2, 'bob'), groups: [], credentials: CREDS() }),
    'PUT /principals/2/password': () => problem(403, 'session-only'),
  };
  const self = await bootApp({ routes, hash: '#/admin/principals/7' });
  assert.equal(self.input('new_password'), undefined);
  assert.match(self.text(), new RegExp(en['admin.self-password']));
  assert.equal(self.link(/^Go to your account$/).getAttribute('href'), '#/account');
  const other = await bootApp({ routes, hash: '#/admin/principals/2' });
  other.type(other.input('new_password'), 'a long new password');
  await other.submit(other.input('new_password').form ?? other.qa('form').find((f) => f.querySelector('input[name=new_password]')));
  assert.match(other.text(), /This needs a signed-in session, not a token\./);
});

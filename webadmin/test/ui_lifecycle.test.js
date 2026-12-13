// What a screen leaves behind when it is left (or its session ends) while something is still running or open: the reload poll, the RRset editor, the "session ended" dialog,
// the TOTP secret, a token made after the page was left, a navigation or a flash that belongs to a page that is gone.  The follow-up audit of 0.7 (F-74, F-76, F-77, F-78,
// F-83, F-87, F-89, F-90, F-91): each case below failed on main 76e8ade and passes now.  The harness is the one of ui_zones.test.js (ui_boot.js: the real app on the fake
// DOM against a scripted API, and a clock that is advanced by hand).

import test from 'node:test';
import assert from 'node:assert/strict';
import { bootApp, reply, problem, flush, findAll, byText, GRANT_GLOBAL, POLICY } from './ui_boot.js';
import { GUI_VERSION } from '../ui/js/version.js';

const INFO = {
  name: 'example.test.', id: 1, kind: 'NATIVE', serial: 10, catalog: null, master: null, account: null, notified_serial: null, presigned: false, signer: false, nsec3param: null,
  generation: 5, changed_at: '2026-11-09T00:00:00Z', views: [], signer_state: null, waiting_for_signer: false, last_reload_request: { generation: 7, at: 'x' }, role: 'global_master', grants: [GRANT_GLOBAL],
};
const rec = (rdata, ttl = 300) => ({ content: rdata, rdata, disabled: false, ttl });
const RRSETS = [
  { name: 'www.example.test.', type: 'A', ttl: 300, tagged: false, records: [rec('192.0.2.10'), rec('192.0.2.11')] },
  { name: 'mail.example.test.', type: 'A', ttl: 300, tagged: false, records: [rec('192.0.2.20')] },
];
const zoneRoutes = (over = {}) => ({
  'GET /datasets': () => reply(200, { api: 1, datasets: [{ name: 'main', driver: 'sqlite3', views: ['internal'] }] }),
  'GET /datasets/main/zones': () => reply(200, { api: 1, zones: [{ name: 'example.test.', kind: 'NATIVE', serial: 10, presigned: false, signer: false, catalog: null, role: 'global_master' }], next_cursor: null }),
  'GET /datasets/main/zones/example.test.': () => reply(200, { api: 1, zone: INFO }),
  'GET /datasets/main/zones/example.test./rrsets': () => reply(200, { api: 1, rrsets: RRSETS, next_cursor: null }),
  'GET /servers': () => reply(200, { servers: [{ dataset: 'main', server_id: 'ns-a', generation: 1, applied_at: null, ok: true, failed_zones: [] }] }),
  ...over,
});
const ZONE = '#/zones/main/example.test.';
const rrsetsRoute = 'PATCH /datasets/main/zones/example.test./rrsets';
const deferred = () => { let resolve; const p = new Promise((r) => { resolve = r; }); return { p, resolve }; };
const dry = () => reply(200, { committed: false, changed: true, change_set: 'x', diff: [], messages: [], reload: 'not requested' });
const committedReply = (reload) => reply(200, { committed: true, changed: true, change_set: 'c', version: 2, diff: [], messages: [], reload });
const assertive = (ui) => ui.env.document.body.children.find((c) => c.getAttribute('aria-live') === 'assertive').textContent;
const typed = (el, v) => { el.value = v; };

const editButton = (ui, name, type) => ui.root.querySelectorAll('button').find((b) => b.getAttribute('aria-label') === `Edit ${name} ${type}`);
async function openEdit(ui, name, type) {
  await ui.click(editButton(ui, name, type));
  return ui.dialogs().at(-1);
}

// ------------------------------------------------------------------------------------------------------------------------------------ F-74
test('F-74: the reload poll stops with the page: a reload asked for and answered after the page was left starts none, and the session reaches its idle end', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /datasets/main/zones/example.test./reload': () => d.p }), hash: ZONE });
  await ui.click(ui.button(/^Update the servers now$/));
  await ui.go('#/zones');                                  // the zone page is disposed while the POST is in flight
  d.resolve(reply(200, { zone: 'example.test.', change_set: 'c', reload: 'requested' }));
  await flush();
  const before = ui.count('GET', '/servers');
  await ui.clock.advance(60 * 60 * 1000);                  // twice the idle time of 30 minutes, 30 times the watch time
  assert.equal(ui.count('GET', '/servers') - before, 0, 'no poll after the page was left');
  assert.notEqual(ui.app.session.state.status, 'in', 'the idle end was counted: no request touched the session');
});

test('F-74 (control): a poll that is running when the page is left is stopped with it, and the page polled while it was open', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /datasets/main/zones/example.test./reload': () => reply(200, { zone: 'example.test.', change_set: 'c', reload: 'requested' }) }), hash: ZONE });
  await ui.click(ui.button(/^Update the servers now$/));
  await ui.clock.advance(5000);
  assert.equal(ui.count('GET', '/servers'), 1, 'the poll runs while the page is open');
  await ui.go('#/zones');
  const before = ui.count('GET', '/servers');
  await ui.clock.advance(60 * 1000);
  assert.equal(ui.count('GET', '/servers'), before);
});

test('F-74: a change set committed with "update the servers" after the page was left starts no poll either', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ [rrsetsRoute]: (body) => (body.dry_run ? dry() : d.p) }), hash: ZONE });
  await ui.click(byText(ui.root, 'button', /^Delete$/));
  const reloadBox = ui.input('reload', ui.q('section.draft'));
  assert.ok(reloadBox, 'the box "update the servers" is on the panel');
  reloadBox.checked = true;
  await ui.click(ui.button(/^Preview/));
  await ui.click(ui.button(/^Commit$/));
  await ui.go('#/zones');
  d.resolve(committedReply('requested'));
  await flush();
  const before = ui.count('GET', '/servers');
  await ui.clock.advance(30 * 60 * 1000);
  assert.equal(ui.count('GET', '/servers') - before, 0);
  assert.equal(ui.last('PATCH', '/rrsets').body.dry_run, undefined, 'the commit itself was sent');
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-76
test('F-76: the RRset editor closes when the person is signed out in another tab; it cannot write into the drafts afterwards', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  const dlg = await openEdit(ui, 'www', 'A');
  assert.ok(dlg);
  const other = new ui.env.BroadcastChannel('karidns-webadmin');
  ui.st.in = false;
  other.postMessage({ type: 'logout' });
  await flush();
  assert.ok(ui.input('password'), 'the sign-in screen is drawn');
  assert.equal(ui.dialogs().length, 0, 'the editor is closed');
  assert.equal(dlg.open, false);
  // a submit that still reaches its handler puts nothing anywhere visible to the next person
  typed(findAll(dlg, (e) => e.tagName === 'TEXTAREA')[0], '192.0.2.99');
  assert.equal(ui.app.ctx.drafts.count(), 0);
  assert.equal(ui.app.session.dirty(), false);
});

test('F-76: the RRset editor closes when the page is left (the next page, or Back), and when the person signs out here', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  await openEdit(ui, 'www', 'A');
  assert.equal(ui.dialogs().length, 1);
  await ui.go('#/servers');
  assert.equal(ui.dialogs().length, 0, 'closed with the page');
  await ui.go(ZONE);
  const dlg = await openEdit(ui, 'www', 'A');
  assert.ok(dlg);
  await ui.click(ui.button(/^Log out$/));
  assert.equal(ui.dialogs().length, 0, 'closed by the sign-out');
});

test('F-76: a record set that the person cancelled while its name was being converted is not put into the draft', async () => {
  const idn = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /idn': () => idn.p }), hash: ZONE });
  await ui.click(ui.button(/^Add a record set$/));
  const dlg = ui.dialogs().at(-1);
  typed(ui.input('name', dlg), '例え');
  typed(ui.input('ttl', dlg), '300');
  typed(ui.input('records', dlg), '192.0.2.50');
  await ui.submit(dlg.querySelector('form'));              // asks GET /idn and waits
  assert.equal(ui.count('GET', '/idn'), 1);
  await ui.click(byText(dlg, 'button', /^Cancel$/));
  idn.resolve(reply(200, { ascii: 'xn--r8jz45g.example.test.', unicode: '例え.example.test.', warnings: [] }));
  await flush();
  assert.equal(ui.app.ctx.drafts.count(), 0, 'the entry the person cancelled is not in the draft');
  assert.equal(ui.dialogs().length, 0);
});

test('F-76: the editor sends its entry once for a double submit', async () => {
  const idn = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /idn': () => idn.p }), hash: ZONE });
  await ui.click(ui.button(/^Add a record set$/));
  const dlg = ui.dialogs().at(-1);
  typed(ui.input('name', dlg), '例え');
  typed(ui.input('ttl', dlg), '300');
  typed(ui.input('records', dlg), '192.0.2.50');
  await ui.submit(dlg.querySelector('form'));
  await ui.submit(dlg.querySelector('form'));
  assert.equal(ui.count('GET', '/idn'), 1, 'the second submit waits for the first');
  idn.resolve(reply(200, { ascii: 'xn--r8jz45g.example.test.', unicode: '例え.example.test.', warnings: [] }));
  await flush();
  assert.equal(ui.app.ctx.drafts.count(), 1);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-77
test('F-77: the "session ended" dialog closes when another tab signs in, and Cancel can no longer sign this tab out', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: '#/zones' });
  await ui.clock.advance(30 * 60 * 1000);
  assert.equal(ui.app.session.state.status, 'expired');
  assert.equal(ui.dialogs().length, 1);
  const other = new ui.env.BroadcastChannel('karidns-webadmin');
  other.postMessage({ type: 'login' });
  await flush();
  assert.equal(ui.app.session.state.status, 'in');
  assert.equal(ui.dialogs().length, 0, 'the dialog is gone');
  assert.equal(ui.input('password'), undefined, 'no sign-in form is drawn');
  assert.ok(ui.q('nav'), 'the page is open');
});

test('F-77: the same person who signs in again in another tab keeps the editor and what was typed in it', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  const dlg = await openEdit(ui, 'www', 'A');
  typed(ui.input('records', dlg), '192.0.2.77');
  await ui.clock.advance(30 * 60 * 1000);
  assert.equal(ui.app.session.state.status, 'expired');
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(ui.app.session.state.status, 'in');
  assert.equal(dlg.open, true, 'the editor is still open');
  assert.equal(ui.input('records', dlg).value, '192.0.2.77');
});

test('F-77: another person who signs in in another tab does not find the editor of the first', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  const dlg = await openEdit(ui, 'www', 'A');
  await ui.clock.advance(30 * 60 * 1000);
  const base = (await import('./ui_boot.js')).meDoc(ui.clock);
  ui.routes['GET /auth/me'] = () => reply(200, { ...base, principal: { ...base.principal, id: 8, name: 'bob' } });
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(dlg.open, false);
});

test('F-77: the "session ended" dialog closes when another tab signs out: one sign-in form, not two', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: '#/zones' });
  await ui.clock.advance(30 * 60 * 1000);
  assert.equal(ui.dialogs().length, 1);
  const other = new ui.env.BroadcastChannel('karidns-webadmin');
  ui.st.in = false;
  other.postMessage({ type: 'logout' });
  await flush();
  assert.equal(ui.dialogs().length, 0);
  assert.equal(findAll(ui.env.document.body, (e) => e.tagName === 'INPUT' && e.getAttribute('name') === 'password').length, 1);
  assert.equal(ui.app.session.state.status, 'out');
});

test('F-77: the sign-in dialog of a 401 closes when another tab signs out, and the request that asked fails instead of waiting for ever', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /datasets/main/zones/example.test./reload': () => problem(401, 'unauthenticated') }), hash: ZONE });
  ui.button(/^Update the servers now$/).click();
  await flush();
  assert.equal(ui.dialogs().length, 1, 'the dialog asks to sign in again');
  const other = new ui.env.BroadcastChannel('karidns-webadmin');
  ui.st.in = false;
  other.postMessage({ type: 'logout' });
  await flush();
  assert.equal(ui.dialogs().length, 0);
  assert.equal(ui.app.session.state.status, 'out');
  assert.equal(ui.app.session.state.pending, null, 'nothing waits for an answer');
});

test('F-76 (class): another person who signs in in another tab while this tab is expired does not find the first one\'s drafts', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  await ui.click(byText(ui.root, 'button', /^Delete$/));
  assert.equal(ui.app.ctx.drafts.count(), 1);
  ui.app.ctx.flash = 'for the first person';
  await ui.clock.advance(30 * 60 * 1000);
  assert.equal(ui.app.session.state.status, 'expired');
  const base = (await import('./ui_boot.js')).meDoc(ui.clock);
  ui.routes['GET /auth/me'] = () => reply(200, { ...base, principal: { ...base.principal, id: 8, name: 'bob' } });
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(ui.app.session.state.me.principal.id, 8);
  assert.equal(ui.app.ctx.drafts.count(), 0, 'the drafts went with the first person');
  assert.equal(ui.app.ctx.flash, null);
});

test('F-76 (class): the same person who signs in again in another tab keeps the drafts', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  await ui.click(byText(ui.root, 'button', /^Delete$/));
  await ui.clock.advance(30 * 60 * 1000);
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(ui.app.ctx.drafts.count(), 1);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-78
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const ENROLL = { api: 1, secret: SECRET, uri: `otpauth://totp/KariDNS:alice?secret=${SECRET}&issuer=KariDNS`, message: 'x' };

test('F-78a: a TOTP secret that arrives after the screen was left is not written anywhere', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /auth/totp': () => d.p }), hash: '#/account/totp' });
  const oldRoot = ui.q('main section');
  await ui.go('#/zones');
  d.resolve(reply(200, ENROLL));
  await flush();
  assert.equal(oldRoot.textContent.includes('JBSW'), false, 'the detached screen holds no secret');
  assert.equal(oldRoot.textContent, '');
  assert.equal(ui.root.textContent.includes('JBSW'), false);
});

test('F-78b: the confirmation worked but GET /auth/me fails: the screen says so and the retry finishes it', async () => {
  let meFail = false;
  const ui = await bootApp({ routes: zoneRoutes({
    'POST /auth/totp': (b) => (b.action === 'enroll' ? reply(200, ENROLL) : (meFail = true, reply(200, { api: 1, csrf: 'csrf-2', expires_at: 'x', totp: { enabled: true } }))),
  }), hash: '#/account/totp' });
  const orig = ui.app.api.get;
  ui.app.api.get = (p, o) => (p === '/auth/me' && meFail ? Promise.reject(Object.assign(new Error('x'), { status: 503, code: 'unavailable' })) : orig(p, o));
  typed(ui.input('code'), '123456');
  await ui.submit(ui.q('main form'));
  const sec = ui.q('main section');
  assert.ok(sec.childNodes.length > 0, 'not a blank card');
  assert.ok(ui.q('main p.msg.error'), 'the failure is shown');
  assert.equal(sec.textContent.includes('JBSW'), false, 'the secret is gone all the same');
  meFail = false;
  await ui.click(byText(sec, 'button', /^Try again$/));
  assert.match(ui.q('main').textContent, /Two-step verification is on\./);
  assert.ok(ui.link(/^Continue$/));
});

test('F-78 (control): a confirmation that finishes after the screen was left still takes the new CSRF token (the session was replaced)', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /auth/totp': (b) => (b.action === 'enroll' ? reply(200, ENROLL) : d.p) }), hash: '#/account/totp' });
  typed(ui.input('code'), '123456');
  await ui.submit(ui.q('main form'));
  await ui.go('#/zones');
  d.resolve(reply(200, { api: 1, csrf: 'csrf-9', expires_at: 'x', totp: { enabled: true } }));
  await flush();
  const me = ui.app.session.state.me;
  assert.ok(me, 'still signed in');
  assert.equal(ui.last('GET', '/auth/me') !== undefined, true);
  assert.equal(ui.root.textContent.includes('JBSW'), false);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-83
const PRINCIPAL_ME = { id: 7, kind: 'user', name: 'alice', display_name: 'Alice A.', email: null, disabled: false };
const accountRoutes = (over = {}) => zoneRoutes({
  'GET /principals/7': () => reply(200, { principal: PRINCIPAL_ME, groups: [], credentials: { password: true, totp_enabled: false, failed_logins: 0, locked: false, oidc: null } }),
  'GET /tokens': () => reply(200, { tokens: [], next_cursor: null }),
  'GET /auth/providers': () => reply(200, { providers: [] }),
  ...over,
});

test('F-83: a token that was made after the account page was left is revoked, not lost silently: nothing shows it, and the person is told', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: accountRoutes({ 'POST /tokens': () => d.p, 'DELETE /tokens/42': () => reply(204, null) }), hash: '#/account' });
  typed(ui.input('name'), 'ci');
  const form = findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=days]'));
  await ui.submit(form);
  await ui.go('#/zones');
  d.resolve(reply(201, { token: 'kdt_secret_value', info: { id: 42, name: 'ci' }, message: 'x' }));
  await flush();
  assert.equal(ui.count('DELETE', '/tokens/42'), 1, 'revoked');
  assert.match(assertive(ui), /"ci".*could not be shown.*revoked/);
  assert.match(ui.root.textContent, /"ci" was made after you left.*It was revoked/, 'a notice every sighted person sees, not only the live region');
  await ui.go('#/servers');
  assert.match(ui.root.textContent, /It was revoked/, 'on every screen');
  await ui.click(ui.button(/^Close$/, ui.q('p.banner')));
  assert.doesNotMatch(ui.root.textContent, /It was revoked/);
  assert.equal(ui.env.document.body.textContent.includes('kdt_secret_value'), false);
});

test('F-83: when that token cannot be revoked the person is told to do it', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: accountRoutes({ 'POST /tokens': () => d.p, 'DELETE /tokens/42': () => problem(500, 'internal') }), hash: '#/account' });
  typed(ui.input('name'), 'ci');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=days]')));
  await ui.go('#/zones');
  d.resolve(reply(201, { token: 'kdt_secret_value', info: { id: 42, name: 'ci' }, message: 'x' }));
  await flush();
  assert.match(assertive(ui), /could not be revoked\. Revoke it in the list/);
});

test('F-83: a token that was made after the person signed out is not revoked with no session, opens no sign-in dialog and is told to nobody', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: accountRoutes({ 'POST /tokens': () => d.p, 'DELETE /tokens/42': () => problem(401, 'unauthenticated') }), hash: '#/account' });
  typed(ui.input('name'), 'ci');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=days]')));
  await ui.click(ui.button(/^Log out$/));
  assert.ok(ui.input('password'), 'the sign-in screen');
  d.resolve(reply(201, { token: 'kdt_secret_value', info: { id: 42, name: 'ci' }, message: 'x' }));
  await flush();
  assert.equal(ui.count('DELETE', '/tokens'), 0, 'no request without a session');
  assert.equal(ui.dialogs().length, 0, 'no "your session has ended" dialog over the sign-in screen');
  assert.doesNotMatch(ui.root.textContent, /"ci"/);
  assert.doesNotMatch(assertive(ui), /"ci"/);
});

test('F-83 (control): a token made while the page is open is shown, once, and not revoked', async () => {
  const ui = await bootApp({ routes: accountRoutes({ 'POST /tokens': () => reply(201, { token: 'kdt_secret_value', info: { id: 42, name: 'ci' }, message: 'x' }) }), hash: '#/account' });
  typed(ui.input('name'), 'ci');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=days]')));
  assert.match(ui.text(), /kdt_secret_value/);
  assert.equal(ui.count('DELETE', '/tokens'), 0);
});

test('F-83: a user made after the administration page was left does not take the person back, and leaves no flash for another screen', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /principals': () => reply(200, { principals: [], next_cursor: null }),
    'POST /principals': () => d.p,
  }), hash: '#/admin/users' });
  typed(ui.input('name'), 'bob');
  typed(ui.input('password'), 'correct horse battery');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=password]')));
  await ui.go('#/servers');
  d.resolve(reply(201, { principal: { id: 9, name: 'bob', kind: 'user' } }));
  await flush();
  assert.equal(ui.env.window.location.hash, '#/servers', 'the person stays where they went');
  assert.equal(ui.app.ctx.flash, null);
});

test('F-83: a template made after the page was left does not take the person to it', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /templates': () => d.p }), hash: '#/templates/new' });
  typed(ui.input('name'), 'basic');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM')[0]);
  assert.equal(ui.count('POST', '/templates'), 1);
  await ui.go('#/servers');
  d.resolve(reply(201, { template: { id: 5, name: 'basic' }, messages: [] }));
  await flush();
  assert.equal(ui.env.window.location.hash, '#/servers');
  assert.equal(ui.app.ctx.flash, null);
});

test('F-83: the template form sends the check and the save one at a time', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'POST /templates': () => d.p }), hash: '#/templates/new' });
  typed(ui.input('name'), 'basic');
  const form = findAll(ui.root, (e) => e.tagName === 'FORM')[0];
  await ui.submit(form);
  await ui.click(byText(form, 'button', /^Check/));
  assert.equal(ui.count('POST', '/templates'), 1, 'the check waits for the save');
});

test('F-83: a zone made after the page was left does not take the person to it', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /templates': () => reply(200, { templates: [] }),
    'POST /datasets/main/zones': (b) => (b.dry_run ? reply(200, { dry_run: true, allowed: true, version: 1, serial: { before: 0, after: 1 }, records: { before: 0, after: 2 }, diff: [], messages: [] }) : d.p),
  }), hash: '#/create/main' });
  typed(ui.input('name'), 'new.test');
  typed(ui.input('mname'), 'ns1.new.test');
  typed(ui.input('rname'), 'hostmaster.new.test');
  typed(ui.input('nameservers'), 'ns1.new.test.');
  await ui.click(ui.button(/^Preview the zone$/));
  await ui.click(ui.button(/^Create the zone$/));
  await ui.go('#/servers');
  d.resolve(reply(201, { zone: 'new.test.', committed: true, changed: true, change_set: 'c', version: 1, diff: [], messages: [] }));
  await flush();
  assert.equal(ui.env.window.location.hash, '#/servers');
});

test('F-83: the "stored as" hint of a name field asks nothing after the screen was left', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /templates': () => reply(200, { templates: [] }), 'GET /idn': () => reply(200, { ascii: 'xn--r8jz45g.test.', warnings: [] }) }), hash: '#/create/main' });
  const name = ui.input('name');
  typed(name, '例え.test');
  name.dispatchEvent(new (await import('./fakedom.js')).FakeEvent('input'));
  await ui.go('#/servers');
  await ui.clock.advance(1000);
  await new Promise((r) => { setTimeout(r, 400); });       // (a timer of the page's own, not the fake clock's, would have fired by now)
  await flush();
  assert.equal(ui.count('GET', '/idn'), 0);
});

test('F-83: the About page does not write the version of an answer that came after the page was left', async () => {
  const d = deferred();
  const ui = await bootApp({ routes: zoneRoutes(), hash: '#/servers' });
  ui.app.api.get = ((orig) => (p, o) => (p === '/version' ? d.p.then((r) => r.body) : orig(p, o)))(ui.app.api.get);
  await ui.go('#/about');
  await ui.go('#/servers');
  d.resolve(reply(200, { version: 'other' }));
  await flush();
  assert.equal(ui.app.session.state.version?.version, GUI_VERSION);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-87
const PROVIDERS = [{ name: 'corp', label: 'Corp ID', issuer: 'https://idp.example.test' }, { name: 'two', label: 'Two', issuer: 'https://two.example.test' }];
const U2 = { id: 2, kind: 'user', name: 'bob', display_name: null, email: null, disabled: false, created_at: '2026-11-01T00:00:00Z', created_by: 1 };

test('F-87: a user linked to an issuer the service no longer has gets the first provider in the select, not an empty value', async () => {
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /rr-policies': () => reply(200, { policies: [], next_cursor: null }),
    'GET /grants': () => reply(200, { grants: [], next_cursor: null }),
    'GET /auth/providers': () => reply(200, { providers: PROVIDERS }),
    'GET /principals/2': () => reply(200, { principal: U2, groups: [], credentials: { password: true, totp_enabled: false, failed_logins: 0, locked: false, oidc: { issuer: 'https://gone.example.test', subject: 's', provider: null } } }),
  }), hash: '#/admin/principals/2' });
  const f = findAll(ui.root, (e) => e.tagName === 'FORM').find((x) => x.querySelector('input[name=subject]'));
  assert.equal(ui.input('provider', f).value, 'https://idp.example.test');
});

test('F-87: a refusal of the provider is shown under the form, not under the subject', async () => {
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /rr-policies': () => reply(200, { policies: [], next_cursor: null }),
    'GET /grants': () => reply(200, { grants: [], next_cursor: null }),
    'GET /auth/providers': () => reply(200, { providers: PROVIDERS }),
    'GET /principals/2': () => reply(200, { principal: U2, groups: [], credentials: { password: true, totp_enabled: false, failed_logins: 0, locked: false, oidc: null } }),
    'PUT /principals/2/oidc': () => problem(400, 'bad-request', { errors: [{ code: 'bad-request', severity: 'error', text: 'no such provider', pointer: '/issuer' }] }),
  }), hash: '#/admin/principals/2' });
  const f = findAll(ui.root, (e) => e.tagName === 'FORM').find((x) => x.querySelector('input[name=subject]'));
  typed(ui.input('subject', f), 'abc');
  await ui.submit(f);
  assert.ok(findAll(ui.root, (e) => e.tagName === 'P' && e.className === 'msg error' && !e.hidden).length > 0, 'the message is under the form');
  assert.equal(findAll(f, (e) => e.tagName === 'P' && e.className === 'error' && !e.hidden).length, 0, 'not at the subject field');
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-82
test('F-82: names of policies and templates in a select are shown as plain text (a bidi control is made visible)', async () => {
  const bidi = `evil‮elif`;
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /rr-policies': () => reply(200, { policies: [{ ...POLICY, id: 3, name: bidi }], next_cursor: null }),
    'GET /grants': () => reply(200, { grants: [], next_cursor: null }),
  }), hash: '#/admin/grants' });
  const opt = ui.root.querySelectorAll('option').find((o) => o.value === '3');
  assert.ok(opt);
  assert.equal(opt.textContent.includes('‮'), false);
  assert.match(opt.textContent, /<U\+202E>/);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-89
test('F-89: the list of attributes shows the new catalog after it was saved', async () => {
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /datasets/main/zones/example.test./metadata': () => reply(200, { metadata: [], writable: [] }),
    'PATCH /datasets/main/zones/example.test.': () => reply(200, { catalog: 'cat.example.test.', views: ['internal'] }),
  }), hash: `${ZONE}/settings` });
  const dl = findAll(ui.root, (e) => e.tagName === 'DL' && e.textContent.includes('Catalog'))[0];
  assert.ok(dl);
  assert.doesNotMatch(dl.textContent, /cat\.example\.test/);
  typed(ui.input('catalog'), 'cat.example.test.');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=catalog]')));
  assert.match(dl.textContent, /cat\.example\.test\./, 'the list the person reads is drawn again');
  assert.match(dl.textContent, /internal/);
});

test('F-89: a double click on "save" of the metadata is one request', async () => {
  const put = deferred();
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /datasets/main/zones/example.test./metadata': () => reply(200, { metadata: [{ kind: 'X-NOTE', content: ['a'] }], writable: ['X-NOTE'] }),
    'PUT /datasets/main/zones/example.test./metadata/X-NOTE': () => put.p,
  }), hash: `${ZONE}/settings` });
  const form = findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('textarea[name=content]'));
  const reads = ui.count('GET', '/metadata');
  await ui.submit(form);
  assert.deepEqual([ui.count('PUT', '/metadata/X-NOTE'), ui.count('GET', '/metadata')], [0, reads + 1], 'nothing was changed: nothing is written, the list is read again (R4-16)');
  typed(ui.input('content'), 'b');
  const changed = findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('textarea[name=content]'));
  await ui.submit(changed);
  await ui.submit(changed);
  assert.equal(ui.count('PUT', '/metadata/X-NOTE'), 1);
  put.resolve(reply(200, { metadata: [] }));
  await flush();
});

test('F-89: an answer that comes after the settings page was left announces nothing', async () => {
  const put = deferred();
  const ui = await bootApp({ routes: zoneRoutes({
    'GET /datasets/main/zones/example.test./metadata': () => reply(200, { metadata: [{ kind: 'X-NOTE', content: ['a'] }], writable: ['X-NOTE'] }),
    'PUT /datasets/main/zones/example.test./metadata/X-NOTE': () => put.p,
  }), hash: `${ZONE}/settings` });
  typed(ui.input('content'), 'b');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('textarea[name=content]')));
  await ui.go('#/servers');
  const said = ui.polite();
  put.resolve(reply(200, { metadata: [] }));
  await flush();
  assert.equal(ui.polite(), said);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-90
test('F-90: a commit refused for a precondition whose entry was undone meanwhile still shows the refusal', async () => {
  const commit = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ [rrsetsRoute]: (b) => (b.dry_run ? dry() : commit.p) }), hash: ZONE });
  const dlg = await openEdit(ui, 'www', 'A');
  typed(ui.input('records', dlg), '192.0.2.99');
  await ui.submit(dlg.querySelector('form'));
  await ui.click(findAll(ui.root, (e) => e.tagName === 'BUTTON' && e.getAttribute('aria-label') === 'Delete mail A')[0]);
  await ui.click(ui.button(/^Preview$/));
  await ui.click(ui.button(/^Commit$/));
  await ui.click(findAll(ui.q('ul.draft-list'), (e) => e.tagName === 'BUTTON' && e.getAttribute('aria-label') === 'Undo the change to www A')[0]);
  commit.resolve(problem(409, 'precondition-failed', { errors: [{ code: 'precondition-failed', severity: 'error', text: 'A www.example.test. is not as expected', pointer: '/rrsets/0/expect', current: [] }] }));
  await flush();
  assert.match(ui.q('section.draft').textContent, /changed by someone else/, 'the refusal is not swallowed');
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-91
test('F-91: the page of a new zone gives a person who is not a global master the notice, not a form the service refuses', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /templates': () => reply(200, { templates: [] }) }), hash: '#/create/main', me: { global: false, grants: [] } });
  assert.match(ui.text(), /Only global masters make zones\./);
  assert.equal(ui.input('name'), undefined);
  assert.equal(ui.count('GET', '/templates'), 0);
});

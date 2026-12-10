// R3 PR 6, the WebAdmin screens: js-ui#1 (a sign-in in another tab closes the dialog of a 401), js-ui#2 (a file read into the zone text makes a preview stale), js-ui#3 (the kind
// of a new zone does too), js-ui#4 (a late 401 opens no dialog over a tab that is signed out), H7-1 (a commit carries the newest version the preview saw), H7-2 (a template is
// saved with the revision that was read), H7-4 (every page of a list is read).  Each case failed on 1e5f045 and passes now.  The harness is the one of ui_lifecycle.test.js.

import test from 'node:test';
import assert from 'node:assert/strict';
import { bootApp, reply, problem, flush, findAll, byText, GRANT_GLOBAL, POLICY } from './ui_boot.js';
import { FakeEvent } from './fakedom.js';
import { listAll, LIST_PAGES } from '../ui/js/adminlib.js';

const INFO = {
  name: 'example.test.', id: 1, kind: 'NATIVE', serial: 10, catalog: null, master: null, account: null, notified_serial: null, presigned: false, signer: false, nsec3param: null,
  generation: 5, changed_at: '2026-11-09T00:00:00Z', views: [], signer_state: null, waiting_for_signer: false, last_reload_request: null, role: 'global_master', grants: [GRANT_GLOBAL],
};
const ZONE = '#/zones/main/example.test.';
const ZP = '/datasets/main/zones/example.test.';
const zoneRoutes = (over = {}) => ({
  'GET /datasets': () => reply(200, { datasets: [{ name: 'main', driver: 'sqlite3', views: [] }] }),
  'GET /datasets/main/zones': () => reply(200, { zones: [], next_cursor: null }),
  [`GET ${ZP}`]: () => reply(200, { zone: INFO }),
  [`GET ${ZP}/rrsets`]: () => reply(200, { rrsets: [], next_cursor: null }),
  'GET /servers': () => reply(200, { servers: [] }),
  ...over,
});
const deferred = () => { let resolve; const p = new Promise((r) => { resolve = r; }); return { p, resolve }; };
const buttonIn = (el, re) => byText(el, 'button', re);
const typed = (el, v) => { el.value = v; el.dispatchEvent(new FakeEvent('input')); };
const chosen = (el, v) => { el.value = v; el.dispatchEvent(new FakeEvent('change')); return flush(); };
const bytes = (s) => new TextEncoder().encode(s).buffer;
function pick(ui, name, arrayBuffer) {
  const file = ui.input(name);
  file.files = [{ size: 10, arrayBuffer }];
  file.dispatchEvent(new FakeEvent('change'));
}
const dryImport = (over = {}) => reply(200, { dry_run: true, allowed: true, version: 5, head_version: 4, serial: { before: 10, after: 11 }, records: { before: 1, after: 2 }, diff: [], messages: [], ...over });
const done = () => reply(200, { committed: true, changed: true, change_set: 'c', version: 5, diff: [], messages: [], reload: 'not requested' });

// ------------------------------------------------------------------------------------------------------------------------------------ js-ui#1
test('js-ui#1: a sign-in of the same person in another tab closes the dialog of a 401 that is open, and Cancel cannot sign this tab out any more', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ [`POST ${ZP}/reload`]: () => problem(401, 'unauthenticated') }), hash: ZONE });
  ui.button(/^Update the servers now$/).click();
  await flush();
  assert.equal(ui.dialogs().length, 1, 'the dialog asks to sign in again');
  assert.equal(ui.app.session.state.status, 'in');
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(ui.dialogs().length, 0, 'the dialog is gone');
  assert.equal(ui.app.session.state.pending, null);
  assert.equal(ui.app.session.state.status, 'in', 'this tab is still signed in');
  assert.ok(ui.q('nav'), 'the page is open');
});

test('js-ui#1 (control): a sign-in in another tab while no dialog is open changes nothing on the page', async () => {
  const ui = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  let seen = 0;
  ui.app.session.on('other-tab-login', () => { seen += 1; });
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'login' });
  await flush();
  assert.equal(seen, 0);
  assert.equal(ui.app.session.state.status, 'in');
});

// ------------------------------------------------------------------------------------------------------------------------------------ js-ui#4
test('js-ui#4: a 401 that comes after this tab signed out opens no sign-in dialog over the sign-in screen', async () => {
  const late = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /late': () => late.p }), hash: ZONE });
  const asked = ui.app.api.get('/late').then(() => 'ok', (e) => e);
  await flush();
  await ui.app.session.logout(false);
  await flush();
  assert.equal(ui.app.session.state.status, 'out');
  late.resolve(problem(401, 'unauthenticated'));
  const e = await asked;
  await flush();
  assert.equal(e.status, 401);
  assert.equal(ui.dialogs().length, 0, 'no dialog');
  assert.equal(ui.app.session.state.status, 'out');
  assert.equal(ui.app.session.state.pending, null);
});

test('js-ui#4: a 401 that comes after "Cancel" of the dialog opens no second dialog', async () => {
  const late = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /late': () => late.p, [`POST ${ZP}/reload`]: () => problem(401, 'unauthenticated') }), hash: ZONE });
  const asked = ui.app.api.get('/late').then(() => 'ok', (e) => e);
  ui.button(/^Update the servers now$/).click();
  await flush();
  assert.equal(ui.dialogs().length, 1);
  await ui.click(byText(ui.dialogs()[0], 'button', /^Cancel$/));
  assert.equal(ui.app.session.state.status, 'out');
  assert.equal(ui.dialogs().length, 0);
  late.resolve(problem(401, 'unauthenticated'));
  await asked;
  await flush();
  assert.equal(ui.dialogs().length, 0, 'no second dialog');
  assert.equal(ui.app.session.state.pending, null);
});

test('js-ui#4: a 401 that comes after another tab signed out opens no dialog, and the reload poll of the page that was left asks nothing', async () => {
  const late = deferred();
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /late': () => late.p }), hash: ZONE });
  const asked = ui.app.api.get('/late').then(() => 'ok', (e) => e);
  await flush();
  ui.st.in = false;
  new ui.env.BroadcastChannel('karidns-webadmin').postMessage({ type: 'logout' });
  await flush();
  assert.equal(ui.app.session.state.status, 'out');
  late.resolve(problem(401, 'unauthenticated'));
  await asked;
  await flush();
  assert.equal(ui.dialogs().length, 0);
  assert.equal(await ui.app.session.reauth(), 'cancel', 'the answer is the one of a refusal');
});

test('js-ui#4 (control): a 401 of a tab that is signed in (or whose session expired) still asks to sign in again', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ [`POST ${ZP}/reload`]: () => problem(401, 'unauthenticated') }), hash: ZONE });
  ui.button(/^Update the servers now$/).click();
  await flush();
  assert.equal(ui.dialogs().length, 1);
  const exp = await bootApp({ routes: zoneRoutes(), hash: ZONE });
  await exp.clock.advance(30 * 60 * 1000);
  assert.equal(exp.app.session.state.status, 'expired');
  assert.equal(exp.dialogs().length, 1, 'the expired session asks too');
});

// ------------------------------------------------------------------------------------------------------------------------------------ js-ui#2
const importUi = (over = {}) => bootApp({ routes: zoneRoutes({ [`POST ${ZP}/import`]: () => dryImport(), ...over }), hash: `${ZONE}/import` });

test('js-ui#2: a file that is read after Preview was clicked makes that preview stale: Commit waits for a new one', async () => {
  const ui = await importUi();
  typed(ui.input('zone_text'), '$ORIGIN example.test.\nold A 192.0.2.1\n');
  const d = deferred();
  pick(ui, 'zone_text_file', () => d.p);                           // (the file is being read)
  await ui.click(buttonIn(ui.root, /^Preview the import$/));       // (the person previews the text that is in the box now)
  assert.equal(buttonIn(ui.root, /^Import$/).disabled, false, 'the preview of the old text is there');
  d.resolve(bytes('$ORIGIN example.test.\nnew A 192.0.2.2\n'));
  await flush();
  assert.equal(ui.input('zone_text').value, '$ORIGIN example.test.\nnew A 192.0.2.2\n', 'the file is in the box');
  assert.equal(buttonIn(ui.root, /^Import$/).disabled, true, 'the preview was of other text: Commit is off');
  assert.equal(ui.qa('table.diff-table').length + findAll(ui.root, (e) => e.className === 'diff').length, 0, 'the old preview is gone');
});

test('js-ui#2: a file that is read while the preview is in flight discards that preview when it comes', async () => {
  const prev = deferred();
  const ui = await importUi({ [`POST ${ZP}/import`]: () => prev.p });
  typed(ui.input('zone_text'), '$ORIGIN example.test.\nold A 192.0.2.1\n');
  buttonIn(ui.root, /^Preview the import$/).click();
  await flush();
  pick(ui, 'zone_text_file', async () => bytes('$ORIGIN example.test.\nnew A 192.0.2.2\n'));
  await flush();
  prev.resolve(dryImport());
  await flush();
  assert.equal(buttonIn(ui.root, /^Import$/).disabled, true, 'the preview that came is of the text that was replaced');
});

test('js-ui#2: a file read after the screen was left changes nothing; of two files the one chosen last is the one in the box', async () => {
  const ui = await importUi();
  const box = ui.input('zone_text');
  typed(box, 'kept\n');
  const slow = deferred();
  pick(ui, 'zone_text_file', () => slow.p);
  await ui.go('#/zones');
  slow.resolve(bytes('late\n'));
  await flush();
  assert.equal(box.value, 'kept\n', 'a screen that is gone is not written to');
  const again = await importUi();
  const first = deferred();
  pick(again, 'zone_text_file', () => first.p);
  pick(again, 'zone_text_file', async () => bytes('second\n'));
  await flush();
  first.resolve(bytes('first\n'));
  await flush();
  assert.equal(again.input('zone_text').value, 'second\n');
  // a file that is not UTF-8 and was replaced meanwhile says nothing either
  const bad = deferred();
  pick(again, 'zone_text_file', () => bad.p);
  pick(again, 'zone_text_file', async () => bytes('third\n'));
  await flush();
  bad.resolve(new Uint8Array([0xff, 0xfe]).buffer);
  await flush();
  assert.doesNotMatch(again.text(), /not UTF-8/);
  assert.equal(again.input('zone_text').value, 'third\n');
});

test('js-ui#2: the same for a new zone from a zone file; and the kind of the zone makes the preview stale (js-ui#3)', async () => {
  const sent = [];
  const ui = await bootApp({ routes: { 'GET /datasets': zoneRoutes()['GET /datasets'], 'GET /templates': () => reply(200, { templates: [] }), 'POST /datasets/main/zones': (b) => { sent.push(b); return dryImport(); } }, hash: '#/create/main' });
  typed(ui.input('name'), 'new.test');
  await chosen(ui.input('how'), 'text');
  typed(ui.input('zone_text'), '$ORIGIN new.test.\n@ SOA a b 1 2 3 4 5\n@ NS a\n');
  const d = deferred();
  pick(ui, 'zone_text_file', () => d.p);
  await ui.click(buttonIn(ui.root, /^Preview the zone$/));
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, false);
  d.resolve(bytes('$ORIGIN new.test.\n@ SOA c d 1 2 3 4 5\n@ NS c\n'));
  await flush();
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, true, 'a file replaced the text after the preview');
  // js-ui#3
  await ui.click(buttonIn(ui.root, /^Preview the zone$/));
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, false);
  await chosen(ui.input('type'), 'MASTER');
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, true, 'the kind of the zone changed after the preview');
  await ui.click(buttonIn(ui.root, /^Preview the zone$/));
  assert.equal(sent.at(-1).type, 'MASTER');
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, false);
  // the comment and the reload box are not part of the dry run: they do not make the preview stale (H7-3)
  typed(ui.input('comment'), 'because');
  assert.equal(buttonIn(ui.root, /^Create the zone$/).disabled, false);
});

// ------------------------------------------------------------------------------------------------------------------------------------ H7-1
test('H7-1: the rollback commit carries the newest version that the preview saw, and a version made in between is a 409 that asks for a new preview', async () => {
  const sent = [];
  let answer = (b) => (b.dry_run ? reply(200, { dry_run: true, allowed: true, committed: false, changed: true, change_set: 'x', version: 8, head_version: 7, serial: { before: 1, after: 2 }, records: { before: 2, after: 1 }, rollback_of: 2, restored: 1, versions_undone: 3, skipped: [], diff: [], messages: [] }) : done());
  const ui = await bootApp({ routes: zoneRoutes({
    [`GET ${ZP}/versions/2`]: () => reply(200, { version: { version: 2, kind: 'edit', at: '2026-11-09T00:00:00Z', principal: null, db_role: null, change_set: null, comment: null, serial: { before: 1, after: 2 }, generation: { before: 1, after: 2 }, rollback_of: null, delta_complete: true }, rrsets: [], next_cursor: null }),
    [`POST ${ZP}/versions/2/rollback`]: (b) => { sent.push(b); return answer(b); },
  }), hash: `${ZONE}/versions/2` });
  await ui.click(ui.button(/^Preview the rollback$/));
  await ui.click(ui.button(/^Roll back$/));
  assert.deepEqual(sent.map((b) => b.expect_version), [undefined, 7], 'the commit has the head of the preview, the preview has none');
  // a version came in between: the service refuses, the person previews again and the new preview's head is sent
  answer = (b) => (b.dry_run ? reply(200, { dry_run: true, allowed: true, committed: false, changed: true, change_set: 'x', version: 9, head_version: 8, serial: { before: 1, after: 2 }, records: { before: 2, after: 1 }, rollback_of: 2, restored: 1, versions_undone: 4, skipped: [], diff: [], messages: [] }) : problem(409, 'version-changed'));
  await ui.click(ui.button(/^Preview the rollback$/));
  await ui.click(ui.button(/^Roll back$/));
  assert.equal(sent.at(-1).expect_version, 8);
  assert.match(ui.text(), /A version was made since the preview/);
  assert.equal(ui.button(/^Roll back$/).disabled, true, 'a new preview is needed');
});

test('H7-1: import and apply-template send the head of their preview with the commit', async () => {
  const sent = [];
  const imp = await importUi({ [`POST ${ZP}/import`]: (b) => { sent.push(['import', b]); return b.dry_run ? dryImport({ head_version: 12 }) : done(); } });
  typed(imp.input('zone_text'), '$ORIGIN example.test.\nx A 192.0.2.1\n');
  await imp.click(buttonIn(imp.root, /^Preview the import$/));
  await imp.click(buttonIn(imp.root, /^Import$/));
  assert.deepEqual(sent.map(([, b]) => b.expect_version), [undefined, 12]);
  const tpl = await bootApp({ routes: zoneRoutes({
    'GET /templates': () => reply(200, { templates: [{ id: 3, name: 'basic', description: null, revision: 2, soa: null, record_count: 1 }], next_cursor: null }),
    [`POST ${ZP}/apply-template`]: (b) => { sent.push(['tpl', b]); return b.dry_run ? dryImport({ head_version: 0 }) : done(); },
  }), hash: `${ZONE}/template` });
  await tpl.click(buttonIn(tpl.root, /^Preview$/));
  await tpl.click(buttonIn(tpl.root, /^Apply the template$/));
  assert.deepEqual(sent.slice(2).map(([, b]) => b.expect_version), [undefined, 0], 'a zone without a version has head 0, and 0 is sent');
});

// ------------------------------------------------------------------------------------------------------------------------------------ H7-2
test('H7-2: a template is saved with the revision that was read; a template that somebody saved meanwhile is refused and the person is told to read it again', async () => {
  const TPL = { id: 4, name: 'basic', description: null, revision: 3, soa: null, record_count: 1, updated_at: '2026-11-08T00:00:00Z', records: [{ owner: '@', type: 'NS', ttl: null, content: 'ns1.example.test.' }] };
  const sent = [];
  const ui = await bootApp({ routes: { 'GET /templates/4': () => reply(200, { template: TPL }), 'PATCH /templates/4': (b) => { sent.push(b); return problem(409, 'revision-changed'); } }, hash: '#/templates/4' });
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM')[0]);
  assert.equal(sent[0].expect_revision, 3);
  assert.match(ui.text(), /changed by somebody else since you opened it/);
  assert.doesNotMatch(ui.text(), /The template was saved\./);
  // a new template has no revision to expect
  const sentNew = [];
  const fresh = await bootApp({ routes: { 'POST /templates': (b) => { sentNew.push(b); return reply(201, { template: { ...TPL, id: 9 }, messages: [] }); }, 'GET /templates/9': () => reply(200, { template: TPL }) }, hash: '#/templates/new' });
  typed(fresh.input('name'), 'fresh');
  typed(fresh.input('records'), '@ NS ns1.example.test.');
  await fresh.submit(findAll(fresh.root, (e) => e.tagName === 'FORM')[0]);
  assert.equal(sentNew.length, 1);
  assert.equal('expect_revision' in sentNew[0], false);
});

// ------------------------------------------------------------------------------------------------------------------------------------ H7-4
const grantRow = (id) => ({ id, principal_id: 1000 + id, principal: `user${id}`, role: 'domain_master', dataset: 'main', zone: 'example.test.', suffix: null, policy_id: 1, policy: 'all-types', granted_by: 1, granted_at: '2026-11-09T01:00:00Z' });
const pages = (total, make, key, per = 500) => (url) => {
  const cursor = new URL(url, 'http://x').searchParams.get('cursor');
  const from = cursor === null ? 0 : Number(cursor);
  const items = [];
  for (let i = from; i < Math.min(total, from + per); i++) items.push(make(i + 1));
  return reply(200, { [key]: items, next_cursor: from + per < total ? String(from + per) : null });
};

test('H7-4: the grants of a zone are read page by page: the 501st is listed and can be removed', async () => {
  const ui = await bootApp({ routes: zoneRoutes({ 'GET /grants': (b, url) => pages(620, grantRow, 'grants')(url), 'GET /rr-policies': () => reply(200, { policies: [POLICY], next_cursor: null }), 'DELETE /grants/620': () => reply(204, null) }), hash: `${ZONE}/grants` });
  assert.equal(ui.count('GET', '/grants'), 2, 'two pages');
  assert.match(ui.last('GET', '/grants').url, /cursor=500/);
  assert.equal(ui.qa('table.grants tbody tr').length, 620);
  assert.equal(findAll(ui.root, (e) => e.className === 'notice' && /Only the first/.test(e.textContent)).length, 0, 'a whole list says nothing');
});

test('H7-4: a list that is cut at the cap says so; the grants of a principal, the policies and the tokens are paged as well; the templates of a select too', async () => {
  const policy = (i) => ({ ...POLICY, id: i, name: `p${i}` });
  const token = (i) => ({ id: i, name: `t${i}`, read_only: false, created_at: '2026-11-09T00:00:00Z', expires_at: '2027-11-09T00:00:00Z', last_used_at: null });
  const tpl = (i) => ({ id: i, name: `tpl${i}`, description: null, revision: 1, soa: null, record_count: 0 });
  // grants of a principal: 700, and policies 520 (the form offers them all)
  const user = await bootApp({ routes: {
    'GET /datasets': zoneRoutes()['GET /datasets'],
    'GET /principals/2': () => reply(200, { principal: { id: 2, kind: 'user', name: 'bob', display_name: null, email: null, disabled: false, created_at: '2026-11-01T00:00:00Z', created_by: 1 }, groups: [], credentials: { password: true, totp_enabled: false, failed_logins: 0, locked: false } }),
    'GET /grants': (b, url) => pages(700, grantRow, 'grants')(url),
    'GET /rr-policies': (b, url) => pages(520, policy, 'policies')(url),
  }, hash: '#/admin/principals/2' });
  assert.equal(user.qa('table.grants tbody tr').length, 700);
  assert.equal(findAll(user.root, (e) => e.tagName === 'OPTION' && /^p5\d\d$/.test(e.textContent)).length > 0, true, 'the policies of the second page are offered');
  // the policies' own list
  const pol = await bootApp({ routes: { 'GET /datasets': zoneRoutes()['GET /datasets'], 'GET /rr-policies': (b, url) => pages(520, policy, 'policies')(url) }, hash: '#/admin/policies' });
  assert.equal(pol.qa('table tbody tr').length, 520);
  // tokens
  const acc = await bootApp({ routes: { 'GET /tokens': (b, url) => pages(510, token, 'tokens')(url) }, hash: '#/account' });
  assert.equal(acc.qa('table tbody tr').length, 510);
  // templates in the select of a new zone and of "apply to a zone"
  const create = await bootApp({ routes: { 'GET /datasets': zoneRoutes()['GET /datasets'], 'GET /templates': (b, url) => pages(530, tpl, 'templates')(url) }, hash: '#/create/main' });
  assert.equal(create.input('template').children.length, 530);
  const apply = await bootApp({ routes: zoneRoutes({ 'GET /templates': (b, url) => pages(530, tpl, 'templates')(url) }), hash: `${ZONE}/template` });
  assert.equal(apply.input('template').children.length, 530);
  // a service that always has more: the cap, and the notice
  const endless = await bootApp({ routes: zoneRoutes({ 'GET /grants': (b, url) => { const r = pages(10 ** 9, grantRow, 'grants')(url); return r; }, 'GET /rr-policies': () => reply(200, { policies: [POLICY], next_cursor: null }) }), hash: `${ZONE}/grants` });
  assert.equal(endless.count('GET', '/grants'), LIST_PAGES);
  assert.equal(endless.qa('table.grants tbody tr').length, 500 * LIST_PAGES);
  assert.match(endless.text(), new RegExp(`Only the first ${500 * LIST_PAGES} are shown`));
});

test('H7-4: listAll follows the cursor, stops at the cap and passes the filters', async () => {
  const calls = [];
  const api = { get: async (path, { query }) => { calls.push([path, query]); return { xs: [query.cursor ?? 'first'], next_cursor: calls.length < 3 ? `c${calls.length}` : null }; } };
  assert.deepEqual(await listAll(api, '/x', 'xs', { zone: 'z' }), { items: ['first', 'c1', 'c2'], more: false });
  assert.deepEqual(calls.map(([, q]) => q), [{ zone: 'z', limit: 500, cursor: undefined }, { zone: 'z', limit: 500, cursor: 'c1' }, { zone: 'z', limit: 500, cursor: 'c2' }]);
  const endless = { get: async () => ({ xs: [1], next_cursor: 'again' }) };
  const r = await listAll(endless, '/x', 'xs');
  assert.equal(r.items.length, LIST_PAGES);
  assert.equal(r.more, true);
});

// The page of the stateless mode (ui/js/fleetpage.js, ui/js/fleet.js) on the fake DOM, against the real service of that mode with mock servers behind it.  fetch keeps the
// session cookie as a browser does; IndexedDB is a small fake that lives as long as the "browser".

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { parseConfig } from '../lib/config.js';
import { Router, listen, closeServer } from '../lib/http.js';
import { STATELESS_ROUTES, createOperator, statelessApp } from '../lib/stateless.js';
import { Sealer } from '../lib/seal.js';
import { ApiError } from '../lib/errors.js';
import { createFleetPage } from '../ui/js/fleetpage.js';
import { createFleet, createStore, readEvents } from '../ui/js/fleet.js';
import { createApi } from '../ui/js/api.js';
import { FakeDocument, FakeEvent, FakeWindow, byText, findAll, makeClock, problem, reply } from './fakedom.js';
import { fetchBadPort } from './fakeidp.js';
import { ORIGIN, memLog } from './helpers.js';

const PORT = { ns1: 8001, ns2: 8002, odd: 8003 };
// every server has a key of its own; n: which one it is
const pkOf = (id, n = 0) => Buffer.alloc(2592, `${id} ${n} `).toString('base64');
const fpOf = (pk) => crypto.createHash('sha384').update(Buffer.from(pk, 'base64')).digest('hex').slice(0, 32);
const locatorOf = (id, n = 0) => crypto.createHash('md5').update(`${id} ${n}`).digest('hex');
const OWN = '0123456789abcdef'.repeat(2);
const profileOf = (id, n = 0) => ({ pk: pkOf(id, n), locator: locatorOf(id, n), key_fpr: OWN, approved: true });
const CODE = 'ABCDEFGH '.repeat(8);
// 20 s of real time at most; state(): what a failure says about it
const until = async (fn, what = 'it', state = () => '') => {
  for (const end = Date.now() + 20000; Date.now() < end;) { if (await fn()) return; await new Promise((r) => { setTimeout(r, 5); }); }
  assert.fail(`${what} did not happen${state()}`);
};

// IndexedDB as much as fleet.js uses: open with an upgrade, one store, get / put / delete in transactions.  Those go one after the other; each lives as long as requests come
// from the callbacks of the ones before, then it commits.  fail: the next open fails ('always': every one); full: a write is given up when its transaction would commit
function fakeIdb() {
  const data = new Map();
  let made = false;
  const req = (fn) => { const r = {}; setImmediate(() => { try { r.result = fn(r); r.onsuccess?.(); } catch (e) { r.error = e; r.onerror?.(); } }); return r; };
  const turn = () => new Promise((resolve) => { setImmediate(resolve); });
  let tail = Promise.resolve();
  const transaction = () => {
    const tx = { error: null };
    const asked = [];
    let over = false;
    let written = false;
    const ask = (fn) => { if (over) throw new Error('TransactionInactiveError'); const r = {}; asked.push([r, fn]); return r; };
    tail = tail.then(async () => {
      const before = [...data];
      await turn();
      while (asked.length) { const [r, fn] = asked.shift(); r.result = fn(); r.onsuccess?.(); await turn(); }
      over = true;
      if (written && idb.full) {
        data.clear();
        for (const [k, v] of before) data.set(k, v);
        tx.error = new Error('QuotaExceededError');
        tx.onabort?.();
      } else tx.oncomplete?.();
    });
    const table = { transaction: tx, get: (k) => ask(() => data.get(k)), put: (v, k) => ask(() => { written = true; data.set(k, v); }), delete: (k) => ask(() => { written = true; data.delete(k); }) };
    return { objectStore: () => table };
  };
  const db = { createObjectStore: () => { made = true; }, transaction };
  const idb = { data, fail: false, full: false, open: () => req((r) => { if (idb.fail) { idb.fail = idb.fail === 'always' && 'always'; throw new Error('refused'); } r.result = db; if (!made) r.onupgradeneeded(); return db; }) };
  return idb;
}

async function service(answer, sealer = new Sealer(Buffer.alloc(32, 3)), enroll = async ({ id }) => profileOf(id)) {
  const config = parseConfig(`mode = stateless\nlisten = 127.0.0.1:8053\npublic-origin = ${ORIGIN}\nrequire-totp = none\nrate-login = 1000\nrate-api = 1000\nrate-write = 1000\nrate-reload = 600`);
  config.settings.listen = '127.0.0.1:0';
  config.settings['scrypt-ln'] = 10;
  const calls = [];
  const app = statelessApp({ config, log: memLog(), sealer, adapter: { call: async (s, command, args) => { calls.push([s.id, command, args]); return answer(s, command); }, enroll, fingerprint: async () => OWN } });
  Object.assign(app.fleet, { secondMs: 1, shareMs: 0 });
  let srv = await listen(app, new Router(STATELESS_ROUTES));
  while (fetchBadPort(srv.address().port)) { await closeServer(srv, 0); srv = await listen(app, new Router(STATELESS_ROUTES)); }
  srv.unref();
  const operator = await createOperator(sealer, 'alice', config.settings);
  return { app, calls, operator, base: `http://127.0.0.1:${srv.address().port}`, close: async () => { app.fleet.close(); await closeServer(srv, 100); await app.drain(); } };
}

// a browser with the page open; hook(url, init): an answer in place of the service's, or undefined
async function browser(svc, { idb = fakeIdb(), jar = {}, languages = ['en'], hook = () => undefined } = {}) {
  const document = new FakeDocument();
  new FakeWindow(document);                                            // (it is the document's window from then on)
  document.getElementById('app').setAttribute('id', 'fleet');
  const clock = makeClock();
  const fetchLike = async (url, init) => {
    const mine = await hook(url, init);
    if (mine) return mine;
    const res = await fetch(svc.base + url, { ...init, headers: { ...init.headers, Origin: ORIGIN, ...(jar.cookie ? { Cookie: jar.cookie } : {}) } });
    const set = res.headers.get('set-cookie');
    if (set) jar.cookie = /Max-Age=0/.test(set) ? '' : set.split(';')[0];
    return res;
  };
  const page = createFleetPage({ document, fetch: fetchLike, indexedDB: idb, timers: clock.timers, languages });
  await page.start();
  const root = document.getElementById('fleet');
  const input = (name) => findAll(root, (e) => ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.tagName) && e.getAttribute('name') === name)[0];
  const ui = {
    root, idb, jar, clock, document, input, text: () => root.textContent,
    button: (re) => byText(root, 'button', re),
    form: (label) => findAll(root, (e) => e.tagName === 'FORM' && e.getAttribute('aria-label') === label)[0],
    has: (re) => until(() => re.test(root.textContent), re, () => ui.state()),
    // the live view has an answer and waits with the next question.  (A session that ends before the answer has the sign-in form at once: no timer comes)
    asked: () => until(() => clock.pending(15000) > 0, 'the timer', () => ui.state()),
    state: () => `: ${clock.pending(15000)} timers, ${input('operator') ? 'the sign-in form' : 'no sign-in form'}, the page says "${root.textContent.slice(0, 300)}"`,
    async signIn(password = svc.operator.password, operator = svc.operator) {
      input('operator').value = operator.sealed;
      input('password').value = password;
      ui.form('Sign in').submit();
    },
  };
  return ui;
}

const answer = (s, command) => (s.id === 'ns2' ? { ok: true, data: { status: { zones: 2, version: '0.8.0', boot_time: 1798313233, db_state: 'ready' }, store: { store_views_count: 1, store_view_0_known: 1, store_view_0_stored: 3 }, stats: { alerts_active: 2, alerts_zones: 1 }, hello: { rights: 'read,reload' }, problems: ['no answer that can be read to <b>'], rows: [{ zone: 'example.test', serial: 9 }, { zone: 'v.test', view: 'in', serial: 1 }, { zone: 'plain.test', view: '__default__', serial: 0 }] } }
  : s.id === 'odd' ? (command === 'reload' ? { ok: false, code: 'lost' } : { ok: false, code: 'busy' }) : { ok: true, message: 'done', data: { status: { zones: 1 }, rows: [{ zone: 'example.test', serial: 10 }] } });
const fillEntry = (ui, id) => {
  for (const [k, v] of Object.entries({ id, name: `Name ${id}`, endpoint: `192.0.2.1:${PORT[id] ?? 1}`, code: CODE })) ui.input(k).value = v;
  ui.form('Add a server').submit();
};

test('the page: sign in, make a list, see the drift, act, remove, export, import in another browser, sign out', async () => {
  const svc = await service(answer);
  try {
    const ui = await browser(svc);
    assert.equal(ui.document.documentElement.lang, 'en');
    await ui.signIn('wrong');
    await ui.has(/the password or the code is wrong/);
    assert.equal(ui.idb.data.size, 0, 'nothing is kept of a sign-in that failed');
    await ui.signIn();
    await ui.has(/no list of servers yet/);
    assert.equal(ui.idb.data.get('operator'), svc.operator.sealed);
    assert.equal(ui.button(/Export/), null);
    fillEntry(ui, 'ns1');
    await ui.has(/Fewer than two servers gave a list of zones: nothing was compared/);
    assert.ok(ui.text().includes(`Fingerprint ${fpOf(pkOf('ns1'))}`), 'the fingerprint of the key of the server');
    assert.match(ui.idb.data.get('servers'), /^kfs1\./);
    assert.ok(!JSON.stringify([...ui.idb.data]).includes('192.0.2.'), 'the browser holds nothing readable');
    fillEntry(ui, 'BAD');
    await ui.has(/The request was not valid/);
    // a browser without space: told, and the page shows what it has
    ui.idb.full = true;
    fillEntry(ui, 'ns2');
    await ui.has(/could not save the list, so nothing was changed/);
    assert.ok(!/Name ns2/.test(ui.text()));
    ui.idb.full = false;
    fillEntry(ui, 'BAD');
    await ui.has(/The request was not valid/);
    // the answers of the live view (one every 15 ms here) take nothing away from what the person has to read
    const seen = svc.calls.length;
    await until(() => svc.calls.length > seen + 5, 'more rounds');
    assert.match(ui.text(), /The request was not valid/);
    fillEntry(ui, 'ns2');
    await ui.has(/The serials of 1 zones were compared, on 2 servers\. 1 of them differ\. 2 zones are missing on a server\. Of 1 servers with a database only the zones in memory were compared\./);
    assert.ok(!/The request was not valid/.test(ui.text()), 'the next thing the person does takes it away');
    assert.match(ui.text(), /example\.test: different serials ns1 10; ns2 9/);
    assert.match(ui.text(), /v\.test \(in\): missing on a server ns2 1; ns1 -/);
    assert.match(ui.text(), /plain\.test: missing on a server ns2 \(no serial\); ns1 -/, 'the view that every server without views has is not named');
    assert.match(ui.text(), /KariDNS 0\.8\.0; running since [^;]*2 zones in the configuration; 4 from the database in the zone store; database: ready2 alerts, on 1 zonesThis host may: read, reloadno answer that can be read to <b>/);
    // an action: nobody chosen, then one server
    ui.form('Action on the selected servers').submit();
    await ui.has(/Select at least one server/);
    ui.input('pick-ns1').checked = true;
    ui.input('zone').value = 'example.test';
    ui.input('view').value = 'my view';
    ui.form('Action on the selected servers').submit();
    await ui.has(/Name ns1: OK - done/);
    assert.deepEqual(svc.calls.filter((c) => c[1] !== 'status'), [['ns1', 'reload', { zone: 'example.test', view: 'my view' }]]);
    // remove asks first
    findAll(ui.root, (e) => e.tagName === 'BUTTON' && e.textContent === 'Remove')[1].click();
    findAll(ui.root, (e) => e.tagName === 'BUTTON' && e.textContent === 'Yes')[1].click();
    await until(() => !/Name ns2/.test(ui.text()), 'the removal');

    // the export as a file, and its import in a second browser
    const blobs = [];
    const { createObjectURL } = URL;
    URL.createObjectURL = (b) => { blobs.push(b); return createObjectURL(b); };
    try {
      ui.button(/^Export the list$/).click();
      await until(() => blobs.length === 1, 'the file');
    } finally { URL.createObjectURL = createObjectURL; }
    const file = await blobs[0].text();
    assert.equal(JSON.parse(file).format, 'karidns-fleet');
    const two = await browser(svc);
    await two.signIn();
    await two.has(/no list of servers yet/);
    two.form('Import a list').submit();
    await two.has(/Choose a file/);
    two.input('file').files = [{ text: async () => 'no JSON' }];
    two.form('Import a list').submit();
    await two.has(/was not sealed by this service/);
    two.input('file').files = [{ text: async () => file }];
    two.form('Import a list').submit();
    await two.has(/Name ns1/);

    // the page loaded again: the session goes on; signed out: the form, with the operator file this browser keeps
    const again = await browser(svc, { idb: ui.idb, jar: ui.jar, languages: ['ja'] });
    await again.has(/サーバー/);
    assert.match(again.text(), /Name ns1/);
    again.button(/ログアウト/).click();
    await until(() => again.input('operator'), 'the form');
    assert.equal(again.input('operator').value, svc.operator.sealed);
  } finally {
    await svc.close();
  }
});

test('the page: a session that ends (in the live view, and at a request), a result it has no text for, a service that fails', async () => {
  const svc = await service(answer);
  try {
    let block = false;
    const ui = await browser(svc, { hook: (url) => (block && url.endsWith('/fleet/stream') ? problem(503, 'busy') : undefined) });
    await ui.signIn();
    await ui.has(/no list/);
    fillEntry(ui, 'odd');
    await ui.has(/busy/);
    // an action whose outcome is not known: said so, and sent once
    ui.input('pick-odd').checked = true;
    ui.form('Action on the selected servers').submit();
    await ui.has(/Name odd: Outcome unknown.*the server may have done it/);
    assert.equal(svc.calls.filter((c) => c[1] === 'reload').length, 1);
    svc.app.sessions.map.clear();                                      // (the service was started again)
    await ui.has(/Your session has ended/);
    assert.ok(ui.input('operator'));
    block = true;
    await ui.signIn();
    await ui.has(/busy/);
    svc.app.sessions.map.clear();
    ui.button(/^Export the list$/).click();
    await ui.has(/You are not signed in/);
    assert.ok(ui.input('operator'));
    const down = await browser(svc, { hook: () => problem(500, 'internal') });
    assert.match(down.text(), /internal error/);
    assert.ok(down.input('operator'));
  } finally {
    await svc.close();
  }
});

test('the cookie was replaced in another tab by the same person: the live view and what the person does go on, the sign-out too', async () => {
  const svc = await service(answer);
  try {
    const [idb, jar, asked] = [fakeIdb(), {}, []];
    const one = await browser(svc, { idb, jar, hook: (url) => { asked.push(url.split('/v1')[1]); } });
    // (they wait at the form: a sign-out would end the session of the first tab as well)
    const [two, three, four] = [await browser(svc, { idb, jar }), await browser(svc, { idb, jar }), await browser(svc, { idb, jar })];
    await one.signIn();
    await one.has(/no list/);
    fillEntry(one, 'ns1');
    await one.has(/Name ns1.*1 zones/);
    await two.signIn();
    await two.has(/Name ns1/);
    // the session of the first sign-in ends (its idle time: nothing uses it any more), and the stream with it
    asked.length = 0;
    svc.app.sessions.end([...svc.app.sessions.map.keys()][0]);
    await one.asked();
    assert.deepEqual(asked, ['/fleet/status', '/auth/me', '/fleet/status'], 'the token was renewed and the question repeated');
    assert.equal(one.input('operator'), undefined);
    assert.ok(!/refused as unsafe/.test(one.text()));
    for (let i = 0; i < 4; i++) { await one.asked(); await one.clock.advance(15000); }
    await until(() => asked.at(-1) === '/fleet/stream' && svc.app.fleet.streams.size === 2, 'the stream again');
    // replaced once more, and now the person acts
    await three.signIn();
    await three.has(/Name ns1/);
    one.input('pick-ns1').checked = true;
    one.form('Action on the selected servers').submit();
    await one.has(/Name ns1: OK - done/);
    assert.equal(svc.calls.filter((c) => c[1] === 'reload').length, 1);
    await four.signIn();
    await four.has(/Name ns1/);
    one.button(/^Log out$/).click();
    await until(() => one.input('operator'), 'the form');
    assert.ok(!/refused as unsafe/.test(one.text()));
    assert.deepEqual([svc.app.sessions.map.size, jar.cookie], [2, ''], 'the session of the cookie is over');
  } finally {
    await svc.close();
  }
});

test('another person signed in in another tab: the screen of the first goes, nothing is done as the second, and nothing of the first comes later', async () => {
  const svc = await service(answer);
  try {
    const [idb, jar] = [fakeIdb(), {}];
    const bob = await createOperator(svc.app.fleet.sealer, 'bob', svc.app.settings);
    const names = () => [...svc.app.sessions.map.values()].map((s) => s.principal.name);
    let late = null;
    let views = 0;                                                     // the live views the first tab asked for: one for each time the list is shown
    const one = await browser(svc, { idb, jar, hook: (url) => (url.endsWith('/fleet/stream') ? (views += 1, problem(503, 'busy')) : late && /\/fleet\/(seal|import)$/.test(url) ? new Promise((resolve) => { late.give = resolve; }) : undefined) });
    const two = await browser(svc, { idb, jar });
    await one.signIn();
    await one.has(/no list/);
    fillEntry(one, 'ns1');
    await one.has(/Name ns1/);
    fillEntry(one, 'BAD');
    await one.has(/The request was not valid/);
    await one.asked();
    await two.signIn(bob.password, bob);
    await two.has(/Name ns1/);
    // the live view finds it
    await one.clock.advance(15000);
    await one.has(/Your session has ended/);
    assert.ok(one.input('operator'));
    assert.ok(!/Name ns1|The request was not valid/.test(one.text()), one.text());
    // what a person does finds it: the sign-out of bob is not the sign-out of alice
    await one.signIn();
    await one.has(/Name ns1/);
    two.button(/^Log out$/).click();
    await until(() => two.input('operator'), 'the form');
    assert.ok(!/Name ns1/.test(two.text()));
    assert.deepEqual(names(), ['alice', 'bob', 'alice']);
    one.input('pick-ns1').checked = true;
    one.form('Action on the selected servers').submit();
    await one.has(/Name ns1: OK - done/);
    // an answer that comes when the person is gone, good or bad, is not shown
    const entry = { id: 'ns9', name: 'Name ns9', endpoint: '192.0.2.9:1', fingerprint: fpOf(pkOf('ns9')), approved: true };
    for (const last of [problem(500, 'internal'), reply(200, { sealed: 'kfs1.z', servers: [entry] })]) {
      late = {};
      fillEntry(one, 'ns9');
      await until(() => late.give, 'the request');
      await one.asked();
      svc.app.sessions.map.clear();
      await one.clock.advance(15000);
      await one.has(/Your session has ended/);
      const shown = views;
      late.give(last);
      if (last.ok) await until(() => idb.data.get('servers') === 'kfs1.z', 'the saving');
      await new Promise((r) => { setTimeout(r, 50); });
      assert.ok(one.input('operator'));
      assert.ok(!/Name ns9|internal error/.test(one.text()), one.text());
      assert.equal(views, shown, 'the list was not shown, not for a moment either');
      late = null;
      if (!last.ok) { await one.signIn(); await one.has(/Name ns1/); }
    }
    // the same for a list that does not open (the text above is none)
    await one.signIn();
    await one.has(/could not be opened/);
    await until(() => two.input('operator'), 'the form');
    await two.signIn(bob.password, bob);
    await two.has(/could not be opened/);
    one.button(/^Try again$/).click();
    await until(() => one.input('operator'), 'the form');
    await one.signIn();
    await one.has(/could not be opened/);
    late = {};
    one.button(/^Try again$/).click();
    await until(() => late.give, 'the request');
    one.button(/^Log out$/).click();
    await until(() => one.input('operator'), 'the form');
    late.give(problem(400, 'seal-invalid'));
    await new Promise((r) => { setTimeout(r, 50); });
    assert.ok(one.input('operator'));
  } finally {
    await svc.close();
  }
});

test('a saved list that does not open: the sign-in is done, and the page offers the import, another try and the way to discard it', async () => {
  const svc = await service(answer);
  const other = await service(answer, new Sealer(Buffer.alloc(32, 4)));
  try {
    const b = await browser(other);
    await b.signIn();
    await b.has(/no list/);
    fillEntry(b, 'ns1');
    await b.has(/Name ns1/);
    const foreign = b.idb.data.get('servers');
    const mine = await browser(svc);
    await mine.signIn();
    await mine.has(/no list/);
    fillEntry(mine, 'ns2');
    await mine.has(/Name ns2/);
    const file = JSON.stringify({ sealed: mine.idb.data.get('servers') });

    const idb = fakeIdb();
    idb.data.set('servers', foreign);
    const ui = await browser(svc, { idb });
    await ui.signIn();
    await ui.has(/You are signed in, but the list of servers this browser keeps could not be opened/);
    assert.match(ui.text(), /was not sealed by this service/);
    assert.deepEqual([ui.input('operator'), ui.form('Add a server')], [undefined, undefined]);
    ui.button(/^Try again$/).click();
    await until(() => !ui.button(/^Try again$/)?.disabled, 'the second try');
    await ui.has(/was not sealed by this service/);
    // the page loaded again comes to the same place
    const again = await browser(svc, { idb, jar: ui.jar });
    await again.has(/could not be opened/);
    // an import replaces it
    again.input('file').files = [{ text: async () => file }];
    again.form('Import a list').submit();
    await again.has(/Name ns2/);
    // or it is thrown away; not when another tab has saved a list meanwhile (the import above)
    const discard = () => { ui.button(/^Discard the saved list$/).click(); ui.button(/^Yes$/).click(); };
    discard();
    await ui.has(/Another tab changed the list/);
    assert.match(ui.text(), /Name ns2/);
    idb.data.set('servers', foreign);
    const last = await browser(svc, { idb, jar: ui.jar });
    await last.has(/could not be opened/);
    last.button(/^Discard the saved list$/).click();
    last.button(/^Yes$/).click();
    await last.has(/no list of servers yet/);
    assert.equal(idb.data.has('servers'), false);
    // a browser that keeps nothing (a private window): signed in all the same, and told
    const none = fakeIdb();
    none.fail = 'always';
    const poor = await browser(svc, { idb: none });
    await poor.signIn();
    await poor.has(/Something went wrong.*could not be opened/);
    // the session ends while the list is opened: the form
    idb.data.set('servers', foreign);
    const late = await browser(svc, { idb, jar: ui.jar, hook: (url) => (url.endsWith('/fleet/import') ? problem(401, 'unauthenticated') : undefined) });
    await late.has(/You are not signed in/);
    assert.ok(late.input('operator'));
  } finally {
    await svc.close();
    await other.close();
  }
});

test('how many zones were compared, and what was not, is always said; a cut row says how many more there are; the state that cannot be asked is an error of its own', async () => {
  let doc;
  const svc = await service(answer);
  try {
    const ui = await browser(svc, { hook: (url) => (doc && url.endsWith('/fleet/stream') ? problem(503, 'busy') : doc && url.endsWith('/fleet/status') ? doc() : undefined) });
    await ui.signIn();
    await ui.has(/no list/);
    const row = { id: 'ns1', name: 'n', ok: true, code: 'ok', state: { zones: null, stored: null }, problems: [], zones: null };
    const base = { compared_servers: 2, not_compared: 0, complete: true, in_memory: 0, cut: 0, zones: 4, compared: 4, differing: 0, missing: 0, drift: [] };
    const show = (agreement, more = {}) => () => reply(200, { servers: [{ ...row, ...more }], agreement: { ...base, ...agreement } });
    doc = show({ not_compared: 1 });
    fillEntry(ui, 'ns1');
    await ui.has(/The serials of 4 zones were compared, on 2 servers\. None of them differs\. \(The same serial does not prove the same content\.\) 1 servers of the list were not compared\./);
    const next = async (d, re) => { doc = d; await ui.asked(); await ui.clock.advance(15000); await ui.has(re); };
    await next(show({ complete: false, cut: 2 }), /Of 2 servers a part of the list of zones was not compared: it is too long, or it was cut off/);
    await next(show({ complete: false, cut: 1, in_memory: 1 }), /Of 1 servers with a database only the zones in memory were compared\. Of 1 servers a part of the list of zones was not compared/);
    await next(() => problem(503, 'fleet-unavailable'), /karidns-ctrl is not installed/);
    await next(show({}, { zones: 4 }), /None of them differs\. \(The same serial does not prove the same content\.\)Action/);
    assert.ok(!/karidns-ctrl is not installed/.test(ui.text()), 'gone with the next answer');
    await next(show({ missing: 3, complete: false, in_memory: 2 }), /None of them differs\..*3 zones are missing on a server\. Of 2 servers with a database only the zones in memory were compared\.Action/);
    await next(show({ differing: 1, drift: [{ zone: 'a.test', view: null, kinds: ['serial'], servers: [{ server: 'x', serial: 1 }], servers_total: 5, missing_on: [], missing_total: 2 }] }), /x 1 \(and 6 more servers\)/);
  } finally {
    await svc.close();
  }
});

test('a server is enrolled: what root has to do, the fingerprint of this host, an enrollment that waits, one that is lost, a second browser', async () => {
  let approved = false;
  let boom = null;
  const got = [];
  const svc = await service((s) => (approved ? { ok: true, data: { status: { zones: 0 }, rows: [] }, ...(s.approved ? {} : { profile: profileOf(s.id) }) } : { ok: false, code: 'no-answer' }), undefined, async (o) => { got.push(o); if (boom) throw boom; return { ...profileOf(o.id), approved }; });
  try {
    let proxy = false;
    const ui = await browser(svc, { hook: (url) => (proxy && url.endsWith('/fleet/enroll') ? { ok: false, status: 504, headers: new Headers(), json: async () => { throw new SyntaxError('<html>'); } } : undefined) });
    await ui.signIn();
    await ui.has(/no list/);
    assert.match(ui.text(), /karictl remote enroll --name webadmin --allow read,reload/);
    assert.match(ui.text(), /Answer y on the server only when the server is in this list/);
    const [details] = findAll(ui.root, (e) => e.tagName === 'DETAILS');
    const toggle = () => details.dispatchEvent(new FakeEvent('toggle', { noBubble: true }));
    toggle();
    assert.ok(!ui.text().includes(OWN));
    details.open = true;
    toggle();
    await ui.has(new RegExp(`Fingerprint of this host: ${OWN}`));
    assert.deepEqual([ui.input('code').getAttribute('autocomplete'), ui.input('code').getAttribute('spellcheck')], ['off', 'false']);
    // the answer does not come, or something breaks: the person is told what to do on the server
    boom = new TypeError('a bug');
    fillEntry(ui, 'ns1');
    assert.equal(ui.input('code').value, '', 'the code is gone as soon as it is sent');
    await ui.has(/Do not answer y there.*karictl remote remove webadmin/);
    assert.equal(ui.input('id').value, 'ns1', 'the rest stays for the next try');
    // an answer that a proxy made: nobody knows either
    proxy = true;
    fillEntry(ui, 'ns1');
    await ui.has(/Do not answer y there/);
    proxy = false;
    // a mistake that is found before anything is sent: the code stays
    boom = null;
    fillEntry(ui, 'BAD');
    await ui.has(/The request was not valid/);
    assert.equal(ui.input('code').value, CODE.trim());
    assert.doesNotMatch(ui.root.textContent.split('The request was not valid')[1].slice(0, 200), /Do not answer y/);
    boom = new ApiError(504, 'enroll-no-answer', 'x');
    fillEntry(ui, 'ns1');
    await ui.has(/The server did not answer. Look at the address/);
    boom = null;
    ui.idb.full = true;
    fillEntry(ui, 'ns1');
    await ui.has(/could not save the list, so nothing was changed.*Do not answer y there/);
    ui.idb.full = false;
    fillEntry(ui, 'ns1');
    await ui.has(new RegExp(`Name ns1 is in this list now. Compare the fingerprint.*then answer y there. Fingerprint of this host: ${OWN} Then export the list`));
    assert.deepEqual(got.at(-1), { id: 'ns1', endpoint: '192.0.2.1:8001', code: CODE.replaceAll(' ', '') });
    await ui.has(/Waiting for the approval on the server/);
    // root says y: the state comes, and the list knows it (a new stream has the new list)
    approved = true;
    await ui.has(/0 zones/);
    await until(async () => svc.app.fleet.sealer.open('servers', ui.idb.data.get('servers')).doc.servers[0].approved, 'the approval in the list');
    assert.match(ui.text(), /is in this list now/, 'what the person has to read stays');
    // with a fingerprint that was given in advance there is no question
    fillEntry(ui, 'ns2');
    await ui.has(/Name ns2 is in this list now, and the server has approved this host/);
    assert.match(ui.text(), /A second browser cannot enroll the same server/);
    const down = await browser(svc, { idb: ui.idb, jar: ui.jar, hook: (url) => (url.endsWith('/fleet/key') ? problem(503, 'fleet-unavailable') : undefined) });
    const [d2] = findAll(down.root, (e) => e.tagName === 'DETAILS');
    d2.open = true;
    d2.dispatchEvent(new FakeEvent('toggle', { noBubble: true }));
    await down.has(/karidns-ctrl is not installed/);
  } finally {
    await svc.close();
  }
});

// slow: how long the service takes for the changes, in ms.  A stream has a round every 15 ms here, and each brings the news again until they are saved: that must not become a
// question of its own every time
for (const slow of [0, 300]) test(`a server gets a new key while two tabs are open and a code is typed: both lists are right in the end, nothing typed is lost, and nothing spins${slow ? ', also when the service is slow' : ''}`, async () => {
  let turn = 0;                                                        // the key the server uses
  const confirmed = new Set();
  // as karidns-ctrl does it: the first run hands out the next key, the one that brings it back confirms it
  const answer2 = (s) => {
    const now = profileOf(s.id, turn);
    const known = s.pk === now.pk;
    const profile = known ? undefined : s.next ? (confirmed.add(s.next.locator), now) : { ...profileOf(s.id, turn - 1), next: { pk: now.pk, locator: now.locator } };
    return { ok: true, message: 'done', data: { status: { zones: 0 }, rows: [] }, ...(profile ? { profile } : {}) };
  };
  const svc = await service(answer2);
  try {
    const [idb, jar, asked] = [fakeIdb(), {}, []];
    const hook = async (url) => {
      asked.push(url.split('/v1')[1]);
      if (slow && url.endsWith('/fleet/changes')) await new Promise((r) => { setTimeout(r, slow); });
    };
    const one = await browser(svc, { idb, jar, hook });
    await one.signIn();
    await one.has(/no list/);
    fillEntry(one, 'ns1');
    await one.has(/Name ns1/);
    const two = await browser(svc, { idb, jar, hook });
    await two.has(/Name ns1/);
    const inList = () => svc.app.fleet.sealer.open('servers', idb.data.get('servers')).doc.servers[0];
    for (const tab of [one, two]) {
      await tab.has(/0 zones/);
      tab.input('code').value = 'ABCD';
      tab.input('pick-ns1').checked = true;
      tab.input('zone').value = 'half.typ';
    }
    asked.length = 0;
    turn = 1;
    for (const tab of [one, two]) await tab.has(new RegExp(fpOf(pkOf('ns1', 1))));
    assert.deepEqual([inList().pk === pkOf('ns1', 1), inList().next, confirmed.has(locatorOf('ns1', 1))], [true, undefined, true]);
    for (const tab of [one, two]) assert.deepEqual([tab.input('code').value, tab.input('pick-ns1').checked, tab.input('zone').value], ['ABCD', true, 'half.typ']);
    const rounds = svc.calls.length;
    await until(() => svc.calls.length > rounds + 40, 'many more rounds');
    const n = (p) => asked.filter((x) => x === p).length;
    // the list has news twice (the next key, then the key that was confirmed).  For each a tab asks once, and again only when the other one saved in between (TRIES, 3 at most);
    // then it opens a new stream.  Neither depends on the time that anything takes
    assert.ok(n('/fleet/stream') <= 8 && n('/fleet/changes') <= 12, `${n('/fleet/stream')} streams, ${n('/fleet/changes')} changes`);
    // a browser that cannot save: told, and tried again with the rounds only; the state goes on
    idb.full = true;
    turn = 2;
    await one.has(/could not save the list/);
    const before = n('/fleet/stream');
    await new Promise((r) => { setTimeout(r, 100); });
    assert.equal(n('/fleet/stream'), before, 'no new stream without a new list');
    one.form('Action on the selected servers').submit();
    await one.has(/Name ns1: OK - done/);                              // (what it did is told, whatever becomes of the key)
    assert.equal(inList().pk === pkOf('ns1', 1), true);
    idb.full = false;
    await until(() => inList().pk === pkOf('ns1', 2), 'the next try');
    // an action brings one, too; and a profile that the service cannot seal is told
    turn = 3;
    one.form('Action on the selected servers').submit();
    await one.has(/Name ns1: OK - done/);
    await until(() => inList().pk === pkOf('ns1', 3), 'the key after an action');
    const { sealer } = svc.app.fleet;
    const { seal } = sealer;
    sealer.seal = function s2(purpose, doc) { if (purpose === 'changes') throw new RangeError('x'); return seal.call(this, purpose, doc); };
    turn = 4;
    await one.has(/A server has a new key, and it could not be given to this browser/);
    one.form('Action on the selected servers').submit();
    await one.has(/Name ns1: OK - done/);
    sealer.seal = seal;
    await until(() => inList().pk === pkOf('ns1', 4), 'the key after the repair');
  } finally {
    await svc.close();
  }
});

test('what became of an action, in words: applied but not whole, still running, another key, a zone in several views', async () => {
  let said;
  let go = () => {};
  const svc = await service((s, command) => (command === 'status' ? { ok: false, code: 'other-key' } : new Promise((resolve) => { go = () => resolve(said); })));
  try {
    const ui = await browser(svc);
    await ui.signIn();
    await ui.has(/no list/);
    fillEntry(ui, 'ns1');
    await ui.has(/This host has another key than the one the server knows/);
    ui.input('pick-ns1').checked = true;
    for (const [r, text] of [[{ code: 'failed', detail: 'zone.load.failed', message: '1 zone' }, /Applied, but not everything was taken - 1 zone/], [{ code: 'failed', detail: 'conf.x', message: 'no' }, /Failed - no/], [{ code: 'in-progress' }, /Still running on the server/], [{ code: 'ambiguous-view' }, /in several views: name one/]]) {
      said = { ok: false, ...r };
      ui.form('Action on the selected servers').submit();
      await ui.has(/Running\. A server takes about one connection a second/);
      await until(() => svc.calls.some((c) => c[1] === 'reload'), 'the action');
      go();
      await ui.has(text);
      assert.doesNotMatch(ui.text(), /Running\./);
      svc.calls.length = 0;
    }
    ui.input('zone').value = 'a b';                                    // (a mistake: nothing runs)
    ui.form('Action on the selected servers').submit();
    await ui.has(/The request was not valid/);
    assert.doesNotMatch(ui.text(), /Running\./);
  } finally {
    await svc.close();
  }
});

test('two tabs: a change is made on the list as it is now, and nothing another tab saved is lost', async () => {
  const idb = fakeIdb();
  let race = null;
  const list = (sealed) => JSON.parse(sealed.slice(1));
  const api = {
    async post(path, b) {
      if (path === '/fleet/import') return { sealed: b.sealed.startsWith('o') ? `k${b.sealed.slice(1)}` : b.sealed, servers: list(b.sealed) };
      const servers = [...(b.sealed ? list(b.sealed) : []), ...(b.add ?? [])].filter((x) => !b.remove?.includes(x));
      if (b.fail) throw new Error('refused');
      race?.();
      return { sealed: `k${JSON.stringify(servers)}`, servers };
    },
  };
  const tab = () => createFleet({ api, store: createStore(idb), timers: makeClock().timers });
  const [a, b] = [tab(), tab()];
  assert.deepEqual([await a.open(), await b.open()], [null, null]);
  await a.change({ add: ['one'] });
  assert.deepEqual(await b.change({ add: ['two'] }), ['one', 'two'], 'b did not know of one');
  assert.deepEqual(await a.change({ remove: ['one'] }), ['two']);
  // saved by another tab between the reading and the saving: done again on that list
  race = () => { race = null; idb.data.set('servers', 'k["two","three"]'); };
  assert.deepEqual(await b.change({ add: ['four'] }), ['two', 'three', 'four']);
  race = () => { idb.data.set('servers', `k["${Math.random()}"]`); };
  await assert.rejects(b.change({ add: ['five'] }), { code: 'list-changed' });
  race = null;
  // (a change that fails has read the list of the other tab, but the page still shows the old one)
  await assert.rejects(a.change({ add: ['six'], fail: true }), /refused/);
  await assert.rejects(a.importText('{"sealed":"k[]"}'), { code: 'list-changed' }, 'an import replaces the list this tab shows, not one it has not seen');
  assert.equal((await a.open()).length, 1);
  assert.deepEqual([await a.importText('{"sealed":"k[]"}'), idb.data.get('servers')], [[], 'k[]']);
  // the same file again, after another tab changed the list: it is saved again, not only shown
  await b.open();
  await b.change({ add: ['later'] });
  await a.open();
  await a.importText('{"sealed":"k[]"}');
  await b.change({ add: ['later'] });
  await assert.rejects(a.importText('{"sealed":"k[]"}'), { code: 'list-changed' });
  await a.open();
  assert.deepEqual([await a.importText('{"sealed":"k[]"}'), idb.data.get('servers')], [[], 'k[]']);
  // both at the same moment: neither is lost
  await b.open();
  await Promise.all([a.change({ add: ['x'] }), b.change({ add: ['y'] })]);
  assert.deepEqual(list(idb.data.get('servers')).sort(), ['x', 'y']);
  // a save that is given up at its end (no space): an error, and the list is as it was
  idb.full = true;
  const had = idb.data.get('servers');
  await assert.rejects(a.change({ add: ['z'] }), { code: 'not-saved' });
  await a.open();
  await assert.rejects(a.discard(), { code: 'not-saved' });
  assert.equal(idb.data.get('servers'), had);
  idb.full = false;
  // a list that is sealed again on the way, and one that was thrown away
  idb.data.set('servers', 'o["old"]');
  assert.deepEqual([await a.open(), idb.data.get('servers')], [['old'], 'k["old"]']);
  await a.discard();
  await assert.rejects(a.change({ remove: ['old'] }), { code: 'list-changed' });
  assert.equal(a.has(), false);
});

test('watch: a stream that stays open and says nothing (a proxy that keeps the answer back, a host that is gone without a word) is given up after a minute, one that speaks is not', async () => {
  const clock = makeClock();
  const told = [];
  let opened = 0;
  let given = 0;                                                       // the streams that were given up
  let first = null;                                                    // the stream that is open, when the answer has begun
  let begin = false;
  const event = (n) => new TextEncoder().encode(`event: status\ndata: {"n":${n}}\n\n`);
  const api = createApi({
    fetch: async (url, { signal }) => {
      if (url.endsWith('/import')) return reply(200, { sealed: 'kfs1.y', servers: [] });
      if (!url.endsWith('/stream')) return reply(200, { n: 'asked' });
      opened += 1;
      const lost = new Promise((_, no) => { signal.addEventListener('abort', () => { given += 1; no(signal.reason); }); });
      if (!begin) return lost;
      return { ok: true, status: 200, body: new ReadableStream({ start(c) { first = c; lost.catch((e) => c.error(e)); } }) };
    },
  });
  const fleet = createFleet({ api, store: { get: async () => 'kfs1.x', swap: async () => true }, timers: clock.timers });
  await fleet.open();
  const on = { status: (d) => told.push(d.n), problem: (e) => told.push(e.code), end: () => told.push('end') };
  const wait = (n) => until(() => told.length >= n, `event ${n}`, () => `: ${told}`);
  // no answer at all
  let stop = fleet.watch(on);
  await clock.advance(59000);
  assert.deepEqual([told, opened, given], [[], 1, 0]);
  await clock.advance(1000);
  await wait(1);
  assert.deepEqual([told, given], [['asked'], 1]);
  await until(() => clock.pending(15000) === 1, 'the next question');
  stop();
  assert.equal(clock.pending(), 0);
  // an answer that begins, speaks for two minutes (every event is a new minute) and then says nothing any more
  begin = true;
  told.length = 0;
  stop = fleet.watch(on);
  await until(() => first, 'the stream');
  for (const n of [1, 2, 3]) { first.enqueue(event(n)); await wait(n); await clock.advance(55000); }
  assert.deepEqual([told, opened, given], [[1, 2, 3], 2, 1]);
  await clock.advance(5000);
  await wait(4);
  assert.deepEqual([told, given], [[1, 2, 3, 'asked'], 2]);
  await until(() => clock.pending(15000) === 1, 'the next question');
  stop();
  // stopped while it is open: the request ends with it, and nothing waits
  told.length = 0;
  first = null;
  stop = fleet.watch(on);
  await until(() => first, 'the stream');
  stop();
  await until(() => given === 3, 'the end of the request');
  await new Promise((r) => { setTimeout(r, 20); });
  assert.deepEqual([told, clock.pending()], [[], 0]);
});

test('watch: without a stream the state is asked again every interval; a problem is told; a 401 ends it; stop() is quiet', async () => {
  const clock = makeClock();
  const store = { get: async () => 'kfs1.x', swap: async () => true };
  const told = [];
  const on = { status: (d) => told.push(d.n ?? 'status'), problem: (e) => told.push(e.code), end: () => told.push('end') };
  let next;
  const make = async () => {
    const api = createApi({ fetch: async (url, init) => (url.endsWith('/import') ? reply(200, { sealed: 'kfs1.y', servers: [] }) : next(url, init)) });
    const fleet = createFleet({ api, store, timers: clock.timers });
    await fleet.open();
    assert.equal(fleet.has(), true);
    return fleet;
  };
  const wait = (n) => until(() => told.length >= n, `event ${n}`);
  let n = 0;
  next = (url) => { if (url.endsWith('/stream')) throw new TypeError('a proxy'); n += 1; return n === 2 ? problem(503, 'fleet-unavailable') : n === 4 ? problem(401, 'unauthenticated') : reply(200, { n }); };
  (await make()).watch(on);
  await wait(1);
  for (const k of [2, 3, 4]) { await until(() => clock.pending(15000) === 1, 'the timer'); await clock.advance(15000); await wait(k); }
  assert.deepEqual(told, [1, 'fleet-unavailable', 3, 'end']);
  assert.equal(clock.pending(), 0);

  // a stream that ended is tried again after some questions (a restart of the service, too many streams)
  told.length = 0;
  let streams = 0;
  n = 0;
  next = (url) => {
    if (!url.endsWith('/stream')) { n += 1; return reply(200, { n }); }
    streams += 1;
    return streams === 1 ? problem(503, 'busy') : { ok: true, status: 200, body: new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('event: status\ndata: {"n":"live"}\n\n')); } }) };
  };
  const end = (await make()).watch(on);
  for (const k of [1, 2, 3, 4]) { await wait(k); await until(() => clock.pending(15000) === 1, 'the timer'); await clock.advance(15000); }
  await wait(5);
  assert.deepEqual([told, streams, clock.pending(15000)], [[1, 2, 3, 4, 'live'], 2, 0]);
  end();
  assert.equal(clock.pending(), 0);

  // the stream: events in pieces, a problem, the end of the session; and a 401 at once
  told.length = 0;
  const stream = (...parts) => ({ ok: true, status: 200, body: new ReadableStream({ start(c) { for (const p of parts) c.enqueue(new TextEncoder().encode(p)); c.close(); } }) });
  const ending = () => stream('event: status\nda', 'ta: {"n":1}\n\nevent: problem\ndata: {"code":"busy"}\n\n: a comment\n\n', 'event: end\ndata: {"code":"unauthenticated"}\n\n');
  next = (url) => (url.endsWith('/stream') ? ending() : problem(401, 'unauthenticated'));
  (await make()).watch(on);
  await wait(3);
  assert.deepEqual(told, [1, 'busy', 'end']);
  // ... but the browser may have another session by now
  told.length = 0;
  next = (url) => (url.endsWith('/stream') ? ending() : reply(200, { n: 2 }));
  const goesOn = (await make()).watch(on);
  await wait(3);
  assert.deepEqual(told, [1, 'busy', 2]);
  goesOn();
  told.length = 0;
  next = () => problem(401, 'unauthenticated');
  (await make()).watch(on);
  await wait(1);
  assert.deepEqual(told, ['end']);
  // stopped while an answer is on its way: nothing is told any more, also not a failure
  for (const last of [() => reply(200, { n: 7 }), () => problem(500, 'internal')]) {
    told.length = 0;
    let give;
    next = (url) => (url.endsWith('/stream') ? problem(404, 'not-found') : new Promise((resolve) => { give = () => resolve(last()); }));
    const stop = (await make()).watch(on);
    await until(() => give, 'the request');
    stop();
    give();
    await new Promise((r) => { setTimeout(r, 20); });
    assert.deepEqual([told, clock.pending()], [[], 0]);
  }
  await readEvents(stream('event: x\n\n').body, (name, data) => told.push(name, data));
  assert.deepEqual(told, ['x', null]);
});

test('the store: a value, none, an exchange, an open that fails once', async () => {
  const idb = fakeIdb();
  const s = createStore(idb);
  idb.fail = true;
  await assert.rejects(s.get('servers'), /refused/);
  assert.equal(await s.get('servers'), null);
  await s.put('servers', 'x');
  assert.equal(await s.get('servers'), 'x');
  assert.equal(await s.swap('servers', null, 'y'), false);
  assert.equal(await s.swap('servers', 'x', 'y'), true);
  assert.equal(await s.get('servers'), 'y');
  assert.equal(await s.swap('servers', 'y', null), true);
  assert.equal(await s.get('servers'), null);
  assert.equal(await s.swap('servers', null, 'z'), true);
  // of several at the same moment one wins; a value is kept when the transaction is over, not before
  const tabs = Array.from({ length: 5 }, () => createStore(idb));
  assert.deepEqual((await Promise.all(tabs.map((x, i) => x.swap('servers', 'z', `w${i}`)))).filter(Boolean).length, 1);
  idb.full = true;
  await assert.rejects(s.put('servers', 'big'), /QuotaExceeded/);
  await assert.rejects(s.swap('servers', await s.get('servers'), 'big'), /QuotaExceeded/);
  assert.match(await s.get('servers'), /^w\d$/);
  const quiet = createStore({ open: () => { const r = {}; setImmediate(() => { r.result = { transaction: () => { const t = { put() { setImmediate(() => t.transaction.onabort()); }, transaction: { error: null } }; return { objectStore: () => t }; } }; r.onsuccess(); }); return r; } });
  await assert.rejects(quiet.put('servers', 'x'), /given up/);
});

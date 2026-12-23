// The page of the stateless mode (ui/js/fleetpage.js, ui/js/fleet.js) on the fake DOM, against the real service of that mode with mock servers behind it.  fetch keeps the
// session cookie as a browser does; IndexedDB is a small fake that lives as long as the "browser".

import test from 'node:test';
import assert from 'node:assert/strict';
import { parseConfig } from '../lib/config.js';
import { Router, listen, closeServer } from '../lib/http.js';
import { STATELESS_ROUTES, createOperator, statelessApp } from '../lib/stateless.js';
import { Sealer } from '../lib/seal.js';
import { createFleetPage } from '../ui/js/fleetpage.js';
import { createFleet, createStore, readEvents } from '../ui/js/fleet.js';
import { createApi } from '../ui/js/api.js';
import { FakeDocument, FakeWindow, byText, findAll, makeClock, problem, reply } from './fakedom.js';
import { fetchBadPort } from './fakeidp.js';
import { ORIGIN, memLog } from './helpers.js';

const FP = '00112233445566778899aabbccddeeff';
const until = async (fn, what = 'it') => { for (let i = 0; i < 600; i++) { if (await fn()) return; await new Promise((r) => { setTimeout(r, 5); }); } assert.fail(`${what} did not happen`); };

// IndexedDB as much as fleet.js uses: open with an upgrade, one store, get / put / delete; fail: the next open fails
function fakeIdb() {
  const data = new Map();
  let made = false;
  const req = (fn) => { const r = {}; setImmediate(() => { try { r.result = fn(r); r.onsuccess?.(); } catch (e) { r.error = e; r.onerror?.(); } }); return r; };
  const db = { createObjectStore: () => { made = true; }, transaction: () => ({ objectStore: () => ({ get: (k) => req(() => data.get(k)), put: (v, k) => req(() => { data.set(k, v); }), delete: (k) => req(() => { data.delete(k); }) }) }) };
  const idb = { data, fail: false, open: () => req((r) => { if (idb.fail) { idb.fail = false; throw new Error('refused'); } r.result = db; if (!made) r.onupgradeneeded(); return db; }) };
  return idb;
}

async function service(answer) {
  const config = parseConfig(`mode = stateless\nlisten = 127.0.0.1:8053\npublic-origin = ${ORIGIN}\nrequire-totp = none\nrate-login = 1000\nrate-api = 1000\nrate-write = 1000\nrate-reload = 600`);
  config.settings.listen = '127.0.0.1:0';
  config.settings['scrypt-ln'] = 10;
  const sealer = new Sealer(Buffer.alloc(32, 3));
  const calls = [];
  const app = statelessApp({ config, log: memLog(), sealer, adapter: { call: async (s, command, args) => { calls.push([s.id, command, args]); return answer(s, command); } } });
  app.fleet.secondMs = 1;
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
    const mine = hook(url, init);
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
    has: (re) => until(() => re.test(root.textContent), re),
    async signIn(password = svc.operator.password) {
      input('operator').value = svc.operator.sealed;
      input('password').value = password;
      ui.form('Sign in').submit();
    },
  };
  return ui;
}

const answer = (s) => (s.id === 'ns2' ? { ok: true, data: { status: {}, store: {}, alerts: ['the disk is full', { level: 'x' }], zones: [{ name: 'example.test', serial: 9 }, { name: 'v.test', view: 'in', serial: 1 }] } }
  : s.id === 'odd' ? { ok: false, code: 'postponed' } : { ok: true, message: 'done', data: { zones: [{ name: 'example.test', serial: 10 }] } });
const fillEntry = (ui, id, rights = []) => {
  for (const [k, v] of Object.entries({ id, name: `Name ${id}`, endpoint: `${id}.example.test:8953`, fingerprint: FP })) ui.input(k).value = v;
  for (const r of rights) ui.input(`right-${r}`).checked = true;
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
    fillEntry(ui, 'ns1', ['reload']);
    await ui.has(/1 servers compared: their 1 zones agree/);
    assert.match(ui.idb.data.get('servers'), /^kfs1\./);
    assert.ok(!JSON.stringify([...ui.idb.data]).includes('example.test'), 'the browser holds nothing readable');
    fillEntry(ui, 'BAD');
    await ui.has(/request/i);
    fillEntry(ui, 'ns2', ['reload']);
    await ui.has(/2 of 2 zones differ/);
    assert.match(ui.text(), /example\.test: different serials ns1 10; ns2 9/);
    assert.match(ui.text(), /v\.test \(in\): missing on a server ns2 1; ns1 -/);
    assert.match(ui.text(), /the disk is full/);
    assert.match(ui.text(), /2 zones, 2 alerts/);
    // an action: nobody chosen, then one server
    ui.form('Action on the selected servers').submit();
    await ui.has(/Select at least one server/);
    ui.input('pick-ns1').checked = true;
    ui.input('zone').value = 'example.test';
    ui.form('Action on the selected servers').submit();
    await ui.has(/Name ns1: OK - done/);
    assert.deepEqual(svc.calls.filter((c) => c[1] !== 'status'), [['ns1', 'reload', { zone: 'example.test', view: undefined }]]);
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
    await ui.has(/postponed/);
    svc.app.sessions.map.clear();                                      // (the service was started again)
    await ui.has(/Your session has ended/);
    assert.ok(ui.input('operator'));
    block = true;
    await ui.signIn();
    await ui.has(/postponed/);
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

test('watch: without a stream the state is asked again every interval; a problem is told; a 401 ends it; stop() is quiet', async () => {
  const clock = makeClock();
  const store = { get: async () => 'kfs1.x', put: async () => {} };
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
  for (const k of [2, 3, 4]) { await until(() => clock.pending() === 1, 'the timer'); await clock.advance(15000); await wait(k); }
  assert.deepEqual(told, [1, 'fleet-unavailable', 3, 'end']);
  assert.equal(clock.pending(), 0);

  // the stream: events in pieces, a problem, the end of the session; and a 401 at once
  told.length = 0;
  const stream = (...parts) => ({ ok: true, status: 200, body: new ReadableStream({ start(c) { for (const p of parts) c.enqueue(new TextEncoder().encode(p)); c.close(); } }) });
  next = () => stream('event: status\nda', 'ta: {"n":1}\n\nevent: problem\ndata: {"code":"busy"}\n\n: a comment\n\n', 'event: end\ndata: {"code":"unauthenticated"}\n\nevent: status\ndata: {}\n\n');
  (await make()).watch(on);
  await wait(3);
  assert.deepEqual(told, [1, 'busy', 'end']);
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

test('the store: a value, none, a deletion, an open that fails once', async () => {
  const idb = fakeIdb();
  const s = createStore(idb);
  idb.fail = true;
  await assert.rejects(s.get('servers'), /refused/);
  assert.equal(await s.get('servers'), null);
  await s.put('servers', 'x');
  assert.equal(await s.get('servers'), 'x');
  await s.del('servers');
  assert.equal(await s.get('servers'), null);
});

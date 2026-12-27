// The stateless mode (stateless.js, fleet.js, handlers/fleet.js): several servers from one service that keeps nothing but a key.  Mock servers behind an injected adapter, and
// the real adapter against a scripted karidns-ctrl.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseConfig, validate } from '../lib/config.js';
import { Router, listen, closeServer } from '../lib/http.js';
import { ROUTES } from '../lib/routes.js';
import { FLEET_ROUTES, STATELESS_ROUTES, createOperator, stateDirProblem, statelessApp, statelessUi } from '../lib/stateless.js';
import { Fleet, changeList, changedProfile, ctrlAdapter, ctrlInvocation, driftOf, endpointOf, fingerprintOf, serverList, statusData, MAX_SERVERS } from '../lib/fleet.js';
import { Sealer, loadSealer } from '../lib/seal.js';
import { main, parseArgs } from '../lib/cli.js';
import { base32Decode, hotp, totpStep } from '../lib/crypto.js';
import { ApiError } from '../lib/errors.js';
import { databaseUi, defaultUiDir } from '../lib/static.js';
import { childEnv, runChild } from '../../node/lib/run.js';
import { fetchBadPort } from './fakeidp.js';
import { ORIGIN, cast, deploy, exit, keepLoop, makeRun, memLog, rmDir } from './helpers.js';

keepLoop();

const KEY = Buffer.alloc(32, 5);
const PUB = Buffer.alloc(2592, 9);
const PK = PUB.toString('base64');
const fpOf = (pub) => crypto.createHash('sha384').update(pub).digest('hex').slice(0, 32);
const FP = fpOf(PUB);
// every id has an address of its own: what is asked is shared by address and key
const ports = new Map();
const addr = (id) => `192.0.2.1:${ports.get(id) ?? ports.set(id, 8000 + ports.size).get(id)}`;
const OWN = '0123456789abcdef'.repeat(2);                              // the key of this host, as the double of karidns-ctrl has it
const locator = (id) => crypto.createHash('md5').update(id).digest('hex');
const profile = (id, over = {}) => ({ pk: PK, locator: locator(id), key_fpr: OWN, approved: true, ...over });
const server = (id, over = {}) => ({ id, name: `Name of ${id}`, endpoint: addr(id), notes: `note-${id}`, ...profile(id), ...over });
const NEXT = { pk: Buffer.alloc(2592, 8).toString('base64'), locator: 'f'.repeat(32) };
const CODE = 'ABCDEFGH '.repeat(8).trim();
const zones = (serial) => [{ zone: 'example.test', serial }, { zone: 'other.test.', serial: 5 }];
const good = (serial) => ({ ok: true, data: { hello: { rights: 'read,reload' }, status: { version: '0.8.0' }, store: {}, stats: {}, problems: [], rows: zones(serial) } });
const until = async (fn, tries = 400) => { for (let i = 0; i < tries; i++) { if (fn()) return; await new Promise((r) => { setTimeout(r, 5); }); } assert.fail('it did not happen'); };

const confOf = (settings = {}) => Object.entries({ mode: 'stateless', listen: '127.0.0.1:8053', 'public-origin': ORIGIN, 'require-totp': 'none', 'rate-login': 1000, 'rate-api': 1000, 'rate-write': 1000, 'rate-reload': 600, ...settings }).map(([k, v]) => `${k} = ${v}`).join('\n');

// a running stateless service; answer(server, command, args, opts): what the mock servers say
async function start({ settings, answer = () => good(10), now, sealer = new Sealer(KEY), run, enroll = async ({ id }) => profile(id) } = {}) {
  const config = parseConfig(confOf(settings));
  assert.deepEqual(validate(config), []);
  config.settings.listen = '127.0.0.1:0';
  config.settings['scrypt-ln'] = 10;
  const log = memLog();
  const calls = [];
  const mock = { call: async (s, command, args, opts) => { calls.push({ id: s.id, command, args }); return answer(s, command, args, opts); }, fingerprint: async () => OWN, enroll };
  const app = statelessApp({ config, log, run, sealer, adapter: run ? undefined : mock, now });
  app.fleet.shareMs = 0;                                               // (the tests that are about sharing set it)
  let srv = await listen(app, new Router(STATELESS_ROUTES));
  while (fetchBadPort(srv.address().port)) { await closeServer(srv, 0); srv = await listen(app, new Router(STATELESS_ROUTES)); }
  srv.unref();                                                         // (a test that fails before close() must not keep the process)
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}/api/v1`;
  const raw = (method, p, { body, cookie, csrf, origin = ORIGIN, token, signal } = {}) => fetch(base + p, {
    method, signal, body: body === undefined ? undefined : JSON.stringify(body),
    headers: {
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...(cookie ? { Cookie: `karidns_session=${cookie}` } : {}), ...(csrf ? { 'X-KariDNS-CSRF': csrf } : {}),
      ...(origin ? { Origin: origin } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  const request = async (...a) => { const res = await raw(...a); const text = await res.text(); return { status: res.status, headers: res.headers, text, body: text ? JSON.parse(text) : null }; };
  const operator = await createOperator(sealer, 'alice', config.settings);
  const login = async (over = {}, op = operator) => {
    const r = await request('POST', '/auth/login', { body: { operator: op.sealed, password: op.password, ...over } });
    return { ...r, cookie: /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1], csrf: r.body?.csrf };
  };
  const s = await login();
  const as = (method, p, body, o) => request(method, p, { body, cookie: s.cookie, csrf: s.csrf, ...o });
  const audit = () => log.lines.filter((l) => l.startsWith('info audit: ')).map((l) => JSON.parse(l.slice(12)));
  const close = async () => { app.fleet.close(); await closeServer(srv, 100); await app.drain(); };
  const sealed = (...list) => app.fleet.seal(list);                    // the text a browser has of these servers
  return { sealed, app, log, calls, port, raw, request, operator, login, s, as, sealer, config, audit, close };
}
const withService = (opts, fn) => async () => { const d = await start(opts); try { await fn(d); } finally { await d.close(); } };
const code = (r) => r.body?.type?.slice('urn:karidns:api:'.length);
const is = (r, status, c) => assert.deepEqual([r.status, code(r)], [status, c], r.text);

// ---------------------------------------------------------------------------------------------------------------------------------- the list
test('an address: what is taken, its canonical form, what is refused', () => {
  for (const [a, b] of [['192.0.2.1:8953', '192.0.2.1:8953'], ['[2001:DB8::1]:8953', '[2001:db8::1]:8953'], ['10.0.0.1:1', '10.0.0.1:1'], ['127.0.0.1:65535', '127.0.0.1:65535']]) assert.equal(endpointOf(a), b);
  // (a name is no address: karidns-ctrl resolves none)
  for (const a of ['', 'ns1.example.test:53', 'localhost:1', 'abc:53', '1.2.3.4.:53', 'ns1', 'ns1:0', 'ns1:65536', 'ns1:053', ':53', '2001:db8::1:53', '[192.0.2.1]:53', '[ns1]:53', '[::]:53', '[ff02::1]:53', '[fe80::1]:53', '0.0.0.0:53', '224.0.0.1:53', '255.255.255.255:53',
    '192.0.2.256:53', '192.0.2:53', '0x7f000001:53', '-a.test:53', 'a..test:53', 'a b:53', 'http://a:53', 'user@a:53', 'a:53/x', 'a:53\n', '[::ffff:224.0.0.1]:53', `${'a'.repeat(64)}.test:53`]) assert.equal(endpointOf(a), null, a);
});

test('an entry: the whole profile, unknown fields, the limits', () => {
  const [e] = serverList([server('a', { notes: undefined, next: NEXT })]);
  assert.deepEqual(e, { id: 'a', name: 'Name of a', endpoint: addr('a'), notes: '', pk: PK, locator: locator('a'), key_fpr: OWN, approved: true, next: NEXT });
  assert.equal(fingerprintOf(PK), FP);
  const bad = (over, pointer) => assert.throws(() => serverList([server('ok'), server('b', over)]), (x) => x.status === 400 && x.errors[0].pointer === `/servers/1${pointer}`, JSON.stringify(over).slice(0, 80));
  bad({ pk: PUB.subarray(1).toString('base64') }, '/pk');
  bad({ pk: `${PK}=` }, '/pk');
  bad({ next: { ...NEXT, pk: 'QUJD' } }, '/next/pk');
  bad({ next: { pk: PK } }, '/next/locator');
  // (without one of these karidns-ctrl refuses the profile)
  for (const k of ['pk', 'locator', 'key_fpr', 'approved', 'name', 'endpoint']) bad({ [k]: undefined }, `/${k}`);
  bad({ locator: 'x' }, '/locator');
  bad({ approved: 1 }, '/approved');
  bad({ endpoint: '0.0.0.0:53' }, '/endpoint');
  bad({ id: 'A' }, '/id');
  bad({ id: 'ok' }, '/id');
  bad({ name: '' }, '/name');
  bad({ name: 'a\nb' }, '/name');
  bad({ notes: 'x'.repeat(513) }, '/notes');
  bad({ rights: ['status'] }, '/rights');                              // (what this host may do is the server's to say)
  assert.throws(() => serverList({}), /array/);
  assert.throws(() => serverList(Array.from({ length: MAX_SERVERS + 1 }, (_, i) => server(`s${i}`))), /at most 100/);
});

test('changeList: remove, update, a new server; an id that is taken; a server that is enrolled again; mistakes name their place', () => {
  const pk = (n) => Buffer.alloc(2592, n).toString('base64');
  const list = serverList([server('a', { pk: pk(1) }), server('b', { pk: pk(2) })]);
  const out = changeList(list, { remove: ['b'], add: server('a', { pk: pk(3), name: 'again' }), update: [{ id: 'a', name: 'x', endpoint: '[2001:DB8::1]:954' }] });
  assert.deepEqual(out.map((s) => [s.id, s.name, s.endpoint, s.pk]), [['a', 'x', '[2001:db8::1]:954', pk(1)], ['a-2', 'again', addr('a'), pk(3)]]);
  assert.deepEqual([list.length, list[0].name], [2, 'Name of a'], 'the list before is as it was');
  const long = 'x'.repeat(32);
  assert.equal(changeList([server(long)], { add: server(long, { pk: pk(3) }) })[1].id, `${'x'.repeat(30)}-2`);
  // the same server again (its peer was removed there): the old entry is of no use, the new one takes its place and may keep its id
  assert.deepEqual(changeList(list, { add: server('a', { pk: pk(1), locator: 'e'.repeat(32) }) }).map((s) => [s.id, s.locator]), [['a', 'e'.repeat(32)], ['b', locator('b')]]);
  const at = (ops, p) => assert.throws(() => changeList(list, ops), (e) => e.status === 400 && e.errors[0].pointer === p);
  at({ remove: ['zz'] }, '/remove/0');
  at({ update: [{ id: 'zz' }] }, '/update/0/id');
  at({ update: [{ id: 'a', endpoint: 'x:x' }] }, '/update/0/endpoint');
  at({ update: [{ id: 'a', pk: PK }] }, '/update/0/pk');
  assert.throws(() => changeList(Array.from({ length: MAX_SERVERS }, (_, i) => server(`s${i}`, { pk: `${i}` })), { add: server('c') }), (e) => e.errors[0].pointer === '/add');
});

test('changeList: a changed profile goes only into the entry it was made from, and changes nothing that a person wrote', () => {
  const list = serverList([server('a'), server('b')]);
  const from = locator('a');
  const got = changeList(list, { changes: [{ id: 'a', from, profile: profile('a', { next: NEXT }) }], update: [{ id: 'a', name: 'edited meanwhile' }] });
  assert.deepEqual([got[0].name, got[0].next, got[1]], ['edited meanwhile', NEXT, list[1]]);
  assert.equal(changeList(got, { changes: [{ id: 'a', from, profile: profile('a', { next: NEXT }) }] }), got, 'the same once more is no change');
  const last = changeList(got, { changes: [{ id: 'a', from, profile: { ...profile('a'), ...NEXT } }] });
  assert.deepEqual([last[0].pk === NEXT.pk, last[0].next], [true, undefined]);
  // from a tab that is behind, or for a server that is gone: nothing
  assert.equal(changeList(last, { changes: [{ id: 'a', from, profile: profile('a', { next: NEXT }) }, { id: 'zz', from, profile: profile('a') }] }), last);
});

// ---------------------------------------------------------------------------------------------------------------------------------- answers and drift
test('statusData and driftOf: serial and missing; a server that did not list everything is not said to lack a zone', () => {
  const of = (id, rows, over) => ({ id, ...statusData({ rows, ...over }) });
  const a = of('a', [{ zone: 'one.test', serial: 1 }, { zone: 'two.test', serial: 2 }, { zone: 'v.test', view: 'in', serial: 1 }]);
  const b = of('b', [{ zone: 'ONE.test.', serial: 1 }, { zone: 'two.test', serial: 3 }, { zone: 'v.test', view: 'in', serial: 9 }]);
  const c = of('c', [{ zone: 'one.test', serial: 1 }], { whole: false });
  const d = driftOf([a, b, c]);
  assert.deepEqual([d.zones, d.compared, d.differing, d.missing, d.truncated, d.complete, driftOf([a, b]).complete], [3, 3, 2, 0, false, false, true]);
  assert.deepEqual(d.drift.map((x) => [x.zone, x.view, x.kinds, x.missing_on]), [['two.test', null, ['serial'], []], ['v.test', 'in', ['serial'], []]]);
  const m = driftOf([a, of('e', [])]);
  assert.deepEqual([m.compared, m.differing, m.missing, m.drift[0].kinds, m.drift[0].missing_on], [0, 0, 3, ['missing'], ['e']]);
  // serial 0: a program zone, a secondary that never had its zone, a zone that has left the memory.  It is there, and there is nothing to compare
  const p = driftOf([of('a', [{ zone: 'p.test', serial: 0 }, { zone: 'q.test', serial: 0 }]), of('b', [{ zone: 'p.test', serial: 7 }, { zone: 'q.test', serial: 0 }])]);
  assert.deepEqual([p.zones, p.compared, p.differing, p.missing, p.drift], [2, 0, 0, 0, []]);
  // a server with a database lists the zones in memory: nothing is missing there, and what differs is still found
  const db = of('db', [{ zone: 'two.test', serial: 9 }], { status: { db_state: 'ready' } });
  const x = driftOf([a, db]);
  // zones that were cut off for another reason are counted on their own, also when there is a server with a database
  assert.deepEqual([x.cut, driftOf([a, c, db]).cut, driftOf([a, of('n', [{ zone: 'y', serial: 1 }, { zone: 'x' }])]).cut], [0, 1, 1]);
  assert.deepEqual([db.inMemory, db.complete, x.compared, x.differing, x.missing, x.complete, of('n', [], { status: { db_state: 'none' } }).complete], [true, false, 1, 1, 0, false, true]);
  const many = driftOf([of('a', Array.from({ length: 300 }, (_, i) => ({ zone: `z${i}.test`, serial: 1 }))), of('b', [])]);
  assert.deepEqual([many.missing, many.drift.length, many.truncated], [300, 200, true]);
  // the answer of a server is data of somebody else: only what the page shows passes, cut and bounded
  const h = statusData({
    status: { version: 'x'.repeat(5000), zones: { c: 1 }, boot_time: 1e15, db_state: null, more: 'x' }, store: 'text', stats: { alerts_active: -1 }, hello: { rights: ['read'] }, problems: ['one', { text: 'two' }, ...Array(100).fill('x')],
    rows: [null, 5, { zone: 'a' }, { zone: '', serial: 1 }, { zone: 'a', serial: -1 }, { zone: 'a', serial: 2 ** 32 }],
  });
  assert.deepEqual([h.state.version.length < 300, { ...h.state, version: null }, h.problems.length, h.problems[1]],
    [true, { version: null, started: null, configured: null, zones: null, database: null, store: null, stored: null, alerts: null, alert_zones: null, rights: null }, 49, 'x']);
  // no list, or none of it understood, is not "no zones"; a part that is not understood makes the list incomplete
  assert.deepEqual([h, statusData(undefined), statusData({ rows: 'x' }), statusData({ zones: [{ zone: 'a', serial: 1 }] })].map((x) => [x.zones, x.complete]), Array(4).fill([null, false]));
  const part = statusData({ rows: [{ zone: 'a', serial: 1 }, { name: 'b', serial: 1 }] });
  assert.deepEqual([part.zones.size, part.complete, statusData({ rows: [] }).zones.size, statusData({ rows: [] }).complete], [1, false, 0, true]);
});

test('statusData: what the page shows of a server; the zones of a database are counted without the copies of the secondaries', () => {
  const views = (...v) => Object.fromEntries([['store_views_count', v.length], ...v.flatMap(([name, known, stored], i) => [[`store_view_${i}_name`, name], [`store_view_${i}_known`, known], [`store_view_${i}_stored`, stored]])]);
  const of = (store) => statusData({ store }).state.stored;
  assert.deepEqual([of(views(['_karidns-xfr', 0, 7], ['__default__', 1, 3], ['in', 0, 2])), of(views(['a', 0, 0])), of({}), of(views()), of({ store_views_count: 2, store_view_0_known: 1 })], [6, 0, null, null, null]);
  assert.deepEqual(statusData({
    hello: { rights: 'read,reload' }, status: { version: '0.8.0', boot_time: 1798313233, last_configured_time: 1798313234, zones: 306, db_state: 'ready' }, store: { store_state: 'ok', ...views(['__default__', 0, 3]) }, stats: { alerts_active: 2, alerts_zones: 1 },
  }).state, { version: '0.8.0', started: 1798313233, configured: 1798313234, zones: 306, database: 'ready', store: 'ok', stored: 3, alerts: 2, alert_zones: 1, rights: ['read', 'reload'] });
});

test('driftOf: 100 servers with 10000 zones each do not hold the service up, and a row names at most 10 servers, the different ones among them', () => {
  const big = (id, fn, length = 10000) => ({ id, complete: true, zones: new Map(Array.from({ length }, (_, i) => fn(i))) });
  const time = (list) => { const t0 = performance.now(); const d = driftOf(list); return { d, ms: performance.now() - t0 }; };
  const others = time(Array.from({ length: 100 }, (_, s) => big(`s${s}`, (i) => [`z${i}-${s}.test\n`, { serial: 1 }])));
  assert.deepEqual([others.d.zones, others.d.complete, others.d.cut], [100000, false, 100], 'a part of each list, and it says so');
  const fit = time(Array.from({ length: 100 }, (_, s) => big(`s${s}`, (i) => [`z${i}-${s}.test\n`, { serial: 1 }], 1000)));
  assert.deepEqual([fit.d.zones, fit.d.missing, fit.d.complete], [100000, 100000, true]);
  const same = time(Array.from({ length: 100 }, (_, s) => big(`s${s}`, (i) => [`z${i}.test\n`, { serial: s === 77 ? 2 : 1 }])));
  assert.deepEqual([same.d.zones, same.d.differing], [1000, 1000]);
  for (const { d, ms } of [others, fit, same]) {
    assert.ok(ms < 2000, `${ms} ms`);                                  // (41.8 s and 0.8 s before; some tens of ms now)
    assert.ok(JSON.stringify(d).length < 300000, `${JSON.stringify(d).length} octets`);
  }
  const [row] = same.d.drift;
  assert.deepEqual([row.servers.length, row.servers_total, row.missing_total], [10, 100, 0]);
  assert.ok(row.servers.some((s) => s.server === 's77' && s.serial === 2), 'the one that differs is shown');
  const few = driftOf(Array.from({ length: 30 }, (_, s) => ({ id: `s${s}`, complete: true, zones: new Map(s ? [] : [['a.test\n', { serial: 1 }]]) })));
  assert.deepEqual([few.drift[0].missing_on.length, few.drift[0].missing_total, few.complete], [10, 29, true]);
});

test('callServer: errors without their text, a question ends with its signal, at most 8 calls at a time in the process', async () => {
  let active = 0;
  let most = 0;
  let sent = 0;
  let signal;
  const adapter = {
    async call(s, command, args, o) {
      sent += 1;
      signal = o.signal;
      if (args.hang) return new Promise((resolve) => { o.signal.addEventListener('abort', () => resolve({ ok: false, code: 'lost' })); });
      if (args.fail) throw new Error('connect 192.0.2.1:8953 refused');
      if (args.api) throw new ApiError(503, 'fleet-unavailable', 'x');
      if ('answer' in args) return args.answer;
      active += 1;
      most = Math.max(most, active);
      await new Promise((r) => { setTimeout(r, 5); });
      active -= 1;
      return { ok: true };
    },
  };
  const f = new Fleet({ sealer: new Sealer(KEY), adapter });
  const [s] = serverList([server('a')]);
  assert.deepEqual(await f.callServer(s, 'reload', { fail: true }), { ok: false, code: 'error', message: 'the call failed' });
  await assert.rejects(f.callServer(s, 'reload', { api: true }), { code: 'fleet-unavailable' });
  for (const [answer, want] of [[undefined, 'error'], [{ ok: 'yes' }, 'error'], [{ ok: false, code: 'ok' }, 'error'], [{ ok: false, code: 'A B' }, 'error'], [{ ok: false, code: 'made-up' }, 'error'], [{ ok: false, code: 'denied' }, 'denied']]) {
    assert.deepEqual(await f.callServer(s, 'reload', { answer }), { ok: false, code: want });
  }
  assert.deepEqual(await f.callServer(s, 'reload', { answer: { ok: true, code: 'postponed' } }), { ok: true, code: 'postponed' });
  const ctl = new AbortController();
  const n = sent;
  const p = f.callServer(s, 'status', { hang: true }, { signal: ctl.signal });
  await until(() => sent === n + 1);
  ctl.abort();
  assert.deepEqual([(await p).code, signal.aborted], ['lost', true], 'the adapter is told, and says how it ended');
  assert.equal((await f.callServer(s, 'status', {}, { signal: ctl.signal })).code, 'aborted');
  assert.equal((await f.callServer(s, 'reload', {}, { signal: ctl.signal })).code, 'not-started');
  assert.equal(sent, n + 1, 'neither was sent');
  await f.callServer(s, 'reload', {}, { signal: new AbortController().signal });
  assert.equal(signal, undefined, 'an action that was sent is not given up');
  const servers = serverList(Array.from({ length: 30 }, (_, i) => server(`s${i}`)));
  const ids = servers.map((x) => x.id);
  const r = await Promise.all([f.exec(servers, ids, 'reload', {}), f.exec(servers, ids, 'reload', {})]);
  assert.deepEqual(r[0].results.map((x) => x.id), ids, 'in the order of the request');
  assert.equal(most, 8);
});

test('withList: the list is emptied when the work is done, also when it fails; a sealed text with another content', async () => {
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: null });
  const sealed = f.seal(serverList([server('a')]));
  let kept;
  await f.withList(sealed, (l) => { kept = l; assert.equal(l.length, 1); });
  assert.equal(kept.length, 0);
  await assert.rejects(f.withList(sealed, (l) => { kept = l; throw new Error('x'); }), /x/);
  assert.equal(kept.length, 0);
  for (const doc of [null, 5, {}, { v: 2, servers: [] }]) await assert.rejects(f.withList(f.sealer.seal('servers', doc), () => {}), { code: 'seal-invalid' });
  await assert.rejects(f.withList(f.sealer.seal('servers', { v: 1, servers: [{ id: 'a' }] }), () => {}), { status: 400 });
  assert.throws(() => f.seal([{ notes: 'x'.repeat(1100000) }]), { status: 413 });
  const broken = new Fleet({ sealer: { seal() { throw new Error('other'); } } });
  assert.throws(() => broken.seal([]), /other/);
});

// an adapter whose answers the test gives: calls: [{ id, command, signal, answer(r) }]
function slowAdapter() {
  const calls = [];
  return { calls, adapter: { call: (s, command, args, { signal }) => new Promise((resolve) => { calls.push({ id: s.id, command, signal, answer: resolve }); signal?.addEventListener('abort', () => resolve({ ok: false, code: 'lost' })); }) } };
}

test('an action goes before the questions for the state, also when no server answers those; one that waits when its client leaves, or too long, never runs', async () => {
  const { calls, adapter } = slowAdapter();
  const f = new Fleet({ sealer: new Sealer(KEY), adapter });
  const all = serverList(Array.from({ length: 40 }, (_, i) => server(`s${i}`)));
  const stop = new AbortController();
  const rounds = Array.from({ length: 4 }, (_, i) => f.status(all.slice(i * 10, i * 10 + 10), { signal: stop.signal }));
  await until(() => calls.length === 6);
  await new Promise((r) => { setTimeout(r, 20); });
  assert.equal(calls.length, 6, 'questions leave two places free');
  const r = f.exec(all, ['s39'], 'reload', {});
  await until(() => calls.length === 7);
  assert.deepEqual([calls[6].id, calls[6].command], ['s39', 'reload']);
  calls[6].answer({ ok: true });
  assert.equal((await r).results[0].ok, true);
  // all places taken by actions: the third one waits, its client goes away
  const first = f.exec(all, ['s0', 's1'], 'reload', {});
  await until(() => calls.length === 9);
  const client = new AbortController();
  const late = f.exec(all, ['s2', 's3'], 'reload', {}, { signal: client.signal });
  client.abort();
  assert.deepEqual((await late).results.map((x) => [x.ok, x.code]), [[false, 'not-started'], [false, 'not-started']]);
  f.startMs = 20;
  assert.equal((await f.exec(all, ['s4'], 'reload', {})).results[0].code, 'not-started');
  stop.abort();
  for (const c of calls) c.answer({ ok: true });
  await Promise.all([first, ...rounds]);
  await until(() => f.slots.active === 0);
  assert.deepEqual(calls.filter((c) => c.command === 'reload').map((c) => c.id), ['s39', 's0', 's1'], 'what did not start never does');
});

test('the action of a client that went away while it waited is not run later (over HTTP)', async () => {
  const { calls, adapter } = slowAdapter();
  const d = await start({ answer: (s, command, args, o) => adapter.call(s, command, args, o) });
  try {
    const ids = Array.from({ length: 9 }, (_, i) => `w${i}`);
    const { sealed } = { sealed: d.sealed(...ids.map((id) => server(id))) };
    const body = (servers) => JSON.stringify({ sealed, servers, action: 'reload' });
    const headers = { 'Content-Type': 'application/json', Origin: ORIGIN, Cookie: `karidns_session=${d.s.cookie}`, 'X-KariDNS-CSRF': d.s.csrf };
    const url = `http://127.0.0.1:${d.port}/api/v1/fleet/exec`;
    const eight = fetch(url, { method: 'POST', headers, body: body(ids.slice(0, 8)) });
    await until(() => calls.length === 8);
    const client = new AbortController();
    const waiting = fetch(url, { method: 'POST', headers, body: body(['w8']), signal: client.signal }).catch((e) => e.name);
    await until(() => d.app.fleet.slots.urgent.length === 1);
    client.abort();
    assert.equal(await waiting, 'AbortError');
    await until(() => d.audit().some((a) => a.op === 'fleet.exec.done'));
    assert.deepEqual(d.audit().find((a) => a.op === 'fleet.exec.done').results, { w8: 'not-started' });
    for (const c of calls) c.answer({ ok: true });
    assert.equal((await eight).status, 200);
    assert.ok(!calls.some((c) => c.id === 'w8'));
  } finally {
    await d.close();
  }
});

test('servers that do not answer do not keep the others from their turn, in the polling and in the stream', async () => {
  // (time in 1/100: 10 s for a server that does not answer, 40 s for a round; six are asked at a time)
  const answer = async (s) => { if (s.id.startsWith('ok')) return good(1); await new Promise((r) => { setTimeout(r, 100); }); return { ok: false, code: 'no-answer' }; };
  const d = await start({ answer });
  try {
    d.app.fleet.startMs = 400;
    d.app.fleet.secondMs = 2;
    const ids = [...Array.from({ length: 40 }, (_, i) => `silent${i}`), ...Array.from({ length: 10 }, (_, i) => `ok${i}`)];
    const { sealed } = { sealed: d.sealed(...ids.map((id) => server(id))) };
    const good10 = (doc) => doc.servers.filter((s) => s.ok).length;
    const rounds = [];
    const silent = new Set();
    for (let i = 0; i < 12 && !(silent.size === 40 && rounds.at(-1) === 10); i++) {
      const { body } = await d.as('POST', '/fleet/status', { sealed });
      assert.deepEqual(body.servers.map((s) => s.id), ids, 'the answer keeps the order of the list');
      rounds.push(good10(body));
      for (const s of body.servers) if (s.code === 'no-answer') silent.add(s.id);
    }
    assert.deepEqual([rounds.at(-1), silent.size], [10, 40], `${rounds}; ${silent.size}`);
    // a stream does not wait for them all before it says something
    d.app.fleet.asked.clear();
    const s = events(await d.raw('POST', '/fleet/stream', { body: { sealed, interval: 5 }, cookie: d.s.cookie, csrf: d.s.csrf }));
    await until(() => s.got.length > 0);
    const first = s.got[0][1].servers.map((x) => x.code);
    assert.ok(first.includes('no-answer') && first.includes('aborted'), 'what is known when the time of the round is over');
    await until(() => s.got.some(([e, doc]) => e === 'status' && good10(doc) === 10), 2000);
  } finally {
    await d.close();
  }
});

test('the times of the questions are kept in their order and not for ever', async () => {
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: { call: async () => good(1) } });
  f.shareMs = 0;
  const [a, b] = serverList([server('a'), server('b')]);
  f.asked.set('old', { at: performance.now() - 3700000, quick: true });
  await f.status([a]);
  await f.status([b]);
  await new Promise((r) => { setTimeout(r, 5); });
  await f.status([a]);
  assert.deepEqual([f.asked.size, [...f.asked.values()].every((x) => x.quick), [...f.asked.values()][0].at < [...f.asked.values()][1].at], [2, true, true]);
});

test('POST /fleet/status answers in time with what it knows, whatever the servers do', async () => {
  const { calls, adapter } = slowAdapter();
  const d = await start({ answer: (s, command, args, o) => (s.id === 'up' ? good(1) : adapter.call(s, command, args, o)) });
  try {
    d.app.fleet.startMs = 100;
    const { sealed } = { sealed: d.sealed(...['up', ...Array.from({ length: 12 }, (_, i) => `dead${i}`)].map((id) => server(id))) };
    const r = await d.as('POST', '/fleet/status', { sealed });
    assert.deepEqual([r.status, r.body.servers.map((s) => s.code)], [200, ['ok', ...Array(12).fill('aborted')]]);
    assert.ok(calls.every((c) => c.signal.aborted));
  } finally {
    await d.close();
  }
});

test('the state of one server is asked once for all who want it, about once a second at most, and given up when nobody waits', async () => {
  const { calls, adapter } = slowAdapter();
  const f = new Fleet({ sealer: new Sealer(KEY), adapter });
  const [a, twin] = serverList([server('a'), server('twin', { endpoint: addr('a'), locator: locator('a') })]);
  const one = new AbortController();
  const x = f.status([a], { signal: one.signal });
  const y = f.status([twin]);
  await until(() => calls.length === 1);
  one.abort();
  assert.equal((await x).servers[0].code, 'aborted');
  assert.equal(calls[0].signal.aborted, false, 'somebody still waits');
  calls[0].answer(good(1));
  assert.deepEqual([(await y).servers[0].id, (await y).servers[0].zones], ['twin', 2]);
  assert.equal((await f.status([a], { signal: AbortSignal.timeout(500) })).servers[0].zones, 2, 'the answer serves the next one too');
  assert.equal(calls.length, 1);
  // an action makes it old
  const act = f.exec([a], ['a'], 'reload', {});
  await until(() => calls.length === 2);
  calls[1].answer({ ok: true });
  await act;
  const two = new AbortController();
  const z = f.status([a], { signal: two.signal });
  await until(() => calls.length === 3);
  two.abort();
  assert.equal((await z).servers[0].code, 'aborted');
  assert.equal(calls[2].signal.aborted, true, 'nobody waits');
  // pages that are opened and closed all the time: no more than one question a second; one given up before its second never starts
  const t0 = performance.now();
  const n = calls.length;
  while (performance.now() - t0 < 1500) {
    const c = new AbortController();
    const p = Array.from({ length: 16 }, () => f.status([a], { signal: c.signal }));
    await new Promise((r) => { setTimeout(r, 10); });
    c.abort();
    await Promise.all(p);
  }
  assert.ok(calls.length - n <= 2, `${calls.length - n} questions in 1.5 s`);
  assert.equal(f.asks.size, 0);
  // the 503 of a host without the program is not kept
  const g = new Fleet({ sealer: new Sealer(KEY), adapter: { call: async () => { throw new ApiError(503, 'fleet-unavailable', 'x'); } } });
  await assert.rejects(g.status([a]), { code: 'fleet-unavailable' });
  assert.equal(g.asks.size, 0);
});

test('exec: a host that cannot call any more in the middle does not hide what was done before', async () => {
  let n = 0;
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: { call: async () => { n += 1; if (n > 1) throw new ApiError(503, 'fleet-unavailable', 'gone'); return { ok: true }; } } });
  const list = serverList([server('a'), server('b')]);
  assert.deepEqual((await f.exec(list, ['a', 'b'], 'reload', {})).results.map((r) => r.code), ['ok', 'not-started']);
  await assert.rejects(f.exec(list, ['a', 'b'], 'reload', {}), { code: 'fleet-unavailable' });
  const bug = new Fleet({ sealer: new Sealer(KEY), adapter: null });
  bug.callServer = async () => { throw new TypeError('a bug'); };
  await assert.rejects(bug.exec(list, ['a'], 'reload', {}), /a bug/);
});

// ---------------------------------------------------------------------------------------------------------------------------------- karidns-ctrl
// karidns-ctrl as a program: the double of the repository, which tests/run_ctrl_fake_test.sh compares with the real one.  answers: its answers.json; files: its other files
const FAKE = fileURLToPath(new URL('../../tests/webadmin/fake_karidns_ctrl.pl', import.meta.url));
const NO_FAKE = process.platform === 'win32' ? 'descriptors 3 and 4 do not reach perl here' : spawnSync('perl', ['-MJSON::PP', '-e', '1']).status !== 0 && 'no perl with JSON::PP';
function fakeCtrl(answers = {}, files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-ctrl-'));
  const put = (name, text) => fs.writeFileSync(path.join(dir, name), text);
  put('answers.json', JSON.stringify(answers));
  for (const [k, v] of Object.entries(files)) put(k, v);
  const pids = [];
  const argv = [];
  const run = (file, args, o) => runChild('perl', [FAKE, ...args], { ...o, env: { ...childEnv(), FAKE_KARIDNS_CTRL: dir }, spawnFn: (...a) => { const c = spawn(...a); pids.push(c.pid); argv.push(args); return c; } });
  const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const read = (name) => (fs.existsSync(path.join(dir, name)) ? fs.readFileSync(path.join(dir, name), 'utf8') : null);
  return { dir, put, read, run, pids, argv, living: () => pids.filter(alive), sent: () => (read('requests.jsonl') ?? '').split('\n').filter(Boolean).map((l) => JSON.parse(l)), adapter: ctrlAdapter({ run, file: 'karidns-ctrl', stateDir: path.join(dir, 'state') }) };
}

test('karidns-ctrl as a program: a page that is loaded again and again leaves no process, and never more than the limit', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({}, { hold: '100' });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter });
    f.shareMs = 0;
    const servers = serverList(Array.from({ length: 8 }, (_, i) => server(`s${i}`)));
    let most = 0;
    for (let i = 0; i < 5; i++) {
      const had = c.sent().length;
      const stop = new AbortController();
      const p = f.status(servers, { signal: stop.signal });
      await until(() => { most = Math.max(most, c.living().length); return new Set(c.sent().slice(had).map((x) => x.server)).size === 6; }, 4000);
      stop.abort();
      assert.ok((await p).servers.every((s) => s.code === 'aborted'));
    }
    assert.ok(most >= 6 && most <= 8, `${most} programs at once`);
    await until(() => f.slots.active === 0);
    assert.deepEqual(c.living(), [], 'a place is free when its program has ended, and all have');
  } finally {
    for (const pid of c.living()) process.kill(pid, 'SIGKILL');
    rmDir(c.dir);
  }
});

test('karidns-ctrl as a program: it has time to say what happened when its own time is up', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({}, { hold: '100' });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter, timeoutMs: 1000 });
    f.actionMs = 1000;
    const { results: [r] } = await f.exec(serverList([server('a')]), ['a'], 'reload', {});
    assert.deepEqual([r.ok, r.code, r.message], [false, 'lost', 'the session ended after the request had been sent; its outcome is not known']);
  } finally {
    rmDir(c.dir);
  }
});

test('karidns-ctrl as a program: two servers with 300 zones in three pages are compared whole', { skip: NO_FAKE }, async () => {
  const rows = (last) => ({ data: { rows: Array.from({ length: 300 }, (_, i) => ({ zone: `z${i}.test.`, serial: i === 299 ? last : 1 })) } });
  const c = fakeCtrl({ 'a/obspage': rows(1), 'b/obspage': rows(2) });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter });
    const { servers, agreement: a } = await f.status(serverList([server('a'), server('b')]));
    assert.deepEqual([servers.map((s) => [s.zones, s.zones_complete, s.problems]), a.complete, a.zones, a.compared, a.drift.map((x) => x.zone)], [[[300, true, []], [300, true, []]], true, 300, 300, ['z299.test']]);
  } finally {
    rmDir(c.dir);
  }
});

test('the adapter of karidns-ctrl: the address and the key go to its descriptor 3 only; what its answers become', async () => {
  const [s] = serverList([server('ns1')]);
  const { argv, input, fd3 } = ctrlInvocation(s, [{ op: 'reload' }], { stateDir: '/k/ctrl', timeoutMs: 10000 });
  assert.deepEqual(argv, ['call', '--profile-fd', '3', '--profile-out-fd', '4', '--state-dir', '/k/ctrl', '--timeout', '10']);
  assert.deepEqual(JSON.parse(fd3), { v: 1, name: 'ns1', addr: addr('ns1'), ...profile('ns1') });
  assert.deepEqual(input, '{"id":"1","op":"reload"}\n');

  let answer;
  const { run, calls } = makeRun(() => answer);
  const a = ctrlAdapter({ run, file: '/usr/local/bin/karidns-ctrl', stateDir: '/k/ctrl' });
  const call = (command, args = {}) => a.call(s, command, args, { timeoutMs: 5000 });
  const lines = (...o) => o.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join('\n');
  const ops = () => calls.at(-1).input.trim().split('\n').map((l) => JSON.parse(l));
  answer = exit(0, { stdout: lines({ id: '1', status: 'ok', text: 'reloaded' }) });
  assert.deepEqual(await call('reload', { zone: 'example.test', view: 'in' }), { ok: true, code: 'ok', message: 'reloaded' });
  assert.ok(calls.at(-1).opts.timeoutMs > 5000, 'longer than the --timeout of the program');
  assert.deepEqual(ops(), [{ id: '1', op: 'reload-zone', zone: 'example.test', view: 'in' }]);
  await call('reload');
  assert.deepEqual(ops(), [{ id: '1', op: 'reload' }]);
  await call('reconfig');
  assert.deepEqual(ops(), [{ id: '1', op: 'reconfig' }]);
  await call('retransfer', { zone: 'example.test' });
  assert.deepEqual(ops(), [{ id: '1', op: 'retransfer', zone: 'example.test' }]);
  answer = exit(1, { stdout: lines({ id: '1', status: 'postponed', text: 'later' }) });
  assert.deepEqual(await call('reload'), { ok: true, code: 'postponed', message: 'later' }, 'accepted, not failed');
  answer = exit(1, { stdout: lines('noise', '5', { id: '1', status: 'denied', text: 'no right' }) });
  assert.deepEqual(await call('reload'), { ok: false, code: 'denied', message: 'no right' });
  answer = exit(1, { stdout: lines({ id: '1', status: 'failed', code: 'zone.load.failed', text: 'configuration applied, but 1 zone(s) failed to load' }) });
  assert.deepEqual([(await call('reload')).code, (await call('reload')).detail], ['failed', 'zone.load.failed']);
  // what the program did not say, or not in words of the contract, is not known; only status 2 and 9 say that nothing was sent
  const odd = lines({ id: '1', status: 'done' });
  const done = lines({ id: '1', status: 'ok', text: 'reloaded' });
  answer = exit(2, { stdout: done });
  assert.deepEqual(await call('reload'), { ok: true, code: 'ok', message: 'reloaded' }, 'status 2 after the sending takes nothing back');
  for (const [r, want] of [[exit(2, { stdout: '\n' }), 'error'], [exit(2, { stdout: lines({ id: '7', status: 'ok' }) }), 'lost'], [exit(9), 'no-answer'], [exit(9, { stdout: lines({ id: '1', status: 'no-answer', text: 'x' }) }), 'no-answer'], [exit(2), 'error'], [exit(null, { timedOut: true }), 'lost'], [exit(0, { truncated: true }), 'lost'],
    [exit(null, { signal: 'SIGSEGV' }), 'lost'], [exit(0), 'lost'], [exit(0, { stdout: odd }), 'lost'], [exit(1, { stdout: lines({ id: '1', status: 'timeout' }) }), 'timeout'], [exit(1, { stdout: lines({ id: '1', status: 'not-found' }) }), 'not-found']]) {
    answer = r;
    for (const command of ['reload', 'status']) assert.deepEqual([(await call(command)).ok, (await call(command)).code], [false, want]);
  }
  answer = exit(null, { spawnError: 'ENOENT' });
  await assert.rejects(call('reload'), { status: 503, code: 'fleet-unavailable' });
  // the shapes of the contract: what a server says is in `data`
  const said = [{ version: '0.8.0', zones: 2, db_state: 'none' }, { rights: 'read' }, { store_state: 'ok' }, { alerts_active: 1, alerts_zones: 1 }, { rows: zones(1) }].map((data, i) => ({ id: String(i + 1), op: 'x', status: 'ok', request_id: 'r', instance: 'i', data }));
  answer = exit(0, { stdout: lines(...said) });
  let r = await call('status');
  assert.deepEqual(ops().map((o) => o.op), ['status', 'hello', 'store', 'stats', 'obspage'], 'one run, one handshake');
  assert.deepEqual(ops()[4], { id: '5', op: 'obspage', all: true, limit: 10000 });
  assert.deepEqual([r.data.status.version, r.data.hello.rights, r.data.store.store_state, r.data.stats.alerts_active, r.data.problems, r.data.rows.length, r.data.whole], ['0.8.0', 'read', 'ok', 1, [], 2, true]);
  answer = exit(0, { stdout: lines(...said.slice(0, 4), { ...said[4], data: { rows: zones(1), next_cursor: 'AAA=' } }) });
  assert.equal(statusData((await call('status')).data).complete, false, 'there are more zones: a limit stopped the pages');
  // several pages: one line each, `more` on all but the last; other answers may come in between
  const page = (over, ...rows) => ({ ...said[4], data: { rows: rows.map((zone) => ({ zone, serial: 1 })) }, ...over });
  const paged = async (...ls) => { answer = exit(0, { stdout: lines(...ls) }); const { data } = await call('status'); return [data.rows?.map((z) => z.zone), statusData(data).complete, data.problems]; };
  assert.deepEqual(await paged(page({ more: true }, 'a', 'b'), said[0], page({ more: true }, 'c'), said[1], said[2], said[3], page({}, 'd')), [['a', 'b', 'c', 'd'], true, []]);
  assert.deepEqual(await paged(...said.slice(0, 4), page({ more: true }, 'a'), page({})), [['a'], true, []], 'the last page may be empty');
  assert.deepEqual(await paged(...said.slice(0, 4), page({ more: true }, 'a')), [['a'], false, ['the list of zones ended early (lost)']]);
  assert.deepEqual(await paged(...said.slice(0, 4), page({ more: true }, 'a'), { id: '5', op: 'obspage', status: 'precondition' }), [['a'], false, ['the list of zones ended early (precondition)']]);
  assert.deepEqual(await paged(...said.slice(0, 4), page({ more: true, data: { zones: [] } }), page({}, 'b')), [['b'], false, []], 'a page that is not understood is missing');
  // (what a server with a database says when none of its zones is in memory, and a page that has only a cursor)
  assert.deepEqual(await paged(...said.slice(0, 4), { id: '5', status: 'ok' }), [[], true, []]);
  assert.deepEqual(await paged(...said.slice(0, 4), page({ more: true }, 'a'), page({ data: { next_cursor: 'AAA=' } })), [['a'], false, []]);
  assert.deepEqual(await paged(...said.slice(0, 4), { id: '5', status: 'ok', data: { zones: [] } }), [undefined, false, ['no answer that can be read to obspage']]);
  answer = exit(1, { stdout: lines({ id: '1', status: 'ok' }, { id: '2', status: 'denied' }) });
  r = await call('status');
  assert.deepEqual([r.data.hello, r.data.problems.length, r.data.rows], [null, 5, undefined]);
  // two servers whose answers are of another shape: no zone was compared, and that is said
  answer = exit(0, { stdout: lines(...said.map(({ data, ...o }) => ({ ...o, ...data, zones: zones(1) }))) });
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: a });
  const both = await f.status(serverList([server('ns1'), server('ns2')]));
  assert.deepEqual([both.servers.map((x) => [x.ok, x.zones, x.problems.length]), both.agreement.compared, both.agreement.differing], [[[true, 0, 4], [true, 0, 4]], 0, 0]);
});

// ---------------------------------------------------------------------------------------------------------------------------------- the API
test('seal, change, import, export: the browser gets a closed text, the entries without their profile, and an audit line without secrets', withService({}, async (d) => {
  let r = await d.as('POST', '/fleet/seal', { sealed: d.sealed(server('ns1'), server('ns2', { pk: NEXT.pk })), remove: ['ns1'], update: [{ id: 'ns2', name: 'Two' }] });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.servers, [{ id: 'ns2', name: 'Two', endpoint: addr('ns2'), notes: 'note-ns2', fingerprint: fingerprintOf(NEXT.pk), approved: true }]);
  for (const secret of [NEXT.pk.slice(0, 40), locator('ns2'), OWN]) assert.ok(!r.text.includes(secret));
  const { sealed } = r.body;
  is(await d.as('POST', '/fleet/seal', { sealed }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', {}), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { remove: ['ns2'] }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { servers: [server('x')] }), 400, 'bad-request');       // (nobody types a profile)
  is(await d.as('POST', '/fleet/seal', { add: sealed }), 400, 'seal-invalid');                 // (a list is not an entry)
  is(await d.as('POST', '/fleet/seal', { sealed: 'x'.repeat(3 << 20) }), 413, 'too-large');
  const ex = await d.as('POST', '/fleet/export', { sealed });
  assert.match(ex.headers.get('content-disposition'), /^attachment; filename="servers\.karidns-fleet"$/);
  assert.deepEqual(Object.keys(ex.body), ['format', 'version', 'key_id', 'sealed']);
  r = await d.as('POST', '/fleet/import', ex.body);
  assert.deepEqual([r.status, r.body.resealed, r.body.sealed, r.body.servers.length], [200, false, ex.body.sealed, 1]);
  is(await d.as('POST', '/fleet/import', { ...ex.body, format: 'other' }), 400, 'bad-request');
  const parts = sealed.split('.');
  is(await d.as('POST', '/fleet/import', { sealed: parts.with(3, `${parts[3].slice(0, 8)}${parts[3][8] === 'A' ? 'B' : 'A'}${parts[3].slice(9)}`).join('.') }), 400, 'seal-invalid');
  is(await d.as('POST', '/fleet/status', { sealed: d.operator.sealed }), 400, 'seal-invalid');
  const a = d.audit();
  assert.deepEqual(a.map((x) => x.op), ['fleet.seal', 'fleet.export', 'fleet.import']);
  assert.deepEqual([a[0].servers, a[0].remove, a[0].update, a[0].operator], [['ns2'], ['ns1'], ['ns2'], 'alice']);
  for (const secret of ['192.0.2.', 'Name of', 'note-', FP, PK.slice(0, 40), locator('ns2'), 'kfs1.', d.operator.password]) assert.ok(!d.log.lines.join('\n').includes(secret), `${secret} is in the log`);
}));

test('100 servers, each with a next key and the longest texts: the list and all its changes fit', withService({ answer: (s) => ({ ...good(1), profile: profile(s.id, { next: NEXT }) }) }, async (d) => {
  const text = '"'.repeat(512);
  const all = Array.from({ length: 100 }, (_, i) => server(`${'s'.repeat(29)}${String(i).padStart(3, '0')}`, { name: '"'.repeat(64), notes: text, endpoint: `[2001:db8:1111:2222:3333:4444:5555:6666]:${60000 + i}`, pk: PK, next: { ...NEXT, locator: 'e'.repeat(32) } }));
  const sealed = d.sealed(...all);
  let r = await d.as('POST', '/fleet/status', { sealed });
  assert.equal(r.status, 200, r.text.slice(0, 300));
  r = await d.as('POST', '/fleet/changes', { sealed, changed: r.body.changed });
  assert.equal(r.status, 200, r.text.slice(0, 300));
  const { servers } = d.sealer.open('servers', r.body.sealed).doc;
  assert.deepEqual([servers.length, servers.every((s) => s.next.locator === NEXT.locator && s.notes === text)], [100, true]);
}));

test('a server gets a new key: the changed profile comes with the state and with an action, goes into the list as it is by then, and what cannot be sealed costs nobody the answer', async () => {
  let next = profile('a', { next: NEXT });
  const d = await start({ answer: (s) => ({ ...good(1), ...(s.id === 'a' && next !== undefined ? { profile: next } : {}) }) });
  try {
    const sealed = d.sealed(server('a'), server('b'));
    const opened = (text) => d.sealer.open('servers', text).doc.servers;
    let r = await d.as('POST', '/fleet/status', { sealed });
    assert.ok(r.body.servers[0].ok && !r.text.includes(NEXT.locator));
    assert.deepEqual(d.sealer.open('changes', r.body.changed).doc.changes.map((c) => c.id), ['a']);
    // another tab has given the server a new name meanwhile
    const renamed = (await d.as('POST', '/fleet/seal', { sealed, update: [{ id: 'a', name: 'New name' }] })).body.sealed;
    const put = (text) => d.as('POST', '/fleet/changes', { sealed: text, changed: r.body.changed });
    const done = await put(renamed);
    assert.deepEqual([opened(done.body.sealed)[0].name, opened(done.body.sealed)[0].next], ['New name', NEXT]);
    assert.equal((await put(done.body.sealed)).body.sealed, done.body.sealed, 'the same once more: the same text, so nothing to save');
    is(await d.as('POST', '/fleet/changes', { sealed, changed: sealed }), 400, 'seal-invalid');
    is(await d.as('POST', '/fleet/changes', { sealed }), 400, 'bad-request');
    r = await d.as('POST', '/fleet/exec', { sealed: done.body.sealed, servers: ['b', 'a'], action: 'reload' });
    assert.deepEqual([r.body.ok, r.body.results.map((x) => Object.keys(x).join()), d.sealer.open('changes', r.body.changed).doc.changes.length], [true, ['id,name,ok,code', 'id,name,ok,code'], 1]);
    // one that cannot be read, and a sealing key that fails
    next = null;
    r = await d.as('POST', '/fleet/status', { sealed });
    assert.deepEqual([r.body.servers[0].ok, r.body.unsaved, r.body.changed], [true, true, undefined]);
    next = profile('a', { next: NEXT });
    const { seal } = d.app.fleet.sealer;
    d.app.fleet.sealer.seal = () => { throw new RangeError('too large'); };
    r = await d.as('POST', '/fleet/exec', { sealed, servers: ['a'], action: 'reload' });
    assert.deepEqual([r.status, r.body.ok, r.body.unsaved, r.body.changed], [200, true, true, undefined]);
    d.app.fleet.sealer.seal = seal;
    // lists with another profile of the same server do not share an answer: it is one for that profile
    d.app.fleet.shareMs = 60000;
    const n = d.calls.length;
    next = undefined;
    d.app.fleet.asked.clear();
    await d.as('POST', '/fleet/status', { sealed });
    d.app.fleet.asked.clear();
    await d.as('POST', '/fleet/status', { sealed: done.body.sealed });
    assert.equal(d.calls.slice(n).filter((c) => c.id === 'a').length, 2);
    assert.equal(d.calls.slice(n).filter((c) => c.id === 'b').length, 1);
  } finally {
    await d.close();
  }
});

test('the new key of a server in two runs, with the double of karidns-ctrl: it is confirmed only when the saved profile comes back', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({}, { 'next.a': JSON.stringify(NEXT) });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter });
    f.shareMs = 0;
    let list = serverList([server('a', { approved: false }), server('b')]);
    const round = async () => { const r = await f.status(list); if (r.changed) list = f.change(list, { changed: r.changed }); return r; };
    await round();
    assert.deepEqual([list[0].approved, list[0].next, list[0].pk, c.read('acked.a')], [true, NEXT, PK, null]);
    await round();
    assert.deepEqual([list[0].next, list[0].pk === NEXT.pk, list[0].locator, c.read('acked.a')], [undefined, true, NEXT.locator, NEXT.locator]);
    assert.equal((await round()).changed, undefined);
  } finally {
    rmDir(c.dir);
  }
});

test('an action whose answer was lost: the server is asked once what became of it, and the action is not sent again', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({ 'a/reload': { status: 'lost', text: 'gone' }, 'a/result': { status: 'ok', text: 'reloaded' }, 'b/reload': { status: 'timeout' }, 'b/result': { status: 'in-progress' }, 'c/reload': { status: 'lost', text: 'gone' }, 'c/result': { status: 'not-found' },
    'd/reload': { status: 'lost' }, 'd/result': { status: 'failed', code: 'zone.load.failed', text: 'one zone' } }, { silent: 'e' });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter });
    const ids = ['a', 'b', 'c', 'd', 'e'];
    const exec = async () => (await f.exec(serverList(ids.map((id) => server(id))), ids, 'reload', {})).results.map((r) => [r.id, r.ok, r.code, r.message, r.detail]);
    assert.deepEqual(await exec(), [['a', true, 'ok', 'reloaded', undefined], ['b', false, 'in-progress', undefined, undefined], ['c', false, 'lost', 'gone', undefined], ['d', false, 'failed', 'one zone', 'zone.load.failed'], ['e', false, 'no-answer', 'no session with the server; nothing was sent', undefined]]);
    const sent = c.sent();
    assert.equal(sent.filter((x) => x.op === 'reload').length, 4);
    for (const x of sent.filter((y) => y.op === 'result')) assert.match(`${x.query_request_id} ${x.if_instance}`, /^[0-9a-f]{32} [0-9a-f]{32}$/);
    // no time is left for the question
    f.wholeMs = 4000;
    assert.equal((await exec())[0][2], 'lost');
    assert.equal(c.sent().filter((x) => x.op === 'result').length, 4);
  } finally {
    rmDir(c.dir);
  }
});

test('the time of an action: long when it starts at once, shorter after a wait, never under that of a question; everything is over in 55 seconds', async () => {
  const limits = [];
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: { call: async (s, command, args, { timeoutMs }) => { limits.push([command, Math.round(timeoutMs / 1000)]); return { ok: false, code: 'lost', request: { id: 'x' } }; } } });
  const list = serverList([server('a')]);
  await f.exec(list, ['a'], 'reload', {});
  await f.status(list);
  const now = performance.now.bind(performance);
  let skip = 0;
  performance.now = () => now() + skip;
  try {
    for (const waited of [20, 39]) {
      const { run } = f.slots;
      f.slots.run = function r(fn, o) { f.slots.run = run; skip += waited * 1000; return run.call(this, fn, o); };
      await f.exec(list, ['a'], 'reload', {});
    }
  } finally {
    performance.now = now;
  }
  assert.deepEqual(limits, [['reload', 35], ['result', 10], ['status', 10], ['reload', 30], ['result', 10], ['reload', 11], ['result', 10]]);
});

test('a host with another key than the one the servers know (its directory was lost): said so, and not "error"', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({}, { fpr: 'e'.repeat(32) });
  try {
    const f = new Fleet({ sealer: new Sealer(KEY), adapter: c.adapter });
    const list = serverList([server('a')]);
    assert.equal((await f.status(list)).servers[0].code, 'other-key');
    assert.equal((await f.exec(list, ['a'], 'reload', {})).results[0].code, 'other-key');
    assert.deepEqual(c.sent(), []);
    f.adapter.fingerprint = async () => { throw new ApiError(503, 'fleet-unavailable', 'x'); };
    assert.equal((await f.exec(list, ['a'], 'reload', {})).results[0].code, 'error', 'when that cannot be found out');
  } finally {
    rmDir(c.dir);
  }
});

test('changedProfile: the last whole line counts; one that is cut off is none; one that cannot be read is told', () => {
  const line = (p) => `${JSON.stringify({ v: 1, name: 'a', addr: '192.0.2.1:954', ...p })}\n`;
  assert.deepEqual(changedProfile(line(profile('a', { approved: false })) + line(profile('a'))), profile('a'));
  assert.deepEqual(changedProfile(line(profile('a', { approved: false })) + line(profile('a')).slice(0, -1)), profile('a', { approved: false }));
  assert.deepEqual([changedProfile(), changedProfile(''), changedProfile(line(profile('a')).slice(0, -1))], [undefined, undefined, undefined]);
  assert.deepEqual([changedProfile('x\n'), changedProfile(line({ ...profile('a'), pk: 'x' })), changedProfile(line({ ...profile('a'), v: 2 })), changedProfile(line({ ...profile('a'), more: 1 }))], [null, null, null, null]);
});

// ---------------------------------------------------------------------------------------------------------------------------------- enrollment
test('enroll: the new entry comes sealed and goes into the list as it is by then; the code is nowhere but on standard input', { skip: NO_FAKE }, async () => {
  const c = fakeCtrl({}, { code: CODE, enroll: 'wait' });
  const d = await start({ run: c.run });
  try {
    assert.deepEqual((await d.as('GET', '/fleet/key')).body, { api: 1, fingerprint: OWN });
    const body = { id: 'ns1', name: 'First', endpoint: '192.0.2.7:954', notes: 'n', code: `${CODE.slice(0, 35)}\n${CODE.slice(36).toLowerCase()}` };
    const r = await d.as('POST', '/fleet/enroll', body);
    assert.deepEqual([r.status, r.body.id, r.body.approved, r.body.fingerprint], [200, 'ns1', false, OWN], r.text);
    let l = await d.as('POST', '/fleet/seal', { add: r.body.sealed });
    assert.deepEqual(l.body.servers.map((s) => [s.id, s.name, s.endpoint, s.notes, s.approved]), [['ns1', 'First', '192.0.2.7:954', 'n', false]], l.text);
    // root answers: the next question for the state brings it
    const st = await d.as('POST', '/fleet/status', { sealed: l.body.sealed });
    assert.equal(st.body.servers[0].ok, true, st.text);
    l = await d.as('POST', '/fleet/changes', { sealed: l.body.sealed, changed: st.body.changed });
    assert.equal(l.body.servers[0].approved, true);
    // approved at once (the fingerprint was given in advance)
    c.put('enroll', '');
    const keygens = () => c.argv.filter((x) => x[0] === 'keygen').length;
    const n = keygens();
    const at = await d.as('POST', '/fleet/enroll', { ...body, id: 'ns2' });
    assert.deepEqual([at.body.approved, at.body.fingerprint, keygens() - n], [true, OWN, 0], 'the queue of the key is used once');
    // what goes wrong
    c.put('enroll', 'no');
    is(await d.as('POST', '/fleet/enroll', body), 409, 'enroll-refused');
    is(await d.as('POST', '/fleet/enroll', { ...body, code: CODE.replace('A', 'B') }), 504, 'enroll-no-answer');
    is(await d.as('POST', '/fleet/enroll', { ...body, code: CODE.replace('A', '1') }), 400, 'enroll-bad-code');
    is(await d.as('POST', '/fleet/enroll', { ...body, code: 'ABC' }), 400, 'bad-request');
    is(await d.as('POST', '/fleet/enroll', { ...body, endpoint: 'ns1.example.test:954' }), 400, 'bad-request');
    const said = d.log.lines.join('\n') + c.argv.join('\n');
    for (const part of CODE.split(' ').concat(CODE.toLowerCase().split(' '), CODE.replaceAll(' ', ''))) assert.ok(!said.includes(part), 'the code is in a log or in the arguments');
    assert.ok(!d.log.lines.some((x) => x.includes('192.0.2.')));
    assert.deepEqual(d.audit().filter((x) => x.op === 'fleet.enroll.done').map((x) => [x.server, x.code]), [['ns1', 'waiting'], ['ns2', 'approved'], ['ns1', 'enroll-refused'], ['ns1', 'enroll-no-answer'], ['ns1', 'bad-request']]);
  } finally {
    await d.close();
    rmDir(c.dir);
  }
});

test('enroll and keygen of a program that fails, is not there, or finds the code wrong; one at a time', async () => {
  let answer;
  let active = 0;
  let most = 0;
  const run = async () => { active += 1; most = Math.max(most, active); await new Promise((r) => { setTimeout(r, 5); }); active -= 1; return answer; };
  const f = new Fleet({ sealer: new Sealer(KEY), adapter: ctrlAdapter({ run, file: 'x', stateDir: '/k' }) });
  const enroll = () => f.enroll({ id: 'a', name: 'n', endpoint: '192.0.2.1:954', code: 'x' });
  for (const [r, want] of [[{ spawnError: 'ENOENT' }, { status: 503, code: 'fleet-unavailable' }], [{ stderr: 'karidns-ctrl: this is not an enrollment code of' }, { status: 400, code: 'enroll-bad-code' }], [{ stderr: 'karidns-ctrl: the state directory has mode 0755' }, { status: 503, detail: 'karidns-ctrl: the state directory has mode 0755' }]]) {
    answer = exit(2, { fd4: '', ...r });
    await assert.rejects(enroll(), want);
  }
  answer = exit(null, { fd4: '', timedOut: true });
  await assert.rejects(enroll(), { code: 'enroll-no-answer' });
  answer = exit(3);
  await assert.rejects(f.fingerprint(), { status: 503, detail: 'karidns-ctrl: it ended with status 3' });
  answer = exit(0, { stdout: `On the server: karictl remote enroll --name webadmin --allow read --expect-fingerprint ${OWN}\n`, fd4: `${JSON.stringify({ v: 1, name: 'a', addr: 'x', ...profile('a') })}\n` });
  most = 0;
  let runs = 0;
  answer = { ...answer, get code() { runs += 1; return 0; } };
  const [made] = await Promise.all([enroll(), f.fingerprint(), enroll(), f.fingerprint()]);
  assert.deepEqual([most, made.fingerprint], [1, OWN], 'the fingerprint is that of the profile');
  // whoever goes away before the turn does not use up the code
  runs = 0;
  const client = new AbortController();
  const first = enroll();
  const second = f.enroll({ id: 'b', name: 'n', endpoint: '192.0.2.1:954', code: 'y' }, { signal: client.signal });
  client.abort();
  await assert.rejects(second, { code: 'busy' });
  await first;
  await new Promise((r) => { setTimeout(r, 20); });
  assert.equal(active, 0);
  assert.ok(runs > 0 && runs < 4, `${runs}`);
});

test('a list of the key before a rotation is sealed again by the import', withService({ sealer: new Sealer(KEY, Buffer.alloc(32, 6)) }, async (d) => {
  const old = new Fleet({ sealer: new Sealer(Buffer.alloc(32, 6)) }).seal(serverList([server('a')]));
  const r = await d.as('POST', '/fleet/import', { sealed: old });
  assert.deepEqual([r.body.resealed, d.sealer.open('servers', r.body.sealed).current], [true, true]);
}));

test('status: two servers have the same serials, one is behind, one has a database, one does not answer', withService({
  answer: (s) => {
    if (s.id === 'down') return { ok: false, code: 'no-answer' };
    if (s.id === 'boom') throw new Error('x');
    const g = good(s.id === 'stale' ? 9 : 10);
    return s.id === 'other' ? { ...g, data: { ...g.data, status: { db_state: 'ready' }, rows: g.data.rows.slice(1) } } : g;
  },
}, async (d) => {
  const seal = (list) => d.sealed(...list);
  let r = await d.as('POST', '/fleet/status', { sealed: seal([server('a'), server('b')]) });
  assert.deepEqual([r.body.agreement.differing, r.body.agreement.compared, r.body.agreement.drift, r.body.agreement.in_memory], [0, 2, [], 0]);
  r = await d.as('POST', '/fleet/status', { sealed: seal([server('a'), server('b'), server('stale'), server('down'), server('boom')]) });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.servers.map((s) => [s.id, s.ok, s.code]), [['a', true, 'ok'], ['b', true, 'ok'], ['stale', true, 'ok'], ['down', false, 'no-answer'], ['boom', false, 'error']]);
  assert.deepEqual(r.body.summary, { total: 5, ok: 3, failed: 2, alerts: 0 });
  assert.deepEqual([r.body.agreement.compared_servers, r.body.agreement.not_compared, r.body.agreement.compared, r.body.agreement.differing], [3, 2, 2, 1]);
  assert.deepEqual(r.body.agreement.drift[0].servers.map((s) => [s.server, s.serial]), [['a', 10], ['b', 10], ['stale', 9]]);
  r = await d.as('POST', '/fleet/status', { sealed: seal([server('a'), server('other')]) });
  assert.deepEqual([r.body.agreement.drift, r.body.agreement.in_memory, r.body.agreement.complete, r.body.servers.map((s) => s.in_memory)], [[], 1, false, [false, true]]);
}));

test('exec: a mistake stops the request before anything is sent; results per server; the audit trail', withService({ answer: (s) => (s.id === 'b' ? { ok: false, code: 'busy', message: 'later' } : { ok: true, message: 'done' }) }, async (d) => {
  const { sealed } = { sealed: d.sealed(server('a'), server('b')) };
  const exec = (over) => d.as('POST', '/fleet/exec', { sealed, servers: ['a'], action: 'reload', ...over });
  is(await exec({ servers: ['a', 'zz'] }), 400, 'bad-request');
  is(await exec({ servers: ['a', 'a'] }), 400, 'bad-request');
  is(await exec({ servers: [] }), 400, 'bad-request');
  is(await exec({ action: 'status' }), 400, 'bad-request');
  is(await exec({ action: 'retransfer' }), 400, 'bad-request');
  is(await exec({ action: 'reconfig', zone: 'example.test' }), 400, 'bad-request');
  is(await exec({ view: 'in' }), 400, 'bad-request');
  is(await exec({ zone: 'example.test', view: 'a\nb' }), 400, 'bad-request');
  is(await exec({ zone: 'a b' }), 400, 'bad-request');
  assert.deepEqual(d.calls, [], 'no server was called');
  const r = await exec({ servers: ['b', 'a'], action: 'retransfer', zone: 'Example.test.', view: 'my view' });
  assert.deepEqual(r.body, { api: 1, action: 'retransfer', ok: false, results: [{ id: 'b', name: 'Name of b', ok: false, code: 'busy', message: 'later' }, { id: 'a', name: 'Name of a', ok: true, code: 'ok', message: 'done' }] });
  assert.deepEqual(d.calls.map((c) => c.args), [{ zone: 'example.test', view: 'my view' }, { zone: 'example.test', view: 'my view' }]);
  is(await exec({ action: 'evict' }), 400, 'bad-request');
  const a = d.audit().filter((x) => x.action === 'retransfer' && x.op !== 'fleet.exec.refused');
  assert.deepEqual(a.map((x) => [x.op, x.zone, x.servers ?? x.results]), [['fleet.exec', 'example.test', ['b', 'a']], ['fleet.exec.done', undefined, { b: 'busy', a: 'ok' }]]);
  assert.equal(d.audit().find((x) => x.op === 'fleet.exec.refused').code, 'bad-request');
}));

test('without karidns-ctrl: 503, the lists still work, and nothing in the log names a server', withService({ run: async () => exit(null, { spawnError: 'spawn ENOENT' }) }, async (d) => {
  const { sealed } = { sealed: d.sealed(server('a')) };
  is(await d.as('POST', '/fleet/status', { sealed }), 503, 'fleet-unavailable');
  is(await d.as('POST', '/fleet/exec', { sealed, servers: ['a'], action: 'reload' }), 503, 'fleet-unavailable');
  assert.ok(!d.log.lines.some((l) => l.includes('192.0.2.')));
}));

// ---------------------------------------------------------------------------------------------------------------------------------- who may
test('every fleet route: no session 401, a bearer token 403 session-only, no CSRF token or another Origin 403', withService({}, async (d) => {
  for (const { method, path: p } of FLEET_ROUTES) {
    const body = method === 'GET' ? undefined : {};
    is(await d.request(method, p, { body }), 401, 'unauthenticated');
    is(await d.request(method, p, { body, cookie: 'made-up' }), 401, 'unauthenticated');
    is(await d.request(method, p, { body, token: `kdt_1_${'a'.repeat(43)}` }), 403, 'session-only');
    is(await d.request(method, p, { body, token: 'x', cookie: d.s.cookie }), 400, 'both-credentials');
    if (method === 'GET') continue;                                    // (it changes nothing)
    is(await d.as(method, p, {}, { csrf: undefined }), 403, 'csrf');
    is(await d.as(method, p, {}, { csrf: 'x' }), 403, 'csrf');
    is(await d.as(method, p, {}, { origin: 'https://evil.example' }), 403, 'csrf');
  }
  assert.deepEqual(d.calls, []);
}));

test('the same routes behind the login of a service with a database: a token of a global master and a user without the global grant are refused', async () => {
  assert.ok(!ROUTES.some((r) => r.path.startsWith('/fleet')), 'the service with a database has no fleet routes');
  assert.ok(FLEET_ROUTES.every((r) => r.sessionOnly));
  const d = await deploy();
  const srv = await listen(d.app, new Router(FLEET_ROUTES));
  try {
    await cast(d);
    let sent = 0;
    d.app.fleet = new Fleet({ sealer: new Sealer(KEY), adapter: { call: async () => { sent += 1; } } });
    const root = await d.login('root', 'correct horse battery');
    const dom = await d.login('dom', 'dom password 12345');
    const { token } = (await d.as(root)('POST', '/tokens', { body: { name: 't', password: 'correct horse battery' } })).body;
    assert.match(token, /^kdt_/);
    const post = async (p, body, headers, method = 'POST') => {
      const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/v1${p}`, { method, headers: { 'Content-Type': 'application/json', Origin: ORIGIN, ...headers }, body: method === 'GET' ? undefined : JSON.stringify(body) });
      const text = await r.text();
      return { status: r.status, text, body: JSON.parse(text) };
    };
    const session = (s) => ({ Cookie: `karidns_session=${s.cookie}`, 'X-KariDNS-CSRF': s.csrf });
    for (const { method, path: p } of FLEET_ROUTES) {
      is(await post(p, {}, {}, method), 401, 'unauthenticated');
      is(await post(p, {}, { Authorization: `Bearer ${token}` }, method), 403, 'session-only');
      is(await post(p, {}, session(dom), method), 403, 'forbidden');
    }
    assert.equal(sent, 0);
    assert.equal((await post('/fleet/export', { sealed: d.app.fleet.seal([server('a')]) }, session(root))).status, 200);
  } finally {
    await closeServer(srv, 0);
    await d.close();
  }
});

test('the sign-in: a wrong password, a file of another key, a changed file and a locked operator give one answer; the session and its end', withService({}, async (d) => {
  is(await d.login({ password: 'wrong' }), 401, 'invalid-credentials');
  is(await d.login({ operator: (await createOperator(new Sealer(Buffer.alloc(32, 9)), 'eve', d.config.settings)).sealed }), 401, 'invalid-credentials');
  is(await d.login({ operator: new Fleet({ sealer: d.sealer }).seal([]) }), 401, 'invalid-credentials');
  is(await d.request('POST', '/auth/login', { body: { operator: 'x', password: 'y' }, origin: 'https://evil.example' }), 403, 'csrf');
  await assert.rejects(createOperator(d.sealer, 'a b', d.config.settings), /the name/);
  const me = await d.as('GET', '/auth/me');
  assert.deepEqual([me.body.principal.name, me.body.session.csrf, me.body.capabilities.global], ['alice', d.s.csrf, true]);
  assert.match(d.s.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  assert.deepEqual((await d.request('GET', '/health')).body, { api: 1, status: 'ok', mode: 'stateless' });
  assert.equal((await d.as('GET', '/version')).body.fleet.key_id, d.sealer.id);
  const two = await d.login();
  const three = await d.login();
  assert.equal((await d.as('POST', '/auth/logout', {}, { cookie: two.cookie, csrf: two.csrf })).status, 204);
  is(await d.request('GET', '/auth/me', { cookie: two.cookie }), 401, 'unauthenticated');
  assert.equal((await d.as('POST', '/auth/logout', { all: true })).status, 204);
  is(await d.request('GET', '/auth/me', { cookie: three.cookie }), 401, 'unauthenticated');
  for (let i = 0; i < 10; i++) await d.login({ password: 'wrong' });
  is(await d.login(), 401, 'invalid-credentials');
  assert.ok(d.log.lines.some((l) => /\(locked\)/.test(l)));
  assert.ok(!d.log.lines.join('\n').includes(d.operator.password));
}));

test('tries while the lock is on do not make it longer', async () => {
  let t = 1_800_000_000_000;
  const d = await start({ now: () => t });
  try {
    for (let i = 0; i < 10; i++) await d.login({ password: 'wrong' });
    for (let i = 0; i < 7; i++) is(await d.login(), 401, 'invalid-credentials');
    t += 15 * 60000 + 1000;
    assert.equal((await d.login()).status, 200, 'the lock is 15 minutes, whatever came in between');
  } finally {
    await d.close();
  }
});

test('the sign-in with TOTP: a code once, none that could be used before the service started; a file without TOTP; the pace', async () => {
  let t = 1_800_000_000_000;
  const d = await start({ settings: { 'require-totp': 'global', 'rate-login': 5 }, now: () => t });
  try {
    is(d.s, 401, 'totp-required');
    const secret = base32Decode(/secret=([A-Z2-7]+)/.exec(d.operator.uri)[1]);
    const codeAt = (k = 0) => hotp(secret, totpStep(t / 1000) + k);
    is(await d.login({ totp: codeAt() }), 401, 'invalid-credentials');
    is(await d.login({ totp: codeAt(1) }), 401, 'invalid-credentials');         // (a service that ran a moment ago took this one too)
    t += 60000;
    const used = codeAt();
    assert.equal((await d.login({ totp: used })).status, 200);
    is(await d.login({ totp: used }), 401, 'invalid-credentials');
    t += 60000;
    const plain = await createOperator(d.sealer, 'bob', { ...d.config.settings, 'require-totp': 'none' });
    assert.equal(plain.uri, null);
    is(await d.login({}, plain), 403, 'totp-required');
    let r;
    for (let i = 0; i < 6; i++) r = await d.login({ password: 'wrong' });
    is(r, 429, 'rate-limited');
    assert.ok(Number(r.headers.get('retry-after')) > 0);
  } finally {
    await d.close();
  }
});

test('require-totp made stricter by SIGHUP ends the sessions that gave no code, their live views too; those that gave one go on', async () => {
  for (const mode of ['global', 'all']) {
    let t = 1_800_000_000_000;
    const d = await start({ now: () => t });
    try {
      d.app.fleet.secondMs = 2;
      const set = (v) => d.app.setConfig({ ...d.config, settings: { ...d.config.settings, 'require-totp': v } });
      t += 60000;
      const op = await createOperator(d.sealer, 'bob', { ...d.config.settings, 'require-totp': mode });
      const secret = base32Decode(/secret=([A-Z2-7]+)/.exec(op.uri)[1]);
      const bob = await d.login({ totp: hotp(secret, totpStep(t / 1000)) }, op);
      const { sealed } = { sealed: d.sealed(server('a')) };
      const open = async (s) => events(await d.raw('POST', '/fleet/stream', { body: { sealed, interval: 5 }, cookie: s.cookie, csrf: s.csrf }));
      const [without, passed] = [await open(d.s), await open(bob)];
      await until(() => without.got.length > 0 && passed.got.length > 0);
      set(mode);
      await until(() => without.got.at(-1)[0] === 'end');
      assert.deepEqual(without.got.at(-1), ['end', { code: 'unauthenticated' }]);
      is(await d.as('GET', '/auth/me'), 401, 'unauthenticated');
      const n = passed.got.length;
      await until(() => passed.got.length > n + 2);
      assert.ok(passed.got.every(([e]) => e === 'status'));
      assert.equal((await d.request('GET', '/auth/me', { cookie: bob.cookie })).status, 200);
      // a session that was refused does not come back; a new sign-in is judged by the setting of now
      is(await d.login(), 403, 'totp-required');
      set('none');
      is(await d.as('GET', '/auth/me'), 401, 'unauthenticated');
      assert.equal((await d.login()).status, 200);
    } finally {
      await d.close();
    }
  }
});

test('the pace of one operator and of its codes; the number of sessions; idle and absolute time', async () => {
  let t = 1_800_000_000_000;
  const d = await start({ settings: { 'session-idle': '10m', 'session-max': '30m' }, now: () => t });
  try {
    const { sessions } = d.app;
    t += 9 * 60000;
    assert.equal((await d.as('GET', '/auth/me')).status, 200);
    t += 11 * 60000;
    is(await d.as('GET', '/auth/me'), 401, 'unauthenticated');
    const s = await d.login();
    for (let i = 0; i < 3; i++) { t += 9 * 60000; assert.equal((await d.request('GET', '/auth/me', { cookie: s.cookie })).status, 200); }
    t += 4 * 60000;
    is(await d.request('GET', '/auth/me', { cookie: s.cookie }), 401, 'unauthenticated');
    // a page that asks by itself (a stream, or the state again and again) is no use of the session
    const idle = await d.login();
    const { sealed } = { sealed: d.sealed(server('a')) };
    const ask = () => d.as('POST', '/fleet/status', { sealed }, { cookie: idle.cookie, csrf: idle.csrf });
    t += 6 * 60000;
    assert.equal((await ask()).status, 200);
    t += 6 * 60000;
    is(await ask(), 401, 'unauthenticated');
    for (let i = 0; i < 40; i++) sessions.make({ id: 'x' });
    assert.equal(sessions.map.size, 32);
    for (let i = 0; i < 1100; i++) sessions.make({ id: `p${i}` });
    assert.equal(sessions.map.size, 1000);
    // the buckets of the name and of the codes, alone
    d.app.buckets.loginUser.take = (k) => (k.startsWith('totp:') ? 0 : 7);
    is(await d.login(), 429, 'rate-limited');
    d.app.buckets.loginUser.take = (k) => (k.startsWith('totp:') ? 7 : 0);
    const op = await createOperator(d.sealer, 'carol', { ...d.config.settings, 'require-totp': 'all' });
    is(await d.login({ totp: '123456' }, op), 429, 'rate-limited');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- the live view
function events(res) {
  const got = [];
  let rest = '';
  const over = (async () => {
    const dec = new TextDecoder();
    for await (const chunk of res.body) {
      const blocks = (rest + dec.decode(chunk, { stream: true })).split('\n\n');
      rest = blocks.pop();
      for (const b of blocks) got.push([/^event: (.*)$/m.exec(b)[1], JSON.parse(/^data: (.*)$/m.exec(b)[1])]);
    }
  })().catch(() => {});
  return { got, over };
}

test('stream: a round every interval, a round that fails, the end with the session, the limits, the end of the service', async () => {
  let t = 1_800_000_000_000;
  let n = 0;
  const d = await start({ settings: { 'session-idle': '10m' }, now: () => t, answer: () => { n += 1; if (n === 2) throw new ApiError(503, 'fleet-unavailable', 'gone'); return good(n); } });
  try {
    d.app.fleet.secondMs = 2;
    const { sealed } = { sealed: d.sealed(server('a')) };
    const open = (over = {}) => d.raw('POST', '/fleet/stream', { body: { sealed, interval: 5, ...over }, cookie: d.s.cookie, csrf: d.s.csrf });
    const refused = async (over) => { const r = await open(over); return { status: r.status, body: await r.json() }; };
    is(await refused({ sealed: 'x' }), 400, 'seal-invalid');
    is(await refused({ interval: 4 }), 400, 'bad-request');
    const res = await open();
    assert.equal(res.headers.get('content-type'), 'text/event-stream; charset=utf-8');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    let s = events(res);
    await until(() => s.got.length >= 3);
    assert.deepEqual(s.got.slice(0, 3).map(([e]) => e), ['status', 'problem', 'status']);
    assert.equal(s.got[0][1].servers[0].id, 'a');
    assert.deepEqual(s.got[1][1], { code: 'fleet-unavailable', detail: 'gone' });
    t += 11 * 60000;                                                   // the stream does not keep the session alive
    await s.over;
    assert.deepEqual(s.got.at(-1), ['end', { code: 'unauthenticated' }]);
    assert.equal(d.app.fleet.streams.size, 0);

    Object.assign(d.s, await d.login());
    const four = await Promise.all([1, 2, 3, 4].map(() => open()));
    is(await refused(), 503, 'busy');
    await four[0].body.cancel();
    await until(() => d.app.fleet.streams.size === 3);                 // a client that goes away frees its place
    d.app.fleet.maxStreams = 3;
    is(await refused(), 503, 'busy');
    s = events(four[1]);
    await until(() => s.got.length > 0);
    d.app.fleet.close();
    await s.over;
    assert.deepEqual(s.got.at(-1), ['end', { code: 'stopped' }]);
    await until(() => d.app.fleet.streams.size === 0);
    await Promise.all(four.slice(2).map((r) => r.body.cancel()));
  } finally {
    await d.close();
  }
});

test('stream: a client that is gone before the stream starts holds no place, and no server is asked for it', withService({}, async (d) => {
  const { fleet } = d.app;
  const { sealed } = { sealed: d.sealed(server('a')) };
  let res;
  const { authenticate } = d.app;
  d.app.authenticate = (app, ctx, route) => { res = ctx.res; return authenticate(app, ctx, route); };
  const client = new AbortController();
  const { withList } = fleet;
  fleet.withList = async (...a) => { fleet.withList = withList; client.abort(); await until(() => res.closed); return withList.apply(fleet, a); };
  await assert.rejects(d.raw('POST', '/fleet/stream', { body: { sealed }, cookie: d.s.cookie, csrf: d.s.csrf, signal: client.signal }), { name: 'AbortError' });
  await until(() => d.log.lines.some((l) => l.includes('POST /fleet/stream')));                // (the line of a request that is over)
  assert.deepEqual([d.calls, fleet.streams.size], [[], 0]);
}));

test('stream: a client that takes nothing is cut off; a bug ends the stream and is logged', async () => {
  const d = await start({ answer: () => ({ ok: true, data: { problems: Array(50).fill('x'.repeat(250)), rows: [] } }) });
  try {
    d.app.fleet.secondMs = 0;
    d.app.exportStallMs = 100;
    const { sealed } = { sealed: d.sealed(...Array.from({ length: 50 }, (_, i) => server(`s${i}`))) };
    const body = JSON.stringify({ sealed });
    const sock = net.connect(d.port, '127.0.0.1');
    sock.on('error', () => {});
    sock.pause();
    sock.write(`POST /api/v1/fleet/stream HTTP/1.1\r\nHost: x\r\nOrigin: ${ORIGIN}\r\nCookie: karidns_session=${d.s.cookie}\r\nX-KariDNS-CSRF: ${d.s.csrf}\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    await until(() => d.app.fleet.streams.size === 1);
    await until(() => d.app.fleet.streams.size === 0);
    sock.destroy();
    let rounds = 0;
    d.app.fleet.status = async () => { rounds += 1; if (rounds === 2) throw new TypeError('a bug'); return {}; };
    const s = events(await d.raw('POST', '/fleet/stream', { body: { sealed }, cookie: d.s.cookie, csrf: d.s.csrf }));
    await s.over;
    assert.ok(d.log.lines.some((l) => l.startsWith('error') && l.includes('a bug')));
    assert.equal(d.app.fleet.streams.size, 0);
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- the configuration and the command line
test('mode = stateless: the settings of a database are refused, and those of this mode with a database', () => {
  const problems = (over, more = '') => validate(parseConfig(`${confOf(over)}\n${more}`));
  assert.deepEqual(problems({}), []);
  assert.deepEqual(problems({ 'ctrl-state-dir': '/k' }), []);
  assert.throws(() => parseConfig('ctrl-state-dir = k'), /absolute/);
  assert.match(problems({ database: 'sqlite3' })[0], /'database' is for a service with a database/);
  for (const [k, v] of [['sqlite-file', '/x'], ['auth-file', '/x'], ['api-conninfo-file', '/x'], ['check-conninfo-file', '/x'], ['karictl-config', '/x'], ['reload-after-change', 'yes'], ['webhook-allow', '192.0.2.1'], ['webhook-allow-http', 'yes']]) {
    assert.equal(problems({ [k]: v }).length, 1, k);
  }
  assert.match(problems({}, '[dataset a]\nschema = a')[0], /no \[dataset\]/);
  assert.match(problems({}, '[oidc a]\nissuer = https://idp.example.test')[0], /no \[oidc\]/);
  assert.throws(() => parseConfig('mode = other'), /mode/);
  assert.equal(parseArgs(['--stateless']).stateless, true);
  assert.throws(() => parseArgs(['--rotate-seal-key', '--check']), /goes alone/);
});

test('ctrl-state-dir: what karidns-ctrl refuses is told by --check', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-sd-'));
  try {
    assert.equal(stateDirProblem(path.join(dir, 'none')).missing, true);
    assert.match(stateDirProblem('x\0').text, /cannot be read/);
    const st = (over) => ({ isDirectory: () => true, uid: 5, mode: 0o40700, ...over });
    const of = (over) => stateDirProblem('/k', { st: st(over), uid: 5 })?.text;
    assert.deepEqual([of(), of({ isDirectory: () => false }), of({ uid: 0 }), of({ mode: 0o40750 })], [undefined, 'is not a directory', 'is not owned by the user running karidns-webadmin', 'has mode 0750, it must be 0700']);
  } finally {
    rmDir(dir);
  }
});

test('the page of this mode is `/`; no page with ui = no; a service with a database does not have it', () => {
  assert.equal(databaseUi(defaultUiDir()).has('/fleet.html'), false);
  const ui = statelessUi({ ui: true });
  assert.match(ui.get('/index.html').body.toString(), /\/ui\/js\/fleetpage\.js/);
  assert.equal(statelessUi({ ui: false }), null);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-fui-'));
  try {
    fs.writeFileSync(path.join(dir, 'index.html'), 'x');
    assert.throws(() => statelessUi({ ui: true, 'ui-dir': dir }), /no fleet\.html/);
  } finally {
    rmDir(dir);
  }
});

// every file under a directory with its content
const treeOf = (dir) => Object.fromEntries(fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => {
  const f = path.join(e.parentPath, e.name);
  return [path.relative(dir, f), fs.readFileSync(f, 'utf8')];
}));

test('the real command line and an empty host: only the key is written, whatever lists pass through', { skip: process.platform === 'win32' && 'no file modes here' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-empty-'));
  const tmp = path.join(dir, 'tmp');
  fs.mkdirSync(tmp);
  const oldTmp = process.env.TMPDIR;
  process.env.TMPDIR = tmp;                                           // (a temporary file of the service would be found below)
  const cwd = process.cwd();
  const proc = new EventEmitter();
  try {
    const port = await new Promise((resolve) => {
      const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
    });
    const origin = `http://127.0.0.1:${port}`;
    const conf = path.join(dir, 'w.conf');
    const keyFile = path.join(dir, 'seal.key');
    const write = (over = {}) => fs.writeFileSync(conf, `${confOf({ mode: 'database', listen: `127.0.0.1:${port}`, 'public-origin': origin, 'seal-key-file': keyFile, 'karidns-ctrl': path.join(dir, 'no-ctrl'), 'ctrl-state-dir': path.join(dir, 'ctrl'), 'scrypt-ln': 14, ...over })}\n`, { mode: 0o600 });
    write();
    const cli = async (argv, deps = {}, proc = new EventEmitter()) => {
      let out = '';
      let err = '';
      const status = await main(['-c', conf, ...argv], { stdout: { write: (x) => { out += x; } }, stderr: { write: (x) => { err += x; } }, proc, deps });
      return { status, out, err };
    };
    let r = await cli(['--stateless', '--check']);
    assert.equal(r.status, 0, r.err);
    assert.match(r.err, /warning: karidns-ctrl .*ENOENT/);
    assert.match(r.err, /warning: seal-key-file .* is not there yet/);
    assert.match(r.err, /warning: ctrl-state-dir .* is not there yet/);
    assert.deepEqual(Object.keys(treeOf(dir)), ['w.conf'], '--check makes no key');
    r = await cli(['--stateless', '--create-admin', 'alice']);
    assert.equal(r.status, 0, r.err);
    const operator = /^(kfs1\..*)$/m.exec(r.out)[1];
    const password = /password \(shown once\): (\S+)/.exec(r.out)[1];
    assert.match((await cli(['--stateless', '--check'])).out, /seal-key-file .*: fine \(key id [0-9a-f]{16}\)/);
    assert.equal((await cli(['--stateless', '--create-admin', 'a b'])).status, 1);
    assert.match((await cli(['--rotate-seal-key'])).err, /is for mode = stateless/);
    assert.match((await cli(['--stateless', '--rotate-totp-key'])).err, /are for a service with a database/);

    const log = memLog();
    process.chdir(dir);
    const running = cli(['--stateless'], { createLogger: () => log }, proc);
    await until(() => log.lines.some((l) => /started \(stateless/.test(l)));
    const post = async (p, body, headers = {}) => {
      const res = await fetch(`${origin}/api/v1${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: origin, ...headers }, body: JSON.stringify(body) });
      return { res, body: await res.json() };
    };
    const l = await post('/auth/login', { operator, password });
    assert.equal(l.res.status, 200, JSON.stringify(l.body));
    const h = { Cookie: /karidns_session=[^;]+/.exec(l.res.headers.get('set-cookie'))[0], 'X-KariDNS-CSRF': l.body.csrf };
    const sealed = new Fleet({ sealer: loadSealer(keyFile, fs) }).seal([server('secret-server')]);
    assert.equal((await post('/fleet/status', { sealed }, h)).res.status, 503);
    await post('/fleet/import', { sealed }, h);
    await post('/fleet/export', { sealed }, h);
    assert.match(await (await fetch(`${origin}/`)).text(), /fleetpage\.js/);
    // SIGHUP: rates change, what needs a restart stays, a configuration that is wrong changes nothing
    write({ 'rate-login': 7, 'seal-key-file': '/elsewhere' });
    proc.emit('SIGHUP');
    assert.ok(log.lines.some((x) => /changes seal-key-file: that needs a restart/.test(x)), log.lines.join('\n'));
    write({ 'rate-login': 7, 'session-max': '1m' });
    proc.emit('SIGHUP');
    assert.ok(log.lines.some((x) => /the configuration was not read: .*session-max/.test(x)), log.lines.join('\n'));
    write();
    // the only things on this host: the configuration and the key
    const files = treeOf(dir);
    assert.deepEqual(Object.keys(files).sort(), ['seal.key', 'w.conf']);
    assert.match(files['seal.key'], /^[0-9a-f]{64}\n$/);
    const all = Object.values(files).join('');
    for (const secret of ['secret-server', '192.0.2.', FP, PK.slice(0, 40), password, 'kfs1.']) assert.ok(!all.includes(secret), `${secret} is in a file`);
    for (const secret of ['192.0.2.', FP, password, 'kfs1.']) assert.ok(!log.lines.join('\n').includes(secret), `${secret} is in the log`);
    // the port is taken: a second one cannot start
    const log2 = memLog();
    assert.equal((await cli(['--stateless'], { createLogger: () => log2 })).status, 1);
    assert.ok(log2.lines.some((x) => /cannot start .*EADDRINUSE/.test(x)));
    proc.emit('SIGTERM');
    assert.equal((await running).status, 0);
    assert.ok(log.lines.includes('info stopped'));

    const before = loadSealer(keyFile, fs);
    r = await cli(['--stateless', '--rotate-seal-key']);
    assert.equal(r.status, 0, r.err);
    assert.notEqual(loadSealer(keyFile, fs).id, before.id);
    assert.match((await cli(['--stateless', '--rotate-seal-key'])).err, /delete it once every list was sealed again/);
    // problems: of the configuration, of the files
    write({ 'ctrl-state-dir': conf });
    r = await cli(['--stateless', '--check']);
    assert.equal(r.status, 1);
    assert.match(r.err, /problem: ctrl-state-dir .*w\.conf is not a directory/);
    const log3 = memLog();
    assert.equal((await cli(['--stateless'], { createLogger: () => log3 })).status, 1);
    assert.match(log3.lines[0], /cannot start: ctrl-state-dir/);
    write({ database: 'sqlite3' });
    assert.match((await cli(['--stateless'])).err, /'database' is for a service with a database/);
    assert.match((await cli(['--stateless', '--check'])).err, /problem: 'database'/);
    fs.rmSync(keyFile);
    write({ 'public-origin': 'https://dns.example.test', 'ui-dir': tmp });
    r = await cli(['--stateless', '--check']);
    assert.match(r.err, /problem: the files of the GUI: there is no index\.html/);
    assert.match(r.err, /problem: seal-key-file: cannot read .*ENOENT/, 'an old key without a current one is a problem');
    assert.match(r.err, /warning: trusted-proxy is not set/);
  } finally {
    proc.emit('SIGTERM');                                             // (the service, when a check above failed)
    process.chdir(cwd);
    if (oldTmp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = oldTmp;
    rmDir(dir);
  }
});

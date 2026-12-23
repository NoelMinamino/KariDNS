// The stateless mode (stateless.js, fleet.js, handlers/fleet.js): several servers from one service that keeps nothing but a key.  Mock servers behind an injected adapter, and
// the real adapter against a scripted karidns-ctrl.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { parseConfig, validate } from '../lib/config.js';
import { Router, listen, closeServer } from '../lib/http.js';
import { ROUTES } from '../lib/routes.js';
import { FLEET_ROUTES, STATELESS_ROUTES, createOperator, statelessApp, statelessUi } from '../lib/stateless.js';
import { Fleet, changeList, ctrlAdapter, ctrlInvocation, driftOf, endpointOf, serverList, statusData, MAX_SERVERS } from '../lib/fleet.js';
import { Sealer, loadSealer } from '../lib/seal.js';
import { main, parseArgs } from '../lib/cli.js';
import { base32Decode, hotp, totpStep } from '../lib/crypto.js';
import { ApiError } from '../lib/errors.js';
import { fetchBadPort } from './fakeidp.js';
import { ORIGIN, cast, deploy, exit, makeRun, memLog, rmDir } from './helpers.js';

const KEY = Buffer.alloc(32, 5);
const FP = '00112233445566778899aabbccddeeff';
const server = (id, over = {}) => ({ id, name: `Name of ${id}`, endpoint: `${id}.example.test:8953`, fingerprint: FP, rights: ['status', 'reload', 'reconfig', 'evict', 'retransfer'], notes: `note-${id}`, ...over });
const zones = (serial, digest = 'aa') => [{ name: 'example.test', serial, digest }, { name: 'other.test.', serial: 5, digest: 'bb' }];
const good = (serial, digest) => ({ ok: true, data: { status: { version: '0.8.0' }, store: { state: 'ready' }, alerts: [], zones: zones(serial, digest) } });
const until = async (fn) => { for (let i = 0; i < 400; i++) { if (fn()) return; await new Promise((r) => { setTimeout(r, 5); }); } assert.fail('it did not happen'); };

const confOf = (settings = {}) => Object.entries({ mode: 'stateless', listen: '127.0.0.1:8053', 'public-origin': ORIGIN, 'require-totp': 'none', 'rate-login': 1000, 'rate-api': 1000, 'rate-write': 1000, 'rate-reload': 600, ...settings }).map(([k, v]) => `${k} = ${v}`).join('\n');

// a running stateless service; answer(server, command, args, opts): what the mock servers say
async function start({ settings, answer = () => good(10), now, sealer = new Sealer(KEY), run } = {}) {
  const config = parseConfig(confOf(settings));
  assert.deepEqual(validate(config), []);
  config.settings.listen = '127.0.0.1:0';
  config.settings['scrypt-ln'] = 10;
  const log = memLog();
  const calls = [];
  const mock = { call: async (s, command, args, opts) => { calls.push({ id: s.id, command, args }); return answer(s, command, args, opts); } };
  const app = statelessApp({ config, log, run, sealer, adapter: run ? undefined : mock, now });
  let srv = await listen(app, new Router(STATELESS_ROUTES));
  while (fetchBadPort(srv.address().port)) { await closeServer(srv, 0); srv = await listen(app, new Router(STATELESS_ROUTES)); }
  srv.unref();                                                         // (a test that fails before close() must not keep the process)
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}/api/v1`;
  const raw = (method, p, { body, cookie, csrf, origin = ORIGIN, token } = {}) => fetch(base + p, {
    method, body: body === undefined ? undefined : JSON.stringify(body),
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
  return { app, log, calls, port, raw, request, operator, login, s, as, sealer, config, audit, close };
}
const withService = (opts, fn) => async () => { const d = await start(opts); try { await fn(d); } finally { await d.close(); } };
const code = (r) => r.body?.type?.slice('urn:karidns:api:'.length);
const is = (r, status, c) => assert.deepEqual([r.status, code(r)], [status, c], r.text);

// ---------------------------------------------------------------------------------------------------------------------------------- the list
test('an address: what is taken, its canonical form, what is refused', () => {
  for (const [a, b] of [['ns1.Example.test:53', 'ns1.example.test:53'], ['ns1.example.test.:1', 'ns1.example.test:1'], ['192.0.2.1:8953', '192.0.2.1:8953'], ['[2001:DB8::1]:8953', '[2001:db8::1]:8953'],
    ['10.0.0.1:1', '10.0.0.1:1'], ['127.0.0.1:65535', '127.0.0.1:65535'], ['localhost:1', 'localhost:1']]) assert.equal(endpointOf(a), b);
  for (const a of ['', 'ns1', 'ns1:0', 'ns1:65536', 'ns1:053', ':53', '2001:db8::1:53', '[192.0.2.1]:53', '[ns1]:53', '[::]:53', '[ff02::1]:53', '[fe80::1]:53', '0.0.0.0:53', '224.0.0.1:53', '255.255.255.255:53',
    '192.0.2.256:53', '192.0.2:53', '0x7f000001:53', '-a.test:53', 'a..test:53', 'a b:53', 'http://a:53', 'user@a:53', 'a:53/x', 'a:53\n', '[::ffff:224.0.0.1]:53', `${'a'.repeat(64)}.test:53`]) assert.equal(endpointOf(a), null, a);
});

test('an entry: the pinned key and its fingerprint, the rights, unknown fields, the limits', () => {
  const pub = crypto.randomBytes(2592);
  const b64 = pub.toString('base64');
  const fp = crypto.createHash('sha384').update(pub).digest('hex').slice(0, 32);
  const [e] = serverList([server('a', { serverPubkey: b64, fingerprint: undefined, rights: ['reload', 'status', 'reload'], notes: undefined })]);
  assert.deepEqual([e.fingerprint, e.rights, e.notes], [fp, ['status', 'reload'], '']);
  assert.equal(serverList([server('a', { serverPubkey: b64, fingerprint: fp.toUpperCase().replace(/(.{4})(?!$)/g, '$1 ') })])[0].fingerprint, fp);
  const bad = (over, pointer) => assert.throws(() => serverList([server('ok'), server('b', over)]), (x) => x.status === 400 && x.errors[0].pointer === `/servers/1${pointer}`, JSON.stringify(over).slice(0, 80));
  bad({ serverPubkey: b64 }, '/fingerprint');
  bad({ serverPubkey: pub.subarray(1).toString('base64') }, '/serverPubkey');
  bad({ serverPubkey: `${b64}=` }, '/serverPubkey');
  bad({ fingerprint: undefined }, '/fingerprint');
  bad({ fingerprint: 'zz' }, '/fingerprint');
  bad({ endpoint: '0.0.0.0:53' }, '/endpoint');
  bad({ id: 'A' }, '/id');
  bad({ id: 'ok' }, '/id');
  bad({ name: '' }, '/name');
  bad({ name: 'a\nb' }, '/name');
  bad({ rights: [] }, '/rights');
  bad({ rights: ['rollback'] }, '/rights/0');
  bad({ notes: 'x'.repeat(513) }, '/notes');
  bad({ password: 'x' }, '/password');
  assert.throws(() => serverList({}), /array/);
  assert.throws(() => serverList(Array.from({ length: MAX_SERVERS + 1 }, (_, i) => server(`s${i}`))), /at most 100/);
});

test('changeList: remove, update, add; an update of the key replaces both halves; mistakes name their place', () => {
  const pub = crypto.randomBytes(2592).toString('base64');
  const list = serverList([server('a', { serverPubkey: pub, fingerprint: undefined }), server('b')]);
  const out = changeList(list, { remove: ['b'], add: [server('b', { name: 'again' })], update: [{ id: 'a', fingerprint: FP, rights: ['status'] }] });
  assert.deepEqual(out.map((s) => [s.id, s.serverPubkey, s.fingerprint, s.rights.length]), [['a', null, FP, 1], ['b', null, FP, 5]]);
  assert.deepEqual([out[1].name, list.length, list[0].serverPubkey === pub], ['again', 2, true], 'the list before is as it was');
  const at = (ops, p) => assert.throws(() => changeList(list, ops), (e) => e.status === 400 && e.errors[0].pointer === p);
  at({ remove: ['zz'] }, '/remove/0');
  at({ update: [{ id: 'zz' }] }, '/update/0/id');
  at({ add: [server('c'), server('a')] }, '/add/1/id');
  at({ add: [server('c', { endpoint: 'x:x' })] }, '/add/0/endpoint');
  at({ add: Array.from({ length: MAX_SERVERS }, (_, i) => server(`s${i}`)) }, '/add');
});

// ---------------------------------------------------------------------------------------------------------------------------------- answers and drift
test('statusData and driftOf: serial, content and missing; a server that did not list everything is not said to lack a zone', () => {
  const of = (id, z, over) => ({ id, ...statusData({ zones: z, ...over }) });
  const a = of('a', [{ name: 'one.test', serial: 1, digest: 'AA' }, { name: 'two.test', serial: 2, digest: 'x' }, { name: 'v.test', view: 'in', serial: 1 }]);
  const b = of('b', [{ name: 'ONE.test.', serial: 1, digest: 'aa' }, { name: 'two.test', serial: 2, digest: 'y' }, { name: 'v.test', view: 'in', serial: 9 }]);
  const c = of('c', [{ name: 'one.test', serial: 1 }], { zones_complete: false });
  const d = driftOf([a, b, c]);
  assert.deepEqual([d.zones, d.in_sync, d.differing, d.truncated], [3, 1, 2, false]);
  assert.deepEqual(d.drift.map((x) => [x.zone, x.view, x.kinds, x.missing_on]), [['two.test', null, ['content'], []], ['v.test', 'in', ['serial'], []]]);
  const m = driftOf([a, of('e', [])]);
  assert.deepEqual([m.differing, m.drift[0].kinds, m.drift[0].missing_on], [3, ['missing'], ['e']]);
  const many = driftOf([of('a', Array.from({ length: 300 }, (_, i) => ({ name: `z${i}.test`, serial: 1 }))), of('b', [])]);
  assert.deepEqual([many.differing, many.drift.length, many.truncated], [300, 200, true]);
  // the answer of a server is data of somebody else: only short scalars of a flat object pass
  const h = statusData({
    status: { a: 'x'.repeat(5000), b: { c: 1 }, d: [1], e: 1, f: true, g: null }, store: 'text', alerts: ['one', { text: 'two', deep: {} }, ...Array(100).fill('x')],
    zones: [null, 5, { name: 'a' }, { name: '', serial: 1 }, { name: 'a', serial: -1 }, { name: 'a', serial: 2 ** 32 }],
  });
  assert.deepEqual([Object.keys(h.status), h.status.a.length < 300, h.store, h.alerts.length, h.alerts[1], h.zones.size], [['a', 'e', 'f'], true, {}, 50, { text: 'two' }, 0]);
  assert.deepEqual([statusData(undefined).complete, statusData(undefined).zones.size], [false, 0]);
});

test('callServer: the right first, the time limit whatever the adapter does, errors without their text, at most 8 calls at a time in the process', async () => {
  let active = 0;
  let most = 0;
  let sent = 0;
  let signal;
  const adapter = {
    async call(s, command, args, o) {
      sent += 1;
      signal = o.signal;
      if (args.hang) return new Promise(() => {});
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
  const f = new Fleet({ sealer: new Sealer(KEY), adapter, timeoutMs: 1000 });
  const [s] = serverList([server('a', { rights: ['reload'] })]);
  await assert.rejects(f.callServer(s, 'reconfig'), { status: 403 });
  assert.equal(sent, 0);
  assert.deepEqual(await f.callServer(s, 'reload', { hang: true }, { timeoutMs: 20 }), { ok: false, code: 'timeout', message: 'no answer within 1 s' });
  assert.equal(signal.aborted, true, 'the adapter is told');
  assert.deepEqual(await f.callServer(s, 'reload', { fail: true }), { ok: false, code: 'error', message: 'the call failed' });
  await assert.rejects(f.callServer(s, 'reload', { api: true }), { code: 'fleet-unavailable' });
  for (const [answer, want] of [[undefined, 'error'], [{ ok: 'yes' }, 'error'], [{ ok: false, code: 'ok' }, 'error'], [{ ok: false, code: 'A B' }, 'error'], [{ ok: false, code: 'denied' }, 'denied']]) {
    assert.deepEqual(await f.callServer(s, 'reload', { answer }), { ok: false, code: want });
  }
  const ctl = new AbortController();
  const n = sent;
  const p = f.callServer(s, 'reload', { hang: true }, { signal: ctl.signal });
  await until(() => sent === n + 1);
  ctl.abort();
  assert.equal((await p).code, 'aborted');
  assert.equal((await f.callServer(s, 'reload', {}, { signal: ctl.signal })).code, 'aborted');
  const servers = serverList(Array.from({ length: 30 }, (_, i) => server(`s${i}`)));
  const ids = servers.map((x) => x.id);
  const r = await Promise.all([f.exec(servers, ids, 'reload', {}), f.exec(servers, ids, 'reload', {})]);
  assert.deepEqual(r[0].map((x) => x.id), ids, 'in the order of the request');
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
  assert.throws(() => f.seal([{ notes: 'x'.repeat(600000) }]), { status: 413 });
  const broken = new Fleet({ sealer: { seal() { throw new Error('other'); } } });
  assert.throws(() => broken.seal([]), /other/);
});

// ---------------------------------------------------------------------------------------------------------------------------------- karidns-ctrl
test('the adapter of karidns-ctrl: the address and the key go to its standard input only; what its answers become', async () => {
  const [s] = serverList([server('ns1')]);
  const { argv, input } = ctrlInvocation(s, [{ op: 'reload' }], { keyFile: '/k/ctrl.key', timeoutMs: 10000 });
  assert.deepEqual(argv, ['call', '--server', 'ns1', '--server-stdin', '--timeout', '10', '--key-file', '/k/ctrl.key']);
  for (const secret of ['example.test', FP, 'Name of', 'note-']) assert.ok(!argv.join(' ').includes(secret));
  assert.ok(!/note-|Name of/.test(input), 'the notes and the name are nobody\'s business there');
  assert.deepEqual(input.trim().split('\n').map((l) => JSON.parse(l)), [{ server: { name: 'ns1', endpoint: 'ns1.example.test:8953', pubkey: null, fingerprint: FP } }, { id: '1', op: 'reload' }]);

  let answer;
  const { run, calls } = makeRun(() => answer);
  const a = ctrlAdapter({ run, file: '/usr/local/bin/karidns-ctrl' });
  const call = (command, args = {}) => a.call(s, command, args, { timeoutMs: 5000 });
  const lines = (...o) => o.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join('\n');
  const ops = () => calls.at(-1).input.trim().split('\n').slice(1).map((l) => JSON.parse(l));
  answer = exit(0, { stdout: lines({ id: '1', status: 'ok', text: 'reloaded' }) });
  assert.deepEqual(await call('reload', { zone: 'example.test', view: 'in' }), { ok: true, message: 'reloaded' });
  assert.deepEqual(ops(), [{ id: '1', op: 'reload-zone', zone: 'example.test', view: 'in' }]);
  await call('reload');
  assert.deepEqual(ops(), [{ id: '1', op: 'reload' }]);
  await call('reconfig');
  assert.deepEqual(ops(), [{ id: '1', op: 'reconfig' }]);
  await call('retransfer', { zone: 'example.test' });
  assert.deepEqual(ops(), [{ id: '1', op: 'retransfer', zone: 'example.test' }]);
  const n = calls.length;
  assert.equal((await call('evict')).code, 'unsupported');
  assert.equal(calls.length, n, 'nothing was run');
  answer = exit(1, { stdout: lines('noise', '5', { id: '1', status: 'denied', text: 'no right' }) });
  assert.deepEqual(await call('reload'), { ok: false, code: 'denied', message: 'no right' });
  answer = exit(0);
  assert.deepEqual(await call('reload'), { ok: false, code: 'error', message: 'karidns-ctrl gave no answer' });
  for (const [r, want] of [[exit(9), 'unreachable'], [exit(2), 'error'], [exit(null, { timedOut: true }), 'timeout'], [exit(0, { truncated: true }), 'error']]) {
    answer = r;
    assert.equal((await call('reload')).code, want);
  }
  answer = exit(null, { spawnError: 'ENOENT' });
  await assert.rejects(call('reload'), { status: 503, code: 'fleet-unavailable' });
  answer = exit(0, { stdout: lines({ id: '1', status: 'ok', version: '0.8.0', alerts: ['a'] }, { id: '2', status: 'ok', state: 'ready' }, { id: '3', status: 'ok', state: 'ready' }, { id: '4', status: 'ok', zones: zones(1) }) });
  let r = await call('status');
  assert.deepEqual(ops().map((o) => o.op), ['status', 'store', 'dbstatus', 'obspage'], 'one run, one handshake');
  assert.deepEqual([r.data.status.version, r.data.status.db, r.data.store.state, r.data.alerts, r.data.zones.length, r.data.zones_complete], ['0.8.0', 'ready', 'ready', ['a'], 2, true]);
  answer = exit(1, { stdout: lines({ id: '1', status: 'ok' }, { id: '2', status: 'denied' }) });
  r = await call('status');
  assert.deepEqual([r.data.store, r.data.alerts.length, r.data.zones, r.data.zones_complete], [null, 1, undefined, false]);
});

// ---------------------------------------------------------------------------------------------------------------------------------- the API
test('seal, change, import, export: the browser gets a closed text, the entries without the key, and an audit line without secrets', withService({}, async (d) => {
  const pub = crypto.randomBytes(2592).toString('base64');
  let r = await d.as('POST', '/fleet/seal', { servers: [server('ns1', { serverPubkey: pub, fingerprint: undefined }), server('ns2')] });
  assert.equal(r.status, 200, r.text);
  assert.ok(!r.text.includes(pub.slice(0, 40)));
  assert.deepEqual(r.body.servers.map((s) => [s.id, s.has_pubkey]), [['ns1', true], ['ns2', false]]);
  assert.ok(d.sealer.open('servers', r.body.sealed).doc.servers[0].serverPubkey === pub);
  r = await d.as('POST', '/fleet/seal', { sealed: r.body.sealed, remove: ['ns1'], add: [server('ns3')], update: [{ id: 'ns2', name: 'Two' }] });
  assert.deepEqual(r.body.servers.map((s) => s.name), ['Two', 'Name of ns3']);
  const { sealed } = r.body;
  is(await d.as('POST', '/fleet/seal', { sealed }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', {}), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { sealed, servers: [] }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { servers: [], add: [server('x')] }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { servers: [server('a', { endpoint: '224.0.0.1:1' })] }), 400, 'bad-request');
  is(await d.as('POST', '/fleet/seal', { servers: 'x'.repeat(1 << 20) }), 413, 'too-large');
  const ex = await d.as('POST', '/fleet/export', { sealed });
  assert.match(ex.headers.get('content-disposition'), /^attachment; filename="servers\.karidns-fleet"$/);
  assert.deepEqual(Object.keys(ex.body), ['format', 'version', 'key_id', 'sealed']);
  r = await d.as('POST', '/fleet/import', ex.body);
  assert.deepEqual([r.status, r.body.resealed, r.body.sealed, r.body.servers.length], [200, false, ex.body.sealed, 2]);
  is(await d.as('POST', '/fleet/import', { ...ex.body, format: 'other' }), 400, 'bad-request');
  const parts = sealed.split('.');
  is(await d.as('POST', '/fleet/import', { sealed: parts.with(3, `${parts[3].slice(0, 8)}${parts[3][8] === 'A' ? 'B' : 'A'}${parts[3].slice(9)}`).join('.') }), 400, 'seal-invalid');
  is(await d.as('POST', '/fleet/status', { sealed: d.operator.sealed }), 400, 'seal-invalid');
  const a = d.audit();
  assert.deepEqual(a.map((x) => x.op), ['fleet.seal', 'fleet.seal', 'fleet.export', 'fleet.import']);
  assert.deepEqual([a[1].remove, a[1].add, a[1].update, a[1].operator], [['ns1'], ['ns3'], ['ns2'], 'alice']);
  for (const secret of ['example.test', 'Name of', 'note-', FP, 'kfs1.', d.operator.password]) assert.ok(!d.log.lines.join('\n').includes(secret), `${secret} is in the log`);
}));

test('a list of the key before a rotation is sealed again by the import', withService({ sealer: new Sealer(KEY, Buffer.alloc(32, 6)) }, async (d) => {
  const old = new Fleet({ sealer: new Sealer(Buffer.alloc(32, 6)) }).seal(serverList([server('a')]));
  const r = await d.as('POST', '/fleet/import', { sealed: old });
  assert.deepEqual([r.body.resealed, d.sealer.open('servers', r.body.sealed).current], [true, true]);
}));

test('status: two servers agree, one is behind, one does not answer, one may not be asked', withService({
  answer: (s) => {
    if (s.id === 'down') return { ok: false, code: 'unreachable' };
    if (s.id === 'boom') throw new Error('x');
    return good(s.id === 'stale' ? 9 : 10, s.id === 'other' ? 'zz' : 'aa');
  },
}, async (d) => {
  const seal = async (list) => (await d.as('POST', '/fleet/seal', { servers: list })).body.sealed;
  let r = await d.as('POST', '/fleet/status', { sealed: await seal([server('a'), server('b')]) });
  assert.deepEqual([r.body.agreement.differing, r.body.agreement.in_sync, r.body.agreement.drift], [0, 2, []]);
  r = await d.as('POST', '/fleet/status', { sealed: await seal([server('a'), server('b'), server('stale'), server('down'), server('boom'), server('mute', { rights: ['reload'] })]) });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.servers.map((s) => [s.id, s.ok, s.code]), [['a', true, 'ok'], ['b', true, 'ok'], ['stale', true, 'ok'], ['down', false, 'unreachable'], ['boom', false, 'error'], ['mute', false, 'not-permitted']]);
  assert.deepEqual(r.body.summary, { total: 6, ok: 3, failed: 2, not_permitted: 1, alerts: 0 });
  assert.deepEqual([r.body.agreement.compared_servers, r.body.agreement.in_sync, r.body.agreement.differing], [3, 1, 1]);
  assert.deepEqual(r.body.agreement.drift[0].servers.map((s) => [s.server, s.serial]), [['a', 10], ['b', 10], ['stale', 9]]);
  assert.ok(!d.calls.some((c) => c.id === 'mute'));
  r = await d.as('POST', '/fleet/status', { sealed: await seal([server('a'), server('other')]) });
  assert.deepEqual(r.body.agreement.drift.map((x) => x.kinds), [['content']]);
}));

test('exec: a missing right stops the request before anything is sent; results per server; the audit trail', withService({ answer: (s) => (s.id === 'b' ? { ok: false, code: 'busy', message: 'later' } : { ok: true, message: 'done' }) }, async (d) => {
  const { sealed } = (await d.as('POST', '/fleet/seal', { servers: [server('a'), server('b'), server('ro', { rights: ['status'] })] })).body;
  const exec = (over) => d.as('POST', '/fleet/exec', { sealed, servers: ['a'], action: 'reload', ...over });
  let r = await exec({ servers: ['a', 'ro'] });
  is(r, 403, 'forbidden');
  assert.equal(r.body.errors[0].pointer, '/servers/ro');
  is(await exec({ servers: ['a', 'zz'] }), 400, 'bad-request');
  is(await exec({ servers: ['a', 'a'] }), 400, 'bad-request');
  is(await exec({ servers: [] }), 400, 'bad-request');
  is(await exec({ action: 'status' }), 400, 'bad-request');
  is(await exec({ action: 'retransfer' }), 400, 'bad-request');
  is(await exec({ action: 'reconfig', zone: 'example.test' }), 400, 'bad-request');
  is(await exec({ view: 'in' }), 400, 'bad-request');
  is(await exec({ zone: 'a b' }), 400, 'bad-request');
  assert.deepEqual(d.calls, [], 'no server was called');
  r = await exec({ servers: ['b', 'a'], action: 'retransfer', zone: 'Example.test.', view: 'in' });
  assert.deepEqual(r.body, { api: 1, action: 'retransfer', ok: false, results: [{ id: 'b', name: 'Name of b', ok: false, code: 'busy', message: 'later' }, { id: 'a', name: 'Name of a', ok: true, code: 'ok', message: 'done' }] });
  assert.deepEqual(d.calls.map((c) => c.args), [{ zone: 'example.test', view: 'in' }, { zone: 'example.test', view: 'in' }]);
  assert.equal((await exec({ action: 'evict' })).body.ok, true);
  const a = d.audit().filter((x) => x.action === 'retransfer' && x.op !== 'fleet.exec.refused');
  assert.deepEqual(a.map((x) => [x.op, x.zone, x.servers ?? x.results]), [['fleet.exec', 'example.test', ['b', 'a']], ['fleet.exec.done', undefined, { b: 'busy', a: 'ok' }]]);
  assert.equal(d.audit().find((x) => x.op === 'fleet.exec.refused').code, 'forbidden');
}));

test('without karidns-ctrl: 503, the lists still work, and nothing in the log names a server', withService({ run: async () => exit(null, { spawnError: 'spawn ENOENT' }) }, async (d) => {
  const { sealed } = (await d.as('POST', '/fleet/seal', { servers: [server('a')] })).body;
  is(await d.as('POST', '/fleet/status', { sealed }), 503, 'fleet-unavailable');
  is(await d.as('POST', '/fleet/exec', { sealed, servers: ['a'], action: 'reload' }), 503, 'fleet-unavailable');
  assert.ok(!d.log.lines.some((l) => l.includes('example.test')));
}));

// ---------------------------------------------------------------------------------------------------------------------------------- who may
test('every fleet route: no session 401, a bearer token 403 session-only, no CSRF token or another Origin 403', withService({}, async (d) => {
  for (const { method, path: p } of FLEET_ROUTES) {
    is(await d.request(method, p, { body: {} }), 401, 'unauthenticated');
    is(await d.request(method, p, { body: {}, cookie: 'made-up' }), 401, 'unauthenticated');
    is(await d.request(method, p, { body: {}, token: `kdt_1_${'a'.repeat(43)}` }), 403, 'session-only');
    is(await d.request(method, p, { body: {}, token: 'x', cookie: d.s.cookie }), 400, 'both-credentials');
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
    const post = async (p, body, headers) => {
      const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/v1${p}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: ORIGIN, ...headers }, body: JSON.stringify(body) });
      const text = await r.text();
      return { status: r.status, text, body: JSON.parse(text) };
    };
    const session = (s) => ({ Cookie: `karidns_session=${s.cookie}`, 'X-KariDNS-CSRF': s.csrf });
    for (const { path: p } of FLEET_ROUTES) {
      is(await post(p, {}, {}), 401, 'unauthenticated');
      is(await post(p, {}, { Authorization: `Bearer ${token}` }), 403, 'session-only');
      is(await post(p, {}, session(dom)), 403, 'forbidden');
    }
    assert.equal(sent, 0);
    assert.equal((await post('/fleet/seal', { servers: [server('a')] }, session(root))).status, 200);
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

test('the sign-in with TOTP: a code once, none of the step in which the service started; a file without TOTP; the pace', async () => {
  let t = 1_800_000_000_000;
  const d = await start({ settings: { 'require-totp': 'global', 'rate-login': 5 }, now: () => t });
  try {
    is(d.s, 401, 'totp-required');
    const secret = base32Decode(/secret=([A-Z2-7]+)/.exec(d.operator.uri)[1]);
    const codeAt = (k = 0) => hotp(secret, totpStep(t / 1000) + k);
    is(await d.login({ totp: codeAt() }), 401, 'invalid-credentials');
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
    const { sealed } = (await d.as('POST', '/fleet/seal', { servers: [server('a')] })).body;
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

test('stream: a client that takes nothing is cut off; a bug ends the stream and is logged', async () => {
  const status = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`k${i}`, 'x'.repeat(250)]));
  const d = await start({ answer: () => ({ ok: true, data: { status, zones: [] } }) });
  try {
    d.app.fleet.secondMs = 0;
    d.app.exportStallMs = 100;
    const { sealed } = (await d.as('POST', '/fleet/seal', { servers: Array.from({ length: 50 }, (_, i) => server(`s${i}`)) })).body;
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
  assert.deepEqual(problems({ 'ctrl-key-file': '/k' }), []);
  assert.match(problems({ database: 'sqlite3' })[0], /'database' is for a service with a database/);
  for (const [k, v] of [['sqlite-file', '/x'], ['auth-file', '/x'], ['api-conninfo-file', '/x'], ['check-conninfo-file', '/x'], ['karictl-config', '/x'], ['reload-after-change', 'yes'], ['webhook-allow', '192.0.2.1'], ['webhook-allow-http', 'yes']]) {
    assert.equal(problems({ [k]: v }).length, 1, k);
  }
  assert.match(problems({}, '[dataset a]\nschema = a')[0], /no \[dataset\]/);
  assert.match(problems({}, '[oidc a]\nissuer = https://idp.example.test')[0], /no \[oidc\]/);
  assert.match(validate(parseConfig(confOf({ mode: 'database', 'ctrl-key-file': '/k', database: 'sqlite3', 'sqlite-file': '/a', 'auth-file': '/b' })))[0], /'ctrl-key-file' is for mode = stateless/);
  assert.throws(() => parseConfig('mode = other'), /mode/);
  assert.equal(parseArgs(['--stateless']).stateless, true);
  assert.throws(() => parseArgs(['--rotate-seal-key', '--check']), /goes alone/);
});

test('the page of this mode is `/`; no page with ui = no', () => {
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
    const write = (over = {}) => fs.writeFileSync(conf, `${confOf({ mode: 'database', listen: `127.0.0.1:${port}`, 'public-origin': origin, 'seal-key-file': keyFile, 'karidns-ctrl': path.join(dir, 'no-ctrl'), 'scrypt-ln': 14, ...over })}\n`, { mode: 0o600 });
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
    const { sealed } = (await post('/fleet/seal', { servers: [server('secret-server')] }, h)).body;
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
    for (const secret of ['secret-server', FP, password, 'kfs1.']) assert.ok(!all.includes(secret), `${secret} is in a file`);
    for (const secret of ['secret-server.example.test', FP, password, 'kfs1.']) assert.ok(!log.lines.join('\n').includes(secret), `${secret} is in the log`);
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
    write({ 'ctrl-key-file': path.join(dir, 'none.key') });
    assert.match((await cli([])).err, /'ctrl-key-file' is for mode = stateless/);
    r = await cli(['--stateless', '--check']);
    assert.equal(r.status, 1);
    assert.match(r.err, /problem: ctrl-key-file: cannot read/);
    const log3 = memLog();
    assert.equal((await cli(['--stateless'], { createLogger: () => log3 })).status, 1);
    assert.match(log3.lines[0], /cannot start: ctrl-key-file/);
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

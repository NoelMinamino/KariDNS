// Several servers from one service (0.8; docs/karidns-api.md, "STATELESS MODE"): the list of servers, the call of one server, the fan-out over many, and what their answers say
// together.  The list exists in clear only between open() and close() of one request; nothing here writes it to a file, to a log or into the arguments of a program.
//
// The transport is an adapter: { call(server, command, args, { signal, timeoutMs }) -> Promise<{ ok, code?, message?, data? }> }.  ctrlAdapter() runs `karidns-ctrl call`; the
// tests give their own.  An adapter throws an ApiError 503 when this host cannot call anybody (the program is not installed).

import crypto from 'node:crypto';
import net from 'node:net';
import { ApiError, badRequest } from './errors.js';
import { shape } from './validate.js';
import { canonicalIp } from './ip.js';
import { clip } from '../../node/lib/run.js';
import { PURPOSES } from './seal.js';
import { Pool } from './pool.js';

export const RIGHTS = Object.freeze(['status', 'reload', 'reconfig', 'evict', 'retransfer']);
export const ACTIONS = RIGHTS.slice(1);
export const MAX_SERVERS = 100;
const PUBKEY_LEN = 2592;                          // ML-DSA-87 (FIPS 204 table 2)
const MAX_ZONES = 10000;                          // zones of one server that are compared
const MAX_DRIFT = 200;                            // disagreements an answer lists

// ---------------------------------------------------------------------------------------------------------------------------------- the list
const ID = { type: 'string', min: 1, max: 32, re: /^[a-z0-9][a-z0-9_-]*$/, reText: 'lower case letters, digits, "-" and "_" are expected' };
export const SERVER_ID = ID;
export const FIELDS = {
  id: ID,
  name: { type: 'string', min: 1, max: 64 },
  endpoint: { type: 'string', min: 3, max: 262 },
  serverPubkey: { type: 'string', nullable: true, max: 3500 },
  fingerprint: { type: 'string', nullable: true, max: 64 },
  rights: { type: 'array', min: 1, max: RIGHTS.length, items: { type: 'string', values: RIGHTS } },
  notes: { type: 'string', max: 512 },
};
export const NEW = { ...FIELDS, id: { ...ID, required: true }, name: { ...FIELDS.name, required: true }, endpoint: { ...FIELDS.endpoint, required: true }, rights: { ...FIELDS.rights, required: true } };
const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
// what is no address of one host.  Private and loopback addresses are allowed, unlike for a webhook: a management network is where these endpoints belong, only a global master
// writes them, and the channel says nothing to an endpoint that does not have the pinned key.
const NO_HOST = new net.BlockList();
for (const [a, bits] of [['0.0.0.0', 8], ['224.0.0.0', 4], ['240.0.0.0', 4]]) NO_HOST.addSubnet(a, bits, 'ipv4');
const NO_HOST6 = new net.BlockList();
for (const [a, bits] of [['::', 128], ['ff00::', 8], ['fe80::', 10]]) NO_HOST6.addSubnet(a, bits, 'ipv6');

// host:port, a.b.c.d:port or [ipv6]:port -> its canonical text, or null
export function endpointOf(text) {
  const m = /^(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9.-]+)):([1-9]\d{0,4})$/.exec(text);
  if (!m || Number(m[3]) > 65535) return null;
  const a = canonicalIp(m[1] ?? m[2]);
  if (m[1] !== undefined && (!a || !m[1].includes(':'))) return null;
  if (a) {
    const v6 = net.isIPv6(a);
    if (v6 ? NO_HOST6.check(a, 'ipv6') : NO_HOST.check(a, 'ipv4')) return null;
    return `${v6 ? `[${a}]` : a}:${m[3]}`;
  }
  const h = m[2].toLowerCase().replace(/\.$/, '');
  if (!HOST.test(h) || /^(\d+|0x[0-9a-f]*)$/.test(h.split('.').at(-1))) return null;          // (a last label of digits is a mistyped address)
  return `${h}:${m[3]}`;
}

// The fields of one entry that shape() took -> the entry as it is kept.  The key of the server is pinned: by the key itself, by its fingerprint (the first 16 octets of its
// SHA-384), or by both, which then must agree.
function entry(b, p) {
  const endpoint = endpointOf(b.endpoint);
  if (!endpoint) throw badRequest('host:port, a.b.c.d:port or [ipv6]:port of one host is expected', `${p}/endpoint`);
  let fingerprint = null;
  if (b.fingerprint) {
    fingerprint = b.fingerprint.replace(/[ :]/g, '').toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(fingerprint)) throw badRequest('a fingerprint has 32 hexadecimal digits', `${p}/fingerprint`);
  }
  if (b.serverPubkey) {
    const key = Buffer.from(b.serverPubkey, 'base64');
    if (key.length !== PUBKEY_LEN || key.toString('base64') !== b.serverPubkey) throw badRequest(`the base64 text of an ML-DSA-87 public key (${PUBKEY_LEN} octets) is expected`, `${p}/serverPubkey`);
    const own = crypto.createHash('sha384').update(key).digest('hex').slice(0, 32);
    if (fingerprint && fingerprint !== own) throw badRequest('this is not the fingerprint of serverPubkey', `${p}/fingerprint`);
    fingerprint = own;
  }
  if (!fingerprint) throw badRequest('serverPubkey or fingerprint is required', `${p}/fingerprint`);
  return { id: b.id, name: b.name, endpoint, serverPubkey: b.serverPubkey || null, fingerprint, rights: RIGHTS.filter((r) => b.rights.includes(r)), notes: b.notes ?? '' };
}

// a list of entries as a client sends it (or as a sealed text holds it: checked again, it may be from another release) -> the list
export function serverList(input, pointer = '/servers') {
  if (!Array.isArray(input)) throw badRequest('an array is expected', pointer);
  if (input.length > MAX_SERVERS) throw badRequest(`at most ${MAX_SERVERS} servers`, pointer);
  const seen = new Set();
  return input.map((e, i) => {
    const p = `${pointer}/${i}`;
    const s = entry(shape(e, NEW, p), p);
    if (seen.has(s.id)) throw badRequest(`the id ${s.id} is there twice`, `${p}/id`);
    seen.add(s.id);
    return s;
  });
}

// add, update, remove (in the order remove, update, add) on a list -> the new list
export function changeList(servers, { add = [], update = [], remove = [] }) {
  const out = [...servers];
  const at = (id, p) => {
    const i = out.findIndex((s) => s.id === id);
    if (i < 0) throw badRequest(`there is no server ${id} in the list`, p);
    return i;
  };
  remove.forEach((id, i) => { out.splice(at(id, `/remove/${i}`), 1); });
  update.forEach((u, i) => {
    const p = `/update/${i}`;
    const b = shape(u, { ...FIELDS, id: NEW.id }, p);
    const k = at(b.id, `${p}/id`);
    // (a new key without its fingerprint, or the other way round, replaces both: the old half would contradict it)
    const pinned = b.serverPubkey !== undefined || b.fingerprint !== undefined ? { serverPubkey: null, fingerprint: null } : {};
    out[k] = entry({ ...out[k], ...pinned, ...b }, p);
  });
  add.forEach((a, i) => {
    const p = `/add/${i}`;
    const s = entry(shape(a, NEW, p), p);
    if (out.some((o) => o.id === s.id)) throw badRequest(`there is a server ${s.id} in the list already`, `${p}/id`);
    if (out.length >= MAX_SERVERS) throw badRequest(`at most ${MAX_SERVERS} servers`, '/add');
    out.push(s);
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------------- what a server said
const SCALAR = new Set(['string', 'number', 'boolean']);
const TOKEN = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const text = (v, max = 256) => clip(v, max);

// The answers come from the servers: a server that was broken into must not be able to do more than lie about itself.  Flat objects of short scalars, bounded lists.
function flat(o, max = 200) {
  if (o === null || typeof o !== 'object' || Array.isArray(o)) return {};
  return Object.fromEntries(Object.entries(o).filter(([, v]) => SCALAR.has(typeof v)).slice(0, max).map(([k, v]) => [text(k, 64), typeof v === 'string' ? text(v) : v]));
}

function zonesOf(list) {
  const out = new Map();
  for (const z of Array.isArray(list) ? list.slice(0, MAX_ZONES) : []) {
    if (typeof z?.name !== 'string' || !z.name || !Number.isInteger(z.serial) || z.serial < 0 || z.serial > 0xffffffff) continue;
    const name = text(z.name, 1004).toLowerCase().replace(/(.)\.$/, '$1');
    const view = typeof z.view === 'string' ? text(z.view, 64) : '';
    out.set(`${name}\n${view}`, { zone: name, view, serial: z.serial, digest: typeof z.digest === 'string' ? text(z.digest, 128).toLowerCase() : null });
  }
  return out;
}

export function statusData(data) {
  const d = data ?? {};
  const zones = zonesOf(d.zones);
  const complete = Array.isArray(d.zones) && d.zones.length <= MAX_ZONES && d.zones_complete !== false;
  return {
    status: flat(d.status), store: flat(d.store), alerts: (Array.isArray(d.alerts) ? d.alerts : []).slice(0, 50).map((a) => (typeof a === 'string' ? { text: text(a) } : flat(a, 8))),
    zones, complete,
  };
}

// Do the servers agree?  servers: [{ id, zones: Map, complete }] of those that answered.  A zone that differs is listed once, with what each server has:
//   serial   the serials differ          content  one serial, different digests          missing  a server that listed all its zones does not have it
export function driftOf(servers) {
  const keys = new Map();
  for (const s of servers) for (const [k, z] of s.zones) (keys.get(k) ?? keys.set(k, []).get(k)).push({ server: s.id, serial: z.serial, digest: z.digest });
  const listed = [];
  let count = 0;
  for (const [k, have] of keys) {
    const kinds = [];
    if (new Set(have.map((h) => h.serial)).size > 1) kinds.push('serial');
    else if (new Set(have.map((h) => h.digest).filter(Boolean)).size > 1) kinds.push('content');
    const lacking = servers.filter((s) => s.complete && !s.zones.has(k)).map((s) => s.id);
    if (lacking.length) kinds.push('missing');
    if (!kinds.length) continue;
    count += 1;
    const [zone, view] = k.split('\n');
    if (listed.length < MAX_DRIFT) listed.push({ zone, view: view || null, kinds, servers: have, missing_on: lacking });
  }
  return { compared_servers: servers.length, zones: keys.size, in_sync: keys.size - count, differing: count, drift: listed, truncated: count > listed.length };
}

// ---------------------------------------------------------------------------------------------------------------------------------- the calls
// fn over the items, at most `limit` at a time, the results in the order of the items
async function bounded(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; out[i] = await fn(items[i]); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

export class Fleet {
  constructor({ sealer, adapter, concurrency = 8, timeoutMs = 10000, streams = 16 }) {
    Object.assign(this, { sealer, adapter, concurrency, timeoutMs, maxStreams: streams });
    this.slots = new Pool({ limit: concurrency, queue: 4096 });      // the calls of the whole process: many tabs are not many programs
    this.streams = new Set();                      // the live streams: { who, abort() } (handlers/fleet.js)
    this.secondMs = 1000;                          // (the tests have shorter seconds for the interval of a stream)
  }

  seal(servers) {
    try {
      return this.sealer.seal(PURPOSES.servers, { v: 1, servers });
    } catch (e) {
      if (e instanceof RangeError) throw new ApiError(413, 'too-large', e.message);
      throw e;
    }
  }

  // The only way to the list in clear: fn gets it, and it is emptied when fn is done, however that ends.  (The memory of JavaScript strings cannot be wiped; nothing refers to
  // them after this.)
  async withList(sealed, fn) {
    const o = this.sealer.open(PURPOSES.servers, sealed);
    if (o?.doc?.v !== 1) throw new ApiError(400, 'seal-invalid', 'this list was not sealed by this service, or it was changed');
    const servers = serverList(o.doc.servers);
    o.doc.servers = null;
    try {
      return await fn(servers, o.current);
    } finally {
      servers.length = 0;
    }
  }

  // One command to one server -> { ok, code, message?, data? }; throws the 403 of a missing right before anything is sent, and the 503 of a host that cannot call.
  async callServer(server, command, args = {}, { signal, timeoutMs = this.timeoutMs } = {}) {
    if (!server.rights.includes(command)) throw rightDenied([server.id], command);
    return this.slots.run(() => this.#send(server, command, args, signal, timeoutMs));
  }

  async #send(server, command, args, signal, timeoutMs) {
    if (signal?.aborted) return { ok: false, code: 'aborted', message: 'the request was given up' };
    const stop = new AbortController();
    const onAbort = () => stop.abort();
    signal?.addEventListener('abort', onAbort, { once: true });
    let timer;
    try {
      const late = new Promise((resolve) => {
        timer = setTimeout(() => { resolve({ ok: false, code: 'timeout', message: `no answer within ${Math.ceil(timeoutMs / 1000)} s` }); stop.abort(); }, timeoutMs);
        stop.signal.addEventListener('abort', () => resolve({ ok: false, code: 'aborted', message: 'the request was given up' }), { once: true });
      });
      const r = await Promise.race([Promise.resolve().then(() => this.adapter.call(server, command, args, { signal: stop.signal, timeoutMs })), late]);
      const code = r?.ok === true ? 'ok' : TOKEN.test(r?.code ?? '') && r.code !== 'ok' ? r.code : 'error';
      return { ok: r?.ok === true, code, ...(r?.message ? { message: text(r.message) } : {}), ...(r?.data ? { data: r.data } : {}) };
    } catch (e) {
      if (e instanceof ApiError) throw e;
      return { ok: false, code: 'error', message: 'the call failed' };          // (the text of an unknown error may name the endpoint: it goes nowhere)
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
  }

  async each(servers, command, args, opts) {
    return bounded(servers, this.concurrency, async (s) => ({ server: s, result: await this.callServer(s, command, args, opts) }));
  }

  // the state of every server of the list that may be asked, and whether their zones agree
  async status(servers, opts) {
    const asked = await this.each(servers.filter((s) => s.rights.includes('status')), 'status', {}, opts);
    const answered = [];
    const byId = new Map(asked.map(({ server, result }) => {
      const { data, ...r } = result;
      if (!r.ok) return [server.id, r];
      const d = statusData(data);
      answered.push({ id: server.id, zones: d.zones, complete: d.complete });
      return [server.id, { ...r, status: d.status, store: d.store, alerts: d.alerts, zones: d.zones.size, zones_complete: d.complete }];
    }));
    const list = servers.map((s) => ({ id: s.id, name: s.name, ...(byId.get(s.id) ?? { ok: false, code: 'not-permitted' }) }));
    const ok = answered.length;
    return { servers: list, summary: { total: list.length, ok, failed: asked.length - ok, not_permitted: list.length - asked.length, alerts: list.reduce((n, s) => n + (s.alerts?.length ?? 0), 0) }, agreement: driftOf(answered) };
  }

  // One action on some servers of the list.  All or nothing before the first call: a server that is not in the list or does not allow the action stops the request.
  async exec(servers, ids, action, args, opts) {
    const byId = new Map(servers.map((s) => [s.id, s]));
    const chosen = ids.map((id, i) => byId.get(id) ?? (() => { throw badRequest(`there is no server ${id} in the list`, `/servers/${i}`); })());
    const denied = chosen.filter((s) => !s.rights.includes(action)).map((s) => s.id);
    if (denied.length) throw rightDenied(denied, action);
    return (await this.each(chosen, action, args, opts)).map(({ server, result: { data, ...r } }) => ({ id: server.id, name: server.name, ...r }));
  }

  // the end of the service: the live streams end, so that the server can close
  close() {
    for (const c of this.streams) c.abort();
  }
}

function rightDenied(ids, command) {
  return new ApiError(403, 'forbidden', `the list does not give the right ${command} on ${ids.join(', ')}`, { errors: ids.map((id) => ({ code: 'forbidden', severity: 'error', text: `no right ${command}`, pointer: `/servers/${id}` })) });
}

// ---------------------------------------------------------------------------------------------------------------------------------- karidns-ctrl
// `karidns-ctrl call`: JSON lines in, JSON lines out; every request to a server goes in one run, because each run is a handshake.  The first line names the server (address and
// pinned key): that is a secret of the list, so it goes to the standard input and never into argv, the environment or a file.
const REQUESTS = {
  status: () => ['status', 'store', 'dbstatus', 'obspage'].map((op) => ({ op })),
  reload: ({ zone, view }) => [zone ? { op: 'reload-zone', zone, view } : { op: 'reload' }],
  reconfig: () => [{ op: 'reconfig' }],
  retransfer: ({ zone, view }) => [{ op: 'retransfer', zone, view }],
};

export function ctrlInvocation(server, requests, { keyFile, timeoutMs }) {
  const argv = ['call', '--server', server.id, '--server-stdin', '--timeout', String(Math.max(1, Math.floor(timeoutMs / 1000)))];
  if (keyFile) argv.push('--key-file', keyFile);
  const head = { server: { name: server.id, endpoint: server.endpoint, pubkey: server.serverPubkey, fingerprint: server.fingerprint } };
  return { argv, input: [head, ...requests.map((r, i) => ({ id: String(i + 1), ...r }))].map((l) => `${JSON.stringify(l)}\n`).join('') };
}

// the lines of the answer by id; a line that is no JSON object is left out
function answers(stdout) {
  const out = new Map();
  for (const line of stdout.split('\n')) {
    let o = null;
    try { o = JSON.parse(line); } catch { /* not an answer */ }
    if (o !== null && typeof o === 'object' && typeof o.id === 'string') out.set(o.id, o);
  }
  return out;
}

export function ctrlAdapter({ run, file, keyFile }) {
  return {
    async call(server, command, args, { timeoutMs }) {
      const make = REQUESTS[command];
      // (evict is a local command of the server: the control channel has no operation for it)
      if (!make) return { ok: false, code: 'unsupported', message: `the control channel has no ${command}` };
      const requests = make(args);
      const { argv, input } = ctrlInvocation(server, requests, { keyFile, timeoutMs });
      const r = await run(file, argv, { input, timeoutMs, maxOutput: 8 << 20 });
      if (r.spawnError) throw new ApiError(503, 'fleet-unavailable', 'karidns-ctrl is not installed on this host or cannot be run (the setting karidns-ctrl)');
      if (r.timedOut) return { ok: false, code: 'timeout', message: 'no answer in time' };
      if (r.code === 9) return { ok: false, code: 'unreachable', message: 'the server does not answer' };
      if (r.truncated || (r.code !== 0 && r.code !== 1)) return { ok: false, code: 'error', message: `karidns-ctrl failed (status ${r.code})` };
      const got = answers(r.stdout);
      const first = got.get('1');
      if (first?.status !== 'ok') return { ok: false, code: first?.status ?? 'error', message: first?.text ?? 'karidns-ctrl gave no answer' };
      if (command !== 'status') return { ok: true, message: first.text };
      const [status, store, db, page] = requests.map((_, i) => got.get(String(i + 1))).map((o) => (o?.status === 'ok' ? { ...o, id: undefined, status: undefined } : null));
      const alerts = [...(Array.isArray(first.alerts) ? first.alerts : []), ...(store ? [] : ['the state of the store was not given'])];
      return { ok: true, data: { status: { ...status, ...(db ? { db: db.state } : {}) }, store, alerts, zones: page?.zones, zones_complete: Boolean(page) && !page.cursor } };
    },
  };
}

// Several servers from one service (0.8; docs/karidns-api.md, "STATELESS MODE"): the list of servers, the call of one server, the fan-out over many, and what their answers say
// together.  The list exists in clear only between open() and close() of one request; nothing here writes it to a file, to a log or into the arguments of a program.
//
// The transport is an adapter: { call(server, command, args, { signal, timeoutMs }) -> Promise<{ ok, code?, message?, data? }> }.  ctrlAdapter() runs `karidns-ctrl call`; the
// tests give their own.  An adapter throws an ApiError 503 when this host cannot call anybody (the program is not installed).  Its promise ends when its work has ended:
// soon after timeoutMs, and soon after the signal is aborted.

import crypto from 'node:crypto';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { ApiError, badRequest } from './errors.js';
import { shape } from './validate.js';
import { canonicalIp } from './ip.js';
import { clip } from '../../node/lib/run.js';
import { PURPOSES } from './seal.js';
import { Pool } from './pool.js';

export const RIGHTS = Object.freeze(['status', 'reload', 'reconfig', 'retransfer']);
export const ACTIONS = RIGHTS.slice(1);
export const MAX_SERVERS = 100;
const PUBKEY_LEN = 2592;                          // ML-DSA-87 (FIPS 204 table 2)
const MAX_ZONES = 10000;                          // zones of one server that are kept
const MAX_COMPARED = 100000;                      // zones of all servers together that are compared
const MAX_DRIFT = 200;                            // disagreements an answer lists ...
const MAX_ROW = 10;                               // ... and servers in one of them
const QUICK_MS = 1000;                            // a server that answers within this time is asked before the others
const FORGET_MS = 3600000;                        // how long it is remembered when a server was asked

// ---------------------------------------------------------------------------------------------------------------------------------- the list
const ID = { type: 'string', min: 1, max: 32, re: /^[a-z0-9][a-z0-9_-]*$/, reText: 'lower case letters, digits, "-" and "_" are expected' };
export const SERVER_ID = ID;
export const FIELDS = {
  id: ID,
  name: { type: 'string', min: 1, max: 64 },
  endpoint: { type: 'string', min: 3, max: 64 },
  serverPubkey: { type: 'string', min: 1, max: 3500 },
  fingerprint: { type: 'string', nullable: true, max: 64 },
  rights: { type: 'array', min: 1, max: RIGHTS.length, items: { type: 'string', values: RIGHTS } },
  notes: { type: 'string', max: 512 },
};
export const NEW = { ...FIELDS, id: { ...ID, required: true }, name: { ...FIELDS.name, required: true }, endpoint: { ...FIELDS.endpoint, required: true }, serverPubkey: { ...FIELDS.serverPubkey, required: true }, rights: { ...FIELDS.rights, required: true } };
// what is no address of one host.  Private and loopback addresses are allowed, unlike for a webhook: a management network is where these endpoints belong, only a global master
// writes them, and the channel says nothing to an endpoint that does not have the pinned key.
const NO_HOST = new net.BlockList();
for (const [a, bits] of [['0.0.0.0', 8], ['224.0.0.0', 4], ['240.0.0.0', 4]]) NO_HOST.addSubnet(a, bits, 'ipv4');
const NO_HOST6 = new net.BlockList();
for (const [a, bits] of [['::', 128], ['ff00::', 8], ['fe80::', 10]]) NO_HOST6.addSubnet(a, bits, 'ipv6');

// a.b.c.d:port or [ipv6]:port -> its canonical text, or null.  No names: karidns-ctrl resolves none (who answers for a name would be a question of trust of its own)
export function endpointOf(text) {
  const m = /^(?:\[([0-9A-Fa-f:.]+)\]|([0-9.]+)):([1-9]\d{0,4})$/.exec(text);
  const a = m && Number(m[3]) <= 65535 ? canonicalIp(m[1] ?? m[2]) : null;
  if (!a || (m[1] !== undefined && !m[1].includes(':'))) return null;
  const v6 = net.isIPv6(a);
  if (v6 ? NO_HOST6.check(a, 'ipv6') : NO_HOST.check(a, 'ipv4')) return null;
  return `${v6 ? `[${a}]` : a}:${m[3]}`;
}

// The fields of one entry that shape() took -> the entry as it is kept.  The key of the server is pinned: the key itself, which the handshake needs.  Its fingerprint (the
// first 16 octets of its SHA-384) is what people compare; it follows from the key, and one that is given must be the key's.
function entry(b, p) {
  const endpoint = endpointOf(b.endpoint);
  if (!endpoint) throw badRequest('a.b.c.d:port or [ipv6]:port of one host is expected (an address, not a name)', `${p}/endpoint`);
  const key = Buffer.from(b.serverPubkey, 'base64');
  if (key.length !== PUBKEY_LEN || key.toString('base64') !== b.serverPubkey) throw badRequest(`the base64 text of an ML-DSA-87 public key (${PUBKEY_LEN} octets) is expected`, `${p}/serverPubkey`);
  const fingerprint = crypto.createHash('sha384').update(key).digest('hex').slice(0, 32);
  if (b.fingerprint && b.fingerprint.replace(/[ :]/g, '').toLowerCase() !== fingerprint) throw badRequest('this is not the fingerprint of serverPubkey', `${p}/fingerprint`);
  return { id: b.id, name: b.name, endpoint, serverPubkey: b.serverPubkey, fingerprint, rights: RIGHTS.filter((r) => b.rights.includes(r)), notes: b.notes ?? '' };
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
    out[k] = entry({ ...out[k], fingerprint: null, ...b }, p);               // (made again from the key: a new key has another)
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
const text = (v, max = 256) => clip(v, max);
const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);

// The answers come from the servers: a server that was broken into must not be able to do more than lie about itself.  Flat objects of short scalars, bounded lists.
function flat(o, max = 200) {
  if (!isObject(o)) return {};
  return Object.fromEntries(Object.entries(o).filter(([, v]) => SCALAR.has(typeof v)).slice(0, max).map(([k, v]) => [text(k, 64), typeof v === 'string' ? text(v) : v]));
}

// rows -> { zones: Map, all: every row was understood and kept }
function zonesOf(rows) {
  const zones = new Map();
  let all = rows.length <= MAX_ZONES;
  for (const z of rows.slice(0, MAX_ZONES)) {
    if (typeof z?.zone !== 'string' || !z.zone || !Number.isInteger(z.serial) || z.serial < 0 || z.serial > 0xffffffff) { all = false; continue; }
    const zone = text(z.zone, 1004).toLowerCase().replace(/(.)\.$/, '$1');
    const view = typeof z.view === 'string' ? text(z.view, 64) : '';
    zones.set(`${zone}\n${view}`, { serial: z.serial, digest: typeof z.digest === 'string' ? text(z.digest, 128).toLowerCase() : null });
  }
  return { zones, all };
}

// The data of a status answer { status, store, alerts, rows, whole (false: there are more zones than rows) } -> what is kept of it.  zones is null when the server gave no list of zones that can be read: it
// is then compared with nobody, which is another thing than a server without zones.  complete: the list is whole, so what is not in it is not on the server.
export function statusData(data) {
  const d = data ?? {};
  const list = Array.isArray(d.rows) ? zonesOf(d.rows) : null;
  const zones = list && (list.zones.size || !d.rows.length) ? list.zones : null;
  return {
    status: flat(d.status), store: flat(d.store), alerts: (Array.isArray(d.alerts) ? d.alerts : []).slice(0, 50).map((a) => (typeof a === 'string' ? { text: text(a) } : flat(a, 8))),
    zones, complete: zones !== null && list.all && d.whole !== false,
  };
}

// at most MAX_ROW of the servers of a zone; one of each content comes first, so that a cut list still shows the difference
function shown(have) {
  if (have.length <= MAX_ROW) return have;
  const first = new Map(have.map((h) => [`${h.serial} ${h.digest}`, h]));
  return [...new Set([...first.values(), ...have])].slice(0, MAX_ROW);
}

// Do the servers agree?  servers: [{ id, zones: Map, complete }] of those that gave their zones.  A zone that differs is listed once, with what each server has:
//   serial   the serials differ          content  one serial, different digests          missing  a server that listed all its zones does not have it
// At most MAX_COMPARED zones of all servers together are looked at (the same share of each server), and the work for a zone grows only with the servers that have it: this
// runs in the one thread of the service.  complete: every list was whole and was compared whole, so "all agree" is the whole truth.
export function driftOf(servers) {
  const share = Math.floor(MAX_COMPARED / Math.max(1, servers.length));
  const whole = new Set(servers.filter((s) => s.complete && s.zones.size <= share).map((s) => s.id));
  const keys = new Map();
  for (const s of servers) {
    let n = 0;
    for (const [k, z] of s.zones) {
      if (++n > share) break;
      (keys.get(k) ?? keys.set(k, []).get(k)).push({ server: s.id, serial: z.serial, digest: z.digest });
    }
  }
  const listed = [];
  let count = 0;
  for (const [k, have] of keys) {
    const kinds = [];
    if (have.some((h) => h.serial !== have[0].serial)) kinds.push('serial');
    else if (new Set(have.map((h) => h.digest).filter(Boolean)).size > 1) kinds.push('content');
    const lacking = whole.size - have.filter((h) => whole.has(h.server)).length;
    if (lacking) kinds.push('missing');
    if (!kinds.length) continue;
    count += 1;
    if (listed.length >= MAX_DRIFT) continue;
    const [zone, view] = k.split('\n');
    const has = new Set(have.map((h) => h.server));
    const missing = lacking ? [...whole].filter((id) => !has.has(id)).slice(0, MAX_ROW) : [];
    listed.push({ zone, view: view || null, kinds, servers: shown(have), servers_total: have.length, missing_on: missing, missing_total: lacking });
  }
  return { compared_servers: servers.length, complete: whole.size === servers.length, zones: keys.size, in_sync: keys.size - count, differing: count, drift: listed, truncated: count > listed.length };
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

const ABORTED = Object.freeze({ ok: false, code: 'aborted', message: 'the request was given up' });
const NOT_STARTED = Object.freeze({ ok: false, code: 'not-started', message: 'nothing was sent to this server: the request was given up or took too long before its turn' });

// what the promise gives, or `other` as soon as the signal is aborted
function unless(signal, promise, other) {
  if (!signal) return promise;
  return new Promise((resolve, reject) => {
    const leave = () => resolve(other);
    signal.addEventListener('abort', leave, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', leave));
  });
}

// which server a question is for, whatever the lists call it (a hash: the address is kept nowhere)
const keyOf = (server) => crypto.createHash('sha256').update(`${server.endpoint}\n${server.serverPubkey}`).digest('base64');

export class Fleet {
  constructor({ sealer, adapter, concurrency = 8, reserve = 2, timeoutMs = 10000, streams = 16 }) {
    Object.assign(this, { sealer, adapter, concurrency, timeoutMs, maxStreams: streams });
    // the calls of the whole process: many tabs are not many programs.  An action goes before the questions, and `reserve` places are never taken by questions
    this.slots = new Pool({ limit: concurrency, queue: 4096, reserve });
    this.streams = new Set();                      // the live streams: { who, abort() } (handlers/fleet.js)
    this.secondMs = 1000;                          // (the tests have shorter seconds for the interval of a stream)
    // A server takes about one handshake a second from a client.  So its state is asked once at a time, whoever wants to know; the answer serves everybody for shareMs
    // more, and a question starts no earlier than shareMs after the one before.
    this.shareMs = 1000;
    this.asks = new Map();                         // keyOf(server) -> { answer: a promise, waiting: how many, stop: an AbortController, done }
    this.asked = new Map();                        // keyOf(server) -> { at: when it was asked last (performance.now()), quick: it answered in less than QUICK_MS }, the oldest first
    this.startMs = 40000;                          // an action starts within this time or never, and a round of questions ends: the page waits 60 seconds for an answer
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
  // The signal ends a question at any time.  It only keeps an action from starting: one that was sent is not taken back by looking away, so its outcome is waited for.
  async callServer(server, command, args = {}, { signal, onStart } = {}) {
    if (!server.rights.includes(command)) throw rightDenied([server.id], command);
    const urgent = command !== 'status';
    const unsent = urgent ? NOT_STARTED : ABORTED;
    const go = () => {
      if (signal?.aborted) return unsent;                               // (between the place and its use)
      onStart?.();
      return this.#send(server, command, args, urgent ? undefined : signal);
    };
    try {
      return await this.slots.run(go, { urgent, signal });
    } catch (e) {
      if (signal?.aborted && e === signal.reason) return unsent;
      throw e;
    }
  }

  // (the place in the pool is taken until the adapter is done: it ends its program when the time is over or the signal is aborted, and waits for the end of it)
  async #send(server, command, args, signal) {
    try {
      const r = await this.adapter.call(server, command, args, { signal, timeoutMs: this.timeoutMs });
      const ok = r?.ok === true;
      const code = STATUSES.has(r?.code) && (ok || r.code !== 'ok') ? r.code : ok ? 'ok' : 'error';
      return { ok, code, ...(r?.message ? { message: text(r.message) } : {}), ...(r?.data ? { data: r.data } : {}) };
    } catch (e) {
      if (e instanceof ApiError) throw e;
      return { ok: false, code: 'error', message: 'the call failed' };          // (the text of an unknown error may name the endpoint: it goes nowhere)
    }
  }

  // The state of one server -> { ok, code, message?, known: statusData() when ok }, shared by all who ask at the same time or shortly after.  The question is given up when
  // the last one who waits for it goes away.
  async #state(server, signal) {
    if (signal?.aborted) return ABORTED;
    const key = keyOf(server);
    let a = this.asks.get(key);
    const drop = () => { if (this.asks.get(key) === a) this.asks.delete(key); };
    if (!a) {
      const stop = new AbortController();
      a = { waiting: 0, stop, done: false, answer: this.#question(key, server, stop.signal) };
      this.asks.set(key, a);
      a.answer.then(() => { a.done = true; setTimeout(drop, this.shareMs).unref(); }, drop);
    }
    a.waiting += 1;
    try {
      return await unless(signal, a.answer, ABORTED);
    } finally {
      a.waiting -= 1;
      if (!a.waiting && !a.done) {
        drop();
        a.stop.abort();
      }
    }
  }

  async #question(key, server, signal) {
    const pause = (this.asked.get(key)?.at ?? -Infinity) + this.shareMs - performance.now();
    if (pause > 0) await sleep(pause, undefined, { signal }).catch(() => {});             // (given up: callServer says so)
    const mine = { at: 0, quick: this.asked.get(key)?.quick ?? false };
    const onStart = () => {
      mine.at = performance.now();
      for (const [k, { at }] of this.asked) {
        if (at + FORGET_MS > mine.at) break;
        this.asked.delete(k);
      }
      this.asked.delete(key);                       // (the last place in the order of the map)
      this.asked.set(key, mine);
    };
    const { data, ...r } = await this.callServer(server, 'status', {}, { signal, onStart });
    if (!signal.aborted) mine.quick = r.ok && performance.now() - mine.at < QUICK_MS;
    return r.ok ? { ...r, known: statusData(data) } : r;
  }

  // The order of the questions.  A round may end before every server had its turn, and each one that does not answer costs a place for the whole time limit.  So those that
  // answered quickly last time come first (they cost little), then the others, the one that has waited longest first: whoever had no turn now has it in one of the next rounds.
  #inTurn(servers) {
    const of = new Map(servers.map((s) => [s, this.asked.get(keyOf(s)) ?? { at: -Infinity, quick: false }]));
    return [...servers].sort((a, b) => of.get(b).quick - of.get(a).quick || (of.get(a).at < of.get(b).at ? -1 : of.get(a).at > of.get(b).at ? 1 : 0));
  }

  // the state of every server of the list that may be asked, and whether their zones agree; after startMs with what is known by then
  async status(servers, { signal: gone } = {}) {
    const signal = AbortSignal.any([AbortSignal.timeout(this.startMs), ...(gone ? [gone] : [])]);
    const asked = this.#inTurn(servers.filter((s) => s.rights.includes('status')));
    const answers = await bounded(asked, this.concurrency, (s) => this.#state(s, signal));
    const compared = [];
    const byId = new Map(asked.map((s, i) => {
      const { known: d, ...r } = answers[i];
      if (!d) return [s.id, r];
      if (d.zones) compared.push({ id: s.id, zones: d.zones, complete: d.complete });
      return [s.id, { ...r, status: d.status, store: d.store, alerts: d.alerts, zones: d.zones?.size ?? null, zones_complete: d.complete }];
    }));
    const list = servers.map((s) => ({ id: s.id, name: s.name, ...(byId.get(s.id) ?? { ok: false, code: 'not-permitted' }) }));
    const ok = answers.filter((r) => r.ok).length;
    return {
      servers: list, summary: { total: list.length, ok, failed: asked.length - ok, not_permitted: list.length - asked.length, alerts: list.reduce((n, s) => n + (s.alerts?.length ?? 0), 0) },
      agreement: { ...driftOf(compared), not_compared: list.length - compared.length },
    };
  }

  // One action on some servers of the list.  All or nothing before the first call: a server that is not in the list or does not allow the action stops the request.
  // signal: who asked is gone.  What has not started by then, or within startMs, never does.
  async exec(servers, ids, action, args, { signal } = {}) {
    const byId = new Map(servers.map((s) => [s.id, s]));
    const chosen = ids.map((id, i) => byId.get(id) ?? (() => { throw badRequest(`there is no server ${id} in the list`, `/servers/${i}`); })());
    const denied = chosen.filter((s) => !s.rights.includes(action)).map((s) => s.id);
    if (denied.length) throw rightDenied(denied, action);
    const before = AbortSignal.any([AbortSignal.timeout(this.startMs), ...(signal ? [signal] : [])]);
    let refusal = null;
    const results = await bounded(chosen, this.concurrency, async (s) => {
      try {
        const { data, ...r } = await this.callServer(s, action, args, { signal: before });
        return { id: s.id, name: s.name, ...r };
      } catch (e) {
        // (this host could not call: nothing was sent to this server, but others may have done the action already, and what they said must not get lost)
        if (!(e instanceof ApiError)) throw e;
        refusal = e;
        return { id: s.id, name: s.name, ok: false, code: 'not-started', message: e.detail };
      } finally {
        this.asks.delete(keyOf(s));                 // (what was known of the server is old now)
      }
    });
    if (refusal && results.every((r) => r.code === 'not-started')) throw refusal;
    return results;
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
// `karidns-ctrl call`: JSON lines in, JSON lines out; every request to a server goes in one run, because each run is a handshake.  The profile of the server (its address and
// pinned key) is a secret of the list: the program reads it from descriptor 3, and it is never in argv, in the environment or in a file.
const REQUESTS = {
  // (all: the program follows the pages of 128 zones itself, in the one session)
  status: () => [{ op: 'status' }, { op: 'store' }, { op: 'dbstatus' }, { op: 'obspage', all: true, limit: MAX_ZONES }],
  reload: ({ zone, view }) => [zone ? { op: 'reload-zone', zone, view } : { op: 'reload' }],
  reconfig: () => [{ op: 'reconfig' }],
  retransfer: ({ zone, view }) => [{ op: 'retransfer', zone, view }],
};
// what the line of an answer may say (no-answer and lost are karidns-ctrl's own words, the others the server's)
const STATUSES = new Set(['ok', 'denied', 'unknown-op', 'bad-request', 'not-found', 'ambiguous-view', 'precondition', 'failed', 'too-large', 'busy', 'timeout', 'instance-changed', 'backend-down',
  'postponed', 'in-progress', 'no-answer', 'lost']);
const GRACE_MS = 5000;                             // the program lives this much longer than its own --timeout at most, so that it can say what happened

export function ctrlInvocation(server, requests, { stateDir, timeoutMs }) {
  return {
    argv: ['call', '--profile-fd', '3', '--state-dir', stateDir, '--timeout', String(Math.max(1, Math.floor(timeoutMs / 1000)))],
    fd3: `${JSON.stringify({ v: 1, name: server.id, addr: server.endpoint, pk: server.serverPubkey })}\n`,
    input: requests.map((r, i) => `${JSON.stringify({ id: String(i + 1), ...r })}\n`).join(''),
  };
}

// the lines of the answer: id -> [line], in their order; a line that is no answer is left out
function answersOf(stdout) {
  const out = new Map();
  for (const line of stdout.split('\n')) {
    let o = null;
    try { o = JSON.parse(line); } catch { /* not an answer */ }
    if (isObject(o) && typeof o.id === 'string' && STATUSES.has(o.status)) (out.get(o.id) ?? out.set(o.id, []).get(o.id)).push(o);
  }
  return out;
}

// The pages of an obspage with `all`: a line for each, `more` on all but the last, which has the status of the whole -> { rows, whole, status }.  The rows of the pages that
// came are kept when the end is missing (the time was over, the zones were loaded again meanwhile: precondition), but then the list is not whole.
function pagesOf(lines, none) {
  const n = lines.findIndex((o) => o.more !== true);
  const pages = (n < 0 ? lines : lines.slice(0, n + 1)).filter((o) => o.status === 'ok' || o.more === true);
  const last = n < 0 ? none : lines[n];
  const lists = pages.map((o) => o.data?.rows).filter(Array.isArray);
  return { rows: lists.length ? lists.flat() : undefined, whole: last.status === 'ok' && lists.length === pages.length && !last.data?.next_cursor, status: last.status };
}

export function ctrlAdapter({ run, file, stateDir }) {
  return {
    async call(server, command, args, { signal, timeoutMs }) {
      const requests = REQUESTS[command](args);
      const { argv, input, fd3 } = ctrlInvocation(server, requests, { stateDir, timeoutMs });
      const r = await run(file, argv, { input, fd3, signal, timeoutMs: timeoutMs + GRACE_MS, maxOutput: 16 << 20 });
      if (r.spawnError) throw new ApiError(503, 'fleet-unavailable', 'karidns-ctrl is not installed on this host or cannot be run (the setting karidns-ctrl)');
      // (status 2 without a line: a mistake of ours or of this host, found before anything was sent.  With one it came later, and what is said and not said counts as always.
      // 9: no session, so nothing was sent either)
      if (r.code === 2 && !r.stdout.trim()) return { ok: false, code: 'error', message: 'karidns-ctrl refused the call (status 2): nothing was sent' };
      const got = answersOf(r.stdout);
      // a line that is not there or cannot be read: nobody knows what the server did
      const none = r.code === 9 ? { status: 'no-answer' } : { status: 'lost', text: 'karidns-ctrl gave no answer that can be read: what the server did is not known' };
      const [first, ...others] = requests.map((_, i) => got.get(String(i + 1))?.find((o) => o.more !== true) ?? none);
      const said = { code: first.status, message: first.text };
      if (command !== 'status') return { ok: first.status === 'ok' || first.status === 'postponed', ...said };
      if (first.status !== 'ok') return { ok: false, ...said };
      const [status, store, db] = [first, ...others].map((o) => (o.status === 'ok' && isObject(o.data) ? o.data : null));
      const { rows, whole, status: end } = pagesOf(got.get(String(requests.length)) ?? [], none);
      const alerts = Object.entries({ status, store, obspage: rows }).filter(([, d]) => !d).map(([op]) => `no answer that can be read to ${op}`);
      if (rows && end !== 'ok') alerts.push(`the list of zones ended early (${end})`);
      return { ok: true, data: { status: { ...status, ...(db ? { db: db.state } : {}) }, store, alerts, rows, whole } };
    },
  };
}

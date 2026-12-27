// Several servers from one service (0.8; docs/karidns-api.md, "STATELESS MODE"): the list of servers, the call of one server, the fan-out over many, and what their answers say
// together.  The list exists in clear only between open() and close() of one request; nothing here writes it to a file, to a log or into the arguments of a program.
//
// The transport is an adapter: { call(server, command, args, { signal, timeoutMs }) -> Promise<{ ok, code?, message?, data?, profile? }>, enroll({ id, endpoint, code }) ->
// Promise<profile>, fingerprint() -> Promise<text> }.  ctrlAdapter() runs `karidns-ctrl`; the tests give their own.  An adapter throws an ApiError 503 when this host cannot call
// anybody (the program is not installed).  Its promise ends when its work has ended: soon after timeoutMs, and soon after the signal is aborted.
//
// What this host knows about a server is its *profile* (docs/karidns-ctrl.md, PROFILES): { pk, locator, key_fpr, approved, next }.  `karidns-ctrl enroll` makes it, nothing here
// invents a part of it, and `karidns-ctrl call` changes it now and then (the server has a new key).  The changed one goes back to the browser, sealed (`changed`).

import crypto from 'node:crypto';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { ApiError, badRequest } from './errors.js';
import { shape } from './validate.js';
import { canonicalIp } from './ip.js';
import { clip } from '../../node/lib/run.js';
import { PURPOSES } from './seal.js';
import { Pool } from './pool.js';

export const ACTIONS = Object.freeze(['reload', 'reconfig', 'retransfer']);
export const MAX_SERVERS = 100;
const PUBKEY_LEN = 2592;                          // ML-DSA-87 (FIPS 204 table 2)
const MAX_ZONES = 10000;                          // zones of one server that are kept
const MAX_COMPARED = 100000;                      // zones of all servers together that are compared
const MAX_DRIFT = 200;                            // disagreements an answer lists ...
const MAX_ROW = 10;                               // ... and servers in one of them
const QUICK_MS = 1000;                            // a server that answers within this time is asked before the others
const XFR_VIEW = '_karidns-xfr';                  // the copies of the secondary zones in the zone store: they are zones of the configuration and counted there
const FORGET_MS = 3600000;                        // how long it is remembered when a server was asked

// ---------------------------------------------------------------------------------------------------------------------------------- the list
const ID = { type: 'string', min: 1, max: 32, re: /^[a-z0-9][a-z0-9_-]*$/, reText: 'lower case letters, digits, "-" and "_" are expected' };
export const SERVER_ID = ID;
// what a person gives a server
export const FIELDS = {
  id: ID,
  name: { type: 'string', min: 1, max: 64 },
  endpoint: { type: 'string', min: 3, max: 64 },
  notes: { type: 'string', max: 512 },
};
const need = (spec) => ({ ...spec, required: true });
const HEX32 = need({ type: 'string', min: 32, max: 32, re: /^[0-9a-f]+$/ });
const KEY = { pk: need({ type: 'string', min: 1, max: 3500 }), locator: HEX32 };
const PROFILE = { ...KEY, key_fpr: HEX32, approved: need({ type: 'bool' }), next: { type: 'object', fields: KEY } };
export const NEW = { ...FIELDS, id: need(ID), name: need(FIELDS.name), endpoint: need(FIELDS.endpoint) };
const ENTRY = { ...NEW, ...PROFILE };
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

export const fingerprintOf = (pk) => crypto.createHash('sha384').update(Buffer.from(pk, 'base64')).digest('hex').slice(0, 32);
const profileOf = ({ pk, locator, key_fpr, approved, next }) => ({ pk, locator, key_fpr, approved, ...(next ? { next } : {}) });

export function addressOf(text, pointer = '/endpoint') {
  const endpoint = endpointOf(text);
  if (!endpoint) throw badRequest('a.b.c.d:port or [ipv6]:port of one host is expected (an address, not a name)', pointer);
  return endpoint;
}

// a profile that shape() took -> the same one, or a 400
function checkedProfile(b, p) {
  for (const [k, at] of [[b, p], ...(b.next ? [[b.next, `${p}/next`]] : [])]) {
    const key = Buffer.from(k.pk, 'base64');
    if (key.length !== PUBKEY_LEN || key.toString('base64') !== k.pk) throw badRequest(`the base64 text of an ML-DSA-87 public key (${PUBKEY_LEN} octets) is expected`, `${at}/pk`);
  }
  return profileOf(b);
}

// one entry of a list, as it is kept
function entry(input, p) {
  const b = shape(input, ENTRY, p);
  return { id: b.id, name: b.name, endpoint: addressOf(b.endpoint, `${p}/endpoint`), notes: b.notes ?? '', ...checkedProfile(b, p) };
}

// a list of entries as a sealed text holds it (checked again, it may be from another release) -> the list
export function serverList(input, pointer = '/servers') {
  if (!Array.isArray(input)) throw badRequest('an array is expected', pointer);
  if (input.length > MAX_SERVERS) throw badRequest(`at most ${MAX_SERVERS} servers`, pointer);
  const seen = new Set();
  return input.map((e, i) => {
    const p = `${pointer}/${i}`;
    const s = entry(e, p);
    if (seen.has(s.id)) throw badRequest(`the id ${s.id} is there twice`, `${p}/id`);
    seen.add(s.id);
    return s;
  });
}

// an id that is taken gets -2, -3 ...
function freeId(servers, id) {
  let out = id;
  for (let n = 2; servers.some((s) => s.id === out); n++) out = `${id.slice(0, ID.max - `-${n}`.length)}-${n}`;
  return out;
}

// remove [id], update [{ id, fields to change }], changes [{ id, from (a locator: it is a random number that belongs to one key of the server), profile }] and add (an entry) on a list, in this order -> the new list, or the same one
// when nothing has changed.  A changed profile goes only into the entry it was made from: what a person or another tab has changed there meanwhile stays.
export function changeList(servers, { remove = [], update = [], changes = [], add }) {
  const out = [...servers];
  const at = (id, p) => {
    const i = out.findIndex((s) => s.id === id);
    if (i < 0) throw badRequest(`there is no server ${id} in the list`, p);
    return i;
  };
  let changed = Boolean(remove.length || update.length || add);
  remove.forEach((id, i) => { out.splice(at(id, `/remove/${i}`), 1); });
  update.forEach((u, i) => {
    const p = `/update/${i}`;
    const b = shape(u, { ...FIELDS, id: NEW.id }, p);
    const k = at(b.id, `${p}/id`);
    out[k] = { ...out[k], ...b, ...(b.endpoint === undefined ? {} : { endpoint: addressOf(b.endpoint, `${p}/endpoint`) }) };
  });
  for (const c of changes) {
    const k = out.findIndex((s) => s.id === c.id && s.locator === c.from);
    if (k < 0) continue;
    const { id, name, endpoint, notes } = out[k];
    const next = { id, name, endpoint, notes, ...c.profile };
    changed ||= JSON.stringify(next) !== JSON.stringify(out[k]);
    out[k] = next;
  }
  if (add) {
    // (a server has one key, and this host is one peer of it: an entry with this key is an older enrollment, which is of no use any more)
    const k = out.findIndex((s) => s.pk === add.pk);
    if (k >= 0) out.splice(k, 1);
    if (out.length >= MAX_SERVERS) throw badRequest(`at most ${MAX_SERVERS} servers`, '/add');
    out.splice(k < 0 ? out.length : k, 0, { ...add, id: freeId(out, add.id) });
  }
  return changed ? out : servers;
}

// ---------------------------------------------------------------------------------------------------------------------------------- what a server said
const SCALAR = new Set(['string', 'number', 'boolean']);
const text = (v, max = 256) => clip(v, max);
const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);

// The answers come from the servers: a server that was broken into must not be able to do more than lie about itself.  Short scalars and bounded lists.  Only what the page shows
// is taken: `status` and `store` have hundreds of counters (up to 2^64-1, which JSON.parse() rounds above 2^53).
const word = (v) => (SCALAR.has(typeof v) ? text(String(v)) : null);
const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const moment = (v) => (count(v) && v < 1e11 ? v : null);              // (seconds since 1970; one that no calendar has is none)

// zones in the zone store, without the copies of the secondaries; null: no store, or not told
function storedZones(store) {
  if (!count(store.store_views_count)) return null;
  let n = 0;
  for (let i = 0; i < Math.min(store.store_views_count, 1000); i++) {
    const [known, stored] = ['known', 'stored'].map((k) => count(store[`store_view_${i}_${k}`]));
    if (known === null || stored === null) return null;
    if (store[`store_view_${i}_name`] !== XFR_VIEW) n += known + stored;
  }
  return n;
}

// rows -> { zones: Map, all: every row was understood and kept }.  A zone has its serial, or null: a program zone, a secondary that never had its zone, and a zone of a database
// that has left the memory are listed with 0
function zonesOf(rows) {
  const zones = new Map();
  let all = rows.length <= MAX_ZONES;
  for (const z of rows.slice(0, MAX_ZONES)) {
    if (typeof z?.zone !== 'string' || !z.zone || !Number.isInteger(z.serial) || z.serial < 0 || z.serial > 0xffffffff) { all = false; continue; }
    const zone = text(z.zone, 1004).toLowerCase().replace(/(.)\.$/, '$1');
    const view = typeof z.view === 'string' ? text(z.view, 64) : '';
    zones.set(`${zone}\n${view}`, { serial: z.serial || null });
  }
  return { zones, all };
}

// The data of a status answer { hello, status, store, stats, problems, rows, whole (false: there are more zones than rows) } -> what is kept of it.  state: what the page shows; a
// member is null when the server did not say it.  zones is null when the server gave no list of zones that can be read: it
// is then compared with nobody, which is another thing than a server without zones.  complete: the list is whole, so what is not in it is not on the server.  A server with a database
// lists only the zones that are in memory (inMemory): its list is never whole.  cut: a part of the list is missing for another reason.
export function statusData(data) {
  const d = data ?? {};
  const [hello, status, store, stats] = [d.hello, d.status, d.store, d.stats].map((o) => (isObject(o) ? o : {}));
  const list = Array.isArray(d.rows) ? zonesOf(d.rows) : null;
  const zones = list && (list.zones.size || !d.rows.length) ? list.zones : null;
  return {
    state: {
      version: word(status.version), started: moment(status.boot_time), configured: moment(status.last_configured_time), zones: count(status.zones), database: word(status.db_state), store: word(store.store_state),
      stored: storedZones(store), alerts: count(stats.alerts_active), alert_zones: count(stats.alerts_zones), rights: typeof hello.rights === 'string' ? text(hello.rights).split(',').filter(Boolean) : null,
    },
    problems: (Array.isArray(d.problems) ? d.problems : []).slice(0, 50).map(word).filter(Boolean),
    zones, inMemory: typeof status.db_state === 'string' && status.db_state !== 'none', cut: zones !== null && !(list.all && d.whole !== false),
    complete: zones !== null && list.all && d.whole !== false && (status.db_state ?? 'none') === 'none',
  };
}

// at most MAX_ROW of the servers of a zone; one of each serial comes first, so that a cut list still shows the difference
function shown(have) {
  if (have.length <= MAX_ROW) return have;
  const first = new Map(have.map((h) => [h.serial, h]));
  return [...new Set([...first.values(), ...have])].slice(0, MAX_ROW);
}

// Do the servers have the same serials?  servers: [{ id, zones: Map, complete }] of those that gave their zones.  A zone that differs is listed once, with what each server has:
//   serial   the serials differ          missing  a server that listed all its zones does not have it
// The same serial is not the same content: nobody tells that here.  compared: the zones that have a serial on two servers or more.  At most MAX_COMPARED zones of all servers
// together are looked at (the same share of each server), and the work for a zone grows only with the servers that have it: this runs in the one thread of the service.
// complete: every list was whole and was compared whole, so what is said here is the whole truth.  cut: how many servers have zones in their lists that were not looked at.
export function driftOf(servers) {
  const share = Math.floor(MAX_COMPARED / Math.max(1, servers.length));
  const whole = new Set(servers.filter((s) => s.complete && s.zones.size <= share).map((s) => s.id));
  const keys = new Map();
  for (const s of servers) {
    let n = 0;
    for (const [k, z] of s.zones) {
      if (++n > share) break;
      (keys.get(k) ?? keys.set(k, []).get(k)).push({ server: s.id, serial: z.serial });
    }
  }
  const listed = [];
  const n = { compared: 0, differing: 0, missing: 0, rows: 0 };
  for (const [k, have] of keys) {
    const serials = have.filter((h) => h.serial !== null);
    if (serials.length > 1) n.compared += 1;
    const kinds = [];
    if (serials.some((h) => h.serial !== serials[0].serial)) { kinds.push('serial'); n.differing += 1; }
    const lacking = whole.size - have.filter((h) => whole.has(h.server)).length;
    if (lacking) { kinds.push('missing'); n.missing += 1; }
    if (!kinds.length) continue;
    n.rows += 1;
    if (listed.length >= MAX_DRIFT) continue;
    const [zone, view] = k.split('\n');
    const has = new Set(have.map((h) => h.server));
    const missing = lacking ? [...whole].filter((id) => !has.has(id)).slice(0, MAX_ROW) : [];
    listed.push({ zone, view: view || null, kinds, servers: shown(have), servers_total: have.length, missing_on: missing, missing_total: lacking });
  }
  return { compared_servers: servers.length, complete: whole.size === servers.length, cut: servers.filter((s) => s.cut || s.zones.size > share).length, zones: keys.size, compared: n.compared, differing: n.differing, missing: n.missing, drift: listed, truncated: n.rows > listed.length };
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
const hash = (...parts) => crypto.createHash('sha256').update(parts.join('\n')).digest('base64');
const keyOf = (server) => hash(server.endpoint, server.pk);
// ... and with what profile: lists that know different ones (another key of the server) do not share an answer
const askOf = (server) => hash(server.endpoint, JSON.stringify(profileOf(server)));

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
    this.asks = new Map();                         // askOf(server) -> { answer: a promise, waiting: how many, stop: an AbortController, done }
    this.asked = new Map();                        // keyOf(server) -> { at: when it was asked last (performance.now()), quick: it answered in less than QUICK_MS }, the oldest first
    this.keyJobs = new Pool({ limit: 1, queue: 8 });  // keygen and enroll one after the other: they make the key of this host when there is none
    this.startMs = 40000;                          // an action starts within this time or never, and a round of questions ends: the page waits 60 seconds for an answer
    // An action may take long (a zone of a database: db-reload-timeout, 30 seconds).  It has the rest of wholeMs, between timeoutMs and actionMs; with GRACE_MS the answer is there
    // after 55 seconds
    this.actionMs = 35000;
    this.wholeMs = 50000;
  }

  seal(servers) {
    try {
      return this.sealer.seal(PURPOSES.servers, { v: 1, servers });
    } catch (e) {
      if (e instanceof RangeError) throw new ApiError(413, 'too-large', e.message);
      throw e;
    }
  }

  // profiles that have changed, for the browser: { changed: a sealed text }, or { unsaved: true } when they cannot be given to it.  That costs nobody the answer: the next round
  // brings them again.  answers: [server, what callServer() gave]
  #changed(answers) {
    const list = answers.filter(([, r]) => r.profile !== undefined);
    if (!list.length) return {};
    try {
      if (list.some(([, r]) => !r.profile)) throw new Error('a profile that cannot be read');
      return { changed: this.sealer.seal(PURPOSES.changes, { v: 1, changes: list.map(([s, r]) => ({ id: s.id, from: s.locator, profile: r.profile })) }) };
    } catch {
      return { unsaved: true };
    }
  }

  // what a sealed text of another purpose holds: purpose 'changes' -> the changes, 'entry' -> the entry
  #opened(purpose, sealed) {
    const doc = this.sealer.open(PURPOSES[purpose], sealed)?.doc;
    if (doc?.v !== 1) throw notOurs();
    if (purpose === 'entry') return entry(doc.entry, '/add');
    return doc.changes;
  }

  // changeList() with sealed texts: add from enroll(), changed from an answer
  change(servers, { add, changed, ...ops }) {
    return changeList(servers, { ...ops, ...(add ? { add: this.#opened('entry', add) } : {}), ...(changed ? { changes: this.#opened('changes', changed) } : {}) });
  }

  // A new server: { id, name, endpoint, notes, code } -> { sealed: the entry, approved, fingerprint: of the key of this host }.  The server has this key then, and root there
  // decides.  signal: who asked is gone.  What still waits for its turn then does not use up the code.
  async enroll({ code, ...person }, { signal } = {}) {
    const endpoint = addressOf(person.endpoint);
    const profile = await this.keyJobs.run(() => this.adapter.enroll({ id: person.id, endpoint, code }), { signal })
      .catch((e) => { throw signal?.aborted && e === signal.reason ? new ApiError(503, 'busy', 'the request was given up before its turn: nothing was sent') : e; });
    return { sealed: this.sealer.seal(PURPOSES.entry, { v: 1, entry: { notes: '', ...person, endpoint, ...profile } }), approved: profile.approved, fingerprint: profile.key_fpr };
  }

  fingerprint() {
    return this.keyJobs.run(() => this.adapter.fingerprint());
  }

  // The only way to the list in clear: fn gets it, and it is emptied when fn is done, however that ends.  (The memory of JavaScript strings cannot be wiped; nothing refers to
  // them after this.)
  async withList(sealed, fn) {
    const o = this.sealer.open(PURPOSES.servers, sealed);
    if (o?.doc?.v !== 1) throw notOurs();
    const servers = serverList(o.doc.servers);
    o.doc.servers = null;
    try {
      return await fn(servers, o.current);
    } finally {
      servers.length = 0;
    }
  }

  // One command to one server -> { ok, code, message?, data?, profile? }; throws the 503 of a host that cannot call.  profile: the one of the server has changed (null: the new one
  // cannot be read).
  // The signal ends a question at any time.  It only keeps an action from starting: one that was sent is not taken back by looking away, so its outcome is waited for.
  async callServer(server, command, args = {}, { signal, onStart, timeoutMs } = {}) {
    const urgent = command !== 'status';
    const unsent = urgent ? NOT_STARTED : ABORTED;
    const go = () => {
      if (signal?.aborted) return unsent;                               // (between the place and its use)
      onStart?.();
      return this.#send(server, command, args, urgent ? undefined : signal, timeoutMs?.() ?? this.timeoutMs);
    };
    try {
      return await this.slots.run(go, { urgent, signal });
    } catch (e) {
      if (signal?.aborted && e === signal.reason) return unsent;
      throw e;
    }
  }

  // (the place in the pool is taken until the adapter is done: it ends its program when the time is over or the signal is aborted, and waits for the end of it)
  async #send(server, command, args, signal, timeoutMs) {
    try {
      let r = await this.adapter.call(server, command, args, { signal, timeoutMs });
      // (karidns-ctrl refuses a profile that belongs to another key, and has no code of its own for that)
      if (r?.refused && await this.fingerprint().catch(() => server.key_fpr) !== server.key_fpr) r = { ok: false, code: 'other-key' };
      const ok = r?.ok === true;
      const code = STATUSES.has(r?.code) && (ok || r.code !== 'ok') ? r.code : ok ? 'ok' : 'error';
      return { ok, code, ...(r?.message ? { message: text(r.message) } : {}), ...(r?.detail ? { detail: text(r.detail, 64) } : {}), ...(r?.data ? { data: r.data } : {}), ...(r?.profile === undefined ? {} : { profile: r.profile }), ...(r?.request ? { request: r.request } : {}) };
    } catch (e) {
      if (e instanceof ApiError) throw e;
      return { ok: false, code: 'error', message: 'the call failed' };          // (the text of an unknown error may name the endpoint: it goes nowhere)
    }
  }

  // The state of one server -> { ok, code, message?, known: statusData() when ok }, shared by all who ask at the same time or shortly after.  The question is given up when
  // the last one who waits for it goes away.
  async #state(server, signal) {
    if (signal?.aborted) return ABORTED;
    const key = askOf(server);
    let a = this.asks.get(key);
    const drop = () => { if (this.asks.get(key) === a) this.asks.delete(key); };
    if (!a) {
      const stop = new AbortController();
      a = { waiting: 0, stop, done: false, answer: this.#question(keyOf(server), server, stop.signal) };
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

  // the state of every server of the list, and whether their zones agree; after startMs with what is known by then
  async status(servers, { signal: gone } = {}) {
    const signal = AbortSignal.any([AbortSignal.timeout(this.startMs), ...(gone ? [gone] : [])]);
    const asked = this.#inTurn(servers);
    const answers = await bounded(asked, this.concurrency, (s) => this.#state(s, signal));
    const compared = [];
    const byId = new Map(asked.map((s, i) => {
      const { known: d, profile, ...r } = answers[i];
      if (!d) return [s.id, r];
      if (d.zones) compared.push({ id: s.id, zones: d.zones, complete: d.complete, inMemory: d.inMemory, cut: d.cut });
      return [s.id, { ...r, state: d.state, problems: d.problems, zones: d.zones?.size ?? null, zones_complete: d.complete, in_memory: d.inMemory }];
    }));
    const list = servers.map((s) => ({ id: s.id, name: s.name, ...byId.get(s.id) }));
    const ok = answers.filter((r) => r.ok).length;
    return {
      servers: list, summary: { total: list.length, ok, failed: list.length - ok, alerts: list.reduce((n, s) => n + (s.state?.alerts ?? 0), 0) },
      agreement: { ...driftOf(compared), not_compared: list.length - compared.length, in_memory: compared.filter((s) => s.inMemory).length },
      ...this.#changed(asked.map((s, i) => [s, answers[i]])),
    };
  }

  // One action on some servers of the list -> { results, changed?, unsaved? }.  A server that is not in the list stops the request before the first call.  Whether the action is
  // allowed is the server's to say.  signal: who asked is gone.  What has not started by then, or within startMs, never does.
  async exec(servers, ids, action, args, { signal } = {}) {
    const byId = new Map(servers.map((s) => [s.id, s]));
    const chosen = ids.map((id, i) => byId.get(id) ?? (() => { throw badRequest(`there is no server ${id} in the list`, `/servers/${i}`); })());
    const before = AbortSignal.any([AbortSignal.timeout(this.startMs), ...(signal ? [signal] : [])]);
    const end = performance.now() + this.wholeMs;
    const left = () => end - performance.now();
    let refusal = null;
    const said = [];
    const results = await bounded(chosen, this.concurrency, async (s) => {
      try {
        const { data, profile, request, ...r } = await this.#act(s, action, args, { signal: before, left });
        said.push([s, { profile }]);
        return { id: s.id, name: s.name, ...r };
      } catch (e) {
        // (this host could not call: nothing was sent to this server, but others may have done the action already, and what they said must not get lost)
        if (!(e instanceof ApiError)) throw e;
        refusal = e;
        return { id: s.id, name: s.name, ok: false, code: 'not-started', message: e.detail };
      } finally {
        this.asks.delete(askOf(s));                 // (what was known of the server is old now)
      }
    });
    if (refusal && results.every((r) => r.code === 'not-started')) throw refusal;
    return { results, ...this.#changed(said) };
  }

  // An action, and what became of it when its answer was lost (a reload that takes the right away from this host ends the session; a zone that takes longer than this host waits):
  // the server remembers that for 10 minutes.  The action itself is never sent again.
  async #act(server, action, args, { signal, left }) {
    const r = await this.callServer(server, action, args, { signal, timeoutMs: () => Math.min(this.actionMs, Math.max(this.timeoutMs, left())) });
    if (!UNKNOWN.has(r.code) || !r.request || left() < GRACE_MS) return r;
    const q = await this.callServer(server, 'result', r.request, { timeoutMs: () => Math.min(this.timeoutMs, Math.max(1000, left())) });
    // (what the server does not know any more, or did not say, stays unknown)
    return NO_NEWS.has(q.code) ? r : { ...q, ...(q.profile === undefined && r.profile !== undefined ? { profile: r.profile } : {}) };
  }

  // the end of the service: the live streams end, so that the server can close
  close() {
    for (const c of this.streams) c.abort();
  }
}

const notOurs = () => new ApiError(400, 'seal-invalid', 'this text was not sealed by this service, or it was changed');

// ---------------------------------------------------------------------------------------------------------------------------------- karidns-ctrl
// `karidns-ctrl call`: JSON lines in, JSON lines out; every request to a server goes in one run, because each run is a handshake.  The profile of the server (its address and
// pinned key) is a secret of the list: the program reads it from descriptor 3, and it is never in argv, in the environment or in a file.
const REQUESTS = {
  // (all: the program follows the pages of 128 zones itself, in the one session)
  status: () => [{ op: 'status' }, { op: 'hello' }, { op: 'store' }, { op: 'stats' }, { op: 'obspage', all: true, limit: MAX_ZONES }],
  result: ({ id, instance }) => [{ op: 'result', query_request_id: id, ...(instance ? { if_instance: instance } : {}) }],
  reload: ({ zone, view }) => [zone ? { op: 'reload-zone', zone, view } : { op: 'reload' }],
  reconfig: () => [{ op: 'reconfig' }],
  retransfer: ({ zone, view }) => [{ op: 'retransfer', zone, view }],
};
// what the line of an answer may say (no-answer and lost are karidns-ctrl's own words, other-key is this file's, the others are the server's)
const STATUSES = new Set(['ok', 'denied', 'unknown-op', 'bad-request', 'not-found', 'ambiguous-view', 'precondition', 'failed', 'too-large', 'busy', 'timeout', 'instance-changed', 'backend-down',
  'postponed', 'in-progress', 'no-answer', 'lost', 'other-key']);
const UNKNOWN = new Set(['timeout', 'lost']);      // the server may have done it
const NO_NEWS = new Set([...UNKNOWN, 'not-found', 'instance-changed', 'no-answer', 'busy', 'backend-down', 'unknown-op', 'error']);
export const badCode = () => new ApiError(400, 'enroll-bad-code', 'this is not a code of `karictl remote enroll`: 64 characters in 8 groups, and the last ones find typing errors');
const NOT_THERE = 'karidns-ctrl is not installed on this host or cannot be run (the setting karidns-ctrl)';
const GRACE_MS = 5000;                             // the program lives this much longer than its own --timeout at most, so that it can say what happened

export function ctrlInvocation(server, requests, { stateDir, timeoutMs }) {
  return {
    argv: ['call', '--profile-fd', '3', '--profile-out-fd', '4', '--state-dir', stateDir, '--timeout', String(Math.max(1, Math.floor(timeoutMs / 1000)))],
    fd3: `${JSON.stringify({ v: 1, name: server.id, addr: server.endpoint, ...profileOf(server) })}\n`,
    input: requests.map((r, i) => `${JSON.stringify({ id: String(i + 1), ...r })}\n`).join(''),
  };
}

// What came out of descriptor 4: the profile has changed when there is a line, and the last whole one counts -> the profile, undefined (no line), or null (it cannot be read)
export function changedProfile(text = '') {
  const line = text.slice(0, Math.max(0, text.lastIndexOf('\n'))).split('\n').at(-1);
  if (!line) return undefined;
  try {
    const { v, name, addr, ...p } = JSON.parse(line);
    return v === 1 ? checkedProfile(shape(p, PROFILE), '') : null;
  } catch {
    return null;
  }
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
  // (a page without a zone has no rows, and no data at all when there is no cursor either)
  const lists = pages.map((o) => (o.data === undefined || (o.data?.rows === undefined && o.data?.next_cursor) ? [] : o.data?.rows)).filter(Array.isArray);
  return { rows: lists.length ? lists.flat() : undefined, whole: last.status === 'ok' && lists.length === pages.length && !last.data?.next_cursor, status: last.status };
}

const ENROLL_S = 15;                               // the program ends by itself after this: the question to root goes on without it
const PEER = 'webadmin';                           // the name of this host in the command for the server

export function ctrlAdapter({ run, file, stateDir }) {
  const ctrl = async (argv, opts) => {
    const r = await run(file, [...argv, '--state-dir', stateDir], opts);
    if (r.spawnError) throw new ApiError(503, 'fleet-unavailable', NOT_THERE);
    return r;
  };
  const failed = (r) => new ApiError(503, 'fleet-unavailable', `karidns-ctrl: ${clip(r.stderr.replace(/^karidns-ctrl: /, ''), 300) || `it ended with status ${r.code}`}`);
  return {
    // the fingerprint of the key of this host, which is made when there is none
    async fingerprint() {
      const r = await ctrl(['keygen', '--name', PEER], { timeoutMs: 2 * GRACE_MS, maxOutput: 65536 });
      const m = /--expect-fingerprint ([0-9a-f]{32})\n/.exec(r.stdout);
      if (r.code !== 0 || !m) throw failed(r);
      return m[1];
    },

    // The profile comes before the question to root, and again after the answer.  With the first one the server knows this host, whatever comes then: status 9 says that root has
    // not answered yet; only status 1 is a no.  The code goes to standard input and nowhere else.
    async enroll({ id, endpoint, code }) {
      const r = await ctrl(['enroll', '--server', endpoint, '--name', id, '--profile-out-fd', '4', '--timeout', String(ENROLL_S)],
        { input: `${code}\n`, fd4: true, timeoutMs: ENROLL_S * 1000 + GRACE_MS, maxOutput: 65536 });
      const profile = changedProfile(r.fd4);
      if (r.code === 1) throw new ApiError(409, 'enroll-refused', 'the server refused this host: root said no, or the enrollment window has closed');
      if (profile) return profile;
      if (/this is not an enrollment code/.test(r.stderr)) throw badCode();
      if (r.code === 9 || r.timedOut) throw new ApiError(504, 'enroll-no-answer', 'the server did not answer: the address, the port, the firewall, the clocks, a code that is used up, or a server that knows this host already');
      throw failed(r);
    },

    async call(server, command, args, { signal, timeoutMs }) {
      const requests = REQUESTS[command](args);
      const { argv, input, fd3 } = ctrlInvocation(server, requests, { stateDir, timeoutMs });
      const r = await run(file, argv, { input, fd3, fd4: true, signal, timeoutMs: timeoutMs + GRACE_MS, maxOutput: 16 << 20 });
      if (r.spawnError) throw new ApiError(503, 'fleet-unavailable', NOT_THERE);
      const profile = changedProfile(r.fd4);
      return { ...saidBy(r, command, requests), ...(profile === undefined ? {} : { profile }) };
    },
  };
}

// the lines and the status of a run -> { ok, code, message?, detail?, data?, request?, refused? }.  detail: the stable code of an error (docs/errors.md); request: what `result` needs;
// refused: karidns-ctrl did not take the profile
const REQUEST_ID = /^[0-9a-f]{32}$/;
function saidBy(r, command, requests) {
  // (status 2 without a line: a mistake of ours or of this host, found before anything was sent.  With one it came later, and what is said and not said counts as always.
  // 9: no session, so nothing was sent either)
  if (r.code === 2 && !r.stdout.trim()) return { ok: false, code: 'error', refused: true, message: 'karidns-ctrl refused the call (status 2): nothing was sent' };
  const got = answersOf(r.stdout);
  // a line that is not there or cannot be read: nobody knows what the server did
  const none = r.code === 9 ? { status: 'no-answer' } : { status: 'lost', text: 'karidns-ctrl gave no answer that can be read: what the server did is not known' };
  const [first, ...others] = requests.map((_, i) => got.get(String(i + 1))?.find((o) => o.more !== true) ?? none);
  const said = { code: first.status, message: first.text, ...(typeof first.code === 'string' ? { detail: first.code } : {}) };
  if (command !== 'status') return { ok: first.status === 'ok' || first.status === 'postponed', ...said, ...(REQUEST_ID.test(first.request_id) ? { request: { id: first.request_id, instance: first.instance } } : {}) };
  if (first.status !== 'ok') return { ok: false, ...said };
  const [status, hello, store, stats] = [first, ...others].map((o) => (o.status === 'ok' && isObject(o.data) ? o.data : null));
  const { rows, whole, status: end } = pagesOf(got.get(String(requests.length)) ?? [], none);
  const problems = Object.entries({ status, hello, store, stats, obspage: rows }).filter(([, d]) => !d).map(([op]) => `no answer that can be read to ${op}`);
  if (rows && end !== 'ok') problems.push(`the list of zones ended early (${end})`);
  return { ok: true, data: { status, hello, store, stats, problems, rows, whole } };
}

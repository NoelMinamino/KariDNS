// One zone, and the two key requests.  signZone() never throws: every outcome is a value.
//
//   { status: 'signed', serial, minExpire, writeId, generation, durationMs, request, warnings, reload }    request: null, or { state, message } for the key request this run answers
//   { status: 'changed' }   karidns-zone found the zone changed since the export (exit status 3): sign again
//   { status: 'busy' }      karidns-zone found the zone locked or the database busy (exit status 4): try again soon
//   { status: 'locked' }    another signer instance holds the zone
//   { status: 'skipped', reason }   the zone is not (or no longer) the signer's
//   { status: 'failed', error, request }
//   { status: 'key-added', request }   (a key request of kind add)
//
// The work directory of the zone is wiped on every path (finally) and the keys are never logged.  0.8: no key is written to it (the keys reach karidns-signzone on
// descriptor 3, keys.js keyRecords); it holds the zone text (public data) only.  A key generated for an `enable` request is stored in
// cryptokeys after the signed zone is checked and BEFORE the signed zone (with its DNSKEY) is imported (review W1-L1, 0.7): no DNSKEY is ever served whose
// private key the database does not hold, whatever stops the run.  The same statement writes the row ids into the request's message (STORED_KEYS, keys.js);
// a run that stops after that (a crash, the import failing, the zone changing) leaves the keys in cryptokeys and the zone unsigned (the loader refuses that
// version, keys and no PRESIGNED, and the server keeps serving the last one), and the next run of that request, or a new enable request of the zone, signs
// with exactly those keys instead of refusing a zone with keys and no PRESIGNED metadata.

import fs from 'node:fs';
import path from 'node:path';
import fsp from 'node:fs/promises';
import readline from 'node:readline';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { setTimeout as sleepMs } from 'node:timers/promises';
import { canonicalZone } from '../../node/lib/names.js';
import { zoneSettings } from './config.js';
import { ADT, algorithmText, checkKey, isKsk, keptMessage, keyRecords, parseKeyInfo, parseNewKey, STORED_KEYS } from './keys.js';
import { Served } from './served.js';
import { makeZoneDir, wipeDir } from './workdir.js';
import { clip } from '../../node/lib/run.js';
import { checkArgv, dnskeyArgv, exportArgv, importArgv, keygenArgv, parseNsec3param, reloadArgv, signzoneArgv } from './argv.js';

export class PipelineError extends Error {
  constructor(kind, message) {
    super(message);
    this.kind = kind;                   // 'changed' | 'busy' | 'failed'
  }
}

const fail = (m) => new PipelineError('failed', m);

// the SQLSTATE 40001 and 40P01 messages of PostgreSQL
export const TRANSIENT_DB_ERROR = /could not serialize access|deadlock detected/;

// The longest file name (NAME_MAX of FreeBSD and Linux).  karidns-signzone sign writes the DS set of the zone as dsset-<zone>. into the work directory (as
// dnssec-signzone does), so a zone name longer than NAME_MAX - 7 octets cannot be signed: refused before anything runs.  (0.7, with BIND's key files
// K<zone>.+<alg>+<tag>.private, the limit was 20 octets shorter.)
export const NAME_MAX = 255;
const dsFileName = (zone) => `dsset-${zone}.`;

// seconds between the attempts to INSERT the keys of a zone that is signed already (about ten minutes in all)
export const KEY_RETRY_DELAYS = [1, 2, 4, 8, 16, 32, 60, 60, 60, 60, 60, 60, 60, 60, 60];

// the apex DNSKEY lines of an export: `@ [ttl] [IN] DNSKEY ...` (the exporter writes one record per line, the apex as @)
const APEX_DNSKEY = /^@\s+(?:[0-9]+\s+)?(?:IN\s+)?DNSKEY\s(?:\s*[0-9]+\s+[0-9]+\s+([0-9]+)\s)?/i;
// the signatures of the apex SOA and DNSKEY RRsets: they tell which keys signed the zone the last time (type, algorithm, original TTL, key tag)
const APEX_SIG = /^@\s+(?:[0-9]+\s+)?(?:IN\s+)?RRSIG\s+(SOA|DNSKEY)\s+([0-9]+)\s+[0-9]+\s+([0-9]+)\s+[0-9]+\s+[0-9]+\s+([0-9]+)\s/i;

// The export without its DNSKEY records, followed by the DNSKEY line of every key the zone has (active or published): karidns-signzone sign (as dnssec-signzone 9.20) reads the
// keys of the zone from the DNSKEY RRset of the input, and a key that was removed from cryptokeys must not stay in the zone.  Returns what the zone was
// signed with: { dropped: the number of DNSKEY lines, algorithms: a Set of their algorithms, SOA, DNSKEY: Map "<algorithm>+<key tag>" -> number of signatures of that RRset,
// ttl: the TTL of the DNSKEY RRset }.
export async function prepareInput(src, dst, dnskeyLines) {
  const fh = await fsp.open(dst, 'wx', 0o600);              // exclusive: never into an existing file or through a link
  const was = { dropped: 0, algorithms: new Set(), SOA: new Map(), DNSKEY: new Map(), ttl: 0 };
  async function* filter(source) {
    const rl = readline.createInterface({ input: Readable.from(source), crlfDelay: Infinity });
    for await (const line of rl) {
      if (line.startsWith('@')) {
        let m = APEX_DNSKEY.exec(line);
        if (m) {
          was.dropped++;
          if (m[1]) was.algorithms.add(Number(m[1]));
          continue;
        }
        m = APEX_SIG.exec(line);
        if (m) {
          const by = was[m[1].toUpperCase()];
          const id = `${Number(m[2])}+${Number(m[4])}`;
          by.set(id, (by.get(id) ?? 0) + 1);
          if (by === was.DNSKEY) was.ttl = Math.max(was.ttl, Number(m[3]));
        }
      }
      yield `${line}\n`;
    }
    for (const l of dnskeyLines) yield l;
  }
  try {
    await pipeline(fs.createReadStream(src, { encoding: 'utf8' }), filter, fh.createWriteStream());
  } catch (e) {
    try { await fh.close(); } catch { /* closed by the stream already */ }
    throw e;
  }
  return was;
}

// What to pass to karidns-signzone sign for the keys that sign: with a ZSK for every algorithm that has a KSK, -x (only the KSKs sign the DNSKEY RRset, only the ZSKs the rest); else -z (every key
// signs everything): a CSK, and a rollover in which an algorithm has a KSK (a CSK) and no active ZSK.  Every RRset needs a signature of every algorithm of the DNSKEY RRset (RFC 4035 section 2.2);
// with -x a new RRset would get none of that algorithm, and the run would fail.
export function signingMode(active) {
  if (active.length === 0) throw fail('the zone has no active key: make a key active, or add a new one');
  const ksk = active.filter(isKsk);
  if (ksk.length === 0) throw fail('the zone has no active key-signing key (flags 257): the DS record at the parent needs one: make it active, or add a new one');
  return ksk.every((k) => active.some((z) => !isKsk(z) && z.algorithm === k.algorithm)) ? 'split' : 'csk';
}

const keyId = (k) => `${k.algorithm}+${k.tag}`;

// The keys that sign: the active ones, and of an algorithm that signed the zone until now (was: prepareInput()) and is still in the DNSKEY RRset
//   - without an active key: its keys that signed (the SOA RRset changes in every run, and the zone could not be signed until its keys are deleted)
//   - without an active KSK: the KSKs that signed the DNSKEY RRset (their signature would expire, and the DS at the parent may be of that algorithm)
// -> { signers, notices: what to tell the operator about it }
export function signingKeys(keys, was) {
  const signed = (k) => was.SOA.has(keyId(k)) || was.DNSKEY.has(keyId(k));
  const signers = keys.filter((k) => k.active);
  const notices = [];
  for (const a of new Set(keys.map((k) => k.algorithm))) {
    const of = keys.filter((k) => k.algorithm === a);
    const name = `algorithm ${algorithmText(a)}`;
    if (!of.some((k) => k.active)) {
      const go = of.filter(signed);
      signers.push(...go);
      notices.push(go.length > 0
        ? `no key of ${name} is active, but its keys are still published: they go on signing until they are deleted (every algorithm of the DNSKEY RRset must sign, RFC 4035 section 2.2)`
        : `the keys of ${name} are published and none of them is active: the zone has no signature of that algorithm, and resolvers may refuse it (RFC 4035 section 2.2): make them active or delete them`);
    } else if (!of.some((k) => k.active && isKsk(k))) {
      const go = of.filter((k) => isKsk(k) && was.DNSKEY.has(keyId(k)));
      signers.push(...go);
      if (go.length > 0) notices.push(`no key-signing key of ${name} is active, but one is still published: it goes on signing the DNSKEY RRset until it is deleted (the DS record at the parent may be made from it)`);
    }
  }
  return { signers: keys.filter((k) => signers.includes(k)), notices };
}

// The mode of the run, and whether the zone is signed anew in it (--no-reuse) -> { mode, anew }.  When the KSKs signed everything until now (a KSK has signed the SOA RRset) and every algorithm
// has a ZSK again, the KSKs go on signing everything (csk) until every ZSK has signed the zone and the DNSKEY RRset with these ZSKs was served for its TTL: before, a cache may have a DNSKEY
// RRset without the ZSK, and needs a signature of the KSK over every RRset, also over a new one (cached: the time from which none has, served.js).  Then the zone is signed anew, once: a key makes the signatures it has made again when they
// are due, whatever its role is (as dnssec-signzone does), so the KSKs would go on for ever.  (Two keys may have one key tag: the signatures are counted.)
export function signingPlan(signers, was, now, cached) {
  const mode = signingMode(signers);
  const zsks = signers.filter((k) => !isKsk(k)).map(keyId);
  const more = (id) => (was.SOA.get(id) ?? 0) > zsks.filter((z) => z === id).length;
  if (mode !== 'split' || !signers.some((k) => isKsk(k) && more(keyId(k)))) return { mode, anew: false };
  return now >= cached && zsks.every((id) => was.SOA.has(id)) ? { mode, anew: true } : { mode: 'csk', anew: false };
}

// the keys a request of kind enable asks for: a CSK, or a KSK and a ZSK
export function requestedKeys(request) {
  if (request.kind === 'enable') return request.keyType === 'csk' ? [true] : [true, false];
  return [request.keyType !== 'zsk'];
}

function jsonOf(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// the message of a failed karidns-zone / karicheck / karidns-signzone run: the first error of its JSON document, else its standard error (else its standard output:
// never for a run whose standard output may hold a key, secret: karidns-signzone keygen)
function toolMessage(name, r, secret = false) {
  if (r.spawnError) return `${name} could not be started: ${r.spawnError}`;
  if (r.timedOut) return `${name} timed out`;
  if (r.truncated) return `${name} wrote too much output`;
  const doc = secret ? null : jsonOf(r.stdout);
  const m = doc?.messages?.find((x) => x.severity === 'error');
  const text = m ? `${m.code}: ${m.text}` : (r.stderr.trim() || (secret ? '' : r.stdout.trim()) || `exit status ${r.code}${r.signal ? ` (${r.signal})` : ''}`);
  return `${name}: ${clip(text)}`;
}

// The DNSKEY RDATA and the key tag of keys ({ flags, content, ... }), from karidns-signzone key dnskey (the key text on descriptor 3): one entry per key, in their
// order, { algorithm, tag, flags, rdata } or { error }.  One run of the tool for all of them.
export async function describeKeys(ctx, dir, keys) {
  if (keys.length === 0) return [];
  for (const k of keys) checkKey(k);
  const r = await ctx.run(ctx.tools.signzone, dnskeyArgv(), { cwd: dir, timeoutMs: 120000, fd3: keyRecords(keys) });
  if (r.code !== 0) throw fail(toolMessage('karidns-signzone key dnskey', r));
  try {
    return parseKeyInfo(r.stdout, keys.length);
  } catch (e) {
    throw fail(e.message);
  }
}

// "<algorithm>+<key tag>" of every key of the rows that can be read.  Two keys of a zone may have the same pair (RFC 4034 appendix B) and are signed with, but a resolver then tries each
// for every signature: a new key is made without it, as dnssec-keygen does with the keys of its directory
export async function keyIdsOf(ctx, dir, rows) {
  const ok = rows.filter((r) => { try { checkKey(r); return true; } catch { return false; } });     // (a row the run refuses anyway: signRun names it)
  const out = new Set();
  for (const k of await describeKeys(ctx, dir, ok)) if (!k.error) out.add(`${k.algorithm}+${k.tag}`);
  return out;
}

// ctx: { config (parsed), db, run(file, argv, opts), log, tools, work, clock(), sleep(ms) }
// avoid: keyIdsOf() the keys the zone has.  karidns-signzone keygen does not see them (no key directory): a new key whose algorithm and key tag (RFC 4034 appendix B:
// 16 bits, not unique) are those of a key of the zone, or of a key made before it in this run, is made again by karidns-signzone itself (--avoid).
export async function generateKeys(ctx, dir, zone, request, avoid = new Set(), adt = false) {
  const out = [];
  const taken = new Set(avoid);
  for (const ksk of requestedKeys(request)) {
    const flags = (ksk ? 257 : 256) | (adt ? ADT : 0);
    let argv;
    try {
      argv = keygenArgv({ zone, algorithm: request.algorithm, bits: request.bits ?? undefined, ksk, adt, avoid: [...taken] });
    } catch (e) {
      throw fail(e.message);
    }
    const r = await ctx.run(ctx.tools.signzone, argv, { cwd: dir, timeoutMs: 600000 });
    if (r.code !== 0) throw fail(toolMessage(`karidns-signzone keygen (algorithm ${algorithmText(request.algorithm)})`, r, true));
    let key;
    try {
      key = parseNewKey(r.stdout, { algorithm: request.algorithm, flags });
    } catch (e) {
      throw fail(e.message);
    }
    const id = `${key.algorithm}+${key.tag}`;
    if (taken.has(id)) throw fail(`karidns-signzone keygen made a key with the key tag ${key.tag} of another key of the zone (algorithm ${key.algorithm})`);
    taken.add(id);
    out.push({ flags, content: key.content, tag: key.tag, algorithm: key.algorithm });
  }
  // the tags keygen gave must be the ones key dnskey computes from the key text that is stored (RFC 4034 appendix B: one implementation, two runs)
  const info = await describeKeys(ctx, dir, out);
  for (let i = 0; i < out.length; i++) {
    if (info[i].error || info[i].tag !== out[i].tag || info[i].algorithm !== out[i].algorithm) {
      throw fail(`the key tag of the new key (${info[i].error ? clip(info[i].error, 200) : info[i].tag}) is not the one karidns-signzone keygen gave (${out[i].tag})`);
    }
  }
  return out;
}

// INSERT new keys: retry with the same keys (the caller keeps them) until it works or the delays run out.  requestId: the request whose message gets the
// row ids (STORED_KEYS); done: instead, the message with which the same statement answers the request (a request of kind add is answered with its key:
// a crash between the INSERT and a separate answer would leave it pending, and its next run would add a second key).  -> { error: null, ids } or { error }
export async function insertKeysWithRetry(ctx, domainId, keys, delays = KEY_RETRY_DELAYS, requestId = null, done = null) {
  let lastError = null;
  for (let i = 0; i <= delays.length; i++) {
    try {
      // the INSERT writes change log rows (a trigger on cryptokeys); they are ours, not a reason to sign the zone again
      const w = await ctx.db.insertKeys(domainId, keys, requestId, done);
      if (w.already) {
        // nothing was inserted: the request was answered or names stored keys already.  That is the commit of an earlier try whose reply was lost
        // only when those rows hold exactly these keys; anything else (the keys deleted by hand, the request answered by somebody else) is no success.
        const rows = await ctx.db.getKeys(domainId);
        const mine = rows.filter((r) => keys.some((k) => k.content === r.content));
        if (mine.length === keys.length && (w.ids.length === 0 || mine.every((r) => w.ids.includes(Number(r.id))))) return { error: null, ids: mine.map((r) => Number(r.id)) };
        return { error: new Error('the request is not pending any more, or names stored keys that are not these: the keys were not stored') };
      }
      ctx.ownWrites?.add(w);
      return { error: null, ids: w.ids };
    } catch (e) {
      lastError = e;
      ctx.log.warn(`cannot store the keys of domain ${domainId} (try ${i + 1}): ${clip(e.message)}`);
    }
    if (i < delays.length) await ctx.sleep(delays[i] * 1000);
  }
  return { error: lastError };
}

// The row ids a note (STORED_KEYS) names, when they are exactly the keys of the zone (rows: getKeys), else null.
export function storedKeyIds(note, rows) {
  const at = note ? note.indexOf(STORED_KEYS) : -1;
  const m = at < 0 ? null : /^\d+(?:,\d+)*/.exec(note.slice(at + STORED_KEYS.length));
  if (!m) return null;
  const ids = [...new Set(m[0].split(',').map(Number))].sort((a, b) => a - b);
  const have = rows.map((r) => Number(r.id)).sort((a, b) => a - b);
  return ids.length === have.length && ids.every((v, i) => v === have[i]) ? ids : null;
}

export async function signZone(ctx, job) {
  const t0 = Date.now();
  let zone;
  let settings;
  try {
    zone = canonicalZone(job.zone);
    if (dsFileName(zone).length > NAME_MAX) {
      throw new Error(`zone name of ${zone.length} octets: the DS set file of the signature (dsset-<zone>.) of a zone longer than ${NAME_MAX - dsFileName('').length} octets exceeds the file name limit of ${NAME_MAX}, so karidns-signzone cannot sign it`);
    }
    settings = zoneSettings(ctx.config, zone);
  } catch (e) {
    return { status: 'failed', error: clip(e.message), request: job.request ? { state: 'failed', message: clip(e.message) } : null };
  }
  let locked = false;
  let dir = null;
  try {
    locked = await ctx.db.tryLock(job.domainId);
    if (!locked) return { status: 'locked' };
    dir = makeZoneDir(ctx.work, zone);
    return await runZone(ctx, job, zone, settings, dir, t0);
  } catch (e) {
    const durationMs = Date.now() - t0;
    if (e instanceof PipelineError && (e.kind === 'changed' || e.kind === 'busy')) return { status: e.kind };
    const message = clip(e instanceof PipelineError ? e.message : `unexpected error: ${e.message}`);
    return { status: 'failed', error: message, durationMs, request: job.request ? { state: 'failed', message } : null };
  } finally {
    if (dir) {
      wipeDir(dir);
      if (fs.existsSync(dir)) ctx.log.error(`cannot remove the work directory ${dir}`);
    }
    if (locked) {
      try { await ctx.db.unlock(job.domainId); } catch (e) { ctx.log.warn(`cannot release the lock of ${zone}: ${clip(e.message)}`); }
    }
  }
}

const epoch = (ctx) => (ctx.clock ? ctx.clock() : Math.floor(Date.now() / 1000));

async function runZone(ctx, job, zone, settings, dir, t0) {
  const { db } = ctx;
  const req = job.request ?? null;
  const meta = await db.getMeta(job.domainId);
  if (req?.kind === 'add') return addKey(ctx, job, zone, settings, dir, meta);
  if (!meta.signer && req?.kind !== 'enable') {
    await db.dropState(job.domainId);
    return { status: 'skipped', reason: 'the zone has no X-KARIDNS-SIGNER metadata' };
  }
  const rows = await db.getKeys(job.domainId);
  const warnings = [];
  // st.kept: the ids of the keys an earlier try of an enable request stored (STORED_KEYS), or of this run's new keys once they are stored
  const st = { meta, rows, generated: [], kept: null, warnings };
  if (req?.kind === 'enable' && !meta.signer) {
    if (rows.length > 0 && !meta.presigned) {
      st.kept = storedKeyIds(await db.storedKeysNote(job.domainId), rows);
      if (!st.kept) throw fail('the zone has cryptokeys rows but no PRESIGNED metadata: the server does not serve such a zone (online signing is not supported); remove the keys, or sign the zone with them first');
    }
    if (rows.length === 0) st.generated = await generateKeys(ctx, dir, zone, req, undefined, settings.adt);       // (no key to avoid; the new ones avoid each other)
  }
  try {
    return await signRun(ctx, job, zone, settings, dir, t0, st);
  } catch (e) {
    // the keys are in cryptokeys but the zone was not written: the message names them (the request is answered with it; the next enable request finds them)
    if (!st.kept || (e instanceof PipelineError && e.kind !== 'failed')) throw e;
    // (the note first: the message is clipped at its end)
    throw fail(keptMessage(`${STORED_KEYS}${st.kept.join(',')}`, e instanceof PipelineError ? e.message : `unexpected error: ${e.message}`));
  }
}

async function signRun(ctx, job, zone, settings, dir, t0, st) {
  const { meta, rows, generated, warnings } = st;
  const req = job.request ?? null;
  const cfgDb = ctx.config.settings;

  // the keys: the rows that are active or published, and the ones just generated (active and published).  karidns-signzone reads each (key dnskey): its DNSKEY RR and
  // key tag; a key it cannot read (another algorithm, a broken text, algorithm 18 without OpenSSL 3.5) fails the run with the row named
  const keys = [];
  for (const r of rows) {
    if (!r.active && !r.published) continue;
    try {
      checkKey(r);
    } catch (e) {
      throw fail(`cryptokeys row ${r.id}: ${e.message}`);
    }
    keys.push({ id: r.id, flags: r.flags, content: r.content, active: r.active, published: r.published });
  }
  for (const g of generated) keys.push({ id: null, flags: g.flags, content: g.content, active: true, published: true });
  const info = await describeKeys(ctx, dir, keys);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (info[i].error) throw fail(`${k.id === null ? 'the new key' : `cryptokeys row ${k.id}`}: ${clip(info[i].error, 300)}`);
    Object.assign(k, { algorithm: info[i].algorithm, tag: info[i].tag, dnskey: `${zone}. IN DNSKEY ${info[i].rdata}\n` });
  }
  // (keys are told apart by their DNSKEY RDATA: two keys may have the same key tag, RFC 4034 appendix B)
  if (new Set(info.map((k) => k.rdata)).size !== keys.length) throw fail('two rows of cryptokeys have the same key');
  signingMode(keys.filter((k) => k.active));                    // (refuses a zone without an active KSK before anything runs)

  // NSEC or NSEC3: a zone that is signed already keeps its chain (the NSEC3PARAM metadata); a first signing follows the request
  let nsec3;
  if (meta.signer || meta.presigned) {
    nsec3 = null;
    if (meta.nsec3param) {
      const p = parseNsec3param(meta.nsec3param);
      if (!p) throw fail(`the NSEC3PARAM metadata "${clip(meta.nsec3param, 80)}" is not a form karidns-signer reproduces (hash algorithm 1)`);
      nsec3 = { ...p, optOut: settings['nsec3-opt-out'] };
    }
  } else {
    nsec3 = req.nsec === 'nsec' ? null : { salt: '-', iterations: 0, optOut: settings['nsec3-opt-out'] };
  }

  const timeoutMs = cfgDb.timeout * 1000;
  const exp = path.join(dir, 'export.zone');
  const inp = path.join(dir, 'in.zone');
  const out = path.join(dir, 'out.zone');

  let r = await ctx.run(ctx.tools.zone, exportArgv(cfgDb, zone, exp), { cwd: dir, timeoutMs });
  if (r.code !== 0) throw fail(toolMessage('karidns-zone export', r));
  const was = await prepareInput(exp, inp, keys.map((k) => k.dnskey));
  const { signers, notices } = signingKeys(keys, was);
  // the DNSKEY RRset of this run, and since when the servers have it (needed when the key-signing keys sign everything and shall stop: the plan is "csk" though the keys could split the work)
  const served = ctx.served ?? new Served();
  const dnskeys = keys.map((k) => k.dnskey).sort().join('');
  if (cfgDb.database === 'pg' && served.zones.has(job.domainId)) {
    try { await served.ask(ctx.db, () => epoch(ctx)); } catch (e) { ctx.log.warn(`${zone}: the state of the servers cannot be read: ${clip(e.message, 300)}`); }
  }
  const { mode, anew } = signingPlan(signers, was, epoch(ctx), served.cached(job.domainId, dnskeys));
  const waiting = mode === 'csk' && signingMode(signers) === 'split';
  const behind = waiting ? served.waitsFor(job.domainId, dnskeys) : null;
  if (behind?.length > 0) {
    notices.push(`a key rollover waits: the key-signing keys sign every RRset until every server has the DNSKEY RRset, and karidns_server_status has no reload of it by ${clip(behind.join(', '), 200)} (delete the row of a server that is gone)`);
  }
  warnings.push(...notices);

  const signArgv = signzoneArgv({
    zone, dir, inFile: inp, outFile: out, validity: settings.validity, refresh: settings.refresh, jitter: settings.jitter,
    verify: settings.verify, mode, nsec3, zonemd: settings.zonemd, anew,
  });
  // the keys go on descriptor 3 (no key file, no key in an argv word), those that are published only too, as not active: of a key it knows from the DNSKEY RRset alone the tool keeps
  // every signature, also one that has expired or does not verify any more, and a resolver may take only one failing signature for an answer (BIND: max-validation-failures-per-fetch)
  r = await ctx.run(ctx.tools.signzone, signArgv, { cwd: dir, timeoutMs, fd3: keyRecords(keys.map((k) => ({ ...k, active: signers.includes(k) }))) });
  if (r.code !== 0) throw fail(toolMessage('karidns-signzone sign', r));
  // what a run that succeeded has to say (a line of a key that BIND would refuse, a small RSA key, ...): into the log, and into last_warning like the notices above -
  // but not the advice of RFC 9276 on the NSEC3 settings, which are the administrator's choice and would mark the zone for good
  const said = r.stderr.split('\n').map((line) => clip(line, 300)).filter(Boolean);
  notices.push(...said.filter((line) => !line.includes('RFC 9276')));
  warnings.push(...said);

  r = await ctx.run(ctx.tools.karicheck, checkArgv(zone, out), { cwd: dir, timeoutMs });
  if (r.code !== 0) throw fail(toolMessage('karicheck', r));

  // The new keys go into cryptokeys now, before their DNSKEYs can be served (review W1-L1): if the INSERT cannot be made, nothing is written and the request fails
  // as a whole; once it is made, the request's message names the rows.  (import --signer compares the records with the signed file, not cryptokeys: the INSERT
  // is not a change of the zone for it.)
  if (generated.length) {
    const { error, ids } = await insertKeysWithRetry(ctx, job.domainId, generated, ctx.keyRetryDelays, req.id);
    if (error) throw fail(`the new keys could not be stored (${clip(error.message, 200)}): nothing was written, the zone is not signed; file the request again`);
    st.kept = ids;
  }

  r = await ctx.run(ctx.tools.zone, importArgv(cfgDb, zone, out), { cwd: dir, timeoutMs });
  if (r.code === 3) throw new PipelineError('changed', 'the zone changed while it was signed');
  if (r.code === 4) throw new PipelineError('busy', 'the database is busy');
  // PostgreSQL gives up one of two transactions that touch the same rows (REPEATABLE READ: the pruning of karidns_reload_requests by two importers at once;
  // a deadlock): nothing was written, and the next try works.  Not an error of the zone.
  if (r.code !== 0 && TRANSIENT_DB_ERROR.test(`${r.stdout}\n${r.stderr}`)) throw new PipelineError('busy', 'the database rolled the write back (concurrent update)');
  if (r.code !== 0) throw fail(toolMessage('karidns-zone import', r));
  const sg = jsonOf(r.stdout)?.signer;
  if (!sg || sg.committed !== true || !Number.isInteger(sg.serial)) throw fail('karidns-zone import --signer gave no usable result');
  const minExpire = Number.isFinite(sg.earliest_expire_epoch) ? sg.earliest_expire_epoch : null;
  const writeId = sg.write_id ?? null;
  // 0.7: the zone generation the write left (read in its transaction); the daemon stores it as signed_generation.  Without it the state would say "waiting"
  // for ever (the loader would hold the zone): a karidns-zone of another release, or a database without karidns_zone_state, is an error
  const generation = sg.generation;
  if (!Number.isSafeInteger(generation) || generation < 0) {
    ctx.ownWrites?.add(writeId);                         // (the write was committed: its rows are ours all the same)
    throw fail('karidns-zone import --signer gave no zone generation (a karidns-zone of another release, or a database without karidns_zone_state): the state of the zone is not recorded');
  }
  // from here on the zone is signed: whatever goes wrong now is a warning, the run has succeeded
  ctx.ownWrites?.add(writeId);
  if (waiting) served.signed(job.domainId, zone, dnskeys, was.ttl);
  else served.forget(job.domainId);

  // (the state first, or with the request: the server compares it with the zone, and would hold the new version as not signed yet)
  if (cfgDb.database === 'sqlite3') {
    try {
      await ctx.db.recordSigned(job.domainId, sg.serial, generation);
    } catch (e) {
      warnings.push(`the signature of ${zone} was not recorded before the reload, so the server may keep the old version: ${clip(e.message, 300)}`);
    }
  }
  const reload = await reloadZone(ctx, { domainId: job.domainId, zone, serial: sg.serial, generation }, dir);
  if (reload.warning) warnings.push(reload.warning);

  let message = 'signing enabled with the zone\'s keys';
  if (generated.length) message = `signing enabled: ${generated.map((g) => `key ${g.tag} (algorithm ${g.algorithm}, flags ${g.flags})`).join(', ')}`;
  else if (st.kept) message = `signing enabled with the keys an earlier try stored (cryptokeys ${st.kept.join(',')})`;
  else if (meta.signer) message = 'the zone was signed already';
  return { status: 'signed', serial: sg.serial, minExpire, writeId, generation, durationMs: Date.now() - t0, request: req ? { state: 'done', message } : null, warnings, reload, notice: notices.length > 0 ? clip(notices.join('; ')) : null };
}

// Ask the server to read the zone again.  SQLite3: through karictl and the restricted key of the signer.  PostgreSQL: a row in karidns_reload_requests for every server, written with the state of the
// signer (db_pg.js recordSigned()).  -> what came of it, never an exception: the zone is signed whatever the server says.
//   {}                 the server has read it (PostgreSQL: the request is written)
//   { again: true }    the zone changed after the signature: the server refused that version or keeps the one it has; the next run, which the change makes due, signs it and asks again
//   { warning }        the server serves the old version still, or did not say: the daemon asks again
export async function reloadZone(ctx, { domainId, zone, serial, generation }, cwd) {
  const s = ctx.config.settings;
  let warning;
  try {
    if (s.database === 'pg') {
      const request = await ctx.db.recordSigned(domainId, serial, generation, zone);
      ctx.served?.requested(domainId, request);
      return {};
    }
    const rr = await ctx.run(ctx.tools.karictl, reloadArgv(s, zone), { cwd, timeoutMs: 60000 });
    const said = `${rr.stderr ?? ''}\n${rr.stdout ?? ''}`;
    const held = /: held for the signer:/.test(said);
    if (rr.code === 0 && !held) {
      ctx.served?.confirmed(domainId, epoch(ctx));
      return {};
    }
    // the server gives up the answer, not the reload: the loader has the request already (a slow or busy disk is enough)
    if (/^ERROR timeout:/m.test(said))
      warning = `karictl reload ${zone}: the server did not answer within its db-reload-timeout; it goes on with the reload and serves the old version until that is done (it can still fail: see 'karictl dbstatus')`;
    else warning = `karictl reload ${zone} failed (the server serves the old version until it is reloaded): ${clip(rr.spawnError ?? (rr.stderr || rr.stdout || `exit status ${rr.code}`), 300)}`;
  } catch (e) {
    warning = `the reload request for ${zone} failed (the server serves the old version until it is reloaded): ${clip(e.message, 300)}`;
  }
  try {
    if (await ctx.db.zoneGeneration(domainId) !== generation) return { again: true };
  } catch { /* not known: the warning stands */ }
  return { warning };
}

// kind add: one more key for a zone the signer signs.  The next run of the zone picks it up (the daemon makes the zone due).
async function addKey(ctx, job, zone, settings, dir, meta) {
  const req = job.request;
  if (!meta.signer) throw fail('the zone is not signed by karidns-signer (no X-KARIDNS-SIGNER metadata): request kind enable first');
  const generated = await generateKeys(ctx, dir, zone, req, await keyIdsOf(ctx, dir, await ctx.db.getKeys(job.domainId)), settings.adt);
  const message = `key ${generated[0].tag} (algorithm ${generated[0].algorithm}, flags ${generated[0].flags}) added`;
  const { error: err } = await insertKeysWithRetry(ctx, job.domainId, generated, ctx.keyRetryDelays, req.id, message);
  if (err) throw fail(`the new key could not be stored: ${clip(err.message, 200)}`);
  return { status: 'key-added', request: { state: 'done', message } };
}

export const defaultSleep = (ms) => sleepMs(ms);

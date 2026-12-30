// One zone through the pipeline with fake tools: what is run, in which order, with which argv, what goes on descriptor 3, which files exist at that moment, what is
// written to the database, and that nothing is left in the work directory on any path.  The real tools are tests/run_signer_test.sh.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseConfig } from '../lib/config.js';
import { tools } from '../lib/argv.js';
import { OwnWrites } from '../lib/scheduler.js';
import { Served } from '../lib/served.js';
import { signZone, prepareInput, signingMode, signingKeys, signingPlan, requestedKeys, generateKeys, insertKeysWithRetry, storedKeyIds, PipelineError, KEY_RETRY_DELAYS, defaultSleep, keyIdsOf, describeKeys, NAME_MAX } from '../lib/pipeline.js';

const FX = JSON.parse(fs.readFileSync(new URL('./fixtures/keys.json', import.meta.url), 'utf8'));
// "257 3 13 base64" of a .key file (the base64 in groups of 56 characters)
const keyRR = (text) => { const w = text.split('\n').find((l) => / DNSKEY /.test(l) && !l.startsWith(';')).trim().split(/\s+/).slice(3); return [w[0], w[1], w[2], w.slice(3).join('')]; };
// RFC 4034 appendix B, for the fake karidns-signzone (the real one: keys.test.js against the fixtures)
const tagOf = (flags, alg, b64) => {
  const rd = Buffer.concat([Buffer.from([flags >> 8, flags & 0xff, 3, alg]), Buffer.from(b64, 'base64')]);
  let ac = 0;
  for (let i = 0; i < rd.length; i++) ac += (i & 1) ? rd[i] : rd[i] << 8;
  return (ac + ((ac >>> 16) & 0xffff)) & 0xffff;
};
// the keys the fake knows: the dnssec-keygen fixtures (their key text without the timing lines, as keygen --json gives it) and made-up ML-DSA-44 keys (algorithm 18)
const strip = (t) => t.split('\n').filter((l) => !/^(Created|Publish|Activate):/.test(l)).join('\n').replace('Private-key-format: v1.3', 'Private-key-format: v1.2');
const KNOWN = [
  ...FX.bind.map((k) => ({ alg: k.algorithm, content: strip(k.private), pub: keyRR(k.key)[3] })),
  ...[1, 2].map((i) => ({ alg: 18, content: `Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: ${Buffer.alloc(32, i).toString('base64')}\n`, pub: Buffer.alloc(1312, i).toString('base64') })),
];
const POOL = (alg) => KNOWN.filter((k) => k.alg === alg);
const KSK = POOL(13)[0];                     // any private key will do; flags are the row's
const ZSK = POOL(13)[1];
const SECRETS = KNOWN.map((k) => /PrivateKey: (\S+)/.exec(k.content)?.[1]).filter(Boolean);
const tagFor = (k, flags) => tagOf(flags, k.alg, k.pub);

const SQLITE_CONF = 'database = sqlite3\nsqlite-file = /db/p.sqlite3\nkarictl-config = /etc/k.conf\nvalidity = 14d\nrefresh = 3d\njitter = 1d';
const PG_CONF = 'database = pg\nconninfo-file = /etc/c.conninfo\nschema = karidns\n';

const EXIT0 = { export: 0, sign: 0, karicheck: 0, import: 0, karictl: 0, keygen: 0, dnskey: 0 };
const NS3 = '1 0 0 -';
const EXPORT_UNSIGNED = '$ORIGIN example.test.\n$TTL 300\n@ NS ns1\n@ SOA ns1 hostmaster 1 7200 3600 1209600 300\nns1 A 192.0.2.1\n';
const EXPORT_SIGNED = `${EXPORT_UNSIGNED}@ DNSKEY 256 3 13 OLDKEYOLDKEYOLDKEY\n@ 0 DNSKEY 257 3 13 OLDKEY2\nsub DNSKEY 257 3 13 BELOWAPEX\n@ RRSIG DNSKEY 13 2 300 20300101000000 20200101000000 1 example.test. AAAA\n`;

const importJson = (o = {}) => JSON.stringify({ 'karidns-zone': 1, signer: { zone: 'example.test', changed: false, committed: true, serial: 2, old_serial: 1, earliest_expire_epoch: 1795141752, write_id: { xid: null, seq_first: 11, seq_last: 42 }, generation: 57, ...o } });

// the records of a key descriptor (keys.js keyRecords), read back as karidns-signzone reads them
const readRecords = (text) => {
  const out = [];
  const b = Buffer.from(text ?? '');
  let i = 0;
  while (i < b.length) {
    const eol = b.indexOf(10, i);
    const [flags, active, published, len] = b.subarray(i, eol).toString().split(' ').map(Number);
    out.push({ flags, active: active === 1, published: published === 1, content: b.subarray(eol + 1, eol + 1 + len).toString() });
    i = eol + 1 + len + 1;
  }
  return out;
};

function setup(conf = SQLITE_CONF, over = {}) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-pl-'));
  const config = parseConfig(conf);
  const calls = [];
  const logs = [];
  const state = {
    meta: { signer: true, presigned: true, nsec3param: NS3 },
    keys: [],
    locked: true,
    inserted: [],
    insertFails: 0,
    dropped: 0,
    unlocked: 0,
    exportText: EXPORT_SIGNED,
    exit: { ...EXIT0 },
    importOut: importJson(),
    stderr: {},
    seen: [],
    given: new Set(),
    ...over,
  };
  const t = tools(config.settings);
  const db = {
    async tryLock() { return state.locked; },
    async unlock() { state.unlocked++; if (state.unlockFails) throw new Error('lock gone'); },
    async getMeta() { if (state.metaFails) throw new Error('database went away'); return state.meta; },
    async getKeys() { return state.keys; },
    async dropState() { state.dropped++; },
    async insertKeys(id, keys, requestId, done) {
      if (state.insertFails > 0) { state.insertFails--; throw new Error('connection reset'); }
      state.inserted.push(...keys);
      state.insertedAfter = calls.map((c) => c.name);                   // what had run when the keys were stored
      state.insertedFor = requestId;
      state.insertedDone = done;
      return { xid: 'X1', seq_first: null, seq_last: null, ids: keys.map((_, i) => 40 + i) };
    },
    async storedKeysNote() { return state.note ?? null; },
    async zoneGeneration() { if (state.generationFails) throw new Error('database is locked'); return state.generation ?? 57; },
    async recordSigned(id, serial, generation) {
      if (state.recordFails) throw new Error('database is locked');
      state.recorded = [id, serial, generation, calls.map((c) => c.name).at(-1)];
      return 5;                                                         // (PostgreSQL: the generation of the reload request)
    },
  };
  const run = async (file, argv, opts) => {
    let name = Object.entries(t).find(([, v]) => v === file)?.[0];
    if (name === 'signzone') name = argv[0] === 'key' ? 'dnskey' : argv[0];          // keygen, key dnskey, sign
    calls.push({ name, argv, opts, fd3: opts.fd3, files: fs.existsSync(opts.cwd) ? fs.readdirSync(opts.cwd).sort() : [] });
    const res = (code, stdout = '', stderr = '') => ({ code, signal: null, stdout, stderr, truncated: false, timedOut: false, spawnError: null });
    if (state.spawnError === name) return { ...res(null), spawnError: 'spawn ENOENT' };
    const code = state.exit[name] ?? 0;
    switch (name) {
      case 'keygen': {
        if (code) return res(code, '', 'karidns-signzone: fatal: bad algorithm');
        const alg = Number(argv[argv.indexOf('-a') + 1]);
        if (alg === 18 && state.noMldsa) return res(1, '', 'karidns-signzone: fatal: this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)');
        const flags = (argv.includes('KSK') ? 257 : 256) | (argv.includes('ADT') ? 2 : 0);
        const avoid = argv.includes('--avoid') ? argv[argv.indexOf('--avoid') + 1].split(',') : [];
        const k = POOL(alg).find((x) => !avoid.includes(`${alg}+${tagFor(x, flags)}`) && !state.given.has(x.content));
        if (!k) return res(1, '', 'karidns-signzone: fatal: no key with a key tag that does not collide with another key, is not on the --avoid list and is inside -M after 64 tries');
        state.given.add(k.content);                                    // (a real keygen makes a new key every time)
        const tag = state.badTag ? 1 : tagFor(k, flags);
        return res(0, `${JSON.stringify({ algorithm: alg, tag, flags, dnskey: 'AQID', content: k.content })}\n`);
      }
      case 'dnskey': {
        if (code) return res(code, '', 'karidns-signzone: fatal: the key descriptor has a bad header line');
        const lines = readRecords(opts.fd3).map((r) => {
          const k = KNOWN.find((x) => x.content === r.content);
          if (/Algorithm: 18\b/.test(r.content) && state.noMldsa) return JSON.stringify({ error: 'this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)' });
          if (k) return JSON.stringify({ algorithm: k.alg, tag: tagFor(k, r.flags), flags: r.flags, warnings: 0, dnskey: `${r.flags} 3 ${k.alg} ${k.pub}` });
          if (/Algorithm: 5\b/.test(r.content)) return JSON.stringify({ error: 'algorithm 5 (RSA/SHA-1) is refused: MUST NOT sign with it (RFC 9904 / RFC 9905)' });
          return JSON.stringify({ error: '"PrivateKey:" is not base64' });
        });
        return res(0, state.dnskeyOut ?? lines.map((l) => `${l}\n`).join(''));
      }
      case 'zone':
        if (argv[0] === 'export') {
          if (state.exit.export) return res(state.exit.export, '', 'export failed: cryptokeys');
          fs.writeFileSync(argv[argv.length - 1], state.exportText);
          return res(0);
        }
        state.seen.push(['import', argv, fs.readFileSync(argv[argv.length - 1], 'utf8')]);
        return state.exit.import ? res(state.exit.import, state.importErr ?? '', 'import failed') : res(0, state.importOut);
      case 'sign': {
        if (code) return res(code, '', state.stderr.sign ?? 'karidns-signzone: fatal: boom');
        state.seen.push(['sign', argv, fs.readFileSync(argv[argv.length - 1], 'utf8'), readRecords(opts.fd3)]);
        fs.writeFileSync(argv[argv.indexOf('-f') + 1], '; signed zone\n');
        return res(0, '', state.stderr.signed ?? '');
      }
      case 'karicheck':
        return code ? res(code, 'zone.dnssec.thing: error', '') : res(0, 'ok\n');
      case 'karictl':
        return code ? res(code, '', state.karictlErr ?? 'ERROR command not allowed') : res(0, state.karictlOut ?? 'OK zone example.test\n');
      default:
        throw new Error(`unexpected tool ${file}`);
    }
  };
  const ctx = {
    config, db, run, work, tools: t,
    log: { info: (m) => logs.push(`info ${m}`), warn: (m) => logs.push(`warn ${m}`), error: (m) => logs.push(`error ${m}`) },
    ownWrites: new OwnWrites(),
    sleep: async (ms) => { state.slept = [...(state.slept ?? []), ms]; },
    keyRetryDelays: [1, 2, 4],
  };
  return { ctx, state, calls, logs, work, done: () => fs.rmSync(work, { recursive: true, force: true }) };
}

const JOB = { domainId: 7, zone: 'example.test', request: null };
const ENABLE = { id: 5, kind: 'enable', algorithm: 13, bits: null, keyType: 'csk', nsec: null };
const row = (k, flags, active = true, published = true) => ({ id: 1, flags, active, published, content: k.content });
const names = (calls) => calls.map((c) => c.name);
const empty = (work) => assert.deepEqual(fs.readdirSync(work), [], 'the work directory is empty');
const noSecrets = (...texts) => { for (const t of texts) for (const x of SECRETS) assert.ok(!String(t).includes(x), 'key material in a message'); };
const noKeyInArgv = (calls) => { for (const c of calls) noSecrets(...c.argv); };
const dnskeyLine = (k, flags) => `example.test. IN DNSKEY ${flags} 3 ${k.alg} ${k.pub}\n`;

test('a zone that is signed already: key dnskey, export, sign, check, import; the keys go on descriptor 3, never to a file or an argv', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257), row(ZSK, 256)] });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.equal(out.serial, 2);
    assert.equal(out.minExpire, 1795141752);
    assert.deepEqual(out.writeId, { xid: null, seq_first: 11, seq_last: 42 });
    assert.equal(out.generation, 57);                            // 0.7: the zone generation the import left (signed_generation)
    assert.equal(out.request, null);
    assert.deepEqual(names(s.calls), ['dnskey', 'zone', 'sign', 'karicheck', 'zone', 'karictl']);
    const [dk, exp, sign, check, imp, reload] = s.calls;
    assert.deepEqual(dk.argv, ['key', 'dnskey', '--keys-fd', '3']);
    assert.deepEqual(readRecords(dk.fd3).map((r) => [r.flags, r.active, r.content]), [[257, true, KSK.content], [256, true, ZSK.content]]);
    assert.deepEqual(exp.argv.slice(0, 5), ['export', '--signer', '--no-config', '--sqlite3', '/db/p.sqlite3']);
    assert.equal(exp.opts.timeoutMs, 1800000);
    // no key file: the work directory has the zone text only; the active keys are on descriptor 3
    assert.deepEqual(sign.files, ['export.zone', 'in.zone']);
    assert.deepEqual(readRecords(sign.fd3).map((r) => r.content), [KSK.content, ZSK.content]);
    assert.deepEqual(sign.argv.slice(-3), ['--keys-fd', '3', sign.argv[sign.argv.length - 1]]);
    assert.ok(sign.argv.includes('-x') && sign.argv.includes('-3') && !sign.argv.includes('-P') && !sign.argv.includes('--zonemd'));
    assert.equal(sign.argv[sign.argv.indexOf('-i') + 1], String(3 * 86400 + 86400));
    assert.equal(sign.argv[sign.argv.indexOf('-e') + 1], 'now+1209600');
    assert.deepEqual(check.argv, ['zone', 'example.test', check.argv[2]]);
    assert.ok(check.argv[2].endsWith('out.zone'));
    assert.deepEqual(imp.argv.slice(0, 3), ['import', '--signer', '--json']);
    assert.ok(!imp.argv.includes('--reload'));
    assert.deepEqual(reload.argv, ['-c', '/etc/k.conf', 'reload', 'example.test']);
    // the input of karidns-signzone sign: the export without its apex DNSKEYs, then the DNSKEY of every key (as karidns-signzone key dnskey gave it)
    const inText = s.state.seen.find((x) => x[0] === 'sign')[2];
    assert.ok(inText.includes('sub DNSKEY 257 3 13 BELOWAPEX'), 'a DNSKEY below the apex stays');
    assert.ok(!inText.includes('OLDKEY'));
    assert.ok(inText.includes('@ RRSIG DNSKEY'));
    assert.equal(inText.split('\n').filter((l) => /^example\.test\. IN DNSKEY /.test(l)).length, 2);
    assert.ok(inText.includes(dnskeyLine(KSK, 257)) && inText.includes(dnskeyLine(ZSK, 256)));
    // our own writes are known
    assert.ok(s.ctx.ownWrites.isOwn({ seq: 20, xid: null }));
    assert.equal(s.state.unlocked, 1);
    empty(s.work);
    noSecrets(...s.logs, JSON.stringify(out));
    noKeyInArgv(s.calls);
  } finally { s.done(); }
});

test('what karidns-signzone says in a run that succeeds goes into warnings (the log) and the notice (last_warning)', async () => {
  const said = 'karidns-signzone: warning: zone example.test.: the key with algorithm 13 and key tag 44544: line 7 ("Successor:"): private key is invalid';
  const advice = 'karidns-signzone: warning: opt-out: RFC 9276 recommends it only for very large, sparsely signed zones';
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257), row(ZSK, 256)], stderr: { signed: `${said}\n\n${advice}\nkaridns-signzone: warning: second\u0007 line\n` } });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed');
    assert.deepEqual(out.warnings, [said, advice, 'karidns-signzone: warning: second? line']);
    assert.equal(out.notice, `${said}; karidns-signzone: warning: second? line`);
  } finally { s.done(); }
});

test('SQLite3: the state says that the zone is signed before the server is asked to read it', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.deepEqual(out.warnings, []);
    assert.deepEqual(s.state.recorded, [7, 2, 57, 'zone'], 'after the import, before karictl');
  } finally { s.done(); }
  const f = setup(SQLITE_CONF, { keys: [row(KSK, 257)], recordFails: true });
  try {
    const out = await signZone(f.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.match(out.warnings[0], /signature of example\.test was not recorded before the reload.*database is locked/);
    assert.equal(names(f.calls).at(-1), 'karictl');
  } finally { f.done(); }
});

test('PostgreSQL: the state and the reload request in one write after the import, no karictl; one that fails is asked for again', async () => {
  const s = setup(PG_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.deepEqual(names(s.calls), ['dnskey', 'zone', 'sign', 'karicheck', 'zone']);
    const imp = s.calls[4].argv;
    assert.ok(!imp.includes('--reload') && imp.includes('--conninfo-file') && imp.includes('--schema'));
    assert.deepEqual(s.state.recorded, [7, 2, 57, 'zone']);
    assert.deepEqual([out.reload, out.warnings], [{}, []]);
    s.state.recordFails = true;
    const f = await signZone(s.ctx, JOB);
    assert.equal(f.status, 'signed', f.error);
    assert.match(f.reload.warning, /the reload request for example\.test failed .*database is locked/);
    assert.ok(s.calls[2].argv.includes('-z'), 'one key with the KSK flag: a CSK');
    empty(s.work);
  } finally { s.done(); }
});

test('keys: published only -> its DNSKEY in the zone, passed to sign as not active; neither active nor published -> ignored (even broken)', async () => {
  const s = setup(SQLITE_CONF, {
    keys: [row(KSK, 257), row(ZSK, 256, false, true), { id: 3, flags: 256, active: false, published: false, content: 'rubbish that must not be parsed' }],
  });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    const sign = s.calls.find((c) => c.name === 'sign');
    // only the active key signs; the tool has to know the other one, or it keeps its signatures also when they fail
    assert.deepEqual(readRecords(sign.fd3).map((r) => [r.flags, r.active, r.published, r.content]), [[257, true, true, KSK.content], [256, false, true, ZSK.content]]);
    assert.ok(sign.argv.includes('-z'));
    // key dnskey reads the published key too (its DNSKEY), not the one that is neither
    assert.deepEqual(readRecords(s.calls[0].fd3).map((r) => [r.flags, r.active, r.published]), [[257, true, true], [256, false, true]]);
    const inText = s.state.seen.find((x) => x[0] === 'sign')[2];
    assert.ok(inText.includes(dnskeyLine(ZSK, 256)), 'the published key is in the zone');
    empty(s.work);
  } finally { s.done(); }
});

test('first signing (request enable, no keys, a CSK): keys generated, signed, checked, stored, and only then imported; NSEC3 with no salt and 0 iterations', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    // keygen; key dnskey of the new key (its tag checked); key dnskey of the zone's keys; export; sign; check; import; one reload: the INSERT was before the import
    assert.deepEqual(names(s.calls), ['keygen', 'dnskey', 'dnskey', 'zone', 'sign', 'karicheck', 'zone', 'karictl']);
    assert.deepEqual(s.calls[0].argv, ['keygen', '-a', '13', '-f', 'KSK', '--json', 'example.test']);
    assert.equal(s.calls[0].fd3, undefined);
    const sign = s.calls[4].argv;
    assert.deepEqual(sign.slice(sign.indexOf('-3'), sign.indexOf('-3') + 4), ['-3', '-', '-H', '0']);
    assert.ok(sign.includes('-z'));
    // review W1-L1 (0.7): the key is in cryptokeys before the import makes its DNSKEY servable (it used to be stored after the import: a crash in between lost it),
    // the request named in the same write; what is stored is the sanitized private key
    assert.deepEqual(s.state.insertedAfter, ['keygen', 'dnskey', 'dnskey', 'zone', 'sign', 'karicheck']);
    assert.equal(s.state.insertedFor, 5);
    assert.equal(s.state.inserted.length, 1);
    assert.equal(s.state.inserted[0].flags, 257);
    assert.match(s.state.inserted[0].content, /^Private-key-format: v1\.2\nAlgorithm: 13 \(ECDSAP256SHA256\)\nPrivateKey: \S+\n$/);
    assert.ok(!/Created|Publish|Activate/.test(s.state.inserted[0].content));
    assert.equal(out.request.state, 'done');
    assert.equal(out.request.message, `signing enabled: key ${tagFor(KSK, 257)} (algorithm 13, flags 257)`);
    assert.ok(s.ctx.ownWrites.isOwn({ seq: 5, xid: 'X1' }), 'the change log rows of the key INSERT are ours');
    const inText = s.state.seen.find((x) => x[0] === 'sign')[2];
    assert.equal(inText.split('\n').filter((l) => / IN DNSKEY 257 3 13 /.test(l)).length, 1);
    assert.deepEqual(s.state.seen.find((x) => x[0] === 'sign')[3].map((r) => r.content), [s.state.inserted[0].content], 'the new key signs');
    empty(s.work);
    noSecrets(...s.logs, JSON.stringify(out));
    noKeyInArgv(s.calls);
  } finally { s.done(); }
});

test('first signing with a KSK and a ZSK, and NSEC when asked for', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { ...ENABLE, keyType: 'ksk', nsec: 'nsec', algorithm: 8, bits: 2048 } });
    assert.equal(out.status, 'signed', out.error);
    assert.deepEqual(names(s.calls).slice(0, 2), ['keygen', 'keygen']);
    assert.deepEqual(s.calls[0].argv, ['keygen', '-a', '8', '-b', '2048', '-f', 'KSK', '--json', 'example.test']);
    // the ZSK avoids the key tag of the KSK made before it
    assert.deepEqual(s.calls[1].argv, ['keygen', '-a', '8', '-b', '2048', '--json', '--avoid', `8+${tagFor(POOL(8)[0], 257)}`, 'example.test']);
    const sign = s.calls.find((c) => c.name === 'sign').argv;
    assert.ok(sign.includes('-x') && !sign.includes('-3'));
    assert.deepEqual(s.state.inserted.map((k) => k.flags), [257, 256]);
    empty(s.work);
  } finally { s.done(); }
});

test('first signing with an opt-out setting', async () => {
  const s = setup(`${SQLITE_CONF}\nnsec3-opt-out = yes`, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.ok(s.calls.find((c) => c.name === 'sign').argv.includes('-A'));
  } finally { s.done(); }
});

test('first signing with adt = yes: the new keys have the flag, a KSK stays one', async () => {
  const s = setup(`${SQLITE_CONF}\nadt = yes`, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    await signZone(s.ctx, { ...JOB, request: { ...ENABLE, keyType: 'ksk_zsk' } });
    assert.deepEqual(s.state.inserted.map((k) => k.flags), [259, 258]);
    assert.ok(s.calls.find((c) => c.name === 'sign').argv.includes('-x'));
  } finally { s.done(); }
});

test('request enable for a zone with keys but not signed: refused, nothing is run', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'failed');
    assert.match(out.error, /cryptokeys rows but no PRESIGNED metadata/);
    assert.equal(out.request.state, 'failed');
    assert.deepEqual(s.calls, []);
    empty(s.work);
  } finally { s.done(); }
});

test('request enable for a presigned zone that has keys: they are used, none are made', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: true, nsec3param: null }, keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    assert.ok(!names(s.calls).includes('keygen'));
    assert.equal(out.request.message, "signing enabled with the zone's keys");
    assert.ok(!s.calls.find((c) => c.name === 'sign').argv.includes('-3'), 'NSEC: the zone has no NSEC3PARAM');
    assert.deepEqual(s.state.inserted, []);
  } finally { s.done(); }
});

test('request enable for a zone the signer signs already is answered done', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    assert.deepEqual(out.request, { state: 'done', message: 'the zone was signed already' });
  } finally { s.done(); }
});

test('a zone that is not the signer\'s (and no request): skipped, its state row dropped', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null } });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'skipped');
    assert.equal(s.state.dropped, 1);
    assert.deepEqual(s.calls, []);
    empty(s.work);
  } finally { s.done(); }
});

test('another instance holds the zone: nothing happens, no directory is made', async () => {
  const s = setup(SQLITE_CONF, { locked: false, keys: [row(KSK, 257)] });
  try {
    assert.deepEqual(await signZone(s.ctx, JOB), { status: 'locked' });
    assert.equal(s.state.unlocked, 0);
    assert.deepEqual(s.calls, []);
  } finally { s.done(); }
});

test('a zone name that is not plain: refused before any directory or process', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, zone: '../../etc' });
    assert.equal(out.status, 'failed');
    assert.match(out.error, /zone name/);
    assert.deepEqual(s.calls, []);
    const out2 = await signZone(s.ctx, { ...JOB, zone: 'a b.test', request: ENABLE });
    assert.equal(out2.request.state, 'failed');
    empty(s.work);
  } finally { s.done(); }
});

test('a broken key: failed with the row named, nothing exported, nothing written, directory empty, no key material in the message', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257), { id: 2, flags: 256, active: true, published: true, content: `Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: ${'SECRETSECRET'}!\n` }] });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'failed');
    assert.equal(out.error, 'cryptokeys row 2: "PrivateKey:" is not base64');
    assert.ok(!out.error.includes('SECRETSECRET'));
    assert.deepEqual(names(s.calls), ['dnskey']);
    assert.equal(s.state.unlocked, 1);
    empty(s.work);
  } finally { s.done(); }
});

test('two keys with the same algorithm and key tag are signed with (RFC 4034 appendix B: the key tag does not name a key)', async () => {
  // the key tag is a sum of 16-bit words: the key with its first two words the other way round has the key tag of the key
  const b = Buffer.from(ZSK.pub, 'base64');
  const twin = { alg: 13, content: 'Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: VFdJTg==\n', pub: Buffer.concat([b.subarray(2, 4), b.subarray(0, 2), b.subarray(4)]).toString('base64') };
  assert.notEqual(twin.pub, ZSK.pub);
  assert.equal(tagFor(twin, 256), tagFor(ZSK, 256));
  KNOWN.push(twin);
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257), { ...row(ZSK, 256), id: 2 }, { ...row(twin, 256), id: 3 }] });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.notEqual(out.status, 'failed', out.error);
    const sign = s.state.seen.find((x) => x[0] === 'sign');
    assert.deepEqual(sign[3].map((k) => k.content), [KSK.content, ZSK.content, twin.content]);
    for (const k of [KSK, ZSK, twin]) assert.ok(sign[2].includes(k.pub));
  } finally { s.done(); KNOWN.pop(); }
});

test('keys that cannot sign: none active, no KSK, the same key twice, a SHA-1 key, flags that are not 256 or 257, no text; algorithm 18 without OpenSSL 3.5', async () => {
  for (const [keys, re, ran, over = {}] of [
    [[], /no active key/, []],
    [[row(KSK, 257, false, true)], /no active key/, ['dnskey']],
    [[row(ZSK, 256)], /no active key-signing key .*: make it active, or add a new one/, ['dnskey']],
    [[row(KSK, 257), { ...row(KSK, 257), id: 9 }], /^two rows of cryptokeys have the same key$/, ['dnskey']],
    [[{ id: 1, flags: 257, active: true, published: true, content: 'Private-key-format: v1.2\nAlgorithm: 5 (RSASHA1)\n' }], /^cryptokeys row 1: algorithm 5 .*RFC 9904/, ['dnskey']],
    [[{ ...row(KSK, 257), flags: 385 }], /^cryptokeys row 1: the key has flags 385, 256 or 257 \(258 or 259 with the ADT flag\) is expected$/, []],
    [[{ ...row(KSK, 257), content: '' }], /^cryptokeys row 1: the key has no content$/, []],
    [[row(POOL(18)[0], 257)], /^cryptokeys row 1: this OpenSSL has no ML-DSA-44 \(OpenSSL 3\.5 or later is required for algorithm 18\)$/, ['dnskey'], { noMldsa: true }],
  ]) {
    const s = setup(SQLITE_CONF, { keys, ...over });
    try {
      const out = await signZone(s.ctx, JOB);
      assert.equal(out.status, 'failed');
      assert.match(out.error, re);
      assert.deepEqual(names(s.calls), ran);
      empty(s.work);
    } finally { s.done(); }
  }
});

test('an NSEC3PARAM we cannot reproduce', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], meta: { signer: true, presigned: true, nsec3param: '1 0 10 zz' } });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'failed');
    assert.match(out.error, /NSEC3PARAM metadata/);
    empty(s.work);
  } finally { s.done(); }
});

test('NSEC3PARAM metadata with salt and iterations is kept', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], meta: { signer: true, presigned: true, nsec3param: '1 0 5 AABB' } });
  try {
    await signZone(s.ctx, JOB);
    const a = s.calls.find((c) => c.name === 'sign').argv;
    assert.deepEqual(a.slice(a.indexOf('-3'), a.indexOf('-3') + 4), ['-3', 'AABB', '-H', '5']);
  } finally { s.done(); }
});

test('a zone with settings of its own, verify off, a ZONEMD (RFC 8976: zonemd = sha384, G1-D3)', async () => {
  const s = setup(`${SQLITE_CONF}\n[zone example.test]\nvalidity = 2h\nrefresh = 20m\njitter = 5m\nverify = no\nzonemd = sha384`, { keys: [row(KSK, 257)] });
  try {
    await signZone(s.ctx, JOB);
    const a = s.calls.find((c) => c.name === 'sign').argv;
    assert.equal(a[a.indexOf('-e') + 1], 'now+7200');
    assert.equal(a[a.indexOf('-i') + 1], '1500');
    assert.ok(a.includes('-P'));
    assert.equal(a[a.indexOf('--zonemd') + 1], 'sha384');
  } finally { s.done(); }
  // another zone keeps the default: no ZONEMD
  const o = setup(`${SQLITE_CONF}\n[zone other.test]\nzonemd = sha512`, { keys: [row(KSK, 257)] });
  try {
    await signZone(o.ctx, JOB);
    assert.ok(!o.calls.find((c) => c.name === 'sign').argv.includes('--zonemd'));
  } finally { o.done(); }
});

test('every tool that fails fails the zone, with its message, and nothing after it runs', async () => {
  const cases = [
    ['dnskey', { dnskey: 1 }, /karidns-signzone key dnskey: karidns-signzone: fatal: the key descriptor has a bad header line/, ['dnskey']],
    ['export', { export: 1 }, /karidns-zone export: export failed: cryptokeys/, ['dnskey', 'zone']],
    ['sign', { sign: 1 }, /karidns-signzone sign: karidns-signzone: fatal: boom/, ['dnskey', 'zone', 'sign']],
    ['karicheck', { karicheck: 1 }, /karicheck: .*zone\.dnssec\.thing: error/, ['dnskey', 'zone', 'sign', 'karicheck']],
    ['import', { import: 1 }, /karidns-zone import: import failed/, ['dnskey', 'zone', 'sign', 'karicheck', 'zone']],
  ];
  for (const [name, exit, re, ran] of cases) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, ...exit } });
    try {
      const out = await signZone(s.ctx, JOB);
      assert.equal(out.status, 'failed', name);
      assert.match(out.error, re, name);
      assert.deepEqual(names(s.calls), ran, name);
      assert.deepEqual(s.state.inserted, []);
      assert.equal(s.state.unlocked, 1);
      empty(s.work);
    } finally { s.done(); }
  }
});

test('karidns-signzone sign: its message is cut to 1 KB, control characters removed', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { sign: 1 }, stderr: { sign: `bad\u0000\u0007 ${'x'.repeat(5000)}` } });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'failed');
    assert.ok(out.error.length < 1100);
    assert.ok(!/[\u0000-\u0008]/.test(out.error));
  } finally { s.done(); }
});

test('a tool that cannot be started', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], spawnError: 'dnskey' });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.match(out.error, /karidns-signzone key dnskey could not be started: spawn ENOENT/);
  } finally { s.done(); }
  const s2 = setup(SQLITE_CONF, { keys: [row(KSK, 257)], spawnError: 'zone' });
  try {
    const out = await signZone(s2.ctx, JOB);
    assert.match(out.error, /karidns-zone export could not be started: spawn ENOENT/);
  } finally { s2.done(); }
});

test('exit status 3 is "changed", 4 is "busy": not errors, and the zone is not written', async () => {
  for (const [code, status] of [[3, 'changed'], [4, 'busy']]) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, import: code } });
    try {
      assert.deepEqual(await signZone(s.ctx, JOB), { status });
      assert.deepEqual(s.state.inserted, []);
      assert.ok(!names(s.calls).includes('karictl'));
      assert.equal(s.state.unlocked, 1);
      empty(s.work);
    } finally { s.done(); }
  }
});

test('a write that PostgreSQL rolled back for a concurrent update is "busy", not an error', async () => {
  for (const text of ['ERROR:  could not serialize access due to concurrent delete (changed concurrently)', 'ERROR:  deadlock detected']) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, import: 1 }, importErr: `{"messages":[{"severity":"error","code":"db.import.write","text":"adding a reload request: ${text}"}]}` });
    try {
      assert.deepEqual(await signZone(s.ctx, JOB), { status: 'busy' });
      assert.deepEqual(s.state.inserted, []);
      empty(s.work);
    } finally { s.done(); }
  }
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, import: 1 }, importErr: '{"messages":[{"severity":"error","code":"db.import.write","text":"permission denied for table records"}]}' });
  try {
    assert.equal((await signZone(s.ctx, JOB)).status, 'failed');
  } finally { s.done(); }
});

test('exit status 3 of the first signing: the new keys stay stored, and the next try of the request signs with them (review W1-L1)', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, exit: { ...EXIT0, import: 3 } });
  let stored;
  try {
    assert.deepEqual(await signZone(s.ctx, { ...JOB, request: ENABLE }), { status: 'changed' });
    assert.equal(s.state.inserted.length, 1, 'stored before the import');
    stored = s.state.inserted[0];
    empty(s.work);
  } finally { s.done(); }
  // the next run: the zone has that row and no PRESIGNED; the request's message names it (the database wrote it with the INSERT): no new key, signed with it
  const again = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, keys: [{ id: 40, flags: 257, active: true, published: true, content: stored.content }], note: 'stored keys: cryptokeys 40' });
  try {
    const out = await signZone(again.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    assert.ok(!names(again.calls).includes('keygen'));
    assert.deepEqual(again.state.inserted, []);
    assert.deepEqual(out.request, { state: 'done', message: 'signing enabled with the keys an earlier try stored (cryptokeys 40)' });
    const sign = again.calls.find((c) => c.name === 'sign').argv;
    assert.ok(sign.includes('-3'), 'the request decides the chain (NSEC3), as for a first signing');
    empty(again.work);
  } finally { again.done(); }
  // a note that names other rows than the zone has (a key added by hand, a row deleted) is not a reason to sign: refused as before
  for (const [note, keys] of [['stored keys: cryptokeys 40', [row(KSK, 257), { ...row(ZSK, 256), id: 40 }]], ['stored keys: cryptokeys 41', [{ ...row(KSK, 257), id: 40 }]], ['done', [{ ...row(KSK, 257), id: 40 }]]]) {
    const x = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, keys, note });
    try {
      const out = await signZone(x.ctx, { ...JOB, request: ENABLE });
      assert.equal(out.status, 'failed');
      assert.match(out.error, /cryptokeys rows but no PRESIGNED metadata/);
      assert.deepEqual(x.calls, []);
    } finally { x.done(); }
  }
});

test('the import fails after the new keys are stored: the request says which rows hold them, and the zone is not signed (review W1-L1)', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, exit: { ...EXIT0, import: 1 } });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { ...ENABLE, keyType: 'ksk' } });
    assert.equal(out.status, 'failed');
    assert.equal(out.error, 'the zone is not signed, the new keys are kept (stored keys: cryptokeys 40,41; a new enable request of the zone signs with them): karidns-zone import: import failed');
    assert.equal(out.request.message, out.error, 'the answer of the request carries the note: a new request finds the rows by it');
    assert.equal(s.state.inserted.length, 2);
    assert.ok(!names(s.calls).includes('karictl'));
    empty(s.work);
    noSecrets(...s.logs, JSON.stringify(out));
  } finally { s.done(); }
  // the keys of an earlier try, and something unexpected (not a PipelineError) on the way
  const t = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, keys: [{ ...row(KSK, 257), id: 40 }], note: 'the zone is not signed, the new keys are kept (stored keys: cryptokeys 40; a new ...' });
  t.ctx.run = async () => { throw new Error('kaboom'); };
  try {
    const out = await signZone(t.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.error, 'the zone is not signed, the new keys are kept (stored keys: cryptokeys 40; a new enable request of the zone signs with them): unexpected error: kaboom');
  } finally { t.done(); }
  // "changed" and "busy" keep their meaning (the request stays pending and is tried again)
  const b = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, keys: [{ ...row(KSK, 257), id: 40 }], note: 'stored keys: cryptokeys 40', exit: { ...EXIT0, import: 4 } });
  try {
    assert.deepEqual(await signZone(b.ctx, { ...JOB, request: ENABLE }), { status: 'busy' });
  } finally { b.done(); }
});

test('storedKeyIds: the ids of the note, only when they are exactly the rows', () => {
  const rows = (...ids) => ids.map((id) => ({ id }));
  assert.deepEqual(storedKeyIds('stored keys: cryptokeys 12,3', rows(3, 12)), [3, 12]);
  assert.deepEqual(storedKeyIds('x (stored keys: cryptokeys 7; y)', rows('7')), [7], 'pg may give ids as text');
  assert.equal(storedKeyIds(null, rows(1)), null);
  assert.equal(storedKeyIds('stored keys: cryptokeys ', rows(1)), null);
  assert.equal(storedKeyIds('stored keys: cryptokeys 1', rows(1, 2)), null);
  assert.equal(storedKeyIds('stored keys: cryptokeys 1,2', rows(1)), null);
});

test('a result of karidns-zone that is not usable is an error', async () => {
  for (const out of ['not json', '{}', importJson({ committed: false }), importJson({ serial: 'x' })]) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], importOut: out });
    try {
      const r = await signZone(s.ctx, JOB);
      assert.equal(r.status, 'failed', out);
      assert.match(r.error, /gave no usable result/);
    } finally { s.done(); }
  }
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], importOut: importJson({ earliest_expire_epoch: undefined, write_id: undefined }) });
  try {
    const r = await signZone(s.ctx, JOB);
    assert.equal(r.status, 'signed');
    assert.equal(r.minExpire, null);
    assert.equal(r.writeId, null);
  } finally { s.done(); }
  // 0.7: the zone generation the import left (signed_generation); anything but a whole number from 0 is none
  // 0.7: the zone generation the import left (signed_generation); without a usable one the run fails (the state would say "waiting" for ever), and the
  // write's rows are known as ours all the same
  for (const [g, want] of [[57, 57], [0, 0], [-1, null], ['57', null], [1.5, null], [null, null], [undefined, null]]) {
    const t = setup(SQLITE_CONF, { keys: [row(KSK, 257)], importOut: importJson({ generation: g }) });
    const own = [];
    t.ctx.ownWrites = { add: (w) => own.push(w) };
    try {
      const r = await signZone(t.ctx, JOB);
      if (want === null) {
        assert.equal(r.status, 'failed', `generation ${g}`);
        assert.match(r.error, /karidns-zone import --signer gave no zone generation/);
      } else {
        assert.equal(r.status, 'signed');
        assert.equal(r.generation, want, `generation ${g}`);
      }
      assert.equal(own.length, 1);
    } finally { t.done(); }
  }
});

test('the message of a failed import is the first error of its JSON document', async () => {
  const doc = JSON.stringify({ messages: [{ severity: 'warning', code: 'w', text: 'ignore' }, { severity: 'error', code: 'db.import.signer', text: 'the file is not signed' }] });
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, import: 1 }, importErr: doc });
  try {
    const r = await signZone(s.ctx, JOB);
    assert.match(r.error, /karidns-zone import: db\.import\.signer: the file is not signed/);
  } finally { s.done(); }
});

test('tool failures with no output at all, a timeout, too much output', async () => {
  const bare = (o) => ({ code: 5, signal: null, stdout: '', stderr: '', truncated: false, timedOut: false, spawnError: null, ...o });
  const run = (o, orig) => async (file, argv, opts) => {
    if (file === tools(parseConfig(SQLITE_CONF).settings).zone && argv[0] === 'export') return bare(o);
    if (argv[0] === 'key') return orig(file, argv, opts);
    throw new Error('not reached');
  };
  for (const [o, re] of [[{}, /exit status 5/], [{ signal: 'SIGSEGV' }, /exit status 5 \(SIGSEGV\)/], [{ timedOut: true }, /timed out/], [{ truncated: true }, /wrote too much/]]) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
    try {
      s.ctx.run = run(o, s.ctx.run);
      const r = await signZone(s.ctx, JOB);
      assert.match(r.error, re);
    } finally { s.done(); }
  }
});

test('karictl failing is a warning: the zone is signed', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, karictl: 3 } });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.equal(out.warnings.length, 1);
    assert.match(out.warnings[0], /karictl reload example\.test failed .*not allowed/);
  } finally { s.done(); }
});

test('the server gives up the answer to karictl: the warning does not say that the reload failed', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], exit: { ...EXIT0, karictl: 3 }, karictlErr: "ERROR timeout: the database loader did not answer within db-reload-timeout; the reload may still be applied (see 'karictl dbstatus')\n" });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.equal(out.warnings.length, 1);
    assert.match(out.warnings[0], /karictl reload example\.test: the server did not answer within its db-reload-timeout; it goes on with the reload .*karictl dbstatus/);
    assert.doesNotMatch(out.warnings[0], /failed/);
  } finally { s.done(); }
});

test('a reload that does not bring the signed version: the zone changed again (no warning), or it failed (asked again)', async () => {
  const HELD = 'OK zone example.test. (view __default__): held for the signer: the version in the database is not signed yet, the signed version keeps serving\n';
  const refused = { exit: { ...EXIT0, karictl: 3 }, karictlErr: "ERROR zone example.test. (view __default__): failed: presigned zone: no RRSIG(NSEC3) owner for 'new.example.test.'\n" };
  for (const [over, again, re] of [
    [{}, undefined, null],
    [{ generation: 58 }, undefined, null],                                  // (the server read it: nothing to say)
    [{ karictlOut: HELD, generation: 58 }, true, null],
    [{ ...refused, generation: 58 }, true, null],
    [refused, undefined, /karictl reload example\.test failed .*no RRSIG/],
    [{ ...refused, generationFails: true }, undefined, /karictl reload example\.test failed .*no RRSIG/],
    [{ karictlOut: HELD }, undefined, /karictl reload example\.test failed .*held for the signer/],      // an OK is no success when the server keeps the old version
  ]) {
    const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)], ...over });
    try {
      const out = await signZone(s.ctx, JOB);
      assert.equal(out.status, 'signed', out.error);
      assert.equal(out.reload.again, again);
      if (re) assert.match(out.reload.warning, re);
      else assert.equal(out.reload.warning, undefined);
      assert.deepEqual(out.warnings, re ? [out.reload.warning] : []);
    } finally { s.done(); }
  }
});

test('the keys of a signed zone are stored with retries, with the same key files', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, insertFails: 2 });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    assert.equal(out.request.state, 'done');
    assert.deepEqual(s.state.slept, [1000, 2000]);
    assert.equal(s.state.inserted.length, 1);
    assert.equal(names(s.calls).filter((n) => n === 'keygen').length, 1, 'no second key was made');
    assert.equal(s.logs.filter((l) => /cannot store the keys/.test(l)).length, 2);
    empty(s.work);
  } finally { s.done(); }
});

test('the keys cannot be stored at all: nothing is written, the zone is not signed, the request fails (review W1-L1: no DNSKEY without its key)', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, insertFails: 99 });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'failed');
    assert.equal(out.request.state, 'failed');
    assert.match(out.request.message, /^the new keys could not be stored \(connection reset\): nothing was written, the zone is not signed; file the request again$/);
    assert.deepEqual(names(s.calls), ['keygen', 'dnskey', 'dnskey', 'zone', 'sign', 'karicheck'], 'no import');
    assert.deepEqual(s.state.slept, [1000, 2000, 4000]);
    empty(s.work);
    noSecrets(...s.logs, JSON.stringify(out));
  } finally { s.done(); }
});

test('a key request of kind add: a key is made and stored, the zone is signed by the next run', async () => {
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { id: 8, kind: 'add', algorithm: 13, bits: null, keyType: 'zsk', nsec: null } });
    assert.equal(out.status, 'key-added');
    assert.equal(out.request.state, 'done');
    assert.match(out.request.message, /^key \d+ \(algorithm 13, flags 256\) added$/);
    // the keys of the zone (their tags, to avoid), the new key, its tag checked
    assert.deepEqual(names(s.calls), ['dnskey', 'keygen', 'dnskey']);
    assert.deepEqual(s.calls[1].argv, ['keygen', '-a', '13', '--json', '--avoid', `13+${tagFor(KSK, 257)}`, 'example.test']);
    assert.deepEqual(s.state.inserted.map((k) => k.flags), [256]);
    // 0.7 (external audit F-49): the statement that stores the key answers the request (no second key after a crash between two statements)
    assert.equal(s.state.insertedFor, 8);
    assert.equal(s.state.insertedDone, out.request.message);
    empty(s.work);
    // a KSK
    const s2 = setup(SQLITE_CONF, { keys: [] });
    try {
      const o2 = await signZone(s2.ctx, { ...JOB, request: { id: 9, kind: 'add', algorithm: 15, bits: null, keyType: 'ksk', nsec: null } });
      assert.equal(o2.status, 'key-added');
      assert.deepEqual(s2.calls[0].argv, ['keygen', '-a', '15', '-f', 'KSK', '--json', 'example.test']);
    } finally { s2.done(); }
  } finally { s.done(); }
});

test('a new key avoids the algorithm and key tag of every key of the zone (0.7, external audit F-49; 0.8: karidns-signzone keygen --avoid)', async () => {
  // the fake keygen hands out the first key of the pool whose tag is not on the list: the first is the zone's ZSK already (same algorithm, flags and so key tag)
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257), { ...row(POOL(13)[0], 256), id: 2 }] });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { id: 8, kind: 'add', algorithm: 13, bits: null, keyType: 'zsk', nsec: null } });
    assert.equal(out.status, 'key-added', out.error);
    const kg = s.calls.find((c) => c.name === 'keygen').argv;
    assert.deepEqual(kg.slice(kg.indexOf('--avoid'), kg.indexOf('--avoid') + 2), ['--avoid', `13+${tagFor(KSK, 257)},13+${tagFor(POOL(13)[0], 256)}`]);
    assert.equal(s.state.inserted[0].content, POOL(13)[1].content);
    empty(s.work);
  } finally { s.done(); }
  // a key tag that never comes free: karidns-signzone gives up, the request fails, nothing is stored
  const s2 = setup(SQLITE_CONF, { keys: POOL(13).map((k, i) => ({ ...row(k, 256), id: i + 1 })).concat([{ ...row(KSK, 257), id: 99 }]) });
  try {
    const out = await signZone(s2.ctx, { ...JOB, request: { id: 8, kind: 'add', algorithm: 13, bits: null, keyType: 'zsk', nsec: null } });
    assert.equal(out.status, 'failed');
    assert.match(out.error, /karidns-signzone keygen \(algorithm 13 \(ECDSAP256SHA256\)\): karidns-signzone: fatal: no key with a key tag that does not collide/);
    assert.deepEqual(s2.state.inserted, []);
    empty(s2.work);
  } finally { s2.done(); }
  // keyIdsOf: the rows that can be read (a broken one, or one with bad flags, is left out: the run that signs names it)
  const k = setup(SQLITE_CONF);
  try {
    const dir = fs.mkdtempSync(path.join(k.work, 'i-'));
    assert.deepEqual([...await keyIdsOf(k.ctx, dir, [row(KSK, 257), { flags: 256, content: 'broken' }, { flags: 3, content: 'x' }])], [`13+${tagFor(KSK, 257)}`]);
    assert.deepEqual([...await keyIdsOf(k.ctx, dir, [])], []);
    // key dnskey that does not answer each key is an error
    k.state.dnskeyOut = '';
    await assert.rejects(describeKeys(k.ctx, dir, [row(KSK, 257)]), /gave 0 answer\(s\) for 1 key\(s\)/);
  } finally { k.done(); }
});

test('algorithm 18 (MLDSA44, draft-westerbaan-dnssec-mldsa-04): a first signing; without OpenSSL 3.5 the request fails with the reason (G1-D4)', async () => {
  const s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { ...ENABLE, algorithm: 18, keyType: 'ksk' } });
    assert.equal(out.status, 'signed', out.error);
    assert.deepEqual(s.calls.filter((c) => c.name === 'keygen').map((c) => c.argv.slice(0, 3)), [['keygen', '-a', '18'], ['keygen', '-a', '18']]);
    assert.deepEqual(s.state.inserted.map((k) => [k.flags, /^Private-key-format: v1\.3\nAlgorithm: 18 \(MLDSA44\)\n/.test(k.content)]), [[257, true], [256, true]]);
    assert.ok(s.calls.find((c) => c.name === 'sign').argv.includes('-x'));
    const inText = s.state.seen.find((x) => x[0] === 'sign')[2];
    assert.equal(inText.split('\n').filter((l) => / IN DNSKEY 25[67] 3 18 /.test(l)).length, 2);
    assert.match(out.request.message, /^signing enabled: key \d+ \(algorithm 18, flags 257\), key \d+ \(algorithm 18, flags 256\)$/);
    noSecrets(...s.logs, JSON.stringify(out));
    noKeyInArgv(s.calls);
    empty(s.work);
  } finally { s.done(); }
  const n = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, noMldsa: true });
  try {
    const out = await signZone(n.ctx, { ...JOB, request: { ...ENABLE, algorithm: 18 } });
    assert.equal(out.status, 'failed');
    assert.equal(out.request.state, 'failed');
    assert.equal(out.request.message, 'karidns-signzone keygen (algorithm 18 (MLDSA44)): karidns-signzone: fatal: this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)');
    assert.deepEqual(names(n.calls), ['keygen']);
    assert.deepEqual(n.state.inserted, []);
    empty(n.work);
  } finally { n.done(); }
});

test('a zone name too long for the DS set file (dsset-<zone>.) is refused before anything runs', async () => {
  const l63 = 'a'.repeat(63);
  const at = (n) => `${l63}.${l63}.${l63}.${'b'.repeat(n - 3 * 64)}`;
  assert.equal(at(249).length, 249);
  const s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  try {
    const out = await signZone(s.ctx, { ...JOB, zone: at(249) });
    assert.equal(out.status, 'failed');
    assert.match(out.error, new RegExp(`zone name of 249 octets: the DS set file of the signature \\(dsset-<zone>\\.\\) of a zone longer than ${NAME_MAX - 7} octets exceeds the file name limit of 255`));
    assert.deepEqual(s.calls, []);
    empty(s.work);
    const ok = await signZone(s.ctx, { ...JOB, zone: at(248) });
    assert.notEqual(ok.status, 'failed', ok.error);
  } finally { s.done(); }
});

test('add for a zone that is not the signer\'s, a key that cannot be stored, keygen failing, a wrong key tag', async () => {
  const add = { id: 8, kind: 'add', algorithm: 13, bits: null, keyType: 'csk', nsec: null };
  let s = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null } });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.equal(out.status, 'failed');
    assert.match(out.error, /request kind enable first/);
    assert.deepEqual(s.calls, []);
  } finally { s.done(); }
  s = setup(SQLITE_CONF, { insertFails: 99 });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.equal(out.status, 'failed');
    assert.match(out.error, /the new key could not be stored/);
    empty(s.work);
  } finally { s.done(); }
  s = setup(SQLITE_CONF, { exit: { ...EXIT0, keygen: 1 } });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.match(out.error, /karidns-signzone keygen \(algorithm 13 \(ECDSAP256SHA256\)\): karidns-signzone: fatal: bad algorithm/);
  } finally { s.done(); }
  // a key size keygenArgv refuses (G1-D6), a key text keygen gave that key dnskey cannot read, an answer that is not the key asked for
  s = setup(SQLITE_CONF);
  try {
    const out = await signZone(s.ctx, { ...JOB, request: { ...add, algorithm: 8, bits: 1024 } });
    assert.match(out.error, /^RSA key size must be 2048 to 4096$/);
    assert.deepEqual(s.calls, []);
  } finally { s.done(); }
  // (keygen answers stdout instead of its own)
  const keygenSays = (x, stdout) => { const orig = x.ctx.run; x.ctx.run = async (file, argv, opts) => (argv[0] === 'keygen' ? { ...(await orig(file, argv, opts)), stdout } : orig(file, argv, opts)); };
  s = setup(SQLITE_CONF);
  keygenSays(s, JSON.stringify({ algorithm: 13, tag: 1, flags: 257, content: 'broken' }));
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.match(out.error, /^the key tag of the new key \("PrivateKey:" is not base64\) is not the one karidns-signzone keygen gave \(1\)$/);
  } finally { s.done(); }
  s = setup(SQLITE_CONF);
  keygenSays(s, JSON.stringify({ algorithm: 15, tag: 1, flags: 257, content: 'x' }));
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.match(out.error, /made a key of algorithm 15 with flags 257, not 13 with 257/);
  } finally { s.done(); }
  // a keygen that gave a tag another key has (it was on --avoid): refused
  s = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  keygenSays(s, JSON.stringify({ algorithm: 13, tag: tagFor(KSK, 257), flags: 257, content: 'x' }));
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.match(out.error, new RegExp(`made a key with the key tag ${tagFor(KSK, 257)} of another key of the zone`));
  } finally { s.done(); }
  s = setup(SQLITE_CONF, { badTag: true });
  try {
    const out = await signZone(s.ctx, { ...JOB, request: add });
    assert.match(out.error, /the key tag of the new key \(\d+\) is not the one karidns-signzone keygen gave \(1\)/);
    assert.deepEqual(s.state.inserted, []);
    empty(s.work);
  } finally { s.done(); }
});

test('an exception inside is an outcome, and the lock is released', async () => {
  const s = setup(SQLITE_CONF, { metaFails: true });
  try {
    const out = await signZone(s.ctx, JOB);
    assert.equal(out.status, 'failed');
    assert.match(out.error, /unexpected error: database went away/);
    assert.equal(s.state.unlocked, 1);
    empty(s.work);
  } finally { s.done(); }
  const s2 = setup(SQLITE_CONF, { keys: [row(KSK, 257)], unlockFails: true });
  try {
    const out = await signZone(s2.ctx, JOB);
    assert.equal(out.status, 'signed', out.error);
    assert.ok(s2.logs.some((l) => /cannot release the lock of example\.test: lock gone/.test(l)));
  } finally { s2.done(); }
});

test('prepareInput: the apex DNSKEY lines go, the rest stays, then the new DNSKEY lines', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-pi-'));
  try {
    const src = path.join(dir, 'src');
    fs.writeFileSync(src, '$ORIGIN example.test.\n@ DNSKEY 257 3 13 AAA\n@ 300 IN DNSKEY 256 3 13 BBB\n@ dnskey 256 3 13 CCC\nns1 DNSKEY 1 3 13 DDD\n@ NS ns1\n@ RRSIG DNSKEY 13 2 300 1 2 3 example.test. EEE\nfoo TXT "@ DNSKEY 1 3 13 not a record"\n');
    const was = await prepareInput(src, path.join(dir, 'dst'), ['example.test. IN DNSKEY 257 3 13 NEW\n']);
    assert.equal(was.dropped, 3);
    assert.equal(was.ttl, 300);
    assert.deepEqual([...was.algorithms], [13]);
    assert.deepEqual([[...was.SOA], [...was.DNSKEY]], [[], [['13+3', 1]]]);
    // the signatures of the apex SOA and DNSKEY RRsets are counted by key (two keys may have one key tag), whatever the form of the line; those of other RRsets and names are not
    const sig = path.join(dir, 'sig');
    const sigs = '@ RRSIG SOA 13 2 300 1 2 7 @ A\n@ 300 IN RRSIG SOA 13 2 300 1 2 7 @ B\n@ IN rrsig soa 15 2 300 1 2 00009 @ C\n@ RRSIG NS 8 2 300 1 2 7 @ D\nx RRSIG SOA 10 2 300 1 2 7 @ E\n';
    fs.writeFileSync(sig, `@ DNSKEY 257 3 15 AAA\n@ DNSKEY \\# 4 01010308\n${sigs}`);
    // the TTL of the DNSKEY RRset
    const dk = path.join(dir, 'dk');
    fs.writeFileSync(dk, '@ RRSIG DNSKEY 13 2 600 20300101000000 20260101000000 7 @ A\n@ RRSIG DNSKEY 15 2 600 20300101000000 20260102000000 9 @ B\n@ RRSIG SOA 15 2 900 20300101000000 20280102000000 9 @ C\n');
    assert.equal((await prepareInput(dk, path.join(dir, 'dkout'), [])).ttl, 600);
    const w2 = await prepareInput(sig, path.join(dir, 'sigout'), []);
    assert.equal(w2.dropped, 2);
    assert.deepEqual([[...w2.algorithms], [...w2.SOA], [...w2.DNSKEY]], [[15], [['13+7', 2], ['15+9', 1]], []]);
    assert.equal(fs.readFileSync(path.join(dir, 'sigout'), 'utf8'), sigs);
    assert.equal(fs.readFileSync(path.join(dir, 'dst'), 'utf8'),
      '$ORIGIN example.test.\nns1 DNSKEY 1 3 13 DDD\n@ NS ns1\n@ RRSIG DNSKEY 13 2 300 1 2 3 example.test. EEE\nfoo TXT "@ DNSKEY 1 3 13 not a record"\nexample.test. IN DNSKEY 257 3 13 NEW\n');
    await assert.rejects(prepareInput(path.join(dir, 'nope'), path.join(dir, 'dst2'), []), /ENOENT/);
    await assert.rejects(prepareInput(src, path.join(dir, 'dst'), []), /EEXIST/);
    // a big export does not need to fit in one chunk
    const big = path.join(dir, 'big');
    fs.writeFileSync(big, 'host IN A 192.0.2.1\n'.repeat(300000));
    await prepareInput(big, path.join(dir, 'bigout'), []);
    assert.equal(fs.statSync(path.join(dir, 'bigout')).size, fs.statSync(big).size);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('signing mode and requested keys', () => {
  const k = (flags, algorithm = 13) => ({ flags, algorithm });
  assert.equal(signingMode([k(257)]), 'csk');
  assert.equal(signingMode([k(257), k(257)]), 'csk');
  assert.equal(signingMode([k(257), k(256)]), 'split');
  assert.equal(signingMode([k(257), k(258)]), 'split');
  assert.equal(signingMode([k(259), k(256)]), 'split');
  assert.equal(signingMode([k(259)]), 'csk');
  assert.equal(signingMode([k(257), k(257), k(256)]), 'split');
  // -z while an algorithm has a KSK and no ZSK, whatever the other algorithm has, and only then
  assert.equal(signingMode([k(257), k(257, 15), k(256, 15)]), 'csk');
  assert.equal(signingMode([k(257), k(256), k(257, 15)]), 'csk');
  assert.equal(signingMode([k(257), k(256, 15)]), 'csk');
  assert.equal(signingMode([k(257), k(256), k(257, 15), k(256, 15)]), 'split');
  assert.equal(signingMode([k(257), k(256), k(256, 15)]), 'split');
  assert.throws(() => signingMode([]), /^PipelineError: the zone has no active key: make a key active, or add a new one$|the zone has no active key: make a key active, or add a new one/);
  assert.throws(() => signingMode([k(256)]), /no active key-signing key/);
  assert.deepEqual(requestedKeys({ kind: 'enable', keyType: 'csk' }), [true]);
  assert.deepEqual(requestedKeys({ kind: 'enable', keyType: 'ksk' }), [true, false]);
  assert.deepEqual(requestedKeys({ kind: 'enable', keyType: 'zsk' }), [true, false]);
  assert.deepEqual(requestedKeys({ kind: 'add', keyType: 'csk' }), [true]);
  assert.deepEqual(requestedKeys({ kind: 'add', keyType: 'ksk' }), [true]);
  assert.deepEqual(requestedKeys({ kind: 'add', keyType: 'zsk' }), [false]);
});

test('the retry delays add up to about ten minutes; the default sleep sleeps', async () => {
  assert.ok(KEY_RETRY_DELAYS.reduce((a, b) => a + b, 0) >= 600);
  const t0 = Date.now();
  await defaultSleep(10);
  assert.ok(Date.now() - t0 >= 5);
});

test('insertKeysWithRetry and generateKeys directly', async () => {
  const s = setup(SQLITE_CONF, { insertFails: 1 });
  try {
    assert.deepEqual(await insertKeysWithRetry(s.ctx, 1, [{ flags: 256, content: 'x' }], [0]), { error: null, ids: [40] });
    assert.equal(s.state.insertedFor, null, 'no request: no note');
    s.state.insertFails = 5;
    const { error: err } = await insertKeysWithRetry(s.ctx, 1, [{ flags: 256, content: 'x' }], []);
    assert.match(err.message, /connection reset/);
    // nothing inserted because an earlier try committed (its reply lost): a success only when the zone's rows are exactly these keys
    s.state.insertFails = 0;
    const realInsert = s.ctx.db.insertKeys;
    s.ctx.db.insertKeys = async () => ({ xid: null, seq_first: null, seq_last: null, ids: [3], already: true });
    s.state.keys = [{ id: 3, flags: 256, active: true, published: true, content: 'x' }];
    assert.deepEqual(await insertKeysWithRetry(s.ctx, 1, [{ flags: 256, content: 'x' }], [0], 9), { error: null, ids: [3] });
    s.state.keys = [];
    assert.match((await insertKeysWithRetry(s.ctx, 1, [{ flags: 256, content: 'x' }], [0], 9)).error.message, /not pending any more, or names stored keys that are not these/);
    s.ctx.db.insertKeys = realInsert;
    const dir = fs.mkdtempSync(path.join(s.work, 'g-'));
    const keys = await generateKeys(s.ctx, dir, 'example.test', { kind: 'enable', keyType: 'ksk', algorithm: 13, bits: null });
    assert.deepEqual(keys.map((k) => k.flags), [257, 256]);
    assert.equal(keys[0].algorithm, 13);
    assert.equal(keys[0].tag, tagFor(POOL(13)[0], 257));
    fs.rmSync(dir, { recursive: true });
  } finally { s.done(); }
});


test('a first signing reloads the zone once: the INSERT of the keys was before the import, whose reload covers it', async () => {
  // PostgreSQL: the request is a row, nothing else runs
  const pg = setup(PG_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED });
  try {
    const out = await signZone(pg.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed', out.error);
    assert.deepEqual(names(pg.calls), ['keygen', 'dnskey', 'dnskey', 'zone', 'sign', 'karicheck', 'zone']);
    assert.equal(pg.state.recorded[3], 'zone');
    assert.deepEqual(out.warnings, []);
  } finally { pg.done(); }
  // SQLite3: karictl once; a failure is a warning, and a karictl that cannot be run at all as well
  const sq = setup(SQLITE_CONF, { meta: { signer: false, presigned: false, nsec3param: null }, exportText: EXPORT_UNSIGNED, exit: { ...EXIT0, karictl: 3 } });
  try {
    const out = await signZone(sq.ctx, { ...JOB, request: ENABLE });
    assert.equal(out.status, 'signed');
    assert.equal(out.request.state, 'done');
    assert.equal(out.warnings.length, 1);
    assert.equal(names(sq.calls).filter((n) => n === 'karictl').length, 1);
  } finally { sq.done(); }
  const sq2 = setup(SQLITE_CONF, { keys: [row(KSK, 257)] });
  const run = sq2.ctx.run;
  sq2.ctx.run = async (file, argv, opts) => { if (file === sq2.ctx.tools.karictl) throw new Error('no such tool'); return run(file, argv, opts); };
  try {
    const out = await signZone(sq2.ctx, JOB);
    assert.equal(out.status, 'signed');
    assert.match(out.warnings[0], /the reload request for example\.test failed .*: no such tool/);
  } finally { sq2.done(); }
});

const RK = (flags, algorithm, tag, active = true) => ({ flags, algorithm, tag, active });
const WAS = (soa, dnskey = []) => ({ dropped: 0, algorithms: new Set(), SOA: new Map(soa), DNSKEY: new Map(dnskey), ttl: 0 });

test('the keys that sign: the active ones, and published ones of an algorithm that has signed until now and has no active key, or no active KSK, any more', () => {
  const [c13, z13, k15, z15] = [RK(257, 13, 1, false), RK(256, 13, 2, false), RK(257, 15, 3), RK(256, 15, 4)];
  const all = [c13, z13, k15, z15];
  const was = WAS([['13+2', 1], ['15+4', 1]], [['13+1', 1], ['15+3', 1]]);
  let r = signingKeys(all, was);
  assert.deepEqual(r.signers, all);
  assert.equal(r.notices.length, 1);
  assert.match(r.notices[0], /^no key of algorithm 13 \(ECDSAP256SHA256\) is active, but its keys are still published: they go on signing until they are deleted/);
  // the KSK is active, the ZSK is not: the ZSK is what its row says (every key signs everything then: signingMode())
  const a13 = { ...c13, active: true };
  assert.deepEqual(signingKeys([a13, z13, k15, z15], was), { signers: [a13, k15, z15], notices: [] });
  // the ZSK is active, the KSK is not: the KSK goes on with the DNSKEY RRset
  const b13 = { ...z13, active: true };
  r = signingKeys([c13, b13, k15, z15], was);
  assert.deepEqual(r.signers, [c13, b13, k15, z15]);
  assert.deepEqual(r.notices.map((n) => n.slice(0, 105)), ['no key-signing key of algorithm 13 (ECDSAP256SHA256) is active, but one is still published: it goes on si']);
  // ... not one that did not sign it, nor when another KSK of the algorithm is active
  assert.deepEqual(signingKeys([c13, b13, k15, z15], WAS([['13+2', 1], ['15+4', 1]], [['15+3', 1]])), { signers: [b13, k15, z15], notices: [] });
  const c2 = RK(257, 13, 9);
  assert.deepEqual(signingKeys([c13, c2, b13, k15, z15], was), { signers: [c2, b13, k15, z15], notices: [] });
  // an algorithm that never signed, its keys are published only: they do not sign, and that is said
  r = signingKeys(all, WAS([['15+4', 1]], [['15+3', 1]]));
  assert.deepEqual(r.signers, [k15, z15]);
  assert.equal(r.notices.length, 1);
  assert.match(r.notices[0], /^the keys of algorithm 13 \(ECDSAP256SHA256\) are published and none of them is active: the zone has no signature of that algorithm/);
  // of the published keys only those that signed go on
  assert.deepEqual(signingKeys(all, WAS([['13+1', 1], ['15+4', 1]])).signers, [c13, k15, z15]);
});

test('the KSKs sign everything until every cache can have the ZSKs, then the zone is signed anew', () => {
  const [k, z] = [RK(257, 15, 3), RK(256, 15, 4)];
  const both = [['15+3', 1], ['15+4', 1]];
  const [split, wait, anew] = [{ mode: 'split', anew: false }, { mode: 'csk', anew: false }, { mode: 'split', anew: true }];
  assert.deepEqual(signingPlan([k, z], WAS(both), 100, 0), anew);
  assert.deepEqual(signingPlan([k], WAS(both), 100, 0), wait);                                   // (a CSK)
  assert.deepEqual(signingPlan([k, z], WAS([]), 100, 0), split);                                 // a first signature
  assert.deepEqual(signingPlan([k, z], WAS([['15+4', 1]]), 100, 0), split);                      // the KSK signed the DNSKEY RRset only
  assert.deepEqual(signingPlan([k, z, RK(256, 15, 7)], WAS([['15+4', 1]]), 100, 0), split);      // ...and a second ZSK is new
  assert.deepEqual(signingPlan([k, z], WAS([['15+3', 1]]), 100, 0), wait);                       // the ZSK is new: its DNSKEY is in no cache
  assert.deepEqual(signingPlan([k, z, RK(256, 13, 7)], WAS(both), 100, 0), wait);
  assert.deepEqual(signingPlan([k, z], WAS(both), 100, 101), wait);                       // a cache may have a DNSKEY RRset without it
  assert.deepEqual(signingPlan([k, z], WAS(both), 100, 100), anew);
  // a KSK and a ZSK with one key tag
  const t = RK(256, 15, 3);
  assert.deepEqual(signingPlan([k, t], WAS([['15+3', 2]]), 100, 0), anew);
  assert.deepEqual(signingPlan([k, t], WAS([['15+3', 1]]), 100, 0), split);
  assert.throws(() => signingPlan([z], WAS(both), 100, 0), /no active key-signing key/);
});

test('a rollover from a CSK to a KSK and a ZSK of another algorithm: -z, the old CSK signs until it is deleted, then -x and all signatures anew; the notices', async () => {
  const other = KNOWN.filter((k) => k.alg === 15);
  assert.ok(other.length >= 1, 'a key of algorithm 15 in the fixtures');
  const twin = { alg: 15, content: 'Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: VFdJTg==\n', pub: Buffer.alloc(32, 9).toString('base64') };
  KNOWN.push(twin);
  const [k15, z15] = [other[0], twin];
  const id = (k, f) => `${k.alg} 2 300 20300101000000 20260101000000 ${tagFor(k, f)}`;
  const dn = (k, f) => `@ DNSKEY ${f} 3 ${k.alg} ${k.pub}\n`;
  const exported = `$ORIGIN example.test.\n@ SOA ns1 hm 1 2 3 4 5\n${[[KSK, 257], [k15, 257], [z15, 256]].map(([k, f]) => `${dn(k, f)}@ RRSIG SOA ${id(k, f)} @ AAAA\n@ RRSIG DNSKEY ${id(k, f)} @ AAAA\n`).join('')}`;
  const step = async (rows) => {
    const s = setup(SQLITE_CONF, { keys: rows, exportText: exported });
    s.ctx.served = { zones: new Map(), cached: () => (rows.length === 2 ? 0 : Infinity), waitsFor: () => null, signed() {}, forget() {}, confirmed() {} };     // (the servers have the two keys for long)
    try {
      const out = await signZone(s.ctx, JOB);
      assert.equal(out.status, 'signed', out.error);
      const [, argv, , recs] = s.state.seen.find((x) => x[0] === 'sign');
      return { z: argv.includes('-z'), x: argv.includes('-x'), anew: argv.includes('--no-reuse'), keys: recs.map((k) => k.content), warnings: out.warnings, notice: out.notice };
    } finally { s.done(); }
  };
  try {
    const [r1, r2, r3] = [row(KSK, 257), { ...row(k15, 257), id: 2 }, { ...row(z15, 256), id: 3 }];
    assert.deepEqual(await step([r1, r2, r3]), { z: true, x: false, anew: false, keys: [KSK.content, k15.content, z15.content], warnings: [], notice: null });
    const o = await step([{ ...r1, active: false, published: true }, r2, r3]);
    assert.deepEqual([o.z, o.anew, o.keys.length, o.warnings.length], [true, false, 3, 1]);
    assert.match(o.warnings[0], /^no key of algorithm 13 \(ECDSAP256SHA256\) is active, but its keys are still published: they go on signing until they are deleted/);
    assert.equal(o.notice, o.warnings[0]);
    assert.deepEqual(await step([r2, r3]), { z: false, x: true, anew: true, keys: [k15.content, z15.content], warnings: [], notice: null });
  } finally { KNOWN.pop(); }
});

// The zone as the signer left it, run after run: what signs the DNSKEY RRset and the SOA RRset is in the next export
test('a ZSK is added to a CSK while the reloads fail: the ZSK never signs alone before the server has had both keys for the TTL', async () => {
  const dn = (k, f) => `@ DNSKEY ${f} 3 ${k.alg} ${k.pub}\n`;
  const sigs = (t, ks) => ks.map(([k, f]) => `@ RRSIG ${t} ${k.alg} 2 20 20300101000000 20260101000000 ${tagFor(k, f)} @ AAAA\n`).join('');
  const zoneText = (keys, soa) => `$ORIGIN example.test.\n@ SOA ns1 hm 1 2 3 4 5\n${keys.map(([k, f]) => dn(k, f)).join('')}${sigs('DNSKEY', keys.filter(([, f]) => f === 257))}${sigs('SOA', soa)}`;
  const [csk, zsk] = [[KSK, 257], [ZSK, 256]];
  for (const pg of [null, { generation: 4, ok: true, failedZones: '' }, { generation: 5, ok: false, failedZones: 'held: example.test.' }]) {      // (SQLite3; a server that is down; one that holds the zone)
    const s = setup(pg ? PG_CONF : SQLITE_CONF, { keys: [row(KSK, 257), { ...row(ZSK, 256), id: 2 }], exportText: zoneText([csk], [csk]) });
    let now = 1_000_000;
    let down = true;
    s.ctx.clock = () => now;
    s.ctx.served = new Served();
    s.ctx.db.serverStatus = async () => [{ serverId: 'ns1', ...(down ? pg : { generation: 5, ok: true, failedZones: '' }) }];
    const run = async () => {
      s.state.exit = { ...EXIT0, karictl: down ? 3 : 0 };
      s.state.seen.length = 0;
      const out = await signZone(s.ctx, JOB);
      assert.equal(out.status, 'signed', out.error);
      const argv = s.state.seen.find((x) => x[0] === 'sign')[1];
      const alone = argv.includes('-x');
      s.state.exportText = zoneText([csk, zsk], alone ? [zsk] : [csk, zsk]);
      return [alone ? 'ZSK alone' : 'both', out.notice];
    };
    try {
      const waits = pg ? /^a key rollover waits: .* by ns1 \(delete the row/ : undefined;
      assert.deepEqual(await run(), ['both', null]);                           // the ZSK is added; the server does not get it
      for (let i = 0; i < 3; i++) {
        now += 1000;                                                            // (much longer than the TTL of 20 s)
        const [who, notice] = await run();
        assert.equal(who, 'both', 'the server has no DNSKEY RRset with the ZSK yet');
        if (waits) assert.match(notice, waits); else assert.equal(notice, null);
      }
      down = false;
      now += 1000;
      assert.deepEqual(await run(), ['both', null]);                           // the server gets both keys: the TTL begins now (PostgreSQL: when the report says so)
      if (pg) await s.ctx.served.ask(s.ctx.db, () => now);
      now += 19;
      assert.deepEqual(await run(), ['both', null]);
      now += 1;
      assert.deepEqual(await run(), ['ZSK alone', null]);
      assert.equal(s.ctx.served.zones.size, 0);
    } finally { s.done(); }
  }
});

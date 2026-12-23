import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { parseConfig } from '../lib/config.js';
import { parseArgs, checkSetup, openDb, main, USAGE, VERSION, DEFAULT_CONFIG, sqliteModeProblem, MLDSA44_PROBE, signerPolicyProblem, noticeColumnWarning, SIGNER_POLICIES_SQL, SIGNER_RLS_SQL } from '../lib/cli.js';
import { loadSqlite } from '../../node/lib/sqlite.js';
import { readPrivateFile } from '../../node/lib/conf.js';

const out = () => { const w = []; return { w, write: (s) => { w.push(s); }, text: () => w.join('') }; };

test('options', () => {
  assert.deepEqual(parseArgs([]), { config: DEFAULT_CONFIG, check: false, help: false, version: false });
  assert.deepEqual(parseArgs(['-c', '/x.conf', '--check']), { config: '/x.conf', check: true, help: false, version: false });
  assert.equal(parseArgs(['--config', '/y']).config, '/y');
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['-v']).version, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.throws(() => parseArgs(['-c']), /-c needs a file name/);
  assert.throws(() => parseArgs(['--frob']), /unknown option "--frob"/);
  assert.throws(() => parseArgs(['x'.repeat(100)]), /unknown option/);
});

test('--help, --version and mistakes on the command line', async () => {
  const o = out();
  assert.equal(await main(['--help'], { stdout: o }), 0);
  assert.equal(o.text(), USAGE);
  assert.match(USAGE, /--check/);
  assert.match(USAGE, /SIGHUP/);
  const v = out();
  assert.equal(await main(['--version'], { stdout: v }), 0);
  assert.equal(v.text(), `karidns-signer ${VERSION}\n`);
  const e = out();
  assert.equal(await main(['--nope'], { stderr: e }), 2);
  assert.match(e.text(), /unknown option "--nope"\nUsage:/);
});

test('a configuration that cannot be read, or has problems, is exit status 1', async () => {
  const e = out();
  assert.equal(await main(['-c', '/nonexistent/x.conf'], { stderr: e }), 1);
  assert.match(e.text(), /cannot read \/nonexistent\/x\.conf/);
  const e2 = out();
  assert.equal(await main([], { stderr: e2, deps: { loadConfig: () => parseConfig('database = pg') } }), 1);
  assert.match(e2.text(), /needs 'conninfo-file'/);
  const e3 = out();
  assert.equal(await main([], { stderr: e3, deps: { loadConfig: () => parseConfig('database = sqlite3\nsqlite-file = /d\nkarictl-config = /k'), checkWorkDir: () => 'work-dir /w has mode 0755, it must be 0700' } }), 1);
  assert.match(e3.text(), /must be 0700/);
});

const GOOD = (dir) => `database = sqlite3\nsqlite-file = ${dir}/p.sqlite3\nkarictl-config = /k.conf\nwork-dir = ${dir}\nkaridns-signzone = /sz\nkaridns-zone = /kz\nkaricheck = /kc\nkarictl = /kctl`;

function fakeRun(over = {}) {
  const calls = [];
  const run = async (file, args, opts) => {
    calls.push([file, args, opts.fd3]);
    const key = file === '/sz' && args[0] === 'key' ? '/sz key' : file;
    if (over[key]) return over[key];
    // karidns-signzone key dnskey: the answer for the ML-DSA-44 key of the draft (an OpenSSL 3.5 host)
    if (key === '/sz key') return { code: 0, stdout: '{"algorithm":18,"tag":59829,"flags":257,"warnings":0,"dnskey":"257 3 18 AQID"}\n', stderr: '', spawnError: null };
    const text = { '/sz': 'karidns-signzone 0.8.0', '/kz': 'karidns-zone 0.6.0 (drivers: sqlite3, postgresql)', '/kc': 'karicheck 0.6.0', '/kctl': 'karictl 0.6.0' }[file];
    return { code: 0, stdout: `${text}\nmore\n`, stderr: '', spawnError: null };
  };
  return { run, calls };
}
const goodStat = { isDirectory: () => true, uid: process.getuid?.() ?? 0, mode: 0o40700 };

test('--check: the tools, the files; nothing is changed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-cli-'));
  try {
    fs.writeFileSync(path.join(dir, 'p.sqlite3'), '');
    fs.chmodSync(path.join(dir, 'p.sqlite3'), 0o660);   // group access is the documented setup (shared with the loader)
    const f = fakeRun();
    const r = await checkSetup(parseConfig(GOOD(dir)), { run: f.run, st: { work: goodStat } });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.warnings, []);
    assert.ok(r.notes.some((n) => /^karidns-signzone \(\/sz\): karidns-signzone 0\.8\.0$/.test(n)));
    assert.ok(r.notes.includes('algorithm 18 (MLDSA44): karidns-signzone can sign with it'));
    assert.ok(r.notes.some((n) => /^karidns-zone .*drivers: sqlite3/.test(n)));
    assert.ok(r.notes.some((n) => /^karictl /.test(n)));
    assert.ok(r.notes.some((n) => /^sqlite-file .*: fine$/.test(n)));
    assert.deepEqual(f.calls.map((c) => c[0]), ['/sz', '/kz', '/kc', '/kctl', '/sz']);
    assert.deepEqual(f.calls[0][1], ['--version']);
    // the probe of algorithm 18: the published example key of draft-westerbaan-dnssec-mldsa-04, on descriptor 3
    assert.deepEqual(f.calls[4][1], ['key', 'dnskey', '--keys-fd', '3']);
    assert.match(f.calls[4][2], /^257 0 1 \d+\nPrivate-key-format: v1\.3\nAlgorithm: 18 \(MLDSA44\)\nPrivateKey: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n\n$/);
    assert.equal(MLDSA44_PROBE.tag, 59829);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('--check: a SQLite3 file other users can read is a problem (audit M8; refused since 0.7, review W1-L3)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-cli-'));
  try {
    fs.writeFileSync(path.join(dir, 'p.sqlite3'), '');
    const r = await checkSetup(parseConfig(GOOD(dir)), { run: fakeRun().run, st: { work: goodStat, sqlite: () => ({ mode: 0o100604 }) } });
    const f = path.join(dir, 'p.sqlite3');
    assert.deepEqual(r.problems, [`sqlite-file ${f} has mode 0604: other users can read the signing keys in it; remove their access: chmod o-rwx ${f}`]);
    assert.deepEqual(r.warnings, []);
    assert.ok(!r.notes.some((n) => /^sqlite-file /.test(n)));
    // group access is the documented setup (the loader reads the file through a group)
    const g = await checkSetup(parseConfig(GOOD(dir)), { run: fakeRun().run, st: { work: goodStat, sqlite: () => ({ mode: 0o100660 }) } });
    assert.deepEqual(g.problems, []);
    assert.ok(g.notes.includes(`sqlite-file ${f}: fine`));
    // a file that cannot be examined: nothing here (the start and access() report it)
    assert.equal(sqliteModeProblem('/nonexistent/p.sqlite3'), null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('--check: every problem is named', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-cli-'));
  try {
    // the configuration itself
    assert.ok((await checkSetup(parseConfig('database = pg'), {})).problems[0].includes('conninfo-file'));
    // work-dir, sqlite-file missing, a tool that does not start, one that exits 1, a karidns-zone without the driver, an old Node
    const f = fakeRun({
      '/sz': { code: null, stdout: '', stderr: '', spawnError: 'spawn /sz ENOENT' },
      '/kz': { code: 0, stdout: 'karidns-zone 0.6.0 (drivers: postgresql)\n', stderr: '', spawnError: null },
      '/kctl': { code: 1, stdout: '', stderr: 'karictl 0.6.0 usage\n', spawnError: null },
    });
    const r = await checkSetup(parseConfig(GOOD(dir)), { run: f.run, st: { work: { ...goodStat, mode: 0o40755 } }, nodeVersion: '20.1.0' });
    const text = r.problems.join('\n');
    assert.match(text, /must be 0700/);
    assert.match(text, /Node 22\.13 or newer \(this is 20\.1\.0\)/);
    // 0.7 (external audit F-69): the minor version counts too (node:sqlite came in 22.13)
    for (const [v, bad] of [['22.12.0', true], ['22.13.0', false], ['23.0.0', false]]) {
      const rv = await checkSetup(parseConfig(GOOD(dir)), { run: f.run, st: { work: { ...goodStat, mode: 0o40755 } }, nodeVersion: v });
      assert.equal(rv.problems.some((p) => /Node 22\.13 or newer/.test(p)), bad, v);
    }
    assert.match(text, /sqlite-file .*p\.sqlite3: ENOENT/);
    assert.match(text, /karidns-signzone \(\/sz\): spawn .* ENOENT/);
    assert.ok(!f.calls.some((c) => c[0] === '/sz' && c[1][0] === 'key'), 'no probe of algorithm 18 with a karidns-signzone that does not start');
    const e1 = await checkSetup(parseConfig(GOOD(dir)), { run: fakeRun({ '/sz': { code: 1, stdout: '', stderr: '', spawnError: null } }).run, st: { work: goodStat } });
    assert.ok(e1.problems.includes('karidns-signzone (/sz): exit status 1'));
    assert.match(text, /karidns-zone has no sqlite3 driver/);
    assert.ok(!/karictl \(/.test(text), 'karictl prints its usage and exits 1: it is there');
    assert.equal(r.notes.some((n) => /^karictl /.test(n)), true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('--check: algorithm 18 that cannot be used (OpenSSL older than 3.5, G1-D4) is a warning, not a problem; a karidns-signzone without key dnskey a problem; the obsolete bind-tools a warning', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-cli-'));
  try {
    fs.writeFileSync(path.join(dir, 'p.sqlite3'), '');
    fs.chmodSync(path.join(dir, 'p.sqlite3'), 0o660);
    const w = async (answer, conf = GOOD(dir)) => {
      const r = await checkSetup(parseConfig(conf), { run: fakeRun({ '/sz key': { code: 0, stdout: '', stderr: '', spawnError: null, ...answer } }).run, st: { work: goodStat } });
      assert.deepEqual(r.problems, []);
      assert.ok(!r.notes.some((n) => /^algorithm 18/.test(n)));
      return r.warnings;
    };
    assert.deepEqual(await w({ stdout: '{"error":"this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)"}\n' }),
      ['algorithm 18 (MLDSA44) cannot be used here, key requests for it fail: this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)']);
    assert.deepEqual(await w({ stdout: '{"algorithm":18,"tag":1,"flags":257,"dnskey":"257 3 18 AQID"}\n' }), ['algorithm 18 (MLDSA44) cannot be used here, key requests for it fail: key tag 1, not 59829']);
    // L2 (0.8): a karidns-signzone that refuses `key dnskey` (made before 0.8: a usage error) or does not answer it is a problem: the signer could read no key
    const p = async (answer) => {
      const r = await checkSetup(parseConfig(GOOD(dir)), { run: fakeRun({ '/sz key': { code: 0, stdout: '', stderr: '', spawnError: null, ...answer } }).run, st: { work: goodStat } });
      assert.ok(!r.warnings.some((x) => /^algorithm 18/.test(x)) && !r.notes.some((n) => /^algorithm 18/.test(n)));
      return r.problems;
    };
    const tail = ': the signer needs the karidns-signzone of its release (0.8 or later)';
    assert.deepEqual(await p({ code: 1, stderr: "karidns-signzone: key needs import or export\nTry 'karidns-signzone --help'.\n" }),
      [`karidns-signzone (/sz) does not answer "key dnskey" (karidns-signzone: key needs import or export\nTry 'karidns-signzone --help'.)${tail}`]);
    assert.deepEqual(await p({ code: 1 }), [`karidns-signzone (/sz) does not answer "key dnskey" (exit status 1)${tail}`]);
    assert.deepEqual(await p({ code: null, spawnError: 'spawn EAGAIN' }), [`karidns-signzone (/sz) does not answer "key dnskey" (spawn EAGAIN)${tail}`]);
    assert.deepEqual(await p({ stdout: 'garbage\n' }), [`karidns-signzone (/sz) does not answer "key dnskey" (exit status 0)${tail}`]);
    assert.deepEqual(await p({ stdout: '' }), [`karidns-signzone (/sz) does not answer "key dnskey" (exit status 0)${tail}`]);
    // the answer of karidns-signzone 0.8 has the sandbox it read the key in (a field parseKeyInfo does not need)
    assert.deepEqual(await w({ stdout: '{"error":"this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)","sandbox":"capsicum"}\n' }),
      ['algorithm 18 (MLDSA44) cannot be used here, key requests for it fail: this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)']);
    // 0.8: bind-tools is read and ignored with a warning (karidns-signer runs no BIND tool)
    const r = await checkSetup(parseConfig(`${GOOD(dir)}\nbind-tools = /usr/local/bin`), { run: fakeRun().run, st: { work: goodStat } });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.warnings, ['line 9: bind-tools: karidns-signer runs no BIND tool since 0.8 (karidns-signzone makes the keys and the signatures): the setting is ignored, remove it']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('--check for PostgreSQL: the conninfo file, no karictl', async () => {
  const f = fakeRun({ '/kz': { code: 0, stdout: 'karidns-zone 0.6.0 (drivers: postgresql)\n', stderr: '', spawnError: null } });
  const pg = parseConfig('database = pg\nconninfo-file = /ci\nwork-dir = /w\nkaridns-signzone = /sz\nkaridns-zone = /kz\nkaricheck = /kc');
  // (the real readPrivateFile over a file in memory: opened once, the checks on the descriptor, read from it)
  const at = (mode, text = 'host=/tmp dbname=k') => (file, o) => readPrivateFile(file, {
    ...o, fsx: { openSync: () => 5, closeSync: () => {}, fstatSync: () => ({ isFile: () => true, uid: process.getuid?.() ?? 0, mode: 0o100000 | mode }), readFileSync: (fd) => { assert.equal(fd, 5); return text; } },
  });
  const r = await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: at(0o600) });
  assert.deepEqual(r.problems, []);
  assert.ok(r.notes.some((n) => /^conninfo-file \/ci: fine$/.test(n)));
  assert.ok(!f.calls.some((c) => c[0] === '/kctl'));
  const bad = await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: at(0o644) });
  assert.deepEqual(bad.problems, ['/ci has mode 0644, it must be 0600 or 0400']);
  assert.ok(!bad.notes.some((n) => /conninfo-file/.test(n)));
  // a text that does not parse is a problem of --check now (the start refuses it); so is sslmode allow / prefer to another host (decision S-1, 0.7)
  const unparsed = await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: at(0o600, 'host=db.example.test nonsense') });
  assert.deepEqual(unparsed.problems, ["conninfo-file /ci: conninfo: '=' is expected after nonsense"]);
  const prefer = await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: at(0o400, 'host=db.example.test sslmode=prefer') });
  assert.deepEqual(prefer.problems, ['conninfo-file /ci: conninfo: sslmode=prefer to db.example.test would be plain text (karidns-signer does not negotiate TLS): use sslmode=disable for plain text on purpose, or require / verify-full']);
  assert.deepEqual(prefer.warnings, []);
  assert.deepEqual((await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: at(0o600, 'host=localhost sslmode=prefer') })).problems, [], 'local: still plain text, no refusal');
});

test('--check for PostgreSQL: the policies of the signer role must let it write ZONEMD (M2, 0.8)', async () => {
  const f = fakeRun({ '/kz': { code: 0, stdout: 'karidns-zone 0.6.0 (drivers: postgresql)\n', stderr: '', spawnError: null } });
  const pg = parseConfig('database = pg\nconninfo-file = /ci\nwork-dir = /w\nkaridns-signzone = /sz\nkaridns-zone = /kz\nkaricheck = /kc\nschema = zones');
  const seen = [];
  const chk = (answer) => checkSetup(pg, { run: f.run, st: { work: goodStat }, readPrivate: () => 'host=/tmp dbname=k', noticeColumn: async () => null, pgPolicy: async (s, conn) => { seen.push([s.schema, conn.database]); return answer; } });
  const fine = await chk(null);
  assert.deepEqual([fine.problems, seen[0]], [[], ['zones', 'k']]);
  assert.ok(fine.notes.includes('the policies of the signer\'s role on records: fine (ZONEMD included)'));
  assert.deepEqual((await chk({ problem: 'p' })).problems, ['p']);
  const none = await chk({ note: 'none to check' });
  assert.deepEqual([none.problems, none.warnings, none.notes.includes('none to check'), none.notes.some((n) => /ZONEMD included/.test(n))], [[], [], true, false]);
  const w = await chk({ warning: 'w' });
  assert.deepEqual([w.problems, w.warnings], [[], ['w']]);
  // a conninfo that does not parse: no connection is tried
  seen.length = 0;
  await checkSetup(pg, { run: f.run, st: { work: goodStat }, readPrivate: () => 'nonsense', noticeColumn: async () => null, pgPolicy: async () => { seen.push(1); return null; } });
  assert.deepEqual(seen, []);

  // signerPolicyProblem with a fake pg: the query, the schema, the answer
  const fake = (rows, { failConnect = false, failQuery = false } = {}) => {
    const log = [];
    class Client {
      constructor(o) { log.push(['new', o.host, o.connectionTimeoutMillis]); }
      on(ev, fn) { if (ev === 'error') fn(new Error('a late error of the socket: ignored, not thrown')); }
      async connect() { if (failConnect) throw new Error('connect ECONNREFUSED'); log.push(['connect']); }
      async query(q) { log.push(['query', q.slice(0, 40)]); if (failQuery && /pg_policy/.test(q)) throw new Error('permission denied'); return { rows }; }
      async end() { log.push(['end']); if (failConnect) throw new Error('not connected'); }
    }
    return { log, importPg: async () => ({ default: { Client } }) };
  };
  const ok = fake([{ name: 'karidns_signer_delete_s', expr: "(is_dnssec_type(type) OR (upper(btrim(type)) = 'ZONEMD'::text))" }]);
  assert.equal(await signerPolicyProblem({ schema: 'zones' }, { host: '/tmp' }, { importPg: ok.importPg }), null);
  assert.deepEqual(ok.log, [['new', '/tmp', 10000], ['connect'], ['query', 'SET search_path TO "zones"'], ['query', SIGNER_POLICIES_SQL.slice(0, 40)], ['end']]);
  const old = fake([{ name: 'karidns_signer_delete_s', expr: 'karidns_auth.is_dnssec_type(type)' }, { name: 'karidns_signer_insert_s', expr: null }, { name: 'karidns_signer_r_insert_s', expr: "x = 'ZONEMD'" }]);
  assert.deepEqual(await signerPolicyProblem({}, { host: '/tmp' }, { importPg: old.importPg }),
    { problem: "the row level security policies of the signer's role on records do not let it write ZONEMD (karidns_signer_delete_s, karidns_signer_insert_s; made before 0.8): apply db/karidns_ext.pgsql.sql again" });
  assert.ok(!old.log.some((l) => /search_path/.test(l[1] ?? '')), 'no schema: the search_path of the role');
  assert.deepEqual(await signerPolicyProblem({}, {}, { importPg: fake([], { failConnect: true }).importPg }), { warning: "the policies of the signer's role could not be read from the database: connect ECONNREFUSED" });
  assert.deepEqual(await signerPolicyProblem({}, {}, { importPg: fake([], { failQuery: true }).importPg }), { warning: "the policies of the signer's role could not be read from the database: permission denied" });
  assert.equal(await signerPolicyProblem({}, {}, { importPg: async () => ({ Client: class { on() {} async connect() {} async query() { return { rows: [{ name: 'p', expr: 'ZONEMD' }] }; } async end() {} } }) }), null, 'pg.Client (not pg.default.Client)');
  // no policy of the signer applies: nothing was checked, so it is never "fine (ZONEMD included)" (R2-N1); why there is none decides between a note and a warning
  const nopol = (rls) => signerPolicyProblem({}, {}, { importPg: async () => ({ Client: class { async connect() {} async query(q) { return { rows: q === SIGNER_RLS_SQL ? [rls] : [] }; } async end() {} } }) });
  assert.deepEqual(await nopol({ found: true, active: false }), { note: "the policies of the signer's role on records: none to check, row level security does not bind this role" });
  assert.match((await nopol({ found: true, active: true })).warning, /^row level security binds the signer's role on records, but no policy of karidns-signer applies to it: apply db\/karidns_signer_role\.pgsql\.sql/);
  assert.match((await nopol({ found: false, active: false })).warning, /^there is no table records on the search path of the signer's role: /);
  assert.match(SIGNER_POLICIES_SQL, /karidns_signer_\(r_\)\?\(insert\|delete\)_/);
  // the npm package pg itself (the default), against a port nobody listens on: a warning, not a problem
  assert.match((await signerPolicyProblem({}, { host: '127.0.0.1', port: 1, connectionTimeoutMillis: 5000 })).warning, /^the policies of the signer's role could not be read from the database: /);
});

test('--check and the start: a plain text connection to another host is a warning', async () => {
  const f = fakeRun({ '/kz': { code: 0, stdout: 'karidns-zone 0.6.0 (drivers: postgresql)\n', stderr: '', spawnError: null } });
  const pg = parseConfig('database = pg\nconninfo-file = /ci\nwork-dir = /w\nkaridns-signzone = /sz\nkaridns-zone = /kz\nkaricheck = /kc');
  const warnings = async (text) => (await checkSetup(pg, { run: f.run, st: { work: goodStat }, noticeColumn: async () => null, pgPolicy: async () => null, readPrivate: (file, o) => { assert.deepEqual([file, o.program], ['/ci', 'karidns-signer']); return text; } })).warnings;
  assert.deepEqual(await warnings('host=/tmp dbname=k'), []);
  assert.deepEqual(await warnings('host=db.example.test sslmode=verify-full'), []);
  assert.deepEqual(await warnings('host=db.example.test sslmode=disable'), ['the connection to the database at db.example.test is not encrypted (sslmode=disable); use sslmode=verify-full (require encrypts but does not check the server)']);
  assert.deepEqual(await warnings('host=db.example.test'), ['the connection to the database at db.example.test is not encrypted (no sslmode); use sslmode=verify-full (require encrypts but does not check the server)']);
  assert.deepEqual(await warnings('host=db.example.test nonsense'), []);
  const o = out();
  const e = out();
  const r = await main(['--check'], { stdout: o, stderr: e, deps: { loadConfig: () => pg, checkSetup: async () => ({ problems: [], notes: [], warnings: ['w1'] }) } });
  assert.equal(r, 0);
  assert.equal(e.text(), 'warning: w1\n');
  const warned = [];
  class FakeClient {
    on() {}

    async connect() {}

    async end() {}

    async query() { return { rows: [{ ok: true }] }; }
  }
  const open = (text, warn) => openDb(pg, { importPg: async () => ({ Client: FakeClient }), readPrivate: () => text, onFatal: () => {}, warn });
  await (await open('host=192.0.2.5 sslmode=disable', (m) => warned.push(m))).close();
  await (await open('host=127.0.0.2 sslmode=allow', (m) => warned.push(m))).close();
  await (await open('host=192.0.2.5')).close();
  assert.equal(warned.length, 1);
  assert.match(warned[0], /at 192\.0\.2\.5 is not encrypted \(sslmode=disable\)/);
  await assert.rejects(open('host=192.0.2.5 sslmode=allow'), /^Error: conninfo: sslmode=allow to 192\.0\.2\.5 would be plain text \(karidns-signer does not negotiate TLS\)/);
  const log = [];
  const proc = new EventEmitter();
  const deps = {
    loadConfig: () => parseConfig('database = sqlite3\nsqlite-file = /d\nkarictl-config = /k'),
    createLogger: () => ({ info: (m) => log.push(`info ${m}`), warn: (m) => log.push(`warn ${m}`), error: (m) => log.push(`error ${m}`), close: () => {} }),
    openDb: async (c, o) => { o.warn('plain'); return fakeDb(log); },
    checkWorkDir: () => null,
    wipeStale: () => [],
  };
  const p = main([], { proc, deps });
  while (!log.some((l) => /started/.test(l))) await new Promise((r2) => setTimeout(r2, 5));
  proc.emit('SIGTERM');
  assert.equal(await p, 0);
  assert.ok(log.includes('warn plain'));
});

test('--check through main: exit status and the output', async () => {
  const o = out();
  const e = out();
  const ok = await main(['--check'], { stdout: o, stderr: e, deps: { loadConfig: () => parseConfig('x = 1'.replace('x = 1', 'database = pg\nconninfo-file = /c')), checkSetup: async () => ({ problems: [], notes: ['a', 'b'] }) } });
  assert.equal(ok, 0);
  assert.equal(o.text(), 'ok: a\nok: b\nkaridns-signer: the configuration is fine\n');
  const o2 = out();
  const e2 = out();
  const bad = await main(['--check'], { stdout: o2, stderr: e2, deps: { loadConfig: () => parseConfig('database = pg\nconninfo-file = /c'), checkSetup: async () => ({ problems: ['p1'], notes: [] }) } });
  assert.equal(bad, 1);
  assert.equal(e2.text(), 'problem: p1\n');
  assert.match(o2.text(), /has problems/);
});

test('openDb: SQLite3 and PostgreSQL', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-open-'));
  try {
    const sqlite = await loadSqlite();
    const file = path.join(dir, 'p.sqlite3');
    const raw = new sqlite.DatabaseSync(file);
    raw.exec(fs.readFileSync(new URL('../../tests/db/pdns_schema.sqlite3.sql', import.meta.url), 'utf8'));
    raw.exec(fs.readFileSync(new URL('../../db/karidns_ext.sqlite3.sql', import.meta.url), 'utf8'));
    raw.close();
    const warned = [];
    const sqConf = parseConfig(`database = sqlite3\nsqlite-file = ${file}\nkarictl-config = /k`);
    // audit M8 (0.6.2), review W1-L3 (0.7): the file holds the signing keys; access for others is refused at the start (and by --check); it was a warning before
    await assert.rejects(openDb(sqConf, { importSqlite: async () => sqlite, warn: (m) => warned.push(m), statSqlite: () => ({ mode: 0o100644 }) }),
      { message: `sqlite-file ${file} has mode 0644: other users can read the signing keys in it; remove their access: chmod o-rwx ${file}` });
    const db = await openDb(sqConf, { importSqlite: async () => sqlite, warn: (m) => warned.push(m), statSqlite: () => ({ mode: 0o100640 }) });
    assert.equal(typeof db.dueZones, 'function');
    db.close();
    assert.deepEqual(warned, []);
    // 0.7: a file made before 0.7 (no karidns_signer_state.signed_generation) is refused, with the file to apply
    const raw2 = new sqlite.DatabaseSync(file);
    raw2.exec('ALTER TABLE karidns_signer_state DROP COLUMN signed_generation');
    raw2.close();
    await assert.rejects(openDb(sqConf, { importSqlite: async () => sqlite, warn: (m) => warned.push(m), statSqlite: () => ({ mode: 0o100640 }) }),
      /has no column signed_generation.*apply db\/karidns_ext\.sqlite3\.sql again, then db\/karidns_ext_signed_generation\.sqlite3\.sql once/);
    assert.deepEqual(warned, []);
    // PostgreSQL: a conninfo file that is not acceptable, then one that is
    const cfg = parseConfig('database = pg\nconninfo-file = /ci\nschema = ks');
    await assert.rejects(openDb(cfg, { readPrivate: () => { throw new Error('/ci has mode 0644, it must be 0600 or 0400'); } }), /mode 0644/);
    await assert.rejects(openDb(cfg), /^Error: cannot read \/ci: ENOENT$/, 'the real file: read once with its checks');
    const made = [];
    class FakeClient {
      constructor(o) { this.o = o; made.push(this); }
      on() {}
      async connect() {}
      async end() {}
      async query(t) { return { rows: [{ ok: true }] }; }
    }
    for (const pg of [{ Client: FakeClient }, { default: { Client: FakeClient } }]) {
      const d = await openDb(cfg, { importPg: async () => pg, readPrivate: () => "host=/tmp dbname=k user=signer\n", onFatal: () => {} });
      assert.equal(d.schema, 'ks');
      const { host, database, user } = made.at(-1).o;
      assert.deepEqual({ host, database, user }, { host: '/tmp', database: 'k', user: 'signer' });
      await d.close();
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

function fakeDb(log) {
  return {
    async changesStart() { return 'c'; },
    async catchUp() { return []; },
    async markDue() {},
    async dueZones() { return []; },
    async pendingRequests() { return []; },
    async signerZones() { return []; },
    async changesSince() { return { rows: [], cursor: 'c', gap: false }; },
    waitForChange() { return new Promise((r) => setTimeout(r, 5)); },
    wake() {},
    async close() { log.push('db closed'); },
  };
}

test('the daemon: starts, reads the configuration again on SIGHUP, stops on SIGTERM and SIGINT, closes the database', async () => {
  for (const sig of ['SIGTERM', 'SIGINT']) {
    const log = [];
    const proc = new EventEmitter();
    const wipeArgs = [];
    let loads = 0;
    const deps = {
      loadConfig: () => {
        loads++;
        if (loads === 3) throw new Error('syntax error in line 2');
        if (loads === 4) return parseConfig('database = sqlite3');            // parses, but is not a configuration
        // (0.8: an obsolete key is a warning in the log, at the start and at every SIGHUP)
        return parseConfig('database = sqlite3\nsqlite-file = /d\nkarictl-config = /k\nworkers = 1\nbind-tools = /usr/local/bin');
      },
      createLogger: () => ({ info: (m) => log.push(`info ${m}`), warn: (m) => log.push(`warn ${m}`), error: (m) => log.push(`error ${m}`), close: () => log.push('log closed') }),
      openDb: async () => fakeDb(log),
      checkWorkDir: () => null,
      wipeStale: (...a) => { wipeArgs.push(a); return ['x.test.1.1']; },
    };
    const p = main(['-c', '/c.conf'], { proc, deps, stdout: out(), stderr: out() });
    while (!log.some((l) => /started/.test(l))) await new Promise((r) => setTimeout(r, 5));
    proc.emit('SIGHUP');
    proc.emit('SIGHUP');                           // this one fails to parse: logged, the old settings stay
    proc.emit('SIGHUP');                           // this one parses but is no configuration (no sqlite-file): refused as well
    proc.emit(sig);
    assert.equal(await p, 0);
    assert.ok(log.some((l) => l.includes(`karidns-signer ${VERSION} started (sqlite3, 1 worker(s))`)));
    assert.ok(log.some((l) => /wiped 1 work directory/.test(l)));
    assert.deepEqual(wipeArgs, [['/var/db/karidns-signer/work', { maxAgeMs: (1800 * 2 + 3600) * 1000 }]], 'a directory of a live pid that nothing has written to for twice the timeout and an hour is a dead signer (H7-S4)');
    assert.ok(log.some((l) => /configuration read again/.test(l)));
    assert.equal(log.filter((l) => /^warn line 5: bind-tools: karidns-signer runs no BIND tool since 0\.8/.test(l)).length, 2, 'at the start and at the SIGHUP that was read');
    assert.ok(log.some((l) => /error the configuration was not read: syntax error in line 2/.test(l)));
    assert.ok(log.some((l) => /error the configuration was not read: .*needs 'sqlite-file'/.test(l)));
    assert.ok(log.some((l) => /stopping: the running zones are finished first/.test(l)));
    assert.deepEqual(log.slice(-3), ['db closed', 'info stopped', 'log closed']);
    assert.equal(proc.listenerCount('SIGTERM') + proc.listenerCount('SIGHUP') + proc.listenerCount('SIGINT'), 0, 'the handlers are removed');
  }
});

test('the daemon: a fatal database error ends it with status 1', async () => {
  const log = [];
  const proc = new EventEmitter();
  let fatal;
  const deps = {
    loadConfig: () => parseConfig('database = sqlite3\nsqlite-file = /d\nkarictl-config = /k'),
    createLogger: () => ({ info: (m) => log.push(`info ${m}`), warn: () => {}, error: (m) => log.push(`error ${m}`), close: () => {} }),
    openDb: async (c, o) => { fatal = o.onFatal; return fakeDb(log); },
    checkWorkDir: () => null,
    wipeStale: () => [],
  };
  const p = main([], { proc, deps });
  while (!log.some((l) => /started/.test(l))) await new Promise((r) => setTimeout(r, 5));
  fatal(new Error('connection lost'));
  assert.equal(await p, 1);
  assert.ok(log.some((l) => /error fatal: connection lost/.test(l)));
});

test('the daemon: a database that cannot be opened, a daemon that cannot start', async () => {
  const log = [];
  const base = {
    loadConfig: () => parseConfig('database = sqlite3\nsqlite-file = /d\nkarictl-config = /k'),
    createLogger: () => ({ info: () => {}, warn: () => {}, error: (m) => log.push(m), close: () => log.push('closed') }),
    checkWorkDir: () => null,
    wipeStale: () => [],
  };
  assert.equal(await main([], { proc: new EventEmitter(), deps: { ...base, openDb: async () => { throw new Error('no such file'); } } }), 1);
  assert.deepEqual(log, ['cannot open the database: no such file', 'closed']);
  log.length = 0;
  const db = fakeDb(log);
  db.changesStart = async () => { throw new Error('cannot start'); };
  assert.equal(await main([], { proc: new EventEmitter(), deps: { ...base, openDb: async () => db } }), 1);
  assert.ok(log.includes('fatal: cannot start'));
  assert.ok(log.includes('db closed'));
});

test('--check: a database without karidns_signer_state.last_warning (made before 0.8) is a warning that names the file to apply', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-nc-'));
  try {
    const file = path.join(dir, 'p.sqlite3');
    const { DatabaseSync } = await loadSqlite();
    const db = new DatabaseSync(file);
    const ask = () => noticeColumnWarning({ database: 'sqlite3', 'sqlite-file': file }, null);
    assert.equal(await ask(), null, 'no table: the start says so');
    db.exec('CREATE TABLE karidns_signer_state (domain_id INTEGER PRIMARY KEY, last_error TEXT)');
    assert.match(await ask(), /^karidns_signer_state has no column last_warning: .* apply db\/karidns_ext_last_warning\.sqlite3\.sql once, then restart the signer$/);
    db.exec(fs.readFileSync(new URL('../../db/karidns_ext_last_warning.sqlite3.sql', import.meta.url), 'utf8'));
    assert.equal(await ask(), null);
    db.close();
    assert.equal(await noticeColumnWarning({ database: 'sqlite3', 'sqlite-file': path.join(dir, 'none') }, null), null);
    // checkSetup() has it among the warnings, with both databases
    const sq = await checkSetup(parseConfig(`database = sqlite3\nsqlite-file = ${file}\nwork-dir = ${dir}\nkarictl-config = /k`), { run: async () => ({ code: 0, stdout: 'sqlite3', stderr: '', spawnError: null }), st: { work: goodStat }, noticeColumn: async (s) => `N ${s.database}` });
    assert.ok(sq.warnings.includes('N sqlite3'), JSON.stringify(sq));
    const p = await checkSetup(parseConfig('database = pg\nconninfo-file = /ci\nwork-dir = /w'), { run: async () => ({ code: 0, stdout: 'postgresql', stderr: '', spawnError: null }), readPrivate: () => 'host=/tmp dbname=k', pgPolicy: async () => null, noticeColumn: async (s, c) => `N ${s.database} ${c.database}` });
    assert.ok(p.warnings.includes('N pg k'), JSON.stringify(p));
  } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }); }
  // PostgreSQL
  const log = [];
  const pg = (rows, fail) => ({ importPg: async () => ({ default: { Client: class { on(ev, fn) { fn(new Error('late')); } async connect() { if (fail) throw new Error('refused'); } async query(q) { log.push(q); return { rows }; } async end() { if (fail) throw new Error('not connected'); } } } }) });
  assert.match(await noticeColumnWarning({ database: 'pg', schema: 'zones' }, {}, pg([{ missing: true }])), /apply db\/karidns_ext\.pgsql\.sql again, then restart the signer$/);
  assert.equal(log[0], 'SET search_path TO "zones"');
  assert.equal(await noticeColumnWarning({ database: 'pg' }, {}, pg([{ missing: false }])), null);
  assert.equal(await noticeColumnWarning({ database: 'pg' }, {}, pg([], true)), null);
  assert.equal(await noticeColumnWarning({ database: 'pg' }, { host: '127.0.0.1', port: 1, connectionTimeoutMillis: 5000 }), null);
});

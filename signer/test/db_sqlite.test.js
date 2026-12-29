// The SQLite3 side against a real database file with the PowerDNS schema and db/karidns_ext.sqlite3.sql.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { SqliteDb, acquireFileLock, lockHolderPid } from '../lib/db_sqlite.js';
import { loadSqlite } from '../../node/lib/sqlite.js';

const sqlite = await loadSqlite();
const SCHEMA = [new URL('../../tests/db/pdns_schema.sqlite3.sql', import.meta.url), new URL('../../db/karidns_ext.sqlite3.sql', import.meta.url)];

function fresh(opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-sq-'));
  const file = path.join(dir, 'p.sqlite3');
  const raw = new sqlite.DatabaseSync(file);
  for (const s of SCHEMA) raw.exec(fs.readFileSync(s, 'utf8'));
  raw.exec("INSERT INTO domains (name, type) VALUES ('a.test', 'NATIVE'), ('b.test', 'NATIVE'), ('c.test', 'NATIVE')");
  raw.exec('PRAGMA foreign_keys = ON');
  const db = new SqliteDb({ file, sqlite, ...(opts.realSleep ? { busyMs: opts.busyMs } : { sleepFn: async () => {} }) });          // (realSleep: the waits of a busy database are timers)
  db.open();
  return { dir, file, raw, db, done: () => { db.close(); raw.close(); rmDir(dir); } };
}
// Windows keeps SQLite files open a little longer; a left-over temporary directory is not a failure of the test
const rmDir = (d) => { try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }); } catch (e) { if (process.platform !== "win32") throw e; } };
const id = (raw, n) => raw.prepare('SELECT id FROM domains WHERE name = ?').get(n).id;

// A process of its own that takes the lock and holds it until it is killed (the lock is the kernel's, per process: the test must not be the holder
// when it looks at the file, see lockHolderPid)
const HOLDER = `
import { acquireFileLock } from ${JSON.stringify(new URL('../lib/db_sqlite.js', import.meta.url).href)};
import { loadSqlite } from ${JSON.stringify(new URL('../../node/lib/sqlite.js', import.meta.url).href)};
const sqlite = await loadSqlite();
try { acquireFileLock(process.env.KS_LOCK_FILE, { sqlite }); console.log('locked'); } catch (e) { console.log('refused ' + e.message); process.exit(3); }
setInterval(() => {}, 1000);
`;
const startHolder = (file) => new Promise((resolve) => {
  const child = spawn(process.execPath, ['--input-type=module', '-e', HOLDER], { env: { ...process.env, KS_LOCK_FILE: file }, stdio: ['ignore', 'pipe', 'ignore'] });
  let out = '';
  child.stdout.on('data', (d) => { out += d; if (out.includes('\n')) resolve({ child, line: out.trim() }); });
  child.on('exit', () => resolve({ child, line: out.trim() }));
});
const killed = (child) => new Promise((resolve) => { child.once('exit', resolve); child.kill('SIGKILL'); });

test('one signer per database file: the lock is the kernel\'s and goes with its holder, even after SIGKILL', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-lock-'));
  try {
    const f = path.join(dir, 'x.lock');
    const a = await startHolder(f);
    assert.equal(a.line, 'locked');
    assert.throws(() => acquireFileLock(f, { sqlite }), new RegExp(`another karidns-signer \\(pid ${a.child.pid}\\) works on this database: .*x\\.lock is locked`));
    const b = await startHolder(f);                                          // another process is refused as well
    assert.match(b.line, /^refused another karidns-signer/);
    await killed(a.child);                                                   // no clean-up by the holder: the kernel drops the lock
    const rel = acquireFileLock(f, { sqlite, pid: 4242 });
    rel();
    rel();                                                                   // twice is harmless
    assert.ok(fs.existsSync(f));                                             // the file stays (never removed)
    assert.equal(lockHolderPid(f), 4242);                                    // the pid of the last holder, for the message
    const rel2 = acquireFileLock(f, { sqlite });                             // released: taken again
    rel2();
    assert.equal(lockHolderPid(path.join(dir, 'none')), 0);
    fs.writeFileSync(path.join(dir, 'short'), 'x');
    assert.equal(lockHolderPid(path.join(dir, 'short')), 0);
  } finally { rmDir(dir); }
});

test('a 0.6.x lock file (a pid as text, even of a live process) does not block the start; it becomes the lock file', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-lock-'));
  try {
    const f = path.join(dir, 'x.lock');
    fs.writeFileSync(f, `${process.ppid}\n`);                               // a live process that is not a signer
    const rel = acquireFileLock(f, { sqlite, pid: 77 });
    rel();
    assert.equal(lockHolderPid(f), 77);
    fs.writeFileSync(f, 'x'.repeat(5000));                                   // any other file that is not a database
    acquireFileLock(f, { sqlite })();
    const a = await startHolder(f);                                          // and it locks like one made new
    assert.equal(a.line, 'locked');
    assert.throws(() => acquireFileLock(f, { sqlite }), /another karidns-signer/);
    await killed(a.child);
  } finally { rmDir(dir); }
});

test('the lock file cannot be made: the message says what is needed', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-lock-'));
  try {
    assert.throws(() => acquireFileLock(path.join(dir, 'no/such/dir/x.lock'), { sqlite }), /cannot take the lock file .*x\.lock: .*write access to the directory/);
    if (process.platform !== 'win32' && process.getuid?.() !== 0) {             // root writes into a read-only directory anyway
      const ro = path.join(dir, 'ro');
      fs.mkdirSync(ro, 0o500);
      try {
        assert.throws(() => acquireFileLock(path.join(ro, 'x.lock'), { sqlite }), /cannot take the lock file .*write access to the directory/);
      } finally { fs.chmodSync(ro, 0o700); }
      const rof = path.join(dir, 'theirs.lock');                                // a lock file left by a run as another user: not writable
      acquireFileLock(rof, { sqlite })();
      fs.chmodSync(rof, 0o444);
      assert.throws(() => acquireFileLock(rof, { sqlite }), /cannot take the lock file .*theirs\.lock: .*chmod u\+w it, or remove it while no signer runs/);
    }
    const bad = { DatabaseSync: class { constructor() { throw Object.assign(new Error('disk I/O error'), { errcode: 10 }); } } };
    assert.throws(() => acquireFileLock(path.join(dir, 'y.lock'), { sqlite: bad }), /cannot take the lock file .*y\.lock: disk I\/O error$/);
    const notdb = { DatabaseSync: class { constructor() { throw Object.assign(new Error('file is not a database'), { errcode: 26 }); } } };
    assert.throws(() => acquireFileLock(path.join(dir, 'z.lock'), { sqlite: notdb }), /cannot take the lock file .*z\.lock: file is not a database/);
    assert.equal(fs.statSync(path.join(dir, 'z.lock')).size, 0);              // made here (exclusively), then the "0.6.x file" emptied once
    fs.writeFileSync(path.join(dir, 'z.lock'), 'old');
    assert.throws(() => acquireFileLock(path.join(dir, 'z.lock'), { sqlite: notdb }), /cannot take the lock file .*z\.lock: file is not a database/);
    assert.equal(fs.statSync(path.join(dir, 'z.lock')).size, 0);
  } finally { rmDir(dir); }
});

// The directory of the database may be writable by another account: the lock path is not trusted (0.7)
test('the lock path: a link, a directory, a FIFO, a file of another user or a hard link is refused and left as it is', { skip: process.platform === 'win32' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-lock-'));
  try {
    const p = (n) => path.join(dir, n);
    // a symbolic link to a file that is not a database: the target is not truncated
    fs.writeFileSync(p('plain.txt'), 'keep me\n');
    fs.symlinkSync(p('plain.txt'), p('l1.lock'));
    assert.throws(() => acquireFileLock(p('l1.lock'), { sqlite }), /cannot take the lock file .*l1\.lock: it is a symbolic link/);
    assert.equal(fs.readFileSync(p('plain.txt'), 'utf8'), 'keep me\n');
    // a dangling link: nothing is created at its target
    fs.symlinkSync(p('made'), p('l0.lock'));
    assert.throws(() => acquireFileLock(p('l0.lock'), { sqlite }), /it is a symbolic link/);
    assert.equal(fs.existsSync(p('made')), false);
    // a symbolic link to a SQLite database (the zone database, the WebAdmin's): not opened, not locked, not written
    const other = p('other.sqlite3');
    const o = new sqlite.DatabaseSync(other);
    o.exec('CREATE TABLE t (x)');
    o.close();
    fs.symlinkSync(other, p('l2.lock'));
    assert.throws(() => acquireFileLock(p('l2.lock'), { sqlite }), /it is a symbolic link/);
    const holder = await startHolder(other);                                  // another process can lock it at once: we hold nothing on it
    assert.equal(holder.line, 'refused cannot take the lock file ' + other + ': it is a database with tables, not a lock file');
    const ro = new sqlite.DatabaseSync(other);
    assert.equal(ro.prepare('PRAGMA user_version').get().user_version, 0);
    ro.close();
    // a directory, a FIFO (no hang), a hard link, a file of another user
    fs.mkdirSync(p('d.lock'));
    assert.throws(() => acquireFileLock(p('d.lock'), { sqlite }), /it is a directory/);
    execFileSync('mkfifo', [p('f.lock')]);
    assert.throws(() => acquireFileLock(p('f.lock'), { sqlite }), /it is not a regular file/);
    assert.equal(lockHolderPid(p('f.lock')), 0);
    assert.equal(lockHolderPid(p('l2.lock')), 0);                             // not read through a link either
    fs.writeFileSync(p('h.lock'), '');
    fs.linkSync(p('h.lock'), p('h2'));
    assert.throws(() => acquireFileLock(p('h.lock'), { sqlite }), /it has 2 hard links/);
    fs.writeFileSync(p('u.lock'), '');
    const me = process.geteuid();
    assert.throws(() => acquireFileLock(p('u.lock'), { sqlite, euid: me + 1 }), new RegExp(`it belongs to uid ${me}, not to the signer's user \\(uid ${me + 1}\\): chown it`));
    assert.equal(fs.statSync(p('u.lock')).size, 0);
    // a new lock file is made here, 0600
    acquireFileLock(p('n.lock'), { sqlite })();
    assert.equal(fs.statSync(p('n.lock')).mode & 0o777, 0o600);
  } finally { rmDir(dir); }
});

test('the lock path swapped between the check and SQLite\'s open: refused, the other file is not written', { skip: process.platform === 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-lock-'));
  try {
    const p = (n) => path.join(dir, n);
    const other = p('other.sqlite3');
    const o = new sqlite.DatabaseSync(other);
    o.exec('CREATE TABLE t (x)');
    o.exec('PRAGMA journal_mode = WAL');                                      // (as a shared zone database may be: a journal_mode change would rewrite it)
    o.close();
    const userVersion = () => {
      const d = new sqlite.DatabaseSync(other);
      try { return `${d.prepare('PRAGMA user_version').get().user_version}/${d.prepare('PRAGMA journal_mode').get().journal_mode}`; } finally { d.close(); }
    };
    // swapped for a link and left so: the second look sees it
    const swapStay = { DatabaseSync: class { constructor(f) { fs.renameSync(f, `${f}.moved`); fs.symlinkSync(other, f); return new sqlite.DatabaseSync(f); } } };
    assert.throws(() => acquireFileLock(p('a.lock'), { sqlite: swapStay }), /cannot take the lock file .*a\.lock: it was replaced while it was opened/);
    assert.equal(userVersion(), '0/wal');
    // swapped and put back before the second look: the file SQLite opened has tables, so it is not a lock file
    const swapBack = { DatabaseSync: class { constructor(f) {
      fs.renameSync(f, `${f}.moved`); fs.symlinkSync(other, f);
      const d = new sqlite.DatabaseSync(f);
      fs.unlinkSync(f); fs.renameSync(`${f}.moved`, f);
      return d;
    } } };
    assert.throws(() => acquireFileLock(p('b.lock'), { sqlite: swapBack }), /cannot take the lock file .*b\.lock: it is a database with tables, not a lock file/);
    assert.equal(userVersion(), '0/wal');
    assert.throws(() => acquireFileLock(p('gone.lock'), { sqlite: { DatabaseSync: class { constructor(f) { fs.unlinkSync(f); return new sqlite.DatabaseSync(':memory:'); } } } }),
      /gone\.lock: it was replaced while it was opened \(ENOENT/);
    // a 0.6.x file swapped before it is emptied: the new file is not truncated
    fs.writeFileSync(p('c.lock'), '123\n');
    const notdbSwap = { DatabaseSync: class { constructor(f) {
      fs.renameSync(f, `${f}.moved`); fs.writeFileSync(f, 'not ours\n');
      throw Object.assign(new Error('file is not a database'), { errcode: 26 });
    } } };
    assert.throws(() => acquireFileLock(p('c.lock'), { sqlite: notdbSwap }), /c\.lock: it was replaced while it was opened/);
    assert.equal(fs.readFileSync(p('c.lock'), 'utf8'), 'not ours\n');
    const notdbGone = { DatabaseSync: class { constructor(f) { fs.unlinkSync(f); throw Object.assign(new Error('file is not a database'), { errcode: 26 }); } } };
    fs.writeFileSync(p('e.lock'), '123\n');
    assert.throws(() => acquireFileLock(p('e.lock'), { sqlite: notdbGone }), /e\.lock: ENOENT/);
    fs.writeFileSync(p('plain.txt'), '');                                     // a path through a file: lstat fails with ENOTDIR
    assert.throws(() => acquireFileLock(path.join(p('plain.txt'), 'x.lock'), { sqlite }), /cannot take the lock file .*x.lock: ENOTDIR/);
  } finally { rmDir(dir); }
});

test('open: the lock file, the tables; close releases the lock', () => {
  const t = fresh();
  try {
    assert.ok(fs.existsSync(`${t.file}.signer.lock`));
    t.db.close();
    t.db.close();
    t.db.open();
  } finally { t.done(); }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-sq-'));
  try {
    const file = path.join(dir, 'empty.sqlite3');
    new sqlite.DatabaseSync(file).close();
    const db = new SqliteDb({ file, sqlite });
    assert.throws(() => db.open(), /table karidns_signer_state does not exist/);
    acquireFileLock(`${file}.signer.lock`, { sqlite })();                    // the failed open released it
  } finally { rmDir(dir); }
});

test('a second signer in the same process is refused too (SQLite keeps the locks of one process apart)', () => {
  const t = fresh();
  try {
    const second = new SqliteDb({ file: t.file, sqlite });
    assert.throws(() => second.open(), /another karidns-signer/);
  } finally { t.done(); }
});

test('metadata, keys', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    assert.deepEqual(await t.db.getMeta(a), { signer: false, presigned: false, nsec3param: null });
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${a}, 'presigned', '1'), (${a}, 'NSEC3PARAM', '1 0 0 -'), (${a}, 'X-KARIDNS-SIGNER', '1'), (${a}, 'ALLOW-AXFR-FROM', 'AUTO-NS')`);
    assert.deepEqual(await t.db.getMeta(a), { signer: true, presigned: true, nsec3param: '1 0 0 -' });
    assert.deepEqual(await t.db.getKeys(a), []);
    t.raw.exec(`INSERT INTO cryptokeys (domain_id, flags, active, published, content) VALUES (${a}, 257, 1, 1, 'K1'), (${a}, 256, 0, NULL, 'K2'), (${a}, 256, NULL, 0, 'K3')`);
    const keys = await t.db.getKeys(a);
    assert.deepEqual(keys.map((k) => [k.flags, k.active, k.published, k.content]), [[257, true, true, 'K1'], [256, false, true, 'K2'], [256, false, false, 'K3']]);
    t.raw.exec("UPDATE domainmetadata SET content = '0' WHERE kind = 'X-KARIDNS-SIGNER'");
    assert.equal((await t.db.getMeta(a)).signer, false);
  } finally { t.done(); }
});

test('insertKeys: active and published, in one transaction, and the write id (the log rows of the INSERT are ours)', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    const before = t.raw.prepare('SELECT coalesce(max(seq), 0) AS m FROM karidns_changes').get().m;
    const w = await t.db.insertKeys(a, [{ flags: 257, content: 'KSK' }, { flags: 256, content: 'ZSK' }]);
    assert.equal(w.xid, null);
    assert.equal(w.seq_first, before + 1);
    assert.equal(w.seq_last, t.raw.prepare('SELECT max(seq) AS m FROM karidns_changes').get().m);
    assert.ok(w.seq_last >= w.seq_first);
    const keys = await t.db.getKeys(a);
    assert.deepEqual(keys.map((k) => [k.flags, k.active, k.published]), [[257, true, true], [256, true, true]]);
    // all or none
    t.raw.exec("CREATE TRIGGER bad_key BEFORE INSERT ON cryptokeys WHEN NEW.content = 'BAD' BEGIN SELECT RAISE(ABORT, 'bad key'); END");
    await assert.rejects(t.db.insertKeys(a, [{ flags: 256, content: 'X' }, { flags: 256, content: 'BAD' }]), /bad key/);
    assert.equal((await t.db.getKeys(a)).length, 2);
    // a write that logs nothing has no range
    t.raw.exec('DROP TRIGGER IF EXISTS karidns_trg_cryptokeys_ins');
    const w2 = await t.db.insertKeys(a, [{ flags: 256, content: 'Y' }]);
    assert.deepEqual(w2, { xid: null, seq_first: null, seq_last: null, ids: [w.ids[1] + 1] });
    assert.deepEqual(w.ids, keys.map((k) => k.id));
  } finally { t.done(); }
});

test('insertKeys with a request: the note in its message, in the same transaction; storedKeysNote finds the latest (review W1-L1)', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    const b = id(t.raw, 'b.test');
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, message, done_at) VALUES (${a}, 'enable', 13, 'csk', 'failed', 'x (stored keys: cryptokeys 1; y)', 1)`);
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'enable', 13, 'csk')`);
    const req = t.raw.prepare("SELECT max(id) AS m FROM karidns_key_requests").get().m;
    assert.equal(await t.db.storedKeysNote(a), 'x (stored keys: cryptokeys 1; y)');
    assert.equal(await t.db.storedKeysNote(b), null);
    const w = await t.db.insertKeys(a, [{ flags: 257, content: 'KSK' }, { flags: 256, content: 'ZSK' }], req);
    assert.equal(t.raw.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(req).message, `stored keys: cryptokeys ${w.ids.join(',')}`);
    assert.equal(await t.db.storedKeysNote(a), `stored keys: cryptokeys ${w.ids.join(',')}`, 'the latest request wins');
    // all or none: a failed INSERT leaves the message as it was
    t.raw.exec("UPDATE karidns_key_requests SET message = NULL WHERE id = " + req);
    t.raw.exec("CREATE TRIGGER bad_key BEFORE INSERT ON cryptokeys WHEN NEW.content = 'BAD' BEGIN SELECT RAISE(ABORT, 'bad key'); END");
    await assert.rejects(t.db.insertKeys(a, [{ flags: 256, content: 'BAD' }], req), /bad key/);
    assert.equal(t.raw.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(req).message, null);
  } finally { t.done(); }
});

test('key requests', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    const b = id(t.raw, 'b.test');
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'enable', 13, 'csk')`);
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type) VALUES (${b}, 'add', 8, 2048, 'zsk')`);
    const reqs = await t.db.pendingRequests(10);
    assert.equal(reqs.length, 2);
    assert.deepEqual({ ...reqs[0], id: 0 }, { id: 0, domainId: a, zone: 'a.test', kind: 'enable', algorithm: 13, bits: null, keyType: 'csk', nsec: null });
    assert.equal(reqs[1].bits, 2048);
    assert.equal((await t.db.pendingRequests(1)).length, 1);
    await t.db.finishRequest(reqs[0].id, 'done', 'ok', 1700000000);
    await t.db.finishRequest(reqs[0].id, 'failed', 'second time does nothing', 1700000001);
    const row = t.raw.prepare('SELECT state, message, done_at FROM karidns_key_requests WHERE id = ?').get(reqs[0].id);
    assert.deepEqual({ ...row }, { state: 'done', message: 'ok', done_at: 1700000000 });
    assert.equal((await t.db.pendingRequests(10)).length, 1);
  } finally { t.done(); }
});

test('state: success, failure with the backoff, due, mark due, drop', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    const b = id(t.raw, 'b.test');
    await t.db.recordSuccess(a, { signedAt: 1000, serial: 7, minExpire: 5000, nextDue: 4000, durationMs: 12 });
    assert.deepEqual({ ...t.raw.prepare('SELECT * FROM karidns_signer_state WHERE domain_id = ?').get(a) },
      { domain_id: a, signed_at: 1000, signed_serial: 7, min_expire: 5000, next_due: 4000, attempts: 0, last_error: null, last_duration_ms: 12, signed_generation: null, last_warning: null });
    // 0.8: what there is to say about a zone that was signed; it is no error
    const said = () => ({ ...t.raw.prepare('SELECT last_warning AS w, last_error AS e FROM karidns_signer_state WHERE domain_id = ?').get(a) });
    await t.db.recordNotice(a, 'careful');
    assert.deepEqual(said(), { w: 'careful', e: null });
    await t.db.recordNotice(a, null);
    assert.deepEqual(said(), { w: null, e: null });
    await t.db.recordSuccess(a, { signedAt: 1000, serial: 7, minExpire: 5000, nextDue: 4000, durationMs: 12, generation: 41 });      // 0.7: the generation the signature left
    assert.equal(t.raw.prepare('SELECT signed_generation AS g FROM karidns_signer_state WHERE domain_id = ?').get(a).g, 41);
    assert.deepEqual(await t.db.dueZones(3999, 10), []);
    assert.deepEqual(await t.db.dueZones(4000, 10), [{ domainId: a, zone: 'a.test', attempts: 0 }]);
    const nd = (n) => 2000 + n * 100;
    assert.equal(await t.db.recordFailure(a, { error: 'boom', nextDue: nd, durationMs: 5 }), 1);
    assert.equal(await t.db.recordFailure(a, { error: 'boom 2', nextDue: nd }), 2);
    let s = t.raw.prepare('SELECT * FROM karidns_signer_state WHERE domain_id = ?').get(a);
    assert.deepEqual([s.attempts, s.last_error, s.next_due, s.last_duration_ms, s.signed_serial], [2, 'boom 2', 2200, null, 7]);
    // a zone without a state row gets one
    assert.equal(await t.db.recordFailure(b, { error: 'x', nextDue: nd }), 1);
    await t.db.recordSuccess(a, { signedAt: 3000, serial: 8, minExpire: null, nextDue: 9000, durationMs: 1 });
    s = t.raw.prepare('SELECT * FROM karidns_signer_state WHERE domain_id = ?').get(a);
    assert.deepEqual([s.attempts, s.last_error, s.min_expire, s.next_due], [0, null, null, 9000]);
    // mark due: never later than it is
    await t.db.markDue([a, b], 5000);
    assert.deepEqual(t.raw.prepare('SELECT next_due FROM karidns_signer_state ORDER BY domain_id').all().map((r) => r.next_due), [5000, 2100]);
    const c = id(t.raw, 'c.test');
    await t.db.markDue([c, 99999], 123);                         // a zone without a row gets one; an id that is no zone gets none
    assert.equal(t.raw.prepare('SELECT next_due FROM karidns_signer_state WHERE domain_id = ?').get(c).next_due, 123);
    assert.equal(t.raw.prepare('SELECT count(*) AS n FROM karidns_signer_state').get().n, 3);
    assert.deepEqual((await t.db.dueZones(10000, 2)).map((z) => z.zone), ['c.test', 'b.test']);
    await t.db.dropState(a);
    assert.equal(t.raw.prepare('SELECT count(*) AS n FROM karidns_signer_state').get().n, 2);
    // markDue rolls back as a whole
    t.raw.exec("CREATE TRIGGER bad_state BEFORE INSERT ON karidns_signer_state WHEN NEW.next_due = 777 BEGIN SELECT RAISE(ABORT, 'bad state'); END");
    t.raw.exec('DELETE FROM karidns_signer_state');
    await assert.rejects(t.db.markDue([a, b], 777), /bad state/);
    assert.equal(t.raw.prepare('SELECT count(*) AS n FROM karidns_signer_state').get().n, 0);
  } finally { t.done(); }
});

test('catch-up: signer zones without a state row, and zones that changed after they were signed (the generation, 0.7)', async () => {
  const t = fresh();
  try {
    const [a, b, c] = ['a.test', 'b.test', 'c.test'].map((n) => id(t.raw, n));
    const gen = (d) => t.raw.prepare('SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = ?), 0) AS g').get(d).g;
    const sig = (d) => t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${d}, 'X-KARIDNS-SIGNER', '1')`);
    sig(a); sig(b);
    assert.deepEqual((await t.db.catchUp()).sort(), [a, b].sort());
    await t.db.recordSuccess(a, { signedAt: 2000, serial: 1, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) });
    await t.db.recordSuccess(b, { signedAt: 2000, serial: 1, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(b) });
    assert.deepEqual(await t.db.catchUp(), []);
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${c}, 'www.c.test', 'A', '192.0.2.3', 300)`);
    assert.deepEqual(await t.db.catchUp(), [], 'c is no signer zone');
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${b}, 'www.b.test', 'A', '192.0.2.2', 300)`);
    assert.deepEqual(await t.db.catchUp(), [b]);
    // a row signed without a generation (written before 0.7) is signed once again; a row that never signed (signed_serial NULL) is left to its next_due
    t.raw.exec(`UPDATE karidns_signer_state SET signed_generation = NULL WHERE domain_id = ${a}`);
    assert.deepEqual((await t.db.catchUp()).sort(), [a, b].sort());
    await t.db.dropState(b);
    await t.db.recordFailure(b, { error: 'x', nextDue: () => 5 });
    assert.deepEqual(await t.db.catchUp(), [a]);
    // recordSigned(): the zone waits for nothing any more, and stays due as it was; a zone without a row is due at once
    const st = (z) => ({ ...t.raw.prepare('SELECT signed_serial AS s, signed_generation AS g, next_due AS d FROM karidns_signer_state WHERE domain_id = ?').get(z) });
    await t.db.markDue([a], 77);
    assert.equal(await t.db.zoneGeneration(a), gen(a));
    await t.db.recordSigned(a, 1, gen(a));
    assert.deepEqual(st(a), { s: 1, g: gen(a), d: 77 });
    assert.deepEqual(await t.db.catchUp(), []);
    await t.db.dropState(b);
    await t.db.recordSigned(b, 1, gen(b));
    assert.deepEqual(st(b), { s: 1, g: gen(b), d: 0 });
    assert.equal(await t.db.zoneGeneration(99999), 0);
    // the zones whose reload had not worked, by their warning
    await t.db.recordNotice(a, 'careful; the note: down');
    await t.db.recordNotice(b, 'careful');
    assert.deepEqual(await t.db.reloadsWaiting('the note: '), [{ domainId: a, zone: 'a.test', generation: gen(a), serial: 1, warning: 'careful; the note: down' }]);
    t.db.noNotice = 'no column';
    assert.deepEqual(await t.db.reloadsWaiting('the note: '), []);
  } finally { t.done(); }
});

test('0.7 catch-up: changed since the signature = another generation than signed_generation (a writer that begins before the signature and writes after it)', async () => {
  const t = fresh();
  try {
    const [a, b, c] = ['a.test', 'b.test', 'c.test'].map((n) => id(t.raw, n));
    const gen = (d) => t.raw.prepare('SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = ?), 0) AS g').get(d).g;
    for (const d of [a, b, c]) t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${d}, 'X-KARIDNS-SIGNER', '1')`);
    for (const [d, n] of [[a, 'a.test'], [b, 'b.test'], [c, 'c.test']]) {
      t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${d}, '${n}', 'SOA', 'ns1.${n} hostmaster.${n} 7 7200 3600 1209600 300', 300)`);
    }
    const now = Math.floor(Date.now() / 1000);
    // a: signed at the generation it has, with a signed_at that the time rule takes for older than every change: not waiting
    await t.db.recordSuccess(a, { signedAt: 0, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) });
    // c: signed at the generation it has, signed_at as the signer writes it
    await t.db.recordSuccess(c, { signedAt: now + 1, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(c) });
    // b: the writer's transaction begins (no statement yet), the signature is made as karidns-zone import --signer makes it (BEGIN IMMEDIATE, the write, the generation
    // read in the transaction, COMMIT) and recorded with signed_at = the signer's clock + 1 (daemon.js); then the writer edits the zone, the serial as it is, and commits
    const w = new sqlite.DatabaseSync(t.file);
    w.exec('PRAGMA busy_timeout = 5000');
    w.exec('BEGIN');
    t.raw.exec('BEGIN IMMEDIATE');
    t.raw.exec(`UPDATE records SET content = 'ns1.b.test hostmaster.b.test 8 7200 3600 1209600 300' WHERE domain_id = ${b} AND type = 'SOA'`);
    const g = gen(b);
    t.raw.exec('COMMIT');
    await t.db.recordSuccess(b, { signedAt: now + 1, serial: 8, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: g });
    w.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${b}, 'www.b.test', 'A', '192.0.2.8', 300)`);
    w.exec('COMMIT');
    w.close();
    assert.ok(gen(b) > g);
    // the case of the defect: by the times the edit is not after the signature
    assert.equal(t.raw.prepare(`SELECT count(*) AS n FROM karidns_changes WHERE domain_id = ${b} AND changed_at > ${now + 1}`).get().n, 0);
    assert.deepEqual(await t.db.catchUp(), [b]);
    // signed again at the new generation: nothing waits
    await t.db.recordSuccess(b, { signedAt: now + 1, serial: 8, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(b) });
    assert.deepEqual(await t.db.catchUp(), []);
    // a generation that is not the zone's in either direction (a zone made again under the same id: it starts again from 1) is a change
    await t.db.recordSuccess(a, { signedAt: 0, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) + 5 });
    assert.deepEqual(await t.db.catchUp(), [a]);
  } finally { t.done(); }
});

test('catch-up: a disabled SOA row is not an SOA of the zone, and a NULL `disabled` is a disabled row (as the loader and the joins read it; R3 sandbox-drivers#1)', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    const gen = (d) => t.raw.prepare('SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = ?), 0) AS g').get(d).g;
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${a}, 'X-KARIDNS-SIGNER', '1')`);
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${a}, 'a.test', 'SOA', 'ns1.a.test hostmaster.a.test 7 7200 3600 1209600 300', 300)`);
    const signed = () => t.db.recordSuccess(a, { signedAt: 0, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) });   // (a write to the zone grows its generation: signed again at the one it has, so that only the serial rule is looked at)
    await signed();
    assert.deepEqual(await t.db.catchUp(), []);
    // a second SOA row, of another serial, whose disabled is NULL: not the zone's SOA (the old `NOT coalesce(r.disabled, 0)` took it for an enabled one: the zone was due for good)
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (${a}, 'a.test', 'SOA', 'ns1.a.test hostmaster.a.test 99 7200 3600 1209600 300', 300, NULL)`);
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (${a}, 'a.test', 'SOA', 'ns1.a.test hostmaster.a.test 98 7200 3600 1209600 300', 300, 1)`);
    await signed();
    assert.deepEqual(await t.db.catchUp(), []);
    // the same row enabled: the serial is not the one the signer wrote, the zone waits
    t.raw.exec(`UPDATE records SET disabled = 0 WHERE domain_id = ${a} AND content LIKE '% 99 %'`);
    await signed();
    assert.deepEqual(await t.db.catchUp(), [a]);
  } finally { t.done(); }
});

test('0.7: a database without karidns_signer_state.signed_generation: the signer refuses to start and names the file to apply', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-sq-'));
  const file = path.join(dir, 'p.sqlite3');
  const raw = new sqlite.DatabaseSync(file);
  try {
    for (const s of SCHEMA) raw.exec(fs.readFileSync(s, 'utf8'));
    raw.exec('ALTER TABLE karidns_signer_state DROP COLUMN signed_generation');
    const db = new SqliteDb({ file, sqlite, sleepFn: async () => {} });
    assert.throws(() => db.open(), /karidns_signer_state has no column signed_generation, or karidns_zone_state is missing, in .*p\.sqlite3 \(a database made before 0\.7\): apply db\/karidns_ext\.sqlite3\.sql again, then db\/karidns_ext_signed_generation\.sqlite3\.sql once/);
    // db/karidns_ext_signed_generation.sqlite3.sql gives the column (once: a second time it fails and changes nothing); then the signer starts
    raw.exec(fs.readFileSync(new URL('../../db/karidns_ext_signed_generation.sqlite3.sql', import.meta.url), 'utf8'));
    assert.throws(() => raw.exec(fs.readFileSync(new URL('../../db/karidns_ext_signed_generation.sqlite3.sql', import.meta.url), 'utf8')), /duplicate column name: signed_generation/);
    const db2 = new SqliteDb({ file, sqlite, sleepFn: async () => {} });
    db2.open();
    db2.close();
  } finally { raw.close(); rmDir(dir); }
});

test('catch-up: the serial of the SOA is compared with the one the signer wrote ', async () => {
  const t = fresh();
  try {
    const [a, b, c] = ['a.test', 'b.test', 'c.test'].map((n) => id(t.raw, n));
    const soa = (d, n, serial) => t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl) VALUES (${d}, '${n}', 'SOA', 'ns1.${n} hostmaster.${n} ${serial} 7200 3600 1209600 300', 300)`);
    soa(a, 'a.test', 7); soa(b, 'b.test', 7); soa(c, 'c.test', 12);
    const gen = (d) => t.raw.prepare('SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = ?), 0) AS g').get(d).g;
    for (const d of [a, b, c]) await t.db.recordSuccess(d, { signedAt: 2000, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(d) });
    assert.deepEqual(await t.db.catchUp(), [c]);                  // c.test has serial 12, the signer wrote 7; the generations are the signed ones
    t.raw.exec(`UPDATE records SET content = 'ns1.a.test hostmaster.a.test 8 7200 3600 1209600 300' WHERE domain_id = ${a} AND type = 'SOA'`);
    assert.deepEqual((await t.db.catchUp()).sort(), [a, c].sort());
    await t.db.recordSuccess(c, { signedAt: 2000, serial: 12, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(c) });
    await t.db.dropState(b);                                      // no state row, no signed_serial to compare
    t.raw.exec(`DELETE FROM domainmetadata`);
    assert.deepEqual(await t.db.catchUp(), [a]);
    await t.db.recordFailure(b, { error: 'x', nextDue: () => 5 });  // a state row with no signed_serial (never signed): not compared
    assert.deepEqual(await t.db.catchUp(), [a]);
    // 0.7 (external audit F-16): a disabled SOA row is not the zone's; a 21-digit word does not stop the scan
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (${a}, 'a.test', 'SOA', 'ns1.a.test hostmaster.a.test 123456789012345678901 7200 3600 1209600 300', 300, 1)`);
    await t.db.recordSuccess(a, { signedAt: 2000, serial: 8, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) });
    assert.deepEqual(await t.db.catchUp(), []);
    // 0.7 review R2 sandbox-drivers#2: non-apex SOA and non-numeric 3rd word are ignored
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (${a}, 'sub.a.test', 'SOA', 'ns1.a.test hostmaster.a.test 99 7200 3600 1209600 300', 300, 0)`);
    t.raw.exec(`INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (${a}, 'a.test', 'SOA', 'ns1.a.test hostmaster.a.test badword 7200 3600 1209600 300', 300, 0)`);
    await t.db.recordSuccess(a, { signedAt: 2000, serial: 8, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: gen(a) });
    assert.deepEqual(await t.db.catchUp(), []);
  } finally { t.done(); }
});

test('0.7: a failed request keeps the note of the keys an earlier step stored; an add request is answered with its key (external audit F-17, F-49)', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'enable', 13, 'csk')`);
    const req = t.raw.prepare('SELECT max(id) AS m FROM karidns_key_requests').get().m;
    const w = await t.db.insertKeys(a, [{ flags: 257, content: 'KSK' }], req);
    // the zone kept changing: the daemon fails the request with its own message
    await t.db.finishRequest(req, 'failed', 'the zone kept changing while it was signed', 3000);
    const msg = t.raw.prepare('SELECT state, message FROM karidns_key_requests WHERE id = ?').get(req);
    assert.equal(msg.state, 'failed');
    assert.equal(msg.message, `the zone is not signed, the new keys are kept (stored keys: cryptokeys ${w.ids[0]}; a new enable request of the zone signs with them): the zone kept changing while it was signed`);
    assert.equal(await t.db.storedKeysNote(a), msg.message, 'the next enable request finds the keys');
    // a message that has the note already, a success, and a request without a note are written as they are
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, message) VALUES (${a}, 'enable', 13, 'csk', 'stored keys: cryptokeys 5')`);
    const r2 = t.raw.prepare('SELECT max(id) AS m FROM karidns_key_requests').get().m;
    await t.db.finishRequest(r2, 'done', 'signing enabled', 3001);
    assert.equal(t.raw.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(r2).message, 'signing enabled');
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'add', 13, 'zsk')`);
    const r3 = t.raw.prepare('SELECT max(id) AS m FROM karidns_key_requests').get().m;
    await t.db.finishRequest(r3, 'failed', 'boom', 3002);
    assert.equal(t.raw.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(r3).message, 'boom');
    // add: the INSERT answers the request in its transaction
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'add', 13, 'zsk')`);
    const r4 = t.raw.prepare('SELECT max(id) AS m FROM karidns_key_requests').get().m;
    await t.db.insertKeys(a, [{ flags: 256, content: 'ZSK' }], r4, 'key 7 (algorithm 13, flags 256) added');
    const row4 = t.raw.prepare('SELECT state, message, done_at FROM karidns_key_requests WHERE id = ?').get(r4);
    assert.equal(row4.state, 'done');
    assert.equal(row4.message, 'key 7 (algorithm 13, flags 256) added');
    assert.ok(row4.done_at > 0);
    // a retry after a commit whose reply was lost inserts nothing (review of F-49): the add request is done, the enable request names its keys
    const n = () => t.raw.prepare('SELECT count(*) AS n FROM cryptokeys').get().n;
    const k = n();
    assert.deepEqual(await t.db.insertKeys(a, [{ flags: 256, content: 'ZSK' }], r4, 'again'), { xid: null, seq_first: null, seq_last: null, ids: [], already: true });
    t.raw.exec(`INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (${a}, 'enable', 13, 'csk')`);
    const r5 = t.raw.prepare('SELECT max(id) AS m FROM karidns_key_requests').get().m;
    const w5 = await t.db.insertKeys(a, [{ flags: 257, content: 'K5' }], r5);
    const again = await t.db.insertKeys(a, [{ flags: 257, content: 'K5' }], r5);
    assert.deepEqual([again.already, again.ids], [true, w5.ids]);
    assert.equal(n(), k + 1, 'one key, not two');
    // a missing message is an empty one, as on PostgreSQL
    await t.db.finishRequest(r5, 'failed', null, 3003);
    assert.equal(t.raw.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(r5).message, `the zone is not signed, the new keys are kept (stored keys: cryptokeys ${w5.ids[0]}; a new enable request of the zone signs with them): `);
  } finally { t.done(); }
});

test('signerZones, also for a long list', async () => {
  const t = fresh();
  try {
    const a = id(t.raw, 'a.test');
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${a}, 'X-KARIDNS-SIGNER', '1')`);
    const ids = Array.from({ length: 1200 }, (_, i) => i + 1);
    assert.deepEqual(await t.db.signerZones(ids), [{ id: a, name: 'a.test' }]);
    assert.deepEqual(await t.db.signerZones([]), []);
  } finally { t.done(); }
});

test('the change log: position, new rows only, a pruned log is a gap', async () => {
  const t = fresh();
  try {
    t.raw.exec('DELETE FROM karidns_changes');
    t.raw.exec('DELETE FROM sqlite_sequence');
    t.raw.exec("INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 1), (2, 2)");
    const c0 = await t.db.changesStart();
    assert.equal(c0, 2);
    t.raw.exec("INSERT INTO karidns_changes (domain_id, changed_at) VALUES (3, 3), (1, 4)");
    const r = await t.db.changesSince(c0);
    assert.deepEqual(r.rows.map((x) => [x.domainId, x.seq, x.xid]), [[3, 3, null], [1, 4, null]]);
    assert.equal(r.cursor, 4);
    assert.equal(r.gap, false);
    const none = await t.db.changesSince(r.cursor);
    assert.deepEqual([none.rows, none.cursor, none.gap], [[], 4, false]);
    t.raw.exec('DELETE FROM karidns_changes WHERE seq <= 3');
    const g = await t.db.changesSince(2);
    assert.equal(g.gap, true);
    t.raw.exec('DELETE FROM karidns_changes');
    const emptied = await t.db.changesSince(4);
    assert.deepEqual([emptied.gap, emptied.cursor], [true, 0], 'the log was emptied below the cursor (R5-2); the cursor goes to its end, so the next look is no gap');
    assert.equal((await t.db.changesSince(emptied.cursor)).gap, false);
    assert.equal((await t.db.changesSince(0)).gap, false, 'no cursor: nothing was followed');
    assert.equal(await t.db.changesStart(), 0);
    t.raw.exec("INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 9)");
    const hi = (await t.db.changesStart()) + 7;
    assert.equal((await t.db.changesSince(hi)).gap, true, 'a cursor above the highest seq (R5-2)');
    assert.equal((await t.db.changesSince(hi - 7)).gap, false, 'the log ends at the cursor');
  } finally { t.done(); }
});

test('the change log is read in batches: `more` says the batch was full (0.6.1)', async () => {
  const t = fresh();
  try {
    t.raw.exec('DELETE FROM karidns_changes');
    t.raw.exec('DELETE FROM sqlite_sequence');
    t.raw.exec('INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 1), (2, 2), (3, 3), (4, 4), (5, 5)');
    assert.equal(t.db.changesBatch, 20000);
    t.db.changesBatch = 2;
    const a = await t.db.changesSince(0);
    assert.deepEqual([a.rows.map((x) => x.seq), a.cursor, a.more], [[1, 2], 2, true]);
    const b = await t.db.changesSince(a.cursor);
    assert.deepEqual([b.rows.map((x) => x.seq), b.cursor, b.more], [[3, 4], 4, true]);
    const c = await t.db.changesSince(b.cursor);
    assert.deepEqual([c.rows.map((x) => x.seq), c.cursor, c.more], [[5], 5, false]);
    assert.equal((await t.db.changesSince(5)).more, false);
  } finally { t.done(); }
});

test('locks are the lock file, waiting is a sleep', async () => {
  const t = fresh();
  try {
    assert.equal(await t.db.tryLock(1), true);
    await t.db.unlock(1);
    await t.db.waitForChange(5);
  } finally { t.done(); }
});

// A process that holds the write lock of the database file (what `karidns-zone apply` does for a whole zone) until its standard input ends.  -> { release() }
async function lockHolder(file) {
  const code = `const { DatabaseSync } = require('node:sqlite'); const db = new DatabaseSync(process.argv[1]); db.exec('PRAGMA busy_timeout = 0'); db.exec('BEGIN IMMEDIATE');
    console.log('locked'); process.stdin.resume(); process.stdin.on('end', () => { db.exec('ROLLBACK'); process.exit(0); });`;
  const child = spawn(process.execPath, ['--no-warnings', '-e', code, file], { stdio: ['pipe', 'pipe', 'inherit'] });
  const exited = new Promise((resolve) => { child.on('exit', resolve); });
  await new Promise((resolve, reject) => {
    child.stdout.once('data', resolve);
    child.once('error', reject);
    child.once('exit', () => reject(new Error('the lock holder ended before it had the lock')));
  });
  return { release: async () => { child.stdin.end(); await exited; } };
}

test('open() waits for the lock of another process; the short slice holds only afterwards', async () => {
  const t = fresh();
  let child;
  let db;
  try {
    // (the holder lets go by its own clock: open() does not give the event loop back)
    const code = `const { DatabaseSync } = require('node:sqlite'); const db = new DatabaseSync(process.argv[1]); db.exec('BEGIN EXCLUSIVE');
      console.log('locked'); setTimeout(() => { db.exec('ROLLBACK'); db.close(); }, 700);`;
    t.db.close();                                                  // (the lock file of the signer: one signer per database)
    t.raw.exec('PRAGMA journal_mode = DELETE');                    // (with a WAL a reader waits only while the file is recovered or checkpointed at the last close)
    child = spawn(process.execPath, ['--no-warnings', '-e', code, t.file], { stdio: ['ignore', 'pipe', 'inherit'] });
    const exited = new Promise((resolve) => { child.on('exit', resolve); });
    await new Promise((resolve, reject) => { child.stdout.once('data', resolve); child.once('error', reject); });
    db = new SqliteDb({ file: t.file, sqlite });
    db.open();
    assert.equal(db.db.prepare('PRAGMA busy_timeout').get().timeout, 50);
    await exited;
  } finally {
    db?.close();
    child?.kill();
    t.done();
  }
});

// timer ticks while a promise is pending: a bounded wait for ten ticks of 5 ms (a process that stands still in SQLite gives none, R4-8)
async function ticksWhile(p) {
  let ticks = 0;
  let settled = false;
  p.then(() => { settled = true; }, () => { settled = true; });
  const timer = setInterval(() => { ticks++; }, 5);
  for (let i = 0; i < 400 && ticks < 10 && !settled; i++) await new Promise((r) => { setTimeout(r, 10); });
  clearInterval(timer);
  return { ticks, settled };
}

test('R4-8: a write that waits for the write lock of another process gives the event loop back, and is done once the lock is let go', async () => {
  const t = fresh({ realSleep: true });
  let holder;
  try {
    const a = id(t.raw, 'a.test');
    holder = await lockHolder(t.file);
    const write = t.db.recordSuccess(a, { signedAt: 1, serial: 7, minExpire: 9999, nextDue: 9999, durationMs: 1, generation: 1 });
    const { ticks, settled } = await ticksWhile(write);      // (with the busy_timeout of 10 s inside SQLite the call above did not return until the lock was lost: no tick, then the error)
    assert.ok(ticks >= 10, `the timers run while the write waits (${ticks} ticks)`);
    assert.equal(settled, false, 'the write still waits for the lock');
    await holder.release();
    holder = null;
    await write;
    assert.equal(t.raw.prepare('SELECT signed_serial AS s FROM karidns_signer_state WHERE domain_id = ?').get(a).s, 7);
  } finally {
    if (holder) await holder.release();
    t.done();
  }
});

test('R4-8: a lock that is not let go within busyMs is the busy error, after waits that gave the loop back; the transactions (BEGIN IMMEDIATE) wait the same way', async () => {
  const t = fresh({ realSleep: true, busyMs: 1500 });
  let holder;
  try {
    const a = id(t.raw, 'a.test');
    holder = await lockHolder(t.file);
    for (const op of [() => t.db.markDue([a], 5), () => t.db.insertKeys(a, [{ flags: 257, content: 'k' }])]) {
      const p = op();
      const r = p.then(() => 'done', (e) => e.message);
      const { ticks } = await ticksWhile(r);
      assert.ok(ticks >= 10, `the timers run while the transaction waits (${ticks} ticks)`);
      assert.match(await r, /database is locked/);
    }
    await holder.release();
    holder = null;
    await t.db.markDue([a], 5);                                    // the lock is free: the same call works, and nothing of the failed attempts is left
    assert.equal(t.raw.prepare('SELECT count(*) AS n FROM cryptokeys').get().n, 0);
    assert.equal(t.raw.prepare('SELECT next_due AS n FROM karidns_signer_state WHERE domain_id = ?').get(a).n, 5);
  } finally {
    if (holder) await holder.release();
    t.done();
  }
});

test('R1-10: the metadata is recognised as the loader, the WebAdmin and karidns-zone read it: the kind without regard to case, the value exactly 1 (getMeta, catchUp, signerZones, the monitoring view)', async () => {
  const t = fresh();
  try {
    const [a, b, c] = ['a.test', 'b.test', 'c.test'].map((n) => id(t.raw, n));
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${a}, 'x-karidns-signer', '1'), (${a}, 'Presigned', '1'), (${b}, 'X-KARIDNS-SIGNER', ' 1 '), (${c}, 'X-KARIDNS-SIGNER', '0')`);
    assert.deepEqual(await t.db.getMeta(a), { signer: true, presigned: true, nsec3param: null });     // (the kind in lower case: before, the SQLite3 side did not see it)
    assert.equal((await t.db.getMeta(b)).signer, false, '" 1 " is not the signer\'s');
    // the same kind twice in two spellings, one row 1 and one 0: any row that is 1 counts whatever the order of the rows (as signerZones, catchUp and the view)
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${c}, 'x-karidns-signer', '1'), (${c}, 'PRESIGNED', '1'), (${c}, 'presigned', '0')`);
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${b}, 'x-karidns-signer', '0'), (${b}, 'X-KARIDNS-SIGNER', '1')`);
    assert.deepEqual([(await t.db.getMeta(c)).signer, (await t.db.getMeta(c)).presigned, (await t.db.getMeta(b)).signer], [true, true, true]);
    t.raw.exec(`DELETE FROM domainmetadata WHERE domain_id IN (${b}, ${c})`);
    t.raw.exec(`INSERT INTO domainmetadata (domain_id, kind, content) VALUES (${b}, 'X-KARIDNS-SIGNER', ' 1 '), (${c}, 'X-KARIDNS-SIGNER', '0')`);
    assert.deepEqual(await t.db.signerZones([a, b, c]), [{ id: a, name: 'a.test' }]);
    assert.deepEqual(await t.db.catchUp(), [a], 'a zone of the signer without a state row is due; the others are not the signer\'s');
    assert.deepEqual(t.raw.prepare('SELECT zone FROM karidns_signer_monitor ORDER BY zone').all().map((r) => r.zone), ['a.test']);
  } finally { t.done(); }
});

test('0.8: a database without karidns_signer_state.last_warning: the signer works and says what to apply; the migration gives the column, once', async () => {
  const t = fresh();
  const sql = fs.readFileSync(new URL('../../db/karidns_ext_last_warning.sqlite3.sql', import.meta.url), 'utf8');
  try {
    assert.equal(t.db.noNotice, null);
    assert.throws(() => t.raw.exec(sql), /duplicate column name: last_warning/);
    t.raw.exec('ALTER TABLE karidns_signer_state DROP COLUMN last_warning');
    const a = id(t.raw, 'a.test');
    t.db.close();
    const old = new SqliteDb({ file: t.file, sqlite });
    old.open();
    assert.match(old.noNotice, /apply db\/karidns_ext_last_warning\.sqlite3\.sql once/);
    await old.recordSuccess(a, { signedAt: 1, serial: 1, minExpire: 5, nextDue: 4, durationMs: 1 });
    await old.recordNotice(a, 'careful');                      // (nothing to write it to, and no failure)
    old.close();
    t.raw.exec(sql);
    t.db.open();
    await t.db.recordNotice(a, 'careful');
    assert.equal(t.raw.prepare('SELECT last_warning AS w FROM karidns_signer_state WHERE domain_id = ?').get(a).w, 'careful');
  } finally { t.done(); }
});

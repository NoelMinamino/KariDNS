// the two backends: transactions, the actor row, parameter handling, error mapping; PostgreSQL against a fake pool

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { iso, toMs, toIso, SqliteBackend, PgBackend } from '../lib/db.js';
import { mapDbError } from '../lib/errors.js';
import { sqlite, rmDir, makeFiles } from './helpers.js';

test('timestamps: ISO text without milliseconds, from a Date or text', () => {
  assert.equal(iso(Date.UTC(2026, 10, 8, 12, 0, 5, 123)), '2026-11-08T12:00:05Z');
  assert.equal(toMs(new Date(5)), 5);
  assert.equal(toMs('1970-01-01T00:00:01Z'), 1000);
  assert.equal(toMs(null), null);
  assert.equal(toMs(undefined), null);
  assert.equal(toIso(new Date(Date.UTC(2026, 0, 1))), '2026-01-01T00:00:00Z');
  assert.equal(toIso('2026-01-01T00:00:00Z'), '2026-01-01T00:00:00Z');
  assert.equal(toIso(null), null);
});

function sqliteBackend(busyMs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-db-'));
  makeFiles(dir);
  const b = new SqliteBackend({ sqlite, file: path.join(dir, 'zones.sqlite3'), authFile: path.join(dir, 'auth.sqlite3'), busyMs });
  b.open();
  return { b, dir, done: () => { b.close(); rmDir(dir); } };
}

test('SQLite3: $n placeholders, booleans, undefined, Date, plain rows', async () => {
  const { b, done } = sqliteBackend();
  try {
    await b.tx({ write: true }, async (tx) => {
      assert.equal(tx.dialect, 'sqlite');
      assert.equal(tx.A, 'auth.');
      assert.equal(tx.z('anything'), '');
      assert.equal(tx.ts(Date.UTC(2026, 0, 1)), '2026-01-01T00:00:00Z');
      await tx.run('INSERT INTO auth.principals (kind, name, disabled, display_name) VALUES ($1, $2, $3, $4)', ['user', 'u1', true, undefined]);
      const r = await tx.get('SELECT * FROM auth.principals WHERE name = $2 AND kind = $1', ['user', 'u1']);
      assert.equal(r.disabled, 1);
      assert.equal(r.display_name, null);
      assert.equal(Object.getPrototypeOf(r), Object.prototype);
      assert.equal((await tx.run('UPDATE auth.principals SET email = $1 WHERE id = $2', ['a@b', r.id])).changes, 1);
      assert.equal(await tx.get('SELECT 1 AS x WHERE 1 = 0'), undefined);
      const when = new Date(Date.UTC(2026, 5, 1, 0, 0, 0));
      assert.equal((await tx.get('SELECT $1 AS t', [when])).t, '2026-06-01T00:00:00Z');
      // the reuse of the prepared statements, and a cache that is emptied when it grows
      for (let i = 0; i < 520; i++) await tx.get(`SELECT ${i} AS n`);
      assert.equal((await tx.get('SELECT 7 AS n')).n, 7);
      // lists as one parameter
      const ids = await tx.all(`SELECT id FROM auth.principals WHERE ${tx.list('name', 1)}`, [tx.listParam(['u1', 'zzz'])]);
      assert.equal(ids.length, 1);
    });
  } finally {
    done();
  }
});

test('SQLite3: the actor row exists while a write runs and is gone after it, also after a failure', async () => {
  const { b, done } = sqliteBackend();
  try {
    await b.tx({ write: true, principal: 7, name: 'alice', changeSet: 'cs-1' }, async (tx) => {
      const a = await tx.get('SELECT * FROM auth.karidns_auth_actor');
      assert.deepEqual({ ...a }, { id: 1, principal_id: 7, principal_name: 'alice', change_set: 'cs-1', db_role: 'karidns-webadmin' });
      await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'g1')");
    });
    assert.equal(await b.tx({}, (tx) => tx.get('SELECT count(*) AS n FROM auth.karidns_auth_actor')).then((r) => r.n), 0);
    const logged = await b.tx({}, (tx) => tx.get("SELECT principal_id, principal_name, change_set FROM auth.karidns_auth_audit WHERE table_name = 'principals' ORDER BY id DESC"));
    assert.deepEqual({ ...logged }, { principal_id: 7, principal_name: 'alice', change_set: 'cs-1' });
    await assert.rejects(b.tx({ write: true, principal: 7 }, async (tx) => {
      await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'g2')");
      throw new Error('stop');
    }), /stop/);
    assert.equal((await b.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM auth.principals WHERE name = 'g2'"))).n, 0, 'rolled back');
    assert.equal((await b.tx({}, (tx) => tx.get('SELECT count(*) AS n FROM auth.karidns_auth_actor'))).n, 0);
    // a read transaction writes no actor row
    await b.tx({}, async (tx) => assert.equal((await tx.get('SELECT count(*) AS n FROM auth.karidns_auth_actor')).n, 0));
  } finally {
    done();
  }
});

test('SQLite3: transactions run one at a time, in order, even when they wait for something', async () => {
  const { b, done } = sqliteBackend();
  try {
    const order = [];
    const slow = b.tx({ write: true }, async (tx) => {
      order.push('a start');
      await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'first')");
      await new Promise((r) => setTimeout(r, 40));
      order.push('a end');
    });
    const quick = b.tx({ write: true }, async (tx) => {
      order.push('b start');
      assert.equal((await tx.get("SELECT count(*) AS n FROM auth.principals WHERE name = 'first'")).n, 1);
    });
    const failing = b.tx({}, async () => { throw new Error('x'); });
    await Promise.all([slow, quick, failing.catch(() => {})]);
    assert.deepEqual(order, ['a start', 'a end', 'b start']);
    assert.equal(await b.tx({}, async () => 'still works'), 'still works');
  } finally {
    done();
  }
});

test('SQLite3: a locked database is a 503 with Retry-After', async () => {
  const { b, dir, done } = sqliteBackend(50);
  const other = new sqlite.DatabaseSync(path.join(dir, 'auth.sqlite3'));
  try {
    other.exec('BEGIN EXCLUSIVE');
    const err = await b.tx({ write: true }, async (tx) => tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'x')")).catch((e) => e);
    assert.ok(err instanceof Error);
    const api = mapDbError(err);
    assert.equal(api.status, 503);
    assert.equal(api.headers['Retry-After'], '2');
    other.exec('ROLLBACK');
    other.close();
    assert.equal(await b.tx({ write: true }, async (tx) => (await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'x')")).changes), 1);
  } finally {
    done();
  }
});

// A process that holds the write lock of both files (what `karidns-zone apply` does for a whole zone) until its standard input ends; how = EXCLUSIVE: the lock that a COMMIT
// has while it writes.  -> { release(): the lock is let go }
async function lockHolder(dir, how = 'IMMEDIATE') {
  const code = `const { DatabaseSync } = require('node:sqlite'); const db = new DatabaseSync(process.argv[1]); db.exec('PRAGMA busy_timeout = 0'); db.exec("ATTACH DATABASE '" + process.argv[2] + "' AS auth");
    db.exec('BEGIN ${how}'); console.log('locked'); process.stdin.resume(); process.stdin.on('end', () => { db.exec('ROLLBACK'); process.exit(0); });`;
  const child = spawn(process.execPath, ['--no-warnings', '-e', code, path.join(dir, 'zones.sqlite3'), path.join(dir, 'auth.sqlite3')], { stdio: ['pipe', 'pipe', 'inherit'] });
  const exited = new Promise((resolve) => { child.on('exit', resolve); });
  await new Promise((resolve, reject) => {
    child.stdout.once('data', resolve);
    child.once('error', reject);
    child.once('exit', () => reject(new Error('the lock holder ended before it had the lock')));
  });
  return { release: async () => { child.stdin.end(); await exited; } };
}

test('SQLite3: a write that waits for the lock of another process gives the event loop back, and goes on when the lock is let go (js-server#2)', async () => {
  const { b, dir, done } = sqliteBackend(20000);
  let holder;
  try {
    holder = await lockHolder(dir);
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 5);
    let settled = false;
    const write = b.tx({ write: true }, async (tx) => (await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'late')")).changes);
    write.then(() => { settled = true; }, () => { settled = true; });
    // a bounded wait for ten timer ticks: with the 5 s busy_timeout inside SQLite the whole process stood still here until the transaction had failed
    for (let i = 0; i < 400 && ticks < 10; i++) await new Promise((r) => { setTimeout(r, 10); });
    clearInterval(timer);
    assert.ok(ticks >= 10, `the timers run while the write waits (${ticks} ticks)`);
    assert.equal(settled, false, 'the write still waits for the lock');
    // a request that needs no write lock goes through b.tx() while the write waits (M3 of the review of PR 5: the waiting write held the queue of the connection, and this
    // read, like the authentication of every request and the health check, stood behind it for the whole busyMs): bounded, so that a read that is held shows as a failure
    let early = null;
    const read = b.tx({}, (tx) => tx.get('SELECT count(*) AS n FROM auth.principals'));
    for (let i = 0; i < 200 && early === null; i++) {
      early = await Promise.race([read, new Promise((r) => { setTimeout(() => r(null), 10); })]);
    }
    assert.ok(early !== null && early.n >= 0, 'a read by b.tx() is done while the write waits');
    assert.equal(settled, false, 'the write still waits after the read');
    await holder.release();
    holder = null;
    assert.equal(await write, 1, 'the write is done once the lock is free');
    assert.equal((await b.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM auth.principals WHERE name = 'late'"))).n, 1);
  } finally {
    if (holder) await holder.release();
    done();
  }
});

test('F4-M2: SQLite3: a read that meets the COMMIT of another process waits as a write does: the event loop goes on, and the body runs once', async () => {
  const { b, dir, done } = sqliteBackend(20000);
  const naps = [];
  b.sleep = (ms) => { naps.push(ms); return new Promise((r) => { setTimeout(r, ms); }); };
  let holder;
  try {
    holder = await lockHolder(dir, 'EXCLUSIVE');
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 5);
    let ran = 0;
    let settled = false;
    const reads = ['domains', 'auth.principals'].map((t) => b.tx({}, async (tx) => { ran++; return (await tx.get(`SELECT count(*) AS n FROM ${t}`)).n; }));
    const both = Promise.all(reads).then((r) => { settled = true; return r; }, (e) => { settled = true; return e; });
    for (let i = 0; i < 400 && (ticks < 10 || naps.length < 8); i++) await new Promise((r) => { setTimeout(r, 10); });
    clearInterval(timer);
    assert.ok(ticks >= 10 && naps.length >= 8, `the timers run while the reads wait (${ticks} ticks, pauses ${naps})`);
    assert.equal(settled, false, 'the reads still wait for the lock');
    assert.equal(ran, 0);
    await holder.release();
    holder = null;
    assert.deepEqual(await both, [3, 0], 'the reads are done once the lock is free');
    assert.equal(ran, 2);
    // a lock that is not let go: the busy error after busyMs, and the connection is as it was
    b.busyMs = 100;
    holder = await lockHolder(dir, 'EXCLUSIVE');
    const err = await b.tx({}, async () => 1).catch((e) => e);
    assert.equal(mapDbError(err).status, 503);
    await holder.release();
    holder = null;
    assert.equal(await b.tx({}, async () => 'fine'), 'fine');
    assert.equal(b.db.prepare('PRAGMA busy_timeout').get().timeout, 50);
  } finally {
    if (holder) await holder.release();
    done();
  }
});

test('SQLite3: a COMMIT that waits for a reader of another process is tried again, and the writer goes on (L1)', async () => {
  const { b, dir, done } = sqliteBackend(20000);
  const naps = [];
  b.sleep = (ms) => { naps.push(ms); return new Promise((r) => { setTimeout(r, ms); }); };
  // the auth file keeps the rollback journal: a connection with a read open holds a shared lock, and a COMMIT of another connection waits for it
  const reader = new sqlite.DatabaseSync(path.join(dir, 'auth.sqlite3'));
  try {
    reader.exec('BEGIN');
    reader.prepare('SELECT count(*) AS n FROM principals').get();
    let ran = 0;
    const write = b.tx({ write: true }, async (tx) => { ran++; return (await tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'c')")).changes; });
    for (let i = 0; i < 400 && naps.length < 3; i++) await new Promise((r) => { setTimeout(r, 10); });
    assert.ok(naps.length >= 3, `the COMMIT is tried again with pauses (${naps})`);
    assert.deepEqual(naps.slice(0, 3), [5, 10, 20]);
    reader.exec('ROLLBACK');
    assert.equal(await write, 1);
    assert.equal(ran, 1, 'the body of the transaction is not run again');
    assert.equal((await b.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM auth.principals WHERE name = 'c'"))).n, 1);
    // a reader that does not let go: the COMMIT ends after busyMs with the busy error, and the transaction is rolled back (the connection is free again)
    b.busyMs = 100;
    reader.exec('BEGIN');
    reader.prepare('SELECT count(*) AS n FROM principals').get();
    const err = await b.tx({ write: true }, async (tx) => tx.run("INSERT INTO auth.principals (kind, name) VALUES ('group', 'd')")).catch((e) => e);
    assert.match(String(err?.message), /database is locked/);
    reader.exec('ROLLBACK');
    assert.equal((await b.tx({}, (tx) => tx.get("SELECT count(*) AS n FROM auth.principals WHERE name = 'd'"))).n, 0);
  } finally {
    reader.close();
    done();
  }
});

test('SQLite3: the wait for the lock ends after busyMs with the busy error of SQLite, and another error is not retried', async () => {
  const { b, dir, done } = sqliteBackend(120);
  // a clock of the test: a pause moves it by the time asked for and nothing else does.  The lock is the real one (another process holds it), but the pauses must not
  // depend on how fast the machine is: with the real clock and real timers a loaded VM (kern.hz=100) spends more than the 80 ms that are left of busyMs after the pause of
  // 40 ms, the wait ends after 5 + 10 + 20 ms and the pauses are [5, 10, 20] (CI flake row 167)
  let clock = 0;
  const naps = [];
  b.now = () => clock;
  b.sleep = (ms) => { naps.push(ms); clock += ms; return Promise.resolve(); };
  let holder;
  try {
    holder = await lockHolder(dir);
    const err = await b.tx({ write: true }, async () => 1).catch((e) => e);
    assert.match(String(err?.message), /database is locked/);
    assert.equal(mapDbError(err).status, 503);
    assert.deepEqual(naps, [5, 10, 20, 40], 'the pauses double; the next one (80 ms, after 75 ms) would be over busyMs');
    assert.equal(clock, 75);
    // the pause stops doubling at 100 ms
    naps.length = 0;
    clock = 0;
    b.busyMs = 400;
    await assert.rejects(b.tx({ write: true }, async () => 1), /database is locked/);
    assert.deepEqual(naps, [5, 10, 20, 40, 80, 100, 100]);
    b.busyMs = 120;
    // the lock is let go: the connection is as it was (busy_timeout short again, no transaction left open)
    await holder.release();
    holder = null;
    assert.equal(await b.tx({ write: true }, async () => 'fine'), 'fine');
    assert.equal(b.db.prepare('PRAGMA busy_timeout').get().timeout, 50);
    // an error that is no busy error comes out at once
    naps.length = 0;
    b.db.exec('DROP TABLE auth.karidns_auth_actor');
    await assert.rejects(b.tx({ write: true }, async () => 1), /no such table/);
    assert.deepEqual(naps, []);
  } finally {
    if (holder) await holder.release();
    done();
  }
});

test('SQLite3: setPrincipal does nothing (there is no row level security)', async () => {
  const { b, done } = sqliteBackend();
  try {
    await b.tx({}, async (tx) => { assert.equal(await tx.setPrincipal(5), undefined); });
  } finally {
    done();
  }
});

// ---- PostgreSQL against a fake pool
class FakePool {
  static last;

  constructor(opts) {
    this.opts = opts;
    this.log = [];
    this.handlers = {};
    this.failOn = null;
    this.released = [];
    FakePool.last = this;
  }

  on(ev, fn) { this.handlers[ev] = fn; }

  async query(text, params) { this.log.push([text, params]); return { rows: [{ '?column?': 1 }] }; }

  async connect() {
    const pool = this;
    return {
      async query(text, params) {
        pool.log.push([text.replace(/\s+/g, ' ').trim(), params]);
        if (pool.failOn && pool.failOn.test(text)) throw Object.assign(new Error(`fake failure on ${text}`), { code: '42501' });
        return { rows: [{ a: 1 }, { a: 2 }], rowCount: 2 };
      },
      release(broken) { pool.released.push(broken); },
    };
  }

  async end() { this.ended = true; }
}
const FakePg = { Pool: FakePool, types: { getTypeParser: (oid) => (() => `parsed ${oid}`) } };

test('PostgreSQL: the pool, the types, the checks at open', async () => {
  const errors = [];
  const b = new PgBackend({ pg: FakePg, conn: { host: '/s', user: 'karidns_api', connectionTimeoutMillis: 3000 }, poolMax: 5, onError: (e) => errors.push(e) });
  await b.open();
  const o = FakePool.last.opts;
  assert.equal(o.host, '/s');
  assert.equal(o.max, 5);
  assert.equal(o.application_name, 'karidns-webadmin');
  assert.equal(o.connectionTimeoutMillis, 3000);
  assert.equal(o.types.getTypeParser(20), Number, 'int8 as a number');
  assert.equal(o.types.getTypeParser(25, 'text')(), 'parsed 25');
  assert.deepEqual(FakePool.last.log[0], ['SELECT 1', undefined]);
  FakePool.last.handlers.error(new Error('idle client died'));
  assert.equal(errors[0].message, 'idle client died');
  const b2 = new PgBackend({ pg: FakePg, conn: {} });
  await b2.open();
  assert.equal(FakePool.last.opts.connectionTimeoutMillis, 10000);
  FakePool.last.handlers.error(new Error('ignored by default'));
  await b.close();
  assert.equal(b.pool, null);
  await b.close();
});

test('PostgreSQL: a transaction sets the principal and the change set; a read is READ ONLY', async () => {
  const b = new PgBackend({ pg: FakePg, conn: {} });
  await b.open();
  const pool = FakePool.last;
  pool.log.length = 0;
  const r = await b.tx({ principal: 42, changeSet: 'cs-9', write: true }, async (tx) => {
    assert.equal(tx.dialect, 'pg');
    assert.equal(tx.A, 'karidns_auth.');
    assert.equal(tx.z('my_schema'), '"my_schema".');
    assert.equal(tx.ts(5).getTime(), 5);
    assert.equal(tx.list('d.name', 3, 'text'), 'd.name = ANY($3::text[])');
    assert.equal(tx.list('id', 1, 'bigint'), 'id = ANY($1::bigint[])');
    assert.deepEqual(tx.listParam(['a']), ['a']);
    assert.deepEqual(await tx.all('SELECT a', [undefined, 1]), [{ a: 1 }, { a: 2 }]);
    assert.deepEqual(await tx.get('SELECT a'), { a: 1 });
    assert.deepEqual(await tx.run('UPDATE x', [1, undefined]), { changes: 2 });
    await tx.setPrincipal(77);
    return 'done';
  });
  assert.equal(r, 'done');
  assert.deepEqual(pool.log.map((l) => l[0]), [
    'BEGIN', "SELECT set_config('karidns.principal', $1, true), set_config('karidns.change_set', $2, true), set_config('statement_timeout', '30000', true), set_config('jit', 'off', true)",
    'SELECT a', 'SELECT a', 'UPDATE x', "SELECT set_config('karidns.principal', $1, true)", 'COMMIT',
  ]);
  assert.deepEqual(pool.log[1][1], ['42', 'cs-9']);
  assert.deepEqual(pool.log[2][1], [null, 1], 'undefined is NULL');
  assert.deepEqual(pool.log[5][1], ['77']);
  assert.deepEqual(pool.released, [false]);
  pool.log.length = 0;
  await b.tx({}, async () => {});
  assert.equal(pool.log[0][0], 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
  assert.deepEqual(pool.log[1][1], ['', '']);
});

test('PostgreSQL: an error rolls back, the connection is given back (as broken when even the rollback fails)', async () => {
  const b = new PgBackend({ pg: FakePg, conn: {} });
  await b.open();
  const pool = FakePool.last;
  pool.log.length = 0;
  await assert.rejects(b.tx({ write: true }, async () => { throw new Error('boom'); }), /boom/);
  assert.equal(pool.log.at(-1)[0], 'ROLLBACK');
  assert.deepEqual(pool.released, [false]);
  pool.failOn = /^ROLLBACK/;
  await assert.rejects(b.tx({ write: true }, async () => { throw new Error('boom2'); }), /boom2/);
  assert.deepEqual(pool.released, [false, true]);
  pool.failOn = /^COMMIT/;
  const err = await b.tx({ write: true }, async () => 1).catch((e) => e);
  assert.equal(err.code, '42501');
  assert.equal(mapDbError(err), null, 'a privilege error is not mapped: the caller logs it as a bug');
}
);

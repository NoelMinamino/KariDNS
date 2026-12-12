import test from 'node:test';
import assert from 'node:assert/strict';
import { loadSqlite, isBusy, busyOr, retryBusy } from '../lib/sqlite.js';

test('loadSqlite: no ExperimentalWarning line, the original emitWarning is back, a missing module is explained', async () => {
  const before = process.emitWarning;
  const sqlite = await loadSqlite();
  assert.equal(typeof sqlite.DatabaseSync, 'function');
  assert.equal(process.emitWarning, before);
  await assert.rejects(loadSqlite(() => Promise.reject(new Error('no such module'))), /needs node:sqlite \(Node 22\.13 or newer\): no such module/);
  assert.equal(process.emitWarning, before);
  // the filter passes other warnings through, and an object-form ExperimentalWarning about something else
  const emit = process.emitWarning;
  let passed = 0;
  process.emitWarning = () => { passed++; };
  try {
    await loadSqlite(async () => {
      process.emitWarning('SQLite is an experimental feature', 'ExperimentalWarning');
      process.emitWarning('SQLite is an experimental feature', { type: 'ExperimentalWarning' });
      process.emitWarning('something else', 'ExperimentalWarning');
      process.emitWarning('SQLite deprecated', 'DeprecationWarning');
      return sqlite;
    });
  } finally {
    process.emitWarning = emit;
  }
  assert.equal(passed, 2);
});

const busyErr = () => Object.assign(new Error('database is locked'), { errcode: 5 });

test('isBusy / busyOr: SQLITE_BUSY in every variant (the extended codes too), and by message when there is no code; any other error goes on', () => {
  assert.equal(isBusy(busyErr()), true);
  assert.equal(isBusy(Object.assign(new Error('x'), { errcode: 5 | (2 << 8) })), true);       // SQLITE_BUSY_SNAPSHOT
  assert.equal(isBusy(Object.assign(new Error('x'), { errcode: 8 })), false);
  assert.equal(isBusy(new Error('database is locked')), true);
  assert.equal(isBusy(new Error('other')), false);
  assert.equal(isBusy(undefined), false);
  assert.deepEqual(busyOr(() => 7), { value: 7 });
  const e = busyErr();
  assert.deepEqual(busyOr(() => { throw e; }), { busy: e });
  assert.throws(() => busyOr(() => { throw new Error('boom'); }), /boom/);
});

test('retryBusy: tries again after 5 ms, doubling to 100 ms, until the total is used up; then the busy error', async () => {
  const waits = [];
  let clock = 0;
  const e = busyErr();
  await assert.rejects(retryBusy(async () => ({ busy: e }), { busyMs: 500, sleep: async (ms) => { waits.push(ms); clock += ms; }, now: () => clock }), (x) => x === e);
  assert.deepEqual(waits, [5, 10, 20, 40, 80, 100, 100, 100]);        // (the next 100 ms would pass 500)
  // done on the third attempt
  let n = 0;
  assert.equal(await retryBusy(async () => (++n < 3 ? { busy: e } : { value: 'ok' }), { busyMs: 500, sleep: async () => {} }), 'ok');
  assert.equal(n, 3);
  // another error is not retried; with the default sleep (a timer) and clock
  let m = 0;
  await assert.rejects(retryBusy(async () => { m++; throw new Error('boom'); }, { busyMs: 500 }), /boom/);
  assert.equal(m, 1);
  let k = 0;
  const t0 = Date.now();
  assert.equal(await retryBusy(async () => (++k < 2 ? { busy: e } : { value: 1 }), { busyMs: 500 }), 1);
  assert.ok(Date.now() - t0 >= 4, 'it waited for a timer');
});

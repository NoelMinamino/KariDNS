// Since when the servers have a DNSKEY RRset (a key rollover waits for it): after a reload that worked, never after a signature alone.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Served, ASK_AGAIN } from '../lib/served.js';

test('SQLite3: the time counts from the first reload that worked after the DNSKEY RRset changed; a longer TTL counts', () => {
  const s = new Served();
  assert.equal(s.cached(1, 'A'), Infinity);
  s.confirmed(1, 50);                                                       // (a zone nobody waits for)
  assert.equal(s.cached(1, 'A'), Infinity);
  s.signed(1, 'a.test', 'A', 300);
  assert.equal(s.cached(1, 'A'), Infinity);
  s.confirmed(1, 100);
  assert.equal(s.cached(1, 'A'), 400);
  s.signed(1, 'a.test', 'A', 200);                                          // signed again, the same keys
  s.confirmed(1, 900);
  assert.equal(s.cached(1, 'A'), 400);
  s.signed(1, 'a.test', 'A', 500);
  assert.equal(s.cached(1, 'A'), 600);
  assert.equal(s.cached(1, 'B'), Infinity);
  s.signed(1, 'a.test', 'B', 300);                                          // another RRset: from the start
  assert.equal(s.cached(1, 'B'), Infinity);
  assert.equal(s.waitsFor(1, 'B'), null);
  s.forget(1);
  assert.equal(s.cached(1, 'B'), Infinity);
});

test('PostgreSQL: every server has applied a request that is not older than the one of the signature, and did not fail for the zone', async () => {
  const s = new Served();
  const calls = [];
  let rows = [];
  const db = { serverStatus: async () => { calls.push('status'); return rows; } };
  const row = (serverId, generation, failedZones = '') => ({ serverId, generation, ok: !failedZones, failedZones });
  await s.ask(db, () => 1);
  assert.deepEqual(calls, [], 'nobody waits');
  s.signed(1, 'a.test', 'A', 300);
  await s.ask(db, () => 1);
  assert.deepEqual(calls, [], 'no request, nothing to look for');
  s.requested(1, 7);
  await s.ask(db, () => 100);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['any server']]);
  rows = [row('ns1', 7), row('ns2', 6, 'a.test.: an older failure')];
  await s.ask(db, () => 100);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['ns2']]);
  for (const [r, behind] of [
    [[row('ns1', 9, 'b.test.: x\nA.test.: refused'), row('ns2', 7)], ['ns1']],
    [[row('ns1', 9, 'a.test: refused')], ['ns1']],
  ]) {
    rows = r;
    await s.ask(db, () => 100);
    assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, behind]);
    // the next reload of another zone replaces the report: the failure counts all the same, until the zone is signed again and a newer request is applied
    rows = [row('ns1', 30), row('ns2', 30)];
    await s.ask(db, () => 100);
    assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, behind]);
    s.signed(1, 'a.test', 'A', 300);
    s.requested(1, 40);
    await s.ask(db, () => 100);
    assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['ns1', 'ns2']]);
    s.forget(1);
    s.signed(1, 'a.test', 'A', 300);
    s.requested(1, 7);
  }
  // held for the signer, or not read yet: the server serves the version before, but that goes by itself, without a new signature
  for (const text of ['held: a.test.', 'b.test.: x\nheld: b.test.\nheld: A.test.', 'pending: a.test.', 'held: b.test.\npending: A.test.']) {
    rows = [row('ns1', 9, text), row('ns2', 7)];
    await s.ask(db, () => 100);
    assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['ns1']], text);
  }
  s.signed(1, 'a.test', 'A', 300);                                          // (signed again, the same keys: the request that is waited for is the first)
  s.requested(1, 12);
  rows = [row('ns1', 7), row('ns2', 9, 'aa.test.: x\nheld: aa.test.\npending: aa.test.')];
  await s.ask(db, () => 200);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [500, null]);
  const n = calls.length;
  await s.ask(db, () => 300);
  assert.equal(calls.length, n);
});

test('PostgreSQL: a row that cannot name every zone: the zone is asked for by name, and the row says what became of it', async () => {
  for (const text of ['b.test.: x\n... and 3 more', '(more zones failed than are listed)', 'held: b.test.\nheld: ... and 3 more', 'pending: ... and zones that are not looked at yet', '... and more']) {
    const s = new Served();
    const asked = [];
    let rows = [], next = 20;
    const db = { serverStatus: async () => rows, requestReload: async (zone) => { asked.push(zone); return next++; } };
    const row = (serverId, generation, failedZones = '') => ({ serverId, generation, ok: !failedZones, failedZones });
    const look = async (t) => { await s.ask(db, () => t); return [s.cached(1, 'A'), s.waitsFor(1, 'A'), asked.length]; };
    s.signed(1, 'a.test', 'A', 300);
    s.requested(1, 7);
    rows = [row('ns1', 7, text), row('ns2', 7)];
    assert.deepEqual(await look(1000), [Infinity, ['ns1'], 1], text);
    // the request is not applied yet: a report of before says nothing about it, whatever it leaves out
    rows = [row('ns1', 8), row('ns2', 8)];
    assert.deepEqual(await look(1005), [Infinity, ['ns1', 'ns2'], 1], text);
    // applied, and the zone is not named: it may be one of the others still; asked for again after a while, not at every look
    rows = [row('ns1', 20, text), row('ns2', 20)];
    assert.deepEqual(await look(1010), [Infinity, ['ns1'], 1], text);
    rows = [row('ns1', 20), row('ns2', 20)];
    assert.deepEqual(await look(1015), [Infinity, ['ns1'], 1], 'a report that cannot tell counts until the zone was asked for again');
    assert.deepEqual(await look(1000 + ASK_AGAIN), [Infinity, ['ns1'], 2], text);
    // named: not here yet, then installed
    rows = [row('ns1', 21, `pending: a.test.\n${text}`), row('ns2', 21)];
    assert.deepEqual(await look(1070), [Infinity, ['ns1'], 2], text);
    rows = [row('ns1', 21, `served: a.test.\n${text}`), row('ns2', 21)];
    assert.deepEqual(await look(1075), [1375, null, 2], text);
  }
  // ... and one that was refused is a failure, as ever
  const s = new Served();
  s.signed(1, 'a.test', 'A', 300);
  s.requested(1, 7);
  await s.ask({ serverStatus: async () => [{ serverId: 'ns1', generation: 7, ok: false, failedZones: 'a.test.: bad\n... and 3 more' }], requestReload: async () => assert.fail('asked again') }, () => 1);
  assert.deepEqual(s.waitsFor(1, 'A'), ['ns1']);
});

// Since when the servers have a DNSKEY RRset (a key rollover waits for it): after a reload that worked, never after a signature alone.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Served, SETTLE } from '../lib/served.js';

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
    [[row('ns1', 9, 'b.test.: x\n... and 3 more')], ['ns1']],               // (it may be one of them)
    [[row('ns1', 9, '(more zones failed than are listed)')], ['ns1']],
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
  // held for the signer: the server serves the version before, but that goes by itself, without a new signature
  for (const text of ['held: a.test.', 'b.test.: x\nheld: b.test.\nheld: A.test.', 'held: b.test.\nheld: ... and 3 more']) {
    rows = [row('ns1', 9, text), row('ns2', 7)];
    await s.ask(db, () => 100);
    assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['ns1']], text);
  }
  s.signed(1, 'a.test', 'A', 300);                                          // (signed again, the same keys: the request that is waited for is the first)
  s.requested(1, 12);
  rows = [row('ns1', 7), row('ns2', 9, 'aa.test.: x\nheld: aa.test.')];
  // the row must say so for SETTLE seconds: a zone that turns out to be held when it is read is named then
  await s.ask(db, () => 100);
  await s.ask(db, () => 100 + SETTLE - 1);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, []]);
  const good = rows;
  rows = [row('ns1', 7, 'held: a.test.'), good[1]];
  await s.ask(db, () => 100 + SETTLE);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [Infinity, ['ns1']]);
  rows = good;
  await s.ask(db, () => 200 - SETTLE);
  await s.ask(db, () => 200);
  assert.deepEqual([s.cached(1, 'A'), s.waitsFor(1, 'A')], [500, null]);
  const n = calls.length;
  await s.ask(db, () => 300);
  assert.equal(calls.length, n);
});

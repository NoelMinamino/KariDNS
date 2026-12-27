// The scheduler loop with a fake database, a fake pipeline and a clock we move by hand.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseConfig } from '../lib/config.js';
import { Daemon, REQUEST_POLL, REQUEST_BATCH, CATCHUP_EVERY, LOCKED_DELAY, RELOAD_NOTE, RELOAD_SAY } from '../lib/daemon.js';
import { backoff, busyDelay } from '../lib/scheduler.js';

const CONF = 'database = sqlite3\nsqlite-file = /db\nkarictl-config = /k\nworkers = 2\nvalidity = 14d\nrefresh = 3d\njitter = 1d\ndebounce = 5';

function make(over = {}) {
  const logs = [];
  const clock = { now: 1_000_000 };
  const calls = [];
  const db = {
    due: [],
    reqs: [],
    signer: [],
    catch: [],
    rows: [],
    cursor: 'c0',
    gap: false,
    failRecord: false,
    async changesStart() { return this.cursor; },
    async catchUp() { calls.push(['catchUp']); return this.catch; },
    async markDue(ids, now) { calls.push(['markDue', ids, now]); },
    async dueZones(now, limit) { calls.push(['dueZones', now, limit]); return this.due; },
    async pendingRequests(limit) { calls.push(['pendingRequests', limit]); return this.reqs; },
    async signerZones(ids) { calls.push(['signerZones', ids]); return this.signer.filter((z) => ids.includes(z.id)); },
    async changesSince(cursor) { calls.push(['changesSince', cursor]); if (this.failChanges) throw new Error('db down'); return { rows: this.rows.splice(0), cursor: 'c1', gap: this.gap }; },
    async waitForChange() { await new Promise((r) => setTimeout(r, 2)); },
    async recordSuccess(id, s) { calls.push(['recordSuccess', id, s]); if (this.failRecord) throw new Error('cannot write'); },
    async recordNotice(id, text) { calls.push(['recordNotice', id, text]); if (this.failNotice) throw new Error('cannot write it'); },
    async recordFailure(id, f) { calls.push(['recordFailure', id, f.error, f.nextDue(2) - clock.now, f.nextDue(1) - clock.now]); this.attempts = (this.attempts ?? 0) + 1; return this.attempts; },
    async finishRequest(id, state, message, now) { calls.push(['finishRequest', id, state, message, now]); },
    wake() { calls.push(['wake']); },
  };
  const signed = [];
  const outcomes = new Map();
  const ctx = { config: parseConfig(CONF) };
  const sign = async (c, job) => {
    signed.push(job);
    const o = outcomes.get(job.domainId);
    const out = typeof o === 'function' ? o(job) : o;
    if (out instanceof Error) throw out;
    return out ?? { status: 'signed', serial: 5, minExpire: clock.now + 1209600, durationMs: 9, request: null, warnings: [] };
  };
  const log = { info: (m) => logs.push(`info ${m}`), warn: (m) => logs.push(`warn ${m}`), error: (m) => logs.push(`error ${m}`) };
  const d = new Daemon({ db, ctx, sign, log, clock: () => clock.now, sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 3))), rand: () => 0, tickMs: 5, changePollMs: 5, ...over });
  return { d, db, ctx, calls, logs, clock, signed, outcomes, sign };
}
const idle = async (d) => { await Promise.allSettled([...d.inflight.values()]); };
const find = (calls, name) => calls.filter((c) => c[0] === name);

test('start: the change log position and the catch-up scan, then the loops; stop waits for the zones', async () => {
  const m = make();
  m.db.catch = [4, 5];
  await m.d.start();
  assert.equal(m.d.cursor, 'c0');
  assert.deepEqual(find(m.calls, 'markDue')[0], ['markDue', [4, 5], 1_000_000]);
  assert.ok(m.logs.some((l) => /2 zone\(s\) to look at after the catch-up scan/.test(l)));
  assert.equal(m.d.workers, 2);
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  let release;
  m.outcomes.set(1, () => new Promise((r) => { release = () => r({ status: 'signed', serial: 2, minExpire: null, durationMs: 1, request: null }); }));
  while (m.d.inflight.size === 0) await new Promise((r) => setTimeout(r, 5));
  const stopped = m.d.stop();
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(m.d.inflight.size === 1, 'the running zone is not cut off');
  release();
  await stopped;
  assert.equal(m.d.inflight.size, 0);
  assert.ok(find(m.calls, 'wake').length === 1);
  assert.equal(find(m.calls, 'recordSuccess').length >= 1, true);
});

test('start without anything to catch up', async () => {
  const m = make();
  await m.d.start();
  await m.d.stop();
  assert.equal(find(m.calls, 'markDue').length, 0);
});

test('tick: up to `workers` jobs, key requests first, a zone once at a time', async () => {
  const m = make();
  m.db.reqs = [{ id: 11, domainId: 3, zone: 'req.test', kind: 'enable' }];
  m.db.due = [{ domainId: 3, zone: 'req.test', attempts: 0 }, { domainId: 1, zone: 'a.test', attempts: 0 }, { domainId: 2, zone: 'b.test', attempts: 0 }];
  let release;
  m.outcomes.set(3, () => new Promise((r) => { release = () => r({ status: 'skipped', reason: 'x' }); }));
  await m.d.tick();
  assert.deepEqual(m.signed.map((j) => [j.domainId, j.request?.id ?? null]), [[3, 11], [1, null]]);
  assert.equal(m.d.inflight.size, 2);
  assert.equal(find(m.calls, 'dueZones')[0][2], 2 * 4 + 1, 'the due list is read with a limit');
  // no free worker: nothing more is read
  const n = m.calls.length;
  await m.d.tick();
  assert.equal(m.calls.length, n + 0 + find(m.calls.slice(n), 'markDue').length);
  release();
  await idle(m.d);
});

test('tick: a zone that waits (notBefore) or runs is not started; the request list is polled every few seconds', async () => {
  const m = make();
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  m.d.notBefore.set(1, m.clock.now + 10);
  await m.d.tick();
  assert.equal(m.signed.length, 0);
  m.clock.now += 10;
  await m.d.tick();
  assert.equal(m.signed.length, 1);
  await idle(m.d);
  const polls = () => find(m.calls, 'pendingRequests').length;
  const p0 = polls();
  m.clock.now += REQUEST_POLL - 1;
  await m.d.tick();
  assert.equal(polls(), p0);
  m.clock.now += 1;
  await m.d.tick();
  assert.equal(polls(), p0 + 1);
  await idle(m.d);
  // a request whose zone waits stays in the list
  m.db.reqs = [{ id: 1, domainId: 9, zone: 'w.test', kind: 'add' }];
  m.d.notBefore.set(9, m.clock.now + 100);
  m.clock.now += REQUEST_POLL;
  m.db.due = [];
  await m.d.tick();
  assert.ok(!m.signed.some((j) => j.domainId === 9));
});

test('tick: a request that a poll listed while its job ran is not started a second time when the job is done', async () => {
  const m = make();
  m.db.reqs = [{ id: 7, domainId: 5, zone: 'r.test', kind: 'enable', algorithm: 13 }];
  let release;
  m.outcomes.set(5, () => new Promise((r) => { release = () => r({ status: 'signed', serial: 2, minExpire: null, durationMs: 1, request: { state: 'done', message: 'ok' } }); }));
  await m.d.tick();
  assert.equal(m.signed.length, 1);
  m.clock.now += REQUEST_POLL;
  await m.d.tick();                       // the poll lists the request again: it is still pending in the database while the job runs
  assert.equal(m.signed.length, 1);
  assert.equal(m.d.requests.length, 1);
  release();
  await idle(m.d);
  assert.equal(m.d.requests.length, 0);
  await m.d.tick();
  assert.equal(m.signed.length, 1, 'the zone was signed once for the one request');
});

test('tick: a full batch of key requests is followed by the next batch at once, a short one waits for the poll interval', async () => {
  const m = make();
  m.ctx.config.settings.workers = 100;
  const batch = (from, n) => Array.from({ length: n }, (_, i) => ({ id: from + i, domainId: from + i, zone: `r${from + i}.test`, kind: 'enable', algorithm: 13 }));
  m.db.reqs = batch(1, REQUEST_BATCH);
  await m.d.tick();
  assert.equal(m.signed.length, REQUEST_BATCH);
  await idle(m.d);
  const polls = () => find(m.calls, 'pendingRequests').length;
  assert.equal(polls(), 1);
  m.db.reqs = batch(1000, 3);
  await m.d.tick();                       // no time has passed: the list was full and is empty, so the database is asked again
  assert.equal(polls(), 2);
  assert.equal(m.signed.length, REQUEST_BATCH + 3);
  await idle(m.d);
  m.db.reqs = batch(2000, 3);
  await m.d.tick();                       // the last batch was short: the poll interval applies
  assert.equal(polls(), 2);
  assert.equal(m.signed.length, REQUEST_BATCH + 3);
});

test('the catch-up scan runs again every hour', async () => {
  const m = make();
  await m.d.tick();
  const n = () => find(m.calls, 'catchUp').length;
  assert.equal(n(), 1);
  m.clock.now += CATCHUP_EVERY - 1;
  await m.d.tick();
  assert.equal(n(), 1);
  m.clock.now += 1;
  m.db.catch = [8];
  await m.d.tick();
  assert.equal(n(), 2);
  assert.deepEqual(find(m.calls, 'markDue').at(-1)[1], [8]);
});

test('signed: the state with next_due from the expiration, the request answered, warnings logged', async () => {
  const m = make();
  const exp = m.clock.now + 1209600;
  m.outcomes.set(1, { status: 'signed', serial: 9, minExpire: exp, generation: 17, durationMs: 33, request: { state: 'done', message: 'enabled' }, warnings: ['karictl failed'] });
  m.db.reqs = [{ id: 7, domainId: 1, zone: 'a.test', kind: 'enable' }];
  m.d.changed.set(1, 2);
  m.d.busy.set(1, 2);
  m.d.notBefore.set(1, 1);
  await m.d.tick();
  await idle(m.d);
  const [, id, s] = find(m.calls, 'recordSuccess')[0];
  assert.equal(id, 1);
  // rand() = 0: no jitter taken off; 0.7: the generation the signature left goes into the state (signed_generation)
  assert.deepEqual(s, { signedAt: m.clock.now + 1, serial: 9, minExpire: exp, generation: 17, nextDue: exp - 259200, durationMs: 33 });
  assert.deepEqual(find(m.calls, 'finishRequest')[0], ['finishRequest', 7, 'done', 'enabled', m.clock.now]);
  assert.ok(m.logs.some((l) => /signed a\.test: serial 9, 33 ms, request 7 done/.test(l)));
  assert.ok(m.logs.some((l) => /warn a\.test: karictl failed/.test(l)));
  assert.deepEqual(find(m.calls, 'recordNotice')[0], ['recordNotice', 1, null]);          // (a warning of the run alone is no state of the zone)
  assert.equal(m.d.changed.has(1) || m.d.busy.has(1) || m.d.notBefore.has(1), false);
  assert.equal(m.d.stats.signed, 1);
});

test('a reload that failed is repeated alone, with the backoff, until the server has the zone: no new signature, the usual next_due, and last_warning says it meanwhile', async () => {
  const asked = [];
  const answers = [{ warning: 'karictl reload a.test failed: down' }, {}];
  const m = make({ reload: async (ctx, z, cwd) => { asked.push([z, cwd]); return answers.shift(); } });
  m.ctx.work = '/work';
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  const minExpire = m.clock.now + 1209600;
  m.outcomes.set(1, { status: 'signed', serial: 5, generation: 41, minExpire, durationMs: 9, request: null, warnings: ['down'], notice: 'careful', reload: { warning: 'down' } });
  await m.d.tick();
  await idle(m.d);
  assert.equal(find(m.calls, 'recordSuccess')[0][2].nextDue, minExpire - 3 * 86400);
  const names = m.calls.map((c) => c[0]);
  assert.ok(names.indexOf('recordNotice') < names.indexOf('recordSuccess'), 'a signer that dies after the state still finds the zone by its warning');
  assert.deepEqual(find(m.calls, 'recordNotice')[0][2], `careful; ${RELOAD_NOTE}down`);
  m.db.due = [];
  m.clock.now += backoff(1) - 1;
  await m.d.tick();
  assert.equal(asked.length, 0);
  m.clock.now += 1;
  await m.d.tick();
  assert.equal(m.d.inflight.size, 1, 'it counts as a worker, and the zone is not signed meanwhile');
  await idle(m.d);
  assert.deepEqual(asked[0], [{ domainId: 1, zone: 'a.test', serial: 5, generation: 41 }, '/work']);
  m.clock.now += backoff(2);
  await m.d.tick();
  await idle(m.d);
  assert.equal(asked.length, 2);
  assert.ok(m.logs.includes('info a.test: the server has the signed zone now'));
  assert.deepEqual(find(m.calls, 'recordNotice').at(-1), ['recordNotice', 1, 'careful']);
  m.clock.now += 100000;
  await m.d.tick();
  assert.equal(asked.length, 2);
  assert.equal(m.signed.length, 1, 'no new signature, no new serial');
});

test('a reload that goes on failing: one line an hour, one for all zones', async () => {
  const m = make({ reload: async (ctx, z) => ({ warning: `${z.zone} down` }) });
  m.ctx.config.settings.workers = 20;
  for (let i = 1; i <= 8; i++) m.outcomes.set(i, { status: 'signed', serial: 5, generation: 41, minExpire: m.clock.now + 1209600, durationMs: 9, request: null, warnings: ['down'], reload: { warning: 'down' } });
  m.db.due = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => ({ domainId: i, zone: `z${i}.test`, attempts: 0 }));
  await m.d.tick();
  await idle(m.d);
  m.db.due = [];
  const n = m.logs.length;
  for (let t = 0; t < 86400; t += 60) {
    m.clock.now += 60;
    await m.d.tick();
    await idle(m.d);
  }
  const said = m.logs.slice(n);
  assert.match(said[0], /^warn the reload of 8 signed zones still fails \(z1\.test, z2\.test, z3\.test, z4\.test, z5\.test, \.\.\.\), asked again; the last: z8\.test down$/);
  assert.ok(said.length >= 20 && said.length <= 86400 / RELOAD_SAY, `${said.length} lines in a day`);
  assert.equal(m.signed.length, 8);
});

test('a reload that failed is forgotten when the zone is signed, not when a run of it fails; it waits for a free worker', async () => {
  const asked = [];
  let answer = { again: true };
  const m = make({ reload: async (ctx, z) => { asked.push(z.zone); return answer; } });
  const signed = (reload) => ({ status: 'signed', serial: 5, generation: 41, minExpire: m.clock.now + 1209600, durationMs: 9, request: null, warnings: [], reload });
  const due = async (o) => { m.outcomes.set(1, o); m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }]; await m.d.tick(); await idle(m.d); m.db.due = []; m.d.notBefore.clear(); };
  await due(signed({ again: true }));
  assert.ok(m.logs.some((l) => /^info a\.test: changed again since it was signed/.test(l)));
  assert.equal(m.d.reloads.size, 0);
  await due(signed({ warning: 'down' }));
  assert.equal(m.d.reloads.size, 1);
  await due(signed({}));
  assert.equal(m.d.reloads.size, 0);
  await due(signed({ warning: 'down' }));
  for (const o of [{ status: 'failed', error: 'x' }, { status: 'changed' }, { status: 'busy' }, { status: 'locked' }]) {
    await due(o);
    assert.equal(m.d.reloads.size, 1, `${o.status}: the server still lacks the version before`);
  }
  m.clock.now += 60;
  m.ctx.config.settings.workers = 1;
  m.db.due = [{ domainId: 2, zone: 'b.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  assert.deepEqual(asked, [], 'the worker signed b.test');
  m.db.due = [];
  const n = m.logs.length;
  await m.d.tick();
  await idle(m.d);
  assert.deepEqual(asked, ['a.test']);
  assert.ok(m.logs.slice(n).some((l) => /^info a\.test: changed again since it was signed/.test(l)));
  assert.equal(m.d.reloads.size, 0);
  await due(signed({ warning: 'down' }));
  await due({ status: 'skipped', reason: 'not ours' });
  assert.equal(m.d.reloads.size, 0);
});

test('a signer that is started asks once for the reloads that had not worked', async () => {
  const asked = [];
  const m = make({ reload: async (ctx, z) => { asked.push(z); return {}; } });
  m.db.reloadsWaiting = async (note) => [{ domainId: 1, zone: 'a.test', serial: 5, generation: 41, warning: `careful; ${note}down` }, { domainId: 2, zone: 'b.test', serial: 6, generation: 7, warning: `${note}down` }];
  await m.d.start();
  while (find(m.calls, 'recordNotice').length < 2) await new Promise((r) => setTimeout(r, 5));
  await m.d.stop();
  assert.deepEqual(asked, [{ domainId: 1, zone: 'a.test', serial: 5, generation: 41 }, { domainId: 2, zone: 'b.test', serial: 6, generation: 7 }]);
  assert.deepEqual(find(m.calls, 'recordNotice').map((c) => c[2]), ['careful', null]);
  assert.equal(m.signed.length, 0);
  const f = make();
  f.db.reloadsWaiting = async () => { throw new Error('locked'); };
  await f.d.start();
  await f.d.stop();
  assert.ok(f.logs.some((l) => /^error the zones whose reload had failed cannot be read.*locked/.test(l)));
});

test('PostgreSQL: the daemon looks at the servers while a rollover waits for them, and only then', async () => {
  const m = make();
  m.ctx.config.settings.database = 'pg';
  let rows = [{ serverId: 'ns1', generation: 9, ok: true, failedZones: '' }, { serverId: 'ns2', generation: 8, ok: true, failedZones: '' }];
  let asked = 0;
  m.db.serverStatus = async () => { asked++; if (!rows) throw new Error('no such table'); return rows; };
  const pass = async () => { m.clock.now += REQUEST_POLL; await m.d.tick(); };
  await pass();
  assert.equal(asked, 0);
  m.d.served.signed(1, 'a.test', 'K', 300);
  m.d.served.requested(1, 9);
  await pass();
  assert.deepEqual([asked, m.d.served.cached(1, 'K'), m.d.served.waitsFor(1, 'K')], [1, Infinity, ['ns2']]);
  const good = rows;
  rows = null;
  await pass();
  await pass();
  assert.equal(m.logs.filter((l) => /^error the state of the servers cannot be read .*no such table/.test(l)).length, 1);
  rows = good;
  rows[1].generation = 9;
  await pass();
  assert.equal(m.d.served.cached(1, 'K'), Infinity);
  await pass();                                                   // (the same a look later: REQUEST_POLL is not shorter than SETTLE)
  assert.equal(m.d.served.cached(1, 'K'), m.clock.now + 300);
  const n = asked;
  await pass();
  assert.equal(asked, n);
});

test('signed: per-zone settings decide next_due', async () => {
  const m = make();
  m.ctx.config = parseConfig(`${CONF}\n[zone a.test]\nvalidity = 2h\nrefresh = 20m\njitter = 5m`);
  const exp = m.clock.now + 7200;
  m.outcomes.set(1, { status: 'signed', serial: 9, minExpire: exp, durationMs: 1, request: null });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  assert.equal(find(m.calls, 'recordSuccess')[0][2].nextDue, exp - 1200);
});

test('signed: an earliest expiration in the past or absurd never makes the zone due the next second (review W1-L5)', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'signed', serial: 9, minExpire: m.clock.now - 3600, durationMs: 1, request: null });
  m.outcomes.set(2, { status: 'signed', serial: 9, minExpire: 1e15, durationMs: 1, request: null });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }, { domainId: 2, zone: 'b.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  const rec = new Map(find(m.calls, 'recordSuccess').map(([, id, s]) => [id, s]));
  assert.equal(rec.get(1).nextDue, m.clock.now + 3600, 'past: one hour, not now + 1');
  assert.equal(rec.get(1).minExpire, m.clock.now - 3600);
  // absurd: not stored (PostgreSQL's to_timestamp would refuse it, and the run would be repeated every 30 s), the fallback validity - refresh - jitter
  assert.equal(rec.get(2).minExpire, null);
  assert.equal(rec.get(2).nextDue, m.clock.now + 1209600 - 259200 - 86400);
  assert.ok(m.logs.some((l) => /^warn a\.test: the earliest signature of the zone expires at .*, within refresh of now/.test(l)), m.logs.join('\n'));
  assert.ok(m.logs.some((l) => /^warn b\.test: karidns-zone reported the earliest signature expiration 1000000000000000/.test(l)));
});

test('key-added: the request is answered and the zone made due for the next run', async () => {
  const m = make();
  m.outcomes.set(4, { status: 'key-added', request: { state: 'done', message: 'key 1 added' } });
  m.db.reqs = [{ id: 3, domainId: 4, zone: 'k.test', kind: 'add' }];
  await m.d.tick();
  await idle(m.d);
  assert.deepEqual(find(m.calls, 'finishRequest')[0], ['finishRequest', 3, 'done', 'key 1 added', m.clock.now]);
  assert.deepEqual(find(m.calls, 'markDue').at(-1), ['markDue', [4], m.clock.now]);
});

test('changed (exit status 3): signed again at once, three times; then the error backoff', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'changed' });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  for (let i = 1; i <= 3; i++) {
    await m.d.tick();
    await idle(m.d);
    assert.equal(m.d.changed.get(1), i);
    assert.equal(m.d.notBefore.get(1), m.clock.now, 'at once');
  }
  assert.equal(find(m.calls, 'markDue').filter((c) => c[1][0] === 1).length, 3);
  assert.equal(find(m.calls, 'recordFailure').length, 0);
  await m.d.tick();
  await idle(m.d);
  const f = find(m.calls, 'recordFailure');
  assert.equal(f.length, 1);
  assert.equal(f[0][2], 'the zone kept changing while it was signed');
  assert.equal(m.d.changed.has(1), false);
  assert.equal(m.d.notBefore.has(1), false, 'the delay is next_due in the state table');
  assert.equal(m.d.stats.failed, 1);
});

test('changed on a request: the request stays pending, no state is written', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'changed' });
  m.db.reqs = [{ id: 1, domainId: 1, zone: 'a.test', kind: 'enable' }];
  await m.d.tick();
  await idle(m.d);
  assert.equal(find(m.calls, 'markDue').length, 0);
  assert.equal(find(m.calls, 'finishRequest').length, 0);
  for (let i = 0; i < 3; i++) { m.d.changed.set(1, 3); await m.d.handle({ domainId: 1, zone: 'a.test', request: { id: 1 } }, { status: 'changed' }); }
  assert.deepEqual(find(m.calls, 'finishRequest')[0].slice(1, 3), [1, 'failed']);
  assert.equal(find(m.calls, 'recordFailure').length, 0);
});

test('busy (exit status 4): a short delay that doubles', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'busy' });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  const delays = [];
  for (let i = 0; i < 3; i++) {
    m.clock.now += 100;
    await m.d.tick();
    await idle(m.d);
    delays.push(m.d.notBefore.get(1) - m.clock.now);
  }
  assert.deepEqual(delays, [busyDelay(1), busyDelay(2), busyDelay(3)]);
  assert.deepEqual(delays, [5, 10, 20]);
  assert.ok(m.logs.some((l) => /database is busy, trying again in 10 s/.test(l)));
});

test('locked by another instance, skipped', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'locked' });
  m.outcomes.set(2, { status: 'skipped', reason: 'the zone has no X-KARIDNS-SIGNER metadata' });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }, { domainId: 2, zone: 'b.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  assert.equal(m.d.notBefore.get(1), m.clock.now + LOCKED_DELAY);
  assert.equal(m.d.notBefore.get(2), m.clock.now + 60);
  assert.ok(m.logs.some((l) => /b\.test: skipped \(the zone has no X-KARIDNS-SIGNER metadata\)/.test(l)));
});

test('failed: attempts + 1, the error and the backoff; a failed request is answered', async () => {
  const m = make();
  m.outcomes.set(1, { status: 'failed', error: 'dnssec-signzone: boom', durationMs: 4 });
  m.outcomes.set(2, { status: 'failed', error: 'x', request: { state: 'failed', message: 'the request message' } });
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  m.db.reqs = [{ id: 5, domainId: 2, zone: 'b.test', kind: 'enable' }];
  await m.d.tick();
  await idle(m.d);
  const f = find(m.calls, 'recordFailure')[0];
  assert.deepEqual(f.slice(1), [1, 'dnssec-signzone: boom', backoff(2), backoff(1)]);
  assert.equal(m.d.notBefore.has(1), false);
  assert.deepEqual(find(m.calls, 'finishRequest')[0], ['finishRequest', 5, 'failed', 'the request message', m.clock.now]);
  assert.equal(m.d.notBefore.get(2), m.clock.now + 10);
  assert.ok(m.logs.some((l) => /error a\.test: dnssec-signzone: boom/.test(l)));
  // a failed request without a message of its own uses the error
  await m.d.failed({ domainId: 3, zone: 'c.test', request: { id: 6 } }, { error: 'plain error' });
  assert.equal(find(m.calls, 'finishRequest')[1][3], 'plain error');
});

test('a pipeline that throws is a failed zone; a database that cannot record the result is waited for', async () => {
  const m = make();
  m.outcomes.set(1, new Error('kaboom'));
  m.outcomes.set(2, new Error('kaboom 2'));
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  m.db.reqs = [{ id: 1, domainId: 2, zone: 'b.test', kind: 'enable' }];
  await m.d.tick();
  await idle(m.d);
  assert.match(find(m.calls, 'recordFailure')[0][2], /unexpected error: kaboom/);
  assert.equal(find(m.calls, 'finishRequest')[0][3], 'kaboom 2');
  const m2 = make();
  m2.db.failRecord = true;
  m2.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  await m2.d.tick();
  await idle(m2.d);
  assert.ok(m2.logs.some((l) => /a\.test: cannot record the result \(signed\): cannot write/.test(l)));
  assert.equal(m2.d.notBefore.get(1), m2.clock.now + 30);
});

test('the change log: a foreign change makes a signer zone due after the debounce, our own write does not', async () => {
  const m = make();
  m.db.signer = [{ id: 1, name: 'a.test' }, { id: 2, name: 'b.test' }];
  m.d.ownWrites.add({ xid: '77', seq_first: null, seq_last: null });
  m.db.rows = [{ domainId: 1, seq: 1, xid: '77' }, { domainId: 2, seq: 2, xid: '78' }, { domainId: 3, seq: 3, xid: '78' }];
  await m.d.ingest();
  assert.equal(m.d.cursor, 'c1');
  assert.equal(m.d.debounce.size, 3);
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0, 'not before the debounce');
  m.clock.now += 5;
  await m.d.flushChanges();
  assert.deepEqual(find(m.calls, 'signerZones')[0][1].sort(), [2, 3]);
  assert.deepEqual(find(m.calls, 'markDue').at(-1), ['markDue', [2], m.clock.now]);
  // nothing left, nothing to do
  const n = m.calls.length;
  await m.d.flushChanges();
  assert.equal(m.calls.length, n);
  // only a non-signer zone changed
  m.db.rows = [{ domainId: 3, seq: 4, xid: '79' }];
  await m.d.ingest();
  m.clock.now += 10;
  const k = find(m.calls, 'markDue').length;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, k);
});

test('a zone that is being signed keeps its changes until it is done; the write of that run is then ours', async () => {
  const m = make();
  m.db.signer = [{ id: 1, name: 'a.test' }];
  m.d.inflight.set(1, Promise.resolve());
  m.db.rows = [{ domainId: 1, seq: 10, xid: null }, { domainId: 1, seq: 11, xid: null }];
  await m.d.ingest();
  m.clock.now += 100;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0);
  m.d.inflight.clear();
  m.d.ownWrites.add({ xid: null, seq_first: 10, seq_last: 11 });
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0, 'only our own rows: not a change');
});

test('a pruned change log: everything is scanned again', async () => {
  const m = make();
  m.db.gap = true;
  m.db.catch = [6];
  await m.d.ingest();
  assert.ok(m.logs.some((l) => /pruned beyond our position/.test(l)));
  assert.deepEqual(find(m.calls, 'markDue').at(-1)[1], [6]);
});

test('the change loop survives a failing database', async () => {
  const m = make();
  m.db.failChanges = true;
  m.d.cursor = 'c0';
  m.d.loops.push(m.d.changeLoop());
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(m.logs.some((l) => /reading the change log failed: db down/.test(l)));
  await m.d.stop();
});

test('the change loop reads again at once after a full batch, and waits after the last one (0.6.1)', async () => {
  const m = make();
  const more = [true, true, false];
  let waits = 0;
  m.db.waitForChange = async () => { waits++; await new Promise((r) => setTimeout(r, 2)); };
  m.db.changesSince = async (cursor) => { m.calls.push(['changesSince', cursor]); return { rows: [], cursor: 'c1', gap: false, more: more.length ? more.shift() : false }; };
  m.d.cursor = 'c0';
  m.d.loops.push(m.d.changeLoop());
  await new Promise((r) => setTimeout(r, 30));
  await m.d.stop();
  assert.ok(find(m.calls, 'changesSince').length >= 3);
  assert.equal(more.length, 0);
  // a wait before every read but the two that follow a full batch (a stop may come between a wait and its read)
  const reads = find(m.calls, 'changesSince').length;
  assert.ok(waits >= reads - 2 && waits <= reads - 1, `${waits} waits for ${reads} reads`);
});

test('R4-22: a long change log (full batches, read without a wait) lets timers run between the batches, so that a stop is seen', async () => {
  const m = make();
  let reads = 0;
  m.db.waitForChange = () => new Promise((r) => { setTimeout(r, 5); });
  let timerRan;
  const at = new Promise((resolve) => { timerRan = resolve; });
  m.db.changesSince = async () => {
    if (reads++ === 0) setTimeout(() => timerRan(reads), 0);
    return { rows: [], cursor: 'c1', gap: false, more: reads < 2000 };
  };
  m.d.cursor = 'c0';
  m.d.loops.push(m.d.changeLoop());
  const seen = await at;
  await m.d.stop();
  assert.ok(seen < 2000, `the timer ran after ${seen} of 2000 batches`);
});

test('the main loop survives a failing scheduler pass', async () => {
  const m = make();
  m.db.dueZones = async () => { throw new Error('select failed'); };
  m.d.loops.push(m.d.mainLoop());
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(m.logs.some((l) => /scheduler: select failed/.test(l)));
  await m.d.stop();
});

test('no new job is started once the daemon stops', async () => {
  const m = make();
  m.d.stopping = true;
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  await m.d.tick();
  assert.equal(m.signed.length, 0);
});

test('SIGHUP: new settings for the zones to come; the database, the work-dir and the log need a restart', () => {
  const m = make();
  const next = parseConfig(`${CONF.replace('workers = 2', 'workers = 5').replace('debounce = 5', 'debounce = 10')}\nwork-dir = /elsewhere`);
  next.settings['sqlite-file'] = '/other.db';
  next.settings.log = 'local3';                      // (H7-S2: the logger is made once, so the old one stays and the log says so)
  m.d.lastCatchUp = 12345;
  m.d.reconfigure(next);
  assert.equal(m.d.workers, 5);
  assert.equal(m.d.debounce.debounce, 10);
  assert.equal(m.d.debounce.max, 60);
  assert.equal(m.ctx.config.settings['sqlite-file'], '/db');
  assert.equal(m.ctx.config.settings['work-dir'], '/var/db/karidns-signer/work');
  assert.equal(m.ctx.config.settings.log, 'stderr');
  assert.equal(m.logs.filter((l) => /needs a restart/.test(l)).length, 3);
  assert.ok(m.logs.some((l) => /the setting 'log' changed in the configuration: it needs a restart/.test(l)));
  assert.ok(m.logs.some((l) => /configuration read again/.test(l)));
  assert.equal(m.d.lastCatchUp, 0);
});

test('wakeLoop with nobody waiting is fine', () => {
  const m = make();
  m.d.wakeLoop();
  let woke = false;
  m.d.kick = () => { woke = true; };
  m.d.wakeLoop();
  assert.ok(woke && m.d.kick === null);
});

test('the sleep of the pipeline (retries of a key INSERT) does not hold up a stop', async () => {
  const slept = [];
  const m = make({ sleep: async (ms) => { slept.push(ms); } });
  await m.ctx.sleep(1000);
  m.d.stopping = true;
  await m.ctx.sleep(60000);
  assert.deepEqual(slept, [1000]);
});

test('changes read before a run are covered when it signs the zone; when it does not, they still make the zone due', async () => {
  const m = make();
  m.db.signer = [{ id: 1, name: 'a.test' }, { id: 2, name: 'b.test' }, { id: 3, name: 'c.test' }];
  // somebody made the zones and filed key requests; the signer starts at once, before the debounce of those rows is over
  m.db.rows = [{ domainId: 1, seq: 1, xid: '50' }, { domainId: 2, seq: 2, xid: '51' }, { domainId: 3, seq: 3, xid: '52' }];
  await m.d.ingest();
  m.outcomes.set(2, { status: 'busy' });
  m.db.reqs = [{ id: 1, domainId: 1, zone: 'a.test', kind: 'enable' }, { id: 2, domainId: 2, zone: 'b.test', kind: 'enable' }];
  const rec = m.db.recordSuccess.bind(m.db);
  m.db.recordSuccess = async (id, s) => { if (id === 3) throw new Error('cannot write'); return rec(id, s); };
  await m.d.tick();
  await idle(m.d);
  m.db.reqs = [];
  m.db.due = [{ domainId: 3, zone: 'c.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  m.clock.now += 5;
  await m.d.flushChanges();
  // a.test was signed: its row is covered; b.test (busy) and c.test (the result could not be recorded) keep theirs
  assert.deepEqual(find(m.calls, 'signerZones').at(-1)[1].sort(), [2, 3]);
});

test('a pass reads the change log before its first run: a change committed just before the run is covered, not signed again', async () => {
  const m = make();
  m.db.signer = [{ id: 1, name: 'a.test' }];
  // the zone was made and the request filed; the change loop has not read those rows yet
  m.db.rows = [{ domainId: 1, seq: 1, xid: '60' }];
  m.db.reqs = [{ id: 1, domainId: 1, zone: 'a.test', kind: 'enable' }];
  await m.d.tick();
  assert.equal(m.d.cursor, 'c1', 'read before the run');
  await idle(m.d);
  m.clock.now += 10;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0);
  // nothing to start: the change log is not read by the pass (the change loop does that)
  const n = find(m.calls, 'changesSince').length;
  m.db.reqs = [];
  m.clock.now += 10;
  await m.d.tick();
  assert.equal(find(m.calls, 'changesSince').length, n);
  // a change log that cannot be read does not keep the run from starting
  m.db.failChanges = true;
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  await m.d.tick();
  await idle(m.d);
  assert.equal(m.signed.length, 2);
  assert.ok(m.logs.some((l) => /error reading the change log failed: db down/.test(l)));
  // two reads at a time are made one after the other
  m.db.failChanges = false;
  m.db.rows = [{ domainId: 1, seq: 2, xid: '61' }];
  await Promise.all([m.d.ingest(), m.d.ingest()]);
  assert.equal(m.d.debounce.size, 1);
});

test('a change that comes while a run signs the zone (after its import, before the result is recorded) makes the zone due again once the run is done', async () => {
  // 0.7 review of signed_generation: the run's success (handle(): changed/busy/notBefore cleared, recordSuccess) must not drop such a change until the hourly scan
  const m = make();
  m.db.signer = [{ id: 1, name: 'a.test' }];
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  let release;
  m.outcomes.set(1, () => new Promise((r) => { release = () => { m.d.ownWrites.add({ xid: '70' }); r({ status: 'signed', serial: 6, minExpire: m.clock.now + 1209600, writeId: { xid: '70' }, generation: 9, durationMs: 1, request: null, warnings: [] }); }; }));
  m.d.changed.set(1, 1);                                    // (an earlier run found the zone changed: the counter the success clears)
  await m.d.tick();
  assert.equal(m.d.inflight.size, 1);
  m.db.due = [];
  // somebody's write commits after the run's import: its row comes in while the run is not done yet (its own write, xid 70, comes too)
  m.db.rows = [{ domainId: 1, seq: 20, xid: '71' }, { domainId: 1, seq: 21, xid: '70' }];
  await m.d.ingest();
  m.clock.now += 100;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0, 'kept while the zone is being signed');
  release();
  await idle(m.d);
  assert.equal(find(m.calls, 'recordSuccess').length, 1);
  assert.equal(m.d.changed.has(1), false);
  await m.d.flushChanges();
  assert.deepEqual(find(m.calls, 'markDue').map((c) => c[1]), [[1]], 'the foreign change makes the zone due at once, not at the hourly scan');
  // only the run's own write: not due again
  m.db.rows = [{ domainId: 1, seq: 22, xid: '70' }];
  await m.d.ingest();
  m.clock.now += 100;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 1);
});

// ---- 0.7 (external audit F-16, F-46, F-47, F-69)

test('a catch-up scan that fails does not stop the pass, nor the start; it is tried again after a backoff', async () => {
  const m = make();
  m.db.catchUp = async () => { m.calls.push(['catchUp']); throw new Error('value "123456789012345678901" is out of range for type bigint'); };
  await m.d.start();                                     // (it used to throw: daemon(8) restarted the signer every 10 s)
  assert.ok(m.logs.some((l) => /error the catch-up scan failed \(tried again in 60 s\): value .* is out of range/.test(l)));
  await m.d.stop();
  m.d.stopping = false;
  m.db.due = [{ domainId: 1, zone: 'a.test', attempts: 0 }];
  m.db.reqs = [{ id: 3, domainId: 2, zone: 'b.test', kind: 'enable' }];
  m.clock.now += REQUEST_POLL;
  await m.d.tick();
  await idle(m.d);
  assert.deepEqual(m.signed.map((j) => j.domainId).sort(), [1, 2], 'the requests and the due zones still run');
  const n = () => find(m.calls, 'catchUp').length;
  assert.equal(n(), 1, 'not again before the backoff');
  m.clock.now += 60;
  await m.d.tick();
  assert.equal(n(), 2);
  m.clock.now += 60;
  await m.d.tick();
  assert.equal(n(), 2, 'the second failure doubles the wait');
  m.clock.now += 60;
  m.db.catchUp = async () => { m.calls.push(['catchUp']); return [7]; };
  await m.d.tick();
  assert.equal(n(), 3);
  assert.deepEqual(find(m.calls, 'markDue').at(-1)[1], [7]);
  assert.equal(m.d.catchUpFails, 0);
  m.clock.now += 60;
  await m.d.tick();
  assert.equal(n(), 3, 'after a success: an hour');
});

test('a pruned change log whose scan fails: the main loop scans after the backoff', async () => {
  const m = make();
  m.d.lastCatchUp = m.clock.now;
  m.db.gap = true;
  let fail = true;
  m.db.catchUp = async () => { m.calls.push(['catchUp']); if (fail) throw new Error('db down'); return [6]; };
  await m.d.ingest();
  assert.equal(m.d.lastCatchUp, 0);
  fail = false;
  m.clock.now += 60;
  await m.d.tick();
  assert.deepEqual(find(m.calls, 'markDue').at(-1)[1], [6]);
});

test('changed zones whose marking fails are kept for the next flush (not lost until the hourly scan)', async () => {
  const m = make();
  m.d.lastCatchUp = m.clock.now;
  m.db.signer = [{ id: 2, name: 'b.test' }];
  m.db.rows = [{ domainId: 2, seq: 2, xid: '78' }];
  await m.d.ingest();
  m.clock.now += 5;
  const down = (msg) => async () => { throw new Error(msg); };
  const up = async (ids, now) => { m.calls.push(['markDue', ids, now]); };
  m.db.markDue = down('db down');
  await assert.rejects(m.d.flushChanges(), /db down/);
  assert.equal(m.d.debounce.size, 1, 'given back');
  m.db.markDue = up;
  await m.d.flushChanges();
  assert.equal(find(m.calls, 'markDue').length, 0, 'after the debounce again, not at once');
  m.clock.now += 5;
  m.db.markDue = down('still down');
  await m.d.tick();                                       // a pass logs it and goes on
  assert.ok(m.logs.some((l) => /the changed zones were not marked due \(tried again after the debounce\): still down/.test(l)));
  assert.ok(find(m.calls, 'dueZones').length >= 1, 'the rest of the pass ran');
  m.db.markDue = up;
  m.clock.now += 5;
  await m.d.flushChanges();
  assert.deepEqual(find(m.calls, 'markDue').at(-1)[1], [2]);
});

test('the due list is longer by the zones that wait in memory, so they do not keep the workers idle', async () => {
  const m = make();
  for (let id = 1; id <= 12; id++) m.d.notBefore.set(id, m.clock.now + 30);
  m.d.notBefore.set(99, m.clock.now - 1);                // over: forgotten
  await m.d.tick();
  assert.equal(find(m.calls, 'dueZones')[0][2], 2 * 4 + 12);
  assert.equal(m.d.notBefore.has(99), false);
});

test('SIGHUP: a database kept as it is must still fit the new file (sqlite3 kept, the new file is for pg: refused)', () => {
  const m = make();
  const next = parseConfig('database = pg\nconninfo-file = /c\nworkers = 7');
  assert.throws(() => m.d.reconfigure(next), /settings that need a restart kept as they are: .*karictl-config/);
  assert.equal(m.d.workers, 2, 'the old configuration stays');
  assert.equal(m.ctx.config.settings['karictl-config'], '/k');
});

test('0.8: what the signature has to say about the zone goes into the state; without the column the log says what to apply', async () => {
  for (const noNotice of [null, 'no column last_warning: apply db/x.sql']) {
    const m = make();
    m.db.noNotice = noNotice;
    m.outcomes.set(1, { status: 'signed', serial: 9, minExpire: m.clock.now + 1209600, durationMs: 3, request: null, warnings: ['no key is active'], notice: 'no key is active' });
    m.db.reqs = [{ id: 7, domainId: 1, zone: 'a.test', kind: 'enable' }];
    await m.d.tick();
    await idle(m.d);
    assert.deepEqual(find(m.calls, 'recordNotice')[0], ['recordNotice', 1, 'no key is active']);
    assert.equal(m.logs.some((l) => /warn a\.test: the WebAdmin does not show the warning above: no column last_warning: apply db\/x\.sql/.test(l)), noNotice !== null);
  }
});

test('0.8: a last_warning that cannot be written does not hold up the answer to the key request, and is no failure of the run', async () => {
  const m = make();
  m.db.failNotice = true;
  m.outcomes.set(1, { status: 'signed', serial: 9, minExpire: m.clock.now + 1209600, durationMs: 3, request: { state: 'done', message: 'enabled' }, warnings: ['no key is active'], notice: 'no key is active' });
  m.db.reqs = [{ id: 7, domainId: 1, zone: 'a.test', kind: 'enable' }];
  await m.d.tick();
  await idle(m.d);
  const names = m.calls.map((c) => c[0]);
  assert.deepEqual(find(m.calls, 'finishRequest').map((c) => c.slice(1, 4)), [[7, 'done', 'enabled']]);
  assert.ok(names.indexOf('finishRequest') < names.indexOf('recordNotice'), 'the answer comes first');
  assert.ok(m.logs.some((l) => /^warn a\.test: last_warning could not be written: cannot write it$/.test(l)));
  assert.equal(find(m.calls, 'recordSuccess').length, 1);
  assert.equal(find(m.calls, 'recordFailure').length, 0);
});

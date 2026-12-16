// The findings of the reviews of 2026-12-13 in the WebAdmin: what an administrator's repair of an account ends, what a session may do after TOTP was switched off, the
// bounds of one page, one export at a time, the limit of the code at the sign-in, the precondition of the SOA, and what a subdomain master is told of the zone.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { deploy, cast, makeRun, exit, ORIGIN } from './helpers.js';
import { newSession } from '../lib/session.js';
import { hotp, totpStep, base32Decode, tokenHash, tokenText, randomToken } from '../lib/crypto.js';
import * as S from '../lib/store.js';

const type = (r) => r.body?.type?.replace('urn:karidns:api:', '');
const ROOT_PW = 'correct horse battery';
const DOM_PW = 'dom password 12345';
const ISS = 'https://idp.example.test';

// a token of a principal, made straight in the database; -> its text
async function tokenOf(d, principalId, name = 't') {
  const secret = randomToken(32);
  const now = d.app.now();
  const id = await d.backend.tx({ write: true }, (tx) => S.createToken(tx, { principalId, name, secretHash: tokenHash(secret), readOnly: false, createdMs: now, expiresMs: now + 86400000 }));
  return tokenText(id, secret);
}
const works = async (d, token) => (await d.request('GET', '/auth/me', { token })).status;

// TOTP switched on for the session of a user with a password; -> { secret, s: the new session, code(step) }
async function enrol(d, s, password) {
  const e = await d.as(s)('POST', '/auth/totp', { body: { action: 'enroll', password } });
  assert.equal(e.status, 200, e.text);
  const secret = base32Decode(e.body.secret);
  const code = (off = 0) => hotp(secret, totpStep(d.app.now() / 1000) + off);
  const c = await d.as(s)('POST', '/auth/totp', { body: { action: 'confirm', code: code(), password } });
  assert.equal(c.status, 200, c.text);
  return { secret, code, s: { cookie: /karidns_session=([^;]+)/.exec(c.headers.get('set-cookie'))[1], csrf: c.body.csrf } };
}

// ---------------------------------------------------------------------------------------------------------------------------------- R4-11
test('R4-11: a changed and a removed identity link and reset-totp revoke the API tokens of the user; a first link, the same link and the user\'s own confirmation do not', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    d.app.oidc.byIssuer = (i) => (i === ISS ? { name: 'corp', label: 'Corp' } : undefined);
    const root = d.as(await d.login('root', ROOT_PW));
    const link = (subject) => root('PUT', `/principals/${c.dom}/oidc`, { body: { issuer: ISS, subject } });
    const other = await tokenOf(d, c.sub);

    const t1 = await tokenOf(d, c.dom);
    assert.equal((await link('a')).status, 200);
    assert.equal(await works(d, t1), 200, 'the first link takes nothing away');
    assert.equal((await link('a')).status, 200);
    assert.equal(await works(d, t1), 200, 'the same link again is no change');
    assert.equal((await link('b')).status, 200);
    assert.equal(await works(d, t1), 401, 'another identity');

    const t2 = await tokenOf(d, c.dom);
    assert.equal((await root('DELETE', `/principals/${c.dom}/oidc`)).status, 204);
    assert.equal(await works(d, t2), 401, 'the link removed');

    const t3 = await tokenOf(d, c.dom);
    await enrol(d, await d.login('dom', DOM_PW), DOM_PW);
    assert.equal(await works(d, t3), 200, 'the user\'s own confirmation of TOTP keeps the tokens');
    assert.equal((await root('POST', `/principals/${c.dom}/credentials`, { body: { action: 'unlock' } })).status, 200);
    assert.equal(await works(d, t3), 200, 'an unlock keeps them');
    assert.equal((await root('POST', `/principals/${c.dom}/credentials`, { body: { action: 'reset-totp' } })).status, 200);
    assert.equal(await works(d, t3), 401, 'reset-totp');
    assert.equal(await works(d, other), 200, 'the tokens of other users stay');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- R4-13
test('R4-13: switching TOTP off takes the second-factor mark from the session that stays: a user made a global master afterwards has to enrol again', async () => {
  const d = await deploy({ settings: { 'require-totp': 'global' } });
  try {
    const c = await cast(d);
    const t = await enrol(d, await d.login('dom', DOM_PW), DOM_PW);
    const grant = () => d.backend.tx({ write: true }, (tx) => S.createGrant(tx, { principalId: c.dom, role: 'global_master', schema: null, zone: null, suffix: null, policyId: c.all, grantedBy: null }));
    const off = await d.as(t.s)('POST', '/auth/totp', { body: { action: 'disable', password: DOM_PW, code: t.code(1) } });
    assert.equal(off.status, 200, off.text);
    assert.equal((await d.as(t.s)('GET', '/no-such-route')).status, 404, 'the session stays');
    assert.equal((await d.as(t.s)('GET', '/datasets')).status, 200, 'and owes nothing while TOTP is not required');
    await grant();
    const r = await d.as(t.s)('GET', '/datasets');
    assert.deepEqual([r.status, type(r)], [403, 'totp-required']);
    const me = await d.as(t.s)('GET', '/auth/me');
    assert.equal(me.body.session.totp_step, 'enrol');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- R4-21
// n A records of one owner of example.test (10.x.y.z from the number), straight into the database
const PAGE_RECORDS = S.PAGE_RECORDS ?? 10000;
const PAGE_TEXT = S.PAGE_TEXT ?? 8 << 20;
const manyRecords = (d, name, n, { type: t = 'A', ttl = 300, content = null } = {}) => d.backend.tx({ write: true }, (tx) => tx.run(
  `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < $1)
   INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
   SELECT 1, $2, $3, coalesce($4, '10.' || (i / 65536) || '.' || ((i / 256) % 256) || '.' || (i % 256)), $5 + (i = $1), 0, 0 FROM c`, [n, name, t, content, ttl]));
const RR = '/datasets/main/zones/example.test/rrsets';
const keysOf = (b) => b.rrsets.map((r) => `${r.name} ${r.type} ${r.records.length}`);
// every page of a list, with a bound on the pages
async function pages(as, path, key) {
  const out = [];
  let cursor = '';
  for (let i = 0; i < 50; i++) {
    const r = await as('GET', `${path}${path.includes('?') ? '&' : '?'}${cursor && `cursor=${cursor}`}`.replace(/[?&]$/, ''));
    assert.equal(r.status, 200, r.text);
    out.push(r.body);
    if (!r.body.next_cursor) return out;
    cursor = r.body.next_cursor;
  }
  throw new Error(`${path}: the pages of ${key} do not end`);
}

test('R4-21: a page of RRsets holds a bounded number of records: it ends before an RRset that does not fit, and a larger RRset is cut, with its count', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const N = PAGE_RECORDS;
    await manyRecords(d, 'big.example.test', N + 5, { ttl: 60 });
    await manyRecords(d, 'big.example.test', 2, { type: 'TXT', content: '"t"' });
    await manyRecords(d, 'half1.example.test', N / 2);
    await manyRecords(d, 'half2.example.test', N / 2);
    await manyRecords(d, 'half3.example.test', N / 2);
    const root = d.as(await d.login('root', ROOT_PW));
    const all = await pages(root, RR, 'rrsets');
    for (const p of all) assert.ok(p.rrsets.reduce((n, r) => n + r.records.length, 0) <= N, 'no page is larger');
    const got = all.flatMap(keysOf);
    assert.deepEqual(got.filter((k) => /big|half/.test(k)), [`big.example.test. A ${N}`, 'big.example.test. TXT 2', `half1.example.test. A ${N / 2}`, `half2.example.test. A ${N / 2}`, `half3.example.test. A ${N / 2}`]);
    assert.equal(new Set(got).size, got.length, 'nothing twice');
    assert.equal(got.filter((k) => !/big|half/.test(k)).length, 9, 'and nothing left out');
    const rrsets = all.flatMap((p) => p.rrsets);
    const big = rrsets.find((r) => r.name === 'big.example.test.' && r.type === 'A');
    assert.deepEqual([big.cut, big.record_count, big.ttl], [true, N + 5, 60]);
    assert.ok(rrsets.every((r) => r === big || (!('cut' in r) && !('record_count' in r))), 'only the cut one says so');
    // one RRset asked for: the other types of the name take nothing of its page
    const txt = await root('GET', `${RR}?name=big.example.test&type=TXT`);
    assert.deepEqual(keysOf(txt.body), ['big.example.test. TXT 2']);
    assert.equal(txt.body.next_cursor, null);
    const only = await root('GET', `${RR}?name=big.example.test&type=A`);
    assert.deepEqual([keysOf(only.body), only.body.rrsets[0].cut, only.body.next_cursor], [[`big.example.test. A ${N}`], true, null]);
    // limit and the records' bound together
    const one = await pages(root, `${RR}?limit=1&from=big`, 'rrsets');
    assert.deepEqual(one.map((p) => p.rrsets.length), one.map(() => 1));
  } finally {
    await d.close();
  }
});

test('G1-1: a page of RRsets holds a bounded size of contents as well: it ends before an RRset that does not fit, and what does not fit is not read', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const txt = (name, n, size, ttl = 300) => manyRecords(d, name, n, { type: 'TXT', ttl, content: `"${'x'.repeat(size - 2)}"` });
    const M = PAGE_TEXT;
    await txt('t1.example.test', 4, M / 8);              // half a page each: two fill a page to the last character
    await txt('t2.example.test', 4, M / 8);
    await txt('t3.example.test', 4, M / 8);
    await txt('t4.example.test', 10, M / 8, 60);         // more than a page
    await txt('t5.example.test', 1, M + 1);              // one record that is more than a page
    await txt('t6.example.test', 2, M + 1);
    await txt('t7.example.test', 1, 10);
    const root = d.as(await d.login('root', ROOT_PW));
    let most = 0;                                        // (the most text one statement gave the service)
    const { tx0 } = d.backend;
    const all0 = tx0.all.bind(tx0);
    tx0.all = async (...a) => { const rows = await all0(...a); most = Math.max(most, rows.reduce((n, r) => n + (r.content?.length ?? 0), 0)); return rows; };
    const all = await pages(root, RR, 'rrsets');
    assert.deepEqual(all.map((p) => keysOf(p).filter((k) => /^t\d/.test(k))), [
      ['t1.example.test. TXT 4'], ['t2.example.test. TXT 4', 't3.example.test. TXT 4'], ['t4.example.test. TXT 8'], ['t5.example.test. TXT 1'], ['t6.example.test. TXT 1'], ['t7.example.test. TXT 1'],
    ]);
    const got = all.flatMap(keysOf);
    assert.equal(new Set(got).size, got.length, 'nothing twice');
    assert.equal(got.length, 7 + 9, 'and nothing left out');
    assert.deepEqual(all.flatMap((p) => p.rrsets).filter((r) => 'cut' in r).map((r) => [r.name, r.cut, r.record_count, r.ttl]), [['t4.example.test.', true, 10, 60], ['t6.example.test.', true, 2, 300]]);
    assert.ok(most <= 2 * M + 1, `one statement read ${most} characters`);
  } finally {
    await d.close();
  }
});

test('R4-21: an RRset of 200,000 records is answered (the lowest TTL is not made from an argument list)', async () => {
  const d = await deploy();
  try {
    await cast(d);
    await manyRecords(d, 'big.example.test', 200000);
    const root = d.as(await d.login('root', ROOT_PW));
    const r = await root('GET', `${RR}?name=big.example.test`);
    assert.equal(r.status, 200, r.text.slice(0, 300));
    assert.deepEqual([r.body.rrsets[0].records.length, r.body.rrsets[0].record_count], [PAGE_RECORDS, 200000]);
  } finally {
    await d.close();
  }
});

// a version with the RRsets given as [owner, type, before, after]; -> its number
const addVersion = (d, version, rrsets) => d.backend.tx({ write: true }, async (tx) => {
  const id = (await tx.get(`INSERT INTO karidns_zone_versions (domain_id, version, kind, at, generation_before, generation_after, delta_complete)
    VALUES (1, $1, 'edit', $2, 7, 7, 1) RETURNING id`, [version, tx.ts(Date.now())])).id;
  for (const r of rrsets) await tx.run('INSERT INTO karidns_zone_version_rrsets (version_id, owner, type, before, after) VALUES ($1, $2, $3, $4, $5)', [id, ...r]);
});
const linesOf = (n) => Array.from({ length: n }, (_, i) => `300 TXT "${String(i).padStart(8, '0')} ${'x'.repeat(980)}"`).join('\n');

test('R4-21: the delta of a version is given in bounded pages; an RRset larger than a page is cut and marked; a difference over too much text is refused', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const M = PAGE_TEXT;
    const root = d.as(await d.login('root', ROOT_PW));
    const big = linesOf(Math.ceil(M / 1000) + 50);
    const mid = linesOf(Math.floor(M / 2000));
    await addVersion(d, 1, [['a.example.test', 'TXT', null, '300 TXT "a"']]);
    await addVersion(d, 2, [['b.example.test', 'TXT', null, big], ['c.example.test', 'TXT', mid, null], ['d.example.test', 'TXT', null, mid], ['e.example.test', 'TXT', mid, mid], ['f.example.test', 'TXT', null, '300 TXT "f"']]);
    const V = '/datasets/main/zones/example.test/versions';
    const all = await pages(root, `${V}/2`, 'rrsets');
    const rr = all.flatMap((p) => p.rrsets);
    assert.deepEqual(rr.map((r) => [r.name[0], r.change, r.cut ?? false]), [['b', 'add', true], ['c', 'delete', false], ['d', 'add', false], ['e', 'replace', false], ['f', 'add', false]]);
    for (const p of all) assert.ok(JSON.stringify(p.rrsets).length < 1.5 * M, 'a page stays near the bound');
    assert.ok(rr[0].after.length > 100 && rr[0].after.every((x) => x.ttl === 300 && x.content.endsWith('"')), 'the cut RRset has whole lines');
    assert.equal(rr[1].before.length, mid.split('\n').length);
    // the fold of a difference or a rollback cannot leave anything out: it is refused
    await addVersion(d, 3, Array.from({ length: 9 }, (_, i) => [`g${i}.example.test`, 'TXT', null, big]));
    const r = await root('GET', `${V}/1/diff?to=3`);
    assert.deepEqual([r.status, type(r)], [409, 'too-large']);
  } finally {
    await d.close();
  }
});

test('R4-21: a large before / after of an audit row is left out, with its size; the members of a group come in pages', async () => {
  const d = await deploy();
  try {
    const c = await cast(d);
    const root = d.as(await d.login('root', ROOT_PW));
    const n = (S.AUDIT_ROW_TEXT ?? 16384) + 1000;
    await manyRecords(d, 'fat.example.test', 1, { type: 'TXT', content: `"${'y'.repeat(n)}"` });
    await manyRecords(d, 'thin.example.test', 1, { type: 'TXT', content: '"z"' });
    const rows = (await root('GET', '/audit?table=records&limit=2')).body.audit;
    assert.equal(rows.length, 2);
    assert.equal(rows[0].after.name, 'thin.example.test');
    assert.deepEqual(Object.keys(rows[1].after), ['cut']);
    assert.ok(rows[1].after.cut > n);
    assert.equal(rows[1].before, null);

    const g = (await root('POST', '/principals', { body: { kind: 'group', name: 'team' } })).body.principal.id;
    await d.backend.tx({ write: true }, async (tx) => {
      for (let i = 0; i < 120; i++) await S.addMember(tx, g, await S.createPrincipal(tx, { kind: 'user', name: `m${String(i).padStart(3, '0')}` }));
      await S.addMember(tx, g, c.dom);
    });
    const m = await pages(root, `/principals/${g}/members`, 'members');
    assert.deepEqual(m.map((p) => p.members.length), [100, 21]);
    assert.deepEqual(m.flatMap((p) => p.members.map((x) => x.name)), ['dom', ...Array.from({ length: 120 }, (_, i) => `m${String(i).padStart(3, '0')}`)]);
    assert.equal((await root('GET', `/principals/${g}/members?limit=3`)).body.members.length, 3);
    assert.equal(m[1].group.name, 'team');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- L18
test('L18: one export runs at a time, its sending included; the next one is refused with 503 busy, and the place is free again after a failure and after a client that leaves', async () => {
  const gates = [];
  let text = '$ORIGIN example.test.\n';
  const { run, calls } = makeRun((call) => (call.argv[0] === 'export' ? new Promise((resolve) => { gates.push((r) => resolve(r ?? exit(0, { stdout: text }))); }) : exit(0)));
  const d = await deploy({ run });
  const until = async (what, fn) => { for (let i = 0; i < 400; i++) { if (await fn()) return; await new Promise((r) => { setTimeout(r, 25); }); } throw new Error(`waited in vain: ${what}`); };
  try {
    await cast(d);
    const s = await d.login('root', ROOT_PW);
    const dom = d.as(await d.login('dom', DOM_PW));
    const EXPORT = '/datasets/main/zones/example.test/export';
    const first = d.as(s)('GET', EXPORT);
    await until('the first export runs', () => gates.length === 1);
    const second = await Promise.race([dom('GET', EXPORT), new Promise((r) => { setTimeout(r, 2000, 'it runs beside the first'); })]);
    assert.deepEqual([second.status, type(second)], [503, 'busy']);
    assert.match(second.body.detail, /another export is running/);
    assert.ok(Number(second.headers.get('retry-after')) > 0);
    assert.equal(calls.length, 1, 'no second tool was started');
    gates[0]();
    assert.equal((await first).status, 200);

    // a failure frees the place
    const failed = dom('GET', EXPORT);
    await until('the next export runs', () => gates.length === 2);
    gates[1](exit(2, { stderr: 'boom' }));
    assert.equal((await failed).status, 500);

    // a client that goes away while the tool runs: the place is taken until the tool has ended
    const gone = new AbortController();
    const left = fetch(d.base + EXPORT, { headers: { Cookie: `karidns_session=${s.cookie}` }, signal: gone.signal }).catch(() => 'aborted');
    await until('the third export runs', () => gates.length === 3);
    gone.abort();
    await left;
    assert.equal((await dom('GET', EXPORT)).status, 503);
    gates[2]();
    const again = async () => { const n = gates.length; const p = dom('GET', EXPORT); await until('refused or running', async () => gates.length > n || await Promise.race([p.then(() => true), new Promise((r) => { setTimeout(r, 5, false); })])); if (gates.length > n) { gates[n](); assert.equal((await p).status, 200); return true; } return false; };
    await until('the place is free after the client left', again);

    // a client that does not read its export holds the place (its text is in memory) until it is cut off
    if (process.platform === 'win32') return;              // (there the kernel takes 64 MiB for a client that reads nothing)
    text = 'x'.repeat(64 << 20);
    d.app.exportStallMs = 2000;
    const n = gates.length;
    const slow = net.connect(d.server.address().port, '127.0.0.1');
    slow.pause();
    slow.write(`GET /api/v1${EXPORT} HTTP/1.1\r\nHost: x\r\nCookie: karidns_session=${s.cookie}\r\n\r\n`);
    await until('the export of the slow client runs', () => gates.length === n + 1);
    gates[n]();
    await new Promise((r) => { setTimeout(r, 300); });
    assert.equal((await dom('GET', EXPORT)).status, 503, 'the text of the slow client is still held');
    text = 'y';
    await until('the place is free after the slow client was cut off', again);
    slow.destroy();
  } finally {
    for (const g of gates) g();
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- R4-9
test('R4-9: SQLite: the page of RRsets does not sort the zone (the plan of its statements), and it is right for types stored in small letters too', async () => {
  const d = await deploy();
  try {
    await d.backend.tx({ write: true }, async (tx) => {
      for (let i = 0; i < 40; i++) {
        for (const type of i % 2 ? ['A', 'AAAA', 'TXT'] : ['a', 'TXT', 'Mx', 'mx']) {
          await tx.run("INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, $1, $2, 'x', 300, 0, 0)", [`p${String(i).padStart(2, '0')}.example.test`, type]);
        }
      }
    });
    const seen = [];
    const plans = [];
    let after;
    await d.backend.tx({}, async (tx) => {
      const spy = Object.assign(Object.create(tx), { all: async (sql, params) => { plans.push((await tx.all(`EXPLAIN QUERY PLAN ${sql}`, params)).map((r) => r.detail)); return tx.all(sql, params); } });
      for (let i = 0; i < 200; i++) {
        const r = await S.listRRsets(spy, '', 1, { zone: 'example.test', visibility: null, after, limit: 3 });
        const sets = [...new Set((r.rows ?? r).map((x) => `${x.name} ${x.type}`))];
        seen.push(...sets.slice(0, 3));
        if (!(r.more ?? sets.length > 3)) break;
        const [name, type] = seen[seen.length - 1].split(' ');
        after = { name, type };
      }
    });
    const want = (await d.backend.tx({}, (tx) => tx.all("SELECT DISTINCT name || ' ' || upper(type) AS k FROM records WHERE domain_id = 1 ORDER BY name, upper(type)"))).map((r) => r.k);
    assert.deepEqual(seen, want, 'every RRset once, in order');
    // the scan over the zone (the statement that finds the names) runs in the order of the index: no sort of its own
    const at = plans[0].findIndex((x) => /LIST SUBQUERY/.test(x));
    assert.ok(at >= 0, plans[0].join('\n'));
    assert.match(plans[0][at + 1], /USING (COVERING )?INDEX/);
    assert.ok(!plans[0].slice(at + 1).some((x) => /TEMP B-TREE FOR (DISTINCT|ORDER BY)/.test(x)), plans[0].join('\n'));
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- R4-17
test('R4-17: an expect on the SOA is compared without its serial: the same timers pass whatever the serial, other ones are refused with the SOA of now', async () => {
  const soa = (serial, refresh) => `ns1.example.test. hostmaster.example.test. ${serial} ${refresh} 3600 1209600 300`;
  let now = 7200;
  const { run, calls } = makeRun((call) => {
    // the zone has serial 10; the tool writes the next one, whatever the change file says
    const m = /^rr example\.test\. (\d+) SOA (\S+ \S+) \d+ (.*)$/m.exec(call.input ?? '');
    if (!m) return exit(0);
    const diff = [{ owner: 'example.test.', type: 'SOA', change: 'replace', before: [`3600 SOA ${soa(10, now)}`], after: [`${m[1]} SOA ${m[2]} 11 ${m[3]}`] }];
    return exit(0, { stdout: JSON.stringify({ apply: { zone: 'example.test.', dry_run: call.argv.includes('--dry-run'), committed: !call.argv.includes('--dry-run'), version: 1, generation: 7, generation_after: 8,
      serial: { before: 10, after: 11 }, records_before: 5, records_after: 5, diff }, messages: [] }) });
  });
  const d = await deploy({ run });
  try {
    await cast(d);
    const root = d.as(await d.login('root', ROOT_PW));
    const body = (ttl, expected) => ({ rrsets: [{ name: 'example.test', type: 'SOA', changetype: 'REPLACE', ttl: 3600, records: [{ content: soa(1, 900) }], expect: [{ ttl, content: expected }] }] });
    const send = (b) => root('PATCH', '/datasets/main/zones/example.test/rrsets', { body: b });
    const good = await send(body(3600, soa(4, 7200)));                   // (read at serial 4; the signer or another change raised it since)
    assert.equal(good.status, 200, JSON.stringify(good.body));
    assert.equal(good.body.committed, true);
    now = 1800;                                                          // somebody changed the refresh meanwhile
    const n = calls.length;
    const bad = await send(body(3600, soa(4, 7200)));
    assert.deepEqual([bad.status, type(bad)], [409, 'precondition-failed']);
    assert.equal(bad.body.errors[0].pointer, '/rrsets/0/expect');
    assert.deepEqual(bad.body.errors[0].current, [{ ttl: 3600, content: soa(10, 1800) }]);
    assert.equal(calls.length, n + 1, 'nothing else ran');
    assert.equal((await send(body(60, soa(4, 1800)))).status, 409, 'the TTL counts too');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- M9
test('M9: the code at the sign-in has a limit per account, from whatever address it is tried; a password has none', async () => {
  let at = Date.now();
  const d = await deploy({ now: () => at, settings: { 'trusted-proxy': '127.0.0.1, ::1', 'rate-login': 5 } });
  try {
    await cast(d);
    const e = await enrol(d, await d.login('dom', DOM_PW), DOM_PW);
    at += 120000;
    let n = 0;
    // (a network is used once, so neither its bucket nor its lock counts)
    const from = (body) => d.request('POST', '/auth/login', { body: { user: 'dom', password: DOM_PW, ...body }, headers: { 'X-Forwarded-For': `198.18.${++n}.1` } });
    const good = () => hotp(e.secret, totpStep(at / 1000));
    const wrong = () => String((Number(good()) + 500000) % 1000000).padStart(6, '0');
    for (let i = 0; i < 20; i++) assert.equal(type(await from({ password: `wrong ${i}` })), 'invalid-credentials', 'passwords: a stranger cannot use up the sign-in of the account');
    for (let i = 0; i < 8; i++) assert.equal(type(await from({})), 'totp-required', 'a sign-in without a code is no guess');
    const got = [];
    for (let i = 0; i < 7; i++) got.push((await from({ totp: wrong() })).status);
    assert.deepEqual(got, [401, 401, 401, 401, 401, 429, 429]);
    const held = await from({ totp: good() });
    assert.deepEqual([held.status, type(held)], [429, 'rate-limited']);
    assert.ok(Number(held.headers.get('retry-after')) > 0);
    at += 60000;
    assert.equal((await from({ totp: good() })).status, 200, 'a minute later the owner signs in');
  } finally {
    await d.close();
  }
});

// ---------------------------------------------------------------------------------------------------------------------------------- L16
test('L16: a subdomain master gets no totals of the zone, and no name outside his part in a message; a domain master gets both', async () => {
  const messages = [
    { severity: 'warning', code: 'zone.target.no-address', text: "In-bailiwick MX target 'Mx9.Example.test.' has no A/AAAA record in zone 'example.test.'", line: null },
    { severity: 'warning', code: 'zone.x', text: 'x.sub.example.test.: see (hidden.example.test.), notsub.example.test and other.example', line: null },
  ];
  let fail = false;
  const { run } = makeRun((call) => exit(fail ? 1 : 0, { stdout: JSON.stringify(fail ? { messages: messages.map((m) => ({ ...m, severity: 'error' })) } : { messages, apply: {
    zone: 'example.test.', dry_run: call.argv.includes('--dry-run'), committed: !call.argv.includes('--dry-run'), version: 1, generation: 7, generation_after: 8, serial: { before: 10, after: 11 }, records_before: 4711, records_after: 4712,
    diff: [{ owner: 'x.sub.example.test.', type: 'A', change: 'add', before: null, after: ['300 A 192.0.2.1'] }] } }) }));
  const d = await deploy({ run });
  try {
    await cast(d);
    const body = { rrsets: [{ name: 'x.sub.example.test', type: 'A', changetype: 'REPLACE', ttl: 300, records: [{ content: '192.0.2.1' }] }] };
    const path = '/datasets/main/zones/example.test/rrsets';
    const sub = d.as(await d.login('sub', 'sub password 12345'));
    const dom = d.as(await d.login('dom', DOM_PW));
    const hidden = ["In-bailiwick MX target '(a name outside your part of the zone)' has no A/AAAA record in zone 'example.test.'",
      'x.sub.example.test.: see (a name outside your part of the zone)), (a name outside your part of the zone) and other.example'];
    for (const dry of [true, false]) {
      const s = await sub('PATCH', path, { body: { ...body, dry_run: dry } });
      assert.equal(s.status, 200, s.text);
      assert.equal('records' in s.body, false);
      assert.deepEqual(s.body.serial, { before: 10, after: 11 }, 'the apex SOA is for him');
      assert.deepEqual(s.body.messages.map((m) => m.text), hidden);
      assert.doesNotMatch(s.text, /4711|mx9|hidden\.|notsub/i);
      const m = await dom('PATCH', path, { body: { ...body, dry_run: dry } });
      assert.deepEqual(m.body.records, { before: 4711, after: 4712 });
      assert.deepEqual(m.body.messages.map((x) => x.text), messages.map((x) => x.text));
    }
    fail = true;
    const s = await sub('PATCH', path, { body });
    assert.deepEqual([s.status, type(s), s.body.errors.map((m) => m.text)], [422, 'zone-checks-failed', hidden]);
  } finally {
    await d.close();
  }
});

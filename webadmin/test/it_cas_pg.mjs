// R4-6 (review of 2026-12-11) on a real PostgreSQL: the compare-and-swap of the credential state between the authentication of an action and its commit, with the change
// really made by another transaction while the action waits.  Not a node:test file: tests/run_webadmin_pg_test.sh runs it against the running service (P6).
//
//   IT_BASE=http://127.0.0.1:PORT/api/v1 IT_ORIGIN=http://127.0.0.1:PORT node webadmin/test/it_cas_pg.mjs CONNINFO-FILE      (the connection of the table owner)
//
// For each case the owner's connection takes the lock of the user's credential state (store.js lockCredentials: pg_advisory_xact_lock(CREDENTIAL_LOCK, id)) in an open
// transaction, the request is sent, the script waits (bounded) until the service waits for that lock (pg_locks), changes the password or disables the user in the same
// transaction and commits.  The service must then refuse the action and write nothing.  A service that does not take the lock is not seen waiting: the case fails
// with what it answered.  Prints "  [ OK ] ..." / "  [FAIL] ..." lines; the exit status is 1 when anything failed.

import fs from 'node:fs';
import pg from 'pg';
import { parseConninfo } from '../../node/lib/conf.js';
import { hashPassword } from '../lib/crypto.js';
import { CREDENTIAL_LOCK } from '../lib/store.js';

const BASE = process.env.IT_BASE;
const ORIGIN = process.env.IT_ORIGIN;
let pass = 0;
let fails = 0;
const ok = (name) => { pass++; console.log(`  [ OK ] ${name}`); };
const bad = (name, why) => { fails++; console.log(`  [FAIL] ${name}${why ? ` (${why})` : ''}`); };
const eq = (name, got, want) => (JSON.stringify(got) === JSON.stringify(want) ? ok(name) : bad(name, `got ${JSON.stringify(got)}, wanted ${JSON.stringify(want)}`));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const type = (r) => r.body?.type?.replace('urn:karidns:api:', '');

const owner = new pg.Client(parseConninfo(fs.readFileSync(process.argv[2], 'utf8'), 'it_cas_pg'));
await owner.connect();
const q = async (sql, params) => (await owner.query(sql, params)).rows;

// (the scenarios before this used most of the login bucket of 127.0.0.1, rate-login a minute: a 429 is waited out, as its Retry-After says, at most twice)
async function call(method, p, opts = {}) {
  for (let i = 0; ; i++) {
    const r = await call1(method, p, opts);
    if (r.status !== 429 || i === 2) return r;
    await sleep(1000 * Math.min(65, Number(r.headers.get('retry-after')) || 5));
  }
}
async function call1(method, p, { body, cookie, csrf } = {}) {
  const h = { Connection: 'close' };
  if (cookie) { h.Cookie = `karidns_session=${cookie}`; h.Origin = ORIGIN; }
  if (csrf) h['X-KariDNS-CSRF'] = csrf;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(BASE + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: /json/.test(res.headers.get('content-type') ?? '') ? JSON.parse(text) : text };
}
async function login(user, password) {
  const r = await call('POST', '/auth/login', { body: { user, password } });
  return { status: r.status, cookie: /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1], csrf: r.body?.csrf };
}

// a user made by the owner (the API role could not: no session of a global master here)
async function makeUser(name, password) {
  const hash = await hashPassword(password, { ln: 14 });
  const id = (await q("INSERT INTO karidns_auth.principals (kind, name) VALUES ('user', $1) RETURNING id", [name]))[0].id;
  await q('INSERT INTO karidns_auth.credentials (principal_id, password_hash, password_changed_at) VALUES ($1, $2, now())', [id, hash]);
  return Number(id);
}

// the owner holds the lock of `id`, `request()` is sent, the script waits until the service waits for the lock, `change` runs in the owner's transaction, which commits
// -> { answer, waited }
async function race(id, request, change) {
  await q('BEGIN');
  await q('SELECT pg_advisory_xact_lock($1::integer, $2::integer)', [CREDENTIAL_LOCK, id % 2147483648]);
  const pending = request();
  let waited = false;
  let settled = false;
  pending.then(() => { settled = true; }, () => { settled = true; });
  for (let i = 0; i < 3000 && !waited && !settled; i++) {                // (at most 150 s: a request may wait out a 429 first)
    const n = await q("SELECT count(*)::int AS n FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND classid = $1::bigint::oid AND objid = $2::bigint::oid AND objsubid = 2",
      [CREDENTIAL_LOCK, id % 2147483648]);
    waited = n[0].n > 0;
    if (!waited) await sleep(50);
  }
  await change();
  await q('COMMIT');
  return { answer: await pending, waited };
}

const other = await hashPassword('Changed-By-The-Owner-1', { ln: 14 });

// a login whose password is reset while it waits to write its session
const u1 = await makeUser('cas1', 'Cas-One-Pass-123');
const r1 = await race(u1, () => call('POST', '/auth/login', { body: { user: 'cas1', password: 'Cas-One-Pass-123' } }),
  () => q('UPDATE karidns_auth.credentials SET password_hash = $2, password_changed_at = now() WHERE principal_id = $1', [u1, other]));
eq('a login waits for the lock of the credential state', r1.waited, true);
eq('...and is refused when the password was reset meanwhile; no session is written', [r1.answer.status, type(r1.answer), (await q('SELECT count(*)::int AS n FROM karidns_auth.sessions WHERE principal_id = $1', [u1]))[0].n], [401, 'invalid-credentials', 0]);

// a password change whose password is reset after its check: the reset is not overwritten
const u2 = await makeUser('cas2', 'Cas-Two-Pass-123');
const s2 = await login('cas2', 'Cas-Two-Pass-123');
eq('cas2 signs in', s2.status, 200);
const r2 = await race(u2, () => call('POST', '/auth/password', { cookie: s2.cookie, csrf: s2.csrf, body: { current: 'Cas-Two-Pass-123', new: 'The-Thief-Wants-1' } }),
  () => q('UPDATE karidns_auth.credentials SET password_hash = $2, password_changed_at = now() WHERE principal_id = $1', [u2, other]));
eq('a password change waits for the lock', r2.waited, true);
eq('...and is refused (wrong-password); the reset stays', [r2.answer.status, type(r2.answer), (await login('cas2', 'The-Thief-Wants-1')).status, (await login('cas2', 'Changed-By-The-Owner-1')).status], [403, 'wrong-password', 401, 200]);

// a token whose user is disabled after its password check: no token
const u3 = await makeUser('cas3', 'Cas-Three-Pass-12');
const s3 = await login('cas3', 'Cas-Three-Pass-12');
eq('cas3 signs in', s3.status, 200);
const r3 = await race(u3, () => call('POST', '/tokens', { cookie: s3.cookie, csrf: s3.csrf, body: { name: 'late', password: 'Cas-Three-Pass-12' } }),
  () => q('UPDATE karidns_auth.principals SET disabled = true WHERE id = $1', [u3]));
eq('making a token waits for the lock', r3.waited, true);
eq('...and is refused when the user was disabled meanwhile; no token is written', [r3.answer.status, (await q('SELECT count(*)::int AS n FROM karidns_auth.api_tokens WHERE principal_id = $1', [u3]))[0].n], [403, 0]);

await owner.end();
console.log(`\n${pass} passed, ${fails} failed`);
process.exit(fails ? 1 : 0);

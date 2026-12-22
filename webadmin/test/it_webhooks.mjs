// The integration driver of the webhooks of karidns-webadmin (0.8), the same scenarios on SQLite3 and on PostgreSQL.  Not a node:test file:
// tests/run_webadmin_webhooks_test.sh starts the service with the real karidns-zone and karicheck and runs this three times (IT_PHASE):
//   1  the destinations (who may, which URLs), an event of every type at a real receiver, the signature, HTTPS, the signer, retries, a redirect, the bound of the queue
//   2  after --rotate-totp-key and a restart: the secrets still sign, the old history is gone, a new secret
//   3  after webhook-allow was taken out of the configuration file (SIGHUP): a name whose address is not public is refused at the connection
//
//   IT_BASE=http://127.0.0.1:PORT/api/v1 IT_ORIGIN=... IT_ADMIN_PASSWORD=... IT_DB=sqlite|pg IT_SQL=<script: SQL on stdin> IT_AUTH_SQL=<the same for the auth tables>
//   IT_SIGNER_SQL=<the same as the signer> IT_HTTP=<port> IT_HTTPS=<port> IT_CERT=<dir with server.key, server.crt for localhost> IT_STATE=<file> IT_PHASE=1|2|3
//
// Prints "  [ OK ] ..." / "  [FAIL] ..." lines; exits 1 when anything failed.

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';

const env = process.env;
const PG = env.IT_DB === 'pg';
const A = PG ? 'karidns_auth.' : '';
let pass = 0;
let fails = 0;
const ok = (name) => { pass++; console.log(`  [ OK ] ${name}`); };
const bad = (name, why) => { fails++; console.log(`  [FAIL] ${name}${why ? ` (${why})` : ''}`); };
const check = (name, cond, why) => (cond ? ok(name) : bad(name, typeof why === 'function' ? why() : why));
const eq = (name, got, want) => check(name, JSON.stringify(got) === JSON.stringify(want), () => `got ${JSON.stringify(got)}, wanted ${JSON.stringify(want)}`);
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
async function waitFor(what, fn, secs = 30) {
  const end = Date.now() + secs * 1000;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) { bad(what, `not within ${secs} s`); return null; }
    await sleep(100);
  }
}

async function call(method, p, { body, cookie, csrf, origin, token } = {}) {
  const h = { Connection: 'close' };
  if (cookie) h.Cookie = `karidns_session=${cookie}`;
  if (csrf) h['X-KariDNS-CSRF'] = csrf;
  if (origin) h.Origin = origin;
  if (token) h.Authorization = `Bearer ${token}`;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(env.IT_BASE + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text, body: /json/.test(res.headers.get('content-type') ?? '') ? JSON.parse(text) : text };
}
async function login(user, password) {
  const r = await call('POST', '/auth/login', { body: { user, password } });
  if (r.status !== 200) bad(`login ${user}`, `${r.status} ${r.text}`);
  const cookie = /karidns_session=([^;]+)/.exec(r.headers.get('set-cookie') ?? '')?.[1];
  return (method, p, body) => call(method, p, { cookie, csrf: r.body?.csrf, origin: env.IT_ORIGIN, body });
}
function sql(text, script = env.IT_SQL) {
  const r = spawnSync(script, { input: text, encoding: 'utf8' });
  if (r.status !== 0) bad('SQL', `${text.slice(0, 80)}: ${r.stderr}`);
  return r.stdout.trim();
}

// ---- the receiver: what a path answers; every request is kept
const got = [];
const answers = new Map();
const handler = (tls) => (req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const n = got.filter((g) => g.path === req.url).length;
    got.push({ path: req.url, tls, h: req.headers, body, event: JSON.parse(body), at: Date.now() });
    const [status, headers] = (answers.get(req.url) ?? (() => [200]))(n);
    if (!status) return;                                // (a receiver that hangs)
    res.writeHead(status, headers);
    res.end('thank you');
  });
};
const servers = [http.createServer(handler(false)), https.createServer({ key: fs.readFileSync(`${env.IT_CERT}/server.key`), cert: fs.readFileSync(`${env.IT_CERT}/server.crt`) }, handler(true))];
await Promise.all(servers.map((s, i) => new Promise((r) => { s.listen(Number(i ? env.IT_HTTPS : env.IT_HTTP), '127.0.0.1', r); })));
const at = (path) => got.filter((g) => g.path === path);
const signed = (g, secret) => g.h['x-karidns-signature'] === `v1=${crypto.createHmac('sha256', secret).update(`${g.h['x-karidns-delivery']}.${g.h['x-karidns-timestamp']}.${g.body}`).digest('hex')}`;
// the first event of a type and a zone at a path, after the first `from` requests
const event = (what, path, type, zone, from = 0) => waitFor(what, () => at(path).slice(from).find((g) => g.event.type === type && g.event.zone === zone));

// ---- the API
const admin = await login('admin', env.IT_ADMIN_PASSWORD);
const H = `http://localhost:${env.IT_HTTP}`;
const HS = `https://localhost:${env.IT_HTTPS}`;
const make = async (p, body) => {
  const r = await admin('POST', p, body);
  if (r.status !== 201) bad(`POST ${p}`, `${r.status} ${r.text}`);
  return r.body;
};
const hook = async (name, url, o = {}) => {
  const r = await make('/webhooks', { name, url, ...o });
  return { id: r.webhook?.id, secret: r.secret };
};
const deliveries = async (id) => (await admin('GET', `/webhooks/${id}/deliveries?limit=100`)).body.deliveries;
const outside = (ttl) => sql(`UPDATE records SET ttl = ${ttl} WHERE name = 'www.example.test' AND type = 'A';`);

async function phase1() {
  console.log('-- who may, and which URLs');
  const pol = (await make('/rr-policies', { name: 'web', allowed_types: ['A'], ttl_min: 30, ttl_max: 86400 })).policy.id;
  const dom = (await make('/principals', { kind: 'user', name: 'dom', password: 'Sunrise-Harbor-42' })).principal.id;
  await make('/grants', { principal: dom, role: 'domain_master', zone: 'example.test', policy: pol });
  const D = await login('dom', 'Sunrise-Harbor-42');
  const { token } = await make('/tokens', { name: 'ci', password: env.IT_ADMIN_PASSWORD });
  eq('the token of the global master works', (await call('GET', '/auth/me', { token })).status, 200);
  const main = await hook('main', `${H}/main`);
  const routes = [['GET', '/webhooks'], ['POST', '/webhooks', { name: 'x', url: `${H}/x` }], ['GET', `/webhooks/${main.id}`], ['PATCH', `/webhooks/${main.id}`, { url: `${H}/stolen` }], ['DELETE', `/webhooks/${main.id}`],
    ['POST', `/webhooks/${main.id}/secret`, {}], ['GET', `/webhooks/${main.id}/deliveries`], ['POST', `/webhooks/${main.id}/test`, {}]];
  const asDom = [];
  const asToken = [];
  for (const [m, p, body] of routes) {
    asDom.push((await D(m, p, body)).status);
    asToken.push((await call(m, p, { token, body })).status);
  }
  eq('a domain master gets 403 on every route', asDom, routes.map(() => 403));
  eq('an API token of the global master gets 403 on every route', asToken, routes.map(() => 403));
  for (const u of ['https://127.0.0.2/', 'https://10.0.0.1/', 'https://192.168.1.1/', 'https://169.254.169.254/', 'https://[::1]/', 'https://[::ffff:127.0.0.2]/', 'https://[fd00::1]/', 'https://100.64.0.1/', 'https://2130706434/',
    'http://1.1.1.1/', 'ftp://localhost/']) {
    const r = await admin('POST', '/webhooks', { name: 'no', url: u });
    check(`${u} is refused`, r.status === 400, () => `${r.status} ${r.text}`);
  }

  console.log('-- an event of every type');
  const sec = await hook('secure', `${HS}/secure`, { events: ['zone.changed_outside'], include_signer: true });
  const t = await admin('POST', `/webhooks/${main.id}/test`, {});
  const tg = await waitFor('the test event arrives', () => at('/main').find((g) => g.event.type === 'webhook.test'));
  eq('the test event: accepted (202), delivered, signed', [t.status, tg?.event.id, tg && signed(tg, main.secret)], [202, t.body.event_id, true]);
  const Z = '/datasets/main/zones';
  const made = await admin('POST', Z, { name: 'hook.test', zone_text: '$ORIGIN hook.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 198.51.100.1\n' });
  check('a zone is made through the API', made.status === 201, () => `${made.status} ${made.text}`);
  const c = await event('zone.created arrives', '/main', 'zone.created', 'hook.test');
  check('zone.created: signed, the event ID in the header and in the body, the principal, the dataset',
    c && signed(c, main.secret) && c.h['x-karidns-delivery'] === c.event.id && c.h['x-karidns-event'] === 'zone.created' && c.event.actor.principal === 'admin' && c.event.dataset === 'main', () => JSON.stringify(c));
  const ch = await admin('PATCH', `${Z}/example.test/rrsets`, { comment: 'move www', rrsets: [{ name: 'www.example.test', type: 'A', changetype: 'REPLACE', ttl: 300, records: [{ content: '192.0.2.77' }] }] });
  check('a change set', ch.status === 200 && ch.body.committed === true, () => `${ch.status} ${ch.text}`);
  const u = await event('zone.changed arrives', '/main', 'zone.changed', 'example.test');
  eq('zone.changed has the version, its comment, the change set and the serials', [u?.event.version?.version, u?.event.version?.comment, typeof u?.event.change_set, u?.event.version?.serial_after > u?.event.version?.serial_before], [ch.body.version, 'move www', 'string', true]);
  eq('...one event for the change set, signed', [at('/main').filter((g) => g.event.type === 'zone.changed').length, u && signed(u, main.secret)], [1, true]);
  outside(77);
  const o = await event('zone.changed_outside arrives (SQL behind the API)', '/main', 'zone.changed_outside', 'example.test');
  eq('...with no principal and no version', [o?.event.actor.principal, o?.event.version, o && signed(o, main.secret)], [null, null, true]);
  const so = await event('...and at the HTTPS receiver', '/secure', 'zone.changed_outside', 'example.test');
  eq('...over TLS with the certificate checked, signed with its own secret, not with the other', [so?.tls, so && signed(so, sec.secret), so && signed(so, main.secret)], [true, true, false]);
  const del = await admin('DELETE', `${Z}/hook.test`, { confirm: 'hook.test' });
  check('the zone is deleted through the API', [200, 204].includes(del.status), () => `${del.status} ${del.text}`);
  const x = await event('zone.deleted arrives', '/main', 'zone.deleted', 'hook.test');
  eq('zone.deleted has the principal and no version', [x?.event.actor.principal, x?.event.version, x && signed(x, main.secret)], ['admin', null, true]);
  eq('the destination that asked for zone.changed_outside only got nothing else', [...new Set(at('/secure').map((g) => g.event.type))], ['zone.changed_outside']);

  console.log('-- the signer');
  const [m0, s0] = [at('/main').length, at('/secure').length];
  sql(`INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.example.test', 'RRSIG', 'A 13 3 300 20350101000000 20250101000000 1 example.test. AAAA', 300, 0, false FROM domains WHERE name = 'example.test';
UPDATE records SET content = 'ns1.example.test hostmaster.example.test 2000000000 7200 3600 1209600 300' WHERE type = 'SOA' AND name = 'example.test';`, env.IT_SIGNER_SQL);
  const rs = await event('a re-sign is delivered where it was asked for', '/secure', 'zone.changed_outside', 'example.test', s0);
  eq("...marked as the signer's", rs?.event.signer, true);
  await sleep(2500);
  eq('...and not sent to the destination with the default', at('/main').length, m0);

  console.log('-- TLS, retries, a redirect');
  const wrong = await hook('wrong-name', `https://127.0.0.1:${env.IT_HTTPS}/wrong`, { max_attempts: 1, events: ['zone.changed_outside'] });
  const retry = await hook('retry', `${H}/retry`, { retry_seconds: 1, events: ['zone.changed_outside'] });
  const never = await hook('never', `${H}/never`, { retry_seconds: 1, max_attempts: 2, events: ['zone.changed_outside'] });
  const redir = await hook('redirect', `${H}/redirect`, { max_attempts: 1, events: ['zone.changed_outside'] });
  answers.set('/retry', (n) => [n < 2 ? 503 : 204]);
  answers.set('/never', () => [500]);
  answers.set('/redirect', () => [307, { Location: `${H}/target` }]);
  outside(78);
  const end = (h) => waitFor(`the delivery of ${h.id} ends`, async () => { const d = (await deliveries(h.id))[0]; return d && d.state !== 'pending' ? d : null; });
  const wd = await end(wrong);
  check('a certificate of another name fails: nothing is sent', wd?.state === 'failed' && /altname|does not match/i.test(wd.error) && at('/wrong').length === 0, () => JSON.stringify(wd));
  const rd = await end(retry);
  const tries = at('/retry');
  eq('two 503, then 204: delivered at the third attempt, the same event each time, each signed', [rd?.state, rd?.attempts, rd?.status, tries.length, new Set(tries.map((g) => g.h['x-karidns-delivery'])).size, tries.every((g) => signed(g, retry.secret))],
    ['delivered', 3, 204, 3, 1, true]);
  check('...the second wait is the longer one (1 s and 2 s, less 10 % at the most)', tries.length === 3 && tries[1].at - tries[0].at >= 850 && tries[2].at - tries[1].at >= 1700, () => tries.map((g) => g.at - tries[0].at).join());
  const nd = await end(never);
  eq('a receiver that always fails: failed after max_attempts', [nd?.state, nd?.attempts, nd?.status, at('/never').length], ['failed', 2, 500, 2]);
  const dd = await end(redir);
  eq('a redirect is a failure and is not followed', [dd?.state, dd?.status, at('/redirect').length, at('/target').length], ['failed', 307, 1, 0]);
  for (const h of [wrong, retry, never, redir]) eq(`the webhook ${h.id} is deleted`, (await admin('DELETE', `/webhooks/${h.id}`)).status, 204);

  console.log('-- the bound of the queue (webhook-queue = 3)');
  const full = await hook('full', `${H}/full`, { retry_seconds: 3600, events: ['zone.created'] });
  answers.set('/full', () => [500]);
  sql(`INSERT INTO domains (name, type) VALUES ${[1, 2, 3, 4, 5].map((i) => `('q${i}.test', 'NATIVE')`).join(', ')};`);
  const q = await waitFor('the queue is full', async () => { const d = await deliveries(full.id); return d.length >= 4 ? d : null; });
  const over = q?.filter((d) => d.state === 'failed');
  eq('three wait; one failed row, without an attempt, says that two were not sent', [q?.filter((d) => d.state === 'pending').length, over?.map((d) => [d.type, d.zone, d.attempts, d.event.dropped, /queue of this destination was full/.test(d.error)])],
    [3, [['webhook.overflow', null, 0, 2, true]]]);
  eq('the webhook is deleted, and its deliveries with it', [(await admin('DELETE', `/webhooks/${full.id}`)).status, sql(`SELECT count(*) FROM ${A}webhook_deliveries WHERE webhook_id = ${full.id};`, env.IT_AUTH_SQL)], [204, '0']);

  console.log('-- four receivers that hang, each with a full queue, and one that answers');
  const hang = [];
  for (const i of [1, 2, 3, 4]) { hang.push(await hook(`hang${i}`, `${H}/hang${i}`, { retry_seconds: 3600, events: ['zone.created'] })); answers.set(`/hang${i}`, () => [0]); }
  const hung = () => got.filter((g) => g.path.startsWith('/hang'));
  sql(`INSERT INTO domains (name, type) VALUES ${[1, 2, 3].map((i) => `('s${i}.test', 'NATIVE')`).join(', ')};`);
  await waitFor('every place is taken by one that hangs', () => hung().length >= 4);
  const well = await hook('well', `${H}/well`, { events: ['zone.changed_outside'] });
  outside(79);
  await waitFor('the one that answers has its event', () => at('/well').length > 0, 60);
  const before = got.slice(0, got.findIndex((g) => g.path === '/well')).filter((g) => g.path.startsWith('/hang')).length;
  // (four run, and three of the next turn may be started together with it; without turns all twelve come first)
  check('...in the next turn, not after everything that waited longer', before >= 4 && before <= 7, () => `${before} requests to the others came before it`);
  for (const h of [...hang, well]) eq(`the webhook ${h.id} is deleted`, (await admin('DELETE', `/webhooks/${h.id}`)).status, 204);

  console.log('-- the secrets at rest and in the audit log');
  const log = PG ? "karidns_auth.audit_log WHERE table_name = 'webhooks'" : "karidns_auth_audit WHERE table_name = 'webhooks'";
  const secret = (c) => `coalesce(${PG ? `${c} ->> 'secret'` : `json_extract(${c}, '$.secret')`}, '<redacted>')`;
  check('the audit log has the webhooks', Number(sql(`SELECT count(*) FROM ${log};`, env.IT_AUTH_SQL)) >= 10);
  eq('...with every secret as <redacted>', sql(`SELECT count(*) FROM ${log} AND (${secret('before')} <> '<redacted>' OR ${secret('after')} <> '<redacted>');`, env.IT_AUTH_SQL), '0');
  eq('no secret is stored in plain text', sql(`SELECT count(*) FROM ${A}webhooks WHERE secret LIKE '%whsec%';`, env.IT_AUTH_SQL), '0');
  fs.writeFileSync(env.IT_STATE, JSON.stringify({ main, sec }), { mode: 0o600 });
}

async function phase2() {
  const { main, sec } = JSON.parse(fs.readFileSync(env.IT_STATE, 'utf8'));
  console.log('-- after the rotation of the key and a restart');
  outside(80);
  const a = await event('an event arrives', '/main', 'zone.changed_outside', 'example.test');
  const b = await event('...and at the HTTPS receiver', '/secure', 'zone.changed_outside', 'example.test');
  eq('the secrets are the same: the signatures are good', [a && signed(a, main.secret), b && signed(b, sec.secret)], [true, true]);
  eq('the old history is gone, the new one is not', [sql(`SELECT count(*) FROM ${A}webhook_deliveries WHERE event_id LIKE 'old-%';`, env.IT_AUTH_SQL), (await deliveries(main.id)).length > 3], ['0', true]);
  const r = await admin('POST', `/webhooks/${main.id}/secret`, {});
  const n = at('/main').length;
  outside(81);
  const c = await event('an event after the secret was replaced', '/main', 'zone.changed_outside', 'example.test', n);
  eq('...is signed with the new secret, not with the old one', [r.status, c && signed(c, r.body.secret), c && signed(c, main.secret)], [200, true, false]);
}

async function phase3() {
  const { sec } = JSON.parse(fs.readFileSync(env.IT_STATE, 'utf8'));
  console.log('-- webhook-allow is gone from the configuration');
  eq('a name is no address yet: the URL is accepted', (await admin('PATCH', `/webhooks/${sec.id}`, { url: `${HS}/secure`, max_attempts: 1 })).status, 200);
  const before = (await deliveries(sec.id))[0].id;
  outside(90);
  const d = await waitFor('the delivery ends', async () => { const x = (await deliveries(sec.id))[0]; return x.id !== before && x.state !== 'pending' ? x : null; });
  check('localhost is refused at the connection: its address is not public', d?.state === 'failed' && d.status === null && /^localhost has the address (127\.0\.0\.1|::1), which is not a public one/.test(d.error), () => JSON.stringify(d));
  eq('...the receiver was not asked', got.length, 0);
  eq('127.0.0.1 is refused as a URL', (await admin('PATCH', `/webhooks/${sec.id}`, { url: `https://127.0.0.1:${env.IT_HTTPS}/` })).status, 400);
}

try {
  await [phase1, phase2, phase3][Number(env.IT_PHASE) - 1]();
} catch (e) {
  bad('the scenarios', e.stack);
}
for (const s of servers) { s.closeAllConnections(); s.close(); }
console.log(`   phase ${env.IT_PHASE}: ${fails} failed, ${pass} passed`);
process.exit(fails ? 1 : 0);

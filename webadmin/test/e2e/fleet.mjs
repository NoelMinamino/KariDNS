// The stateless mode over HTTP, as the page uses it, with the real karidns-ctrl and two real servers (tests/run_webadmin_fleet_test.sh, which says what is looked at).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DIR, HAVE_DB, OPERATOR, PASSWORD, REMOTE, URL_, addressOf, check, karictl, pidOf, read, sleep, summary, terminal, until } from './fleetlib.mjs';

let cookie = '';
let csrf = '';
async function api(p, body, method = 'POST') {
  const res = await fetch(`${URL_}/api/v1${p}`, { method, headers: { Origin: URL_, 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie, 'X-KariDNS-CSRF': csrf } : {}) }, body: method === 'GET' ? undefined : JSON.stringify(body) });
  const text = await res.text();
  cookie = res.headers.get('set-cookie')?.split(';')[0] ?? cookie;
  const doc = JSON.parse(text);
  return { status: res.status, ...doc, code: doc.type?.slice('urn:karidns:api:'.length) };
}
({ csrf } = await api('/auth/login', { operator: OPERATOR, password: PASSWORD }));

// the browser: it keeps one list, and does with a changed profile what ui/js/fleet.js does
function browser(sealed = null) {
  const b = {
    sealed, servers: [],
    async take(r) { if (!r.sealed) throw new Error(JSON.stringify(r)); b.sealed = r.sealed; b.servers = r.servers; return r; },
    add: async (text) => b.take(await api('/fleet/seal', { ...(b.sealed ? { sealed: b.sealed } : {}), add: text })),
    async keep(r) { if (r.changed) await b.take(await api('/fleet/changes', { sealed: b.sealed, changed: r.changed })); return r; },
    async state() { await sleep(1100); return b.keep(await api('/fleet/status', { sealed: b.sealed })); },
    // the state when these servers answer: a busy host loses datagrams, and a question has 10 seconds
    async ready(...ids) {
      for (let i = 0; ; i++) {
        const r = await b.state();
        if (i > 5 || ids.every((id) => of(r, id)?.ok)) return r;
      }
    },
    exec: async (servers, action, more = {}) => b.keep(await api('/fleet/exec', { sealed: b.sealed, servers, action, ...more })),
  };
  return b;
}
const one = browser();
const of = (r, id) => r.servers.find((s) => s.id === id);
const codes = (r) => Object.fromEntries((r.results ?? []).map((x) => [x.id, x.code]));
const entry = (id, server, code) => ({ id, name: `Server ${id}`, endpoint: addressOf(server), code });
const secrets = [];

// the command line of the other host: this side is root at the server b; what is done there and in which order is told by the files that appear in REMOTE
async function commandLine() {
  console.log('== 4: the command line of the other host');
  const step = (name) => until(() => fs.existsSync(path.join(REMOTE, name)), 1200, `the file ${name}`);
  const peer = () => /^cli\n(?: .*\n)+/m.exec(karictl('b', 'remote', 'peers'))?.[0] ?? '';
  const t = await terminal('b', 'read,reload,reload-zone', 'cli');
  secrets.push(t.code);
  fs.writeFileSync(path.join(REMOTE, 'cli'), `${addressOf('b')}\n${t.code}\n`, { flag: 'wx' });
  await until(() => /Approve\? \[y\/N\]/.test(t.text()), 1200, 'the question to root');
  console.log(t.text().split('\n').filter((l) => /from:|fingerprint:/.test(l)).join('\n'));
  await t.answer('y');
  await t.closed;
  check(peer() !== '', 'enrolled', karictl('b', 'remote', 'peers'));
  await step('rotate');
  check(/new server key was made/.test(karictl('b', 'remote', 'rotate', '--server-key')), 'a new key of the server');
  await step('finish');
  check(/new server key +confirmed/.test(peer()), 'the other host has confirmed it', peer());
  check(/deleted/.test(karictl('b', 'remote', 'rotate', '--server-key', '--finish')), 'the old one is gone');
  await step('end');
  console.log(karictl('b', 'remote', 'show').split('\n').filter((l) => /^(handshakes|received|drop-\S+ +[1-9]|tx-)/.test(l)).join('\n'));
}

try {
  console.log('== 1: enrollment');
  const own = (await api('/fleet/key', null, 'GET')).fingerprint;
  const groups = own.replace(/(.{4})(?!$)/g, '$1 ');
  check(/^[0-9a-f]{32}$/.test(own) && (REMOTE || fs.statSync(path.join(DIR, 'web/ctrl/client.key')).mode % 512 === 0o600), 'the key of this host is made, and its fingerprint shown');
  let t = await terminal('a');
  secrets.push(t.code);
  let seen = '';
  const watch = !REMOTE && setInterval(() => { seen += execFileSync('ps', ['axww', '-o', 'command'], { encoding: 'utf8' }); }, 200);
  const t0 = Date.now();
  let r = await api('/fleet/enroll', entry('a', 'a', t.code));
  clearInterval(watch);
  check(r.status === 200 && r.approved === false && Date.now() - t0 < 20000, `an enrollment that root has not answered yet comes back after ${Math.round((Date.now() - t0) / 1000)} s`, r);
  await one.add(r.sealed);
  check(one.servers[0]?.approved === false && r.fingerprint === own && t.text().includes(`Key fingerprint: ${groups}`), 'the list has the server, and both sides show the same fingerprint', [one.servers, t.text()]);
  check(!karictl('a', 'remote', 'peers').includes('webadmin'), 'the server has no such peer before the answer');
  if (!REMOTE) check(seen.includes('karidns-ctrl enroll') && !seen.replaceAll(' ', '').includes(t.code.replaceAll(' ', '')), 'the arguments of the program are seen, the code is not among them');
  r = await one.state();
  check(of(r, 'a').code === 'no-answer', 'and does not answer this host', r.servers);
  await t.answer('y');
  await t.closed;
  check(karictl('a', 'remote', 'peers').includes('webadmin'), 'root says y after karidns-ctrl has ended: the peer is there');
  r = await one.ready('a');
  check(of(r, 'a').ok && one.servers[0].approved === true, 'the next question for the state works, and the list knows the approval', [r.servers, one.servers]);

  // b: the answer is lost before root has answered
  t = await terminal('b', 'read,reload,reload-zone');
  secrets.push(t.code);
  await api('/fleet/enroll', entry('b', 'b', t.code));                  // (nobody keeps this answer)
  r = await api('/fleet/enroll', entry('b', 'b', t.code));
  check(r.status === 200, 'the answer was lost, and the window is open: the same code works again', r);
  await one.add(r.sealed);
  await t.answer('y');
  await t.closed;
  r = await one.ready('b');
  check(of(r, 'b').ok, '... and the server answers after the approval', r.servers);
  // ... and after it: the server knows the key
  t = await terminal('b', 'read', 'another-name');
  r = await api('/fleet/enroll', entry('b', 'b', t.code));
  check(r.status === 504 && r.code === 'enroll-no-answer', 'a server that knows this host does not answer an enrollment', r);
  karictl('b', 'remote', 'cancel');
  await t.end();
  karictl('b', 'remote', 'remove', 'webadmin');
  t = await terminal('b', 'read,reload,reload-zone');
  secrets.push(t.code);
  const asked = t.asked();
  const p = api('/fleet/enroll', entry('b', 'b', t.code));
  await asked;
  await t.answer('y');
  r = await p;
  check(r.status === 200 && r.approved === true, 'removed there, and enrolled with a new code; root answered at once', r);
  await one.add(r.sealed);
  check(one.servers.length === 2 && one.servers.map((s) => s.id).join() === 'a,b', 'the new entry has the place of the old one', one.servers);
  await t.closed;

  // root says no; the window is closed; a code with a typing error
  karictl('b', 'remote', 'remove', 'webadmin');
  t = await terminal('b');
  const q = t.asked();
  const no = api('/fleet/enroll', entry('x', 'b', t.code));
  await q;
  await t.answer('n');
  r = await no;
  check(r.status === 409 && r.code === 'enroll-refused', 'root says no', r);
  await t.closed;
  t = await terminal('b');
  karictl('b', 'remote', 'cancel');
  await t.end();
  r = await api('/fleet/enroll', entry('x', 'b', t.code));
  check(r.code === 'enroll-no-answer', 'the window is closed: no answer', r);
  r = await api('/fleet/enroll', entry('x', 'b', `${t.code[0] === 'A' ? 'B' : 'A'}${t.code.slice(1)}`));
  check(r.code === 'enroll-bad-code', 'a typing error is found before anything is sent', r);
  t = await terminal('b', 'read,reload,reload-zone');
  secrets.push(t.code);
  const again = api('/fleet/enroll', entry('b', 'b', t.code));
  await t.asked();
  await t.answer('y');
  await one.add((await again).sealed);
  await t.closed;

  console.log('== 2: the state, and the actions');
  r = await one.ready('a', 'b');
  check(r.servers.every((s) => s.ok) && r.summary.failed === 0, 'both servers answer', r.servers);
  const { state } = of(r, 'a');
  // (files.test, other.test and two secondaries; the store also has the copy of one of those, which is not counted twice)
  check(state.zones === 4 && (HAVE_DB ? state.stored === 3 && state.database === 'ready' : state.stored === null), 'the zones of a server with files, secondaries and a database', state);
  check(state.rights?.join() === 'read,reload,reload-zone,reconfig,retransfer' && of(r, 'b').state.rights?.join() === 'read,reload,reload-zone', 'what this host may do, as each server says it', [state.rights, of(r, 'b').state?.rights]);
  check(r.servers.every((s) => s.problems.every((p) => /obspage/.test(p)) && s.state.started > 1.7e9 && s.state.alerts !== null), 'version, start and alerts', r.servers);
  // a has its zones, and those of the database that are in memory; b lists all of its own.  never.test has no serial, and b does not have it
  const drift = Object.fromEntries(r.agreement.drift.map((d) => [d.zone, d]));
  check(r.agreement.compared === 3 && r.agreement.differing === 0 && drift['never.test']?.missing_on.join() === 'b' && r.agreement.in_memory === (HAVE_DB ? 1 : 0), 'the serials of three zones were compared, and none differs', r.agreement);
  fs.writeFileSync(path.join(DIR, 'b', 'other.zone'), read('b', 'other.zone').replace('h 5 ', 'h 6 '));
  r = await one.exec(['a', 'b'], 'reload');
  check(r.ok, 'reload', r);
  r = await one.ready('a', 'b');
  check(r.agreement.differing === 1 && r.agreement.drift.find((d) => d.kinds.includes('serial'))?.zone === 'other.test' && r.agreement.drift.find((d) => d.kinds.includes('serial')).servers.map((s) => s.serial).join() === '5,6', 'a zone with another serial on one of them', r.agreement);
  check(!r.agreement.drift.some((d) => d.missing_on.includes('a')), 'nothing is called missing on a server with a database', r.agreement);
  r = await one.exec(['a', 'b'], 'reload', { zone: 'files.test' });
  check(r.ok, 'reload of a zone', r);
  r = await one.exec(['a'], 'reload', { zone: 'nosuch.test' });
  check(codes(r).a === 'not-found', 'a zone that is not there', r);
  r = await one.exec(['a', 'b'], 'reconfig');
  check(codes(r).a === 'ok' && codes(r).b === 'denied', 'reconfig: the server decides, with the rights that root gave', r);
  r = await one.exec(['a'], 'retransfer', { zone: 'never.test' });
  check(r.ok, 'retransfer', r);

  // a reload that takes the right away from the one who asks for it: the session ends, and the server is asked what became of it
  const conf = path.join(DIR, 'a', 's.conf');
  const before4 = fs.readFileSync(conf, 'utf8');
  fs.writeFileSync(conf, before4.replace(/permissions-ceiling \{[^}]*\}/, 'permissions-ceiling { read; }'));
  r = await one.exec(['a'], 'reload');
  check(codes(r).a === 'ok', 'a reload that ends the own session: what became of it', r);
  r = await one.exec(['a'], 'reload');
  check(codes(r).a === 'denied', '... and the next one is denied', r);
  fs.writeFileSync(conf, before4);
  karictl('a', 'reload');
  await until(() => /^permissions-ceiling .*reload/m.test(karictl('a', 'remote', 'show')), 20, 'the right again');
  if (HAVE_DB) {
    const loader = pidOf('a', 'karidns-dbloader');
    process.kill(loader, 'SIGSTOP');
    try {
      const slow = one.exec(['a'], 'reload', { zone: 'db1.test' });
      await sleep(15000);
      process.kill(loader, 'SIGCONT');
      r = await slow;
      check(codes(r).a === 'ok', 'a zone of the database whose loader takes 15 s', r);
      process.kill(loader, 'SIGSTOP');
      r = await one.exec(['a'], 'reload', { zone: 'db2.test' });
      check(codes(r).a === 'timeout' && /db-reload-timeout/.test(r.results[0].message), 'a loader that does not answer: not known, after the 30 s of the server', r);
    } finally {
      process.kill(loader, 'SIGCONT');
    }
  }
  const good = read('a', 'files.zone');
  fs.writeFileSync(path.join(DIR, 'a', 'files.zone'), 'broken\n');
  r = await one.exec(['a'], 'reload');
  check(codes(r).a === 'failed' && r.results[0].detail === 'zone.load.failed', 'a zone file that is broken: the code says that the rest is applied', r);
  fs.writeFileSync(path.join(DIR, 'a', 'files.zone'), good);

  console.log('== 3: keys');
  const two = browser(one.sealed);                                     // two other browsers, with an export of now
  const three = browser(one.sealed);
  const keyOf = (b) => b.servers.find((s) => s.id === 'b')?.fingerprint;
  const before = keyOf(one);
  const peer = () => /new server key +(\w+)/.exec(karictl('b', 'remote', 'peers'))?.[1];
  karictl('b', 'remote', 'rotate', '--server-key');
  await one.ready('b');
  check(peer() === 'unconfirmed', 'a new key of the server: handed out, and not confirmed before the saved list came back', karictl('b', 'remote', 'peers'));
  await two.ready('b');                                                // (it has the next key now, and is closed then)
  await one.ready('b');
  check(peer() === 'confirmed' && keyOf(one) !== before, 'the next round confirms it, and the list has the new fingerprint', karictl('b', 'remote', 'peers'));
  check(/deleted/.test(karictl('b', 'remote', 'rotate', '--server-key', '--finish')), 'the old key is gone');
  check(of(await one.ready('b'), 'b').ok && of(await two.ready('b'), 'b').ok && keyOf(two) === keyOf(one), 'the list goes on, and so does a copy that had seen the new key');
  check(of(await three.state(), 'b').code === 'no-answer', 'a copy that had not seen it does not work any more');
  await three.take(await api('/fleet/import', await api('/fleet/export', { sealed: one.sealed }).then(({ format, version, key_id, sealed }) => ({ format, version, key_id, sealed }))));
  check(of(await three.ready('b'), 'b').ok, '... until it gets a new export');

  // a host that lost its key, and a peer that is revoked
  const ctrl = path.join(DIR, 'web', 'ctrl');
  if (!REMOTE) {
    fs.renameSync(ctrl, `${ctrl}.kept`);
    r = await one.state();
    check(r.servers.every((s) => s.code === 'other-key'), 'another key than the one the servers know', r.servers);
    fs.rmSync(ctrl, { recursive: true });
    fs.renameSync(`${ctrl}.kept`, ctrl);
  }
  karictl('b', 'remote', 'revoke', 'webadmin');
  r = await one.exec(['a', 'b'], 'reload');
  check(codes(r).a === 'ok' && codes(r).b === 'no-answer', 'a peer that is revoked gets no answer; the other server is not touched by that', r);

  if (!REMOTE) {
    // a new key for this host (docs/karidns-webadmin.md, "Keys that change"): the directory is moved away, and the server enrolled again
    fs.renameSync(ctrl, path.join(DIR, 'ctrl.old'));
    t = await terminal('b', 'read');
    secrets.push(t.code);
    r = await api('/fleet/enroll', { ...entry('b', 'b', t.code), name: 'Again' });
    await one.add(r.sealed);
    check(one.servers.length === 2 && one.servers[1].id === 'b' && one.servers[1].name === 'Again', 'a new key of this host: the server is enrolled again, in the place of the old entry', [r, one.servers]);
    await t.answer('y');
    await t.closed;
    r = await one.ready('b');
    check(of(r, 'b').ok && of(r, 'a').code === 'other-key', '... and answers; the one that was not enrolled again says so', r.servers);
  } else await commandLine();
} catch (e) {
  check(false, 'the test ends early', e.stack);
}
const logs = [REMOTE ? '' : read('web.log'), read('a', 's.log'), read('b', 's.log')].join('\n').replaceAll(' ', '');
check(secrets.length > 3 && secrets.every((c) => !logs.includes(c.replaceAll(' ', ''))), 'no code is in a log');
const files = REMOTE ? [] : fs.readdirSync(path.join(DIR, 'web'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(e.parentPath, e.name));
if (!REMOTE) check(files.every((f) => /\/(pid|seal\.key|client\.key|seq\/[0-9a-f]{32})$/.test(f)), 'this host keeps its two keys and the times of its connections, and nothing else', files);
process.exitCode = summary();

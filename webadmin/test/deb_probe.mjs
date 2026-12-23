// The client of tests/run_webadmin_deb_test.sh.  The password is in KW_PW: as an argument, one that starts with '-' would be read as an option.
//   node deb_probe.mjs sql FILE SQLFILE...                           run the SQL files on a SQLite3 database (the host needs no sqlite3 command)
//   node deb_probe.mjs health PORT                                   exit 0 when /health says 200
//   node deb_probe.mjs login PORT|/path/of/socket ORIGIN USER [ZONE] /health, the page, a login, /auth/me; with ZONE a new zone (karidns-zone writes it) and its records
//   node deb_probe.mjs operator PORT FILE                            mode = stateless: the page and the sign-in with what --create-admin printed

import fs from 'node:fs';
import http from 'node:http';

const [what, target, ...rest] = process.argv.slice(2);

if (what === 'sql') {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(target);
  for (const f of rest) db.exec(fs.readFileSync(f, 'utf8'));
  db.close();
  process.exit(0);
}

const at = target.startsWith('/') ? { socketPath: target } : { host: '127.0.0.1', port: Number(target) };
const origin = what === 'login' ? rest[0] : `http://127.0.0.1:${target}`;
let cookie;
let csrf;
const call = (method, path, body) => new Promise((resolve, reject) => {
  const headers = { ...(cookie && { Cookie: cookie }), ...(csrf && { 'X-KariDNS-CSRF': csrf }), ...(body && { Origin: origin, 'Content-Type': 'application/json' }) };
  // (a server that takes the connection and never answers ends the request, and the test, not the job after hours)
  const req = http.request({ ...at, method, path, headers, signal: AbortSignal.timeout(60_000) }, (res) => {
    let text = '';
    res.on('error', reject);
    res.setEncoding('utf8');
    res.on('data', (d) => { text += d; });
    res.on('end', () => {
      const c = /karidns_session=[^;]+/.exec(String(res.headers['set-cookie'] ?? ''));
      if (c) [cookie] = c;
      let json = null;
      try { json = JSON.parse(text); } catch { /* a page */ }
      resolve({ status: res.statusCode, json, text });
    });
  });
  req.on('error', reject);
  req.end(body && JSON.stringify(body));
});

if (what === 'health') {
  process.exit(await call('GET', '/api/v1/health').then((r) => (r.status === 200 ? 0 : 1), () => 1));
} else if (what === 'operator') {
  const out = fs.readFileSync(rest[0], 'utf8');
  const mark = 'asks for it):\n';
  const page = await call('GET', '/');
  const r = await call('POST', '/api/v1/auth/login', { password: /^password \(shown once\): (.*)$/m.exec(out)[1], operator: out.slice(out.indexOf(mark) + mark.length).trim() });
  console.log(/fleet/.test(page.text), r.status, r.status === 200 ? 'signed-in' : r.text.slice(0, 300));
} else if (what === 'login') {
  const [, user, zone] = rest;
  const out = [(await call('GET', '/api/v1/health')).status, (await call('GET', '/')).status];
  const login = await call('POST', '/api/v1/auth/login', { user, password: process.env.KW_PW });
  csrf = login.json?.csrf;
  const me = await call('GET', '/api/v1/auth/me');
  out.push(login.status, me.status, me.json?.capabilities?.global);
  if (login.status !== 200) out.push(login.text.slice(0, 300));
  if (zone) {
    const made = await call('POST', '/api/v1/datasets/main/zones', {
      name: zone, soa: { mname: `ns1.${zone}`, rname: `hostmaster.${zone}` }, nameservers: [`ns1.${zone}`],
      rrsets: [{ name: `ns1.${zone}`, type: 'A', changetype: 'REPLACE', ttl: 300, records: [{ content: '192.0.2.1' }] }],
    });
    const list = await call('GET', `/api/v1/datasets/main/zones/${zone}/rrsets?rdata=1`);
    out.push(made.status, list.status, list.text.includes('192.0.2.1'));
    if (made.status !== 201) out.push(made.text.slice(0, 400));
  }
  console.log(out.join(' '));
} else {
  throw new Error(`what? ${what}`);
}

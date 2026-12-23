// The configuration file of karidns-webadmin: lines `key = value`, `#` comments, `[dataset <name>]` sections.  The same format as the signer's;
// the value parsers are the shared ones (node/lib/conf.js).  parseConfig() is pure (text in, object out); loadConfig() reads the file.

import os from 'node:os';
import { canonicalIp } from './ip.js';
import { parseAllow } from './ssrf.js';
import { pathsOf } from './paths.js';
import { parseBool, parseDuration, parseInt1, parseEnum, parseAbsPath, parseSchema, parseLog, readConfigFile } from '../../node/lib/conf.js';

const parseListen = (v) => {
  if (v.startsWith('/')) return parseAbsPath(v);
  const m = /^(?:\[([0-9a-fA-F:.]+)\]|([A-Za-z0-9.-]+)):(\d{1,5})$/.exec(v);
  if (!m || Number(m[3]) < 1 || Number(m[3]) > 65535) throw new Error(`expected host:port, [ipv6]:port or the absolute path of a UNIX socket, got ${JSON.stringify(v)}`);
  return v;
};

// scheme://host[:port], no path: the value of the Origin header a browser sends for the page
const parseOrigin = (v) => {
  let u;
  try { u = new URL(v); } catch { throw new Error(`expected an origin like https://dns.example.test, got ${JSON.stringify(v)}`); }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.origin !== v) throw new Error(`expected an origin like https://dns.example.test (scheme, host and port only), got ${JSON.stringify(v)}`);
  return v;
};

// IP addresses, and `local`: the peer of a UNIX socket (it has no address; a proxy that connects to `listen = /path/to/socket` is trusted by naming it).  An address is
// kept in its canonical form (ip.js: 2001:DB8::1 and ::ffff:192.0.2.1 become 2001:db8::1 and 192.0.2.1), the form the peer's address is compared in (H7-A4); text that
// is no address is refused
const parseAddresses = (v) => {
  const out = [];
  for (const a of v.split(',').map((s) => s.trim()).filter(Boolean)) {
    const c = a === 'local' ? a : canonicalIp(a);
    if (c === null) throw new Error(`expected a list of IP addresses (or local, for a UNIX socket), got ${JSON.stringify(a)}`);
    if (!out.includes(c)) out.push(c);
  }
  return out;
};

const parseNames = (v) => {
  const out = v.split(',').map((s) => s.trim()).filter(Boolean);
  for (const a of out) if (!/^[A-Za-z0-9_-]{1,64}$/.test(a)) throw new Error(`expected a list of names, got ${JSON.stringify(a)}`);
  return out;
};

// sign-ins one address may start in 10 minutes (the states it can hold waiting at a provider): 1 to 1000, there is no "off" (the table of waiting states is shared by everybody)
const parseOidcStart = (v) => {
  const n = parseInt1(v);
  if (n < 1 || n > 1000) throw new Error('expected 1 to 1000 (sign-ins an address may start in 10 minutes)');
  return n;
};

// reloads a principal may ask for in a minute (0.7): 1 to 600, the burst is half of it (app.js)
const parseRateReload = (v) => {
  const n = parseInt1(v);
  if (n < 1 || n > 600) throw new Error('expected 1 to 600 (reloads a principal may ask for in a minute)');
  return n;
};

// positive rate limit (R2 js-server#3: 0 would make every request 429 with Retry-After: Infinity)
const parseRatePos = (v) => {
  const n = parseInt1(v);
  if (n < 1) throw new Error('expected a positive integer (>= 1)');
  return n;
};

const parseScryptLn = (v) => {
  const n = parseInt1(v);
  if (n < 14 || n > 20) throw new Error('expected 14 to 20 (the cost of a password hash is 2^n; 17 is the default)');
  return n;
};

// days the audit log is kept: 0 = for ever (the default); else 7 to 36500 (the database function refuses fewer than 7: a stolen API role cannot wipe what it just did)
const parseRetention = (v) => {
  const n = Number(v);
  if (!/^\d{1,5}$/.test(v) || (n !== 0 && (n < 7 || n > 36500))) throw new Error('expected 0 (keep the audit log for ever) or a number of days, 7 to 36500');
  return n;
};

// records a zone text or change set of one request may hold (0.7, gemini audit F-09): karidns-zone apply --max-records refuses a larger one before it is parsed
const parseMaxInputRecords = (v) => {
  const n = parseInt1(v);
  if (n < 1 || n > 10000000) throw new Error('expected 1 to 10000000 (records a zone text or a change set of one request may hold)');
  return n;
};

// deliveries that may wait for one webhook (0.8): events beyond them are dropped with one webhook.overflow failed row per poll
const parseWebhookQueue = (v) => {
  const n = parseInt1(v);
  if (n < 1 || n > 100000) throw new Error('expected 1 to 100000 (deliveries that may wait for one webhook)');
  return n;
};

const GLOBAL_KEYS = {
  mode: parseEnum('database', 'stateless'),
  listen: parseListen,
  'tls-cert': parseAbsPath,
  'tls-key': parseAbsPath,
  'public-origin': parseOrigin,
  'trusted-proxy': parseAddresses,
  database: parseEnum('pg', 'sqlite3'),
  'api-conninfo-file': parseAbsPath,
  'check-conninfo-file': parseAbsPath,
  'sqlite-file': parseAbsPath,
  'auth-file': parseAbsPath,
  'karidns-zone': parseAbsPath,
  karicheck: parseAbsPath,
  karictl: parseAbsPath,
  'karictl-config': parseAbsPath,
  workers: parseInt1,
  'reload-after-change': parseBool,
  'require-totp': parseEnum('global', 'all', 'none'),
  'session-idle': parseDuration,
  'session-max': parseDuration,
  'totp-key-file': parseAbsPath,
  'rate-login': parseRatePos,
  'rate-api': parseRatePos,
  'rate-write': parseRatePos,
  'rate-oidc-start': parseOidcStart,
  'rate-reload': parseRateReload,
  'scrypt-ln': parseScryptLn,
  'audit-retention': parseRetention,
  'max-input-records': parseMaxInputRecords,
  'webhook-allow': parseAllow,
  'webhook-allow-http': parseBool,
  'webhook-queue': parseWebhookQueue,
  'seal-key-file': parseAbsPath,
  'karidns-ctrl': parseAbsPath,
  'ctrl-state-dir': parseAbsPath,
  ui: parseBool,
  'ldns-link': parseBool,
  'ldns-resolver': parseEnum('google', 'cloudflare', 'iij', 'alidns'),
  'ui-dir': parseAbsPath,
  log: parseLog,
};

const DATASET_KEYS = { schema: parseSchema, views: parseNames };

// [oidc <name>] (item F, milestone M5): one OpenID Connect provider.  The issuer is compared with the `iss` claim as a string, so it is kept exactly as written.
const parseIssuer = (v) => {
  let u;
  try { u = new URL(v); } catch { throw new Error(`expected the issuer identifier, an https URL, got ${JSON.stringify(v)}`); }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.search || u.hash || u.username || u.password || v.includes('#') || v.includes('?') || v.length > 255) {
    throw new Error(`expected an https URL without a query, a fragment or credentials, got ${JSON.stringify(v)}`);
  }
  return v;
};
// RFC 6749 section 3.3: a scope token is printable ASCII without space, double quote and backslash
const parseScopes = (v) => {
  const out = v.split(/[\s,]+/).filter(Boolean);
  if (out.length === 0 || out.length > 16 || out.some((s) => !/^[\x21\x23-\x5b\x5d-\x7e]{1,64}$/.test(s))) throw new Error(`expected up to 16 scope names separated by spaces, got ${JSON.stringify(v)}`);
  return out;
};
const parseLabel = (v) => {
  if (v.length === 0 || [...v].length > 64 || /[\0-\x1f\x7f-\x9f]/.test(v)) throw new Error('expected 1 to 64 characters without control characters');
  return v;
};
const parseClientId = (v) => {
  if (v.length === 0 || v.length > 255 || /[^\x21-\x7e]/.test(v)) throw new Error('expected the client id: printable ASCII without spaces, at most 255 characters');
  return v;
};
const OIDC_KEYS = { issuer: parseIssuer, 'client-id': parseClientId, 'client-secret-file': parseAbsPath, scopes: parseScopes, label: parseLabel, mfa: parseEnum('totp', 'idp') };

// paths: where the packages of this system put things (paths.js); the tests give another system's
export function defaults(paths = pathsOf()) {
  return {
    mode: 'database',
    listen: undefined,
    'tls-cert': undefined,
    'tls-key': undefined,
    'public-origin': undefined,
    'trusted-proxy': [],
    database: undefined,
    'api-conninfo-file': undefined,
    'check-conninfo-file': undefined,
    'sqlite-file': undefined,
    'auth-file': undefined,
    'karidns-zone': `${paths.bin}/karidns-zone`,
    karicheck: `${paths.bin}/karicheck`,
    karictl: `${paths.bin}/karictl`,
    'karictl-config': undefined,
    workers: Math.max(1, Math.min(4, os.cpus().length)),
    'reload-after-change': false,
    'require-totp': 'global',
    'session-idle': 1800,
    'session-max': 12 * 3600,
    'totp-key-file': `${paths.state}/totp.key`,
    'rate-login': 5,
    'rate-api': 20,
    'rate-write': 2,
    'rate-oidc-start': 20,
    'rate-reload': 6,
    'scrypt-ln': 17,
    'audit-retention': 0,
    'max-input-records': 20000,
    'webhook-allow': [],
    'webhook-allow-http': false,
    'webhook-queue': 1000,
    'seal-key-file': `${paths.state}/seal.key`,
    'karidns-ctrl': `${paths.bin}/karidns-ctrl`,
    'ctrl-state-dir': `${paths.state}/ctrl`,
    ui: true,
    'ldns-link': true,
    'ldns-resolver': 'google',
    'ui-dir': undefined,
    log: 'stderr',
  };
}

// text -> { settings, datasets: Map(name -> { schema, views }), oidc: Map(name -> { issuer, client-id, client-secret-file, scopes, label, mfa }) }; throws Error("line N: ...")
// on the first mistake.  validate() checks what the whole must satisfy.
export function parseConfig(text, paths) {
  const settings = defaults(paths);
  const datasets = new Map();
  const oidc = new Map();
  let section = null;
  const seen = new Set();
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const where = `line ${i + 1}`;
    const line = lines[i].trim();
    if (line === '' || line.startsWith('#')) continue;
    let m = /^\[\s*dataset\s+(\S+)\s*\]$/i.exec(line);
    if (m) {
      if (!/^[a-z][a-z0-9_-]{0,31}$/.test(m[1])) throw new Error(`${where}: a dataset name is 1 to 32 characters: lower case letters, digits, '-' and '_', starting with a letter`);
      if (datasets.has(m[1])) throw new Error(`${where}: dataset section '${m[1]}' appears twice`);
      section = { name: m[1], schema: undefined, views: [], seen: new Set(), table: DATASET_KEYS };
      datasets.set(m[1], section);
      continue;
    }
    m = /^\[\s*oidc\s+(\S+)\s*\]$/i.exec(line);
    if (m) {
      if (!/^[a-z][a-z0-9_-]{0,31}$/.test(m[1])) throw new Error(`${where}: a provider name is 1 to 32 characters: lower case letters, digits, '-' and '_', starting with a letter`);
      if (oidc.has(m[1])) throw new Error(`${where}: oidc section '${m[1]}' appears twice`);
      section = { name: m[1], issuer: undefined, 'client-id': undefined, 'client-secret-file': undefined, scopes: ['openid'], label: m[1], mfa: 'totp', seen: new Set(), table: OIDC_KEYS, oidc: true };
      oidc.set(m[1], section);
      continue;
    }
    if (line.startsWith('[')) throw new Error(`${where}: expected [dataset <name>] or [oidc <name>]`);
    m = /^([A-Za-z0-9-]+)\s*=\s*(.*)$/.exec(line);
    if (!m) throw new Error(`${where}: expected 'key = value'`);
    const key = m[1].toLowerCase();
    let value = m[2].trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, '');
    const table = section ? section.table : GLOBAL_KEYS;
    const fn = Object.hasOwn(table, key) ? table[key] : undefined;
    if (!fn) throw new Error(`${where}: unknown option '${key}'${section ? ` in [${section.oidc ? 'oidc' : 'dataset'} ${section.name}]` : ''}`);
    const seenKeys = section ? section.seen : seen;
    if (seenKeys.has(key)) throw new Error(`${where}: '${key}' is set twice`);
    seenKeys.add(key);
    let v;
    try { v = fn(value); } catch (e) { throw new Error(`${where}: ${key}: ${e.message}`); }
    if (section) section[key] = v;
    else settings[key] = v;
  }
  for (const d of [...datasets.values(), ...oidc.values()]) { delete d.seen; delete d.table; delete d.oidc; }
  return { settings, datasets, oidc };
}

const isLoopbackHost = (h) => h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(h);

// the host of a `listen` value: null for a UNIX socket
export function listenHost(listen) {
  if (listen.startsWith('/')) return null;
  const m = /^(?:\[(.*)\]|(.*)):\d+$/.exec(listen);
  return m[1] ?? m[2];
}

// Can this service ask the servers to reload (T-1)?  PostgreSQL: a reload request row.  SQLite3 has no such table: the API runs `karictl reload <zone>` with the
// restricted control key of karictl-config, so without it there is no reload.  The one test of it: the check of the configuration, the refusal of a reload
// (handlers/write.js wantReload) and what GET /version tells the GUI (ui.reload_available).
export function reloadAvailable(s) {
  return s.database !== 'sqlite3' || Boolean(s['karictl-config']);
}

// Behind a proxy on this machine without trusted-proxy every client has the address of the proxy, so all share one login limit and the log names nobody (M8).
// -> the warning of --check and of the start, or null
export function proxyWarning(s) {
  const host = listenHost(s.listen);
  if (s['trusted-proxy'].length || (host !== null && !isLoopbackHost(host)) || isLoopbackHost(new URL(s['public-origin']).hostname)) return null;
  return `trusted-proxy is not set, but the service listens on ${s.listen} for ${s['public-origin']}, so through a proxy: every client has the address of the proxy and shares one login limit; `
    + `set trusted-proxy = ${host === null ? 'local' : host === 'localhost' ? '127.0.0.1' : host}`;
}

const DATABASE_KEYS = ['database', 'api-conninfo-file', 'check-conninfo-file', 'sqlite-file', 'auth-file', 'karictl-config', 'reload-after-change', 'webhook-allow', 'webhook-allow-http'];

// -> the list of problems (empty when fine)
export function validate(cfg) {
  const s = cfg.settings;
  const problems = [];
  if (!s.listen) problems.push("'listen' is not set (127.0.0.1:8053, say, or the absolute path of a UNIX socket)");
  if (!s['public-origin']) problems.push("'public-origin' is not set (the origin a browser sees: https://dns.example.test)");
  if (s.workers < 1 || s.workers > 64) problems.push('workers must be 1 to 64');
  if (s['session-idle'] < 1) problems.push('session-idle must be at least 1 second');
  if (s['session-max'] < s['session-idle']) problems.push('session-max must not be shorter than session-idle');
  if (Boolean(s['tls-cert']) !== Boolean(s['tls-key'])) problems.push("'tls-cert' and 'tls-key' go together");
  if (s['ui-dir'] && !s.ui) problems.push("'ui-dir' names the files of the GUI, and ui = no switches the GUI off");
  if (s.listen) {
    const host = listenHost(s.listen);
    if (host !== null && !isLoopbackHost(host) && !s['tls-cert']) problems.push(`listen ${s.listen} is not a loopback address: plain HTTP is only allowed on 127.0.0.1, ::1 or a UNIX socket (put a TLS proxy in front, or set tls-cert and tls-key)`);
  }
  if (s['public-origin']) {
    const u = new URL(s['public-origin']);
    if (u.protocol === 'http:' && !isLoopbackHost(u.hostname)) problems.push('public-origin must be an https origin (http is only for localhost)');
  }
  if (s.mode === 'stateless') {
    // (0.8: no database and nothing of one.  A setting that would do nothing is a mistake to tell: the operator may believe the zones are edited here)
    for (const k of DATABASE_KEYS) if (s[k] !== undefined && s[k] !== false && s[k]?.length !== 0) problems.push(`'${k}' is for a service with a database, and mode = stateless has none`);
    if (cfg.datasets.size) problems.push('mode = stateless has no [dataset] sections');
    if (cfg.oidc?.size) problems.push('mode = stateless has no [oidc] sections: an operator signs in with the sealed operator file');
    return problems;
  }
  if (!s.database) problems.push("'database' is not set (pg or sqlite3)");
  else if (s.database === 'pg') {
    if (!s['api-conninfo-file']) problems.push("database = pg needs 'api-conninfo-file' (the connection of the role karidns_api)");
    if (!s['check-conninfo-file']) problems.push("database = pg needs 'check-conninfo-file' (the connection of the check role: it reads a whole zone for the export and the dry runs)");
    if (s['sqlite-file'] || s['auth-file']) problems.push("'sqlite-file' and 'auth-file' are for database = sqlite3");
  } else {
    if (!s['sqlite-file']) problems.push("database = sqlite3 needs 'sqlite-file'");
    if (!s['auth-file']) problems.push("database = sqlite3 needs 'auth-file' (the file with the users and grants: db/karidns_auth.sqlite3.sql)");
    if (s['api-conninfo-file'] || s['check-conninfo-file']) problems.push("'api-conninfo-file' and 'check-conninfo-file' are for database = pg");
    if (s['reload-after-change'] && !reloadAvailable(s)) problems.push("reload-after-change = yes needs 'karictl-config' on SQLite3 (a SQLite3 database has no reload requests: the API runs `karictl reload <zone>` with a restricted control key)");
    if (cfg.datasets.size) problems.push('database = sqlite3 has one dataset (main): there are no [dataset] sections');
  }
  for (const d of cfg.datasets.values()) if (!d.schema) problems.push(`[dataset ${d.name}] needs 'schema'`);
  const issuers = new Map();
  for (const o of cfg.oidc?.values() ?? []) {
    for (const k of ['issuer', 'client-id', 'client-secret-file']) if (!o[k]) problems.push(`[oidc ${o.name}] needs '${k}'`);
    if (o.issuer) {
      const u = new URL(o.issuer);
      if (u.protocol === 'http:' && !isLoopbackHost(u.hostname)) problems.push(`[oidc ${o.name}] issuer must be an https URL (http is only for a provider on this machine: localhost, 127.0.0.1, ::1)`);
      if (issuers.has(o.issuer)) problems.push(`[oidc ${o.name}] has the issuer of [oidc ${issuers.get(o.issuer)}]: an identity is linked to an issuer, so a provider may be configured once`);
      else issuers.set(o.issuer, o.name);
    }
  }
  if (cfg.oidc?.size > 8) problems.push('at most 8 [oidc] sections');
  return problems;
}

// The settings that are used once, at the start (the database and its files, the tools that were inspected, the pool, the GUI files, the log), and the datasets.
// SIGHUP keeps them as they are running and names those the file changed (gemini audit F-41): taking a new tool path or database file without the checks of the
// start (setup.js inspect) would run what nobody checked, and the open database would no longer be the one the settings name.
export const RESTART_KEYS = ['listen', 'database', 'api-conninfo-file', 'check-conninfo-file', 'sqlite-file', 'auth-file', 'karidns-zone', 'karicheck', 'karictl',
  'karictl-config', 'workers', 'totp-key-file', 'ui', 'ui-dir', 'log', 'mode', 'seal-key-file', 'karidns-ctrl', 'ctrl-state-dir'];

// (running, next) -> { config: next with RESTART_KEYS and the datasets of running, changed: [the keys, and 'datasets', that the file changed] }
export function keepRestartKeys(running, next) {
  const settings = { ...next.settings };
  const changed = [];
  for (const k of RESTART_KEYS) {
    if (JSON.stringify(settings[k]) !== JSON.stringify(running.settings[k])) changed.push(k);
    settings[k] = running.settings[k];
  }
  // TLS switched on or off needs a restart too (the server is made with or without it); a new certificate path while it stays on is read (reloadTls)
  if (Boolean(settings['tls-cert']) !== Boolean(running.settings['tls-cert'])) {
    changed.push('tls-cert');
    settings['tls-cert'] = running.settings['tls-cert'];
    settings['tls-key'] = running.settings['tls-key'];
  }
  const sameDatasets = JSON.stringify([...next.datasets]) === JSON.stringify([...running.datasets]);
  if (!sameDatasets) changed.push('datasets');
  return { config: { ...next, settings, datasets: running.datasets }, changed };
}

// the datasets as the API uses them: [{ name, schema, views }]; schema is '' for SQLite3 (the grants' data_schema there)
export function datasetList(cfg) {
  if (cfg.settings.database === 'sqlite3') return [{ name: 'main', schema: '', views: [] }];
  if (cfg.datasets.size === 0) return [{ name: 'main', schema: 'public', views: [] }];
  return [...cfg.datasets.values()].map((d) => ({ name: d.name, schema: d.schema, views: d.views }));
}

// (the file is policy, trusted-proxy, require-totp, ...: checked like the other files of the service, a regular file of root or of our user that nobody else can change; review W4-L1, 0.7)
export function loadConfig(file) {
  return parseConfig(readConfigFile(file, { program: 'karidns-webadmin' }));
}

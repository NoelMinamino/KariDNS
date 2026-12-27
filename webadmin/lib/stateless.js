// The service without a database (0.8; mode = stateless; docs/karidns-api.md, "STATELESS MODE").  What this host keeps is its sealing key, and perhaps the key pair karidns-ctrl
// uses: no account, no session, no server and no address.  Who may sign in is in the *operator file*, which `--create-admin` prints once: the name, the hash of the password and
// the TOTP secret, sealed like the list of servers (seal.js).  The browser keeps it and sends it along with the password and the code.  Whoever has only the file, or only the
// password, is nobody; a file is ended by a new sealing key (--rotate-seal-key).
//
// The sessions are in memory: a restart signs everybody out.

import fs from 'node:fs';
import { validate, keepRestartKeys, proxyWarning } from './config.js';
import { App, VERSION } from './app.js';
import { ApiError } from './errors.js';
import { Router, closeServer, reloadTls, reply } from './http.js';
import { shape } from './validate.js';
import { COOKIE, checkCsrf, cookieHeader, needsTotp, parseCookies, sessionOnly, unauthenticated } from './session.js';
import { base32, csrfHash, csrfToken, hashPassword, otpauthUri, randomToken, sessionHash, totpStep, totpVerify, verifyPassword } from './crypto.js';
import crypto from 'node:crypto';
import { rateKey } from './ratelimit.js';
import { clean } from './handlers/common.js';
import * as fleetRoutes from './handlers/fleet.js';
import { ACTIONS, Fleet, MAX_SERVERS, ctrlAdapter } from './fleet.js';
import { PURPOSES, loadSealer, rotateSealKey } from './seal.js';
import { loadStatic, defaultUiDir } from './static.js';

const PROGRAM = 'karidns-webadmin';
const SESSIONS_MAX = 1000;
const SESSIONS_OF_ONE = 32;
const GRANTS = Object.freeze([Object.freeze({ role: 'global_master' })]);            // there is one kind of operator
const NAME = /^[A-Za-z0-9][A-Za-z0-9._@+:-]{0,254}$/;

// ---------------------------------------------------------------------------------------------------------------------------------- operators and sessions
// -> { name, password, uri (null without TOTP), sealed }
export async function createOperator(sealer, name, settings) {
  if (!NAME.test(name)) throw new Error('the name may have letters, digits and . _ @ + : - (not first)');
  const password = randomToken(15);
  const secret = settings['require-totp'] === 'none' ? null : crypto.randomBytes(20);
  const doc = { v: 1, id: crypto.randomBytes(8).toString('hex'), name, hash: await hashPassword(password, { ln: settings['scrypt-ln'] }), totp: secret && secret.toString('hex') };
  return { name, password, uri: secret && otpauthUri('KariDNS', name, base32(secret)), sealed: sealer.seal(PURPOSES.operator, doc) };
}

export class Sessions {
  constructor(app) {
    this.app = app;
    this.map = new Map();                             // the hash of the cookie -> { principal, totp, created, seen, expires }, the oldest first
    // The last TOTP step each operator used.  It is lost at a restart, so no code that may have been used before it is taken: that of the step in which this process started,
    // and that of the step after it (totpVerify() takes a code one step early).
    this.steps = new Map();
    this.floor = totpStep(app.now() / 1000) + 1;
  }

  // (require-totp is judged here, at every use, as in session.js: a SIGHUP may have made it stricter.  There is nothing to enrol in this mode, so the session is over)
  live(id) {
    const s = this.map.get(id);
    const now = this.app.now();
    const { settings } = this.app;
    if (s && now < s.expires && now <= s.seen + settings['session-idle'] * 1000 && (s.totp || !needsTotp(settings, GRANTS))) return s;
    this.map.delete(id);
    return null;
  }

  // totp: a code was given at this sign-in
  make(principal, totp) {
    const now = this.app.now();
    for (const id of this.map.keys()) this.live(id);                                    // (drops those that are over)
    const own = [...this.map].filter(([, s]) => s.principal.id === principal.id);
    if (own.length >= SESSIONS_OF_ONE) this.map.delete(own[0][0]);
    if (this.map.size >= SESSIONS_MAX) this.map.delete(this.map.keys().next().value);
    const value = randomToken(32);
    const s = { principal, totp, created: now, seen: now, expires: now + this.app.settings['session-max'] * 1000 };
    this.map.set(sessionHash(value).toString('hex'), s);
    return { value, ...s };
  }

  end(id, all) {
    const s = this.map.get(id);
    this.map.delete(id);
    if (all) for (const [k, o] of this.map) if (o.principal.id === s?.principal.id) this.map.delete(k);
  }

  // app.authenticate (http.js dispatch): the part of session.js authenticate() for a service that knows sessions only.  A `passive` route is no use of the session: an open
  // page asks by itself, and a page that nobody looks at must not keep its session for ever.
  authenticate(ctx, route) {
    const { req } = ctx;
    const cookie = parseCookies(req.headers.cookie)[COOKIE];
    if (req.headers.authorization) throw cookie ? new ApiError(400, 'both-credentials', 'send either the session cookie or a bearer token, not both') : sessionOnly();
    if (!cookie) throw unauthenticated('a session cookie is required');
    const id = sessionHash(cookie).toString('hex');
    const s = this.live(id);
    if (!s) throw unauthenticated('the credential is not valid');
    checkCsrf(this.app, req, cookie, csrfHash(csrfToken(cookie)));
    if (!route.passive) s.seen = this.app.now();
    ctx.auth = { kind: 'session', principal: s.principal, grants: GRANTS, totpOk: true, readOnly: false, id, csrf: csrfToken(cookie), sessionExpires: s.expires, alive: () => this.live(id) !== null };
  }
}

const invalid = () => new ApiError(401, 'invalid-credentials', 'the operator file, the password or the code is wrong');
const limited = (wait) => new ApiError(429, 'rate-limited', 'too many login attempts', { headers: { 'Retry-After': String(wait) } });
const secure = (app) => app.settings['public-origin'].startsWith('https:');

// POST /auth/login {operator, password, totp}
export async function login(ctx) {
  const { app } = ctx;
  const s = app.settings;
  const body = shape(ctx.body, {
    operator: { type: 'string', required: true, min: 1, max: 4096 },
    password: { type: 'string', required: true, min: 1, max: 1024, noControl: false },
    totp: { type: 'string', min: 6, max: 6, re: /^\d{6}$/ },
  });
  const { origin } = ctx.req.headers;
  if (origin !== undefined && origin !== s['public-origin']) throw new ApiError(403, 'csrf', 'the Origin header does not name this site');
  const rk = rateKey(ctx.ip);
  const wait = app.buckets.loginIp.take(rk);
  if (wait) throw limited(wait);
  const doc = app.fleet.sealer.open(PURPOSES.operator, body.operator)?.doc;
  const known = doc?.v === 1;
  if (known) {
    const w = app.buckets.loginUser.take(`${doc.id}\n${rk}`);
    if (w) throw limited(w);
  }
  // (a file that does not open, or a locked operator: the same work is done, and the answer is the same)
  const usable = known && !app.lockouts.locked(doc.id, ctx.ip);
  // (a try while the lock is on is not counted, as in handlers/auth.js: each one would make the lock longer)
  const refused = () => {
    const until = usable && app.lockouts.fail(doc.id, ctx.ip).until;
    app.log.warn(`auth: login refused for ${known ? clean(doc.name) : 'an operator file that does not open'} from ${ctx.ip}${until ? ' (locked)' : ''}`);
    return invalid();
  };
  const good = await verifyPassword(usable ? doc.hash : await app.dummyHash(), body.password);
  if (!usable || !good) throw refused();
  if (doc.totp) {
    if (!body.totp) throw new ApiError(401, 'totp-required', 'a TOTP code is needed');
    const w = app.buckets.loginUser.take(`totp:${doc.id}`);                       // one limit for the codes of an operator, whatever the address
    if (w) throw limited(w);
    const { sessions } = app;
    const step = totpVerify(Buffer.from(doc.totp, 'hex'), body.totp, app.now() / 1000, { lastStep: sessions.steps.get(doc.id) ?? sessions.floor });
    if (step === null) throw refused();
    sessions.steps.set(doc.id, step);
  } else if (needsTotp(s, GRANTS)) {
    throw new ApiError(403, 'totp-required', 'this operator file was made without TOTP and require-totp asks for it: make a new one (--create-admin)');
  }
  app.lockouts.succeed(doc.id, ctx.ip);
  const made = app.sessions.make(Object.freeze({ id: doc.id, kind: 'user', name: doc.name }), Boolean(doc.totp));
  app.log.info(`auth: ${clean(doc.name)} logged in from ${ctx.ip}`);
  return reply(200, { principal: made.principal, csrf: csrfToken(made.value), expires_at: new Date(made.expires).toISOString() }, { headers: { 'Set-Cookie': cookieHeader(made.value, s['session-max'], secure(app)) } });
}

export function logout(ctx) {
  const body = shape(ctx.body ?? {}, { all: { type: 'bool' } });
  ctx.app.sessions.end(ctx.auth.id, body.all);
  return reply(204, null, { headers: { 'Set-Cookie': cookieHeader('', 0, secure(ctx.app)) } });
}

export const me = ({ app, auth }) => ({
  principal: auth.principal, grants: GRANTS, capabilities: { global: true, fleet: true },
  session: { csrf: auth.csrf, totp_ok: true, expires_at: new Date(auth.sessionExpires).toISOString(), idle_timeout: app.settings['session-idle'] },
});

export const health = () => ({ status: 'ok', mode: 'stateless' });
export const version = ({ app }) => ({ version: VERSION, mode: 'stateless', fleet: { key_id: app.fleet.sealer.id, max_servers: MAX_SERVERS, actions: ACTIONS } });

const LISTS = 3 << 20;                                                                // a sealed list of 1 MiB, and changes of it, in base64url
export const FLEET_ROUTES = [
  { method: 'GET', path: '/fleet/key', handler: fleetRoutes.key },
  { method: 'POST', path: '/fleet/enroll', bucket: 'reload', handler: fleetRoutes.enroll },
  { method: 'POST', path: '/fleet/seal', bodyLimit: LISTS, handler: fleetRoutes.seal },
  { method: 'POST', path: '/fleet/changes', bodyLimit: LISTS, passive: true, handler: fleetRoutes.changes },
  { method: 'POST', path: '/fleet/import', bodyLimit: LISTS, handler: fleetRoutes.importList },
  { method: 'POST', path: '/fleet/export', bodyLimit: LISTS, handler: fleetRoutes.exportList },
  { method: 'POST', path: '/fleet/status', bodyLimit: LISTS, passive: true, handler: fleetRoutes.status },
  { method: 'POST', path: '/fleet/exec', bodyLimit: LISTS, bucket: 'reload', handler: fleetRoutes.exec },
  { method: 'POST', path: '/fleet/stream', bodyLimit: LISTS, passive: true, handler: fleetRoutes.stream },
].map((r) => ({ ...r, sessionOnly: true }));

// everything the service answers in this mode
export const STATELESS_ROUTES = [
  { method: 'GET', path: '/health', auth: 'none', handler: health },
  { method: 'GET', path: '/version', handler: version },
  { method: 'POST', path: '/auth/login', auth: 'none', bodyLimit: 16384, handler: login },
  { method: 'POST', path: '/auth/logout', sessionOnly: true, handler: logout },
  { method: 'GET', path: '/auth/me', handler: me },
  ...FLEET_ROUTES,
];

// ---------------------------------------------------------------------------------------------------------------------------------- the service
export function statelessApp({ config, log, run, sealer, adapter, now, ui = null }) {
  const s = config.settings;
  const app = new App({ config, backend: null, log, run, key: null, now, ui });
  app.fleet = new Fleet({ sealer, adapter: adapter ?? ctrlAdapter({ run, file: s['karidns-ctrl'], stateDir: s['ctrl-state-dir'] }) });
  app.sessions = new Sessions(app);
  app.authenticate = (_, ctx, route) => app.sessions.authenticate(ctx, route);
  return app;
}

// the files of the GUI, with the page of this mode as `/`
export function statelessUi(settings) {
  if (!settings.ui) return null;
  const ui = loadStatic(settings['ui-dir'] ?? defaultUiDir());
  const page = ui.get('/fleet.html');
  if (!page) throw new Error('there is no fleet.html');
  return ui.set('/index.html', page);
}

// The directory with the key pair of this host (karidns-ctrl --state-dir): what karidns-ctrl refuses is told here first.  -> null or { text, missing }
export function stateDirProblem(dir, { st, uid = process.getuid?.() } = {}) {
  if (!st) {
    try { st = fs.lstatSync(dir); } catch (e) {
      return e.code === 'ENOENT' ? { missing: true, text: 'is not there yet (no server can be asked until the key pair of this host is in it)' } : { text: `cannot be read: ${e.code ?? e.message}` };
    }
  }
  if (!st.isDirectory()) return { text: 'is not a directory' };
  if (uid !== undefined && st.uid !== uid) return { text: `is not owned by the user running ${PROGRAM}` };
  if (uid !== undefined && (st.mode & 0o777) !== 0o700) return { text: `has mode ${(st.mode & 0o777).toString(8).padStart(4, '0')}, it must be 0700` };
  return null;
}

// -> { problems, warnings, ui }: what --check tells and what the start refuses.  The sealing key is not made here.
function inspect(s) {
  const problems = [];
  const warnings = [];
  let ui = null;
  try { ui = statelessUi(s); } catch (e) { problems.push(`the files of the GUI: ${e.message}`); }
  const dir = stateDirProblem(s['ctrl-state-dir']);
  if (dir) (dir.missing ? warnings : problems).push(`ctrl-state-dir ${s['ctrl-state-dir']} ${dir.text}`);
  try { fs.accessSync(s['karidns-ctrl'], fs.constants.X_OK); } catch (e) { warnings.push(`karidns-ctrl ${s['karidns-ctrl']}: ${e.code ?? e.message} (no server can be asked until it is installed)`); }
  return { problems, warnings, ui };
}

// The command line of this mode (cli.js main hands it over).  opts: parseArgs(); read(): the configuration again; d: the replaceable parts of main().
export async function statelessMain({ config, opts, read, stdout, stderr, proc, d }) {
  const s = config.settings;
  const say = (list) => { for (const p of list) stderr.write(`${PROGRAM}: ${p}\n`); return 1; };
  const bad = validate(config);
  if (bad.length && !opts.check) return say(bad);
  const keyFile = s['seal-key-file'];
  try {
    if (opts.rotateSeal) {
      const r = rotateSealKey(keyFile, fs);
      stdout.write(`the sealing key is new (key id ${r.id}).  The operator files made before it do not open any more: make new ones with --create-admin.\n`
        + `the old key is kept in ${r.old} and still opens lists of servers: import each list once, which seals it again, then delete that file.  Restart the service.\n`);
      return 0;
    }
    if (opts.createAdmin !== undefined) {
      const r = await createOperator(loadSealer(keyFile, fs), opts.createAdmin, s);
      stdout.write(`operator ${r.name} made; nothing of it is kept on this host.\npassword (shown once): ${r.password}\n${r.uri ? `TOTP (shown once; add it to an authenticator app): ${r.uri}\n` : ''}`
        + `operator file (keep it with the operator, the sign-in asks for it):\n${r.sealed}\n`);
      return 0;
    }
  } catch (e) {
    return say([e.message]);
  }
  const checked = bad.length ? { problems: [], warnings: [] } : inspect(s);
  if (opts.check) {
    if (!bad.length) {
      try {
        stdout.write(`ok: seal-key-file ${keyFile}: fine (key id ${loadSealer(keyFile, fs, { create: false }).id})\n`);
      } catch (e) {
        if (e.code === 'ENOENT' && !fs.existsSync(`${keyFile}.old`)) checked.warnings.push(`seal-key-file ${keyFile} is not there yet: --create-admin or the start makes it`);
        else checked.problems.push(`seal-key-file: ${e.message}`);
      }
      const proxy = proxyWarning(s);
      if (proxy) checked.warnings.push(proxy);
    }
    const problems = [...bad, ...checked.problems];
    for (const w of checked.warnings) stderr.write(`warning: ${w}\n`);
    for (const p of problems) stderr.write(`problem: ${p}\n`);
    stdout.write(`${PROGRAM}: the configuration ${problems.length ? 'has problems' : 'is fine'}\n`);
    return problems.length ? 1 : 0;
  }

  const log = d.createLogger({ target: s.log, name: PROGRAM });
  const fail = (why) => { log.error(why); log.close(); return 1; };
  if (checked.problems.length) return fail(`cannot start: ${checked.problems.join('; ')}`);
  let app;
  let server;
  try {
    app = statelessApp({ config, log, run: d.run, sealer: loadSealer(keyFile, fs), ui: checked.ui });
    server = await d.listen(app, new Router(STATELESS_ROUTES));
  } catch (e) {
    return fail(`cannot start (listening on ${s.listen}): ${e.message}`);
  }
  for (const w of [...checked.warnings, proxyWarning(s)].filter(Boolean)) log.warn(w);
  const onHup = () => {
    try {
      const { config: next, changed } = keepRestartKeys(app.config, read());
      const problems = validate(next);
      if (problems.length) throw new Error(problems.join('; '));
      reloadTls(server, next.settings);
      app.setConfig(next);
      if (changed.length) log.warn(`the configuration changes ${changed.join(', ')}: that needs a restart, the running values stay until then`);
      log.info('the configuration was read again');
    } catch (e) {
      log.error(`the configuration was not read: ${e.message}`);
    }
  };
  let onTerm;
  const done = new Promise((resolve) => { onTerm = resolve; });
  proc.on('SIGTERM', onTerm);
  proc.on('SIGINT', onTerm);
  proc.on('SIGHUP', onHup);
  log.info(`${PROGRAM} ${VERSION} started (stateless, listening on ${s.listen})`);
  await done;
  log.info('stopping');
  app.fleet.close();
  await closeServer(server);
  proc.off('SIGTERM', onTerm);
  proc.off('SIGINT', onTerm);
  proc.off('SIGHUP', onHup);
  log.info('stopped');
  log.close();
  return 0;
}

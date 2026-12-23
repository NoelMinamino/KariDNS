// karidns-webadmin: the command line (bin/karidns-webadmin.js calls main()).  Options, --check, --create-admin, --rotate-totp-key, the server with its signals.

import fs from 'node:fs';
import { loadConfig, validate, keepRestartKeys, proxyWarning } from './config.js';
import { runChild } from '../../node/lib/run.js';
import { createLogger } from '../../node/lib/log.js';
import { App, VERSION } from './app.js';
import { Router, listen, closeServer, reloadTls } from './http.js';
import { ROUTES } from './routes.js';
import { openBackend, inspect, createAdmin, readOidcProviders, rotateTotpKey, rotationPending, rotationPendingProblem } from './setup.js';
import { loadKeyFile } from './crypto.js';
import { WebhookWorker } from './webhooks.js';
import * as S from './store.js';
import { statelessMain } from './stateless.js';

export { VERSION };
export const DEFAULT_CONFIG = '/usr/local/etc/karidns/karidns-webadmin.conf';

export const USAGE = `Usage: karidns-webadmin [-c config] [--check]
       karidns-webadmin [-c config] --create-admin NAME [--bootstrap-conninfo-file FILE]
       karidns-webadmin [-c config] --rotate-totp-key [--bootstrap-conninfo-file FILE]
       karidns-webadmin [-c config] --stateless [--check | --create-admin NAME | --rotate-seal-key]
       karidns-webadmin --version | -h | --help

The HTTP API of a KariDNS database (PostgreSQL or SQLite3): logins, users, groups and grants, the zones and their records, under /api/v1/.
Zone data is read from the database and exported by karidns-zone; who may see and change what is decided here and, on PostgreSQL, again by row level security.

  -c, --config FILE                 the configuration file (default ${DEFAULT_CONFIG})
      --check                       read the configuration, check the files and their modes, the tools and the database schema, and exit (0 = fine, 1 = a problem)
      --create-admin NAME           make a user NAME with a global master grant and print its one-time password (run it once, as the service user)
      --rotate-totp-key             a new totp-key-file, every stored TOTP and webhook secret wrapped again with it, the old key kept as <totp-key-file>.old
                                    (delete it once the TOTP logins work).  Stop the service first and run as the service user; a run that stopped half-way is finished by
                                    running it again, and the service does not start while <totp-key-file>.new is there
      --bootstrap-conninfo-file F   PostgreSQL only: the connection of a role that row level security does not bind (the table owner), for --create-admin and
                                    --rotate-totp-key (which refuses a role that row level security binds)
      --stateless                   as mode = stateless in the configuration: no database; several servers are watched and commanded, and the sealed list of them is kept by
                                    the browser.  --create-admin then prints an operator file, which the sign-in asks for
      --rotate-seal-key             mode = stateless only: a new seal-key-file, the old key kept as <seal-key-file>.old for the lists that are not sealed again yet;
                                    every operator file made before ends
  -v, --version                     print the version
  -h, --help                        print this text

Signals: SIGTERM and SIGINT finish the requests that are running and stop; SIGHUP reads the configuration again (rates, timeouts, the origin; not the database
or the address).  The configuration is described in docs/karidns-api.md.

Examples:
  karidns-webadmin --check -c /usr/local/etc/karidns/karidns-webadmin.conf
  karidns-webadmin --rotate-totp-key -c /usr/local/etc/karidns/karidns-webadmin.conf
`;

// -> { config, check, help, version, createAdmin, rotate, bootstrap } (and stateless, rotateSeal when given) or throws Error(usage message)
export function parseArgs(argv) {
  const o = { config: DEFAULT_CONFIG, check: false, help: false, version: false, createAdmin: undefined, rotate: false, bootstrap: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const need = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === '-c' || a === '--config') o.config = need();
    else if (a === '--check') o.check = true;
    else if (a === '--create-admin') o.createAdmin = need();
    else if (a === '--rotate-totp-key') o.rotate = true;
    else if (a === '--bootstrap-conninfo-file') o.bootstrap = need();
    else if (a === '--stateless') o.stateless = true;
    else if (a === '--rotate-seal-key') o.rotateSeal = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else throw new Error(`unknown option ${JSON.stringify(a.slice(0, 40))}`);
  }
  if ([o.check, o.createAdmin !== undefined, o.rotate].filter(Boolean).length > 1) throw new Error('--check, --create-admin and --rotate-totp-key do not go together');
  if (o.rotateSeal && (o.check || o.createAdmin !== undefined || o.rotate)) throw new Error('--rotate-seal-key goes alone');
  if (o.bootstrap !== undefined && o.createAdmin === undefined && !o.rotate) throw new Error('--bootstrap-conninfo-file is for --create-admin and --rotate-totp-key');
  return o;
}

// The server.  io: { stdout, stderr, proc (signals), deps }.  Resolves with the exit status after SIGTERM / SIGINT.
export async function main(argv, io = {}) {
  const { stdout = process.stdout, stderr = process.stderr, proc = process, deps = {} } = io;
  const d = { loadConfig, openBackend, inspect, createAdmin, rotateTotpKey, rotationPending, readOidc: readOidcProviders, createLogger, loadKeyFile: (f) => loadKeyFile(f, fs), listen, run: runChild, webhooks: (app) => new WebhookWorker(app), ...deps };
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    stderr.write(`karidns-webadmin: ${e.message}\n${USAGE}`);
    return 2;
  }
  if (opts.help) { stdout.write(USAGE); return 0; }
  if (opts.version) { stdout.write(`karidns-webadmin ${VERSION}\n`); return 0; }
  const read = () => {
    const c = d.loadConfig(opts.config);
    if (opts.stateless) c.settings.mode = 'stateless';
    return c;
  };
  let config;
  try {
    config = read();
    const { mode } = config.settings;
    if (mode === 'stateless' && (opts.rotate || opts.bootstrap)) throw new Error('--rotate-totp-key and --bootstrap-conninfo-file are for a service with a database');
    if (mode !== 'stateless' && opts.rotateSeal) throw new Error('--rotate-seal-key is for mode = stateless');
  } catch (e) {
    stderr.write(`karidns-webadmin: ${e.message}\n`);
    return 1;
  }
  if (config.settings.mode === 'stateless') return statelessMain({ config, opts, read, stdout, stderr, proc, d });
  const bad = validate(config);

  if (opts.createAdmin !== undefined || opts.rotate) {
    if (bad.length) { for (const p of bad) stderr.write(`karidns-webadmin: ${p}\n`); return 1; }
    if (config.settings.database === 'pg' && !opts.bootstrap) {
      stderr.write(opts.rotate
        ? 'karidns-webadmin: on PostgreSQL --rotate-totp-key needs --bootstrap-conninfo-file: the API role does not see every stored secret (row level security); use the connection of the table owner\n'
        : 'karidns-webadmin: on PostgreSQL --create-admin needs --bootstrap-conninfo-file: the API role cannot make the first user (row level security); use the connection of the table owner\n');
      return 1;
    }
    let backend;
    try {
      backend = await d.openBackend(config, { conninfoFile: opts.bootstrap });
      if (opts.rotate) {
        const r = await d.rotateTotpKey(config, backend);
        stdout.write(r.finished
          ? `the TOTP key of an earlier run is now ${config.settings['totp-key-file']}: ${r.rewrapped} secret(s) that still opened with the old key wrapped again with it\n`
          : `the TOTP key is new: ${r.rewrapped} secret(s) wrapped again with it in ${config.settings['totp-key-file']}\n`);
        if (r.unreadable) stdout.write(`${r.unreadable} secret(s) open with no key and were left as they are: reset the TOTP of those users (POST /api/v1/principals/{id}/credentials {"action":"reset-totp"}), make a new secret for those webhooks (POST /api/v1/webhooks/{id}/secret)\n`);
        stdout.write(`the old key is kept in ${r.old}: delete it once the TOTP logins work\n`);
        return 0;
      }
      const r = await d.createAdmin(config, opts.createAdmin, backend, { run: d.run });
      stdout.write(`user ${r.name} made, a global master.\npassword (shown once): ${r.password}\n`);
      if (config.settings['require-totp'] !== 'none') stdout.write('TOTP is required for global masters: the first login must enrol (POST /api/v1/auth/totp).\n');
      return 0;
    } catch (e) {
      stderr.write(`karidns-webadmin: ${e.message}\n`);
      return 1;
    } finally {
      await backend?.close();
    }
  }

  if (opts.check) {
    let backend;
    let r;
    try {
      if (!bad.length) backend = await d.openBackend(config).catch((e) => { bad.push(e.message); });
      r = await d.inspect(config, { backend, run: d.run });
    } finally {
      await backend?.close();
    }
    for (const n of r.notes) stdout.write(`ok: ${n}\n`);
    for (const w of r.warnings ?? []) stderr.write(`warning: ${w}\n`);
    // (the opening's failure is often what inspect found already, there with the name of the setting in front: printed once)
    const told = (b) => r.problems.some((p) => p === b || p.endsWith(`: ${b}`));
    for (const p of [...bad.filter((b) => !told(b)), ...r.problems]) stderr.write(`problem: ${p}\n`);
    const fine = r.problems.length === 0 && bad.length === 0;
    stdout.write(fine ? 'karidns-webadmin: the configuration is fine\n' : 'karidns-webadmin: the configuration has problems\n');
    return fine ? 0 : 1;
  }

  if (bad.length) {
    for (const p of bad) stderr.write(`karidns-webadmin: ${p}\n`);
    return 1;
  }
  const s = config.settings;
  const log = d.createLogger({ target: s.log, name: 'karidns-webadmin' });
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });
  let backend;
  let key;
  try {
    // (an unfinished rotation: the stored secrets may open with <totp-key-file>.new only, and a secret the service wrote now would be under the old key)
    if (d.rotationPending(s['totp-key-file'])) throw new Error(rotationPendingProblem(s['totp-key-file']));
    key = d.loadKeyFile(s['totp-key-file']);
    backend = await d.openBackend(config, { onError: (e) => log.error(`database connection: ${e.message}`), warn: (m) => log.warn(m) });
  } catch (e) {
    log.error(`cannot start: ${e.message}`);
    log.close();
    return 1;
  }
  const checked = await d.inspect(config, { backend, run: d.run });
  if (checked.problems.length) {
    for (const p of checked.problems) log.error(`cannot start: ${p}`);
    await backend.close();
    log.close();
    return 1;
  }
  const proxy = proxyWarning(config.settings);
  if (proxy) log.warn(proxy);
  const app = new App({ config, backend, log, run: d.run, key, ui: checked.ui });
  app.versions = checked.versions;
  app.types = checked.types ? new Set(checked.types) : null;
  app.oidc.configure(checked.oidc ?? []);
  if (checked.oidc?.length) app.background(() => app.oidc.prefetch());              // (the providers' documents, now: a problem is in the log at the start)
  let server;
  try {
    server = await d.listen(app, new Router(ROUTES));
  } catch (e) {
    log.error(`cannot listen on ${s.listen}: ${e.message}`);
    await backend.close();
    log.close();
    return 1;
  }
  // expired sessions: on SQLite3 there is no row level security, so the API deletes them all at the start and every hour; on PostgreSQL the API role sees the rows of its
  // own principal only, so a SECURITY DEFINER function does it (karidns_auth.sweep_expired()), and a principal also deletes its own at its login
  let stopping = false;
  const sweep = () => {
    if (backend.dialect === 'sqlite') {
      app.background(() => backend.tx({ write: true }, async (tx) => {
        await S.deleteExpiredSessions(tx, app.now());
        await S.deleteExpiredOidcStates(tx, app.now());
      }));
    }
    else app.background(() => backend.tx({ write: true }, (tx) => S.sweepExpired(tx)));
    // the audit log: rows older than audit-retention days (read again at every sweep: SIGHUP changes it), a batch per transaction so no write lock is held for long
    const days = app.settings['audit-retention'];
    if (days > 0) {
      app.background(async () => {
        let total = 0;
        for (let i = 0; i < 1000 && !stopping; i++) {          // (10 million rows an hour at the most; the rest is for the next sweep)
          const n = await backend.tx({ write: true }, (tx) => S.pruneAudit(tx, days, app.now()));
          total += n;
          if (n < S.AUDIT_PRUNE_BATCH) break;
          await new Promise(setImmediate);                     // (requests, timers and signals between the batches: SQLite never waits, R4-22)
        }
        if (total > 0) log.info(`audit: deleted ${total} log rows older than ${days} days`);
      });
    }
  };
  sweep();
  const timer = setInterval(sweep, 3600000);
  timer.unref();
  const webhooks = d.webhooks(app);
  webhooks.start();
  const onTerm = () => { log.info('stopping'); stopping = true; resolveDone(0); };
  const onHup = () => {
    try {
      const fresh = read();
      let problems = validate(fresh);
      if (problems.length) throw new Error(problems.join('; '));
      // (what needs a restart stays as it runs, and the log says so: gemini audit F-41)
      const { config: next, changed } = keepRestartKeys(app.config, fresh);
      problems = validate(next);
      if (problems.length) throw new Error(problems.join('; '));
      const providers = d.readOidc(next);
      if (providers.problems.length) throw new Error(providers.problems.join('; '));
      const tls = reloadTls(server, next.settings);            // (before the settings change: a certificate that cannot be read keeps everything as it was)
      app.setConfig(next);
      app.oidc.configure(providers.list);
      if (providers.list.length) app.background(() => app.oidc.prefetch());
      if (changed.length) log.warn(`the configuration changes ${changed.join(', ')}: that needs a restart, the running values stay until then`);
      log.info(`the configuration was read again${tls ? ' (the TLS certificate and key too)' : ''}`);
    } catch (e) {
      log.error(`the configuration was not read: ${e.message}`);
    }
  };
  proc.on('SIGTERM', onTerm);
  proc.on('SIGINT', onTerm);
  proc.on('SIGHUP', onHup);
  log.info(`karidns-webadmin ${VERSION} started (${s.database}, listening on ${s.listen})`);
  const status = await done;
  clearInterval(timer);
  await closeServer(server);
  await webhooks.stop();
  await app.drain();
  await backend.close();
  proc.off('SIGTERM', onTerm);
  proc.off('SIGINT', onTerm);
  proc.off('SIGHUP', onHup);
  log.info('stopped');
  log.close();
  return status;
}

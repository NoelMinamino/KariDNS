// karidns-signer: the command line (bin/karidns-signer.js calls main()).  Options, --check, the daemon with its signals.

import fs from 'node:fs';
import { setTimeout as sleepMs } from 'node:timers/promises';
import { loadConfig, validate } from './config.js';
import { tools } from './argv.js';
import { keyRecords, parseKeyInfo } from './keys.js';
import { runChild, clip } from '../../node/lib/run.js';
import { createLogger } from '../../node/lib/log.js';
import { checkWorkDir, wipeStale } from './workdir.js';
import { Daemon } from './daemon.js';
import { signZone, reloadZone } from './pipeline.js';
import { SqliteDb } from './db_sqlite.js';
import { loadSqlite } from '../../node/lib/sqlite.js';
import { PgDb } from './db_pg.js';
import { parseConninfo, plaintextWarning, readPrivateFile } from '../../node/lib/conf.js';
import { packageVersion } from '../../node/lib/version.js';

export const VERSION = packageVersion(new URL('../package.json', import.meta.url));
export const DEFAULT_CONFIG = '/usr/local/etc/karidns/karidns-signer.conf';

export const USAGE = `Usage: karidns-signer [-c config] [--check]
       karidns-signer --version | -h | --help

Keeps the zones of a KariDNS database (PostgreSQL or SQLite3) signed: zones with the metadata X-KARIDNS-SIGNER = 1 are signed again when their
signatures near their end and when someone changes them, and the key requests in karidns_key_requests are answered.  It runs
karidns-signzone (keygen, key dnskey, sign), karidns-zone (export, import --signer) and karicheck; the zone data never goes through this program.

  -c, --config FILE   the configuration file (default ${DEFAULT_CONFIG})
      --check         read the configuration, check the permissions of the files and the versions of the tools, and exit (0 = fine, 1 = a problem)
  -v, --version       print the version
  -h, --help          print this text

Signals: SIGTERM and SIGINT finish the zones that are running and stop; SIGHUP reads the configuration again (the database and the work-dir
stay as they are).  The configuration is described in docs/karidns-signer.md.

Example:
  karidns-signer --check -c /usr/local/etc/karidns/karidns-signer.conf
`;

// -> { config, check, help, version } or throws Error(usage message)
export function parseArgs(argv) {
  const o = { config: DEFAULT_CONFIG, check: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-c' || a === '--config') {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a file name`);
      o.config = argv[++i];
    } else if (a === '--check') o.check = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else throw new Error(`unknown option ${JSON.stringify(a.slice(0, 40))}`);
  }
  return o;
}

// The SQLite3 file holds the private keys (cryptokeys).  The documented setup shares it with the server's loader through a group,
// so group access is fine; access for others is not (audit M8, 0.6.2): the start and --check refuse it (a warning until 0.7, review W1-L3).  -> the problem or null.
export function sqliteModeProblem(file, stat = fs.statSync) {
  let st;
  try { st = stat(file); } catch { return null; }   // (a file that cannot be read is a problem the callers tell already)
  if ((st.mode & 0o007) === 0) return null;
  const mode = (st.mode & 0o777).toString(8).padStart(4, '0');
  return `sqlite-file ${file} has mode ${mode}: other users can read the signing keys in it; remove their access: chmod o-rwx ${file}`;
}

// The key of the example of draft-westerbaan-dnssec-mldsa-04 section 6 (the 32-octet seed 0x00..0x1f: a published test vector, no secret) with the key tag the draft gives
// its DNSKEY (flags 257): --check asks karidns-signzone for it, so the answer says whether algorithm 18 works where the signer runs (OpenSSL 3.5 or later) and is right.
export const MLDSA44_PROBE = { flags: 257, active: false, published: true, tag: 59829,
  content: 'Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n' };

// PostgreSQL (0.8): the row level security policies of the signer's role on records must let it insert and delete ZONEMD rows (RFC 8976; zonemd = sha384 / sha512):
// db/karidns_ext.pgsql.sql 0.8 makes them so (karidns_auth.create_signer_policies), a policy made by 0.7 does not, and a signature with ZONEMD then fails.  The insert
// and delete policies of the signer (karidns_signer_[r_]insert_* / _delete_*) that apply to the connected role are read from pg_policy; one whose expression does not
// name ZONEMD is a problem.  None apply: nothing was checked, and the answer says why (SIGNER_RLS_SQL): row level security does not bind the role (off, the owner of the
// table, BYPASSRLS), a note; it binds the role, or there is no table records on the search path, a warning (the signer cannot write there).
export const SIGNER_POLICIES_SQL = `SELECT p.polname AS name, pg_get_expr(CASE WHEN p.polcmd = 'd' THEN p.polqual ELSE p.polwithcheck END, p.polrelid) AS expr
  FROM pg_policy p
 WHERE p.polrelid = to_regclass('records') AND p.polname ~ '^karidns_signer_(r_)?(insert|delete)_'
   AND EXISTS (SELECT 1 FROM unnest(p.polroles) o WHERE o <> 0 AND pg_has_role(current_user, o, 'USAGE'))
 ORDER BY 1`;
export const SIGNER_RLS_SQL = "SELECT to_regclass('records') IS NOT NULL AS found, coalesce(row_security_active(to_regclass('records')::oid), false) AS active";
// -> { problem } | { warning } (no policy of the signer where one is needed, or the database cannot be asked: --check says so and goes on) | { note } (no policy to check) |
// null (the policies are there and fine)
export async function signerPolicyProblem(settings, conn, { importPg = () => import('pg') } = {}) {
  const pg = await importPg();
  const Client = pg.Client ?? pg.default.Client;
  const c = new Client({ connectionTimeoutMillis: 10000, query_timeout: 30000, ...conn });
  c.on?.('error', () => {});
  try {
    await c.connect();
    if (settings.schema) await c.query(`SET search_path TO "${settings.schema}"`);           // (the schema name was checked: config.js)
    const policies = (await c.query(SIGNER_POLICIES_SQL)).rows;
    if (policies.length === 0) {
      const { found, active } = (await c.query(SIGNER_RLS_SQL)).rows[0];
      if (!found) return { warning: 'there is no table records on the search path of the signer\'s role: its policies were not checked (the setting schema, or db/karidns_signer_role.pgsql.sql was not applied)' };
      if (active) return { warning: 'row level security binds the signer\'s role on records, but no policy of karidns-signer applies to it: apply db/karidns_signer_role.pgsql.sql for this role' };
      return { note: 'the policies of the signer\'s role on records: none to check, row level security does not bind this role' };
    }
    const bad = policies.filter((r) => !String(r.expr ?? '').includes('ZONEMD')).map((r) => r.name);
    if (bad.length) {
      return { problem: `the row level security policies of the signer's role on records do not let it write ZONEMD (${clip(bad.join(', '), 200)}; made before 0.8): apply db/karidns_ext.pgsql.sql again` };
    }
    return null;
  } catch (e) {
    return { warning: `the policies of the signer's role could not be read from the database: ${clip(e.message, 200)}` };
  } finally {
    await c.end().catch(() => {});
  }
}

// 0.8: is the column karidns_signer_state.last_warning there (the warnings of a signature, which the WebAdmin shows)?  -> the warning that names the file to apply, or null: it is, or the
// database cannot be asked (the start, and signerPolicyProblem(), say why).  Nothing is written, and the lock of the signer is not taken.
export async function noticeColumnWarning(settings, conn, { importPg = () => import('pg'), importSqlite = loadSqlite } = {}) {
  const missing = (file) => `karidns_signer_state has no column last_warning: the signer works, but the WebAdmin does not show its warnings; apply ${file}, then restart the signer`;
  if (settings.database !== 'pg') {
    let db = null;
    try {
      db = new (await importSqlite()).DatabaseSync(settings['sqlite-file'], { readOnly: true });
      const columns = db.prepare("SELECT name FROM pragma_table_info('karidns_signer_state')").all().map((r) => r.name);
      return columns.length === 0 || columns.includes('last_warning') ? null : missing('db/karidns_ext_last_warning.sqlite3.sql once');
    } catch {
      return null;
    } finally {
      db?.close();
    }
  }
  const pg = await importPg();
  const c = new (pg.Client ?? pg.default.Client)({ connectionTimeoutMillis: 10000, query_timeout: 30000, ...conn });
  c.on?.('error', () => {});
  try {
    await c.connect();
    if (settings.schema) await c.query(`SET search_path TO "${settings.schema}"`);
    const r = (await c.query(`SELECT to_regclass('karidns_signer_state') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_attribute
      WHERE attrelid = to_regclass('karidns_signer_state') AND attname = 'last_warning' AND attnum > 0 AND NOT attisdropped) AS missing`)).rows[0];
    return r?.missing === true ? missing('db/karidns_ext.pgsql.sql again') : null;
  } catch {
    return null;
  } finally {
    await c.end().catch(() => {});
  }
}

// --check: the permissions of the files and the tools' versions, and (PostgreSQL) the policies of the signer's role.  Returns { problems, notes, warnings }.
export async function checkSetup(config, { run = runChild, st = {}, nodeVersion = process.versions.node, readPrivate = readPrivateFile, pgPolicy = signerPolicyProblem, noticeColumn = noticeColumnWarning } = {}) {
  const s = config.settings;
  const problems = validate(config);
  const notes = [];
  const warnings = [...(config.warnings ?? [])];
  if (problems.length) return { problems, notes, warnings };
  const t = tools(s);
  const wd = checkWorkDir(s['work-dir'], st.work);
  if (wd) problems.push(wd);
  else notes.push(`work-dir ${s['work-dir']}: fine`);
  if (s.database === 'pg') {
    // (read once, the checks made on its descriptor; a text that does not parse, or asks for sslmode allow / prefer to another host, is a problem: the start refuses it)
    let text;
    try { text = readPrivate(s['conninfo-file'], { program: 'karidns-signer' }); } catch (e) { problems.push(e.message); }
    if (text !== undefined) {
      notes.push(`conninfo-file ${s['conninfo-file']}: fine`);
      let conn = null;
      try {
        conn = parseConninfo(text, 'karidns-signer');
        const w = plaintextWarning(conn);
        if (w) warnings.push(w);
      } catch (e) { problems.push(`conninfo-file ${s['conninfo-file']}: ${e.message}`); }
      if (conn) {
        const r = await pgPolicy(s, conn);
        if (r?.problem) problems.push(r.problem);
        else if (r?.warning) warnings.push(r.warning);
        else notes.push(r?.note ?? 'the policies of the signer\'s role on records: fine (ZONEMD included)');
        const n = await noticeColumn(s, conn);
        if (n) warnings.push(n);
      }
    }
  } else {
    const [major = 0, minor = 0] = nodeVersion.split('.').map(Number);
    if (major < 22 || (major === 22 && minor < 13)) problems.push(`database = sqlite3 needs Node 22.13 or newer (this is ${nodeVersion})`);
    try {
      fs.accessSync(s['sqlite-file'], fs.constants.R_OK | fs.constants.W_OK);
      const p = sqliteModeProblem(s['sqlite-file'], st.sqlite);
      if (p) problems.push(p);
      else notes.push(`sqlite-file ${s['sqlite-file']}: fine`);
      const n = await noticeColumn(s, null);
      if (n) warnings.push(n);
    } catch (e) {
      problems.push(`sqlite-file ${s['sqlite-file']}: ${e.code ?? e.message}`);
    }
  }
  const probes = [
    ['karidns-signzone', t.signzone, ['--version']],
    ['karidns-zone', t.zone, ['--version']],
    ['karicheck', t.karicheck, ['--version']],
    ...(s.database === 'sqlite3' ? [['karictl', t.karictl, ['--version']]] : []),
  ];
  for (const [name, file, args] of probes) {
    const r = await run(file, args, { timeoutMs: 10000, maxOutput: 8192 });
    const out = (r.stdout || r.stderr).trim().split(/\r?\n/)[0] ?? '';
    if (r.spawnError || (r.code !== 0 && !(name === 'karictl' && out))) problems.push(`${name} (${file}): ${r.spawnError ?? `exit status ${r.code}`}`);
    else notes.push(`${name} (${file}): ${clip(out, 120)}`);
    if (name === 'karidns-zone' && !r.spawnError) {
      const want = s.database === 'pg' ? 'postgresql' : 'sqlite3';
      if (!out.includes(want)) problems.push(`karidns-zone has no ${want} driver (${clip(out, 120)})`);
    }
  }
  // `key dnskey` (0.8) with the key of the draft.  A karidns-signzone that refuses the command or does not answer it (one made before 0.8: "key needs import or export",
  // a usage error) gives the signer no key of any zone: a problem.  One that answers that it cannot use algorithm 18 (no OpenSSL 3.5, G1-D4; the other algorithms work
  // there): a warning, not a problem
  if (!problems.some((p) => p.startsWith('karidns-signzone '))) {
    const r = await run(t.signzone, ['key', 'dnskey', '--keys-fd', '3'], { timeoutMs: 10000, maxOutput: 16384, fd3: keyRecords([MLDSA44_PROBE]) });
    let k = null;
    try { k = r.code === 0 ? parseKeyInfo(r.stdout, 1)[0] : null; } catch { /* below */ }
    if (!k) {
      problems.push(`karidns-signzone (${t.signzone}) does not answer "key dnskey" (${clip(r.spawnError ?? (r.stderr.trim() || `exit status ${r.code}`), 200)}): the signer needs the karidns-signzone of its release (0.8 or later)`);
    } else if (!k.error && k.tag === MLDSA44_PROBE.tag && k.algorithm === 18) notes.push('algorithm 18 (MLDSA44): karidns-signzone can sign with it');
    else warnings.push(`algorithm 18 (MLDSA44) cannot be used here, key requests for it fail: ${clip(k.error ?? `key tag ${k.tag}, not ${MLDSA44_PROBE.tag}`, 200)}`);
  }
  return { problems, notes, warnings };
}

export async function openDb(config, { onFatal, warn, importPg, importSqlite = loadSqlite, readPrivate = readPrivateFile, statSqlite } = {}) {
  const s = config.settings;
  let db;
  if (s.database === 'sqlite3') {
    const p = sqliteModeProblem(s['sqlite-file'], statSqlite);
    if (p) throw new Error(p);
    db = new SqliteDb({ file: s['sqlite-file'], sqlite: await importSqlite() });
    db.open();
  } else {
    const text = readPrivate(s['conninfo-file'], { program: 'karidns-signer' });        // (throws the reason: a link, another owner, a wider mode)
    const pg = await (importPg ? importPg() : import('pg'));
    const Client = pg.Client ?? pg.default.Client;
    const conn = parseConninfo(text, 'karidns-signer');
    const w = plaintextWarning(conn);
    if (w) warn?.(w);
    db = new PgDb({ Client, conn, schema: s.schema, onFatal });
    await db.open();
  }
  return db;
}

// The daemon.  io: { stdout, stderr, proc (signals), deps }.  Resolves with the exit status after SIGTERM / SIGINT.
export async function main(argv, io = {}) {
  const { stdout = process.stdout, stderr = process.stderr, proc = process, deps = {} } = io;
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    stderr.write(`karidns-signer: ${e.message}\n${USAGE}`);
    return 2;
  }
  if (opts.help) { stdout.write(USAGE); return 0; }
  if (opts.version) { stdout.write(`karidns-signer ${VERSION}\n`); return 0; }
  let config;
  try {
    config = (deps.loadConfig ?? loadConfig)(opts.config);
  } catch (e) {
    stderr.write(`karidns-signer: ${e.message}\n`);
    return 1;
  }
  if (opts.check) {
    const { problems, notes, warnings = [] } = await (deps.checkSetup ?? checkSetup)(config);
    for (const n of notes) stdout.write(`ok: ${n}\n`);
    for (const w of warnings) stderr.write(`warning: ${w}\n`);
    for (const p of problems) stderr.write(`problem: ${p}\n`);
    stdout.write(problems.length ? 'karidns-signer: the configuration has problems\n' : 'karidns-signer: the configuration is fine\n');
    return problems.length ? 1 : 0;
  }
  const problems = validate(config);
  const s = config.settings;
  if (problems.length === 0) {
    const wd = (deps.checkWorkDir ?? checkWorkDir)(s['work-dir']);
    if (wd) problems.push(wd);
  }
  if (problems.length) {
    for (const p of problems) stderr.write(`karidns-signer: ${p}\n`);
    return 1;
  }
  const log = (deps.createLogger ?? createLogger)({ target: s.log, name: 'karidns-signer' });
  for (const w of config.warnings ?? []) log.warn(w);
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });
  let daemon = null;
  const fatal = (e) => {
    log.error(`fatal: ${e.message}`);
    resolveDone(1);
  };
  let db;
  try {
    db = await (deps.openDb ?? openDb)(config, { onFatal: fatal, warn: (m) => log.warn(m) });
  } catch (e) {
    log.error(`cannot open the database: ${e.message}`);
    log.close();
    return 1;
  }
  // (a directory of a live pid that nothing has written to for this long is a dead signer's: workdir.js wipeStale)
  const wiped = (deps.wipeStale ?? wipeStale)(s['work-dir'], { maxAgeMs: (s.timeout * 2 + 3600) * 1000 });
  if (wiped.length) log.warn(`wiped ${wiped.length} work directory(ies) of a signer that died`);
  const ctx = {
    config, db, log, tools: tools(s), work: s['work-dir'],
    run: runChild,
  };
  daemon = new Daemon({
    db, ctx, sign: signZone, reload: reloadZone, log, clock: () => Math.floor(Date.now() / 1000), sleep: sleepMs,
    changePollMs: s.database === 'pg' ? 30000 : 2000,
  });
  const onTerm = () => { log.info('stopping: the running zones are finished first'); resolveDone(0); };
  const onHup = () => {
    try {
      const next = (deps.loadConfig ?? loadConfig)(opts.config);
      const bad = validate(next);
      if (bad.length) throw new Error(bad.join('; '));
      for (const w of next.warnings ?? []) log.warn(w);
      daemon.reconfigure(next);
    } catch (e) {
      log.error(`the configuration was not read: ${e.message}`);
    }
  };
  proc.on('SIGTERM', onTerm);
  proc.on('SIGINT', onTerm);
  proc.on('SIGHUP', onHup);
  let status = 1;
  try {
    await daemon.start();
    log.info(`karidns-signer ${VERSION} started (${s.database}, ${s.workers} worker(s))`);
    status = await done;
  } catch (e) {
    log.error(`fatal: ${e.message}`);
  } finally {
    await daemon.stop();                       // the handlers stay until the zones are finished: a second SIGTERM must not kill the signer in the middle of a zone
    await db.close();
    proc.off('SIGTERM', onTerm);
    proc.off('SIGINT', onTerm);
    proc.off('SIGHUP', onHup);
    log.info('stopped');
    log.close();
  }
  return status;
}

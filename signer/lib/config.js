// The configuration file of karidns-signer: lines `key = value`, `#` comments, `[zone <name>]` sections for per-zone values.
// Parsed here, no dependency.  parseConfig() is pure (text in, object out); loadConfig() reads the file (the conninfo file is read and checked by node/lib/conf.js readPrivateFile).

import os from 'node:os';
import { canonicalZone } from '../../node/lib/names.js';
import { parseBool, parseDuration, parseInt1, parseEnum, parseAbsPath, parseSchema, parseLog, readConfigFile } from '../../node/lib/conf.js';

const DAY = 86400;
export const MAX_TIMEOUT = 7 * DAY;

// the keys that can also be set per zone
const ZONE_KEYS = {
  validity: parseDuration,
  refresh: parseDuration,
  jitter: parseDuration,
  verify: parseBool,
  'nsec3-opt-out': parseBool,
  // ZONEMD over the signed zone (RFC 8976, scheme SIMPLE): off (the default), sha384 or sha512 (0.8, decision G1-D3: opt-in per zone)
  zonemd: parseEnum('off', 'sha384', 'sha512'),
  // the ADT flag of the keys that are made (draft-ietf-dnsop-delext section 6.1): no is the default, and the draft wants it only where every server of the zone knows DELEG
  adt: parseBool,
};

// Keys of earlier releases that are read and ignored with a warning (the daemon logs it at the start and at SIGHUP, --check prints it)
export const OBSOLETE_KEYS = {
  'bind-tools': 'karidns-signer runs no BIND tool since 0.8 (karidns-signzone makes the keys and the signatures): the setting is ignored, remove it',
};

const GLOBAL_KEYS = {
  ...ZONE_KEYS,
  database: parseEnum('pg', 'sqlite3'),
  'conninfo-file': parseAbsPath,
  'sqlite-file': parseAbsPath,
  schema: parseSchema,
  'work-dir': parseAbsPath,
  workers: parseInt1,
  'karidns-zone': parseAbsPath,
  karicheck: parseAbsPath,
  'karidns-signzone': parseAbsPath,
  karictl: parseAbsPath,
  'karictl-config': parseAbsPath,
  'karictl-socket': parseAbsPath,
  debounce: parseDuration,
  timeout: parseDuration,
  log: parseLog,
};

export function defaults() {
  return {
    database: undefined,
    'conninfo-file': undefined,
    'sqlite-file': undefined,
    schema: undefined,
    'work-dir': '/var/db/karidns-signer/work',
    workers: Math.max(1, Math.floor(os.cpus().length / 2)),
    'karidns-zone': '/usr/local/bin/karidns-zone',
    karicheck: '/usr/local/bin/karicheck',
    'karidns-signzone': '/usr/local/bin/karidns-signzone',
    karictl: '/usr/local/bin/karictl',
    'karictl-config': undefined,
    'karictl-socket': undefined,
    validity: 14 * DAY,
    refresh: Math.floor(3.5 * DAY),
    jitter: DAY,
    verify: true,
    'nsec3-opt-out': false,
    zonemd: 'off',
    adt: false,
    debounce: 5,
    timeout: 1800,
    log: 'stderr',
  };
}

function parseValue(table, key, value, where) {
  const fn = Object.hasOwn(table, key) ? table[key] : undefined;        // ('constructor' is no option)
  if (!fn) throw new Error(`${where}: unknown option '${key}'`);
  try {
    return fn(value);
  } catch (e) {
    throw new Error(`${where}: ${key}: ${e.message}`);
  }
}

// text -> { settings (the defaults with the file's global values), zones: Map(zone name -> {key: value}), warnings: [the obsolete keys it sets] }; throws Error("line N: ...") on the first
// mistake.  Checks the values of the file only; validate() checks what the whole must satisfy.
export function parseConfig(text) {
  const settings = defaults();
  const zones = new Map();
  let section = null;                // null: global; else the Map of the zone's own values
  const seen = new Set();
  const warnings = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const where = `line ${i + 1}`;
    const line = lines[i].trim();
    if (line === '' || line.startsWith('#')) continue;
    let m = /^\[\s*zone\s+(\S+)\s*\]$/i.exec(line);
    if (m) {
      let name;
      try { name = canonicalZone(m[1]); } catch (e) { throw new Error(`${where}: ${e.message}`); }
      if (zones.has(name)) throw new Error(`${where}: zone section '${name}' appears twice`);
      section = new Map();
      zones.set(name, section);
      continue;
    }
    if (line.startsWith('[')) throw new Error(`${where}: expected [zone <name>]`);
    m = /^([A-Za-z0-9-]+)\s*=\s*(.*)$/.exec(line);
    if (!m) throw new Error(`${where}: expected 'key = value'`);
    const key = m[1].toLowerCase();
    let value = m[2].trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, '');
    if (section ? section.has(key) : seen.has(key)) throw new Error(`${where}: '${key}' is set twice`);
    if (!section) seen.add(key);
    if (!section && Object.hasOwn(OBSOLETE_KEYS, key)) {
      warnings.push(`${where}: ${key}: ${OBSOLETE_KEYS[key]}`);
      continue;
    }
    const v = parseValue(section ? ZONE_KEYS : GLOBAL_KEYS, key, value, where);
    if (section) section.set(key, v);
    else settings[key] = v;
  }
  return { settings, zones, warnings };
}

// The settings of one zone: the global values with the zone's own on top; checked as a whole (a refresh interval must leave the signatures a life).
// The sections are keyed by the canonical name, and so is the lookup: the database may hold the name in upper case or with a final dot (domains.name).
export function zoneSettings(cfg, zone) {
  const out = { ...cfg.settings };
  let key = zone;
  if (zone !== undefined) {
    try { key = canonicalZone(zone); } catch { /* not a name a section can have */ }
  }
  const own = cfg.zones.get(key);
  if (own) for (const [k, v] of own) out[k] = v;
  if (out.refresh <= 0) throw new Error(`refresh must be more than 0${own ? ` (zone ${zone})` : ''}`);
  if (out.validity < 60) throw new Error(`validity must be at least 60 seconds${own ? ` (zone ${zone})` : ''}`);
  if (out.refresh + out.jitter >= out.validity) {
    throw new Error(`refresh (${out.refresh}s) plus jitter (${out.jitter}s) must be less than validity (${out.validity}s)${own ? ` (zone ${zone})` : ''}: otherwise every signature is due again at once`);
  }
  return out;
}

// What the whole configuration must satisfy (the daemon and --check call it).  Returns the list of problems (empty when fine).
export function validate(cfg) {
  const s = cfg.settings;
  const problems = [];
  if (s.workers < 1 || s.workers > 256) problems.push('workers must be 1 to 256');
  // (the timeout of a child is a timer: node fires one of more than 2^31-1 ms, 24.8 days, at once)
  if (s.timeout < 10 || s.timeout > MAX_TIMEOUT) problems.push(`timeout must be 10 seconds to ${MAX_TIMEOUT / DAY} days`);
  if (!s.database) problems.push("'database' is not set (pg or sqlite3)");
  else if (s.database === 'pg') {
    if (!s['conninfo-file']) problems.push("database = pg needs 'conninfo-file'");
    if (s['sqlite-file']) problems.push("'sqlite-file' is for database = sqlite3");
  } else {
    if (!s['sqlite-file']) problems.push("database = sqlite3 needs 'sqlite-file'");
    if (s['conninfo-file']) problems.push("'conninfo-file' is for database = pg");
    if (s.schema) problems.push("'schema' is for database = pg");
    if (!s['karictl-config']) problems.push("database = sqlite3 needs 'karictl-config': a SQLite3 database has no reload requests, the signer runs `karictl reload <zone>` with a restricted control key (allow-commands { reload-zone; })");
  }
  for (const zone of [undefined, ...cfg.zones.keys()]) {
    try { zoneSettings(cfg, zone); } catch (e) { problems.push(e.message); }
  }
  return problems;
}

// (the file is checked like the other files of the service: a regular file of root or of our user that nobody else can change; review W1-L4, 0.7)
export function loadConfig(path) {
  return parseConfig(readConfigFile(path, { program: 'karidns-signer' }));
}

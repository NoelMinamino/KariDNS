// The state the handlers share: the configuration (read again on SIGHUP), the datasets, the database, the logger, the rate limiters, the tools and the
// key of the TOTP secrets.  One App per process.

import { Buckets, Window, Lockouts, Recent } from './ratelimit.js';
import { hashPassword } from './crypto.js';
import { datasetList } from './config.js';
import { Pool, KeyedLock } from './pool.js';
import { Oidc } from './oidc.js';
import { packageVersion } from '../../node/lib/version.js';

export const VERSION = packageVersion(new URL('../package.json', import.meta.url));

export class App {
  // config: { settings, datasets }; backend: db.js; log: the logger; run: runChild; key: the Buffer that wraps TOTP secrets
  // ui: the files of the GUI (static.js loadStatic) or null for none (`ui = no`)
  constructor({ config, backend, log, run, key, now = () => Date.now(), ui = null, fetch = globalThis.fetch }) {
    this.ui = ui;
    this.oidc = new Oidc({ fetch, now: () => this.now(), log });          // the providers of [oidc] sections: cli.js and the tests call app.oidc.configure(...)
    this.backend = backend;
    this.log = log;
    this.run = run;
    this.key = key;
    this.now = now;
    // sign-ins one client may have waiting at a provider (a state lives 10 minutes, store.js OIDC_STATE_TTL; 1000 wait at the most in all): the rate-login
    // bucket paces the starts, this bounds how many of the 1000 one client can hold.  A client is an IPv4 address or an IPv6 /64 (ratelimit.js rateKey, H7-A3: a host
    // can take any address of its /64, so a key per address would bound nothing)
    this.oidcStarts = new Window({ limit: config.settings['rate-oidc-start'], windowMs: 600000, now: () => this.now() });
    this.recentAuth = new Recent({ now: () => this.now() });             // the credentials that worked lately (session.js authenticate: they pass the pre-database check of a busy client)
    this.lockouts = new Lockouts({ now: () => this.now() });             // failed logins: the lock per account and client network (handlers/auth.js)
    this.versions = {};                   // filled by the startup checks: the tools' versions, for /version
    this.dummy = null;
    this.pending = new Set();              // background work in flight (a touch of a session), so shutdown can wait for it
    this.healthTimeoutMs = 3000;           // how long /health waits for the database
    this.types = null;                     // the record types karidns-zone's change file takes (a Set; null: not known, karidns-zone decides)
    this.setConfig(config);
    this.pool = new Pool({ limit: config.settings.workers });        // the tools run here: at most `workers` at a time, 64 more may wait
    this.locks = new KeyedLock();                                     // one change set at a time per zone
    this.exporting = false;                                           // an export runs or is being sent (handlers/zones.js zoneExport: one at a time)
    this.exportStallMs = 60000;                                       // a client that takes nothing of its export for so long is cut off
    this.sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });       // (the tests replace it)
    this.random = Math.random;
  }

  // Run a tool in the pool: -> runChild's result.  Never throws (a refusal of the pool is the ApiError 503).
  runTool(file, argv, opts) {
    return this.pool.run(() => this.run(file, argv, opts));
  }

  // (also called on SIGHUP: the settings that are read per request change; the database, the datasets and the listen address do not)
  setConfig(config) {
    this.config = config;
    this.settings = config.settings;
    this.datasets = datasetList(config);
    this.dsByName = new Map(this.datasets.map((d) => [d.name, d]));
    this.oidcStarts.limit = config.settings['rate-oidc-start'];          // (SIGHUP)
    // the dummy hash is computed at the cost of the real ones: a new scrypt-ln needs a new one, or the time of an unknown name tells the old cost from the new (H7-A5)
    if (this.dummyLn !== undefined && this.dummyLn !== config.settings['scrypt-ln']) this.dummy = null;
    const s = this.settings;
    const old = this.buckets;
    // the counters survive a reload when the rates did not change
    const rates = `${s['rate-login']}/${s['rate-api']}/${s['rate-write']}/${s['rate-reload']}`;
    const same = old && old.rates === rates;
    this.buckets = same ? old : {
      rates,
      loginIp: new Buckets({ rate: s['rate-login'] / 60, burst: s['rate-login'], now: this.now }),
      loginUser: new Buckets({ rate: s['rate-login'] / 60, burst: s['rate-login'], now: this.now }),
      api: new Buckets({ rate: s['rate-api'], burst: s['rate-api'] * 2, now: this.now }),
      write: new Buckets({ rate: s['rate-write'], burst: s['rate-write'] * 2, now: this.now }),
      // a reload of a zone or of a dataset (0.7): per minute, the burst half of that (6 a minute, 3 at once by default); every grant holder of a zone has the button
      reload: new Buckets({ rate: s['rate-reload'] / 60, burst: Math.max(1, Math.ceil(s['rate-reload'] / 2)), now: this.now }),
    };
  }

  // a hash that no password matches, computed once at the cost of the real ones: a login for a name that does not exist (or cannot log in) verifies against it, so
  // the time does not tell which names exist
  async dummyHash() {
    if (!this.dummy) {
      this.dummyLn = this.settings['scrypt-ln'];
      this.dummy = hashPassword('no password is this one', { ln: this.dummyLn });
    }
    const p = this.dummy;
    try { return await p; } catch (e) { if (this.dummy === p) this.dummy = null; throw e; }
  }

  // work that must not delay the response: errors are logged, never thrown
  background(fn) {
    const p = Promise.resolve().then(fn).catch((e) => this.log.warn(`background work failed: ${e.message}`)).finally(() => this.pending.delete(p));
    this.pending.add(p);
  }

  async drain() {
    while (this.pending.size) await Promise.all([...this.pending]);
  }

  dataset(name) {
    return this.dsByName.get(name);
  }

  // the dataset a grant's data_schema belongs to ('' = the SQLite3 file)
  datasetOfSchema(schema) {
    return this.datasets.find((d) => d.schema === schema);
  }
}

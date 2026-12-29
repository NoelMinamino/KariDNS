// The daemon loop: which zone is signed when.  Everything it knows about the outside comes through `deps`, so the unit tests drive it
// with a fake database, a fake pipeline and a fake clock.
//
//   deps: { db, ctx (the pipeline's context: config, run, tools, work, ...), sign(ctx, job), reload(ctx, zone, cwd), log, clock() -> epoch seconds, sleep(ms), rand() }
//
// The work comes from three places: the state table (next_due <= now: the zones that are due), the key requests (polled), and the change log (a
// signer zone that someone else changed is made due after a debounce; our own writes are skipped by their write id).  `workers` zones run at a time.

import { clip } from '../../node/lib/run.js';
import { Debounce, OwnWrites, nextDue, plausibleExpire, expireProblem, backoff, busyDelay, CHANGED_RETRIES } from './scheduler.js';
import { zoneSettings, validate } from './config.js';
import { Served } from './served.js';

export const REQUEST_POLL = 5;            // seconds between two looks at the key requests
export const CATCHUP_EVERY = 3600;        // seconds between two full catch-up scans (a safety net: the change log is the normal way)
export const LOCKED_DELAY = 30;           // seconds before a zone that another instance holds is tried again
export const RELOAD_SAY = 3600;           // seconds between two log lines about the reload of a zone that goes on failing
// last_warning of a zone whose reload has not worked (SQLite3): what the signature has to say, then this and the reason.  A signer that is started again finds these zones by it
export const RELOAD_NOTE = 'the server may still serve an older version of the zone: ';
const withReload = (notice, why) => [notice, why ? RELOAD_NOTE + clip(why, 500) : null].filter(Boolean).join('; ') || null;
export const REQUEST_BATCH = 50;          // key requests read at a time

export class Daemon {
  constructor({ db, ctx, sign, reload, log, clock, sleep, rand = Math.random, tickMs = 1000, changePollMs }) {
    this.db = db;
    this.ctx = ctx;
    this.sign = sign;
    this.reload = reload;
    this.log = log;
    this.clock = clock;
    this.sleep = sleep;
    this.rand = rand;
    this.tickMs = tickMs;
    this.changePollMs = changePollMs;
    this.ownWrites = new OwnWrites();
    ctx.ownWrites = this.ownWrites;
    ctx.clock = clock;
    this.served = ctx.served = new Served();
    ctx.sleep = (ms) => (this.stopping ? Promise.resolve() : this.sleep(ms));          // the retries of a key INSERT do not hold up a stop
    this.debounce = new Debounce(ctx.config.settings.debounce);
    this.inflight = new Map();             // domain id -> promise
    this.notBefore = new Map();            // domain id -> epoch seconds: in memory only
    this.changed = new Map();              // domain id -> consecutive exit status 3
    this.busy = new Map();                 // domain id -> consecutive exit status 4
    this.reloads = new Map();              // domain id -> { zone, serial, generation, notice, tries, at, said }: signed, but the reload failed (PostgreSQL: its request could not be written)
    this.failing = [];                     // { zone, warning }: what the next log line about them says
    this.askSaid = -Infinity;
    this.stopping = false;
    this.cursor = null;
    this.lastRequests = 0;
    this.requests = [];                    // the pending key requests of the last poll
    this.requestsDue = false;
    this.requestsFull = false;
    this.lastCatchUp = 0;
    this.catchUpFails = 0;                 // consecutive failed catch-up scans, and when the next try may run (backoff)
    this.catchUpRetry = 0;
    this.kick = null;
    this.loops = [];
    this.stats = { signed: 0, failed: 0 };
  }

  get workers() { return this.ctx.config.settings.workers; }

  wakeLoop() {
    const k = this.kick;
    this.kick = null;
    if (k) k();
  }

  async start() {
    this.cursor = await this.db.changesStart();
    await this.tryCatchUp();
    try {
      for (const z of await this.db.reloadsWaiting?.(RELOAD_NOTE) ?? []) {
        this.reloads.set(z.domainId, { zone: z.zone, serial: z.serial, generation: z.generation, notice: z.warning.split(RELOAD_NOTE)[0].replace(/; $/, '') || null, tries: 0, at: 0, said: 0 });
      }
    } catch (e) {
      this.log.error(`the zones whose reload had failed cannot be read, they are reloaded after their next signature: ${e.message}`);
    }
    this.loops.push(this.mainLoop(), this.changeLoop());
  }

  // stop dispatching, let the running zones finish
  async stop() {
    this.stopping = true;
    this.wakeLoop();
    this.db.wake?.();
    await Promise.allSettled([...this.inflight.values()]);
    await Promise.allSettled(this.loops);
  }

  // SIGHUP: the new settings for the zones to come; the database, the work directory and the log stay as they are (they need a restart: the logger is made once, cli.js)
  reconfigure(config) {
    const old = this.ctx.config;
    const keep = ['database', 'conninfo-file', 'sqlite-file', 'schema', 'work-dir', 'log'];
    for (const k of keep) {
      if (config.settings[k] !== old.settings[k]) {
        this.log.warn(`the setting '${k}' changed in the configuration: it needs a restart, the old value stays`);
        config.settings[k] = old.settings[k];
      }
    }
    // what is kept must fit the rest: a database kept as sqlite3 needs the new file's karictl-config (it reloads through karictl), and so on
    const bad = validate(config);
    if (bad.length) throw new Error(`with the settings that need a restart kept as they are: ${bad.join('; ')}`);
    this.ctx.config = config;
    this.debounce.debounce = config.settings.debounce;
    this.debounce.max = config.settings.debounce * 6;
    this.lastCatchUp = 0;
    this.wakeLoop();
    this.log.info('configuration read again');
  }

  async catchUp() {
    const ids = await this.db.catchUp();
    if (ids.length) {
      await this.db.markDue(ids, this.clock());
      this.log.info(`${ids.length} zone(s) to look at after the catch-up scan`);
    }
    this.lastCatchUp = this.clock();
  }

  // the scan, but a failure is not the daemon's end: it is logged and tried again after a backoff (1 minute doubling to 1 hour), while everything else
  // (the change log, the key requests, the due zones) goes on
  async tryCatchUp() {
    try {
      await this.catchUp();
      this.catchUpFails = 0;
      this.catchUpRetry = 0;
    } catch (e) {
      this.catchUpFails++;
      const d = backoff(this.catchUpFails);
      this.catchUpRetry = this.clock() + d;
      this.log.error(`the catch-up scan failed (tried again in ${d} s): ${e.message}`);
    }
  }

  // the change loop and tick() (before it starts runs) both read the change log: one read at a time, each from the position the last one left
  ingest() {
    const p = (this.ingesting ?? Promise.resolve()).then(() => this.ingest1());
    this.ingesting = p.catch(() => {});
    return p;
  }

  // -> true when the database says there is more to read (a full batch: SQLite3 hands out 20,000 rows of its change log at a time)
  async ingest1() {
    const { rows, cursor, gap, more } = await this.db.changesSince(this.cursor);
    this.cursor = cursor;
    const now = this.clock();
    for (const r of rows) this.debounce.add(r.domainId, { seq: r.seq, xid: r.xid }, now);
    if (gap) {
      this.log.warn('the change log was pruned beyond our position: scanning all zones');
      this.lastCatchUp = 0;                  // (a scan that fails here is made by the main loop after the backoff)
      this.catchUpRetry = 0;
      await this.tryCatchUp();
    }
    return more === true;
  }

  async flushChanges() {
    const now = this.clock();
    const ids = this.debounce.flush(now, (row) => this.ownWrites.isOwn(row), (id) => this.inflight.has(id));
    if (ids.length === 0) return;
    try {
      const zones = await this.db.signerZones(ids);
      if (zones.length) await this.db.markDue(zones.map((z) => z.id), now);
    } catch (e) {
      // the entries left the debounce: give them back (as changes of somebody else) so that a database error does not lose them until the hourly scan;
      // they are flushed again after the debounce
      for (const id of ids) this.debounce.putBack(id, { first: now, last: now, rows: [], overflow: true });
      throw e;
    }
  }

  // reads the change log whenever the database says something changed (PostgreSQL: NOTIFY; SQLite3: a poll)
  // A full batch is followed by the next read at once, not after the wait (the 100,000 rows of the signer's own write take several batches to skip, and a foreign change
  // behind them would be seen a poll late for each batch).
  async changeLoop() {
    let more = false;
    while (!this.stopping) {
      try {
        if (more) await new Promise(setImmediate);             // (timers and signals between the batches: SQLite never waits, R4-22)
        else await this.db.waitForChange(this.changePollMs);
        if (this.stopping) break;
        more = await this.ingest();
      } catch (e) {
        more = false;
        this.log.error(`reading the change log failed: ${e.message}`);
        await this.sleep(5000);
      }
    }
  }

  async mainLoop() {
    while (!this.stopping) {
      try {
        await this.tick();
      } catch (e) {
        this.log.error(`scheduler: ${e.message}`);
      }
      await Promise.race([this.sleep(this.tickMs), new Promise((resolve) => { this.kick = resolve; })]);
      this.kick = null;
    }
  }

  // one pass: flush the change log, look at the key requests, start as many jobs as there are free workers
  async tick() {
    const now = this.clock();
    if (now - this.lastCatchUp >= CATCHUP_EVERY && now >= this.catchUpRetry) await this.tryCatchUp();
    try {
      await this.flushChanges();
    } catch (e) {
      this.log.error(`the changed zones were not marked due (tried again after the debounce): ${e.message}`);
    }
    if (this.failing.length > 0 && ![...this.reloads.keys()].some((id) => this.inflight.has(id))) {
      const f = this.failing;
      this.failing = [];
      this.log.warn(f.length === 1 ? `${f[0].zone}: ${f[0].warning}; asked again` : `the reload of ${f.length} signed zones still fails (${f.slice(0, 5).map((x) => x.zone).join(', ')}${f.length > 5 ? ', ...' : ''}), asked again; the last: ${f[f.length - 1].warning}`);
    }
    if (this.stopping) return;
    let free = this.workers - this.inflight.size;
    if (free <= 0) return;
    const ready = (id) => !this.inflight.has(id) && (this.notBefore.get(id) ?? 0) <= now;
    // before the first run of this pass, the change log is read up to now, so that a run takes (start1) every row committed before it: a change
    // made just before a key request (the zone was created, then the request filed) is covered by the run, not signed a second time when the
    // poll of the change log brings it in after the run
    let fresh = false;
    const start = async (job) => {
      if (!fresh) {
        fresh = true;
        try {
          await this.ingest();
        } catch (e) {
          this.log.error(`reading the change log failed: ${e.message}`);
        }
      }
      if (!this.stopping) this.start1(job);
    };
    if (now - this.lastRequests >= REQUEST_POLL || this.requestsDue) {
      if (this.ctx.config.settings.database === 'pg') {
        try { await this.served.ask(this.db, this.clock); } catch (e) {
          if (now - this.askSaid >= RELOAD_SAY) {
            this.askSaid = now;
            this.log.error(`the state of the servers cannot be read (a key rollover waits for it): ${e.message}`);
          }
        }
      }
      this.requestsDue = false;
      this.requests = await this.db.pendingRequests(REQUEST_BATCH);
      this.requestsFull = this.requests.length >= REQUEST_BATCH;
      this.lastRequests = now;
    }
    for (const r of this.requests) {
      if (free <= 0) break;
      if (!ready(r.domainId)) continue;
      await start({ domainId: r.domainId, zone: r.zone, request: r });
      this.requests = this.requests.filter((x) => x !== r);
      free--;
    }
    // every request of a full batch is started: the next batch is read at the next pass, not after the poll interval (a bulk of requests would be taken REQUEST_BATCH per REQUEST_POLL)
    if (this.requests.length === 0 && this.requestsFull) this.requestsDue = true;
    if (free <= 0) return;
    // the zones that wait in memory (notBefore: busy, locked, changed, a request just answered) are skipped below, so the list is longer by their number:
    // otherwise as many waiting zones at the head of the due order as the limit would keep every worker idle until they are ready
    let waiting = 0;
    for (const [id, t] of this.notBefore) {
      if (t > now) waiting++;
      else if (!this.inflight.has(id)) this.notBefore.delete(id);
    }
    const due = await this.db.dueZones(now, this.workers * 4 + this.inflight.size + waiting);
    for (const z of due) {
      if (free <= 0) break;
      if (!ready(z.domainId)) continue;
      await start({ domainId: z.domainId, zone: z.zone, request: null });
      free--;
    }
    // the workers that are left ask for the reloads that failed
    if (this.stopping) return;
    for (const [id, r] of this.reloads) {
      if (free <= 0) break;
      if (r.at > now || this.inflight.has(id)) continue;
      this.inflight.set(id, this.reload1(id, r).finally(() => {
        this.inflight.delete(id);
        this.wakeLoop();
      }));
      free--;
    }
  }

  async reload1(id, r) {
    const out = await this.reload(this.ctx, { domainId: id, zone: r.zone, serial: r.serial, generation: r.generation }, this.ctx.work);
    if (out.warning) {
      const now = this.clock();
      r.at = now + backoff(++r.tries);
      if (now - r.said >= RELOAD_SAY) {
        r.said = now;
        this.failing.push({ zone: r.zone, warning: out.warning });
      }
      return;
    }
    this.reloads.delete(id);
    this.log.info(out.again ? `${r.zone}: changed again since it was signed: the next run signs the change and asks for the reload` : `${r.zone}: the server has the signed zone now`);
    if (out.again) return;                               // (last_warning stays until that run)
    try { await this.db.recordNotice(id, r.notice); } catch (e) { this.log.warn(`${r.zone}: last_warning could not be written: ${clip(e.message, 300)}`); }
  }

  start1(job) {
    job.changes = this.debounce.take(job.domainId);       // what the change log said about the zone before this run (Debounce.take)
    const p = this.runJob(job).finally(() => {
      this.inflight.delete(job.domainId);
      // a poll that happened while the job ran listed its request again (it is pending until the job has answered it): not a second job for it
      this.requests = this.requests.filter((r) => r.domainId !== job.domainId);
      this.wakeLoop();
    });
    this.inflight.set(job.domainId, p);
  }

  async runJob(job) {
    let out;
    try {
      out = await this.sign(this.ctx, job);
    } catch (e) {
      out = { status: 'failed', error: `unexpected error: ${e.message}`, request: job.request ? { state: 'failed', message: e.message } : null };
    }
    let recorded = true;
    try {
      await this.handle(job, out);
    } catch (e) {
      recorded = false;
      this.log.error(`${job.zone}: cannot record the result (${out.status}): ${e.message}`);
      this.notBefore.set(job.domainId, this.clock() + 30);          // do not hammer a database that does not answer
    }
    // the changes read before the run: covered when it signed the zone, else they still make it due (the debounce looks at them again)
    if (!(recorded && out.status === 'signed')) this.debounce.putBack(job.domainId, job.changes);
  }

  // one place for every outcome of a run (the callers of the pipeline's exit statuses)
  async handle(job, out) {
    const { db, log } = this;
    const id = job.domainId;
    const now = this.clock();
    switch (out.status) {
      case 'signed': {
        const z = zoneSettings(this.ctx.config, job.zone);
        this.changed.delete(id);
        this.busy.delete(id);
        this.notBefore.delete(id);
        this.stats.signed++;
        this.reloads.delete(id);                          // (the run has asked for the reload itself)
        const why = out.reload?.warning;
        const notice = withReload(out.notice, why);
        if (why) {
          this.reloads.set(id, { zone: job.zone, serial: out.serial, generation: out.generation, notice: out.notice ?? null, tries: 1, at: now + backoff(1), said: now });
          // (before the state says that the zone is not due: a signer that dies in between must find it)
          try { await db.recordNotice(id, notice); } catch { /* tried again below */ }
        }
        // an expiration in the past, too near or absurd is never a reason to sign the zone every second (review W1-L5, 0.7): scheduler.js
        const minExpire = plausibleExpire(out.minExpire, now, z.validity);
        await db.recordSuccess(id, {
          // signedAt: one second after the end of the run (shown, not compared: a change since the signature is told by the generation, signed_generation)
          signedAt: now + 1, serial: out.serial, minExpire, generation: out.generation ?? null,
          nextDue: nextDue({ minExpire, refresh: z.refresh, jitter: z.jitter, validity: z.validity, now, rand: this.rand }),
          durationMs: out.durationMs,
        });
        log.info(`signed ${job.zone}: serial ${out.serial}, ${out.durationMs} ms${job.request ? `, request ${job.request.id} ${out.request?.state}` : ''}`);
        const odd = expireProblem({ raw: out.minExpire, now, refresh: z.refresh, validity: z.validity });
        if (odd) log.warn(`${job.zone}: ${odd}`);
        for (const w of out.warnings ?? []) log.warn(`${job.zone}: ${w}`);
        if (out.reload?.again) log.info(`${job.zone}: changed again since it was signed: the next run signs the change and asks for the reload`);
        if (out.notice && db.noNotice) log.warn(`${job.zone}: the WebAdmin does not show the warning above: ${db.noNotice}`);
        if (out.request) await db.finishRequest(job.request.id, out.request.state, out.request.message, now);
        // (last, and no failure of the run: it is shown only, the log has it)
        try { await db.recordNotice(id, notice); } catch (e) { log.warn(`${job.zone}: last_warning could not be written: ${clip(e.message, 300)}`); }
        break;
      }
      case 'key-added':
        this.stats.signed++;
        await db.finishRequest(job.request.id, out.request.state, out.request.message, now);
        await db.markDue([id], now);                  // the next run signs with the new key
        log.info(`${job.zone}: ${out.request.message}`);
        break;
      case 'changed': {
        const n = (this.changed.get(id) ?? 0) + 1;
        this.changed.set(id, n);
        if (n <= CHANGED_RETRIES) {
          log.info(`${job.zone}: changed while it was signed, signing again`);
          this.notBefore.set(id, now);
          if (!job.request) await db.markDue([id], now);
        } else {
          this.changed.delete(id);
          await this.failed(job, { error: 'the zone kept changing while it was signed', durationMs: out.durationMs });
        }
        break;
      }
      case 'busy': {
        const n = (this.busy.get(id) ?? 0) + 1;
        this.busy.set(id, n);
        this.notBefore.set(id, now + busyDelay(n));
        log.warn(`${job.zone}: the database is busy, trying again in ${busyDelay(n)} s`);
        break;
      }
      case 'locked':
        this.notBefore.set(id, now + LOCKED_DELAY);
        break;
      case 'skipped':
        this.reloads.delete(id);                          // (not a zone of the signer any more)
        log.info(`${job.zone}: skipped (${out.reason})`);
        this.notBefore.set(id, now + 60);
        break;
      default:
        await this.failed(job, out);
    }
  }

  async failed(job, out) {
    const { db, log } = this;
    const now = this.clock();
    this.stats.failed++;
    log.error(`${job.zone}: ${out.error}`);
    if (job.request) {
      await db.finishRequest(job.request.id, 'failed', out.request?.message ?? out.error, now);
      this.notBefore.set(job.domainId, now + 10);
      return;
    }
    // the backoff is the zone's next_due in the state table: no timer of ours, so that an operator can reset it
    await db.recordFailure(job.domainId, { error: out.error, durationMs: out.durationMs, nextDue: (n) => now + backoff(n) });
    this.notBefore.delete(job.domainId);
  }

}

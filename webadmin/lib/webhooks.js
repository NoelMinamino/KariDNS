// The webhooks (0.8; docs/karidns-api.md, "WEBHOOKS"): the worker that turns the audit log into events, queues them for the destinations and delivers them.
//
//   poll()      reads what the audit log has since the cursor, makes the events, writes one delivery per event and destination and moves the cursor: one transaction, so an
//               event is neither lost nor queued twice when the process dies.
//   dispatch()  takes the deliveries that are due (at most 4 at a time, one per destination, the destinations in turn) and sends them.  An attempt is counted when it is taken; when the process dies in
//               it, the lease ends and it is made again: at least once, so a receiver compares the event id (X-KariDNS-Delivery).
//
// The database decides who takes what (store.js webhook*), so two processes on one PostgreSQL database share the work.

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { iso } from './db.js';
import { unwrapSecret } from './crypto.js';
import { Guard } from './ssrf.js';
import * as S from './store.js';

export const EVENT_TYPES = ['zone.created', 'zone.changed', 'zone.deleted', 'zone.changed_outside'];
export const TEST_TYPE = 'webhook.test';
export const OVERFLOW_TYPE = 'webhook.overflow';         // never sent: the row of the history that says how many events a full queue did not take
export const SECRET_KIND = 'webhook';                   // the associated data of the wrapped secret (crypto.js wrapSecret)

const POLL_MS = 2000;
const CONCURRENT = 4;
const LEASE_MS = 60000;                                 // longer than an attempt can take
const PRUNE_MS = 600000;
const RETRY_MAX_S = 3600;
export const HISTORY_MAX = 10000;                       // finished deliveries kept per destination, whatever its retention
const CONNECT_MS = 5000;
const TOTAL_MS = 10000;
const BODY_MAX = 65536;                                 // octets of an answer that are read (and thrown away) before the connection is cut

export const newSecret = () => `whsec_${crypto.randomBytes(32).toString('base64url')}`;

// X-KariDNS-Signature: HMAC-SHA256 with the secret (all of its text) over `id.timestamp.body`
export const signature = (secret, id, timestamp, body) => `v1=${crypto.createHmac('sha256', secret).update(`${id}.${timestamp}.${body}`).digest('hex')}`;

// seconds until the next attempt after attempt n (1, 2, ...): base * 2^(n-1), at most an hour, up to a tenth less so that the retries of many do not come together
export const backoff = (base, n, random) => Math.min(RETRY_MAX_S, base * 2 ** (n - 1)) * (1 - random() / 10);

// The events of what store.js webhookPoll found: one per zone and transaction, except that a zone deleted and made again in one transaction gives both.
export function eventsOf(group) {
  const { first, last } = group;
  if (first === null) return [group.principal_id !== null || group.change_set !== null || group.version ? 'zone.changed' : 'zone.changed_outside'];
  const before = first === 'D';                         // the zone was there before the transaction, and after it
  const after = last === 'I';
  if (before === after) return before ? ['zone.deleted', 'zone.created'] : ['zone.created', 'zone.deleted'];
  return [after ? 'zone.created' : 'zone.deleted'];
}

// -> { id, type, zone, signer, body }: the JSON text that is signed and sent
export function makeEvent(type, group, dataset, id = crypto.randomUUID()) {
  const v = type === 'zone.deleted' ? null : group.version;
  return {
    id, type, zone: group.zone, signer: group.signer,
    body: JSON.stringify({
      api: 1, id, type, time: iso(group.at), dataset, zone: group.zone,
      actor: { principal_id: group.principal_id, principal: group.principal_name, db_role: group.db_role }, change_set: group.change_set, signer: group.signer,
      version: v ? { version: v.version, kind: v.kind, comment: v.comment, serial_before: v.serial_before, serial_after: v.serial_after, generation_before: v.generation_before, generation_after: v.generation_after } : null,
    }),
  };
}

export const testEvent = (webhook, nowMs, id = crypto.randomUUID()) => ({ id, type: TEST_TYPE, zone: null, body: JSON.stringify({ api: 1, id, type: TEST_TYPE, time: iso(nowMs), webhook: { id: webhook.id, name: webhook.name } }) });

const overflowEvent = (webhookId, dropped, nowMs, id = crypto.randomUUID()) => ({ id, type: OVERFLOW_TYPE, body: JSON.stringify({ api: 1, id, type: OVERFLOW_TYPE, time: iso(nowMs), webhook: { id: webhookId }, dropped }) });

// One POST.  -> { status } when there was an answer (whatever it says), or { error }.  A redirect is an answer like any other: it is never followed.  Nothing of the answer
// but its status is kept (a destination must not become a way to read what a server inside says).
export function send({ url, headers, body, guard, connectMs = CONNECT_MS, totalMs = TOTAL_MS }) {
  const why = guard.checkUrl(url);
  if (why) return Promise.resolve({ error: `not sent: ${why}` });
  const u = new URL(url);
  return new Promise((resolve) => {
    let status;
    let connecting;
    let total;
    let req;
    const done = (error) => {
      clearTimeout(connecting);
      clearTimeout(total);
      req.destroy();
      resolve(status === undefined ? { error } : { status });
    };
    req = (u.protocol === 'https:' ? https : http).request(u, {
      method: 'POST', agent: false, lookup: guard.resolver(u),
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'User-Agent': 'KariDNS-Webhook', ...headers },
    });
    connecting = setTimeout(() => done(`no connection within ${connectMs / 1000} s`), connectMs);
    total = setTimeout(() => done(`no answer within ${totalMs / 1000} s`), totalMs);
    req.on('socket', (s) => s.once(u.protocol === 'https:' ? 'secureConnect' : 'connect', () => clearTimeout(connecting)));
    req.on('error', (e) => done(e.message || e.code));        // (an AggregateError of several addresses has no message)
    req.on('response', (res) => {
      status = res.statusCode;
      let n = 0;
      res.on('data', (c) => { n += c.length; if (n > BODY_MAX) done(); });
      res.on('close', () => done());
      res.on('error', () => done());
    });
    req.end(body);
  });
}

export class WebhookWorker {
  // app: the App (its configuration is read again at every use: SIGHUP).  post: send(), or the tests' own; lookup: the resolver of the names (dns.lookup)
  constructor(app, { post = send, lookup } = {}) {
    this.app = app;
    this.post = post;
    this.lookup = lookup;
    this.running = 0;                                   // the attempts that run
    this.busy = new Set();                              // them, with what follows each (the next claim): what stop() waits for
    this.claiming = false;
    this.again = false;
    this.timer = null;
    this.stopped = false;
    this.pruned = -Infinity;
    this.said = null;
    this.unaudited = false;
    this.dropped = new Map();                           // destination -> events its full queue did not take, not recorded yet
  }

  guard() {
    const s = this.app.settings;
    return new Guard({ allow: s['webhook-allow'], http: s['webhook-allow-http'], lookup: this.lookup });
  }

  start() {
    this.current = this.tick().finally(() => {
      if (!this.stopped) this.timer = setTimeout(() => this.start(), POLL_MS);
    });
  }

  // no new attempt is started; those that run end by themselves (10 seconds at the most)
  async stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    await this.current;
    while (this.busy.size) await Promise.all([...this.busy]);
  }

  // A problem is said once, until something else happens: the database may be away for an hour, and this runs every two seconds.
  async tick() {
    const { app } = this;
    try {
      try {
        while (await this.poll()) {
          if (this.stopped) return;
          await this.dispatch();                        // (a long log must not fill the queues while nothing is sent)
        }
      } finally {
        await this.recordDropped();
      }
      if (app.now() - this.pruned >= PRUNE_MS) {
        await app.backend.tx({ write: true }, (tx) => S.webhookPrune(tx, app.now(), HISTORY_MAX));
        this.pruned = app.now();
      }
      await this.dispatch();
      this.said = null;
    } catch (e) {
      if (this.said !== e.message) app.log.warn(`webhooks: ${e.message}`);
      this.said = e.message;
    }
  }

  // -> are there more transactions to read?
  async poll() {
    const { app } = this;
    const news = await S.webhookNews(app.backend);
    if (news.unaudited && !this.unaudited) app.log.warn('webhooks: the zone file has no audit triggers, so no change of a zone is seen: apply db/karidns_audit.sqlite3.sql to it');
    this.unaudited = news.unaudited;
    if (!news.any) return false;
    const dropped = new Map();
    const more = await app.backend.tx({ write: true }, async (tx) => {
      const r = await S.webhookPoll(tx, news);
      const items = [];
      const targets = r.groups.length ? await S.webhookTargets(tx) : [];
      for (const g of r.groups) {
        const ds = app.datasetOfSchema(g.data_schema);
        if (!ds) continue;                              // a schema of the database this service does not serve
        for (const type of eventsOf(g)) {
          let ev;
          for (const t of targets) {
            if (!t.events.includes(type) || (g.signer && !t.include_signer)) continue;
            if (t.pending >= app.settings['webhook-queue']) { dropped.set(t.id, (dropped.get(t.id) ?? 0) + 1); continue; }
            t.pending++;
            ev ??= makeEvent(type, g, ds.name);
            items.push({ webhook_id: t.id, event_id: ev.id, type, zone: ev.zone, body: ev.body, state: 'pending', error: null, at: app.now() });
          }
        }
      }
      await S.webhookEnqueue(tx, items);
      return r.more;
    });
    for (const [id, n] of dropped) this.dropped.set(id, (this.dropped.get(id) ?? 0) + n);
    return more;
  }

  // What the full queues did not take since the last call: one failed row for each destination and one line in the log, with the numbers.  Not a row per event: an import of a
  // million zones would write as many for each destination.  (Kept for the next tick when the database is away.)
  async recordDropped() {
    const { app, dropped } = this;
    if (dropped.size === 0) return;
    const now = app.now();
    await app.backend.tx({ write: true }, (tx) => S.webhookEnqueue(tx, [...dropped].map(([id, n]) => {
      const ev = overflowEvent(id, n, now);
      return { webhook_id: id, event_id: ev.id, type: ev.type, zone: null, body: ev.body, state: 'failed', error: `not sent: the queue of this destination was full (webhook-queue): ${n} event(s)`, at: now };
    })));
    app.log.warn(`webhooks: ${[...dropped.values()].reduce((a, n) => a + n)} event(s) were not sent, the queue of their destination was full (webhook-queue = ${app.settings['webhook-queue']}): ${[...dropped].map(([id, n]) => `${n} to destination ${id}`).join(', ')}`);
    dropped.clear();
  }

  // (one claim at a time: two at once would both count the same free places)
  async dispatch() {
    const { app } = this;
    if (this.claiming) { this.again = true; return; }
    this.claiming = true;
    try {
      do {
        this.again = false;
        const room = CONCURRENT - this.running;
        if (this.stopped || room <= 0) return;
        for (const d of await S.webhookClaim(app.backend, app.now(), app.now() + LEASE_MS, room)) this.launch(d);
      } while (this.again);
    } finally {
      this.claiming = false;
    }
  }

  launch(d) {
    this.running++;
    // (the next delivery of this destination, and whoever waits for the free place, need not wait for the timer.  The event loop has its turn before the place is free: attempts
    // that fail without a connection, as when no secret opens, would hold it until the queues are empty)
    const p = this.deliver(d).finally(async () => { await new Promise(setImmediate); this.running--; }).then(() => this.dispatch())
      .catch((e) => this.app.log.warn(`webhooks: delivery ${d.event_id}: ${e.message}`)).then(() => { this.busy.delete(p); });
    this.busy.add(p);
  }

  async deliver(d) {
    const { app } = this;
    const secret = unwrapSecret(app.key, d.webhook_id, d.secret, SECRET_KIND);
    const ts = String(Math.floor(app.now() / 1000));
    const r = secret === null ? { error: 'not sent: the secret does not open with totp-key-file: make a new one (POST /webhooks/{id}/secret)' } : await this.post({
      url: d.url, body: d.body, guard: this.guard(),
      headers: { 'X-KariDNS-Event': d.type, 'X-KariDNS-Delivery': d.event_id, 'X-KariDNS-Timestamp': ts, 'X-KariDNS-Signature': signature(secret, d.event_id, ts, d.body) },
    });
    const good = r.status >= 200 && r.status < 300;
    const last = d.type === TEST_TYPE || d.attempts >= d.max_attempts;                  // (a test is sent once: its sender looks at the result)
    const error = good ? null : (r.error ?? `the answer was HTTP ${r.status}${r.status >= 300 && r.status < 400 ? ' (a redirect is not followed)' : ''}`).replace(/[\0-\x1f\x7f]+/g, ' ').slice(0, 500);
    const now = app.now();
    await app.backend.tx({ write: true }, (tx) => S.webhookResult(tx, {
      id: d.id, attempts: d.attempts, state: good ? 'delivered' : last ? 'failed' : 'pending', status: r.status ?? null, error, nextMs: now + Math.round(backoff(d.retry_seconds, d.attempts, app.random) * 1000), nowMs: now,
    }));
    if (!good && last) app.log.warn(`webhooks: ${d.type} ${d.event_id} was not delivered to destination ${d.webhook_id} after ${d.attempts} attempt(s): ${error}`);
  }
}

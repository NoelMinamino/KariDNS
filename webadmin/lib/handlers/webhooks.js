// The destinations of the webhooks: /webhooks (0.8; docs/karidns-api.md, "WEBHOOKS").  Global masters only, and in a session only (routes.js sessionOnly): a stolen API
// token must not be able to send the changes of the zones somewhere else, or to make the service connect anywhere.  The secret of a destination is in the answer that made
// it and nowhere else.  What a URL may name is in ssrf.js.

import { badRequest, conflict, notFound } from '../errors.js';
import { shape, query, LIMIT, CURSOR } from '../validate.js';
import * as S from '../store.js';
import { reply } from '../http.js';
import { wrapSecret } from '../crypto.js';
import { Guard } from '../ssrf.js';
import { EVENT_TYPES, SECRET_KIND, newSecret, testEvent } from '../webhooks.js';
import { requireGlobal, idParam, idCursor, page } from './common.js';
import { noChangeSet } from './write.js';

const WEBHOOKS_MAX = 50;

const FIELDS = {
  name: { type: 'string', min: 1, max: 255 },
  url: { type: 'string', min: 1, max: 2048, re: /^[\x21-\x7e]+$/, reText: 'printable ASCII is expected' },
  enabled: { type: 'bool' },
  events: { type: 'array', min: 1, max: EVENT_TYPES.length, items: { type: 'string', values: EVENT_TYPES } },
  include_signer: { type: 'bool' },
  max_attempts: { type: 'int', min: 1, max: 20 },
  retry_seconds: { type: 'int', min: 1, max: 3600 },
  retention_days: { type: 'int', min: 1, max: 90 },
};

function fields(ctx, spec) {
  requireGlobal(ctx);
  const b = shape(ctx.body, spec);
  if (b.url !== undefined) {
    const s = ctx.app.settings;
    const why = new Guard({ allow: s['webhook-allow'], http: s['webhook-allow-http'] }).checkUrl(b.url);
    if (why) throw badRequest(why, '/url');
  }
  if (b.events) b.events = EVENT_TYPES.filter((t) => b.events.includes(t));
  return b;
}

const none = () => notFound('no such webhook');
const secretFor = (ctx, id, secret) => wrapSecret(ctx.app.key, id, secret, SECRET_KIND);

async function read(ctx, id) {
  const w = await ctx.db((tx) => S.getWebhook(tx, id));
  if (!w) throw none();
  return w;
}

// GET /webhooks?limit=&cursor=
export async function list(ctx) {
  requireGlobal(ctx);
  const q = query(ctx.query, { limit: LIMIT, cursor: CURSOR });
  const limit = q.limit ?? 100;
  const p = page(await ctx.db((tx) => S.listWebhooks(tx, { after: idCursor(q.cursor), limit })), limit, (w) => ({ i: w.id }));
  return { webhooks: p.items, next_cursor: p.next_cursor };
}

export async function get(ctx) {
  requireGlobal(ctx);
  return { webhook: await read(ctx, idParam(ctx)) };
}

// POST /webhooks {name, url, ...}: the secret is in this answer only
export async function create(ctx) {
  const b = fields(ctx, { ...FIELDS, name: { ...FIELDS.name, required: true }, url: { ...FIELDS.url, required: true } });
  const secret = newSecret();
  const id = await ctx.db(async (tx) => {
    if ((await S.listWebhooks(tx, { limit: WEBHOOKS_MAX })).length >= WEBHOOKS_MAX) throw conflict(`there are ${WEBHOOKS_MAX} webhooks already, the most there may be`, 'refused');
    return S.createWebhook(tx, { events: EVENT_TYPES, ...b }, (n) => secretFor(ctx, n, secret), ctx.auth.principal.id, ctx.app.now());
  }, { write: true, changeSet: noChangeSet(ctx) });
  return reply(201, { webhook: await read(ctx, id), secret }, { headers: { Location: `/api/v1/webhooks/${id}` } });
}

// PATCH /webhooks/{id}: the fields given
export async function update(ctx) {
  const b = fields(ctx, FIELDS);
  if (Object.keys(b).length === 0) throw badRequest('nothing to change', '/');
  const id = idParam(ctx);
  if (!(await ctx.db((tx) => S.updateWebhook(tx, id, b, ctx.app.now()), { write: true, changeSet: noChangeSet(ctx) }))) throw none();
  return { webhook: await read(ctx, id) };
}

export async function remove(ctx) {
  requireGlobal(ctx);
  if (!(await ctx.db((tx) => S.deleteWebhook(tx, idParam(ctx)), { write: true, changeSet: noChangeSet(ctx) }))) throw none();
  return reply(204, null);
}

// POST /webhooks/{id}/secret: a new secret, used from the next attempt on (also for what waits in the queue)
export async function rotateSecret(ctx) {
  requireGlobal(ctx);
  shape(ctx.body ?? {}, {});
  const id = idParam(ctx);
  const secret = newSecret();
  if (!(await ctx.db((tx) => S.updateWebhook(tx, id, { secret: secretFor(ctx, id, secret) }, ctx.app.now()), { write: true, changeSet: noChangeSet(ctx) }))) throw none();
  return { webhook: await read(ctx, id), secret };
}

// GET /webhooks/{id}/deliveries?state=&limit=&cursor=: the queue and the history, newest first
export async function deliveries(ctx) {
  requireGlobal(ctx);
  const q = query(ctx.query, { limit: LIMIT, cursor: CURSOR, state: { type: 'string', values: ['pending', 'delivered', 'failed'] } });
  const limit = q.limit ?? 100;
  const { id } = await read(ctx, idParam(ctx));
  const rows = await ctx.db((tx) => S.listDeliveries(tx, { webhookId: id, state: q.state, before: idCursor(q.cursor), limit }));
  const p = page(rows, limit, (d) => ({ i: d.id }));
  return { deliveries: p.items, next_cursor: p.next_cursor };
}

// POST /webhooks/{id}/test: an event of type webhook.test in the queue, sent once by the worker like every other (the same checks); its result is in the deliveries
export async function test(ctx) {
  requireGlobal(ctx);
  shape(ctx.body ?? {}, {});
  const w = await read(ctx, idParam(ctx));
  if (!w.enabled) throw conflict('this webhook is disabled: nothing is sent to it', 'disabled');
  if (w.pending >= ctx.app.settings['webhook-queue']) throw conflict('the queue of this webhook is full', 'refused');
  const now = ctx.app.now();
  const ev = testEvent(w, now);
  await ctx.db((tx) => S.webhookEnqueue(tx, [{ webhook_id: w.id, event_id: ev.id, type: ev.type, zone: null, body: ev.body, state: 'pending', error: null, at: now }]), { write: true, changeSet: noChangeSet(ctx) });
  return reply(202, { event_id: ev.id });
}

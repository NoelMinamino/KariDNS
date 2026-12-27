// /fleet/*: several servers from one service without a database (0.8; docs/karidns-api.md, "STATELESS MODE").  Every request carries the sealed list of servers; it is open
// only while the request runs (../fleet.js).  Global masters only and in a session only, like the webhooks: a stolen API token must not command the servers of the list.

import { once } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import { ApiError, badRequest } from '../errors.js';
import { shape } from '../validate.js';
import { reply, startStream } from '../http.js';
import { MAX_SEALED } from '../seal.js';
import { ACTIONS, FIELDS, MAX_SERVERS, NEW, SERVER_ID, badCode, fingerprintOf } from '../fleet.js';
import { canonicalZone } from '../names.js';
import { requireGlobal } from './common.js';

const FORMAT = 'karidns-fleet';
const SEALED = { type: 'string', min: 1, max: MAX_SEALED };
const NEEDED = { ...SEALED, required: true };
const CODE = { type: 'string', required: true, min: 64, max: 256, noControl: false };        // (as karictl prints it: groups of 8 characters, perhaps in lines)
const STREAMS_OF_ONE = 4;

function body(ctx, spec) {
  requireGlobal(ctx);
  return shape(ctx.body, spec);
}

// who did what where, one JSON object in the log of the service (there is no database for it).  Ids and codes only: no address, name, note, key or text of a server.
function audit(ctx, op, more) {
  ctx.app.log.info(`audit: ${JSON.stringify({ op, operator: ctx.auth.principal.name, ip: ctx.ip, request: ctx.id, ...more })}`);
}

// what the browser shows of the list: no part of a profile, but the fingerprint of the server's key and whether root there has approved this host
const view = ({ id, name, endpoint, notes, pk, approved }) => ({ id, name, endpoint, notes, fingerprint: fingerprintOf(pk), approved });
const sealed = (fleet, servers) => ({ sealed: fleet.seal(servers), key_id: fleet.sealer.id, servers: servers.map(view) });

// aborted when the client is gone (or has its answer)
function gone({ res }) {
  const c = new AbortController();
  if (res.closed) c.abort();
  res.once('close', () => c.abort());
  return c.signal;
}

// the list with these changes, sealed; the text it was when nothing has changed
const changedList = (fleet, text, servers, next, current) => (next === servers && current ? { sealed: text, key_id: fleet.sealer.id, servers: servers.map(view) } : sealed(fleet, next));

// POST /fleet/seal {sealed?, remove, update, add} -> the list with these changes.  Without sealed: a new list, with the first server.  add: what POST /fleet/enroll gave
export async function seal(ctx) {
  const { fleet } = ctx.app;
  const b = body(ctx, {
    sealed: SEALED, remove: { type: 'array', max: MAX_SERVERS, items: SERVER_ID }, update: { type: 'array', max: MAX_SERVERS, items: { type: 'object', fields: { ...FIELDS, id: NEW.id } } }, add: SEALED,
  });
  const { sealed: text, ...ops } = b;
  if (!ops.remove?.length && !ops.update?.length && !ops.add) throw badRequest('nothing to change', '/');
  if (!text && !ops.add) throw badRequest('a new list begins with a server (add)', '/');
  const out = text ? await fleet.withList(text, (servers, current) => changedList(fleet, text, servers, fleet.change(servers, ops), current)) : sealed(fleet, fleet.change([], ops));
  audit(ctx, 'fleet.seal', { servers: out.servers.map((s) => s.id), ...(ops.remove ? { remove: ops.remove } : {}), ...(ops.update ? { update: ops.update.map((s) => s.id) } : {}), ...(ops.add ? { add: true } : {}) });
  return out;
}

// POST /fleet/changes {sealed, changed} -> the list with the profiles that have changed.  changed: what an answer of this service had under this name.  An open page does this by
// itself, so it is no use of the session.
export async function changes(ctx) {
  const { fleet } = ctx.app;
  const b = body(ctx, { sealed: NEEDED, changed: NEEDED });
  const out = await fleet.withList(b.sealed, (servers, current) => changedList(fleet, b.sealed, servers, fleet.change(servers, { changed: b.changed }), current));
  audit(ctx, 'fleet.changes', { saved: out.sealed !== b.sealed });
  return out;
}

// GET /fleet/key -> { fingerprint } of the key of this host: root compares it when a server is enrolled
export async function key(ctx) {
  requireGlobal(ctx);
  return { fingerprint: await ctx.app.fleet.fingerprint() };
}

// POST /fleet/enroll {id, name, endpoint, notes, code} -> { sealed: the new entry for POST /fleet/seal {add}, id, approved, fingerprint }.  The code is in no log and in no error.
export async function enroll(ctx) {
  const { fleet } = ctx.app;
  const { code, ...person } = body(ctx, { ...NEW, code: CODE });
  const plain = code.replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z2-7]{64}$/.test(plain)) throw badCode();
  audit(ctx, 'fleet.enroll', { server: person.id });
  let out;
  try {
    out = await fleet.enroll({ ...person, code: plain });
  } catch (e) {
    audit(ctx, 'fleet.enroll.done', { server: person.id, code: e instanceof ApiError ? e.code : 'internal' });
    throw e;
  }
  audit(ctx, 'fleet.enroll.done', { server: person.id, code: out.approved ? 'approved' : 'waiting' });
  return { ...out, id: person.id, fingerprint: await fleet.fingerprint() };
}

// POST /fleet/import {sealed} or the file of an export: checked, and sealed again with the current key when a rotation came between
export async function importList(ctx) {
  const { fleet } = ctx.app;
  const b = body(ctx, { sealed: NEEDED, format: { type: 'string', values: [FORMAT] }, version: { type: 'int', min: 1, max: 1 }, key_id: { type: 'string', max: 16 } });
  const out = await fleet.withList(b.sealed, (servers, current) => (current ? { sealed: b.sealed, key_id: fleet.sealer.id, servers: servers.map(view), resealed: false } : { ...sealed(fleet, servers), resealed: true }));
  audit(ctx, 'fleet.import', { servers: out.servers.map((s) => s.id), resealed: out.resealed });
  return out;
}

// POST /fleet/export {sealed} -> the file *.karidns-fleet: the list is as closed in it as in the browser
export async function exportList(ctx) {
  const { fleet } = ctx.app;
  const b = body(ctx, { sealed: NEEDED });
  const { ids, text } = await fleet.withList(b.sealed, (servers) => ({ ids: servers.map((s) => s.id), text: fleet.seal(servers) }));
  audit(ctx, 'fleet.export', { servers: ids });
  return reply(200, null, {
    text: `${JSON.stringify({ format: FORMAT, version: 1, key_id: fleet.sealer.id, sealed: text })}\n`, type: 'application/json; charset=utf-8',
    headers: { 'Content-Disposition': 'attachment; filename="servers.karidns-fleet"' },
  });
}

// POST /fleet/status {sealed}
export async function status(ctx) {
  const b = body(ctx, { sealed: NEEDED });
  return ctx.app.fleet.withList(b.sealed, (servers) => ctx.app.fleet.status(servers, { signal: gone(ctx) }));
}

// POST /fleet/exec {sealed, servers: [ids], action, zone, view}
export async function exec(ctx) {
  const { fleet } = ctx.app;
  const b = body(ctx, {
    sealed: NEEDED, servers: { type: 'array', required: true, min: 1, max: MAX_SERVERS, items: SERVER_ID }, action: { type: 'string', required: true, values: ACTIONS },
    zone: { type: 'string', min: 1, max: 255 }, view: { type: 'string', min: 1, max: 64, re: /^[A-Za-z0-9_-]+$/ },
  });
  if (new Set(b.servers).size !== b.servers.length) throw badRequest('a server is named twice', '/servers');
  if (b.action === 'retransfer' && !b.zone) throw badRequest('retransfer needs a zone', '/zone');
  if (b.action === 'reconfig' && b.zone) throw badRequest('reconfig takes no zone', '/zone');
  if (b.view && !b.zone) throw badRequest('a view goes with a zone', '/view');
  let zone;
  try { zone = b.zone && canonicalZone(b.zone); } catch (e) { throw badRequest(e.message, '/zone'); }
  const what = { action: b.action, servers: b.servers, ...(zone ? { zone } : {}), ...(b.view ? { view: b.view } : {}) };
  let out;
  try {
    // (the client may go away meanwhile: what was started is finished, what was not never starts, and the results are in the log)
    out = await fleet.withList(b.sealed, (servers) => {
      audit(ctx, 'fleet.exec', what);
      return fleet.exec(servers, b.servers, b.action, zone ? { zone, view: b.view } : {}, { signal: gone(ctx) });
    });
  } catch (e) {
    audit(ctx, 'fleet.exec.refused', { ...what, code: e instanceof ApiError ? e.code : 'internal' });
    throw e;
  }
  audit(ctx, 'fleet.exec.done', { action: b.action, results: Object.fromEntries(out.results.map((r) => [r.id, r.code])) });
  return { action: b.action, ok: out.results.every((r) => r.ok), ...out };
}

// POST /fleet/stream {sealed, interval}: server-sent events (HTML living standard, section 9.2) while the page is open.  A POST, because the sealed list belongs in a body
// and the CSRF token in a header: the browser reads it with fetch(), not with EventSource.  `status`: what POST /fleet/status gives; `problem`: this round failed, the next
// comes; `end`: the stream is over (the session ended, or the service stops).
export async function stream(ctx) {
  const { app, res } = ctx;
  const { fleet } = app;
  const b = body(ctx, { sealed: NEEDED, interval: { type: 'int', min: 5, max: 60 } });
  const who = ctx.auth.principal.id;
  if (fleet.streams.size >= fleet.maxStreams || [...fleet.streams].filter((s) => s.who === who).length >= STREAMS_OF_ONE) throw new ApiError(503, 'busy', 'too many live views are open', { headers: { 'Retry-After': '30' } });
  await fleet.withList(b.sealed, () => {});                          // (a list that does not open is an answer of its own, not a stream)
  const stop = new AbortController();
  const me = { who, abort: () => stop.abort() };
  fleet.streams.add(me);
  res.on('close', me.abort);
  if (res.closed) me.abort();                                        // (gone already: the event does not come again)
  const { signal } = stop;
  // a client that takes nothing for exportStallMs is cut off: its answers must not pile up here
  const put = async (event, data) => {
    if (res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)) return;
    await once(res, 'drain', { signal: AbortSignal.any([signal, AbortSignal.timeout(app.exportStallMs)]) });
  };
  try {
    startStream(ctx, { 'Content-Type': 'text/event-stream; charset=utf-8', 'X-Accel-Buffering': 'no' });
    while (!signal.aborted) {
      // (a stream is no use of the session: it ends with the idle time like a page that is left open)
      if (ctx.auth.alive && !ctx.auth.alive()) { await put('end', { code: 'unauthenticated' }); return null; }
      try {
        await put('status', await fleet.withList(b.sealed, (servers) => fleet.status(servers, { signal })));
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        await put('problem', { code: e.code, detail: e.detail });
      }
      await sleep((b.interval ?? 15) * fleet.secondMs, undefined, { signal });
    }
  } catch (e) {
    if (e.name !== 'AbortError' && e.name !== 'TimeoutError') throw e;
  } finally {
    fleet.streams.delete(me);
    res.off('close', me.abort);
  }
  if (!res.destroyed && !res.writableNeedDrain) res.write('event: end\ndata: {"code":"stopped"}\n\n');
  else res.destroy();
  return null;
}

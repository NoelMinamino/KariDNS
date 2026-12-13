// adminlib.js: the logic of the administration and audit screens that needs no DOM (planning 3 S11, S12): a record policy from its form and the hint "no wider than mine",
// the lookup of a user or group by name, the filters of the audit log and its rows.  Everything here is a hint for the person: the service decides (5.4) - above all the
// rule against escalation (a domain master grants only on its own zone with a policy no wider than its own: 403 `escalation`).

import { ApiProblem } from './api.js';

// ---------------------------------------------------------------------------------------------------------------------------------- policies
// "a, aaaa  mx" -> ['A', 'AAAA', 'MX'] (upper case, once each, in the order typed)
export const parseTypes = (text) => [...new Set(String(text ?? '').split(/[\s,]+/).filter(Boolean).map((s) => s.toUpperCase()))];

const INT = /^\d{1,10}$/;
const TTL_MAX = 2147483647;

// the form of a policy (strings and booleans) -> { body } for POST / PATCH /rr-policies, or { error: field } for the first field that cannot be sent.  An empty max_rr is
// "no limit" (null); an empty TTL bound is "no limit" as well: 0 and 2147483647, sent explicitly, because a PATCH that leaves a bound out keeps the old one (the form
// would say "saved" and the policy stay narrower than the form shows; changedFields leaves out only what was not changed), and a POST takes the same values by default.
export function policyBody(v) {
  const name = String(v.name ?? '').trim();
  if (name === '') return { error: 'name' };
  const types = parseTypes(v.types);
  if (types.length === 0) return { error: 'types' };
  const body = { name, allowed_types: types, allow_wildcard: v.wildcard === true, allow_delegation: v.delegation === true, allow_dname: v.dname === true, apex_editable: v.apex === true };
  for (const [k, none] of [['ttl_min', 0], ['ttl_max', TTL_MAX]]) {
    const s = String(v[k] ?? '').trim();
    if (s === '') { body[k] = none; continue; }
    if (!INT.test(s) || Number(s) > TTL_MAX) return { error: k };
    body[k] = Number(s);
  }
  if (body.ttl_min > body.ttl_max) return { error: 'ttl_min' };
  const m = String(v.max_rr ?? '').trim();
  if (m === '') body.max_rr = null;
  else if (!INT.test(m) || Number(m) > 1000000000) return { error: 'max_rr' };
  else body.max_rr = Number(m);
  return { body };
}

// The fields of `body` that are not as `loaded` has them: what a form sends (R4-16: a field nobody touched would write back what it held when the page was opened, over
// the change of somebody else).  None: nothing is sent.
export const changedFields = (body, loaded) => Object.fromEntries(Object.entries(body).filter(([k, v]) => JSON.stringify(v ?? null) !== JSON.stringify(loaded[k] ?? null)));

// is policy `sub` no wider than `sup`?  The rule of perm.js policySubset (types a subset, each flag not more, ttl_min not lower, ttl_max not higher, max_rr not higher,
// null = no limit).  Used only to offer a domain master the policies it may grant; the service decides.
export function policyWithin(sub, sup) {
  if (!sup) return true;
  return sub.allowed_types.every((t) => sup.allowed_types.includes(t))
    && (!sub.allow_wildcard || sup.allow_wildcard)
    && (!sub.allow_delegation || sup.allow_delegation)
    && (!sub.allow_dname || sup.allow_dname)
    && (!sub.apex_editable || sup.apex_editable)
    && sub.ttl_min >= sup.ttl_min && sub.ttl_max <= sup.ttl_max
    && (sup.max_rr === null || sup.max_rr === undefined || (sub.max_rr !== null && sub.max_rr !== undefined && sub.max_rr <= sup.max_rr));
}

// ---------------------------------------------------------------------------------------------------------------------------------- principals
// the user or group with exactly this name (names are unique whatever the case), or null.  GET /principals lists, for anybody but a global master, only the principals it may see (itself, its groups, and for a domain master the members of its groups and the holders of grants on its zones); its prefix is at most 64 characters.
// The list is by id and the prefix is the first characters of the name, so "ops" is found among the names that begin with it: a name that many older principals begin with
// ("ops-000" to "ops-099") is on a later page.  The pages are followed, up to LOOKUP_PAGES of 100 (F-84).
export const LOOKUP_PAGES = 50;
export async function lookupPrincipal(api, name, kind) {
  const n = String(name ?? '').trim();
  if (n === '') return null;
  const lc = n.toLowerCase();
  let cursor;
  for (let page = 0; page < LOOKUP_PAGES; page++) {
    const r = await api.get('/principals', { query: { prefix: n.slice(0, 64), kind, limit: 100, cursor } });
    const found = r.principals.find((p) => String(p.name).toLowerCase() === lc);
    if (found) return found;
    if (!r.next_cursor) return null;
    cursor = r.next_cursor;
  }
  return null;
}

// Every page of a list of the service (it gives at most 500 items a page and `next_cursor` while there are more), for the lists that have no pager of their own: the
// grants of a zone or of a principal, the policies, the tokens, the templates of a select (H7-4: `limit=100` without the cursor hid, and so made undeletable, the 101st grant).
// At most LIST_PAGES pages: -> { items, more }; `more`: the cap was reached while the service had more (the screen says so).  `alive()` (optional): false once the
// screen that asked has gone, and the paging stops before the next request (a request of a screen that is no more would renew the session and open the sign-in dialog
// for nobody).  An answer that is not a page, or that repeats the cursor it was asked for, is `bad-response`: a service that does that would be listed over and over.
export const LIST_PAGES = 10;
export async function listAll(api, path, key, query = {}, { alive } = {}) {
  const items = [];
  let cursor;
  for (let page = 0; page < LIST_PAGES; page++) {
    if (alive && !alive()) return { items, more: false };
    const r = await api.get(path, { query: { ...query, limit: 500, cursor } });
    if (!Array.isArray(r?.[key]) || (r.next_cursor && r.next_cursor === cursor)) throw new ApiProblem({ status: 200, code: 'bad-response' });
    items.push(...r[key]);
    if (!r.next_cursor) return { items, more: false };
    cursor = r.next_cursor;
  }
  return { items, more: true };
}

// the name of a principal for a list: the name, and the display name when there is one
export const principalLabel = (p) => (p.display_name ? `${p.name} (${p.display_name})` : String(p.name));

// ---------------------------------------------------------------------------------------------------------------------------------- audit
export const TABLE_NAME = /^[a-z_]+$/;
export const CHANGE_SET = /^[A-Za-z0-9._:-]+$/;

// a time typed as ISO 8601 -> the text to send, or null when it is not a time (the service reads Date.parse as well)
export const whenText = (s) => { const t = String(s ?? '').trim(); return t !== '' && Number.isFinite(Date.parse(t)) && t.length <= 40 ? t : null; };

// the route's query -> { query } for GET /audit (principal is the id, found by the caller), or { error: the name of the first field that cannot be sent }
export function auditQuery(q, principalId) {
  const out = { limit: 100 };
  const zone = String(q.zone ?? '').trim();
  if (zone !== '') {
    // (a zone may be typed as a U-label, with the dots of UTS #46: the service turns the filter into the A-label form, routes.js idn query ['zone'], F-88)
    if (!/^(?:[A-Za-z0-9_.*-]|[^\x00-\x7f\s\p{Cc}])+$/u.test(zone) || zone.length > 255) return { error: 'zone' };
    out.zone = zone;
  }
  if (principalId !== undefined && principalId !== null) out.principal = principalId;
  const cs = String(q.change_set ?? '').trim();
  if (cs !== '') {
    if (!CHANGE_SET.test(cs) || cs.length > 64) return { error: 'change_set' };
    out.change_set = cs;
  }
  const table = String(q.table ?? '').trim();
  if (table !== '') {
    if (!TABLE_NAME.test(table) || table.length > 64) return { error: 'table' };
    out.table = table;
  }
  for (const k of ['since', 'until']) {
    const s = String(q[k] ?? '').trim();
    if (s === '') continue;
    if (whenText(s) === null) return { error: k };
    out[k] = s;
  }
  if (q.cursor) out.cursor = q.cursor;
  return { query: out };
}

// The dataset an audit row belongs to, for a link to the versions of its zone: the only dataset when there is one, else the one whose schema (GET /datasets `schema`, the
// name of the PostgreSQL schema; the row's `schema` is the same) equals the row's; null when it cannot be told.  (The dataset's NAME is not the schema's: comparing
// them found no dataset, or the wrong one when a name equals another dataset's schema.)
export function datasetOfRow(datasets, schema) {
  if (datasets.length === 1) return datasets[0].name;
  const matches = datasets.filter((d) => (d.schema ?? '') === (schema ?? ''));
  return matches.length === 1 ? matches[0].name : null;
}

export const JSON_SHOWN = 20000;

// a JSON value as the lines of its pretty-printed text (shown as text, never parsed again: the log's `before` / `after` are hostile); a value longer than JSON_SHOWN
// characters is cut, and `cut` says so
export function jsonLines(value) {
  let text;
  try { text = JSON.stringify(value, null, 2); } catch { text = undefined; }
  if (text === undefined) return { lines: [], cut: false };
  const cut = text.length > JSON_SHOWN;
  return { lines: (cut ? text.slice(0, JSON_SHOWN) : text).split('\n'), cut };
}

// Every SQL statement of the API, as functions of a `tx` (db.js).  The text is the same for PostgreSQL and SQLite3 except where a `tx.dialect`
// branch says otherwise (arrays of record types, row level security, the lookup functions of sessions and tokens).  Rows come out normalised: booleans are
// booleans, timestamps are ISO text, ids are numbers.  Nothing here decides who may do what: the handlers do that with perm.js (and on PostgreSQL row
// level security checks the same rows again).

import { toIso, toMs } from './db.js';

const bool = (v) => v === true || v === 1;

// a record that is served: `disabled` is false or 0 -- NULL is not served (the loader and the signer read `disabled = false` / `disabled = 0`), so `IS NOT TRUE` would count and show what no server answers
const enabled = (tx, col) => `${col} = ${tx.dialect === 'pg' ? 'false' : '0'}`;

// a statement under construction: add() binds a value and returns its placeholder
class Q {
  constructor() { this.params = []; }

  add(v) { this.params.push(v); return `$${this.params.length}`; }

  // "col IN list" where the list is one parameter (tx.list: an array on PostgreSQL, JSON text on SQLite3)
  list(tx, col, arr, type) { return tx.list(col, this.params.push(tx.listParam(arr)), type); }

  // "col = value" of each [key, value] of a patch.  The keys are column names written into the text, so the data layer itself takes only the columns of its
  // list (review W3-L1, 0.7: the handlers pass bodies checked by shape(), but a later caller must not be able to put SQL there); another key is a programming error.
  sets(entries, columns) {
    return entries.map(([k, v]) => {
      if (!columns.includes(k)) throw new Error(`store: ${JSON.stringify(String(k)).slice(0, 40)} is not a column that can be changed`);
      return `${k} = ${this.add(v)}`;
    });
  }
}

// "name = x OR name = x." : PowerDNS stores a zone name without the final dot, but a database may hold it with
const zoneNames = (zone) => [zone, `${zone}.`];

// "the column contains the text, whatever the case": LIKE with its own characters escaped (the callers only pass names, but the escape is cheap and complete)
const containsText = (q, col, text) => `lower(${col}) LIKE ${q.add(`%${text.toLowerCase().replace(/[\\%_]/g, '\\$&')}%`)} ESCAPE '\\'`;

const principal = (r) => ({ id: r.id, kind: r.kind, name: r.name, display_name: r.display_name, email: r.email, disabled: bool(r.disabled), created_at: toIso(r.created_at), created_by: r.created_by });
const PCOLS = 'p.id, p.kind, p.name, p.display_name, p.email, p.disabled, p.created_at, p.created_by';

// ---------------------------------------------------------------------------------------------------------------------------------- principals
export async function principalByName(tx, name) {
  const r = await tx.get(`SELECT ${PCOLS} FROM ${tx.A}principals p WHERE lower(p.name) = lower($1)`, [name]);
  return r && principal(r);
}

export async function getPrincipal(tx, id) {
  const r = await tx.get(`SELECT ${PCOLS} FROM ${tx.A}principals p WHERE p.id = $1`, [id]);
  return r && principal(r);
}

// "a grant g on one of these zones" ({ schema, zone } pairs; on SQLite3 the grants have no schema)
const onZones = (q, tx, zones) => (tx.dialect === 'sqlite'
  ? q.list(tx, 'g.zone_name', [...new Set(zones.map((z) => z.zone))])
  : `(${zones.map((z) => `(g.zone_name = ${q.add(z.zone)} AND g.data_schema = ${q.add(z.schema)})`).join(' OR ')})`);

// scope: undefined = all; else { ids, groups, zones }: the principals with these ids, the members of these groups (directly or through groups), and the holders of a
// grant on one of these zones ({ schema, zone }); see perm.js principalsScope.  id: only this one (to ask whether it is in the scope).
export async function listPrincipals(tx, { kind, prefix, scope, id, after = 0, limit }) {
  const q = new Q();
  const w = [`p.id > ${q.add(after)}`];
  if (id !== undefined) w.push(`p.id = ${q.add(id)}`);
  if (scope) {
    const any = [q.list(tx, 'p.id', scope.ids, 'bigint')];
    if (scope.groups?.length) any.push(`p.id IN (SELECT c.member_id FROM ${tx.A}principal_closure c WHERE ${q.list(tx, 'c.group_id', scope.groups, 'bigint')})`);
    if (scope.zones?.length) any.push(`EXISTS (SELECT 1 FROM ${tx.A}grants g WHERE g.principal_id = p.id AND ${onZones(q, tx, scope.zones)})`);
    w.push(`(${any.join(' OR ')})`);
  }
  if (kind) w.push(`p.kind = ${q.add(kind)}`);
  if (prefix) w.push(`substr(lower(p.name), 1, ${prefix.length}) = ${q.add(prefix.toLowerCase())}`);
  return (await tx.all(`SELECT ${PCOLS} FROM ${tx.A}principals p WHERE ${w.join(' AND ')} ORDER BY p.id LIMIT ${q.add(limit + 1)}`, q.params)).map(principal);
}

export async function createPrincipal(tx, { kind, name, display_name = null, email = null, disabled = false, createdBy = null }) {
  return (await tx.get(`INSERT INTO ${tx.A}principals (kind, name, display_name, email, disabled, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
    [kind, name, display_name, email, disabled, createdBy])).id;
}

const PRINCIPAL_SET = ['name', 'display_name', 'email', 'disabled'];

// patch: { name, display_name, email, disabled } (only the keys present change)
export async function updatePrincipal(tx, id, patch) {
  const q = new Q();
  const set = q.sets(Object.entries(patch), PRINCIPAL_SET);
  if (set.length === 0) return 0;
  return (await tx.run(`UPDATE ${tx.A}principals SET ${set.join(', ')} WHERE id = ${q.add(id)}`, q.params)).changes;
}

export async function deletePrincipal(tx, id) {
  return (await tx.run(`DELETE FROM ${tx.A}principals WHERE id = $1`, [id])).changes;
}

// the groups a principal is in, directly or through groups (nearest first) and, of those, the tenants (the groups that are in no group)
export async function groupsOf(tx, id) {
  const rows = await tx.all(`SELECT gp.id, gp.name, c.depth, NOT EXISTS (SELECT 1 FROM ${tx.A}memberships m WHERE m.member_id = gp.id) AS tenant
                               FROM ${tx.A}principal_closure c JOIN ${tx.A}principals gp ON gp.id = c.group_id
                              WHERE c.member_id = $1 AND c.group_id <> $1 ORDER BY c.depth, gp.name`, [id]);
  return rows.map((r) => ({ id: r.id, name: r.name, depth: r.depth, tenant: bool(r.tenant) }));
}

// the members of a group by name, `limit` of them plus one after the name `after` (undefined: the first page)
export async function membersOf(tx, groupId, { after, limit }) {
  const q = new Q();
  const w = [`m.group_id = ${q.add(groupId)}`];
  if (after !== undefined) w.push(`p.name > ${q.add(after)}`);
  return (await tx.all(`SELECT ${PCOLS} FROM ${tx.A}memberships m JOIN ${tx.A}principals p ON p.id = m.member_id WHERE ${w.join(' AND ')} ORDER BY p.name LIMIT ${q.add(limit + 1)}`, q.params)).map(principal);
}

export const addMember = (tx, groupId, memberId) => tx.run(`INSERT INTO ${tx.A}memberships (member_id, group_id) VALUES ($1, $2)`, [memberId, groupId]);
export async function removeMember(tx, groupId, memberId) {
  return (await tx.run(`DELETE FROM ${tx.A}memberships WHERE member_id = $1 AND group_id = $2`, [memberId, groupId])).changes;
}

// ---------------------------------------------------------------------------------------------------------------------------------- credentials
export async function getCredentials(tx, id) {
  const r = await tx.get(`SELECT password_hash, totp_secret, totp_enabled, oidc_issuer, oidc_subject, failed_logins, locked_until, password_changed_at FROM ${tx.A}credentials WHERE principal_id = $1`, [id]);
  return r && {
    password_hash: r.password_hash, totp_secret: r.totp_secret, totp_enabled: bool(r.totp_enabled), oidc_issuer: r.oidc_issuer ?? null, oidc_subject: r.oidc_subject ?? null,
    failed_logins: r.failed_logins, locked_until: toMs(r.locked_until), password_changed_at: toIso(r.password_changed_at),
  };
}

// UPDATE first: an INSERT ... ON CONFLICT would need the right to insert (a global master's) even when the row is there
export async function setPassword(tx, id, hash, nowMs) {
  const r = await tx.run(`UPDATE ${tx.A}credentials SET password_hash = $2, password_changed_at = $3, failed_logins = 0, locked_until = NULL WHERE principal_id = $1`, [id, hash, tx.ts(nowMs)]);
  if (r.changes === 0) await tx.run(`INSERT INTO ${tx.A}credentials (principal_id, password_hash, password_changed_at) VALUES ($1, $2, $3)`, [id, hash, tx.ts(nowMs)]);
}

// an administrator ends the lock of an account (and the count of failures that led to it) without a new password
export const clearLock = (tx, id) => tx.run(`UPDATE ${tx.A}credentials SET failed_logins = 0, locked_until = NULL WHERE principal_id = $1`, [id]);

export const setTotp = (tx, id, wrapped, enabled) => tx.run(`UPDATE ${tx.A}credentials SET totp_secret = $2, totp_enabled = $3 WHERE principal_id = $1`, [id, wrapped, enabled]);

// --rotate-totp-key: every stored secret, and the swap of one (only when it is still the text that was read: -> { changes })
export const totpSecrets = (tx) => tx.all(`SELECT principal_id, totp_secret FROM ${tx.A}credentials WHERE totp_secret IS NOT NULL ORDER BY principal_id`);
export const replaceTotp = (tx, id, before, after) => tx.run(`UPDATE ${tx.A}credentials SET totp_secret = $3 WHERE principal_id = $1 AND totp_secret = $2`, [id, before, after]);

// (the lock of the account that 0.6.1 and before wrote; 0.6.2 locks per network in memory, ratelimit.js Lockouts.  A lock left in the database is still honoured until it
// ends, and unlock / a new password clear it.  The tests use this to make such a lock.)
export const recordLoginFailure = (tx, id, failed, lockedUntilMs) => tx.run(`UPDATE ${tx.A}credentials SET failed_logins = $2, locked_until = $3 WHERE principal_id = $1`,
  [id, failed, lockedUntilMs === null ? null : tx.ts(lockedUntilMs)]);

// a login that worked: the counters are reset (and the TOTP secret is written again when the step it used was remembered in it).  The new secret replaces
// `oldTotp`, the value the code was checked against, or nothing (compare-and-swap: of two requests that used the same code only one may succeed, RFC 6238
// section 5.2; gemini audit F-37).  -> false when the stored secret is no longer `oldTotp`.
export async function recordLoginSuccess(tx, id, wrappedTotp, oldTotp) {
  if (wrappedTotp !== undefined) {
    const r = await tx.run(`UPDATE ${tx.A}credentials SET failed_logins = 0, locked_until = NULL, totp_secret = $2 WHERE principal_id = $1 AND totp_secret = $3`, [id, wrappedTotp, oldTotp]);
    return r.changes === 1;
  }
  await tx.run(`UPDATE ${tx.A}credentials SET failed_logins = 0, locked_until = NULL WHERE principal_id = $1 AND (failed_logins <> 0 OR locked_until IS NOT NULL)`, [id]);
  return true;
}

// R4-6 (review of 2026-12-11): the credential state of a principal (its password, its link, whether it is disabled, its sessions and tokens) is changed or relied on
// in a transaction that holds this lock first.  A login, a password change and the minting of a token read the state again after taking it, so what they commit was
// authenticated against the state that is current at the commit; a reset, a disable or a promotion that runs at the same time waits, or is waited for, and its
// statements then see the session or token the other made.  On PostgreSQL READ COMMITTED gives every statement a new snapshot, so the statements after the lock see
// what the other transaction committed; it is an advisory lock of the transaction (pg_advisory_xact_lock is executable by every role), taken in the order of the keys
// so that two transactions that take several cannot wait for each other.  SQLite3 runs one write transaction at a time (BEGIN IMMEDIATE): nothing to take.
export const CREDENTIAL_LOCK = 0x4b617269;           // the first key of the lock ('Kari'); the second is the id of the principal (modulo 2^31)
// (one statement for all of them, in the order of the keys: no round trip per principal.  Each lock is an entry of the lock table until the commit, so a group of
// very many members can exceed max_locks_per_transaction: docs/karidns-webadmin.md)
export async function lockCredentials(tx, ids) {
  if (tx.dialect !== 'pg') return;
  const keys = [...new Set(ids.map((id) => id % 2147483648))].sort((a, b) => a - b);
  if (keys.length) await tx.all('SELECT pg_advisory_xact_lock($1::integer, k) FROM unnest($2::integer[]) AS u(k) ORDER BY k', [CREDENTIAL_LOCK, keys]);
}

// R4-10: the ids of the closure of `under` (itself and its members, directly or through groups): promoting() takes the locks of their credential state before it
// changes anything
export async function closureOf(tx, under) {
  return (await tx.all(`SELECT c.member_id AS id FROM ${tx.A}principal_closure c WHERE c.group_id = $1`, [under])).map((r) => Number(r.id));
}

// R4-10: of the principals in the closure of `under` (itself and its members, directly or through groups), the ids of those that are global masters now (a
// global_master grant of their own or of a group they are in that is not disabled, as effectiveGrants counts it).  The caller is a global master, who sees every grant.
export async function globalsUnder(tx, under) {
  const rows = await tx.all(`SELECT DISTINCT c.member_id AS id FROM ${tx.A}principal_closure c
                               JOIN ${tx.A}principal_closure up ON up.member_id = c.member_id
                               JOIN ${tx.A}principals gp ON gp.id = up.group_id AND NOT gp.disabled
                              WHERE c.group_id = $1 AND EXISTS (SELECT 1 FROM ${tx.A}grants g WHERE g.principal_id = up.group_id AND g.role = 'global_master')`, [under]);
  return new Set(rows.map((r) => Number(r.id)));
}

// R4-2: does this principal, or a group it is in (directly or through groups), hold a global_master grant, enabled or not?  (A member added to such a group is, or
// becomes when the group is enabled, a global master.)
export async function holdsGlobal(tx, id) {
  return Boolean(await tx.get(`SELECT 1 AS yes FROM ${tx.A}principal_closure up JOIN ${tx.A}grants g ON g.principal_id = up.group_id AND g.role = 'global_master'
                                WHERE up.member_id = $1 LIMIT 1`, [id]));
}

// ---------------------------------------------------------------------------------------------------------------------------------- sessions, tokens
// (created_at is the time of the sign-in, which a replacement keeps; last_seen is now: lastSeenMs, else createdMs)
export const createSession = (tx, s) => tx.run(`INSERT INTO ${tx.A}sessions (id_hash, principal_id, csrf_hash, created_at, last_seen, expires_at, totp_ok, mfa_ok, client) VALUES ($1, $2, $3, $4, $9, $5, $6, $7, $8)`,
  [s.idHash, s.principalId, s.csrfHash, tx.ts(s.createdMs), tx.ts(s.expiresMs), s.totpOk, s.mfaOk, s.client, tx.ts(s.lastSeenMs ?? s.createdMs)]);

// -> { principal_id, csrf_hash, created, last_seen, expires, totp_ok, mfa_ok } of an unexpired session of a principal that is not disabled, else undefined.
// PostgreSQL: through the function that finds it before a principal is known (the policy shows a principal its own sessions only)
export async function lookupSession(tx, idHash, nowMs) {
  const r = tx.dialect === 'pg'
    ? await tx.get(`SELECT principal_id, csrf_hash, created_at, last_seen, expires_at, totp_ok, mfa_ok FROM ${tx.A}session_lookup($1)`, [idHash])
    : await tx.get(`SELECT s.principal_id, s.csrf_hash, s.created_at, s.last_seen, s.expires_at, s.totp_ok, s.mfa_ok FROM ${tx.A}sessions s
                      JOIN ${tx.A}principals p ON p.id = s.principal_id AND NOT p.disabled WHERE s.id_hash = $1 AND s.expires_at > $2`, [idHash, tx.ts(nowMs)]);
  return r && { principal_id: r.principal_id, csrf_hash: Buffer.from(r.csrf_hash), created: toMs(r.created_at), last_seen: toMs(r.last_seen), expires: toMs(r.expires_at), totp_ok: bool(r.totp_ok), mfa_ok: bool(r.mfa_ok) };
}

// the idle time a user chose for its sessions (0.7, preferences): seconds, or null (the service's session-idle).  The upsert needs no read first: the policies
// of PostgreSQL let a principal insert and update its own row only.
export async function getIdleTimeout(tx, principalId) {
  const r = await tx.get(`SELECT idle_timeout FROM ${tx.A}preferences WHERE principal_id = $1`, [principalId]);
  return r?.idle_timeout ?? null;
}
export const setIdleTimeout = (tx, principalId, seconds) => tx.run(`INSERT INTO ${tx.A}preferences (principal_id, idle_timeout) VALUES ($1, $2)
  ON CONFLICT (principal_id) DO UPDATE SET idle_timeout = excluded.idle_timeout`, [principalId, seconds]);

// TOTP was switched off in this session: it did no second step that still counts (require-totp is judged at every request from mfa_ok, session.js)
export const clearSessionMfa = (tx, idHash) => tx.run(`UPDATE ${tx.A}sessions SET mfa_ok = $2 WHERE id_hash = $1`, [idHash, false]);
export const touchSession = (tx, idHash, nowMs) => tx.run(`UPDATE ${tx.A}sessions SET last_seen = $2 WHERE id_hash = $1`, [idHash, tx.ts(nowMs)]);
export const deleteSession = (tx, idHash) => tx.run(`DELETE FROM ${tx.A}sessions WHERE id_hash = $1`, [idHash]);
// (the optional condition is a statement of its own: PostgreSQL cannot tell the type of a parameter that is only compared with NULL)
export const deleteSessionsOf = (tx, principalId, exceptHash = null) => (exceptHash === null
  ? tx.run(`DELETE FROM ${tx.A}sessions WHERE principal_id = $1`, [principalId])
  : tx.run(`DELETE FROM ${tx.A}sessions WHERE principal_id = $1 AND id_hash <> $2`, [principalId, exceptHash]));
export const deleteExpiredSessions = (tx, nowMs, principalId = null) => (principalId === null
  ? tx.run(`DELETE FROM ${tx.A}sessions WHERE expires_at < $1`, [tx.ts(nowMs)])
  : tx.run(`DELETE FROM ${tx.A}sessions WHERE expires_at < $1 AND principal_id = $2`, [tx.ts(nowMs), principalId]));

export async function createToken(tx, t) {
  return (await tx.get(`INSERT INTO ${tx.A}api_tokens (principal_id, name, secret_hash, read_only, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
    [t.principalId, t.name, t.secretHash, t.readOnly, tx.ts(t.createdMs), tx.ts(t.expiresMs)])).id;
}

export async function lookupToken(tx, id, secretHash, nowMs) {
  const r = tx.dialect === 'pg'
    ? await tx.get(`SELECT principal_id, read_only, expires_at FROM ${tx.A}api_token_lookup($1, $2)`, [id, secretHash])
    : await tx.get(`SELECT t.principal_id, t.read_only, t.expires_at FROM ${tx.A}api_tokens t JOIN ${tx.A}principals p ON p.id = t.principal_id AND NOT p.disabled
                     WHERE t.id = $1 AND t.secret_hash = $2 AND t.revoked_at IS NULL AND t.expires_at > $3`, [id, secretHash, tx.ts(nowMs)]);
  return r && { principal_id: r.principal_id, read_only: bool(r.read_only), expires: toMs(r.expires_at) };
}

// last_used_at is written at most once a day per token (every write is an audit row)
export const touchToken = (tx, id, nowMs) => tx.run(`UPDATE ${tx.A}api_tokens SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)`, [id, tx.ts(nowMs), tx.ts(nowMs - 86400000)]);

const token = (r) => ({ id: r.id, principal_id: r.principal_id, principal: r.principal_name, name: r.name, read_only: bool(r.read_only), created_at: toIso(r.created_at), expires_at: toIso(r.expires_at), last_used_at: toIso(r.last_used_at), revoked_at: toIso(r.revoked_at) });

export async function listTokens(tx, { principalId = null, after = 0, limit }) {
  const q = new Q();
  const w = [`t.id > ${q.add(after)}`];
  if (principalId !== null) w.push(`t.principal_id = ${q.add(principalId)}`);
  return (await tx.all(`SELECT t.id, t.principal_id, p.name AS principal_name, t.name, t.read_only, t.created_at, t.expires_at, t.last_used_at, t.revoked_at
                          FROM ${tx.A}api_tokens t JOIN ${tx.A}principals p ON p.id = t.principal_id WHERE ${w.join(' AND ')} ORDER BY t.id LIMIT ${q.add(limit + 1)}`, q.params)).map(token);
}

export async function getToken(tx, id) {
  const r = await tx.get(`SELECT t.id, t.principal_id, p.name AS principal_name, t.name, t.read_only, t.created_at, t.expires_at, t.last_used_at, t.revoked_at
                            FROM ${tx.A}api_tokens t JOIN ${tx.A}principals p ON p.id = t.principal_id WHERE t.id = $1`, [id]);
  return r && token(r);
}

export const revokeToken = (tx, id, nowMs) => tx.run(`UPDATE ${tx.A}api_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, [id, tx.ts(nowMs)]);
export const revokeTokensOf = (tx, principalId, nowMs) => tx.run(`UPDATE ${tx.A}api_tokens SET revoked_at = $2 WHERE principal_id = $1 AND revoked_at IS NULL`, [principalId, tx.ts(nowMs)]);

// the tokens of groups that still work (0.7: POST /tokens refuses a group; tokens made before stay, --check names them).  The policy of api_tokens shows the API role only
// its own principal's rows, so on PostgreSQL a SECURITY DEFINER function lists them (ids and names only).  -> [{ id, name, principal }]
export async function groupTokens(tx, nowMs) {
  return tx.dialect === 'pg'
    ? tx.all(`SELECT id, name, principal FROM ${tx.A}group_tokens() ORDER BY id`)
    : tx.all(`SELECT t.id, t.name, p.name AS principal FROM ${tx.A}api_tokens t JOIN ${tx.A}principals p ON p.id = t.principal_id
               WHERE p.kind = 'group' AND t.revoked_at IS NULL AND t.expires_at > $1 ORDER BY t.id`, [tx.ts(nowMs)]);
}

// ---------------------------------------------------------------------------------------------------------------------------------- policies and grants
const policy = (r, types) => ({
  id: r.id, name: r.name, allowed_types: types, allow_wildcard: bool(r.allow_wildcard), allow_delegation: bool(r.allow_delegation), allow_dname: bool(r.allow_dname),
  apex_editable: bool(r.apex_editable), ttl_min: r.ttl_min, ttl_max: r.ttl_max, max_rr: r.max_rr,
});
const PFLAGS = 'allow_wildcard, allow_delegation, allow_dname, apex_editable, ttl_min, ttl_max, max_rr';
const POLICY_SET = ['name', ...PFLAGS.split(', ')];            // (allowed_types: setPolicyTypes)

// ids: undefined = all; else the rows with these ids.  after / limit page by id.
export async function listPolicies(tx, { ids, after = 0, limit = 100000 } = {}) {
  const q = new Q();
  const w = [`id > ${q.add(after)}`];
  if (ids) w.push(q.list(tx, 'id', ids, 'bigint'));
  const rows = await tx.all(`SELECT id, name, ${PFLAGS}${tx.dialect === 'pg' ? ', allowed_types' : ''} FROM ${tx.A}rr_policies WHERE ${w.join(' AND ')} ORDER BY id LIMIT ${q.add(limit)}`, q.params);
  if (tx.dialect === 'pg') return rows.map((r) => policy(r, r.allowed_types));
  const types = new Map();
  if (rows.length) {
    for (const t of await tx.all(`SELECT policy_id, type FROM ${tx.A}rr_policy_types WHERE ${tx.list('policy_id', 1)} ORDER BY type`, [tx.listParam(rows.map((r) => r.id))])) {
      if (!types.has(t.policy_id)) types.set(t.policy_id, []);
      types.get(t.policy_id).push(t.type);
    }
  }
  return rows.map((r) => policy(r, types.get(r.id) ?? []));
}

// the ids of the policies used by the grants on these zones ({ schema, zone } pairs)
export async function policyIdsOnZones(tx, zones) {
  const q = new Q();
  return (await tx.all(`SELECT DISTINCT g.rr_policy_id AS id FROM ${tx.A}grants g WHERE ${onZones(q, tx, zones)}`, q.params)).map((r) => r.id);
}

export async function getPolicy(tx, id) {
  return (await listPolicies(tx, { ids: [id], after: -1 }))[0];
}

async function setPolicyTypes(tx, id, types) {
  if (tx.dialect === 'pg') {
    await tx.run(`UPDATE ${tx.A}rr_policies SET allowed_types = $2::text[] WHERE id = $1`, [id, types]);
    return;
  }
  await tx.run(`DELETE FROM ${tx.A}rr_policy_types WHERE policy_id = $1`, [id]);
  for (const t of types) await tx.run(`INSERT INTO ${tx.A}rr_policy_types (policy_id, type) VALUES ($1, $2)`, [id, t]);
}

// p: { name, allowed_types, allow_wildcard, allow_delegation, allow_dname, apex_editable, ttl_min, ttl_max, max_rr }
export async function createPolicy(tx, p, createdBy) {
  const id = (await tx.get(`INSERT INTO ${tx.A}rr_policies (name, ${tx.dialect === 'pg' ? 'allowed_types, ' : ''}${PFLAGS}, created_by) VALUES ($1, ${tx.dialect === 'pg' ? '$2::text[], ' : ''}$3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
    [p.name, tx.dialect === 'pg' ? p.allowed_types : null, p.allow_wildcard, p.allow_delegation, p.allow_dname, p.apex_editable, p.ttl_min, p.ttl_max, p.max_rr, createdBy])).id;
  if (tx.dialect !== 'pg') await setPolicyTypes(tx, id, p.allowed_types);
  return id;
}

export async function updatePolicy(tx, id, patch) {
  const q = new Q();
  const set = q.sets(Object.entries(patch).filter(([k]) => k !== 'allowed_types'), POLICY_SET);
  let changes = 0;
  if (set.length) changes = (await tx.run(`UPDATE ${tx.A}rr_policies SET ${set.join(', ')} WHERE id = ${q.add(id)}`, q.params)).changes;
  if (patch.allowed_types) {
    await setPolicyTypes(tx, id, patch.allowed_types);
    changes = 1;
  }
  return changes;
}

export async function deletePolicy(tx, id) {
  return (await tx.run(`DELETE FROM ${tx.A}rr_policies WHERE id = $1`, [id])).changes;
}

// The grants a principal holds, directly or through the groups it is in (disabled groups count for nothing, as in rr_ok), each with its policy attached:
// the input of every check in perm.js.  data_schema is '' on SQLite3 and for a global master it is null on PostgreSQL.
export async function effectiveGrants(tx, principalId) {
  const rows = await tx.all(`SELECT g.id, g.role, g.data_schema, g.zone_name, g.name_suffix, g.rr_policy_id, g.principal_id AS via, gp.name AS via_name
                               FROM ${tx.A}principal_closure c
                               JOIN ${tx.A}principals gp ON gp.id = c.group_id AND NOT gp.disabled
                               JOIN ${tx.A}grants g ON g.principal_id = c.group_id
                              WHERE c.member_id = $1 ORDER BY g.id`, [principalId]);
  const policies = new Map((await listPolicies(tx, { ids: [...new Set(rows.map((r) => r.rr_policy_id))] })).map((p) => [p.id, p]));
  return rows.map((r) => ({
    id: r.id, role: r.role, data_schema: tx.dialect === 'sqlite' ? '' : r.data_schema, zone_name: r.zone_name, name_suffix: r.name_suffix,
    via: r.via, via_name: r.via_name, policy: policies.get(r.rr_policy_id),
  }));
}

const grant = (r) => ({
  id: r.id, principal_id: r.principal_id, principal: r.principal_name, role: r.role, data_schema: r.data_schema, zone_name: r.zone_name, name_suffix: r.name_suffix,
  rr_policy_id: r.rr_policy_id, rr_policy: r.policy_name, granted_by: r.granted_by, granted_at: toIso(r.granted_at),
});
const GSEL = `g.id, g.principal_id, p.name AS principal_name, g.role, g.data_schema, g.zone_name, g.name_suffix, g.rr_policy_id, rp.name AS policy_name, g.granted_by, g.granted_at`;
const GFROM = (tx) => `${tx.A}grants g JOIN ${tx.A}principals p ON p.id = g.principal_id JOIN ${tx.A}rr_policies rp ON rp.id = g.rr_policy_id`;

// principalId, zone: filters (optional).  visible: { principals, zones } = only the grants of these principals or on these zones (a principal that is not a global
// master sees its own grants and those on the zones it is domain master of)
export async function listGrants(tx, { principalId, zone, visible, after = 0, limit }) {
  const q = new Q();
  const w = [`g.id > ${q.add(after)}`];
  if (principalId !== undefined) w.push(`g.principal_id = ${q.add(principalId)}`);
  if (zone) w.push(`g.zone_name = ${q.add(zone)}`);
  if (visible) w.push(`(${q.list(tx, 'g.principal_id', visible.principals, 'bigint')} OR ${q.list(tx, 'g.zone_name', visible.zones)})`);
  return (await tx.all(`SELECT ${GSEL} FROM ${GFROM(tx)} WHERE ${w.join(' AND ')} ORDER BY g.id LIMIT ${q.add(limit)}`, q.params)).map(grant);
}

export async function getGrant(tx, id) {
  const r = await tx.get(`SELECT ${GSEL} FROM ${GFROM(tx)} WHERE g.id = $1`, [id]);
  return r && grant(r);
}

export async function createGrant(tx, g) {
  return (await tx.get(`INSERT INTO ${tx.A}grants (principal_id, role, data_schema, zone_name, name_suffix, rr_policy_id, granted_by) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
    [g.principalId, g.role, tx.dialect === 'sqlite' ? null : g.schema, g.zone, g.suffix, g.policyId, g.grantedBy])).id;
}

export async function deleteGrant(tx, id) {
  return (await tx.run(`DELETE FROM ${tx.A}grants WHERE id = $1`, [id])).changes;
}

// ---------------------------------------------------------------------------------------------------------------------------------- zones
// a column of the SOA's content: "mname rname serial refresh ..." -> the serial
export function soaSerial(content) {
  const m = /^\s*\S+\s+\S+\s+(\d{1,10})(?:\s|$)/.exec(content ?? '');
  return m ? Number(m[1]) : null;
}

// the SOA of the zone as the loader and the signer read it (dns_db_pgsql.c PG_SW_RULE, signer/lib/db_*.js catchUp()): an enabled row at the apex.  A disabled row, or an SOA of another name, is not served and has
// no serial of the zone (review of 2026-12-11 R1-9: the first row by id was taken, so the serial and waiting_for_signer followed a row nobody answers with)
const SOA = (tx, Z) => `(SELECT r.content FROM ${Z}records r WHERE r.domain_id = d.id AND r.type = 'SOA' AND lower(r.name) = lower(d.name) AND ${enabled(tx, 'r.disabled')} ORDER BY r.id LIMIT 1)`;
const META = (Z, kind) => `EXISTS (SELECT 1 FROM ${Z}domainmetadata m WHERE m.domain_id = d.id AND upper(m.kind) = '${kind}' AND m.content = '1')`;
const noDot = (n) => (n.endsWith('.') ? n.slice(0, -1) : n);

const zoneRow = (r) => ({
  id: r.id, name: noDot(r.name).toLowerCase(), kind: r.type, catalog: r.catalog ?? null, serial: soaSerial(r.soa),
  presigned: bool(r.presigned), signer: bool(r.signer),
});

// names: the zones to list (a principal that is not a global master sees the zones it has a grant on), or null for all
export async function listZones(tx, schema, { names, prefix, contains, kind, signed, after, limit }) {
  const Z = tx.z(schema);
  const q = new Q();
  const w = ['1 = 1'];
  if (names) w.push(q.list(tx, 'd.name', names.flatMap(zoneNames)));
  if (after !== undefined) w.push(`d.name > ${q.add(after)}`);
  if (prefix) w.push(`substr(lower(d.name), 1, ${prefix.length}) = ${q.add(prefix.toLowerCase())}`);
  if (contains) w.push(containsText(q, 'd.name', contains));          // (a scan of the zones the principal sees)
  if (kind) w.push(`d.type = ${q.add(kind)}`);
  if (signed === true) w.push(`(${META(Z, 'PRESIGNED')} OR ${META(Z, 'X-KARIDNS-SIGNER')})`);
  if (signed === false) w.push(`NOT (${META(Z, 'PRESIGNED')} OR ${META(Z, 'X-KARIDNS-SIGNER')})`);
  const rows = await tx.all(`SELECT d.id, d.name, d.type, d.catalog, ${SOA(tx, Z)} AS soa, ${META(Z, 'PRESIGNED')} AS presigned, ${META(Z, 'X-KARIDNS-SIGNER')} AS signer
                               FROM ${Z}domains d WHERE ${w.join(' AND ')} ORDER BY d.name LIMIT ${q.add(limit + 1)}`, q.params);
  return rows.map((r) => ({ ...zoneRow(r), raw: r.name }));
}

export async function zoneId(tx, schema, zone) {
  return (await tx.get(`SELECT d.id FROM ${tx.z(schema)}domains d WHERE d.name IN ($1, $2)`, zoneNames(zone)))?.id;
}

// one zone with what the info document shows; undefined when there is no such zone (or, on PostgreSQL, the principal may not see it)
export async function getZone(tx, schema, zone) {
  const Z = tx.z(schema);
  const r = await tx.get(`SELECT d.id, d.name, d.type, d.master, d.catalog, d.account, d.notified_serial, ${SOA(tx, Z)} AS soa, ${META(Z, 'PRESIGNED')} AS presigned, ${META(Z, 'X-KARIDNS-SIGNER')} AS signer
                            FROM ${Z}domains d WHERE d.name IN ($1, $2)`, zoneNames(zone));
  if (!r) return undefined;
  const z = { ...zoneRow(r), master: r.master ?? null, account: r.account ?? null, notified_serial: r.notified_serial ?? null };
  const gen = await tx.get(`SELECT generation, changed_at FROM ${Z}karidns_zone_state WHERE domain_id = $1`, [z.id]);
  z.generation = gen ? gen.generation : 0;
  const rawAt = gen && gen.changed_at ? Number(gen.changed_at) : 0;
  z.changed_at = rawAt ? new Date(rawAt >= 1e12 ? Math.trunc(rawAt / 1000) : rawAt * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z') : null;
  z.views = (await tx.all(`SELECT view_name FROM ${Z}karidns_domain_views WHERE domain_id = $1 ORDER BY view_name`, [z.id])).map((v) => v.view_name);
  const nsec3 = await tx.get(`SELECT content FROM ${Z}domainmetadata WHERE domain_id = $1 AND upper(kind) = 'NSEC3PARAM' ORDER BY id LIMIT 1`, [z.id]);
  z.nsec3param = nsec3 ? nsec3.content : null;
  // (*: a database of 0.7 has no last_warning)
  const ss = await tx.get(`SELECT * FROM ${Z}karidns_signer_state WHERE domain_id = $1`, [z.id]);
  z.signer_state = ss ? { signed_at: toIso(ss.signed_at), signed_serial: ss.signed_serial, min_expire: toIso(ss.min_expire), next_due: toIso(ss.next_due), attempts: ss.attempts, last_error: ss.last_error ?? null, last_warning: ss.last_warning ?? null, last_duration_ms: ss.last_duration_ms } : null;
  if (tx.dialect === 'pg') {
    const rr = await tx.get(`SELECT max(generation) AS g, max(requested_at) AS at FROM ${Z}karidns_reload_requests WHERE zone IS NULL OR lower(zone) IN ($1, $2)`, zoneNames(noDot(r.name).toLowerCase()));
    z.last_reload_request = rr && rr.g !== null ? { generation: rr.g, at: toIso(rr.at) } : null;
  } else {
    z.last_reload_request = null;
  }
  return z;
}

// How RRsets are read: by domain_id, the RRsets in (name, type) order after the cursor, `limit` of them plus one to know whether there is more.
// visibility: null = every row of the zone; else { zone, suffixes: [...] } = the names under these suffixes and the apex SOA / NS (a subdomain master).
// from: the first owner to list (names >= from, the order of the cursor: an index range, cheap); contains: the owner has this text in it (a scan of the zone, G3)
// -> { rows, more, cut }: the records of the RRsets in order, at most PAGE_RECORDS (R4-21: the number of RRsets bounds nothing, one RRset can hold a million records) and
// PAGE_TEXT characters of their contents: the page ends before an RRset that does not fit.  An RRset larger than that is alone on its page with its first records, as many
// as fit (one at least), and `cut` = { count, ttl }, the number and the lowest TTL of all its records.
export const PAGE_RECORDS = 10000;
export async function listRRsets(tx, schema, domainId, { zone, name, type, visibility, after, limit, from, contains }) {
  const Z = tx.z(schema);
  const q = new Q();
  const id = q.add(domainId);
  const w = [`k.domain_id = ${id}`, "k.type IS NOT NULL AND k.type <> ''", 'k.name IS NOT NULL'];
  const sfx = (col, s) => `(${col} = ${q.add(s)} OR substr(${col}, length(${col}) - ${s.length}) = ${q.add(`.${s}`)})`;
  w.push(sfx('k.name', zone));
  if (name) w.push(`k.name = ${q.add(name)}`);
  if (from) w.push(`k.name >= ${q.add(from)}`);
  if (contains) w.push(containsText(q, 'k.name', contains));
  if (type) w.push(`upper(k.type) = ${q.add(type)}`);
  if (visibility) {
    const alts = visibility.suffixes.map((s) => sfx('k.name', s));
    alts.push(`(k.name = ${q.add(zone)} AND upper(k.type) IN ('SOA', 'NS'))`);
    w.push(`(${alts.join(' OR ')})`);
  }
  if (after) {
    // `k.name >= after` is redundant, and it is what lets PostgreSQL start at the cursor: with only the OR the planner reads the index of names from the first name of the
    // table and filters, so a page deep in a zone of 100,000 records cost more than a hundred times the first (measured, 0.6.1)
    const an = q.add(after.name);
    w.push(`k.name >= ${an}`, `(k.name > ${an} OR (k.name = ${an} AND upper(k.type) > ${q.add(after.type)}))`);
  }
  // Two statements, not one with the keys as a subquery of a join: PostgreSQL without statistics (a table just filled, before the analyze of autovacuum) planned that join
  // as a nested loop that scanned the whole zone for each of the 501 keys, and row level security tested every row of every scan: 500,000 tests, 2.9 seconds, for a
  // zone of 1000 records (measured, M5).  Here the keys come first, then the records of those names (one pass over the zone at the worst) under the same conditions, so
  // that only the types after the last key are read in vain (they are left out in JavaScript).  The reads of a PostgreSQL transaction share one snapshot (db.js), so the
  // statements see the same zone.
  const params = [...q.params];
  const n = q.add(limit + 1);
  // SQLite: the names of the page first, in the order of the index, so that the scan stops after them; upper(type) is in no index, and grouping by it sorted the whole
  // zone for each page, with the service standing still meanwhile (R4-9: 0.27 s for 1,000,000 records)
  const names = tx.dialect === 'sqlite' ? ` AND k.name IN (SELECT DISTINCT k.name FROM records k WHERE ${w.join(' AND ')} ORDER BY k.name LIMIT ${n})` : '';
  const keys = await tx.all(`SELECT k.name, upper(k.type) AS type FROM ${Z}records k WHERE ${w.join(' AND ')}${names} GROUP BY k.name, upper(k.type) ORDER BY k.name, upper(k.type) LIMIT ${n}`, q.params);
  if (keys.length === 0) return { rows: [], more: false, cut: null };
  const keyOf = (r) => `${r.name}\n${r.type}`;
  const wanted = new Set(keys.slice(0, limit).map(keyOf));
  q.params = params;
  w.push(q.list(tx, 'k.name', [...new Set(keys.slice(0, limit).map((r) => r.name))]));
  // (size: the characters of the contents up to this row.  The database leaves out the rows after the first one that is over PAGE_TEXT, so that they are never in the memory of
  // the service)
  const found = await tx.all(`SELECT * FROM (SELECT p.*, sum(coalesce(length(p.content), 0)) OVER (ORDER BY p.name, p.type, p.id ROWS UNBOUNDED PRECEDING) AS size
                                FROM (SELECT k.id, k.name, upper(k.type) AS type, k.ttl, k.content, k.prio, k.disabled FROM ${Z}records k WHERE ${w.join(' AND ')}
                                       ORDER BY k.name, upper(k.type), k.id LIMIT ${q.add(PAGE_RECORDS + 1)}) p) s
                               WHERE s.size - coalesce(length(s.content), 0) <= ${PAGE_TEXT} ORDER BY s.name, s.type, s.id`, q.params);
  let rows = found.filter((r) => wanted.has(keyOf(r)));
  let more = keys.length > limit;
  let cut = null;
  const last = rows[rows.length - 1];
  if (rows.length > PAGE_RECORDS || Number(last.size) > PAGE_TEXT) {
    if (rows.length > 1) rows.pop();                           // (its RRset may go on after the rows that were read)
    const whole = rows.filter((r) => keyOf(r) !== keyOf(last));
    if (whole.length > 0) {
      rows = whole;
      more = true;
    } else {
      const c = await tx.get(`SELECT count(*) AS n, min(k.ttl) AS ttl FROM ${Z}records k WHERE k.domain_id = $1 AND k.name = $2 AND upper(k.type) = $3`, [domainId, last.name, last.type]);
      if (Number(c.n) > rows.length) cut = { count: Number(c.n), ttl: c.ttl };
      more = keys.length > 1;
    }
  }
  return { rows: rows.map((r) => ({ id: r.id, name: r.name.toLowerCase(), type: r.type, ttl: r.ttl, content: r.content, prio: r.prio, disabled: bool(r.disabled) })), more, cut };
}

// ---------------------------------------------------------------------------------------------------------------------------------- audit, servers
const auditRow = (r, source) => ({
  id: r.id, at: toIso(r.at), source, db_role: r.db_role, principal_id: r.principal_id, principal: r.principal_name, change_set: r.change_set, data_schema: r.data_schema,
  table: r.table_name, op: r.op, zone: r.zone_name, row_id: r.row_id,
  before: typeof r.before === 'string' ? JSON.parse(r.before) : (r.before ?? null), after: typeof r.after === 'string' ? JSON.parse(r.after) : (r.after ?? null),
});
// A before / after of more than AUDIT_ROW_TEXT characters is not read but stands as {"cut": <its length>} (R4-21: a page holds up to 500 rows, and a record up to 64 KiB)
export const AUDIT_ROW_TEXT = 16384;
const auditSide = (tx, col) => (tx.dialect === 'pg'
  ? `CASE WHEN length(${col}::text) > ${AUDIT_ROW_TEXT} THEN jsonb_build_object('cut', length(${col}::text)) ELSE ${col} END AS ${col}`
  : `CASE WHEN length(${col}) > ${AUDIT_ROW_TEXT} THEN json_object('cut', length(${col})) ELSE ${col} END AS ${col}`);
const ACOLS = (tx) => `id, at, db_role, principal_id, principal_name, change_set, data_schema, table_name, op, zone_name, row_id, ${auditSide(tx, 'before')}, ${auditSide(tx, 'after')}`;

// The audit rows, newest first.  PostgreSQL: the one table karidns_auth.audit_log (row level security shows each principal its own).  SQLite3: the log of the
// zone file (source 'zone') and the log of the auth file (source 'auth'), merged; the order is (at, source, id) and the cursor { at, rank, id } continues it.
// f: { zone, zones (the rows of these zones only), principalId, changeSet, table, since, until } (ms for since / until); after: the cursor or undefined.
export async function listAudit(tx, f, after, limit) {
  const sources = tx.dialect === 'pg' ? [['pg', `${tx.A}audit_log`, 0]] : [['zone', 'karidns_audit_log', 0], ['auth', `${tx.A}karidns_auth_audit`, 1]];
  let out = [];
  for (const [source, table, rank] of sources) {
    const q = new Q();
    const w = ['1 = 1'];
    if (f.zone) w.push(`zone_name = ${q.add(f.zone)}`);
    if (f.zones) w.push(q.list(tx, 'zone_name', f.zones));
    if (f.principalId !== undefined) w.push(`principal_id = ${q.add(f.principalId)}`);
    if (f.changeSet) w.push(`change_set = ${q.add(f.changeSet)}`);
    if (f.table) w.push(`table_name = ${q.add(f.table)}`);
    if (f.since !== undefined) w.push(`at >= ${q.add(tx.ts(f.since))}`);
    if (f.until !== undefined) w.push(`at <= ${q.add(tx.ts(f.until))}`);
    if (after && tx.dialect === 'pg') {
      // (the id alone: a parameter that no part of the statement refers to has no type, and PostgreSQL refuses the statement with 42P18, so every page after the first was a 500)
      w.push(`id < ${q.add(after.id)}`);
    } else if (after) {
      const at = q.add(tx.ts(toMs(after.at)));
      if (rank < after.rank) w.push(`at < ${at}`);                    // the rows of this second that come first are before the cursor
      else if (rank > after.rank) w.push(`at <= ${at}`);              // ... those that come later are after it
      else w.push(`(at < ${at} OR (at = ${at} AND id < ${q.add(after.id)}))`);
    }
    const rows = await tx.all(`SELECT ${ACOLS(tx)} FROM ${table} WHERE ${w.join(' AND ')} ORDER BY ${tx.dialect === 'pg' ? 'id' : 'at'} DESC, id DESC LIMIT ${q.add(limit + 1)}`, q.params);
    out = out.concat(rows.map((r) => ({ ...auditRow(r, source === 'pg' ? 'audit' : source), rank })));
  }
  if (tx.dialect !== 'pg') out.sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : a.rank - b.rank || b.id - a.id));
  return out;
}

// The pruning of the audit log (option audit-retention): the rows older than `days` days, the oldest AUDIT_PRUNE_BATCH of each log at a call.  -> the most rows deleted
// from one log (a call that returns AUDIT_PRUNE_BATCH may have left more: the caller calls again).  PostgreSQL: the SECURITY DEFINER function (no role may delete
// from audit_log); SQLite3: the log of the zone file, if it has one, and the log of the auth file.
export const AUDIT_PRUNE_BATCH = 10000;
export async function pruneAudit(tx, days, nowMs) {
  if (tx.dialect === 'pg') return Number((await tx.get('SELECT karidns_auth.prune_audit($1::integer) AS n', [days])).n);
  const cut = tx.ts(nowMs - days * 86400000);
  let most = 0;
  for (const table of ['karidns_audit_log', `${tx.A}karidns_auth_audit`]) {
    if (table === 'karidns_audit_log' && !(await tx.get("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'karidns_audit_log'"))) continue;
    const n = (await tx.run(`DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE at < $1 ORDER BY id LIMIT ${AUDIT_PRUNE_BATCH})`, [cut])).changes;
    most = Math.max(most, n);
  }
  return most;
}

export async function serverStatus(tx, schema) {
  if (tx.dialect !== 'pg') return [];
  const rows = await tx.all(`SELECT server_id, generation, applied_at, ok, failed_zones FROM ${tx.z(schema)}karidns_server_status ORDER BY server_id`);
  return rows.map((r) => ({ server_id: r.server_id, generation: r.generation, applied_at: toIso(r.applied_at), ok: bool(r.ok), failed_zones: r.failed_zones }));
}

// the tables of the list that are not there (the startup check); 'auth.x' is a table of the auth schema / file, the others belong to the dataset
export async function missingTables(tx, schema, tables) {
  const missing = [];
  for (const t of tables) {
    const isAuth = t.startsWith('auth.');
    const name = isAuth ? t.slice(5) : t;
    const found = tx.dialect === 'pg'
      ? await tx.get('SELECT to_regclass($1) IS NOT NULL AS ok', [`${isAuth ? 'karidns_auth' : `"${schema}"`}.${name}`])
      : await tx.get(`SELECT count(*) AS ok FROM ${isAuth ? 'auth.' : ''}sqlite_master WHERE type = 'table' AND name = $1`, [name]);
    if (!found.ok) missing.push(t);
  }
  return missing;
}

// Does the sessions table have mfa_ok?  (a version 3 schema made before 0.7 lacks it: R3 js-server#4, the startup check says how to add it)
export async function hasSessionMfa(tx) {
  const r = tx.dialect === 'pg'
    ? await tx.get("SELECT count(*) AS n FROM information_schema.columns WHERE table_schema = 'karidns_auth' AND table_name = 'sessions' AND column_name = 'mfa_ok'")
    : await tx.get("SELECT count(*) AS n FROM pragma_table_info('sessions', 'auth') WHERE name = 'mfa_ok'");
  return Number(r.n) === 1;
}

// What db/karidns_api_role.pgsql.sql gives the API role on karidns_auth (the privileges the service uses) and where row level security must bind it.  A schema made
// newer by applying db/karidns_ext.pgsql.sql again, without the role script after it, has a table the role may not use: every request would then fail.
export const AUTH_PRIVILEGES = {
  principals: 'SIUD', credentials: 'SIUD', memberships: 'SIUD', rr_policies: 'SIUD', grants: 'SIUD', sessions: 'SIUD', api_tokens: 'SIUD', preferences: 'SIUD',
  templates: 'SIUD', template_records: 'SIUD', webhooks: 'SIUD', webhook_deliveries: 'S', audit_log: 'S', principal_closure: 'S', schema_version: 'S',
};
const PRIV = { S: 'SELECT', I: 'INSERT', U: 'UPDATE', D: 'DELETE' };
const NO_RLS = new Set(['principal_closure', 'schema_version']);       // (no policies: kept by triggers / read by everybody)
// PostgreSQL only: -> { lacking: ['karidns_auth.t: INSERT', ...], noRls: ['karidns_auth.t', ...] } for the role of this connection
export async function authAccess(tx) {
  const pairs = Object.entries(AUTH_PRIVILEGES).flatMap(([t, ps]) => [...ps].map((p) => `('${t}', '${PRIV[p]}')`));
  const rows = await tx.all(`SELECT v.t, v.p, has_table_privilege(format('karidns_auth.%I', v.t), v.p) AS may, row_security_active(format('karidns_auth.%I', v.t)) AS rls
                               FROM (VALUES ${pairs.join(', ')}) AS v (t, p)`);
  const lacking = rows.filter((r) => !bool(r.may)).map((r) => `karidns_auth.${r.t}: ${r.p}`);
  const noRls = [...new Set(rows.filter((r) => !NO_RLS.has(r.t) && !bool(r.rls)).map((r) => `karidns_auth.${r.t}`))];
  return { lacking, noRls };
}

export async function schemaVersions(tx, schema) {
  const auth = await tx.get(`SELECT max(version) AS v FROM ${tx.A}schema_version`);
  const data = await tx.get(`SELECT max(version) AS v FROM ${tx.z(schema)}karidns_schema_version`);
  return { auth: auth?.v ?? null, data: data?.v ?? null };
}

// ---------------------------------------------------------------------------------------------------------------------------------- writing zones (M3)
// What a change needs to know of the zone before it runs the tools: its id, type, and whether it is signed (by the signer, or presigned elsewhere).
export async function zoneFacts(tx, schema, zone) {
  const Z = tx.z(schema);
  const r = await tx.get(`SELECT d.id, d.name, d.type, d.catalog, ${META(Z, 'PRESIGNED')} AS presigned, ${META(Z, 'X-KARIDNS-SIGNER')} AS signer
                            FROM ${Z}domains d WHERE d.name IN ($1, $2)`, zoneNames(zone));
  return r && { id: r.id, name: noDot(r.name).toLowerCase(), kind: r.type, catalog: r.catalog ?? null, presigned: bool(r.presigned), signer: bool(r.signer) };
}

// The RRsets (name, type) among `pairs` ([{ name, type }], canonical names, upper-case types) that carry a location / ECS tag or a tinydns attribute (A-18: the API
// does not edit those).  pairs undefined: whether the zone has any (the answer is then at most one entry).
export async function taggedRRsets(tx, schema, domainId, pairs) {
  const Z = tx.z(schema);
  const q = new Q();
  const id = q.add(domainId);
  const w = [`r.domain_id = ${id}`, `(EXISTS (SELECT 1 FROM ${Z}karidns_record_tags t WHERE t.record_id = r.id) OR EXISTS (SELECT 1 FROM ${Z}karidns_record_tinydns t WHERE t.record_id = r.id))`];
  if (pairs) w.push(q.list(tx, 'r.name', [...new Set(pairs.map((p) => p.name))]));
  const rows = await tx.all(`SELECT DISTINCT r.name, upper(r.type) AS type FROM ${Z}records r WHERE ${w.join(' AND ')} ORDER BY 1, 2 LIMIT ${pairs ? 100000 : 1}`, q.params);
  const wanted = pairs && new Set(pairs.map((p) => `${p.name} ${p.type}`));
  return rows.map((r) => ({ name: r.name.toLowerCase(), type: r.type })).filter((r) => !wanted || wanted.has(`${r.name} ${r.type}`));
}

// the enabled records at or below a name of the zone (max_rr counts them, A-24)
export async function countUnder(tx, schema, domainId, name) {
  const Z = tx.z(schema);
  const r = await tx.get(`SELECT count(*) AS n FROM ${Z}records r WHERE r.domain_id = $1 AND r.type IS NOT NULL AND r.type <> '' AND ${enabled(tx, 'r.disabled')}
                            AND (r.name = $2 OR substr(r.name, length(r.name) - $3) = $4)`, [domainId, name, name.length, `.${name}`]);
  return Number(r.n);
}

// Delete a zone and everything of it.  PostgreSQL: the foreign keys cascade.  SQLite3: the PowerDNS tables have no foreign keys (the reduced schema of the tests
// has none either), so the rows are deleted here, children first; the karidns_* tables cascade (the connection runs foreign_keys = ON); and the grants of the zone
// in the auth file go too (a trigger cannot reach across the two files; on PostgreSQL a trigger on domains deletes them).
export async function deleteZone(tx, schema, id, zone) {
  const Z = tx.z(schema);
  if (tx.dialect === 'sqlite') {
    for (const t of ['records', 'domainmetadata', 'cryptokeys']) await tx.run(`DELETE FROM ${t} WHERE domain_id = $1`, [id]);
    const comments = await tx.get("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'comments'");
    if (comments) await tx.run('DELETE FROM comments WHERE domain_id = $1', [id]);
    await tx.run('DELETE FROM domains WHERE id = $1', [id]);
    await tx.run(`DELETE FROM ${tx.A}grants WHERE zone_name = $1`, [zone]);
    return;
  }
  await tx.run(`DELETE FROM ${Z}domains WHERE id = $1`, [id]);
}

// a reload request for a zone (PostgreSQL: every loader on the database reloads it); zone undefined: every zone of the schema
export const requestReload = (tx, schema, zone) => (zone === undefined
  ? tx.run(`INSERT INTO ${tx.z(schema)}karidns_reload_requests DEFAULT VALUES`)
  : tx.run(`INSERT INTO ${tx.z(schema)}karidns_reload_requests (zone) VALUES ($1)`, [zone]));

// the zones of the dataset that the signer keeps signed (a reload of every zone would publish their unsigned changes)
export async function signerZoneCount(tx, schema) {
  const Z = tx.z(schema);
  return Number((await tx.get(`SELECT count(*) AS n FROM ${Z}domainmetadata m WHERE upper(m.kind) = 'X-KARIDNS-SIGNER' AND m.content = '1'`)).n);
}

export async function listMetadata(tx, schema, domainId) {
  return (await tx.all(`SELECT upper(kind) AS kind, content FROM ${tx.z(schema)}domainmetadata WHERE domain_id = $1 ORDER BY upper(kind), id`, [domainId])).map((r) => ({ kind: r.kind, content: r.content }));
}

// the rows of one kind replaced by `values` (none: removed)
export async function setMetadata(tx, schema, domainId, kind, values) {
  const Z = tx.z(schema);
  await tx.run(`DELETE FROM ${Z}domainmetadata WHERE domain_id = $1 AND upper(kind) = $2`, [domainId, kind]);
  for (const v of values) await tx.run(`INSERT INTO ${Z}domainmetadata (domain_id, kind, content) VALUES ($1, $2, $3)`, [domainId, kind, v]);
}

export async function setCatalog(tx, schema, domainId, catalog) {
  await tx.run(`UPDATE ${tx.z(schema)}domains SET catalog = $2 WHERE id = $1`, [domainId, catalog]);
}

export async function producerZone(tx, schema, name) {
  const r = await tx.get(`SELECT d.type FROM ${tx.z(schema)}domains d WHERE d.name IN ($1, $2)`, zoneNames(name));
  return r?.type === 'PRODUCER';
}

export async function setViews(tx, schema, domainId, views) {
  const Z = tx.z(schema);
  await tx.run(`DELETE FROM ${Z}karidns_domain_views WHERE domain_id = $1`, [domainId]);
  for (const v of views) await tx.run(`INSERT INTO ${Z}karidns_domain_views (domain_id, view_name) VALUES ($1, $2)`, [domainId, v]);
}

// the DNSKEY RRset of the apex, and the key rows the API may read (never the key material)
export async function dnskeyRecords(tx, schema, domainId, zone) {
  return (await tx.all(`SELECT ttl, content FROM ${tx.z(schema)}records WHERE domain_id = $1 AND name = $2 AND upper(type) = 'DNSKEY' AND ${enabled(tx, 'disabled')} ORDER BY id`, [domainId, zone]))
    .map((r) => ({ ttl: r.ttl, content: r.content }));
}

export async function cryptoKeys(tx, schema, domainId) {
  return (await tx.all(`SELECT id, flags, active, published FROM ${tx.z(schema)}cryptokeys WHERE domain_id = $1 ORDER BY id`, [domainId]))
    .map((r) => ({ id: r.id, flags: r.flags, active: bool(r.active), published: bool(r.published) }));
}

const keyRequest = (r) => ({
  id: r.id, kind: r.kind, algorithm: r.algorithm, bits: r.bits ?? null, key_type: r.key_type, nsec: r.nsec ?? null, state: r.state, message: r.message ?? null,
  requested_by: r.requested_by ?? null, created_at: toIso(r.created_at), done_at: toIso(r.done_at),
});

export async function listKeyRequests(tx, schema, domainId, limit = 20) {
  return (await tx.all(`SELECT id, kind, algorithm, bits, key_type, nsec, state, message, requested_by, created_at, done_at FROM ${tx.z(schema)}karidns_key_requests
                         WHERE domain_id = $1 ORDER BY id DESC LIMIT $2`, [domainId, limit])).map(keyRequest);
}

// -> the id of the request.  The columns are the ones the API's role may insert (the state and the answer keep their defaults).
export async function insertKeyRequest(tx, schema, domainId, k, requestedBy) {
  const r = await tx.get(`INSERT INTO ${tx.z(schema)}karidns_key_requests (domain_id, kind, algorithm, bits, key_type, nsec, requested_by) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
    [domainId, k.kind, k.algorithm, k.bits ?? null, k.key_type, k.nsec ?? null, requestedBy]);
  return r.id;
}

export async function pendingKeyRequest(tx, schema, domainId) {
  const r = await tx.get(`SELECT id FROM ${tx.z(schema)}karidns_key_requests WHERE domain_id = $1 AND state = 'pending'`, [domainId]);
  return r?.id;
}

export async function zoneViews(tx, schema, domainId) {
  return (await tx.all(`SELECT view_name FROM ${tx.z(schema)}karidns_domain_views WHERE domain_id = $1 ORDER BY view_name`, [domainId])).map((v) => v.view_name);
}

// the hourly sweep on PostgreSQL: the API role cannot see the sessions of the other principals, so a SECURITY DEFINER function deletes the expired ones
export async function sweepExpired(tx) {
  return Number((await tx.get('SELECT karidns_auth.sweep_expired() AS n')).n);
}

// ---------------------------------------------------------------------------------------------------------------------------------- OpenID Connect (M5)
// The state of a sign-in that has started (F-18).  PostgreSQL: the API role has no right on the table, the three SECURITY DEFINER functions do it (there is no principal yet,
// so no policy could show a row).  SQLite3: the same in plain SQL.  A state is used once; at most 1000 wait.
const OIDC_STATES_MAX = 1000;
export const OIDC_STATE_TTL = 600;

// s: { stateHash, browserHash, provider, nonce, verifier, route, nowMs } -> false when too many sign-ins are waiting
export async function putOidcState(tx, s) {
  if (tx.dialect === 'pg') {
    return (await tx.get(`SELECT ${tx.A}oidc_state_put($1, $2, $3, $4, $5, $6, $7) AS ok`, [s.stateHash, s.browserHash, s.provider, s.nonce, s.verifier, s.route, OIDC_STATE_TTL])).ok === true;
  }
  await tx.run(`DELETE FROM ${tx.A}oidc_states WHERE expires_at <= $1`, [tx.ts(s.nowMs)]);
  if ((await tx.get(`SELECT count(*) AS n FROM ${tx.A}oidc_states`)).n >= OIDC_STATES_MAX) return false;
  await tx.run(`INSERT INTO ${tx.A}oidc_states (state_hash, browser_hash, provider, nonce, verifier, return_route, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [s.stateHash, s.browserHash, s.provider, s.nonce, s.verifier, s.route, tx.ts(s.nowMs), tx.ts(s.nowMs + OIDC_STATE_TTL * 1000)]);
  return true;
}

// -> { browser_hash, provider, nonce, verifier, return_route } of an unexpired state, which is deleted by the same call; undefined for a state that is unknown, used or over
export async function takeOidcState(tx, stateHash, nowMs) {
  if (tx.dialect === 'pg') return tx.get(`SELECT browser_hash, provider, nonce, verifier, return_route FROM ${tx.A}oidc_state_take($1)`, [stateHash]);
  const r = await tx.get(`SELECT browser_hash, provider, nonce, verifier, return_route, expires_at FROM ${tx.A}oidc_states WHERE state_hash = $1`, [stateHash]);
  if (!r) return undefined;
  await tx.run(`DELETE FROM ${tx.A}oidc_states WHERE state_hash = $1`, [stateHash]);
  return toMs(r.expires_at) > nowMs ? r : undefined;
}

export const deleteExpiredOidcStates = (tx, nowMs) => tx.run(`DELETE FROM ${tx.A}oidc_states WHERE expires_at <= $1`, [tx.ts(nowMs)]);

// the id of the user (not disabled) an identity is linked to, or null
export async function oidcLookup(tx, issuer, subject) {
  const r = tx.dialect === 'pg'
    ? await tx.get(`SELECT ${tx.A}oidc_lookup($1, $2) AS id`, [issuer, subject])
    : await tx.get(`SELECT c.principal_id AS id FROM ${tx.A}credentials c JOIN ${tx.A}principals p ON p.id = c.principal_id AND NOT p.disabled AND p.kind = 'user' WHERE c.oidc_issuer = $1 AND c.oidc_subject = $2`, [issuer, subject]);
  return r?.id ?? null;
}

// the user an identity is linked to, disabled or not (a global master's view: the credentials policy shows it every row)
export async function oidcOwner(tx, issuer, subject) {
  return (await tx.get(`SELECT principal_id AS id FROM ${tx.A}credentials WHERE oidc_issuer = $1 AND oidc_subject = $2`, [issuer, subject]))?.id ?? null;
}

// UPDATE first, like setPassword: an INSERT ... ON CONFLICT would need the right to insert even when the row is there
export async function setOidc(tx, id, issuer, subject) {
  const r = await tx.run(`UPDATE ${tx.A}credentials SET oidc_issuer = $2, oidc_subject = $3 WHERE principal_id = $1`, [id, issuer, subject]);
  if (r.changes === 0) await tx.run(`INSERT INTO ${tx.A}credentials (principal_id, oidc_issuer, oidc_subject) VALUES ($1, $2, $3)`, [id, issuer, subject]);
}

export async function clearOidc(tx, id) {
  return (await tx.run(`UPDATE ${tx.A}credentials SET oidc_issuer = NULL, oidc_subject = NULL WHERE principal_id = $1 AND oidc_issuer IS NOT NULL`, [id])).changes;
}

// ---------------------------------------------------------------------------------------------------------------------------------- zone versions (M4)
// The history of a zone: karidns_zone_versions and karidns_zone_version_rrsets, written by karidns-zone in the transaction of a change.  The API only
// reads them.  `visibility` is that of listRRsets: null = every row; else { zone, suffixes } = the names under these suffixes and the apex SOA / NS (a subdomain
// master).  On PostgreSQL row level security shows the same rows; on SQLite3 this condition is the only filter.
const sfxCond = (q, col, s) => `(${col} = ${q.add(s)} OR substr(${col}, length(${col}) - ${s.length}) = ${q.add(`.${s}`)})`;
function visCond(q, ownerCol, typeCol, visibility) {
  if (!visibility) return '1 = 1';
  const alts = visibility.suffixes.map((s) => sfxCond(q, ownerCol, s));
  alts.push(`(${ownerCol} = ${q.add(visibility.zone)} AND upper(${typeCol}) IN ('SOA', 'NS'))`);
  return `(${alts.join(' OR ')})`;
}

const versionHeader = (r) => ({
  version: r.version, kind: r.kind, at: toIso(r.at), principal_id: r.principal_id ?? null, principal: r.principal_name ?? null, db_role: r.db_role ?? null,
  change_set: r.change_set ?? null, comment: r.comment ?? null, serial_before: r.serial_before ?? null, serial_after: r.serial_after ?? null,
  generation_before: Number(r.generation_before), generation_after: Number(r.generation_after), rollback_of: r.rollback_of ?? null, delta_complete: bool(r.delta_complete),
  id: r.id, ...(r.n === undefined ? {} : { rrsets: Number(r.n) }),
});
const VSEL = 'v.id, v.version, v.kind, v.at, v.principal_id, v.principal_name, v.db_role, v.change_set, v.comment, v.serial_before, v.serial_after, v.generation_before, v.generation_after, v.rollback_of, v.delta_complete';

// The newest `limit` + 1 versions older than `before` (a version number), newest first, each with the number of RRsets of its delta that the principal sees.  The
// extra one is the next page's first, and the predecessor of the last one shown.
export async function listVersions(tx, schema, domainId, { before, limit, zone, visibility }) {
  const Z = tx.z(schema);
  const q = new Q();
  const id = q.add(domainId);
  const upto = q.add(before ?? 2147483647);
  const cnt = `SELECT count(*) FROM ${Z}karidns_zone_version_rrsets r WHERE r.version_id = v.id AND ${visCond(q, 'r.owner', 'r.type', visibility && { ...visibility, zone })}`;
  const rows = await tx.all(`SELECT ${VSEL}, (${cnt}) AS n FROM ${Z}karidns_zone_versions v WHERE v.domain_id = ${id} AND v.version < ${upto} ORDER BY v.version DESC LIMIT ${q.add(limit + 1)}`, q.params);
  return rows.map(versionHeader);
}

export async function getVersion(tx, schema, domainId, version, { zone, visibility } = {}) {
  const Z = tx.z(schema);
  const q = new Q();
  const cnt = `SELECT count(*) FROM ${Z}karidns_zone_version_rrsets r WHERE r.version_id = v.id AND ${visCond(q, 'r.owner', 'r.type', visibility && { ...visibility, zone })}`;
  const r = await tx.get(`SELECT ${VSEL}, (${cnt}) AS n FROM ${Z}karidns_zone_versions v WHERE v.domain_id = ${q.add(domainId)} AND v.version = ${q.add(version)}`, q.params);
  return r && versionHeader(r);
}

// The number of the newest version of a zone (0: it has none) and the generation of the zone, read by ONE statement (one snapshot, also in PostgreSQL's READ COMMITTED):
// what a change that must not overtake a version made in between compares (`expect_version`, H7-1).  The numbers only grow (the oldest versions are pruned, the newest
// stays), so a version made after the preview is a larger number whatever was pruned.  The generation lets the caller see a writer that committed after this read: the
// check run that follows reports the generation it saw, and a different one means that the head is no longer the one that was read (PR 6 review, M1).
export async function headState(tx, schema, domainId) {
  const Z = tx.z(schema);
  const r = await tx.get(`SELECT max(v.version) AS n, (SELECT s.generation FROM ${Z}karidns_zone_state s WHERE s.domain_id = $1) AS g FROM ${Z}karidns_zone_versions v WHERE v.domain_id = $1`, [domainId]);
  return { head: Number(r?.n ?? 0), gen: Number(r?.g ?? 0) };
}

// the delta of one version, up to `limit` RRsets after the cursor { name, type }, in (owner, type) order: { rows: [{ owner, type, before, after }], more } (the lines are LF
// separated text).  A page holds at most PAGE_TEXT characters of them (R4-21): it ends before an RRset that does not fit, and one larger than that is alone on its page
// with the first lines of each side (`cut`: true).
export const PAGE_TEXT = 8 << 20;
const wholeLines = (text) => (text !== null && text.length >= PAGE_TEXT / 2 ? text.slice(0, text.lastIndexOf('\n')) : text);
export async function versionRRsets(tx, schema, versionId, { zone, visibility, after, limit }) {
  const Z = tx.z(schema);
  const q = new Q();
  const w = [`r.version_id = ${q.add(versionId)}`, visCond(q, 'r.owner', 'r.type', visibility && { ...visibility, zone })];
  if (after) {
    const an = q.add(after.name);              // (`owner >= after` is redundant and lets the primary key (version_id, owner, type) start at the cursor, as in listRRsets)
    w.push(`r.owner >= ${an}`, `(r.owner > ${an} OR (r.owner = ${an} AND r.type > ${q.add(after.type)}))`);
  }
  const params = [...q.params];
  const sizes = await tx.all(`SELECT r.owner, r.type, coalesce(length(r.before), 0) + coalesce(length(r.after), 0) AS size FROM ${Z}karidns_zone_version_rrsets r
                               WHERE ${w.join(' AND ')} ORDER BY r.owner, r.type LIMIT ${q.add(limit + 1)}`, q.params);
  if (sizes.length === 0) return { rows: [], more: false };
  const cut = Number(sizes[0].size) > PAGE_TEXT;
  let n = 1;
  for (let sum = Number(sizes[0].size); n < Math.min(sizes.length, limit) && (sum += Number(sizes[n].size)) <= PAGE_TEXT;) n++;
  q.params = params;
  const side = (col) => (cut ? `substr(r.${col}, 1, ${PAGE_TEXT / 2}) AS ${col}` : `r.${col}`);
  const rows = await tx.all(`SELECT r.owner, r.type, ${side('before')}, ${side('after')} FROM ${Z}karidns_zone_version_rrsets r WHERE ${w.join(' AND ')} ORDER BY r.owner, r.type LIMIT ${q.add(n)}`, q.params);
  if (cut) rows[0] = { ...rows[0], before: wholeLines(rows[0].before), after: wholeLines(rows[0].after), cut };
  return { rows, more: sizes.length > n };
}

// How many RRset rows the versions in (from, to] hold that the principal sees (to undefined: up to the newest), and the characters of their records: the size of a fold,
// checked before it is read
export async function versionRowCount(tx, schema, domainId, from, to, { zone, visibility }) {
  const Z = tx.z(schema);
  const q = new Q();
  const w = [`v.domain_id = ${q.add(domainId)}`, `v.version > ${q.add(from)}`];
  if (to !== undefined) w.push(`v.version <= ${q.add(to)}`);
  const r = await tx.get(`SELECT count(*) AS n, sum(coalesce(length(r.before), 0) + coalesce(length(r.after), 0)) AS size FROM ${Z}karidns_zone_version_rrsets r JOIN ${Z}karidns_zone_versions v ON v.id = r.version_id
                           WHERE ${w.join(' AND ')} AND ${visCond(q, 'r.owner', 'r.type', visibility && { ...visibility, zone })}`, q.params);
  return { rows: Number(r.n), text: Number(r.size) };
}

// The versions in (from, to] with their RRset rows, in the order the history happened: -> { headers: [{ version, delta_complete }], rows: [{ version, owner, type,
// before, after }] }.  Headers of versions without a visible RRset are there too (a version that did not touch the principal's names is still a version).
export async function versionsBetween(tx, schema, domainId, from, to, { zone, visibility }) {
  const Z = tx.z(schema);
  const q = new Q();
  const w = [`v.domain_id = ${q.add(domainId)}`, `v.version > ${q.add(from)}`];
  if (to !== undefined) w.push(`v.version <= ${q.add(to)}`);
  const headers = (await tx.all(`SELECT v.version, v.delta_complete FROM ${Z}karidns_zone_versions v WHERE ${w.join(' AND ')} ORDER BY v.version`, q.params))
    .map((r) => ({ version: r.version, delta_complete: bool(r.delta_complete) }));
  const q2 = new Q();
  const w2 = [`v.domain_id = ${q2.add(domainId)}`, `v.version > ${q2.add(from)}`];
  if (to !== undefined) w2.push(`v.version <= ${q2.add(to)}`);
  const rows = await tx.all(`SELECT v.version, r.owner, r.type, r.before, r.after FROM ${Z}karidns_zone_version_rrsets r JOIN ${Z}karidns_zone_versions v ON v.id = r.version_id
                              WHERE ${w2.join(' AND ')} AND ${visCond(q2, 'r.owner', 'r.type', visibility && { ...visibility, zone })} ORDER BY v.version, r.owner, r.type`, q2.params);
  return { headers, rows };
}

export async function zoneGeneration(tx, schema, domainId) {
  const r = await tx.get(`SELECT generation FROM ${tx.z(schema)}karidns_zone_state WHERE domain_id = $1`, [domainId]);
  return r ? Number(r.generation) : 0;
}

// the change sets of the versions of a zone (their audit rows are no outside changes)
export async function versionChangeSets(tx, schema, domainId) {
  return (await tx.all(`SELECT change_set FROM ${tx.z(schema)}karidns_zone_versions WHERE domain_id = $1 AND change_set IS NOT NULL`, [domainId])).map((r) => r.change_set);
}

const DNSSEC_LIST = "'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY'";
const json = (v) => (typeof v === 'string' ? JSON.parse(v) : v ?? null);

// Rows of the audit log that changed a record of the zone between two versions.  `since` and `until` are version ids (`until` undefined: up to now): the window is between
// their times, the end of a version that was made by the API (`sinceIncl` / `untilIncl`: it has a change set) included, so that a change by somebody else in the same second
// (SQLite3's audit log has no finer time) is looked at too: the rows of the API's own transaction carry its change set and are left out by that.  The end of a version
// without a change set (an operator's) is excluded: its rows cannot be told from others'.  Left out too: the rows of every change set in `exclude` (the versions'), the DNSSEC
// types (the signer's), an update that changed nothing but ordername / auth (the signer's), and the summary rows (no detail to judge).  -> { any, rows }: `any` is whether the
// audit log has any row of this zone in the window (when none, the log cannot tell what happened), `rows` are { op, before, after } for the JavaScript to judge the rest (an
// SOA update that changed the serial alone); `truncated`: there are more rows than the AUDIT_WINDOW_ROWS that were read (the JavaScript may have judged only the first ones).
const AUDIT_WINDOW_ROWS = 2000;
export async function auditRecordChanges(tx, schema, zone, { since, sinceIncl = false, until, untilIncl = false, exclude }) {
  const sqlite = tx.dialect === 'sqlite';
  if (sqlite && !(await tx.get("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'karidns_audit_log'"))) return { any: false, rows: [], truncated: false };
  const Z = tx.z(schema);
  const q = new Q();
  const w = [`a.zone_name IN (${q.add(zone)}, ${q.add(`${zone}.`)})`, `a.at ${sinceIncl ? '>=' : '>'} (SELECT v.at FROM ${Z}karidns_zone_versions v WHERE v.id = ${q.add(since)})`];
  if (!sqlite) w.push(`a.data_schema = ${q.add(schema)}`);
  if (until !== undefined) w.push(`a.at ${untilIncl ? '<=' : '<'} (SELECT v.at FROM ${Z}karidns_zone_versions v WHERE v.id = ${q.add(until)})`);
  w.push(sqlite ? `(a.change_set IS NULL OR a.change_set NOT IN (SELECT value FROM json_each(${q.add(JSON.stringify(exclude))})))`
    : `(a.change_set IS NULL OR NOT (a.change_set = ANY(${q.add(exclude)}::text[])))`);
  const table = sqlite ? 'karidns_audit_log' : 'karidns_auth.audit_log';
  const any = await tx.get(`SELECT 1 AS ok FROM ${table} a WHERE ${w.join(' AND ')} LIMIT 1`, q.params);
  const body = sqlite
    ? `a.table_name = 'records' AND json_extract(coalesce(a.after, a.before), '$.summary') IS NULL
       AND upper(json_extract(coalesce(a.after, a.before), '$.type')) NOT IN (${DNSSEC_LIST})
       AND (a.op <> 'U' OR json_extract(a.before, '$.name') IS NOT json_extract(a.after, '$.name') OR json_extract(a.before, '$.type') IS NOT json_extract(a.after, '$.type')
            OR json_extract(a.before, '$.content') IS NOT json_extract(a.after, '$.content') OR json_extract(a.before, '$.ttl') IS NOT json_extract(a.after, '$.ttl')
            OR json_extract(a.before, '$.prio') IS NOT json_extract(a.after, '$.prio') OR json_extract(a.before, '$.disabled') IS NOT json_extract(a.after, '$.disabled'))`
    : `a.table_name = 'records' AND (coalesce(a.after, a.before) ->> 'summary') IS NULL
       AND upper(coalesce(a.after, a.before) ->> 'type') NOT IN (${DNSSEC_LIST})
       AND (a.op <> 'U' OR (a.before - 'ordername' - 'auth') IS DISTINCT FROM (a.after - 'ordername' - 'auth'))`;
  const rows = await tx.all(`SELECT a.op, a.before, a.after FROM ${table} a WHERE ${w.join(' AND ')} AND ${body} ORDER BY a.id LIMIT ${AUDIT_WINDOW_ROWS + 1}`, q.params);
  return { any: Boolean(any), truncated: rows.length > AUDIT_WINDOW_ROWS, rows: rows.slice(0, AUDIT_WINDOW_ROWS).map((r) => ({ op: r.op, before: json(r.before), after: json(r.after) })) };
}

// ---------------------------------------------------------------------------------------------------------------------------------- zone templates (M4)
// karidns_auth.templates / template_records: readable by every principal, written by global masters (row level security on PostgreSQL).
const SOA_COLS = ['soa_mname', 'soa_rname', 'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum'];
const template = (r) => ({
  id: r.id, name: r.name, description: r.description ?? null, revision: r.revision,
  soa: SOA_COLS.every((c) => r[c] === null || r[c] === undefined) ? null : { mname: r.soa_mname ?? null, rname: r.soa_rname ?? null, refresh: r.soa_refresh ?? null, retry: r.soa_retry ?? null, expire: r.soa_expire ?? null, minimum: r.soa_minimum ?? null },
  created_by: r.created_by ?? null, updated_at: toIso(r.updated_at), ...(r.n === undefined ? {} : { record_count: Number(r.n) }),
});
const TCOLS = (A) => `t.id, t.name, t.description, t.revision, ${SOA_COLS.map((c) => `t.${c}`).join(', ')}, t.created_by, t.updated_at`;

export async function listTemplates(tx, { prefix, after = 0, limit }) {
  const q = new Q();
  const w = [`t.id > ${q.add(after)}`];
  if (prefix) w.push(`substr(lower(t.name), 1, ${prefix.length}) = ${q.add(prefix.toLowerCase())}`);
  return (await tx.all(`SELECT ${TCOLS()}, (SELECT count(*) FROM ${tx.A}template_records x WHERE x.template_id = t.id) AS n FROM ${tx.A}templates t WHERE ${w.join(' AND ')} ORDER BY t.id LIMIT ${q.add(limit + 1)}`, q.params)).map(template);
}

async function withRecords(tx, t) {
  if (!t) return undefined;
  const recs = await tx.all(`SELECT ordinal, owner, type, ttl, content FROM ${tx.A}template_records WHERE template_id = $1 ORDER BY ordinal`, [t.id]);
  return { ...template(t), records: recs.map((r) => ({ owner: r.owner, type: r.type, ttl: r.ttl ?? null, content: r.content })) };
}

export async function getTemplate(tx, id) {
  return withRecords(tx, await tx.get(`SELECT ${TCOLS()} FROM ${tx.A}templates t WHERE t.id = $1`, [id]));
}

export async function getTemplateByName(tx, name) {
  return withRecords(tx, await tx.get(`SELECT ${TCOLS()} FROM ${tx.A}templates t WHERE t.name = $1`, [name]));
}

const soaValues = (soa) => [soa?.mname ?? null, soa?.rname ?? null, soa?.refresh ?? null, soa?.retry ?? null, soa?.expire ?? null, soa?.minimum ?? null];

async function putRecords(tx, id, records) {
  await tx.run(`DELETE FROM ${tx.A}template_records WHERE template_id = $1`, [id]);
  let i = 0;
  for (const r of records) await tx.run(`INSERT INTO ${tx.A}template_records (template_id, ordinal, owner, type, ttl, content) VALUES ($1, $2, $3, $4, $5, $6)`, [id, i++, r.owner, r.type, r.ttl ?? null, r.content]);
}

// t: { name, description, soa: { mname, rname, refresh, retry, expire, minimum } | null, records: [{ owner, type, ttl, content }] } -> the id
export async function createTemplate(tx, t, createdBy) {
  const id = (await tx.get(`INSERT INTO ${tx.A}templates (name, description, ${SOA_COLS.join(', ')}, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
    [t.name, t.description ?? null, ...soaValues(t.soa), createdBy])).id;
  await putRecords(tx, id, t.records);
  return id;
}

// patch: any of name, description, soa (null clears), records (the whole list); expectRevision (optional): only a template that has this revision is changed;
// -> the number of templates changed (0: there is none, or its revision is another)
export async function updateTemplate(tx, id, patch, expectRevision) {
  const q = new Q();
  const set = [];
  if (patch.name !== undefined) set.push(`name = ${q.add(patch.name)}`);
  if (patch.description !== undefined) set.push(`description = ${q.add(patch.description)}`);
  if (patch.soa !== undefined) SOA_COLS.forEach((c, i) => set.push(`${c} = ${q.add(soaValues(patch.soa)[i])}`));
  if (set.length === 0) set.push('name = name');
  const n = (await tx.run(`UPDATE ${tx.A}templates SET ${set.join(', ')} WHERE id = ${q.add(id)}${expectRevision === undefined ? '' : ` AND revision = ${q.add(expectRevision)}`}`, q.params)).changes;
  if (n && patch.records !== undefined) await putRecords(tx, id, patch.records);
  return n;
}

export async function deleteTemplate(tx, id) {
  return (await tx.run(`DELETE FROM ${tx.A}templates WHERE id = $1`, [id])).changes;
}

// ---------------------------------------------------------------------------------------------------------------------------------- webhooks (0.8)
// The destinations (webhooks) are read and written by global masters like the templates.  The audit log, the queue and the cursor are the worker's (webhooks.js), which acts
// for no principal: on PostgreSQL it can only call the SECURITY DEFINER functions webhook_* of db/karidns_ext.pgsql.sql (row level security would show it nothing), on
// SQLite3 the same is done here in plain SQL.
const webhook = (r) => ({
  id: r.id, name: r.name, url: r.url, enabled: bool(r.enabled), events: r.events.split(','), include_signer: bool(r.include_signer), max_attempts: r.max_attempts, retry_seconds: r.retry_seconds,
  retention_days: r.retention_days, pending: Number(r.pending), created_by: r.created_by ?? null, created_at: toIso(r.created_at), updated_at: toIso(r.updated_at),
});
const WCOLS = (A) => `w.id, w.name, w.url, w.enabled, w.events, w.include_signer, w.max_attempts, w.retry_seconds, w.retention_days, w.created_by, w.created_at, w.updated_at,
  (SELECT count(*) FROM ${A}webhook_deliveries d WHERE d.webhook_id = w.id AND d.state = 'pending') AS pending`;
const WEBHOOK_SET = ['name', 'url', 'enabled', 'events', 'include_signer', 'max_attempts', 'retry_seconds', 'retention_days', 'secret', 'updated_at'];

export async function listWebhooks(tx, { after = 0, limit }) {
  return (await tx.all(`SELECT ${WCOLS(tx.A)} FROM ${tx.A}webhooks w WHERE w.id > $1 ORDER BY w.id LIMIT $2`, [after, limit + 1])).map(webhook);
}

export async function getWebhook(tx, id) {
  const r = await tx.get(`SELECT ${WCOLS(tx.A)} FROM ${tx.A}webhooks w WHERE w.id = $1`, [id]);
  return r && webhook(r);
}

const webhookPatch = (tx, w, nowMs) => Object.entries({ ...w, ...(w.events ? { events: w.events.join(',') } : {}), updated_at: tx.ts(nowMs) });

// wrap: id -> the secret as it is stored (it is tied to the id, which the INSERT makes: so the row gets it in a second statement of the same transaction)
export async function createWebhook(tx, w, wrap, createdBy, nowMs) {
  const { id } = await tx.get(`INSERT INTO ${tx.A}webhooks (name, url, events, secret, created_by, created_at, updated_at) VALUES ($1, $2, $3, '', $4, $5, $5) RETURNING id`,
    [w.name, w.url, w.events.join(','), createdBy, tx.ts(nowMs)]);
  await updateWebhook(tx, id, { ...w, secret: wrap(id) }, nowMs);
  return id;
}

export async function updateWebhook(tx, id, patch, nowMs) {
  const q = new Q();
  const set = q.sets(webhookPatch(tx, patch, nowMs), WEBHOOK_SET);
  return (await tx.run(`UPDATE ${tx.A}webhooks SET ${set.join(', ')} WHERE id = ${q.add(id)}`, q.params)).changes;
}

export async function deleteWebhook(tx, id) {
  return (await tx.run(`DELETE FROM ${tx.A}webhooks WHERE id = $1`, [id])).changes;
}

// the deliveries of a webhook, newest first; before: the id of the last one shown (0: from the newest)
export async function listDeliveries(tx, { webhookId, state, before = 0, limit }) {
  const q = new Q();
  const w = [`d.webhook_id = ${q.add(webhookId)}`];
  if (state) w.push(`d.state = ${q.add(state)}`);
  if (before) w.push(`d.id < ${q.add(before)}`);
  return (await tx.all(`SELECT d.id, d.event_id, d.type, d.zone, d.body, d.state, d.attempts, d.next_at, d.status, d.error, d.created_at, d.finished_at
                          FROM ${tx.A}webhook_deliveries d WHERE ${w.join(' AND ')} ORDER BY d.id DESC LIMIT ${q.add(limit + 1)}`, q.params)).map((r) => ({
    id: r.id, event_id: r.event_id, type: r.type, zone: r.zone ?? null, state: r.state, attempts: r.attempts, created_at: toIso(r.created_at), next_attempt_at: r.state === 'pending' ? toIso(r.next_at) : null,
    finished_at: toIso(r.finished_at), status: r.status ?? null, error: r.error ?? null, event: JSON.parse(r.body),
  }));
}

// --rotate-totp-key: as totpSecrets / replaceTotp
export const webhookSecrets = (tx) => tx.all(`SELECT id, secret FROM ${tx.A}webhooks ORDER BY id`);
export const replaceWebhookSecret = (tx, id, before, after) => tx.run(`UPDATE ${tx.A}webhooks SET secret = $3 WHERE id = $1 AND secret = $2`, [id, before, after]);

// ---- the worker.  A group is what one transaction did to one zone: { data_schema, zone, at (ms), db_role, principal_id, principal_name, change_set, first, last (the first
// and the last thing that happened to its row in domains, I or D; null: only its data changed), signer, version }

const ZONE_DATA = "'domains', 'records', 'domainmetadata', 'cryptokeys', 'karidns_record_tags', 'karidns_record_tinydns', 'karidns_zone_tagdefs', 'karidns_domain_views'";
const SCAN_ROWS = 1000;                                 // SQLite3: rows of the log in one read
const SCAN_GAP_MS = 5000;
const POLL_TX = 200;                                    // PostgreSQL: transactions in one poll; SQLite3: groups in one poll

// SQLite3: the rows of the audit log after an id.  `what`: 'none' is no change (PowerDNS's bookkeeping in domains); for a writer the log has no principal of, 'dnssec' and
// 'neutral' are what `karidns-zone import --signer` writes (records of the DNSSEC types and ZONEMD; the SOA, ordername / auth, empty non-terminals and its metadata)
const SCAN_SQL = `SELECT a.id, a.at, a.db_role, a.principal_id, a.principal_name, a.change_set, a.table_name, a.op, lower(a.zone_name) AS zone,
    CASE WHEN a.table_name = 'domains' AND a.op = 'U' THEN lower(json_extract(a.before, '$.name')) END AS old_name,
    CASE WHEN a.table_name = 'domains' AND a.op = 'U' AND json_remove(a.before, '$.last_check', '$.notified_serial') IS json_remove(a.after, '$.last_check', '$.notified_serial') THEN 'none'
         WHEN a.principal_id IS NOT NULL OR a.change_set IS NOT NULL THEN 'data'
         WHEN a.table_name = 'records' THEN CASE
           WHEN upper(json_extract(coalesce(a.after, a.before), '$.type')) IN (${DNSSEC_LIST}, 'ZONEMD') THEN 'dnssec'
           WHEN upper(coalesce(json_extract(coalesce(a.after, a.before), '$.type'), '')) IN ('SOA', '') THEN 'neutral'
           WHEN a.op = 'U' AND json_remove(a.before, '$.ordername', '$.auth') IS json_remove(a.after, '$.ordername', '$.auth') THEN 'neutral'
           ELSE 'data' END
         WHEN a.table_name = 'domainmetadata' AND upper(json_extract(coalesce(a.after, a.before), '$.kind')) IN ('PRESIGNED', 'NSEC3PARAM', 'X-KARIDNS-SIGNER') THEN 'neutral'
         ELSE 'data' END AS what
  FROM main.karidns_audit_log a
 WHERE a.id > $1 AND a.id <= $2 AND a.zone_name IS NOT NULL AND a.table_name IN (${ZONE_DATA}) ORDER BY a.id LIMIT ${SCAN_ROWS}`;

// The rows of the log as groups.  SQLite3's log does not say which rows are one transaction: a change through the API has a change set of its own; the rows of other
// writers belong together while they have the same writer and come within a few seconds of each other.
class Groups {
  constructor() { this.list = []; this.open = new Map(); }

  // -> false, and nothing is done, when the row would begin a group and there are POLL_TX already: it is for the next poll
  add(r) {
    if (r.what === 'none') return true;
    const renamed = r.old_name !== null && noDot(r.old_name) !== noDot(r.zone);
    const what = [[noDot(r.zone), renamed ? 'I' : r.table_name === 'domains' && r.op !== 'U' ? r.op : null]];
    if (renamed) what.unshift([noDot(r.old_name), 'D']);
    if (this.list.length >= POLL_TX && what.some(([zone]) => !this.find(r, zone).g)) return false;
    for (const [zone, life] of what) this.put(r, zone, life);
    return true;
  }

  // the group the row belongs to, when it is there: { key, g }
  find(r, zone) {
    const key = JSON.stringify([zone, r.change_set, r.principal_id, r.db_role]);
    const g = this.open.get(key);
    return { key, g: g && (r.change_set !== null || toMs(r.at) - g.at <= SCAN_GAP_MS) ? g : undefined };
  }

  put(r, zone, life) {
    const at = toMs(r.at);
    let { key, g } = this.find(r, zone);
    if (!g) {
      g = { data_schema: '', zone, since: at, at, db_role: r.db_role, principal_id: r.principal_id, principal_name: r.principal_name, change_set: r.change_set, first: null, last: null, dnssec: false, data: false };
      this.open.set(key, g);
      this.list.push(g);
    }
    g.at = at;
    if (life) { g.first ??= life; g.last = life; }
    if (life || r.what === 'data') g.data = true;
    if (r.what === 'dnssec') g.dnssec = true;
  }
}

// Is there something to read?  -> { any, unaudited, ... for webhookPoll }.  SQLite3: what is new is read here, in short reads with the event loop free between them (an
// import of a million records is as many rows), and up to an id at which every transaction has ended (one writer at a time).  It ends before the row that would begin group
// POLL_TX + 1 (an import of a million zones is as many groups, and webhookPoll writes all it gets in one synchronous transaction): the rest is for the next poll (more).
// Rows of one of these groups behind that place, which a writer that goes back and forth between more zones than that leaves there, make a second event for the zone.
// PostgreSQL: webhook_poll() finds out itself.
export async function webhookNews(backend) {
  if (backend.dialect === 'pg') return { any: true, unaudited: false };
  const s = await backend.tx({}, async (tx) => {
    const there = (type, name) => tx.get('SELECT 1 AS ok FROM main.sqlite_master WHERE type = $1 AND name = $2', [type, name]);
    const on = Boolean(await tx.get(`SELECT 1 AS ok FROM ${tx.A}webhooks WHERE enabled = 1 LIMIT 1`));
    if (!(await there('table', 'karidns_audit_log'))) return { on, unaudited: on, from: 0, upto: 0 };
    return {
      on, unaudited: on && !(await there('trigger', 'karidns_audit_domains_ins')),
      from: (await tx.get(`SELECT last_id FROM ${tx.A}webhook_cursor WHERE id = 1`))?.last_id ?? null, upto: (await tx.get('SELECT max(id) AS m FROM main.karidns_audit_log')).m ?? 0,
    };
  });
  const news = { any: s.from !== s.upto, unaudited: s.unaudited, from: s.from, upto: s.upto, groups: [], more: false };
  // no cursor yet, a zone file older than the cursor (restored from a backup), or nobody to tell: the cursor goes to the end of the log
  if (!s.on || s.from === null || s.upto < s.from) return news;
  const groups = new Groups();
  for (let last = s.from; last < news.upto;) {
    const rows = await backend.tx({}, (tx) => tx.all(SCAN_SQL, [last, s.upto]));
    const next = rows.find((r) => !groups.add(r));
    if (next) Object.assign(news, { upto: next.id - 1, more: true });
    last = next || rows.length < SCAN_ROWS ? news.upto : rows.at(-1).id;
    await new Promise(setImmediate);
  }
  news.groups = groups.list;
  return news;
}

// The groups that are new, and the cursor moved past them: in the transaction of the caller, which queues the deliveries.  -> { groups, more }
export async function webhookPoll(tx, news) {
  if (tx.dialect === 'pg') {
    await tx.run("SELECT set_config('statement_timeout', '300000', true)");             // (one transaction may have written a million rows)
    const rows = (await tx.all(`SELECT e FROM ${tx.A}webhook_poll($1) AS e`, [POLL_TX])).map((r) => r.e);
    return { groups: rows.filter((e) => e.zone).map((e) => ({ ...e, at: Date.parse(e.at) })), more: rows.some((e) => e.more) };
  }
  // (another process moved it since webhookNews: what was read there is queued already)
  if (((await tx.get(`SELECT last_id FROM ${tx.A}webhook_cursor WHERE id = 1`))?.last_id ?? null) !== news.from) return { groups: [], more: false };
  await tx.run(`INSERT INTO ${tx.A}webhook_cursor (id, last_id) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET last_id = excluded.last_id`, [news.upto]);
  const groups = [];
  for (const g of news.groups) {
    // (a version without a change set: karidns-zone run by an operator; it has the writer's name and the time of the end of the transaction)
    const [cond, params] = g.change_set !== null ? ['v.change_set = $3', [g.change_set]]
      : ['v.change_set IS NULL AND v.db_role IS $3 AND v.at >= $4 AND v.at <= $5', [g.db_role, tx.ts(g.since), tx.ts(g.at + 1000)]];
    const v = g.last === 'D' ? undefined : await tx.get(`SELECT v.version, v.kind, v.comment, v.serial_before, v.serial_after, v.generation_before, v.generation_after
        FROM karidns_zone_versions v JOIN domains d ON d.id = v.domain_id WHERE d.name IN ($1, $2) AND ${cond} ORDER BY v.id DESC LIMIT 1`, [...zoneNames(g.zone), ...params]);
    groups.push({ ...g, version: v ?? null, signer: g.dnssec && !g.data && !v });
  }
  return { groups, more: news.more };
}

// the enabled destinations: [{ id, events: [type], include_signer, pending }]
export async function webhookTargets(tx) {
  const rows = tx.dialect === 'pg' ? await tx.all(`SELECT id, events, include_signer, pending FROM ${tx.A}webhook_targets()`)
    : await tx.all(`SELECT ${WCOLS(tx.A)} FROM ${tx.A}webhooks w WHERE w.enabled = 1 ORDER BY w.id`);
  return rows.map((r) => ({ id: r.id, events: r.events.split(','), include_signer: bool(r.include_signer), pending: Number(r.pending) }));
}

// items: [{ webhook_id, event_id, type, zone, body, state ('pending' | 'failed'), error, at (ms) }]
export async function webhookEnqueue(tx, items) {
  if (tx.dialect === 'pg') {
    for (let i = 0; i < items.length; i += 1000) {
      await tx.get(`SELECT ${tx.A}webhook_enqueue($1::jsonb) AS n`, [JSON.stringify(items.slice(i, i + 1000).map((x) => ({ ...x, at: new Date(x.at).toISOString() })))]);
    }
    return;
  }
  for (const x of items) {
    await tx.run(`INSERT INTO ${tx.A}webhook_deliveries (webhook_id, event_id, type, zone, body, state, error, next_at, created_at, finished_at)
      SELECT w.id, $2, $3, $4, $5, $6, $7, $8, $8, $9 FROM ${tx.A}webhooks w WHERE w.id = $1`,
    [x.webhook_id, x.event_id, x.type, x.zone, x.body, x.state, x.error, tx.ts(x.at), x.state === 'pending' ? null : tx.ts(x.at)]);
  }
}

// takes up to `n` deliveries that are due, one per destination that has none running; the attempt is counted.  The destinations take turns in the order of their ids, from
// the one after webhook_cursor.last_webhook, the last that had a turn: between two turns of a destination that has something due every other has one at the most, however
// much waits for it and however long it takes.
// -> [{ id, webhook_id, event_id, type, body, attempts, url, secret, max_attempts, retry_seconds }]
export async function webhookClaim(backend, nowMs, leaseMs, n) {
  if (backend.dialect === 'pg') return backend.tx({ write: true }, (tx) => tx.all(`SELECT * FROM ${tx.A}webhook_claim($1, $2, $3::integer)`, [tx.ts(nowMs), tx.ts(leaseMs), n]));
  const due = async (tx) => tx.all(`SELECT d.id, d.webhook_id, d.event_id, d.type, d.body, d.attempts + 1 AS attempts, w.url, w.secret, w.max_attempts, w.retry_seconds
      FROM ${tx.A}webhooks w JOIN ${tx.A}webhook_deliveries d
        ON d.id = (SELECT x.id FROM ${tx.A}webhook_deliveries x WHERE x.webhook_id = w.id AND x.state = 'pending' AND x.next_at <= $1 ORDER BY x.next_at, x.id LIMIT 1)
     WHERE w.enabled = 1 AND NOT EXISTS (SELECT 1 FROM ${tx.A}webhook_deliveries b WHERE b.webhook_id = w.id AND b.state = 'pending' AND b.lease_until > $1)
     ORDER BY w.id <= $3, w.id LIMIT $2`, [tx.ts(nowMs), n, (await tx.get(`SELECT last_webhook FROM ${tx.A}webhook_cursor WHERE id = 1`))?.last_webhook ?? 0]);
  if ((await backend.tx({}, due)).length === 0) return [];                            // (no write transaction every two seconds for nothing)
  return backend.tx({ write: true }, async (tx) => {
    const rows = await due(tx);
    for (const r of rows) await tx.run(`UPDATE ${tx.A}webhook_deliveries SET lease_until = $2, attempts = $3 WHERE id = $1`, [r.id, tx.ts(leaseMs), r.attempts]);
    if (rows.length) await tx.run(`UPDATE ${tx.A}webhook_cursor SET last_webhook = $1 WHERE id = 1`, [rows.at(-1).webhook_id]);
    return rows;
  });
}

// the end of an attempt; r: { id, attempts, state, status, error, nextMs, nowMs } (nothing when another attempt has started since)
export async function webhookResult(tx, r) {
  // (SQLite3 keeps whole seconds: rounded up, or a wait of a second could be none)
  const next = tx.dialect === 'pg' ? r.nextMs : Math.ceil(r.nextMs / 1000) * 1000;
  const p = [r.id, r.attempts, r.state, r.status, r.error, tx.ts(next), tx.ts(r.nowMs)];
  if (tx.dialect === 'pg') return tx.get(`SELECT ${tx.A}webhook_result($1, $2::integer, $3, $4::integer, $5, $6, $7) AS n`, p);
  return tx.run(`UPDATE ${tx.A}webhook_deliveries SET state = $3, status = $4, error = $5, lease_until = NULL, next_at = $6, finished_at = CASE WHEN $3 <> 'pending' THEN $7 END
                  WHERE id = $1 AND attempts = $2 AND state = 'pending'`, p);
}

// the history: the finished deliveries that ended longer ago than the retention of their destination go, and all but the newest `keep` of each destination.  What waits stays,
// however old it is (the queue of a destination that is disabled).
export async function webhookPrune(tx, nowMs, keep) {
  if (tx.dialect === 'pg') { await tx.get(`SELECT ${tx.A}webhook_prune($1, $2::integer) AS n`, [tx.ts(nowMs), keep]); return; }
  for (const w of await tx.all(`SELECT id, retention_days FROM ${tx.A}webhooks`)) {
    await tx.run(`DELETE FROM ${tx.A}webhook_deliveries WHERE webhook_id = $1 AND state <> 'pending' AND finished_at < $2`, [w.id, tx.ts(nowMs - w.retention_days * 86400000)]);
    await tx.run(`DELETE FROM ${tx.A}webhook_deliveries WHERE id IN (SELECT id FROM ${tx.A}webhook_deliveries WHERE webhook_id = $1 AND state <> 'pending' ORDER BY id DESC LIMIT -1 OFFSET $2)`, [w.id, keep]);
  }
}

// /auth/*, /tokens: logging in and out, the session, TOTP, the password, API tokens (planning 3, 4).

import crypto from 'node:crypto';
import { ApiError, badRequest, forbidden, notFound, conflict } from '../errors.js';
import { shape, query, LIMIT, CURSOR } from '../validate.js';
import * as S from '../store.js';
import { hashPassword, verifyPassword, totpVerify, wrapSecret, unwrapSecret, base32, otpauthUri, randomToken, tokenText, tokenHash } from '../crypto.js';
import { newSession, cookieHeader, needsTotp, mayHaveSession, idleSeconds, forgetSession } from '../session.js';
import { reply } from '../http.js';
import { isGlobal } from '../perm.js';
import { absolute } from '../names.js';
import { requireGlobal, idParam, idCursor, page, clean } from './common.js';
import { lockNetwork, rateKey } from '../ratelimit.js';

const PASSWORD = { type: 'string', min: 12, max: 1024, noControl: false };

export function checkPassword(pw, name) {
  if ([...pw].length < 12) throw new ApiError(400, 'weak-password', 'the password must have at least 12 characters', { errors: [{ code: 'weak-password', severity: 'error', text: 'at least 12 characters', pointer: '/password' }] });
  if (pw.toLowerCase().includes(name.toLowerCase())) throw new ApiError(400, 'weak-password', 'the password must not contain the user name');
}

export const principalView = (p) => ({ id: p.id, kind: p.kind, name: p.name, display_name: p.display_name, email: p.email, disabled: p.disabled });

// a grant as the API shows it: the dataset by name, names absolute
export function grantView(app, g) {
  const ds = g.role === 'global_master' ? null : (app.datasetOfSchema(g.data_schema)?.name ?? g.data_schema);
  return {
    id: g.id, role: g.role, dataset: ds, zone: g.zone_name ? absolute(g.zone_name) : null, suffix: g.name_suffix ? absolute(g.name_suffix) : null,
    policy: g.policy ? policyView(g.policy) : undefined, via: g.via_name,
  };
}

export const policyView = (p) => ({
  id: p.id, name: p.name, allowed_types: p.allowed_types, allow_wildcard: p.allow_wildcard, allow_delegation: p.allow_delegation, allow_dname: p.allow_dname,
  apex_editable: p.apex_editable, ttl_min: p.ttl_min, ttl_max: p.ttl_max, max_rr: p.max_rr,
});

const secure = (app) => app.settings['public-origin'].startsWith('https:');
const clientText = (ctx) => `${ctx.ip} ${clean(ctx.req.headers['user-agent'] ?? '')}`.slice(0, 255);

// the failure of one login: counted per account and client network, and that network locked out of the account for a while once ten in a row have happened (15
// minutes, twice as long for every further failure, a day at most; ratelimit.js Lockouts).  The owner still gets in from another network (audit, 0.6.2: the lock
// used to be the account's, for everybody).  A locked network is told apart from a wrong password by nobody: both give the same answer.
function loginFailed(app, p, ip) {
  const { failed, until } = app.lockouts.fail(p.id, ip);
  if (until) app.log.warn(`auth: ${clean(p.name)} is locked from ${lockNetwork(ip)} after ${failed} failed logins`);
}

const invalid = () => new ApiError(401, 'invalid-credentials', 'the user name, the password or the code is wrong');

export async function login(ctx) {
  const { app } = ctx;
  const s = app.settings;
  const body = shape(ctx.body, {
    user: { type: 'string', required: true, min: 1, max: 255 },
    password: { type: 'string', required: true, min: 1, max: 1024, noControl: false },
    totp: { type: 'string', min: 6, max: 6, re: /^\d{6}$/ },
  });
  const origin = ctx.req.headers.origin;
  if (origin !== undefined && origin !== s['public-origin']) throw new ApiError(403, 'csrf', 'the Origin header does not name this site');
  // the pace of attempts: per address, and per user name from that address (web review W2-L1, 0.7).  A bucket of the name alone, shared by every
  // address, let anyone who knows a user name keep it empty and its owner out (a lockout DoS, which the per-network locks of 0.6.2 had removed);
  // now an address empties only its own buckets, and the owner signs in from another one.  Guesses from many addresses are held back by the
  // per-network locks of loginFailed().  (The name holds no control character: shape() refuses them, so "\n" cannot be part of it.)
  // (the address is its IPv4 address or its IPv6 /64, ratelimit.js rateKey: a host that takes a new address of its /64 for every try has the buckets of the /64; H7-A3)
  const rk = rateKey(ctx.ip);
  const wait = app.buckets.loginIp.take(rk) || app.buckets.loginUser.take(`${body.user.toLowerCase()}\n${rk}`);
  if (wait) throw new ApiError(429, 'rate-limited', 'too many login attempts', { headers: { 'Retry-After': String(wait) } });

  const found = await app.backend.tx({}, async (tx) => {
    const p = await S.principalByName(tx, body.user);
    if (!p || p.disabled || p.kind !== 'user') return null;
    await tx.setPrincipal(p.id);
    return { p, creds: await S.getCredentials(tx, p.id), grants: await S.effectiveGrants(tx, p.id) };
  });
  const now = app.now();
  const usable = found?.creds?.password_hash && mayHaveSession(found.p, found.creds, now) && !app.lockouts.locked(found.p.id, ctx.ip);
  // a name that does not exist, a disabled user, a locked one (from this network): the same work is done against the dummy hash
  const good = await verifyPassword(usable ? found.creds.password_hash : await app.dummyHash(), body.password);
  if (!usable || !good) {
    if (usable) loginFailed(app, found.p, ctx.ip);
    // (the name is logged when it is one of ours: what else was typed in the field may be a password)
    else app.log.warn(`auth: login refused for ${found ? clean(found.p.name) : 'an unknown or disabled user'} from ${ctx.ip}`);
    throw invalid();
  }
  const { p, creds, grants } = found;

  let wrapped;
  if (creds.totp_enabled) {
    if (!body.totp) throw new ApiError(401, 'totp-required', 'a TOTP code is needed');
    // M9: the codes of an account have one limit for all addresses, the one of /auth/totp: whoever is here knows the password, so a stranger cannot use it up
    const full = app.buckets.loginUser.take(`reauth:${p.id}`);
    if (full) throw new ApiError(429, 'rate-limited', 'too many code checks', { headers: { 'Retry-After': String(full) } });
    const sec = JSON.parse(unwrapSecret(app.key, p.id, creds.totp_secret) ?? 'null');
    const step = sec && totpVerify(Buffer.from(sec.s, 'hex'), body.totp, now / 1000, { lastStep: sec.u });
    if (step === null || step === undefined) {
      loginFailed(app, p, ctx.ip);
      throw invalid();
    }
    wrapped = wrapSecret(app.key, p.id, JSON.stringify({ s: sec.s, u: step }));
  }
  const enrolRequired = needsTotp(s, grants) && !creds.totp_enabled;
  const sess = await app.backend.tx({ principal: p.id, name: p.name, write: true }, async (tx) => {
    // R4-6: the password was checked against the hash of the first transaction; the session is made only while that is still the user's password and the user is not
    // disabled (an administrator's reset or disable in between wins, as if it had come first)
    if (!(await sameCredentials(tx, p.id, creds, null, 0, { totp: true }))) return null;
    // (a code that a concurrent login used first is refused like a used one: the step is advanced by compare-and-swap)
    if (!(await S.recordLoginSuccess(tx, p.id, wrapped, creds.totp_secret))) return null;
    await S.deleteExpiredSessions(tx, now, p.id);
    return newSession(app, tx, p.id, { totpOk: !enrolRequired, mfaOk: Boolean(creds.totp_enabled), client: clientText(ctx) });
  });
  if (!sess) {
    loginFailed(app, p, ctx.ip);
    throw invalid();
  }
  app.lockouts.succeed(p.id, ctx.ip);
  app.log.info(`auth: ${clean(p.name)} logged in from ${ctx.ip}`);
  return reply(200, {
    principal: principalView(p), csrf: sess.csrf, expires_at: new Date(sess.expires).toISOString(),
    totp: { enabled: creds.totp_enabled, enrollment_required: enrolRequired },
  }, { headers: { 'Set-Cookie': cookieHeader(sess.value, s['session-max'], secure(app)) } });
}

export async function logout(ctx) {
  const { app } = ctx;
  const body = shape(ctx.body ?? {}, { all: { type: 'bool' } });
  if (ctx.auth.kind !== 'session') throw new ApiError(400, 'no-session', 'there is no session to end');
  await ctx.db((tx) => (body.all ? S.deleteSessionsOf(tx, ctx.auth.principal.id) : S.deleteSession(tx, ctx.auth.idHash)), { write: true });
  forgetSession(app, ctx.auth.idHash);
  return reply(204, null, { headers: { 'Set-Cookie': cookieHeader('', 0, secure(app)) } });
}

export async function me(ctx) {
  const { app, auth } = ctx;
  const groups = await ctx.db((tx) => S.groupsOf(tx, auth.principal.id));
  const global = isGlobal(auth.grants);
  // a session that has not done the TOTP step: is the person to enrol (no TOTP yet) or to give the code (a sign-in with a provider, TOTP on)?
  const creds = auth.kind === 'session' ? await ctx.db((tx) => S.getCredentials(tx, auth.principal.id)) : undefined;
  const step = auth.kind === 'session' && !auth.totpOk ? (creds?.totp_enabled ? 'verify' : 'enrol') : null;
  const grantable = auth.grants.filter((g) => g.role === 'domain_master').map((g) => ({ dataset: app.datasetOfSchema(g.data_schema)?.name ?? g.data_schema, zone: absolute(g.zone_name) }));
  return {
    principal: principalView(auth.principal),
    groups,
    tenants: groups.filter((g) => g.tenant).map((g) => ({ id: g.id, name: g.name })),
    grants: auth.grants.map((g) => grantView(app, g)),
    capabilities: { global, manage_principals: global, manage_policies: global, create_zones: global, grant_on: grantable },
    session: auth.kind === 'session'
      ? {
        csrf: auth.csrf, totp_ok: auth.totpOk, ...(step ? { totp_step: step } : {}), expires_at: new Date(auth.sessionExpires).toISOString(), ...idleView(app, auth.idleChoice),
        // R4-3, R4-4: how TOTP enrolment and a new token prove the owner again: the password, or (no password) a sign-in younger than reauth_until
        reauth: creds?.password_hash ? 'password' : 'sign-in', signed_in_at: new Date(auth.sessionCreated).toISOString(),
        ...(creds?.password_hash ? {} : { reauth_until: new Date(auth.sessionCreated + RECENT_SIGNIN_MS).toISOString() }),
      }
      : { token: true, read_only: auth.readOnly },
  };
}

// the idle time of the person's sessions: the one in force (idle_timeout), what the person chose (null: the service's) and the longest it may choose (session-idle)
const idleView = (app, choice) => ({ idle_timeout: idleSeconds(app.settings, choice), idle_timeout_choice: choice, idle_timeout_max: app.settings['session-idle'] });

const IDLE_MIN = 60;

// PUT /auth/idle-timeout {"idle_timeout": seconds | null}: the person signs out after a shorter time without a request than the service's session-idle (null: the
// service's again).  Its own row only (the policies of preferences); 60 seconds to session-idle.  A value above a later, lower session-idle gives way to it.
export async function idleTimeout(ctx) {
  const { app, auth } = ctx;
  const max = app.settings['session-idle'];
  const body = shape(ctx.body, { idle_timeout: { type: 'int', required: true, nullable: true, min: IDLE_MIN } });
  const v = body.idle_timeout;
  if (v !== null && v > max) {
    throw new ApiError(400, 'bad-request', `/idle_timeout: at most the service's session-idle (${max} seconds)`, { errors: [{ code: 'bad-request', severity: 'error', text: `at most ${max} seconds`, pointer: '/idle_timeout' }] });
  }
  // (last_seen is moved with it: it is written only every quarter of the old idle time, so a much shorter new one could end the session at the next request)
  await ctx.db(async (tx) => {
    await S.setIdleTimeout(tx, auth.principal.id, v);
    await S.touchSession(tx, auth.idHash, app.now());
  }, { write: true });
  return idleView(app, v);
}

// A password check for the actions that ask for it again (disable TOTP, change the password).  It is a way to guess the password for whoever holds the session, so it
// has the limits of a login: the bucket of logins (5 a minute, a key of its own per principal) and the count of failures that locks the account from this network,
// and while that lock holds every check fails, as a login does (the same work against the dummy hash, the same answer; gemini audit F-36).
async function reauth(ctx, password) {
  const { app, auth } = ctx;
  const wait = app.buckets.loginUser.take(`reauth:${auth.principal.id}`);
  if (wait) throw new ApiError(429, 'rate-limited', 'too many password checks', { headers: { 'Retry-After': String(wait) } });
  const creds = await ctx.db((tx) => S.getCredentials(tx, auth.principal.id));
  const usable = creds?.password_hash && !app.lockouts.locked(auth.principal.id, ctx.ip);
  if (!(await verifyPassword(usable ? creds.password_hash : await app.dummyHash(), password)) || !usable) {
    if (usable) loginFailed(app, auth.principal, ctx.ip);
    throw forbidden('the password is wrong', 'wrong-password');
  }
  return creds;
}

// the code check of TOTP verify and disable while the account is locked from this network (F-36): it fails as a wrong code does, and is not counted
const codeLocked = (ctx) => ctx.app.lockouts.locked(ctx.auth.principal.id, ctx.ip);

// How old a sign-in may be for an account without a password to do what asks for the password again (R4-3, R4-4: TOTP enrolment, a new API token).
export const RECENT_SIGNIN_MS = 10 * 60 * 1000;

// R4-3, R4-4 (review of 2026-12-11): what makes a lasting credential (TOTP enrolment, an API token) asks the person to prove again that it is the account's owner, so
// that a stolen cookie is not enough: the password, with the limits of reauth(); an account that has none (it signs in with an identity provider) needs a session that
// was signed in less than RECENT_SIGNIN_MS ago (sessions.created_at: the time of the sign-in, which a session that replaces another keeps; session.js newSession).  A session from the future (a clock stepped back) is no
// recent one.  -> the credentials row the proof was checked against (for sameCredentials).
async function reauthAction(ctx, password) {
  const { app, auth } = ctx;
  const creds = await ctx.db((tx) => S.getCredentials(tx, auth.principal.id));
  if (creds?.password_hash) {
    if (password === undefined) throw new ApiError(400, 'bad-request', 'password is required: this asks for the password again', { errors: [{ code: 'bad-request', severity: 'error', text: 'this field is required', pointer: '/password' }] });
    return reauth(ctx, password);
  }
  if (password !== undefined) throw badRequest('this account has no password: leave password out (a sign-in less than 10 minutes old is needed instead)', '/password');
  const age = app.now() - auth.sessionCreated;
  if (!(age >= 0 && age < RECENT_SIGNIN_MS)) throw forbidden('sign in again: this needs a sign-in less than 10 minutes old', 'reauth-required');
  return creds ?? null;
}

// R4-6 (review of 2026-12-11): inside the transaction that commits an authenticated action, under the lock of the principal's credential state (store.js
// lockCredentials): is the state still the one the action was authenticated against?  The principal exists and is not disabled; its password (hash and time of the
// change) and its linked identity are those of `seen`; and, with `idHash`, the session the request came with is still there (a reset, a disable, a TOTP reset or a
// change of the link deletes it).  With `totp` (a login, the sign-in with a provider), the TOTP state too: whether it is on and its secret (a confirmation by the owner
// in between ends every session made by the password alone, R3 js-server#4, and the session about to be written was judged by the old state: whether the step is
// needed, whether a code was asked).  false: refuse as a failed authentication, and write nothing.
export async function sameCredentials(tx, id, seen, idHash = null, nowMs = 0, { totp = false } = {}) {
  await S.lockCredentials(tx, [id]);
  const p = await S.getPrincipal(tx, id);
  if (!p || p.disabled) return false;
  const c = await S.getCredentials(tx, id);
  for (const k of ['password_hash', 'password_changed_at', 'oidc_issuer', 'oidc_subject']) if ((c?.[k] ?? null) !== (seen?.[k] ?? null)) return false;
  // (the secret only when TOTP was on: with it off, a pending enrolment of the user's own in another session changes it and is no reason to refuse; with it on, the
  // step a concurrent login or verify advanced makes this code a used one, as recordLoginSuccess judges too)
  if (totp && (Boolean(c?.totp_enabled) !== Boolean(seen?.totp_enabled) || (seen?.totp_enabled && (c?.totp_secret ?? null) !== (seen?.totp_secret ?? null)))) return false;
  return idHash === null || Boolean(await S.lookupSession(tx, idHash, nowMs));
}

// the refusal of an authenticated action whose credential state changed before its commit (sameCredentials): a password that was checked is no longer the
// password; a session is no longer one
const stateChanged = (checkedPassword) => (checkedPassword ? forbidden('the password is wrong', 'wrong-password')
  : new ApiError(401, 'unauthenticated', 'the credential is not valid', { headers: { 'WWW-Authenticate': 'Bearer realm="karidns"' } }));

export async function totp(ctx) {
  const { app, auth } = ctx;
  const body = shape(ctx.body, {
    action: { type: 'string', required: true, values: ['enroll', 'confirm', 'verify', 'disable'] },
    code: { type: 'string', min: 6, max: 6, re: /^\d{6}$/ },
    password: { type: 'string', min: 1, max: 1024, noControl: false },
  });
  const id = auth.principal.id;
  const creds = await ctx.db((tx) => S.getCredentials(tx, id));
  // TOTP is a second step for a login with a password, or with a linked identity (F-17: the sign-in with a provider asks for it too)
  if (!creds?.password_hash && !creds?.oidc_issuer) throw conflict('this user has no password and no linked identity: TOTP is a second step for those', 'no-password');

  if (body.action === 'enroll') {
    if (creds.totp_enabled) throw conflict('TOTP is on already: disable it first', 'totp-enabled');
    const seen = await reauthAction(ctx, body.password);
    const secret = crypto.randomBytes(20);
    await ctx.db(async (tx) => {
      if (!(await sameCredentials(tx, id, seen, auth.idHash, app.now()))) throw stateChanged(Boolean(seen?.password_hash));
      await S.setTotp(tx, id, wrapSecret(app.key, id, JSON.stringify({ s: secret.toString('hex'), u: -1 })), false);
    }, { write: true });
    const b32 = base32(secret);
    return { secret: b32, uri: otpauthUri('KariDNS', auth.principal.name, b32), message: 'confirm with a code: {"action":"confirm","code":"123456"}' };
  }

  if (body.action === 'confirm') {
    if (creds.totp_enabled) throw conflict('TOTP is on already', 'totp-enabled');
    if (!body.code) throw new ApiError(400, 'bad-request', 'code is required', { errors: [{ code: 'bad-request', severity: 'error', text: 'this field is required', pointer: '/code' }] });
    const sec = creds.totp_secret && JSON.parse(unwrapSecret(app.key, id, creds.totp_secret) ?? 'null');
    if (!sec) throw conflict('there is no pending enrolment: enrol first', 'no-enrolment');
    // R4-3: the confirmation ends every other session of the user, so a stolen cookie of a session before the TOTP step must not be enough for it (the owner would be
    // locked out): the password again, or a recent sign-in
    const seen = await reauthAction(ctx, body.password);
    const step = totpVerify(Buffer.from(sec.s, 'hex'), body.code, app.now() / 1000);
    if (step === null) throw forbidden('the code is wrong', 'wrong-code');
    // the session is replaced by one that has done the second step (the old id is worthless from now on), and so are the others of this user, as a disable does: a session that
    // the password alone made (one of a thief, made before the owner turned TOTP on) did not do the step, and must not go on once TOTP is on (R3 js-server#4)
    const sess = await ctx.db(async (tx) => {
      // (the secret confirmed must still be the pending one: another enrolment in between makes this code one of an old secret)
      if (!(await sameCredentials(tx, id, seen, auth.idHash, app.now())) || (await S.getCredentials(tx, id))?.totp_secret !== creds.totp_secret) throw stateChanged(Boolean(seen?.password_hash));
      await S.setTotp(tx, id, wrapSecret(app.key, id, JSON.stringify({ s: sec.s, u: step })), true);
      await S.deleteSessionsOf(tx, id);
      return newSession(app, tx, id, { totpOk: true, mfaOk: true, client: clientText(ctx), signedInMs: auth.sessionCreated });
    }, { write: true });
    return reply(200, { csrf: sess.csrf, expires_at: new Date(sess.expires).toISOString(), totp: { enabled: true, enrollment_required: false } },
      { headers: { 'Set-Cookie': cookieHeader(sess.value, app.settings['session-max'], secure(app)) } });
  }

  // verify: the code of a user whose TOTP is on, for a session that has not done the step (a sign-in with a provider cannot ask for the code on the way: the answer of the
  // provider is a redirect).  The session is replaced by one that has done it, like a confirmation does.
  if (body.action === 'verify') {
    if (!creds.totp_enabled) throw conflict('TOTP is not on', 'totp-disabled');
    if (auth.totpOk) return { csrf: auth.csrf, expires_at: new Date(auth.sessionExpires).toISOString(), totp: { enabled: true, enrollment_required: false } };
    if (!body.code) throw new ApiError(400, 'bad-request', 'code is required', { errors: [{ code: 'bad-request', severity: 'error', text: 'this field is required', pointer: '/code' }] });
    const wait = app.buckets.loginUser.take(`reauth:${id}`);
    if (wait) throw new ApiError(429, 'rate-limited', 'too many code checks', { headers: { 'Retry-After': String(wait) } });
    if (codeLocked(ctx)) throw forbidden('the code is wrong', 'wrong-code');
    const sec = JSON.parse(unwrapSecret(app.key, id, creds.totp_secret) ?? 'null');
    const step = sec && totpVerify(Buffer.from(sec.s, 'hex'), body.code, app.now() / 1000, { lastStep: sec.u });
    if (step === null || step === undefined) {
      loginFailed(app, auth.principal, ctx.ip);
      throw forbidden('the code is wrong', 'wrong-code');
    }
    const sess = await ctx.db(async (tx) => {
      // (R4-6: a reset of the password, a disable or the end of this session between the code check and here wins: no new session after it)
      if (!(await sameCredentials(tx, id, creds, auth.idHash, app.now()))) return null;
      // (the step advances by compare-and-swap, as for a login: F-37)
      if (!(await S.recordLoginSuccess(tx, id, wrapSecret(app.key, id, JSON.stringify({ s: sec.s, u: step })), creds.totp_secret))) return null;
      await S.deleteSession(tx, auth.idHash);
      return newSession(app, tx, id, { totpOk: true, mfaOk: true, client: clientText(ctx), signedInMs: auth.sessionCreated });
    }, { write: true });
    if (!sess) {
      loginFailed(app, auth.principal, ctx.ip);
      throw forbidden('the code is wrong', 'wrong-code');
    }
    app.lockouts.succeed(id, ctx.ip);
    return reply(200, { csrf: sess.csrf, expires_at: new Date(sess.expires).toISOString(), totp: { enabled: true, enrollment_required: false } },
      { headers: { 'Set-Cookie': cookieHeader(sess.value, app.settings['session-max'], secure(app)) } });
  }

  // disable: the password (where there is one) and a current code, and only where no rule makes it mandatory
  if (!creds.totp_enabled) throw conflict('TOTP is not on', 'totp-disabled');
  if (needsTotp(app.settings, auth.grants)) throw forbidden('TOTP is required for this user by the configuration (require-totp)', 'totp-required-by-policy');
  if (!body.code || (creds.password_hash && !body.password)) throw new ApiError(400, 'bad-request', creds.password_hash ? 'password and code are required' : 'code is required');
  if (creds.password_hash) {
    await reauth(ctx, body.password);
  } else {
    const wait = app.buckets.loginUser.take(`reauth:${id}`);
    if (wait) throw new ApiError(429, 'rate-limited', 'too many code checks', { headers: { 'Retry-After': String(wait) } });
    if (codeLocked(ctx)) throw forbidden('the code is wrong', 'wrong-code');
  }
  const sec = JSON.parse(unwrapSecret(app.key, id, creds.totp_secret) ?? 'null');
  if (!sec || totpVerify(Buffer.from(sec.s, 'hex'), body.code, app.now() / 1000, { lastStep: sec.u }) === null) {
    loginFailed(app, auth.principal, ctx.ip);
    throw forbidden('the code is wrong', 'wrong-code');
  }
  await ctx.db(async (tx) => {
    // (R4-6, as for a password change: a reset or disable that came between the password check and this one wins)
    if (!(await sameCredentials(tx, id, creds, auth.idHash, app.now()))) throw stateChanged(Boolean(creds.password_hash));
    await S.setTotp(tx, id, null, false);
    await S.deleteSessionsOf(tx, id, auth.idHash);
    await S.clearSessionMfa(tx, auth.idHash);
  }, { write: true });
  return { totp: { enabled: false } };
}

export async function password(ctx) {
  const { app, auth } = ctx;
  const body = shape(ctx.body, { current: { type: 'string', required: true, min: 1, max: 1024, noControl: false }, new: { ...PASSWORD, required: true }, all: { type: 'bool' }, tokens: { type: 'bool' } });
  checkPassword(body.new, auth.principal.name);
  const seen = await reauth(ctx, body.current);
  const hash = await hashPassword(body.new, { ln: app.settings['scrypt-ln'] });
  const id = auth.principal.id;
  // The session that made the change is replaced by a new one, as a TOTP confirmation does (R3, H7-A1): a cookie that was taken with the old password does not outlive it.
  // The other sessions end too unless `all` is false (the default is yes; the GUI sends what its box says).  The API tokens are revoked too unless `tokens` is false
  // (R4-4, review of 2026-12-11: a token made by whoever had the old password must not outlive it; before, they stayed unless asked).  The lockouts of other networks
  // stay (H7-A2: the lock of an account from the network of an attacker is the account's defence; the network the owner is on has none, the password check just passed).
  const sess = await ctx.db(async (tx) => {
    // R4-6: the scrypt above takes time; a reset by an administrator (or another change) in between is not overwritten: this one is refused as with a wrong password
    if (!(await sameCredentials(tx, id, seen, auth.idHash, app.now()))) throw stateChanged(true);
    await S.setPassword(tx, id, hash, app.now());
    if (body.all ?? true) await S.deleteSessionsOf(tx, id);
    else await S.deleteSession(tx, auth.idHash);
    if (body.tokens ?? true) await S.revokeTokensOf(tx, id, app.now());
    // (it has done the second step as much as the session it replaces did: the new password is no second factor, and no reason to lose the one that was shown)
    return newSession(app, tx, id, { totpOk: true, mfaOk: auth.mfaOk, client: clientText(ctx), signedInMs: auth.sessionCreated });
  }, { write: true });
  return reply(200, { password: 'changed', csrf: sess.csrf, expires_at: new Date(sess.expires).toISOString() },
    { headers: { 'Set-Cookie': cookieHeader(sess.value, app.settings['session-max'], secure(app)) } });
}

// ---------------------------------------------------------------------------------------------------------------------------------- tokens
export async function tokensList(ctx) {
  const q = query(ctx.query, { limit: LIMIT, cursor: CURSOR, principal: { type: 'int', min: 1, max: 999999999999999 }, all: { type: 'bool' } });
  const limit = q.limit ?? 100;
  const self = ctx.auth.principal.id;
  let principalId = q.principal ?? self;
  if (q.all) { requireGlobal(ctx); principalId = null; } else if (principalId !== self) requireGlobal(ctx);
  const rows = await ctx.db((tx) => S.listTokens(tx, { principalId, after: idCursor(q.cursor), limit }));
  const p = page(rows, limit, (t) => ({ i: t.id }));
  return { tokens: p.items, next_cursor: p.next_cursor };
}

export async function tokenCreate(ctx) {
  const { app, auth } = ctx;
  const body = shape(ctx.body, {
    name: { type: 'string', required: true, min: 1, max: 255 },
    read_only: { type: 'bool' },
    days: { type: 'int', min: 1, max: 365 },
    principal: { type: 'int', min: 1, max: 999999999999999 },
    password: { type: 'string', min: 1, max: 1024, noControl: false },
  });
  const principalId = body.principal ?? auth.principal.id;
  if (principalId !== auth.principal.id) requireGlobal(ctx);
  // R4-4 (review of 2026-12-11): a token lives up to 365 days and has no TOTP step, so making one asks for the password again (or a recent sign-in), as TOTP enrolment does
  const seen = await reauthAction(ctx, body.password);
  const secret = randomToken(32);
  const now = app.now();
  const id = await ctx.db(async (tx) => {
    // R4-6: the target's state is locked too (a disable of it waits, and then revokes this token); both at once, in the order of the ids
    await S.lockCredentials(tx, [principalId, auth.principal.id]);
    if (!(await sameCredentials(tx, auth.principal.id, seen, auth.idHash, now))) throw stateChanged(Boolean(seen?.password_hash));
    if (principalId !== auth.principal.id) {
      const p = await S.getPrincipal(tx, principalId);
      if (!p) throw notFound('no such principal');
      if (p.kind !== 'user') throw conflict('only a user signs in, so only a user has tokens', 'not-a-user');       // (a token of a group would be a login nobody can account for)
      if (p.disabled) throw conflict('this user is disabled: a token of it would not work, and would work again when it is enabled', 'disabled');
    }
    return S.createToken(tx, { principalId, name: body.name, secretHash: tokenHash(secret), readOnly: body.read_only ?? false, createdMs: now, expiresMs: now + (body.days ?? 90) * 86400000 });
  }, { write: true });
  const t = await ctx.db((tx) => S.getToken(tx, id));
  return reply(201, { token: tokenText(id, secret), info: t, message: 'this is the only time the token is shown' });
}

export async function tokenRevoke(ctx) {
  const id = idParam(ctx);
  const t = await ctx.db((tx) => S.getToken(tx, id));
  if (!t || (t.principal_id !== ctx.auth.principal.id && !isGlobal(ctx.auth.grants))) throw notFound('no such token');
  await ctx.db((tx) => S.revokeToken(tx, id, ctx.app.now()), { write: true });
  return reply(204, null);
}


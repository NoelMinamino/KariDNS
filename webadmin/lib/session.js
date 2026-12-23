// Who is asking?  A request carries a session cookie (a browser) or a bearer token (automation), never both.  This file finds the
// session or the token, checks the CSRF token and the Origin of an unsafe request that carries a cookie, loads the principal and its effective grants (once,
// for the whole request) and says what the credential may do (a read-only token, a session that has not done its TOTP step yet).

import { ApiError } from './errors.js';
import { parseToken, tokenHash, sessionHash, csrfToken, csrfHash, safeEqual, randomToken } from './crypto.js';
import * as S from './store.js';
import { isGlobal } from './perm.js';
import { rateKey } from './ratelimit.js';

export const COOKIE = 'karidns_session';
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function parseCookies(header) {
  const out = {};
  for (const part of String(header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

// the Set-Cookie value that makes the browser keep (or, with maxAge 0, forget) the session
export function cookieHeader(value, maxAgeSec, secure) {
  return `${COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/api/; Max-Age=${maxAgeSec}${secure ? '; Secure' : ''}`;
}

// a new session of a principal: the cookie value (the only time it exists in clear text on our side), the CSRF token, the row.  created_at is the time of the sign-in:
// now for a login and a sign-in with a provider; a session that replaces another (the TOTP step, a TOTP confirmation, a password change) passes the sign-in time of the
// one it replaces as signedInMs, so that replacing a session does not make a sign-in recent again (R4-3, R4-4: the 10 minutes of an account without a password)
export async function newSession(app, tx, principalId, { totpOk, mfaOk = false, client, signedInMs }) {
  const value = randomToken(32);
  const token = csrfToken(value);
  const now = app.now();
  const expires = now + app.settings['session-max'] * 1000;
  await S.createSession(tx, { idHash: sessionHash(value), principalId, csrfHash: csrfHash(token), createdMs: signedInMs ?? now, lastSeenMs: now, expiresMs: expires, totpOk, mfaOk, client: client.slice(0, 255) });
  return { value, csrf: token, expires };
}

// May this principal get a session at all?  A user, not disabled, whose account is not locked (the lock that failed logins make).  The password login and the OpenID Connect
// sign-in ask this one function (plan section 10: one place for "a principal may get a session").
export const mayHaveSession = (principal, creds, nowMs) => Boolean(principal) && !principal.disabled && principal.kind === 'user' && !(creds?.locked_until && creds.locked_until > nowMs);

// does this principal have to use TOTP?  (A-10: every global master, or every user, or nobody: `require-totp`)
export function needsTotp(settings, grants) {
  const mode = settings['require-totp'];
  return mode === 'all' || (mode === 'global' && isGlobal(grants));
}

// the idle time of a session in seconds: the service's session-idle, or the shorter time the user chose on its account screen (preferences; a choice above
// session-idle, left from before a SIGHUP lowered it, gives way to session-idle)
export const idleSeconds = (settings, choice) => (choice ? Math.min(settings['session-idle'], choice) : settings['session-idle']);

// the cookie of a session that ends (a logout) is no longer one that worked lately
export const forgetSession = (app, idHash) => app.recentAuth.delete(`s:${idHash.toString('hex')}`);

// 403 session-only: what a token may not do, a login session may (routes.js sessionOnly, and the handlers whose refusal depends on the body: a grant or a membership that
// gives global power, R4-2)
export const sessionOnly = () => new ApiError(403, 'session-only', 'this needs a login session, not a token');

export const unauthenticated = (detail, code = 'unauthenticated') => new ApiError(401, code, detail, { headers: { 'WWW-Authenticate': 'Bearer realm="karidns"' } });

// Sets ctx.auth = { kind, principal, grants, totpOk, readOnly, session | tokenId } or throws.  route: { unsafe check is by method; preTotp: allowed before the TOTP step }
export async function authenticate(app, ctx, route) {
  const { req } = ctx;
  const cookie = parseCookies(req.headers.cookie)[COOKIE];
  const authz = req.headers.authorization;
  if (cookie && authz) throw new ApiError(400, 'both-credentials', 'send either the session cookie or a bearer token, not both');
  if (!cookie && !authz) throw unauthenticated('a session cookie or a bearer token is required');
  const now = app.now();
  // The pace of bad credentials, per client (an IPv4 address, an IPv6 /64): a failure takes a token (failed()), and a client that has none left is refused here, before the
  // database is asked (js-server#3, R3: a flood of made-up cookies and tokens cost a transaction each).  Good credentials take nothing, so only a client that has just
  // failed too often, or a network that shares its address with such a client, waits.
  const key = `auth:${rateKey(ctx.ip)}`;
  // (what the credential is called in app.recentAuth: the hash of the cookie, or the id and the hash of the secret of the token)
  const m = authz && /^Bearer (\S{1,200})$/.exec(authz);
  const t = m && parseToken(m[1]);
  const idHash = cookie && sessionHash(cookie);
  const known = authz ? (t && `t:${t.id}:${tokenHash(t.secret).toString('hex')}`) : `s:${idHash.toString('hex')}`;
  const tooMany = (wait) => new ApiError(429, 'rate-limited', 'too many requests with bad credentials', { headers: { 'Retry-After': String(wait) } });
  // ... but a credential that worked in the last minute goes on to the database although the client has no token left (a made-up cookie from the same NAT or /64 must not
  // lock the real users out; the database still decides, and a refusal there takes a token and forgets the credential).  Every other request waits here, as before.
  const pre = app.buckets.loginIp.peek(key);
  if (pre && !(known && app.recentAuth.has(known))) throw tooMany(pre);
  const failed = () => {
    if (known) app.recentAuth.delete(known);
    const wait = app.buckets.loginIp.take(key);
    return wait ? tooMany(wait) : unauthenticated('the credential is not valid');
  };

  if (authz) {
    if (!t) throw failed();
    const found = await app.backend.tx({}, async (tx) => {
      const row = await S.lookupToken(tx, t.id, tokenHash(t.secret), now);
      if (!row) return null;
      await tx.setPrincipal(row.principal_id);
      return { row, principal: await S.getPrincipal(tx, row.principal_id), grants: await S.effectiveGrants(tx, row.principal_id) };
    });
    if (!found || !found.principal || found.principal.disabled) throw failed();
    app.recentAuth.add(known);
    if (found.row.read_only && !SAFE.has(req.method)) throw new ApiError(403, 'read-only-token', 'this token can only read');
    if (route.sessionOnly) throw sessionOnly();
    ctx.auth = { kind: 'token', principal: found.principal, grants: found.grants, totpOk: true, readOnly: found.row.read_only, tokenId: t.id };
    app.background(() => app.backend.tx({ principal: found.principal.id, name: found.principal.name, write: true }, (tx) => S.touchToken(tx, t.id, now)));
    return;
  }

  const found = await app.backend.tx({}, async (tx) => {
    const row = await S.lookupSession(tx, idHash, now);
    if (!row) return null;
    await tx.setPrincipal(row.principal_id);
    const grants = await S.effectiveGrants(tx, row.principal_id);
    // js-server#4 (R3): `totp_ok` was fixed at the sign-in, but `require-totp` is read again on SIGHUP and a grant may be made later (a user promoted to global master).
    // Whether the step is still owed is judged at every request, from what THIS session did (`mfa_ok`: it passed a TOTP code, or a provider that answers for the second
    // factor), not from what the account has now: a password-only session of a user who turned TOTP on in another tab later, or who was linked to a mfa = idp provider later,
    // has the standing of one that has to enrol, as a new sign-in would give it.  (A bearer token has no interactive TOTP step and stays exempt, as docs/karidns-api.md says:
    // a login session made it, and a token is no way to a route that needs a session.)
    return { row, principal: await S.getPrincipal(tx, row.principal_id), grants, idleChoice: await S.getIdleTimeout(tx, row.principal_id), owed: row.totp_ok && needsTotp(app.settings, grants) };
  });
  // the idle time is checked here (the row's expires_at is the absolute end): last_seen alone is written on requests, and the audit log ignores that.  It is the
  // shorter of session-idle and the user's own choice, taken at every request: a SIGHUP that lowers session-idle, or a new choice, holds from the next request on
  const idleMs = found ? idleSeconds(app.settings, found.idleChoice) * 1000 : 0;
  if (!found || !found.principal || found.principal.disabled || found.row.last_seen + idleMs < now) throw failed();
  app.recentAuth.add(known);
  checkCsrf(app, req, cookie, found.row.csrf_hash);
  const totpOk = found.row.totp_ok && !(found.owed && !found.row.mfa_ok);
  if (!totpOk && !route.preTotp) throw new ApiError(403, 'totp-required', 'this session has not done the TOTP step: enrol or confirm at /api/v1/auth/totp first');
  ctx.auth = {
    kind: 'session', principal: found.principal, grants: found.grants, totpOk, readOnly: false, idHash, cookie, mfaOk: found.row.mfa_ok, csrf: csrfToken(cookie), sessionExpires: found.row.expires,
    sessionCreated: found.row.created, idleChoice: found.idleChoice,
  };
  // last_seen is written at most once a minute (every quarter of the idle time where that is short): the audit log ignores it, but the database is not asked on
  // every request.  The GUI ends its countdown that much early (ui/js/session.js leadTimes).
  if (found.row.last_seen + Math.min(60000, idleMs / 4) < now) {
    app.background(() => app.backend.tx({ principal: found.principal.id, name: found.principal.name, write: true }, (tx) => S.touchSession(tx, idHash, now)));
  }
}

// an unsafe request that carries a session cookie: the Origin is this site and the CSRF token is the one of the session (hash: what the session keeps of it)
export function checkCsrf(app, req, cookie, hash) {
  if (SAFE.has(req.method)) return;
  const origin = req.headers.origin;
  const want = app.settings['public-origin'];
  if (!origin || origin !== want) throw new ApiError(403, 'csrf', 'the Origin header does not name this site');
  const given = req.headers['x-karidns-csrf'];
  if (typeof given !== 'string' || !safeEqual(csrfHash(given), hash) || !safeEqual(csrfToken(cookie), given)) throw new ApiError(403, 'csrf', 'the X-KariDNS-CSRF header is missing or wrong');
}

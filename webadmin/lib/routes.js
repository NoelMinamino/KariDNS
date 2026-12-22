// The route table of /api/v1.  Paths are relative to /api/v1.  auth: 'none' needs no credential; the rest needs a session or a token.  preTotp: a
// session that has not done its TOTP step yet may call it.  sessionOnly: a token may not (it would make tokens that make tokens; R4-2, review of 2026-12-11: nor make
// principals, set passwords, reset TOTP or link identities, which would let a stolen token make a login of its own).  Some routes refuse a token only for some bodies, in
// their handlers (three routes): POST /grants with the role global_master, POST /principals/:id/members to a group that holds one and PATCH /principals/:id that enables again a
// principal that holds one (sessionOnlyFor; R4-2).  bucket: one more rate limit of
// app.buckets per principal, after rate-api and rate-write (the reloads: rate-reload).  idn: the fields that hold names (idn.js); preIdn: the route's coarse
// authorization, run before the names of the body are converted (gemini audit F-10: the conversion is a tool run, and costs nothing to a principal the route refuses).

import * as auth from './handlers/auth.js';
import * as oidc from './handlers/oidc.js';
import * as admin from './handlers/admin.js';
import * as zones from './handlers/zones.js';
import * as write from './handlers/write.js';
import * as versions from './handlers/versions.js';
import * as templates from './handlers/templates.js';
import * as webhooks from './handlers/webhooks.js';
import { IMPORT_MS } from './http.js';
import { dataset, zoneParam, zoneGrants, requireGlobal } from './handlers/common.js';
import { ZONE_TEXT_LIMIT as ZIP } from './changes.js';           // a zone text travels in a JSON string: 16 MiB, received within 5 minutes

// a zone of the path that the principal has no grant on: 404 (as the handler would answer it)
const zoneScope = (ctx) => { zoneGrants(ctx, dataset(ctx), zoneParam(ctx)); };

export const ROUTES = [
  { method: 'GET', path: '/health', auth: 'none', handler: zones.health },
  { method: 'GET', path: '/version', handler: zones.version },
  { method: 'GET', path: '/idn', handler: zones.idn },

  { method: 'POST', path: '/auth/login', auth: 'none', bodyLimit: 16384, handler: auth.login },
  { method: 'POST', path: '/auth/logout', preTotp: true, sessionOnly: true, handler: auth.logout },
  { method: 'GET', path: '/auth/me', preTotp: true, handler: auth.me },
  { method: 'POST', path: '/auth/totp', preTotp: true, sessionOnly: true, handler: auth.totp },
  { method: 'POST', path: '/auth/password', sessionOnly: true, handler: auth.password },
  { method: 'PUT', path: '/auth/idle-timeout', sessionOnly: true, handler: auth.idleTimeout },
  { method: 'GET', path: '/auth/providers', auth: 'none', handler: oidc.providers },
  { method: 'GET', path: '/auth/oidc/:name/start', auth: 'none', handler: oidc.start },
  { method: 'GET', path: '/auth/oidc/:name/callback', auth: 'none', handler: oidc.callback },

  { method: 'GET', path: '/tokens', handler: auth.tokensList },
  { method: 'POST', path: '/tokens', sessionOnly: true, handler: auth.tokenCreate },
  { method: 'DELETE', path: '/tokens/:id', handler: auth.tokenRevoke },

  { method: 'GET', path: '/principals', handler: admin.principalsList },
  { method: 'POST', path: '/principals', sessionOnly: true, handler: admin.principalCreate },
  { method: 'GET', path: '/principals/:id', handler: admin.principalGet },
  { method: 'PATCH', path: '/principals/:id', sessionOnlyFor: 'enabling again a principal that holds global_master', handler: admin.principalUpdate },
  { method: 'DELETE', path: '/principals/:id', handler: admin.principalDelete },
  { method: 'PUT', path: '/principals/:id/password', sessionOnly: true, handler: admin.principalPassword },
  { method: 'POST', path: '/principals/:id/credentials', sessionOnly: true, handler: admin.principalCredentials },
  { method: 'PUT', path: '/principals/:id/oidc', sessionOnly: true, handler: admin.principalOidcPut },
  { method: 'DELETE', path: '/principals/:id/oidc', sessionOnly: true, handler: admin.principalOidcDelete },
  { method: 'GET', path: '/principals/:id/members', handler: admin.membersList },
  { method: 'POST', path: '/principals/:id/members', sessionOnlyFor: 'a group that holds global_master', handler: admin.memberAdd },
  { method: 'DELETE', path: '/principals/:id/members/:mid', handler: admin.memberRemove },

  { method: 'GET', path: '/rr-policies', handler: admin.policiesList },
  { method: 'POST', path: '/rr-policies', handler: admin.policyCreate },
  { method: 'GET', path: '/rr-policies/:id', handler: admin.policyGet },
  { method: 'PATCH', path: '/rr-policies/:id', handler: admin.policyUpdate },
  { method: 'DELETE', path: '/rr-policies/:id', handler: admin.policyDelete },

  { method: 'GET', path: '/grants', idn: { query: ['zone'] }, handler: admin.grantsList },
  { method: 'POST', path: '/grants', idn: { body: ['zone', 'suffix'], warnings: true }, preIdn: admin.grantCreateAllowed, sessionOnlyFor: 'role global_master', handler: admin.grantCreate },
  { method: 'DELETE', path: '/grants/:id', handler: admin.grantDelete },

  { method: 'GET', path: '/datasets', handler: zones.datasets },
  { method: 'GET', path: '/datasets/:ds/zones', idn: { query: ['prefix', 'contains'] }, handler: zones.zonesList },
  { method: 'GET', path: '/datasets/:ds/zones/:zone', handler: zones.zoneGet },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/rrsets', idn: { query: ['name', 'from', 'contains'] }, handler: zones.rrsetsList },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/export', handler: zones.zoneExport },

  { method: 'POST', path: '/datasets/:ds/zones', bodyLimit: ZIP, readTimeoutMs: IMPORT_MS, idn: { body: ['name', 'rrsets.*.name'], warnings: true }, preIdn: requireGlobal, handler: write.zoneCreate },
  { method: 'PATCH', path: '/datasets/:ds/zones/:zone', handler: write.zonePatch },
  { method: 'DELETE', path: '/datasets/:ds/zones/:zone', handler: write.zoneDelete },
  { method: 'PATCH', path: '/datasets/:ds/zones/:zone/rrsets', idn: { body: ['rrsets.*.name'], warnings: true }, preIdn: zoneScope, handler: write.rrsetsPatch },
  { method: 'POST', path: '/datasets/:ds/zones/:zone/import', bodyLimit: ZIP, readTimeoutMs: IMPORT_MS, handler: write.importZone },
  { method: 'POST', path: '/datasets/:ds/zones/:zone/reload', bucket: 'reload', handler: write.reloadZone },
  { method: 'POST', path: '/datasets/:ds/reload', bucket: 'reload', handler: write.reloadAll },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/metadata', handler: write.metadataList },
  { method: 'PUT', path: '/datasets/:ds/zones/:zone/metadata/:kind', handler: write.metadataPut },
  { method: 'DELETE', path: '/datasets/:ds/zones/:zone/metadata/:kind', handler: write.metadataDelete },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/dnssec', handler: write.dnssecGet },
  { method: 'POST', path: '/datasets/:ds/zones/:zone/dnssec/requests', handler: write.dnssecRequest },

  { method: 'GET', path: '/datasets/:ds/zones/:zone/versions', handler: versions.list },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/versions/:n', handler: versions.get },
  { method: 'GET', path: '/datasets/:ds/zones/:zone/versions/:n/diff', handler: versions.diff },
  { method: 'POST', path: '/datasets/:ds/zones/:zone/versions/:n/rollback', handler: versions.rollback },
  { method: 'POST', path: '/datasets/:ds/zones/:zone/apply-template', handler: templates.applyTemplate },

  { method: 'GET', path: '/templates', handler: templates.list },
  { method: 'POST', path: '/templates', idn: { body: ['records.*.owner'], warnings: true }, preIdn: requireGlobal, handler: templates.create },
  { method: 'GET', path: '/templates/:id', handler: templates.get },
  { method: 'PATCH', path: '/templates/:id', idn: { body: ['records.*.owner'], warnings: true }, preIdn: requireGlobal, handler: templates.update },
  { method: 'DELETE', path: '/templates/:id', handler: templates.remove },
  { method: 'POST', path: '/templates/:id/validate', handler: templates.validate },

  // 0.8: a session for all of them: a stolen token must not send the changes of the zones elsewhere, nor learn where they go
  { method: 'GET', path: '/webhooks', sessionOnly: true, handler: webhooks.list },
  { method: 'POST', path: '/webhooks', sessionOnly: true, handler: webhooks.create },
  { method: 'GET', path: '/webhooks/:id', sessionOnly: true, handler: webhooks.get },
  { method: 'PATCH', path: '/webhooks/:id', sessionOnly: true, handler: webhooks.update },
  { method: 'DELETE', path: '/webhooks/:id', sessionOnly: true, handler: webhooks.remove },
  { method: 'POST', path: '/webhooks/:id/secret', sessionOnly: true, handler: webhooks.rotateSecret },
  { method: 'GET', path: '/webhooks/:id/deliveries', sessionOnly: true, handler: webhooks.deliveries },
  { method: 'POST', path: '/webhooks/:id/test', sessionOnly: true, handler: webhooks.test },

  { method: 'GET', path: '/audit', idn: { query: ['zone'] }, handler: zones.auditList },
  { method: 'GET', path: '/servers', handler: zones.serversList },
];

// 0.7: a zone in the path may be written in Unicode (idn.js); the A-labels reach the handler
for (const r of ROUTES) if (r.path.includes(':zone')) r.idn = { ...r.idn, params: ['zone'] };

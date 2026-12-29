// The permission rules in JavaScript.  One rule set, three implementations: the SQL functions karidns_auth.rr_ok / rr_visible / zone_grant /
// is_global / policy_subset / may_grant (db/karidns_ext.pgsql.sql), this file, and, on SQLite3, this file alone.  tests/auth_vectors.json holds cases that
// both implementations must answer alike (webadmin/test/perm.test.js runs them here, tests/run_webadmin_pg_test.sh against the SQL functions): if you
// change a rule, change it in both and add a vector.
//
// Names are canonical (lower case, no final dot: the form PowerDNS stores and the grants hold).  A "grant" is an effective grant of the principal: a row of
// grants whose principal is the user or a group the user is in (directly or through groups) that is not disabled, with its rr_policy attached as `policy`:
//   { role, data_schema, zone_name, name_suffix, policy: { allowed_types, allow_wildcard, allow_delegation, allow_dname, apex_editable, ttl_min, ttl_max, max_rr } }
// On SQLite3 data_schema is '' (one zone file per API instance) for every grant; a global master's grant has no schema.

const DNSSEC = new Set(['RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY']);
const GENERIC = { 2: 'NS', 6: 'SOA', 39: 'DNAME', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 50: 'NSEC3', 51: 'NSEC3PARAM', 59: 'CDS', 60: 'CDNSKEY', 63: 'ZONEMD' };
// ZONEMD (RFC 8976; 0.8, a user decision): the API writes it into no zone, signed or not.  karidns-signer makes it (its option zonemd), a zone file brings it
// (karidns-zone import); karidns-zone apply refuses it too (zc_type_refused), and so does rr_ok on PostgreSQL.
export const isZonemdType = (t) => canonType(t) === 'ZONEMD';
const WILDCARD = /(^|[.])[*]([.]|$)/;
const RANK = { global_master: 0, domain_master: 1, subdomain_master: 2 };

// the type upper case and trimmed, with the generic form of NS, SOA, DNAME, the DNSSEC types and ZONEMD read as the name; null stays null (canon_type)
export function canonType(t) {
  if (t === null || t === undefined) return null;
  const u = String(t).trim().toUpperCase();
  const m = /^TYPE0*([0-9]{1,5})$/.exec(u);
  return m ? (GENERIC[Number(m[1])] ?? u) : u;
}

export const isDnssecType = (t) => DNSSEC.has(canonType(t) ?? '');

// the types that delegate a name: NS, and DELEG with the whole range of Delegation Types (TYPE61440 to TYPE61951, draft-ietf-dnsop-delext section 3)
const isDelegationType = (t) => t === 'NS' || t === 'DELEG' || /^TYPE0*61(4[4-9][0-9]|[5-8][0-9]{2}|9[0-4][0-9]|95[01])$/.test(t);

const underName = (n, base) => n === base || n.endsWith(`.${base}`);

// May the principal WRITE this record?  Returns the grant that allows it (the first of `grants` that does), or null.  An empty non-terminal (type null or '')
// is a bare name: it needs the scope, never the apex, and the wildcard rule; type and TTL do not matter.
export function rrOk(grants, { schema, zone, name, type, ttl }) {
  if (!zone || !name) return null;
  const z = zone.toLowerCase();
  const n = name.toLowerCase();
  if (!underName(n, z)) return null;
  const t = canonType(type) || null;
  for (const g of grants) if (grantAllows(g, schema, z, n, t, ttl)) return g;
  return null;
}

// The rule of rr_ok for ONE grant (z, n lower case and n inside z; t canonical or null for a bare name): may a holder of g write this record?
export function grantAllows(g, schema, z, n, t, ttl) {
  const inScope = g.role === 'global_master'
    || (g.data_schema === schema && g.zone_name === z
        && (g.role === 'domain_master' || n === g.name_suffix || n.endsWith(`.${g.name_suffix}`)));
  if (!inScope) return false;
  const p = g.policy;
  if (WILDCARD.test(n) && !p.allow_wildcard) return false;
  if (t === null) return n !== z;
  if (!p.allowed_types.includes(t) || DNSSEC.has(t) || t === 'ZONEMD') return false;
  const ttlv = ttl ?? 0;
  if (ttlv < p.ttl_min || ttlv > p.ttl_max) return false;
  if (isDelegationType(t) && n !== z && !p.allow_delegation) return false;
  if (t === 'DNAME' && !p.allow_dname) return false;
  if (n === z && !(p.apex_editable && g.role !== 'subdomain_master')) return false;
  if (t === 'SOA' && !(n === z && g.role === 'global_master' && p.apex_editable)) return false;
  return true;
}

// May the principal READ this record?  The name must be inside the zone for every grant; then a global master sees every such row, a domain master the rows
// of its (schema, zone), a subdomain master the rows of its suffix; the SOA and the apex NS are visible to every grant on the zone.  A bare name is
// visible by its name alone.
export function rrVisible(grants, { schema, zone, name, type }) {
  if (!zone || !name) return false;
  const z = zone.toLowerCase();
  const n = name.toLowerCase();
  if (!underName(n, z)) return false;
  const t = canonType(type);
  return grants.some((g) => g.role === 'global_master'
    || (g.data_schema === schema && g.zone_name === z
        && (g.role === 'domain_master' || underName(n, g.name_suffix) || (n === z && (t === 'SOA' || t === 'NS')))));
}

// The strongest effective grant on a zone: its role, or null.  A global master has a grant on every zone.
export function zoneGrant(grants, schema, zone) {
  let best = null;
  const z = zone.toLowerCase();
  for (const g of grants) {
    if (g.role === 'global_master' || (g.data_schema === schema && g.zone_name === z)) {
      if (best === null || RANK[g.role] < RANK[best]) best = g.role;
    }
  }
  return best;
}

export const isGlobal = (grants) => grants.some((g) => g.role === 'global_master');

// Which principals and which policies may the principal read (GET /principals, /principals/:id, its members, GET /rr-policies, /rr-policies/:id), and whom may it
// grant to?  'all' (a global master), 'domain' (it holds a domain_master grant, Z = the zones of those grants), or 'own':
//   principals  own: itself and the groups it is in (directly or through groups).  domain: those, the members of those groups, and every principal holding a grant on a
//               zone of Z (any role, any suffix); the others in the reduced view (id, kind, name, display_name).
//   policies    own: those of its own grants.  domain: those, those of the grants on the zones of Z, and those it could use for a new grant (policySubset of the policy of one
//               of its domain_master grants: mayGrant).
// This is the one place that decides which scope applies.
export const principalsScope = (grants) => (isGlobal(grants) ? 'all' : grants.some((g) => g.role === 'domain_master') ? 'domain' : 'own');
export const policiesScope = principalsScope;

// the zones ({ schema, zone }) the principal is domain master of
export function domainZones(grants) {
  const seen = new Map();
  for (const g of grants) if (g.role === 'domain_master') seen.set(`${g.data_schema}\0${g.zone_name}`, { schema: g.data_schema, zone: g.zone_name });
  return [...seen.values()];
}

// The grants that apply to one zone (a global master's included), strongest first
export function grantsOn(grants, schema, zone) {
  const z = zone.toLowerCase();
  return grants.filter((g) => g.role === 'global_master' || (g.data_schema === schema && g.zone_name === z)).sort((a, b) => RANK[a.role] - RANK[b.role]);
}

// is policy `sub` no wider than policy `sup`?  (types a subset, each flag not more, ttl_min not lower, ttl_max not higher, max_rr not higher; null = no limit)
export function policySubset(sub, sup) {
  return sub.allowed_types.every((t) => sup.allowed_types.includes(t))
    && (!sub.allow_wildcard || sup.allow_wildcard)
    && (!sub.allow_delegation || sup.allow_delegation)
    && (!sub.allow_dname || sup.allow_dname)
    && (!sub.apex_editable || sup.apex_editable)
    && sub.ttl_min >= sup.ttl_min && sub.ttl_max <= sup.ttl_max
    && (sup.max_rr === null || (sub.max_rr !== null && sub.max_rr <= sup.max_rr));
}

// may the principal (not a global master) make, change or remove a grant of this shape?  It must be a domain master of the same (schema, zone) with a
// policy at least as wide, and the grant must be a domain_master or subdomain_master one.  A subdomain master therefore never grants.
export function mayGrant(grants, { role, schema, zone, policy }) {
  return (role === 'domain_master' || role === 'subdomain_master') && schema !== null && schema !== undefined && zone !== null && zone !== undefined
    && grants.some((g) => g.role === 'domain_master' && g.data_schema === schema && g.zone_name === zone && policySubset(policy, g.policy));
}

// May the principal make, change or remove this grant?  A global master may do anything (the operator's rule of the trigger on grants).
export const maySetGrant = (grants, grant) => isGlobal(grants) || mayGrant(grants, grant);

// Which audit_log rows does the principal see?  A global master all, a domain master of the row's zone those of the zone (audit_visible).  `schema` is the
// data schema of the row; for a row about a grant (table karidns_auth.grants) it is the schema the grant names.
export const auditVisible = (grants, { schema, zone }) => isGlobal(grants) || (zone !== null && zone !== undefined && zoneGrant(grants, schema, zone) === 'domain_master');

// ---------------------------------------------------------------------------------------------------------------------------------- change sets
// Rule 1 of the permission rules: ONE grant must allow the whole change set, every RRset of it, the records it removes and the records it writes (row level
// security checks each row of both kinds again, so a record that is out of the policy's TTL range cannot be touched either).  An item is
//   { name, type, ttls }   name canonical, type any spelling, ttls the TTLs of the records involved; no ttls (a DELETE of the request: nothing is known of the
//                          records yet) means "any record the grant allows", tested with its lowest TTL.
const itemAllowedBy = (g, schema, zone, it) => {
  if (!underName(it.name, zone)) return false;
  const t = canonType(it.type) || null;
  const ttls = it.ttls && it.ttls.length ? it.ttls : [g.policy.ttl_min];
  return ttls.every((ttl) => grantAllows(g, schema, zone, it.name, t, ttl));
};

// -> { grant } (the first of the principal's grants on the zone, strongest first, that allows every item and, when scopeAfter(g) gives a number of records,
// keeps max_rr), or { denied: { reason, index?, limit?, count? } }: 'max-rr' (the items are allowed but the scope would hold more records than max_rr, A-24),
// 'rrset' (the first item no grant allows by itself) or 'no-single-grant' (every item is allowed by some grant but none allows all: index is the first item
// the strongest grant refuses)
export function chooseGrant(grants, { schema, zone, items, scopeAfter }) {
  const z = zone.toLowerCase();
  const cands = grantsOn(grants, schema, z);
  let maxrr = null;
  for (const g of cands) {
    if (!items.every((it) => itemAllowedBy(g, schema, z, it))) continue;
    if (g.policy.max_rr !== null && scopeAfter) {
      const count = scopeAfter(g);
      if (count !== null && count > g.policy.max_rr) {
        maxrr ??= { reason: 'max-rr', limit: g.policy.max_rr, count };
        continue;
      }
    }
    return { grant: g };
  }
  if (maxrr) return { denied: maxrr };
  const alone = items.findIndex((it) => !cands.some((g) => itemAllowedBy(g, schema, z, it)));
  if (alone >= 0) return { denied: { reason: 'rrset', index: alone } };
  const first = cands.length ? items.findIndex((it) => !itemAllowedBy(cands[0], schema, z, it)) : 0;
  return { denied: { reason: 'no-single-grant', index: first < 0 ? 0 : first } };
}

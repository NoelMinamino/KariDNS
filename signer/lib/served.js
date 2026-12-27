// Which DNSKEY RRset the servers have, and since when: a step of a key rollover waits until no cache can have an older one (pipeline.js signingPlan()), and the time of a signature does not
// tell that: the reload after it can have failed, or a server can have been down.  Only the zones that such a step waits for are here, and only in memory: a signer that was started again
// asks for the reload in the next run of the zone and counts from there.  Waiting longer is always safe (the key-signing keys go on signing every RRset meanwhile).
//   SQLite3     the reload that worked says it (reloadZone())
//   PostgreSQL  karidns_server_status: every server that ever reported has applied a reload request that is not older than the one of the signature, and names the zone neither as failed nor as held
//               (`held: zone`: it serves the version before still, because the zone changed again after the signature; that goes by itself)

// The row is written when the server has the entry of the zone; the zone itself is read a moment later, and can turn out to be held then: the row must say the same this many seconds later
export const SETTLE = 5;

const held = (row, zone) => row.failedZones.toLowerCase().split('\n').some((l) => l === `held: ${zone}` || l === `held: ${zone}.` || l.startsWith('held: ... and '));
const failed = (row, zone) => !row.ok && row.failedZones.toLowerCase().split('\n').some((l) => l.startsWith(`${zone}:`) || l.startsWith(`${zone}.:`) || /^(\.\.\. and |\(more )/.test(l));

export class Served {
  constructor() { this.zones = new Map(); }               // domain id -> { zone, keys, ttl, since: epoch or null, request: PostgreSQL's generation or null, behind: the servers that lack it, failed: one of them has refused it, seen: when all of them had it first }

  // the zone was signed with these DNSKEYs (keys: a text that is the same for the same RRset); ttl: the one the RRset had before (an older RRset is in caches for that long) or has now
  signed(id, zone, keys, ttl) {
    const v = this.zones.get(id);
    if (v?.keys !== keys) this.zones.set(id, { zone, keys, ttl, since: null, request: null, behind: [], failed: false, seen: null });
    else {
      v.ttl = Math.max(v.ttl, ttl);
      if (v.failed) Object.assign(v, { request: null, failed: false, seen: null });          // (this signature has a reload request of its own)
    }
  }

  // PostgreSQL: the generation of the reload request of the signature (null: the database has no such table, and nothing tells what the servers have)
  requested(id, generation) {
    const v = this.zones.get(id);
    if (v) v.request ??= generation;
  }

  confirmed(id, now) {
    const v = this.zones.get(id);
    if (v && v.since === null) v.since = now;
  }

  forget(id) { this.zones.delete(id); }

  // from when no cache has an older DNSKEY RRset than this one
  cached(id, keys) {
    const v = this.zones.get(id);
    return v?.keys === keys && v.since !== null ? v.since + v.ttl : Infinity;
  }

  // the servers a rollover of the zone waits for, for the operator (PostgreSQL), or null
  waitsFor(id, keys) {
    const v = this.zones.get(id);
    return v?.keys === keys && v.since === null && v.request !== null ? v.behind : null;
  }

  // PostgreSQL: look at what the servers report.  now(): read after the answer, so that it is never before the reload
  async ask(db, now) {
    // (a server that has refused the zone: the report is replaced by the one of its next reload, of whatever zone, so it counts until the zone is signed again)
    const open = [...this.zones.values()].filter((v) => v.since === null && v.request !== null && !v.failed);
    if (open.length === 0) return;
    const rows = await db.serverStatus();
    for (const v of open) {
      v.failed = rows.some((r) => r.generation >= v.request && failed(r, v.zone));
      v.behind = rows.filter((r) => r.generation < v.request || failed(r, v.zone) || held(r, v.zone)).map((r) => r.serverId);
      if (rows.length === 0) v.behind = ['any server'];
      if (v.behind.length > 0) v.seen = null;
      else if (v.seen === null) v.seen = now();
      else if (now() - v.seen >= SETTLE) v.since = now();
    }
  }
}

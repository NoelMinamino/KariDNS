// Which DNSKEY RRset the servers have, and since when: a step of a key rollover waits until no cache can have an older one (pipeline.js signingPlan()), and the time of a signature does not
// tell that: the reload after it can have failed, or a server can have been down.  Only the zones that such a step waits for are here, and only in memory: a signer that was started again
// asks for the reload in the next run of the zone and counts from there.  Waiting longer is always safe (the key-signing keys go on signing every RRset meanwhile).
//   SQLite3     the reload that worked says it (reloadZone())
//   PostgreSQL  karidns_server_status: every server that ever reported has applied a reload request that is not older than the one of the signature, and its row does not say of the zone
//                 `zone: reason`    the server refused it: it is asked for again when the zone is signed again
//                 `held: zone`      it serves the version before: the zone changed again after the signature
//                 `pending: zone`   it has not read the version yet
//               The last two go by themselves.  A server writes such a line until it has the version of the request, or a newer one, installed.

// A row that has no room for every zone ends a kind with `... and N more` (or `(more zones ...`): the zone can be one of them.  The server names the zones that a request asked for by name before the others, and
// says `served: zone` of one that is installed: so the zone is asked for by name, once in this many seconds, until one of the lines is there
export const ASK_AGAIN = 60;

const OK = 0, BEHIND = 1, UNSURE = 2, FAILED = 3;
function stateOf(row, zone) {
  const lines = row.failedZones.toLowerCase().split('\n');
  const says = (pre) => lines.includes(`${pre}${zone}`) || lines.includes(`${pre}${zone}.`);
  if (!row.ok && lines.some((l) => l.startsWith(`${zone}:`) || l.startsWith(`${zone}.:`))) return FAILED;
  if (says('held: ') || says('pending: ')) return BEHIND;
  if (says('served: ')) return OK;
  return lines.some((l) => /^((held|pending): )?\.\.\. and |^\(more /.test(l)) ? UNSURE : OK;
}

export class Served {
  // domain id -> { zone, keys, ttl, since: epoch or null, request: PostgreSQL's generation or null, behind: the servers that lack it, failed: one of them has refused it,
  //                unsure: a row did not tell since this request, asked: when the zone was asked for by name for that }
  constructor() { this.zones = new Map(); }

  // the zone was signed with these DNSKEYs (keys: a text that is the same for the same RRset); ttl: the one the RRset had before (an older RRset is in caches for that long) or has now
  signed(id, zone, keys, ttl) {
    const v = this.zones.get(id);
    if (v?.keys !== keys) this.zones.set(id, { zone, keys, ttl, since: null, request: null, behind: [], failed: false, unsure: false, asked: -Infinity });
    else {
      v.ttl = Math.max(v.ttl, ttl);
      if (v.failed) Object.assign(v, { request: null, failed: false, unsure: false });          // (this signature has a reload request of its own)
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
    // (a server that has refused the zone: a later report need not say it again, so it counts until the zone is signed again)
    const open = [...this.zones.values()].filter((v) => v.since === null && v.request !== null && !v.failed);
    if (open.length === 0) return;
    const rows = await db.serverStatus();
    const unsure = [];
    for (const v of open) {
      const behind = [];
      for (const r of rows) {
        const s = r.generation < v.request ? BEHIND : stateOf(r, v.zone);
        if (s === FAILED) v.failed = true;
        if (s === UNSURE) v.unsure = true;                  // (until a newer request: the next report can leave out what this one did not name)
        if (s !== OK) behind.push(r.serverId);
      }
      if (v.unsure && behind.length === 0) behind.push(...(v.behind.length > 0 ? v.behind : ['any server']));
      v.behind = rows.length === 0 ? ['any server'] : behind;
      if (v.behind.length === 0) v.since = now();
      else if (v.unsure && !v.failed && now() - v.asked >= ASK_AGAIN) unsure.push(v);
    }
    for (const v of unsure) {
      v.asked = now();
      const request = await db.requestReload(v.zone);
      if (request !== null) Object.assign(v, { request, unsure: false });
    }
  }
}

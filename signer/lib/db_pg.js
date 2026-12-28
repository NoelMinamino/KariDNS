// PostgreSQL side of the database interface (db_sqlite.js lists it).  The npm package `pg` is the only dependency of the project; the signer's role
// (db/karidns_signer_role.pgsql.sql) may read everything, INSERT into cryptokeys, answer key requests and write karidns_signer_state; the zone data goes
// through karidns-zone.  Times travel as unix seconds (to_timestamp / extract(epoch)).
//
// One connection does all the queries, one runs LISTEN karidns_changes.  Queries are serialised (a promise chain), so nothing interleaves; every
// statement is a single statement (no transaction spans two awaits).

import { KEPT_HEAD, KEPT_TAIL, noteIds, STORED_KEYS, STORED_KEYS_RE } from './keys.js';

const CHUNK = 5000;
const RETRY_DUES = 16;                  // (recordFailure; scheduler.js backoff() is constant from the 7th failure on)
const CHANGES_PAGE = 10000;             // rows of the change log read at a time
// How long a statement may take: 15 minutes, as in the loader (dns_db_pgsql.c).  The longest statement of catchUp(), the only one that reads every zone, took 0.6 s with 500,000 signed
// zones, and 11 s on one CPU that four other programs kept busy.  A lock is waited for a minute (every other query of the signer waits meanwhile).  Both end in an error of that query.
const STATEMENT_MS = 900000;
const LOCK_MS = 60000;
// A server that does not answer even that error (it hangs, or the network is gone): given up a minute later, with the connection (lost()).  TCP keepalive finds a dead network sooner, and
// for the connection that only listens.
const ANSWER_MS = 60000;
const KEEPALIVE_MS = 60000;
const END_MS = 5000;                    // how long close() waits for the server to end its side of a connection
const LOCK_KEY = "'karidns-signer:' || coalesce(current_schema(), '') || ':' || $1::text";
// The identity of the server, read with the snapshot on every look (the rule and the reasons: dns_db_pgsql.c SERVER_IDENT_SQL, the same text): system
// identifier (when the role may read it), start time of the postmaster, the last checkpoint (crash recovery ends with one).  NULL when the role may not
// call pg_control_checkpoint(): then no position is kept.
// SERVER_EPOCH, the life of the server (system identifier, start time, stats_reset of pg_stat_bgwriter, which crash recovery resets; the oids of the database and of its change log, which a restored dump has not): when it changed since
// the cursor was taken, the xids of lost commits may have been given out again below the cursor, so the look reports a gap and the daemon makes its
// catch-up scan (dns_db_pgsql.c SERVER_EPOCH_SQL explains).
const SERVER_EPOCH = `left(md5((CASE WHEN has_function_privilege('pg_control_system()', 'EXECUTE') THEN (SELECT system_identifier::text FROM pg_control_system()) ELSE '' END)
  || ':' || extract(epoch FROM pg_postmaster_start_time())::text || ':' || coalesce((SELECT extract(epoch FROM stats_reset)::text FROM pg_stat_bgwriter), '')
  || ':' || coalesce((SELECT oid::text FROM pg_database WHERE datname = current_database()), '') || ':' || coalesce(to_regclass('karidns_changes')::oid::text, '')), 16)`;
const SERVER_IDENT = `CASE WHEN has_function_privilege('pg_control_checkpoint()', 'EXECUTE') THEN
  md5(${SERVER_EPOCH} || ':' || (SELECT checkpoint_lsn::text FROM pg_control_checkpoint())) END`;

export class PgDb {
  // Client: pg's Client class; conn: its options; schema: undefined or a checked schema name
  constructor({ Client, conn, schema, onFatal }) {
    this.Client = Client;
    this.conn = conn;
    this.schema = schema;
    this.onFatal = onFatal;
    this.c = null;
    this.l = null;
    this.tail = Promise.resolve();
    this.waiters = new Set();
    this.seen = new Map();              // seq -> xid of the log rows already handed out whose transaction may still be in the cursor window
    this.page = null;                   // a drain of the change log in pages: { seq: the last seq handed out, settle: the xmin of its first page, hw, snap, snapNext }
    this.epoch = null;                  // the life of the server the cursor was taken under (changesStart, changesSince)
    this.done = null;                   // what the drains before handed out: { cursor they ended at, hw: the highest seq, snap: the first snapshot of the last } (F-50)
    this.changesPage = CHANGES_PAGE;    // (the tests make it small)
    this.limits = { statement: STATEMENT_MS, lock: LOCK_MS, answer: ANSWER_MS, end: END_MS };      // (these too)
  }

  async open() {
    const { statement, lock, answer } = this.limits;
    const conn = { connectionTimeoutMillis: answer, ...this.conn, keepAlive: true, keepAliveInitialDelayMillis: KEEPALIVE_MS, query_timeout: statement + answer };      // (connect_timeout of the conninfo goes first)
    this.c = new this.Client(conn);
    this.l = new this.Client(conn);
    for (const cl of [this.c, this.l]) cl.on('error', (e) => this.onFatal?.(e));
    await this.c.connect();
    await this.l.connect();
    if (this.schema) {
      const sp = `SET search_path TO "${this.schema}"`;           // the schema name was checked (config.js: letters, digits, underscore)
      await this.c.query(sp);
      await this.l.query(sp);
    }
    await this.c.query(`SET statement_timeout = ${statement}`);          // (not as options of the connection: a pooler refuses those)
    await this.c.query(`SET lock_timeout = ${lock}`);
    for (const t of ['karidns_signer_state', 'karidns_key_requests', 'karidns_changes']) {
      const r = await this.c.query('SELECT to_regclass($1) IS NOT NULL AS ok', [t]);
      if (!r.rows[0].ok) throw new Error(`table ${t} does not exist (apply db/karidns_ext.pgsql.sql${this.schema ? ` in the schema ${this.schema}` : ''})`);
    }
    // 0.7: the zone generation (karidns_zone_state) and the generation of the last signature (karidns_signer_state.signed_generation): catchUp(), recordSuccess()
    const g = await this.c.query(`SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('karidns_signer_state') AND attname = 'signed_generation'
      AND attnum > 0 AND NOT attisdropped) AND to_regclass('karidns_zone_state') IS NOT NULL AS ok`);
    if (g.rows[0]?.ok !== true) {
      throw new Error(`karidns_signer_state has no column signed_generation, or karidns_zone_state is missing (a database made before 0.7): apply db/karidns_ext.pgsql.sql again${this.schema ? ` in the schema ${this.schema}` : ''}`);
    }
    // 0.8: what there is to say about a zone that was signed (recordNotice()); without the column it is in the log only
    const w = await this.c.query(`SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('karidns_signer_state') AND attname = 'last_warning'
      AND attnum > 0 AND NOT attisdropped) AS ok`);
    this.noRequests = (await this.c.query("SELECT to_regclass('karidns_reload_requests') IS NOT NULL AS ok")).rows[0]?.ok !== true;     // (optional tables: the loader finds the state by itself then)
    this.noNotice = w.rows[0]?.ok === true ? null : 'karidns_signer_state has no column last_warning: apply db/karidns_ext.pgsql.sql again';
    this.l.on('notification', () => this.wake());
    await this.l.query('LISTEN karidns_changes');
  }

  // (a server that hangs never ends its side of a connection: its socket is closed after END_MS, so that the daemon ends)
  async close() {
    await Promise.all([this.c, this.l].map(async (cl) => {
      let timer;
      try {
        await Promise.race([cl?.end(), new Promise((resolve) => { timer = setTimeout(resolve, this.limits.end); })]);
      } catch { /* gone */ }
      clearTimeout(timer);
      cl?.connection?.stream?.destroy();
    }));
    this.c = null;
    this.l = null;
    this.wake();
  }

  wake() {
    for (const w of this.waiters) w();
    this.waiters.clear();
  }

  // serialise: fn runs after the earlier calls have finished
  q(fn) {
    const p = this.tail.then(fn);
    this.tail = p.catch(() => {});
    return p;
  }

  query(text, params) {
    return this.q(async () => {
      try {
        return await this.c.query(text, params);
      } catch (e) {
        if (e.message === 'Query read timeout') this.lost();             // (pg's query_timeout)
        throw e;
      }
    });
  }

  // No answer in time: the connection is of no use any more, the query still waits in it.  It is closed, so that what comes after fails at once, and the daemon ends (and is started again).
  lost() {
    this.c?.end().catch(() => {});
    this.onFatal?.(new Error('the database did not answer in time'));
  }

  // The advisory lock of a zone: its key names the schema the tables are in as the server resolves it (current_schema()), not as the configuration spells
  // it, so that an instance without `schema` and one with `schema = public` take the same lock for the same zone.
  async tryLock(id) {
    const r = await this.query(`SELECT pg_try_advisory_lock(hashtextextended(${LOCK_KEY}, 0)) AS ok`, [id]);
    return r.rows[0].ok === true;
  }

  async unlock(id) {
    await this.query(`SELECT pg_advisory_unlock(hashtextextended(${LOCK_KEY}, 0))`, [id]);
  }

  async getMeta(id) {
    const r = await this.query("SELECT upper(kind) AS kind, content FROM domainmetadata WHERE domain_id = $1 AND upper(kind) IN ('PRESIGNED', 'NSEC3PARAM', 'X-KARIDNS-SIGNER')", [id]);
    const m = { signer: false, presigned: false, nsec3param: null };
    for (const row of r.rows) {
      if (row.kind === 'X-KARIDNS-SIGNER') m.signer = m.signer || row.content === '1';       // (any row that is 1, as the loader and catchUp: the kind in any case can be there twice)
      else if (row.kind === 'PRESIGNED') m.presigned = m.presigned || row.content === '1';
      else m.nsec3param = row.content;
    }
    return m;
  }

  async getKeys(id) {
    const r = await this.query('SELECT id, flags, active, published, content FROM cryptokeys WHERE domain_id = $1 ORDER BY id', [id]);
    return r.rows.map((k) => ({ id: k.id, flags: k.flags, active: k.active === true, published: k.published == null ? true : k.published === true, content: k.content }));
  }

  // all keys in one statement: all or none.  Returns the write id (the xid8 of the transaction), so that the change log rows of the INSERT are known as ours, and the
  // ids of the rows.  requestId: the pending request the keys are for; the same statement writes STORED_KEYS and the ids into its message (pipeline.js, review W1-L1),
  // or, with `done` (a request of kind add), answers the request with that message.
  // With a request the keys go in only while it is pending and names no stored keys yet: a retry after a commit whose reply was lost (pipeline.js
  // insertKeysWithRetry) must not insert them a second time.  Such a retry gets { already: true } and the ids of the note (none for an add request,
  // which the first try answered).
  async insertKeys(id, keys, requestId = null, done = null) {
    const r = await this.query(`WITH r AS (SELECT state, message FROM karidns_key_requests WHERE id = $4),
        ok AS (SELECT $4::bigint IS NULL OR EXISTS (SELECT 1 FROM r WHERE state = 'pending' AND strpos(coalesce(message, ''), $5::text) = 0) AS go),
        k AS (INSERT INTO cryptokeys (domain_id, flags, active, published, content) SELECT $1, f, true, true, c FROM unnest($2::int[], $3::text[]) AS t(f, c)
              WHERE (SELECT go FROM ok) RETURNING id),
        ids AS (SELECT string_agg(id::text, ',' ORDER BY id) AS ids FROM k),
        n AS (UPDATE karidns_key_requests SET message = coalesce($6::text, $5::text || (SELECT ids FROM ids)),
                state = CASE WHEN $6::text IS NULL THEN state ELSE 'done' END, done_at = CASE WHEN $6::text IS NULL THEN done_at ELSE now() END
              WHERE id = $4 AND state = 'pending' AND (SELECT go FROM ok) RETURNING 1)
      SELECT pg_current_xact_id()::text AS xid, (SELECT ids FROM ids) AS ids, (SELECT go FROM ok) AS go, (SELECT message FROM r) AS msg`,
    [id, keys.map((k) => k.flags), keys.map((k) => k.content), requestId, STORED_KEYS, done]);
    const row = r.rows[0] ?? {};
    if (row.go === false) return { xid: null, seq_first: null, seq_last: null, ids: noteIds(row.msg), already: true };
    return { xid: row.xid ?? null, seq_first: null, seq_last: null, ids: (row.ids ?? '').split(',').filter(Boolean).map(Number) };
  }

  // the message of the latest enable request of the zone that names keys an earlier try stored (pipeline.js), or null
  async storedKeysNote(id) {
    const r = await this.query("SELECT message FROM karidns_key_requests WHERE domain_id = $1 AND kind = 'enable' AND strpos(message, $2::text) > 0 ORDER BY id DESC LIMIT 1", [id, STORED_KEYS]);
    return r.rows[0]?.message ?? null;
  }

  async pendingRequests(limit) {
    const r = await this.query(`SELECT r.id::int AS id, r.domain_id AS "domainId", d.name AS zone, r.kind, r.algorithm::int AS algorithm, r.bits, r.key_type AS "keyType", r.nsec
      FROM karidns_key_requests r JOIN domains d ON d.id = r.domain_id WHERE r.state = 'pending' ORDER BY r.id LIMIT $1`, [limit]);
    return r.rows;
  }

  // A failure keeps the note of keys an earlier step of the request stored (keys.js keepStoredNote: the next enable request signs with them; without it that
  // request would refuse a zone with keys and no PRESIGNED until somebody deletes them).
  async finishRequest(id, state, message) {
    await this.query(`UPDATE karidns_key_requests SET state = $2::text,
        message = CASE WHEN $2::text = 'failed' AND strpos(coalesce($3::text, ''), $4::text) = 0 AND substring(message from $5::text) IS NOT NULL
                       THEN $6::text || substring(message from $5::text) || $7::text || coalesce($3::text, '') ELSE $3::text END,
        done_at = now() WHERE id = $1 AND state = 'pending'`, [id, state, message, STORED_KEYS, STORED_KEYS_RE, KEPT_HEAD, KEPT_TAIL]);
  }

  async dueZones(now, limit) {
    const r = await this.query(`SELECT s.domain_id AS "domainId", d.name AS zone, s.attempts FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
      WHERE s.next_due <= to_timestamp($1::double precision) ORDER BY s.next_due LIMIT $2`, [now, limit]);
    return r.rows;
  }

  // signed_at is the server's clock (s.signedAt, the signer's clock, is for SQLite3), for people and the monitor view; what tells a change since the signature is
  // signed_generation (0.7), the zone generation the signature left (karidns-zone import --signer reads it in its transaction): catchUp() and the loader compare it
  async recordSuccess(id, s) {
    await this.query(`INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, min_expire, next_due, attempts, last_error, last_duration_ms, signed_generation)
      VALUES ($1, to_timestamp(extract(epoch FROM now())::bigint + 1), $2, to_timestamp($3::double precision), to_timestamp($4::double precision), 0, NULL, $5, $6::bigint)
      ON CONFLICT (domain_id) DO UPDATE SET signed_at = excluded.signed_at, signed_serial = excluded.signed_serial, min_expire = excluded.min_expire,
        next_due = excluded.next_due, attempts = 0, last_error = NULL, last_duration_ms = excluded.last_duration_ms, signed_generation = excluded.signed_generation`,
    [id, s.serial, s.minExpire, s.nextDue, s.durationMs, s.generation ?? null]);
  }

  // what the last signature has to say about the zone (null: nothing); the WebAdmin shows it.  A zone that was signed: no last_error
  async recordNotice(id, text) {
    if (!this.noNotice) await this.query('UPDATE karidns_signer_state SET last_warning = $2 WHERE domain_id = $1 AND last_warning IS DISTINCT FROM $2', [id, text]);
  }

  // The zone is signed, and the servers are asked to read it: one statement, so that no loader sees the request without the state (it would hold the zone: db_sqlite.js recordSigned()).  next_due stays,
  // so a signer that dies before it signs the zone again.  -> the generation of the request, or null without karidns_reload_requests
  async recordSigned(id, serial, generation, zone) {
    const state = `INSERT INTO karidns_signer_state (domain_id, next_due, signed_serial, signed_generation) VALUES ($1, to_timestamp(0), $2, $3::bigint)
      ON CONFLICT (domain_id) DO UPDATE SET signed_serial = excluded.signed_serial, signed_generation = excluded.signed_generation`;
    if (this.noRequests) {
      await this.query(state, [id, serial, generation]);
      return null;
    }
    const r = await this.query(`WITH s AS (${state} RETURNING domain_id) INSERT INTO karidns_reload_requests (zone) SELECT $4 FROM s RETURNING generation::text AS g`, [id, serial, generation, zone]);
    return Number(r.rows[0].g);
  }

  // a request of its own for a zone that was signed before (served.js): the servers say then what became of this zone.  -> its generation, or null without karidns_reload_requests
  async requestReload(zone) {
    if (this.noRequests) return null;
    return Number((await this.query('INSERT INTO karidns_reload_requests (zone) VALUES ($1) RETURNING generation::text AS g', [zone])).rows[0].g);
  }

  async zoneGeneration(id) {
    return Number((await this.query('SELECT generation::text AS g FROM karidns_zone_state WHERE domain_id = $1', [id])).rows[0]?.g ?? 0);
  }

  // (as db_sqlite.js; here the request itself could not be written)
  async reloadsWaiting(note) {
    if (this.noNotice) return [];
    const r = await this.query(`SELECT s.domain_id AS "domainId", d.name AS zone, s.signed_generation::text AS generation, s.signed_serial AS serial, s.last_warning AS warning FROM karidns_signer_state s
      JOIN domains d ON d.id = s.domain_id WHERE strpos(s.last_warning, $1) > 0 AND s.signed_generation IS NOT NULL ORDER BY s.domain_id`, [note]);
    return r.rows.map((x) => ({ ...x, domainId: Number(x.domainId), generation: Number(x.generation), serial: Number(x.serial) }));
  }

  // what the servers have applied (served.js): the row of every server

  async serverStatus() {
    const r = await this.query('SELECT server_id, generation::text AS generation, ok, failed_zones FROM karidns_server_status ORDER BY server_id');
    return r.rows.map((x) => ({ serverId: x.server_id, generation: Number(x.generation), ok: x.ok, failedZones: x.failed_zones }));
  }

  // attempts + 1, the error, and the next time from the backoff for the new count; returns the count.  One statement (review W1-L2, 0.7): the advisory lock of the
  // zone is released when the run ends, before its result is recorded, so a SELECT and a later write would let the write of another instance in between and
  // overwrite it with a stale count.  The next times of the counts 1..RETRY_DUES go as one array (the backoff stops growing long before that) and the statement
  // takes the one of the count it makes.
  async recordFailure(id, f) {
    const dues = Array.from({ length: RETRY_DUES }, (_, i) => f.nextDue(i + 1));
    const r = await this.query(`INSERT INTO karidns_signer_state AS s (domain_id, next_due, attempts, last_error, last_duration_ms) VALUES ($1, to_timestamp(($2::float8[])[1]), 1, $3, $4)
      ON CONFLICT (domain_id) DO UPDATE SET attempts = s.attempts + 1, next_due = to_timestamp(($2::float8[])[least(s.attempts + 1, ${RETRY_DUES})]),
        last_error = excluded.last_error, last_duration_ms = excluded.last_duration_ms RETURNING attempts`, [id, dues, f.error, f.durationMs ?? null]);
    return r.rows[0].attempts;
  }

  async markDue(ids, now) {
    for (let i = 0; i < ids.length; i += CHUNK) {
      await this.query(`INSERT INTO karidns_signer_state (domain_id, next_due) SELECT d.id, to_timestamp($2::double precision) FROM domains d WHERE d.id = ANY($1::int[])
        ON CONFLICT (domain_id) DO UPDATE SET next_due = least(karidns_signer_state.next_due, excluded.next_due)`, [ids.slice(i, i + CHUNK), now]);
    }
  }

  async dropState(id) {
    await this.query('DELETE FROM karidns_signer_state WHERE domain_id = $1', [id]);
  }

  async catchUp() {
    const a = await this.query(`SELECT d.id FROM domains d JOIN domainmetadata m ON m.domain_id = d.id AND upper(m.kind) = 'X-KARIDNS-SIGNER' AND m.content = '1'
      WHERE NOT EXISTS (SELECT 1 FROM karidns_signer_state s WHERE s.domain_id = d.id)`);
    // changed since the signature (0.7): the zone generation is not the one the signature left (signed_generation: a writer grows it under the lock of the row
    // whenever its transaction began), or the row has none (written before 0.7: signed once again).  A zone that never signed (signed_serial NULL: a failure,
    // a row of markDue) is not taken here: its next_due (the backoff) decides.  (No comparison of times: changed_at is the writer's now(), the start of its
    // transaction, so a writer that began before the signature and committed after it looked older than the signature.)
    const b = await this.query(`SELECT s.domain_id AS id FROM karidns_signer_state s WHERE s.signed_serial IS NOT NULL
      AND (s.signed_generation IS NULL OR coalesce((SELECT z.generation FROM karidns_zone_state z WHERE z.domain_id = s.domain_id), 0) <> s.signed_generation)`);
    // the serial of the SOA is not the one the signer wrote: somebody changed the zone.  A disabled SOA row (a NULL `disabled` too, as the loader and the joins of dns_db_pgsql.c read it) is not the zone's; a serial is at most 10 digits (RFC 1035
    // section 3.3.13: 32 bits), and a longer word must not stop the scan with an out-of-range cast (the scan runs before anything else of a pass)
    const c = await this.query(`SELECT s.domain_id AS id FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
      JOIN records r ON r.domain_id = s.domain_id AND r.type = 'SOA' AND r.disabled = false AND lower(r.name) = lower(d.name)
      WHERE s.signed_serial IS NOT NULL AND CASE WHEN split_part(r.content, ' ', 3) ~ '^[0-9]{1,10}$' THEN split_part(r.content, ' ', 3)::bigint END <> s.signed_serial`);
    return [...new Set([...a.rows, ...b.rows, ...c.rows].map((r) => r.id))];
  }

  async signerZones(ids) {
    const out = [];
    for (let i = 0; i < ids.length; i += CHUNK) {
      const r = await this.query(`SELECT d.id, d.name FROM domains d JOIN domainmetadata m ON m.domain_id = d.id AND upper(m.kind) = 'X-KARIDNS-SIGNER' AND m.content = '1'
        WHERE d.id = ANY($1::int[])`, [ids.slice(i, i + CHUNK)]);
      out.push(...r.rows);
    }
    return out;
  }

  // The cursor is the xmin of a snapshot, not a seq (dns_db_pgsql.c explains: seq is drawn when a statement ends, a row is visible when its transaction
  // commits).  Every transaction below the xmin has finished and its rows are visible, so they are final.
  async changesStart() {
    const r = await this.query(`SELECT pg_snapshot_xmin(pg_current_snapshot())::text AS x, ${SERVER_EPOCH} AS epoch`);
    this.epoch = r.rows[0].epoch ?? null;                  // the life of the server the cursor is taken under
    return r.rows[0].x;
  }

  // The rows with xid >= cursor that we have not handed out yet, and the new cursor; one statement, so xmin and the rows share a snapshot.  The rows are
  // read in pages (the drain of dns_db_pgsql.c pg_changes_page): at most changesPage rows with seq above the last page's, `more` when the page is full; the
  // cursor stays where it was until the drain ends and then becomes the xmin of its first page (every transaction below that had committed before the
  // first page was read, so its rows were in this drain; a transaction at or above it is read again by the next one, and `seen` drops what was handed out).
  // gap (the first page of a drain): the log was pruned beyond the cursor (it has rows, its first seq is not 1 and none is below the cursor), or the
  // cursor is above the server's xmin (not this cluster's counter); the caller then scans every zone.
  // Of the rows the drains before handed out (this.done: up to seq hw, of the transactions the snapshot `snap` of the first page of the last drain saw
  // committed) only those of the transactions that snapshot did not see are read again: seq above hw, or an xid it saw running (pg_snapshot_xip) or not
  // yet begun (>= pg_snapshot_xmax).  Before (external audit F-50), while a long transaction held the xmin every wake-up read every row since it again.
  // (The loader's drain, dns_db_pgsql.c pg_changes_page, does the same.)  A snapshot taken in recovery (a hot standby) is never kept: there the
  // running xids of the primary are in the snapshot's subxip and pg_current_snapshot() shows an empty xip, so a transaction still open on the primary
  // would look committed and its rows below hw were skipped for good; snap is NULL then and every look reads every row from the cursor, as before.
  async changesSince(cursor) {
    const first = this.page === null;
    const d = first && this.done !== null && this.done.cursor === cursor ? this.done : null;
    const st = first ? { seq: '0', settle: null, hw: d ? d.hw : '0', snap: d ? d.snap : null, ident: d ? d.ident : null, snapNext: null, identNext: null, used: false } : this.page;
    const after = st.seq;
    // (s: the snapshot and the identity of the server in the statement of the page; what the drain before handed out is left out only when $6, the
    // identity it was read on, is this server's: ok)
    const r = await this.query(`WITH s AS (SELECT pg_snapshot_xmin(pg_current_snapshot())::text AS xmin,
          CASE WHEN pg_is_in_recovery() THEN NULL ELSE pg_current_snapshot()::text END AS snap, ${SERVER_IDENT} AS ident, ${SERVER_EPOCH} AS epoch),
        k AS (SELECT coalesce($6::text = s.ident, false) AS ok FROM s),
        w AS (SELECT seq, domain_id, xid FROM karidns_changes WHERE xid >= $1::xid8 AND seq > $2::bigint
          AND (NOT (SELECT ok FROM k) OR seq > $4::bigint OR xid = ANY (ARRAY(SELECT pg_snapshot_xip($5::pg_snapshot))) OR xid >= pg_snapshot_xmax($5::pg_snapshot))
          ORDER BY seq LIMIT $3)
      SELECT s.xmin, s.snap, s.ident, s.epoch, (SELECT ok FROM k) AS ok, w.seq::text AS seq, w.domain_id AS "domainId", w.xid::text AS xid FROM s LEFT JOIN w ON true ORDER BY w.seq`,
    [cursor, after, this.changesPage, st.hw, st.snap, st.ident]);
    const xmin = r.rows[0].xmin;
    const ok = r.rows[0].ok === true;
    const id = r.rows[0].ident ?? null;
    if (first) {
      st.snapNext = r.rows[0].snap ?? null;
      st.identNext = id;
      st.used = ok;
    } else if (ok !== st.used || id !== st.identNext) {
      st.snapNext = null;                                        // another server within the drain: nothing of it is kept
    }
    const epoch = r.rows[0].epoch ?? null;
    const newLife = first ? this.epoch != null && epoch !== this.epoch : st.newLife === true;   // another life of the server (restart, crash recovery, failover): the catch-up scan
    st.newLife = newLife;
    if (newLife && first) {
      // what was handed out belongs to the old life: its seq values may be given out again (a lost commit), so `seen` must not drop them as handed out,
      // and the position the drains before kept is not this server's
      this.seen.clear();
      this.done = null;
    }
    const rows = [];
    let count = 0;
    let last = after;
    for (const row of r.rows) {
      if (row.seq == null) continue;
      count++;
      last = row.seq;
      if (this.seen.has(row.seq)) continue;
      this.seen.set(row.seq, row.xid);
      rows.push({ domainId: row.domainId, seq: Number(row.seq), xid: row.xid });
    }
    let gap = false;
    if (newLife && first) gap = true;
    if (first) this.epoch = epoch;
    if (!gap && first && BigInt(cursor) > 0n) {
      if (BigInt(cursor) > BigInt(xmin)) gap = true;
      else {
        const g = await this.query('SELECT (SELECT min(seq) FROM karidns_changes)::text AS mn, EXISTS (SELECT 1 FROM karidns_changes WHERE xid < $1::xid8) AS below', [cursor]);
        gap = g.rows[0].mn != null && BigInt(g.rows[0].mn) > 1n && !g.rows[0].below;
      }
    }
    const settle = first ? xmin : st.settle;
    const more = count >= this.changesPage;
    if (more) {
      this.page = { ...st, seq: last, settle };
      return { rows, cursor, gap, more };
    }
    this.page = null;
    const next = newLife || BigInt(settle) > BigInt(cursor) ? settle : cursor;      // (a new life: the cursor of this server, which may be lower)
    const lim = BigInt(next);
    for (const [seq, xid] of this.seen) if (BigInt(xid) < lim) this.seen.delete(seq);
    // what the drains so far handed out: every row up to the highest seq read whose transaction this drain's first snapshot saw committed (a row up to the
    // old hw that the old snapshot did not see was in this drain's window); a gap starts over
    // (only what this drain read when the kept position was not used); a look on another server, without its identity or on a standby keeps nothing
    this.done = gap || st.snapNext === null || st.identNext === null ? null
      : { cursor: next, hw: st.used && BigInt(st.hw) > BigInt(last) ? st.hw : last, snap: st.snapNext, ident: st.identNext };
    return { rows, cursor: next, gap, more: false };
  }

  // NOTIFY karidns_changes wakes us; the timeout is the fallback poll
  waitForChange(ms) {
    return new Promise((resolve) => {
      const t = setTimeout(() => { this.waiters.delete(done); resolve(); }, ms);
      t.unref?.();
      const done = () => { clearTimeout(t); resolve(); };
      this.waiters.add(done);
    });
  }
}

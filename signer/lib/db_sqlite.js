// SQLite3 side of the database interface.  The signer touches only the schedule (karidns_signer_state), the cryptokeys it adds, the key
// requests and the change log; the zone data goes through karidns-zone.  Built-in node:sqlite, no package.  Times are unix seconds.
//
// The interface (db_pg.js has the same):
//   open() close()  tryLock(id) unlock(id)  getMeta(id)  getKeys(id)  insertKeys(id, keys, requestId)  storedKeysNote(id)  pendingRequests(limit)  finishRequest(id, state, message)
//   dueZones(now, limit)  recordSuccess(id, s)  recordFailure(id, f)  markDue(ids, now)  dropState(id)  catchUp()  signerZones(ids)
//   changesStart()  changesSince(cursor)  waitForChange(ms)

import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { keepStoredNote, noteIds, STORED_KEYS } from './keys.js';
import { BUSY_SLICE_MS, busyOr, retryBusy } from '../../node/lib/sqlite.js';

const META_KINDS = ['PRESIGNED', 'NSEC3PARAM', 'X-KARIDNS-SIGNER'];
const CHUNK = 500;
const CHANGES_BATCH = 20000;            // rows of the change log read at a time

// SQLite result codes (the primary code is the low byte of an extended one)
const SQLITE_CORRUPT = 11;
const SQLITE_BUSY = 5;
const SQLITE_NOTADB = 26;
const SQLITE_READONLY = 8;
const SQLITE_CANTOPEN = 14;
const sqliteCode = (e) => (Number.isInteger(e?.errcode) ? e.errcode & 0xff : -1);
const LOCK_WAIT_MS = 1000;
const BUSY_TOTAL_MS = 10000;           // how long a statement waits for the lock of another connection in all (R4-8: in slices that give the event loop back, retry())
// (0 where the system has no such flag: Windows)
const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;
const O_NONBLOCK = fs.constants.O_NONBLOCK ?? 0;

// The pid that the holder wrote into the lock file (PRAGMA user_version: the 4 octets at offset 60 of the header, big-endian), or 0.  Read with plain
// file I/O by a process that does NOT hold the lock: closing a descriptor of the file drops every POSIX lock the process has on it.  Not through a
// symbolic link, and a FIFO does not block it.
export function lockHolderPid(path) {
  let fd;
  try {
    fd = fs.openSync(path, fs.constants.O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    const b = Buffer.alloc(4);
    return fs.readSync(fd, b, 0, 4, 60) === 4 ? b.readInt32BE(0) : 0;
  } catch { return 0; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

// One signer per database file (K-2, 0.7).  The lock is held by the kernel: <db>.signer.lock is a second SQLite file, opened with
// locking_mode=EXCLUSIVE set inside the exclusive transaction that writes it once; in that mode SQLite keeps its EXCLUSIVE lock (fcntl(2) byte-range locks on
// FreeBSD) after the commit until the connection is closed, and the kernel drops it when the process ends, however it ends (SIGKILL, a crash, a
// reboot).  No pid is trusted: the pid inside (user_version) is only for the message of the one that loses.  The file is never removed (removing a
// file that another process has open and is about to lock would let two processes lock two files).  A 0.6.x lock file (a pid as text) is not a
// database: it is emptied (truncation keeps the inode, so two starters racing over it still lock the same file) and used; the 0.6.x signer must not
// be running any more.  Returns a function that releases the lock.
//
// The path is not trusted (0.7): the directory of the database is writable, maybe by another account too (a WebAdmin that shares the file), and
// SQLite follows a symbolic link, as a truncation by name would.  The lock file is made here (O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600: SQLite never
// creates it through a link) or must be a regular file of the signer's effective user with one link; anything else (a symbolic link, a directory, a
// FIFO, a device, a file of another user, a hard link) is refused and left as it is.  A 0.6.x file is emptied through a descriptor opened with
// O_NOFOLLOW once fstat(2) shows the inode that lstat(2) saw.  node:sqlite does not hand out SQLite's descriptor, so once SQLite has opened the file the
// path is looked at again (the same inode) and the file must have no schema (a lock file has none) before anything is written to it.  What is left
// open: a swap of the path between the check and SQLite's open that is undone before the second look (docs/karidns-signer.md, "Lock").
export function acquireFileLock(path, { sqlite, pid = process.pid, euid = process.geteuid?.() }) {
  const ino = lockFileIdentity(path, euid);
  for (let tries = 0; ; tries++) {
    let db;
    try {
      db = new sqlite.DatabaseSync(path);
      // The exclusive lock is taken in SQLite's NORMAL locking mode, and the mode is made EXCLUSIVE only inside the transaction that holds it.  In
      // EXCLUSIVE mode from the start, every starter that reads the file keeps the SHARED lock it took on the way (that mode never lets a lock go),
      // so starters that race all wait for one another and none wins (seen on FreeBSD with 4 processes started at once).  In NORMAL mode a starter
      // that does not get the lock lets go of what it took; the busy timeout lets the others' attempts end before one gives up.  Once committed in
      // EXCLUSIVE mode the lock is kept until the connection closes.  A starter that finds the lock held is refused after LOCK_WAIT_MS.
      db.exec(`PRAGMA busy_timeout = ${LOCK_WAIT_MS}`);
      // SQLite has its descriptor now: the path must still name the file that was checked, and the file must have no tables (a swap of the path
      // that was undone before this look), before anything can write to it (a journal_mode change rewrites the header of a WAL database)
      sameLockFile(path, ino, euid);
      if (db.prepare('SELECT count(*) AS n FROM sqlite_master').get().n !== 0) throw refuse(path, 'it is a database with tables, not a lock file');
      db.exec('PRAGMA journal_mode = MEMORY');          // no -journal file next to the lock file
      db.exec('BEGIN EXCLUSIVE');
      db.exec('PRAGMA locking_mode = EXCLUSIVE');
      db.exec(`PRAGMA user_version = ${pid | 0}`);
      db.exec('COMMIT');
      return () => { try { db.close(); } catch { /* closed */ } };
    } catch (e) {
      try { db?.close(); } catch { /* not open */ }
      if (e.lockFile) throw e;
      const code = sqliteCode(e);
      if (code === SQLITE_BUSY || /database is locked/.test(e.message)) {
        const other = lockHolderPid(path);
        throw new Error(`another karidns-signer ${other > 0 ? `(pid ${other}) ` : ''}works on this database: ${path} is locked`);
      }
      if ((code === SQLITE_NOTADB || code === SQLITE_CORRUPT || /not a database|malformed/.test(e.message)) && tries === 0) {
        emptyLockFile(path, ino);
        continue;
      }
      // the file stays after a run (see above) and is the signer's user's (checked above), but its mode may not let that user write it
      const hint = code === SQLITE_CANTOPEN || code === SQLITE_READONLY
        ? ' (the signer must be able to write it: chmod u+w it, or remove it while no signer runs)' : '';
      throw new Error(`cannot take the lock file ${path}: ${e.message}${hint}`);
    }
  }
}

// A refusal of the lock file itself, passed on as it is
const refuse = (path, why) => Object.assign(new Error(`cannot take the lock file ${path}: ${why}`), { lockFile: true });
const OWNER_HINT = 'chown it to the signer\'s user or remove it while no signer runs';

// What is wrong with the file at the lock path (lstat, bigint), or null
function badLockFile(st, euid) {
  if (st.isSymbolicLink()) return 'it is a symbolic link (refused: the signer does not lock or truncate a file through a link; remove it)';
  if (!st.isFile()) return `it is ${st.isDirectory() ? 'a directory' : 'not a regular file'} (refused; remove it)`;
  if (euid !== undefined && st.uid !== BigInt(euid)) return `it belongs to uid ${st.uid}, not to the signer's user (uid ${euid}): ${OWNER_HINT}`;
  if (st.nlink !== 1n) return `it has ${st.nlink} hard links (refused: it must be a file of its own; remove it)`;
  return null;
}

// The device and inode of the lock file, once checked (or made here, exclusively, never through a link)
function lockFileIdentity(path, euid) {
  for (let i = 0; ; i++) {
    let st = null;
    try { st = fs.lstatSync(path, { bigint: true }); } catch (e) { if (e.code !== 'ENOENT') throw refuse(path, e.message); }
    if (!st) {
      let fd;
      try {
        fd = fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o600);
        st = fs.fstatSync(fd, { bigint: true });
      } catch (e) {
        if (e.code === 'EEXIST' && i < 3) continue;              // made by another starter at the same instant (or planted): look at it
        throw refuse(path, `${e.message} (the signer creates and writes this file: it needs write access to the directory of the database)`);
      } finally { if (fd !== undefined) fs.closeSync(fd); }
    }
    const bad = badLockFile(st, euid);
    if (bad) throw refuse(path, bad);
    return { dev: st.dev, ino: st.ino };
  }
}

// After SQLite has opened and locked it: the path still names the file that was checked
function sameLockFile(path, ino, euid) {
  let st;
  try { st = fs.lstatSync(path, { bigint: true }); } catch (e) { throw refuse(path, `it was replaced while it was opened (${e.message})`); }
  if (badLockFile(st, euid) || st.dev !== ino.dev || st.ino !== ino.ino) throw refuse(path, 'it was replaced while it was opened');
}

// A 0.6.x lock file (not a database) is emptied: through a descriptor that is not a link and is the inode that was checked
function emptyLockFile(path, ino) {
  let fd;
  try {
    fd = fs.openSync(path, fs.constants.O_WRONLY | O_NOFOLLOW | O_NONBLOCK);
    const st = fs.fstatSync(fd, { bigint: true });
    if (!st.isFile() || st.dev !== ino.dev || st.ino !== ino.ino) throw refuse(path, 'it was replaced while it was opened');
    fs.ftruncateSync(fd, 0);
  } catch (e) {
    throw e.lockFile ? e : refuse(path, e.message);
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

export class SqliteDb {
  constructor({ file, sqlite, sleepFn = sleep, busyMs = BUSY_TOTAL_MS }) {
    this.file = file;
    this.sqlite = sqlite;
    this.sleep = sleepFn;
    this.db = null;
    this.releaseLock = null;
    this.busyMs = busyMs;
    this.changesBatch = CHANGES_BATCH;           // (the tests make it small)
  }

  open() {
    this.releaseLock = acquireFileLock(`${this.file}.signer.lock`, { sqlite: this.sqlite });
    try {
      this.db = new this.sqlite.DatabaseSync(this.file);
      this.db.exec(`PRAGMA busy_timeout = ${this.busyMs}`);          // (the checks below wait inside SQLite: nothing else runs yet; the slice of retry() comes after them)
      for (const t of ['karidns_signer_state', 'karidns_key_requests', 'karidns_changes', 'cryptokeys', 'domainmetadata', 'domains']) {
        if (!this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(t)) {
          throw new Error(`table ${t} does not exist in ${this.file} (apply db/karidns_ext.sqlite3.sql)`);
        }
      }
      // 0.7: the zone generation (karidns_zone_state) and the generation of the last signature (karidns_signer_state.signed_generation): catchUp(), recordSuccess()
      const gen = this.db.prepare("SELECT 1 FROM pragma_table_info('karidns_signer_state') WHERE name = 'signed_generation'").get() !== undefined
        && this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'karidns_zone_state'").get() !== undefined;
      if (!gen) {
        throw new Error(`karidns_signer_state has no column signed_generation, or karidns_zone_state is missing, in ${this.file} (a database made before 0.7): `
          + 'apply db/karidns_ext.sqlite3.sql again, then db/karidns_ext_signed_generation.sqlite3.sql once');
      }
      // 0.8: what there is to say about a zone that was signed (recordNotice()); without the column it is in the log only
      this.noNotice = this.db.prepare("SELECT 1 FROM pragma_table_info('karidns_signer_state') WHERE name = 'last_warning'").get() !== undefined
        ? null : 'karidns_signer_state has no column last_warning: apply db/karidns_ext_last_warning.sqlite3.sql once';
      this.db.exec(`PRAGMA busy_timeout = ${BUSY_SLICE_MS}`);
    } catch (e) {
      this.close();
      throw e;
    }
  }

  // Every statement of the signer is made here (R4-8, review of 2026-12-11; the WebAdmin's js-server#2 of round 3 is the same): a busy_timeout of 10 s inside SQLite stood the whole process still while
  // karidns-zone apply held the write lock of a zone (no timer, no signal handled).  The connection waits one short slice (BUSY_SLICE_MS); the rest of BUSY_TOTAL_MS is waited by a timer between
  // the attempts (retryBusy() of node/lib/sqlite.js).  fn is synchronous and is made again as a whole: a transaction that met the lock has been undone, and nothing it wrote is left.
  retry(fn) {
    return retryBusy(async () => busyOr(fn), { busyMs: this.busyMs, sleep: (ms) => this.sleep(ms) });
  }

  close() {
    try { this.db?.close(); } catch { /* closed */ }
    this.db = null;
    this.releaseLock?.();
    this.releaseLock = null;
  }

  // one signer per file: the lock file is the zone lock too
  async tryLock() { return true; }

  async unlock() { /* nothing */ }

  async getMeta(id) {
    return this.retry(() => {
      const rows = this.db.prepare(`SELECT kind, content FROM domainmetadata WHERE domain_id = ? AND upper(kind) IN (${META_KINDS.map(() => '?').join(',')})`).all(id, ...META_KINDS);
      const m = { signer: false, presigned: false, nsec3param: null };
      for (const r of rows) {
        const k = r.kind.toUpperCase();
        if (k === 'X-KARIDNS-SIGNER') m.signer = m.signer || r.content === '1';       // (any row that is 1: the rule of the loader, catchUp and the views; the kind in any case can be there twice)
        else if (k === 'PRESIGNED') m.presigned = m.presigned || r.content === '1';
        else if (k === 'NSEC3PARAM') m.nsec3param = r.content;
      }
      return m;
    });
  }

  async getKeys(id) {
    return this.retry(() => {
      return this.db.prepare('SELECT id, flags, active, published, content FROM cryptokeys WHERE domain_id = ? ORDER BY id').all(id)
        .map((r) => ({ id: r.id, flags: r.flags, active: !!r.active, published: r.published == null ? true : !!r.published, content: r.content }));
    });
  }

  // (as db_pg.js: one transaction for the keys and the note in the request, or the answer `done` of a request of kind add)
  async insertKeys(id, keys, requestId = null, done = null) {
    return this.retry(() => {
      const ins = this.db.prepare('INSERT INTO cryptokeys (domain_id, flags, active, published, content) VALUES (?, ?, 1, 1, ?)');
      this.db.exec('BEGIN IMMEDIATE');
      try {
        if (requestId != null) {
          // (as db_pg.js: only while the request is pending and names no stored keys; a retry after a lost reply inserts nothing)
          const req = this.db.prepare('SELECT state, message FROM karidns_key_requests WHERE id = ?').get(requestId);
          if (!req || req.state !== 'pending' || (req.message ?? '').includes(STORED_KEYS)) {
            this.db.exec('COMMIT');
            return { xid: null, seq_first: null, seq_last: null, ids: noteIds(req?.message), already: true };
          }
        }
        const before = this.db.prepare('SELECT coalesce(max(seq), 0) AS m FROM karidns_changes').get().m;
        const ids = keys.map((k) => Number(ins.run(id, k.flags, k.content).lastInsertRowid));
        const after = this.db.prepare('SELECT coalesce(max(seq), 0) AS m FROM karidns_changes').get().m;
        if (requestId != null && done != null) {
          this.db.prepare("UPDATE karidns_key_requests SET state = 'done', message = ?, done_at = CAST(strftime('%s', 'now') AS INTEGER) WHERE id = ? AND state = 'pending'").run(done, requestId);
        } else if (requestId != null) {
          this.db.prepare("UPDATE karidns_key_requests SET message = ? WHERE id = ? AND state = 'pending'").run(`${STORED_KEYS}${ids.join(',')}`, requestId);
        }
        this.db.exec('COMMIT');
        return { xid: null, seq_first: after > before ? before + 1 : null, seq_last: after > before ? after : null, ids };   // the write id: the log rows are ours
      } catch (e) {
        try { this.db.exec('ROLLBACK'); } catch { /* no transaction */ }
        throw e;
      }
    });
  }

  async pendingRequests(limit) {
    return this.retry(() => {
      return this.db.prepare(`SELECT r.id, r.domain_id AS domainId, d.name AS zone, r.kind, r.algorithm, r.bits, r.key_type AS keyType, r.nsec
        FROM karidns_key_requests r JOIN domains d ON d.id = r.domain_id WHERE r.state = 'pending' ORDER BY r.id LIMIT ?`).all(limit).map((r) => ({ ...r }));
    });
  }

  // (as db_pg.js: a failure keeps the note of the keys an earlier step stored; one connection, so the read and the write are one step)
  async finishRequest(id, state, message, now) {
    return this.retry(() => {
      const old = this.db.prepare('SELECT message FROM karidns_key_requests WHERE id = ?').get(id)?.message;
      const msg = keepStoredNote(old, state, message) ?? message;
      this.db.prepare("UPDATE karidns_key_requests SET state = ?, message = ?, done_at = ? WHERE id = ? AND state = 'pending'").run(state, msg, now, id);
    });
  }

  async storedKeysNote(id) {
    return this.retry(() => {
      return this.db.prepare("SELECT message FROM karidns_key_requests WHERE domain_id = ? AND kind = 'enable' AND instr(message, ?) > 0 ORDER BY id DESC LIMIT 1").get(id, STORED_KEYS)?.message ?? null;
    });
  }

  async dueZones(now, limit) {
    return this.retry(() => {
      return this.db.prepare(`SELECT s.domain_id AS domainId, d.name AS zone, s.attempts FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
        WHERE s.next_due <= ? ORDER BY s.next_due LIMIT ?`).all(now, limit).map((r) => ({ ...r }));
    });
  }

  // The zone is signed, before the server is asked to read it: a server with a zone store looks at this row when it reads the zone, and holds a version whose generation is another.
  // next_due stays (a new row is due at once), so a signer that dies before recordSuccess() signs the zone again and asks for the reload.  PostgreSQL has no use for it: its reload
  // request is a row, and the loader takes the version it finds.
  async recordSigned(id, serial, generation) {
    return this.retry(() => {
      this.db.prepare(`INSERT INTO karidns_signer_state (domain_id, next_due, signed_serial, signed_generation) VALUES (?, 0, ?, ?)
        ON CONFLICT (domain_id) DO UPDATE SET signed_serial = excluded.signed_serial, signed_generation = excluded.signed_generation`).run(id, serial, generation);
    });
  }

  // the generation of the zone now: another one than a signature left says that somebody changed the zone after it
  async zoneGeneration(id) {
    return this.retry(() => Number(this.db.prepare('SELECT generation FROM karidns_zone_state WHERE domain_id = ?').get(id)?.generation ?? 0));
  }

  // (as db_pg.js: with signed_generation, the zone generation the signature left)
  async recordSuccess(id, s) {
    return this.retry(() => {
      this.db.prepare(`INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, min_expire, next_due, attempts, last_error, last_duration_ms, signed_generation)
        VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
        ON CONFLICT (domain_id) DO UPDATE SET signed_at = excluded.signed_at, signed_serial = excluded.signed_serial, min_expire = excluded.min_expire,
          next_due = excluded.next_due, attempts = 0, last_error = NULL, last_duration_ms = excluded.last_duration_ms, signed_generation = excluded.signed_generation`)
        .run(id, s.signedAt, s.serial, s.minExpire, s.nextDue, s.durationMs, s.generation ?? null);
    });
  }

  // the zones whose last_warning says that their reload has not worked yet (a signer that is started asks for it once more): -> [{ domainId, zone, generation, warning }]
  async reloadsWaiting(note) {
    if (this.noNotice) return [];
    return this.retry(() => this.db.prepare(`SELECT s.domain_id AS domainId, d.name AS zone, s.signed_generation AS generation, s.last_warning AS warning FROM karidns_signer_state s
      JOIN domains d ON d.id = s.domain_id WHERE instr(s.last_warning, ?) > 0 AND s.signed_generation IS NOT NULL ORDER BY s.domain_id`).all(note).map((r) => ({ ...r })));
  }

  // (as db_pg.js)
  async recordNotice(id, text) {
    if (this.noNotice) return;
    await this.retry(() => { this.db.prepare('UPDATE karidns_signer_state SET last_warning = ? WHERE domain_id = ? AND last_warning IS NOT ?').run(text, id, text); });
  }

  // attempts + 1, the error, and the next time from the backoff for the new count; returns the new count
  async recordFailure(id, f) {
    return this.retry(() => {
      const old = this.db.prepare('SELECT attempts FROM karidns_signer_state WHERE domain_id = ?').get(id);
      const attempts = (old?.attempts ?? 0) + 1;
      this.db.prepare(`INSERT INTO karidns_signer_state (domain_id, next_due, attempts, last_error, last_duration_ms) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (domain_id) DO UPDATE SET next_due = excluded.next_due, attempts = excluded.attempts, last_error = excluded.last_error,
          last_duration_ms = excluded.last_duration_ms`).run(id, f.nextDue(attempts), attempts, f.error, f.durationMs ?? null);
      return attempts;
    });
  }

  async markDue(ids, now) {
    return this.retry(() => {
      const st = this.db.prepare(`INSERT INTO karidns_signer_state (domain_id, next_due) SELECT id, ? FROM domains WHERE id = ?
        ON CONFLICT (domain_id) DO UPDATE SET next_due = min(next_due, excluded.next_due)`);
      this.db.exec('BEGIN IMMEDIATE');
      try {
        for (const id of ids) st.run(now, id);
        this.db.exec('COMMIT');
      } catch (e) {
        try { this.db.exec('ROLLBACK'); } catch { /* no transaction */ }
        throw e;
      }
    });
  }

  async dropState(id) {
    return this.retry(() => {
      this.db.prepare('DELETE FROM karidns_signer_state WHERE domain_id = ?').run(id);
    });
  }

  // the zones the change log cannot tell us about (start, a log that was pruned past our position): signer zones without a state row, and zones
  // that changed after they were signed (the change log, or the serial of the SOA)
  async catchUp() {
    return this.retry(() => {
      const a = this.db.prepare(`SELECT d.id FROM domains d JOIN domainmetadata m ON m.domain_id = d.id AND upper(m.kind) = 'X-KARIDNS-SIGNER' AND m.content = '1'
        WHERE NOT EXISTS (SELECT 1 FROM karidns_signer_state s WHERE s.domain_id = d.id)`).all();
      // (as db_pg.js: signed_generation NULL or not the zone's generation, for a zone that was signed; no comparison of times)
      const b = this.db.prepare(`SELECT s.domain_id AS id FROM karidns_signer_state s WHERE s.signed_serial IS NOT NULL
        AND (s.signed_generation IS NULL OR coalesce((SELECT z.generation FROM karidns_zone_state z WHERE z.domain_id = s.domain_id), 0) <> s.signed_generation)`).all();
      // the serial of the SOA is not the one the signer wrote (the third word of the content): somebody changed the zone (a disabled SOA row is not the zone's, and a NULL `disabled` is a disabled row, as the loader and the joins of dns_db_sqlite3.c read it)
      const c = this.db.prepare(`WITH s1 AS (SELECT s.domain_id AS id, s.signed_serial AS ss, substr(r.content, instr(r.content, ' ') + 1) AS t
          FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
          JOIN records r ON r.domain_id = s.domain_id AND r.type = 'SOA' AND r.disabled = 0 AND lower(r.name) = lower(d.name) WHERE s.signed_serial IS NOT NULL),
        s2 AS (SELECT id, ss, substr(t, instr(t, ' ') + 1) AS t FROM s1),
        s3 AS (SELECT id, ss, substr(t, 1, instr(t || ' ', ' ') - 1) AS w FROM s2)
        SELECT id FROM s3 WHERE w GLOB '[0-9]*' AND NOT w GLOB '*[^0-9]*' AND length(w) <= 10 AND CAST(w AS INTEGER) <> ss`).all();
      return [...new Set([...a, ...b, ...c].map((r) => r.id))];
    });
  }

  // the subset of ids that are zones of the signer (X-KARIDNS-SIGNER = 1), with their names
  async signerZones(ids) {
    return this.retry(() => {
      const out = [];
      for (let i = 0; i < ids.length; i += CHUNK) {
        const part = ids.slice(i, i + CHUNK);
        out.push(...this.db.prepare(`SELECT d.id AS id, d.name AS name FROM domains d JOIN domainmetadata m ON m.domain_id = d.id AND upper(m.kind) = 'X-KARIDNS-SIGNER' AND m.content = '1'
          WHERE d.id IN (${part.map(() => '?').join(',')})`).all(...part).map((r) => ({ ...r })));
      }
      return out;
    });
  }

  async changesStart() {
    return this.retry(() => {
      return this.db.prepare('SELECT coalesce(max(seq), 0) AS m FROM karidns_changes').get().m;
    });
  }

  // the rows after the cursor (a seq), CHANGES_BATCH at the most; gap: the log was pruned beyond our position, or ends below it (then the cursor returned is the end of the log); more: the batch is full, so the caller reads again at once
  async changesSince(cursor) {
    return this.retry(() => {
      const rows = this.db.prepare('SELECT seq, domain_id AS domainId FROM karidns_changes WHERE seq > ? ORDER BY seq LIMIT ?').all(cursor, this.changesBatch);
      // a gap (as sq_changes_page() of the loader, review of 2026-12-11 R5-2): the log starts after cursor + 1 (pruned), or nothing follows the cursor and the log is below it (emptied,
      // or not the log the cursor came from).  A log that ends at the cursor is not.
      const min = this.db.prepare('SELECT min(seq) AS m FROM karidns_changes').get().m;
      const max = rows.length === 0 && cursor > 0 ? (this.db.prepare('SELECT max(seq) AS m FROM karidns_changes').get().m ?? 0) : null;
      const gap = cursor > 0 && (rows.length === 0 ? max < cursor : min != null && min > cursor + 1);
      return { rows: rows.map((r) => ({ domainId: r.domainId, seq: r.seq, xid: null })), cursor: rows.length ? rows[rows.length - 1].seq : (gap && max !== null ? max : cursor), gap, more: rows.length >= this.changesBatch };
    });
  }

  // SQLite3 has no notification: poll
  async waitForChange(ms) {
    await this.sleep(ms);
  }
}

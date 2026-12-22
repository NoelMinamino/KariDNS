-- karidns_ext_key_algorithms.sqlite3.sql - lets karidns_key_requests of a SQLite3 database made before 0.8 take algorithm 18 (MLDSA44,
-- draft-westerbaan-dnssec-mldsa-04): its CHECK (algorithm IN (8, 10, 13, 14, 15, 16)) becomes CHECK (algorithm IN (8, 10, 13, 14, 15, 16, 18)).  The schema
-- version stays 3.
--
-- Manual: docs/karidns-signer.md ("Key requests") and docs/UPGRADING.md.  The packages karidns-sqlite3 and karidns-db install this file in
-- /usr/local/share/karidns/db/.
--
-- Apply it after db/karidns_ext.sqlite3.sql and BEFORE db/karidns_audit.sqlite3.sql, as the owner of the database file, with the signer and the WebAdmin
-- stopped:
--     sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext.sqlite3.sql
--     sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext_key_algorithms.sqlite3.sql
--     sqlite3 /var/db/karidns/zones.sqlite3 < karidns_audit.sqlite3.sql          (a site that uses the audit log: the signer, the WebAdmin)
-- SQLite3 cannot change a CHECK constraint in place (ALTER TABLE has no such form), so the table is made again in the order of https://sqlite.org/lang_altertable.html,
-- "Making Other Kinds Of Table Schema Changes": a new table karidns_key_requests_new with the new constraint, every row copied into it with its id, the old
-- table dropped, the new one renamed to karidns_key_requests, the indexes made again, the AUTOINCREMENT counter kept (an id is never given twice).  (Not the
-- old table renamed first: since SQLite 3.26 a RENAME also rewrites what refers to the table, which would then point at the old one.)  It is one
-- transaction, and a copy that did not take every row rolls it back (the NOT NULL ON CONFLICT ROLLBACK guard).  .bail on stops the sqlite3 shell at the
-- first error, so nothing after it runs: a database another connection holds (SQLITE_BUSY on BEGIN IMMEDIATE, after the 5 s of .timeout) is left as it
-- was, and no statement of this file ever runs outside the transaction.  Apply it with the sqlite3 shell (the dot commands are the shell's).
-- The triggers on the table go with the old table: they are those of the audit log (karidns_audit_karidns_key_requests_*), and db/karidns_audit.sqlite3.sql,
-- applied after this file as every upgrade does (docs/UPGRADING.md), makes them again; a site without the audit log has none and gets none.
-- A database made by the 0.8 karidns_ext.sqlite3.sql has the new constraint already; applying this file to it (or a second time) makes the same table again
-- and changes nothing else.  The other algorithms (5, 7, 12, 17, 19, 23, ...) are still refused.

.bail on
.timeout 5000
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;

CREATE TABLE karidns_key_requests_new (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id    INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  kind         VARCHAR(6) NOT NULL DEFAULT 'enable' CHECK (kind IN ('enable', 'add')),
  algorithm    INTEGER NOT NULL DEFAULT 13 CHECK (algorithm IN (8, 10, 13, 14, 15, 16, 18)),
  bits         INTEGER NULL CHECK (bits IS NULL OR (bits BETWEEN 1024 AND 8192 AND algorithm IN (8, 10))),
  key_type     VARCHAR(3) NOT NULL DEFAULT 'csk' CHECK (key_type IN ('csk', 'ksk', 'zsk')),
  nsec         VARCHAR(5) NULL CHECK (nsec IS NULL OR (nsec IN ('nsec3', 'nsec') AND kind = 'enable')),
  state        VARCHAR(7) NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'done', 'failed')),
  message      TEXT NULL,
  requested_by INTEGER NULL,
  created_at   INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER)),
  done_at      INTEGER NULL,
  CONSTRAINT karidns_key_requests_done_chk CHECK ((state = 'pending') = (done_at IS NULL))
);
INSERT INTO karidns_key_requests_new (id, domain_id, kind, algorithm, bits, key_type, nsec, state, message, requested_by, created_at, done_at)
  SELECT id, domain_id, kind, algorithm, bits, key_type, nsec, state, message, requested_by, created_at, done_at FROM karidns_key_requests ORDER BY id;
-- every row is in the new table, or the whole transaction is rolled back here
CREATE TEMP TABLE karidns_mig_guard (ok INTEGER NOT NULL ON CONFLICT ROLLBACK);
INSERT INTO karidns_mig_guard (ok)
  SELECT CASE WHEN (SELECT count(*) FROM karidns_key_requests_new) = (SELECT count(*) FROM karidns_key_requests) THEN 1 END;
-- the AUTOINCREMENT counter: at least what the old table had used (the copy sets it to the largest id copied; ids of deleted rows are not given again).
-- The RENAME below moves the row of sqlite_sequence with the table; the DROP takes the old table's.
UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'karidns_key_requests'), 0)) WHERE name = 'karidns_key_requests_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'karidns_key_requests_new', seq FROM sqlite_sequence
  WHERE name = 'karidns_key_requests' AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'karidns_key_requests_new');
DROP TABLE karidns_key_requests;
ALTER TABLE karidns_key_requests_new RENAME TO karidns_key_requests;
CREATE INDEX karidns_key_requests_domain_idx ON karidns_key_requests (domain_id);
CREATE INDEX karidns_key_requests_pending_idx ON karidns_key_requests (id) WHERE state = 'pending';
CREATE UNIQUE INDEX karidns_key_requests_one_pending_idx ON karidns_key_requests (domain_id) WHERE state = 'pending';       -- one open request per zone
DROP TABLE karidns_mig_guard;

COMMIT;
PRAGMA foreign_keys = ON;
-- rows whose zone is gone (the foreign key is enforced only by connections that turn it on): listed, not changed
PRAGMA foreign_key_check(karidns_key_requests);

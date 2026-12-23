-- karidns_ext_last_warning.sqlite3.sql - adds the column karidns_signer_state.last_warning (0.8) to a SQLite3 database whose KariDNS extension tables were
-- made before 0.8.  The schema version stays 3.
--
-- Manual: docs/karidns-signer.md (MONITORING) and docs/UPGRADING.md.  The packages karidns-sqlite3 and karidns-db install this file in
-- /usr/local/share/karidns/db/.
--
-- Apply it once, after db/karidns_ext.sqlite3.sql, as the owner of the database file:
--     sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext_last_warning.sqlite3.sql
-- A database made by the 0.8 karidns_ext.sqlite3.sql has the column already: there (and when it is applied a second time) the statement fails with
-- "duplicate column name: last_warning" and changes nothing.  SQLite3 has no ADD COLUMN IF NOT EXISTS.
--
-- What it is for: what karidns-signer has to say about a zone it did sign (the keys of a rollover); the WebAdmin and its API show it.  Without the column
-- the signer works and says it in its log only.

ALTER TABLE karidns_signer_state ADD COLUMN last_warning TEXT NULL;

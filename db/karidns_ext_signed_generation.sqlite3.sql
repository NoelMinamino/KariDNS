-- karidns_ext_signed_generation.sqlite3.sql - adds the column karidns_signer_state.signed_generation (0.7) to a SQLite3 database whose KariDNS
-- extension tables were made before 0.7.  The schema version stays 3.
--
-- Manual: docs/karidns-signer.md (SCHEDULING, "Changed after its last signature") and docs/UPGRADING.md (section 5).  The packages karidns-sqlite3 and karidns-db install this
-- file in /usr/local/share/karidns/db/.
--
-- Apply it once, after db/karidns_ext.sqlite3.sql, as the owner of the database file:
--     sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext_signed_generation.sqlite3.sql
-- A database made by the 0.7 karidns_ext.sqlite3.sql has the column already: there (and when it is applied a second time) the statement fails with
-- "duplicate column name: signed_generation" and changes nothing.  SQLite3 has no ADD COLUMN IF NOT EXISTS, so karidns_ext.sqlite3.sql cannot do this
-- itself and stay safe to apply again.
--
-- What it is for: the zone generation (karidns_zone_state.generation) the last signature of karidns-signer left.  A zone waits for the signer while its
-- generation is another, or NULL (a row written before 0.7: every signer zone is signed once after the upgrade).  Without the column karidns-signer
-- refuses to start and karidns-dbloader fails the load: apply this file before 0.7 starts.

ALTER TABLE karidns_signer_state ADD COLUMN signed_generation INTEGER NULL CHECK (signed_generation IS NULL OR signed_generation >= 0);

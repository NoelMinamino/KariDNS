-- karidns_writer_role.pgsql.sql - the privileges of the PostgreSQL role that the ZoneImporter (karidns-zone import, dns_zone_import.c) connects as
-- (0.6.0, milestone M2).  The importer replaces or merges the records of a zone, the metadata it owns and the karidns_* rows of the zone, in one
-- transaction.  It never needs the key material of cryptokeys.
--
-- Manual: docs/karidns-dbloader.md (the schema and trigger files, the privileges, the drivers).  The packages karidns-sqlite3, karidns-postgresql
-- and karidns-db install this file in /usr/local/share/karidns/db/, next to karidns_loader_role.pgsql.sql (which the server's loader uses; do
-- not give the loader the rights of this role).
--
-- Create the role yourself (authentication is yours; a UNIX socket with peer authentication for the user who runs the importer is the simplest),
-- then, as a superuser (or the owner of the tables with CREATEROLE):
--     psql -v ON_ERROR_STOP=1 -v role=karidns_writer -v schema=public -f karidns_writer_role.pgsql.sql karidns
-- `role` is the importer's role, `schema` the schema that holds the PowerDNS and karidns_* tables (one run per schema when the views have schemas
-- of their own).  The script can be run again.
--
--   CREATE ROLE karidns_writer LOGIN;            -- or: ... LOGIN PASSWORD '...' for TCP with scram-sha-256
--
-- What it grants:
--   USAGE on the schema.
--   SELECT, INSERT, UPDATE, DELETE on domains, records and domainmetadata (the zone, its records, the metadata the importer owns:
--   PRESIGNED, NSEC3PARAM, X-KARIDNS-FORMAT; every other metadata row is only read, never touched).
--   PostgreSQL 17 and later: MAINTAIN on records (0.7: the importer runs ANALYZE records after an import that wrote or removed 1000 records or more;
--   the locks MAINTAIN allows are no more than UPDATE and DELETE already allow).  Before 17 only the owner may ANALYZE, and autovacuum does it later.
--   SELECT on every karidns_* table of the schema (the schema version, the views, ...), and SELECT, INSERT, UPDATE, DELETE on the zone tables
--   the importer writes: karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs.
--   The change log: nothing beyond SELECT.  The triggers of db/karidns_ext.pgsql.sql that write karidns_changes and karidns_zone_state and prune
--   karidns_changes and karidns_reload_requests are SECURITY DEFINER: they run as the owner (the end of that file), so the importer needs no right to
--   write the log, and must have none (it could otherwise insert, change or delete log rows and make the loader see a change that was not made, or
--   miss one that was).  INSERT (zone, force) on karidns_reload_requests (`import --reload` files a request itself; no right on generation and requested_at, so OVERRIDING SYSTEM VALUE is refused and a table-level INSERT of an older run is taken back).  A run of this script takes back the INSERT,
--   UPDATE, DELETE and TRUNCATE on karidns_changes, the UPDATE, DELETE and TRUNCATE on karidns_reload_requests and the sequence of karidns_changes that it granted before 0.7.
--   INSERT on karidns_zone_version_rrsets and INSERT of every column but id and at on karidns_zone_versions (a trigger numbers a version and sets principal_name and db_role; the history of a zone: `import` and `apply` write a version row in the transaction of the
--   change; nothing but the prune trigger of the owner deletes them).
--   USAGE on the sequences of the tables above (domains.id, records.id, karidns_zone_tagdefs.id, karidns_zone_versions.id are serial columns).
--   cryptokeys: everything is revoked first, then only the COLUMN privilege SELECT (domain_id): the importer asks whether a zone has keys (to warn
--   that data without DNSSEC records makes the loader refuse a zone with keys).  It can never read `content`, the private keys.
--   Nothing on karidns_profiles (beyond SELECT), karidns_server_status, supermasters, comments, tsigkeys, ...
--   The role is not default_transaction_read_only: the importer's transactions write.

\if :{?role}
\else
\echo 'usage: psql -v ON_ERROR_STOP=1 -v role=ROLE -v schema=SCHEMA -f karidns_writer_role.pgsql.sql DATABASE'
\quit
\endif
\if :{?schema}
\else
\set schema public
\endif

GRANT USAGE ON SCHEMA :"schema" TO :"role";
GRANT SELECT, INSERT, UPDATE, DELETE ON :"schema".domains, :"schema".records, :"schema".domainmetadata TO :"role";
REVOKE ALL ON :"schema".cryptokeys FROM :"role";
GRANT SELECT (domain_id) ON :"schema".cryptokeys TO :"role";
-- PostgreSQL 17 and later: MAINTAIN on records, so that karidns-zone can ANALYZE it after a large import (0.7; before 17 only the owner may)
SELECT current_setting('server_version_num')::int >= 170000 AS pg17 \gset
\if :pg17
GRANT MAINTAIN ON :"schema".records TO :"role";
\endif

-- every karidns_* table can be read (the schema version, the views, the tag tables)
SELECT format('GRANT SELECT ON %I.%I TO %I', :'schema', c.relname, :'role')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = :'schema' AND c.relkind IN ('r', 'p') AND c.relname LIKE 'karidns\_%' ESCAPE '\'
 ORDER BY c.relname
\gexec

-- the zone tables the importer writes
SELECT format('GRANT INSERT, UPDATE, DELETE ON %I.%I TO %I', :'schema', c.relname, :'role')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = :'schema' AND c.relkind IN ('r', 'p')
   AND c.relname IN ('karidns_domain_views', 'karidns_record_tags', 'karidns_record_tinydns', 'karidns_zone_tagdefs')
\gexec

-- the zone versions (item E): `import` and `apply` write one row per change; the prune trigger of the table deletes the old ones as the owner
SELECT format('GRANT INSERT ON %I.%I TO %I', :'schema', c.relname, :'role')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = :'schema' AND c.relkind IN ('r', 'p') AND c.relname = 'karidns_zone_version_rrsets'
\gexec

-- the version rows: the columns the importer sets, not id and at (the table numbers and dates a version: a forged id would collide with the sequence);
-- a table-level INSERT of a run before 0.7.x is taken back first
SELECT format('REVOKE INSERT ON %I.karidns_zone_versions FROM %I', :'schema', :'role') WHERE to_regclass(format('%I.karidns_zone_versions', :'schema')) IS NOT NULL
\gexec
SELECT format('GRANT INSERT (domain_id, version, kind, change_set, principal_id, principal_name, db_role, comment, serial_before, serial_after, generation_before, generation_after, rollback_of, delta_complete) ON %I.karidns_zone_versions TO %I', :'schema', :'role')
 WHERE to_regclass(format('%I.karidns_zone_versions', :'schema')) IS NOT NULL
\gexec

-- the change log is written and pruned by the triggers as the owner (SECURITY DEFINER): no write right on it, and none left from a run before 0.7;
-- the reload requests: INSERT (`import --reload`; the prune trigger runs as the owner)
SELECT format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON %I.karidns_changes FROM %I', :'schema', :'role') WHERE to_regclass(format('%I.karidns_changes', :'schema')) IS NOT NULL
\gexec
SELECT format('REVOKE UPDATE, DELETE, TRUNCATE ON %I.karidns_reload_requests FROM %I', :'schema', :'role') WHERE to_regclass(format('%I.karidns_reload_requests', :'schema')) IS NOT NULL
\gexec
SELECT format('REVOKE ALL ON SEQUENCE %s FROM %I', pg_get_serial_sequence(format('%I.karidns_changes', :'schema'), 'seq'), :'role')
 WHERE pg_get_serial_sequence(format('%I.karidns_changes', :'schema'), 'seq') IS NOT NULL
\gexec
SELECT format('REVOKE INSERT ON %I.karidns_reload_requests FROM %I', :'schema', :'role') WHERE to_regclass(format('%I.karidns_reload_requests', :'schema')) IS NOT NULL
\gexec
SELECT format('GRANT INSERT (zone, force) ON %I.karidns_reload_requests TO %I', :'schema', :'role') WHERE to_regclass(format('%I.karidns_reload_requests', :'schema')) IS NOT NULL
\gexec

-- the sequences behind the serial columns of the tables the importer inserts into
SELECT format('GRANT USAGE ON SEQUENCE %I.%I TO %I', n.nspname, s.relname, :'role')
  FROM pg_class s
  JOIN pg_namespace n ON n.oid = s.relnamespace
  JOIN pg_depend d ON d.objid = s.oid AND d.deptype IN ('a', 'i')
  JOIN pg_class t ON t.oid = d.refobjid AND t.relnamespace = n.oid
 WHERE s.relkind = 'S' AND n.nspname = :'schema'
   AND t.relname IN ('domains', 'records', 'domainmetadata', 'karidns_zone_tagdefs', 'karidns_zone_versions')
\gexec

-- Row level security (0.6.0 item B): once db/karidns_api_role.pgsql.sql or db/karidns_signer_role.pgsql.sql has switched RLS on for the tables of the
-- schema, a role without a policy sees no row.  karidns-zone is not bound by grants, so it joins karidns_rls_trusted, a NOLOGIN role whose policy on each of
-- those tables is USING (true) WITH CHECK (true); the role is created here if it is missing, so this script and the API / signer scripts work in either
-- order.  It gets nothing on karidns_auth (users, grants, credentials, the audit log).  Without RLS the membership changes nothing.
SELECT 'CREATE ROLE karidns_rls_trusted NOLOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'karidns_rls_trusted')
\gexec
GRANT karidns_rls_trusted TO :"role";

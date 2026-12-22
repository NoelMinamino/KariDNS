#!/bin/sh
# run_webadmin_webhooks_pg_test.sh - the webhooks of karidns-webadmin (0.8) on PostgreSQL: the scenarios of tests/run_webadmin_webhooks_test.sh (see there) with the
# service as the role karidns_api (db/karidns_api_role.pgsql.sql: row level security on, the queue reached through the functions karidns_auth.webhook_* only) and the
# signer as a role of db/karidns_signer_role.pgsql.sql.  SKIP (exit 0, with the reason) without PostgreSQL or what that file names.
WH_DB=pg; export WH_DB
exec sh "$(dirname "$0")/run_webadmin_webhooks_test.sh"

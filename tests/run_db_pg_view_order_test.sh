#!/bin/sh
# run_db_pg_view_order_test.sh - run_db_view_order_test.sh with the PostgreSQL driver: a schema for each view; a load or a read is held with ACCESS EXCLUSIVE locks (needs a reachable PostgreSQL: KARIDNS_TEST_PG)
exec sh "$(dirname "$0")/run_db_view_order_test.sh" postgresql

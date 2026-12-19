#!/bin/sh
# run_db_catalog_producer_pg_test.sh - run_db_catalog_producer_test.sh on PostgreSQL (the driver of pg_scan, LISTEN, the change log with xid): needs root, a PostgreSQL that tests/db/pg_lib.sh can use, and an unprivileged user for the loader.
exec env DB_BACKEND=postgresql sh "$(dirname "$0")/run_db_catalog_producer_test.sh" "$@"

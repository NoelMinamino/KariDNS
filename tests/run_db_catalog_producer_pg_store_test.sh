#!/bin/sh
# run_db_catalog_producer_pg_store_test.sh - run_db_catalog_producer_pg_test.sh with the zone store on.
exec env DB_BACKEND=postgresql DB_STORE=on sh "$(dirname "$0")/run_db_catalog_producer_test.sh" "$@"

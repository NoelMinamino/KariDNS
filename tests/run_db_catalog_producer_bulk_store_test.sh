#!/bin/sh
# run_db_catalog_producer_bulk_store_test.sh - run_db_catalog_producer_bulk_test.sh with the zone store on (the store protocol: the drain of the change log, stamps with the member list in them).
exec env DB_STORE=on sh "$(dirname "$0")/run_db_catalog_producer_bulk_test.sh" "$@"

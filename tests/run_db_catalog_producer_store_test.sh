#!/bin/sh
# run_db_catalog_producer_store_test.sh - run_db_catalog_producer_test.sh with the zone store on (the store protocol: stamps with the member list in them, CHANGES, FETCH_REQ with the serial the Backend has).
exec env DB_STORE=on sh "$(dirname "$0")/run_db_catalog_producer_test.sh" "$@"

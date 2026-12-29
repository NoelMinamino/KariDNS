#!/bin/sh
# run_replicate_servers_pg_test.sh - run_replicate_servers_test.sh with the first upstream on a PostgreSQL database (0.8 B3).
# SKIP when PostgreSQL is not reachable (tests/db/pg_lib.sh: KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER).  Needs root, FreeBSD and an OpenSSL with ML-KEM, like the other one.
exec env SERVERS_DRIVER=postgresql sh "$(dirname "$0")/run_replicate_servers_test.sh" "$@"

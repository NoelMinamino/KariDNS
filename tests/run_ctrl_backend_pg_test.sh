#!/bin/sh
# run_ctrl_backend_pg_test.sh - the operations of the remote control channel on zones of a PostgreSQL database (0.8 B1): part E of run_ctrl_backend_test.sh.
# SKIP when PostgreSQL is not reachable (tests/db/pg_lib.sh: KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER).  Needs root, FreeBSD and an OpenSSL with ML-KEM, like the SQLite3 test.
exec env CTRL_DRIVER=postgresql sh "$(dirname "$0")/run_ctrl_backend_test.sh" "$@"

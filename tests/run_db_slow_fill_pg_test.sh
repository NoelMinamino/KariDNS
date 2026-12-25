#!/bin/sh
# run_db_slow_fill_pg_test.sh - run_db_slow_fill_test.sh with PostgreSQL (needs what that needs, and a PostgreSQL that tests/db/pg_lib.sh can use).
exec env DB_BACKEND=postgresql sh "$(dirname "$0")/run_db_slow_fill_test.sh" "$@"

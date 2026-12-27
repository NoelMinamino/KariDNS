#!/bin/sh
# run_db_signer_hold_pg_test.sh - a reload of one zone and karidns-signer, PostgreSQL (0.8; H1 to H6 of run_db_signer_restart_test.sh, run_hold()), without the zone store and with it:
# a version that waits for the signer is held and karictl says so, `force` reads it as it is, and the loader looks at the held zones again each poll-interval.  Root; SKIP otherwise and without PostgreSQL.
exec env SIGNER_HOLD=on SIGNER_DB=pg sh "$(dirname "$0")/run_db_signer_restart_test.sh" "$@"

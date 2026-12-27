#!/bin/sh
# run_signer_busy_pg_test.sh - karidns-signer on PostgreSQL and a zone that somebody changes every 0.7 s (0.8; sg_phase_busy of tests/lib/signer_lib.sh): it is served meanwhile, never with the
# signatures of another version.  Before the fix each reload request waited `coalesce` and then found a newer change, so the zone was held as long as the changes went on.  Needs root; SKIP as
# tests/run_signer_pg_test.sh.  About 90 s.
SG_BUSY=on
export SG_BUSY
exec sh "$(dirname "$0")/run_signer_pg_test.sh"

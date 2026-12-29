#!/bin/sh
# run_signer_busy_pg_test.sh - karidns-signer on PostgreSQL and a zone that somebody changes all the time (0.8; sg_phase_busy and sg_phase_late of tests/lib/signer_lib.sh).
#   on    a change every 0.7 s: the zone is served meanwhile, never with the signatures of another version.  Before the fix each reload request waited `coalesce` and then found a newer change, so the
#         zone was held as long as the changes went on.
#   late  a change every 4 s, a loader that needs 9 s for a body (karidns-dbloader-evict), and a CSK that is replaced by a CSK and a ZSK: the CSK goes on signing until the server serves the new DNSKEY
#         RRset.  Before the fix the server said that a reload was done when it had taken note of the zone, and the zone was signed by a ZSK alone that no server had ever published.
# Needs root; SKIP as tests/run_signer_pg_test.sh.  About 5 minutes.
rc=0
for SG_BUSY in on late; do
    export SG_BUSY
    sh "$(dirname "$0")/run_signer_pg_test.sh" || rc=1
done
exit $rc

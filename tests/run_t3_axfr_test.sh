#!/bin/sh
# run_t3_axfr_test.sh - the distribution test T3 (0.8 B3) with zones that came by AXFR: a primary with a catalog zone (KariDNS, and BIND where it is installed), a secondary that gives them, L
# T3_SEED, T3_SECONDS, T3_VERBOSE: see run_t3_files_test.sh.  About 300 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
. "$DIR/lib_t3.sh"
t3_main axfr named

#!/bin/sh
# run_t3_relay_test.sh - the distribution test T3 (0.8 B3) with relays: O - R1 - R2 - L, and O with two relays that have each other as the second upstream (tests/t3/t3_run.pl).  About 300 s.
# T3_SEED, T3_SECONDS, T3_VERBOSE: see run_t3_files_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
. "$DIR/lib_t3.sh"
t3_main chain cross

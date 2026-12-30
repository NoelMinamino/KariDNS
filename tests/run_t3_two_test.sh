#!/bin/sh
# run_t3_two_test.sh - the distribution test T3 (0.8 B3) with two feeds: a server that takes both and gives both on, and one behind it, with zones that came by AXFR, so that both feeds have zones that are
# older than the feed (tests/t3/t3_run.pl, set-up "two").  About 780 s.
# T3_SEED, T3_SECONDS, T3_VERBOSE: see run_t3_files_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
. "$DIR/lib_t3.sh"
t3_main two

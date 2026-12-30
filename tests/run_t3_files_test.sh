#!/bin/sh
# run_t3_files_test.sh - the distribution test T3 (0.8 B3): zones of files at O, taken by L, while edits and faults go on at random (tests/t3/t3_run.pl).  About 140 s.
# Once more with the same plan: T3_SEED=<the seed that it says>.  T3_SECONDS: so long are the faults, 40; T3_VERBOSE=1: all that is done.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
. "$DIR/lib_t3.sh"
t3_main files

#!/bin/sh
# run_t3_db_test.sh - the distribution test T3 (0.8 B3) with two origins, one with an SQLite3 database and one with files, and L that takes from both (tests/t3/t3_run.pl).  About 140 s.
# T3_SEED, T3_SECONDS, T3_VERBOSE: see run_t3_files_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
. "$DIR/lib_t3.sh"
t3_main db

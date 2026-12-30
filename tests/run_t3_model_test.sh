#!/bin/sh
# run_t3_model_test.sh - the model of the distribution test T3 (0.8 B3) by itself: tests/t3/model_test.pl.  Needs nothing but perl.  About 30 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
exec "$PERL" "$DIR/t3/model_test.pl" 20

#!/bin/sh
# suite_durations_from_logs.sh - tests/suite_durations.tsv from the job logs of CI coverage shards.
#
# usage: sh tests/suite_durations_from_logs.sh JOBLOG... > tests/suite_durations.tsv
#
# A JOBLOG is the log of one job "Coverage suite I/4" (gh api --allow-escape-sequences repos/OWNER/REPO/actions/jobs/ID/logs > file; colours and
# carriage returns are stripped here).  The lines "[ PASS ] <test> (<N>s)" are turned into the summary lines tests/suite_durations.sh reads, which
# then keeps the largest time of a test over all the logs: give it the 4 parts of 2-3 green runs of main (refresh: tests/TEST_MATRIX.md, "Shards").
set -u

if [ "$#" -eq 0 ]; then
    echo "usage: $0 JOBLOG... > tests/suite_durations.tsv" >&2
    exit 2
fi
for f in "$@"; do
    [ -r "$f" ] || { echo "$0: cannot read $f" >&2; exit 1; }
done
here=$(dirname "$0")
tmp=$(mktemp "${TMPDIR:-/tmp}/suite_durations.XXXXXX") || exit 1
trap 'rm -f "$tmp"' EXIT; trap "exit 129" HUP; trap "exit 130" INT; trap "exit 143" TERM
cat "$@" | sed 's/\x1b\[[0-9;]*m//g; s/\r$//' | awk '
    /\[ PASS \] / {
        i = index($0, "[ PASS ] ")
        n = split(substr($0, i + 9), f, " ")
        if (n >= 2 && f[2] ~ /^\([0-9]+s\)$/) printf "PASS|%s|x|%d\n", f[1], substr(f[2], 2) + 0
    }
' > "$tmp"
[ -s "$tmp" ] || { echo "$0: no [ PASS ] lines in the logs" >&2; exit 1; }
sh "${here}/suite_durations.sh" "$tmp"

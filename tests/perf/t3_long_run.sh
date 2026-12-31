#!/bin/sh
# t3_long_run.sh - the distribution test T3 (0.8 B3) for hours: tests/t3/t3_run.pl with the faults of all kinds, one set-up after the other, each round with another seed.
# Not part of the test suite (that runs the small form, tests/run_t3_*_test.sh).  Needs root, FreeBSD, and the programs of the source tree.
#
# Usage: sh tests/perf/t3_long_run.sh [--hours N] [--setups "files db chain cross two axfr named"] [--seed N] [--round SEC] [--part SEC] [--out DIR] [--zones N,N]
#   --hours N     so long in all (24)
#   --setups L    the set-ups, in turn (default: all that this server has the parts for)
#   --seed N      of the first run; each run after it has the next one.  A run that fails says how to do it once more
#   --part SEC    of faults in one run (3600), and --round SEC between two times of rest (120): memory and descriptors are compared over the rounds of a run
#   --zones L     first the acceptance of the design, for these numbers of zones: how long until every server has a change (default none; 100,1000,10000)
#   --out DIR     the output of each run, and of one that failed also its directories (default ./t3_long)
# Exit status: 0; 1 when a run failed; 2 for a usage error.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
HOURS=24; SETUPS="files db chain cross two axfr named"; SEED=1; ROUND=120; PART=3600; OUT=./t3_long; ZONES=""
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) sed -n '/^# Usage:/,/^# Exit status:/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        --hours | --setups | --seed | --round | --part | --out | --zones) [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; } ;;
        *) echo "unknown argument '$1' (--help)" >&2; exit 2 ;;
    esac
    case $1 in --hours) HOURS=$2 ;; --setups) SETUPS=$2 ;; --seed) SEED=$2 ;; --round) ROUND=$2 ;; --part) PART=$2 ;; --out) OUT=$2 ;; --zones) ZONES=$2 ;; esac
    shift 2
done
for _v in "$HOURS" "$SEED" "$ROUND" "$PART"; do case $_v in "" | *[!0-9]*) echo "'$_v' is not a number" >&2; exit 2 ;; esac; done
[ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 2; }
mkdir -p "$OUT" || exit 2
BAD=0; N=0
one() {      # SETUP NAME VAR=VALUE...
    _set=$1; _log=$OUT/$2.log; shift 2
    # (a script of its own for each run: its EXIT trap ends whatever that run has started)
    env "$@" T3_KEEP=1 T3_VERBOSE=1 sh -c 'set -u; DIR=$1; . "$DIR/lib_proc.sh"; . "$DIR/lib_ctrl.sh"; . "$DIR/lib_t3.sh"; t3_main "$2"' t3 "$DIR" "$_set" > "$_log" 2>&1 < /dev/null
    _r=$?
    if grep -q '^SKIP' "$_log"; then grep -m1 '^SKIP' "$_log"; rm -f "$_log"; return 2; fi
    echo "$(date '+%F %T') $_log: $(grep 'checks passed' "$_log" | tail -1 | sed 's/^ *[0-9.]* *//')"
    [ $_r = 0 ] || { BAD=$((BAD + 1)); grep FAIL "$_log" | head -5 | cut -c1-300; }
    return 0
}
for _z in $(echo "$ZONES" | tr ',' ' '); do one files "zones-$_z" T3_ZONES="$_z" T3_SEED="$SEED" && grep 'everywhere after' "$OUT/zones-$_z.log"; done
END=$(($(date +%s) + HOURS * 3600))
while [ "$(date +%s)" -lt $END ]; do
    _did=0
    for _s in $SETUPS; do
        [ "$(date +%s)" -lt $END ] || break
        _left=$((END - $(date +%s))); [ $_left -gt "$PART" ] && _left=$PART
        N=$((N + 1))
        one "$_s" "$(printf %04d $N)-$_s-$SEED" T3_FAULTS= T3_SECONDS="$_left" T3_ROUND="$ROUND" T3_SEED="$SEED" && _did=1
        SEED=$((SEED + 1))
    done
    [ $_did = 1 ] || { echo "nothing to run"; exit 2; }
done
echo "$N runs, $BAD of them failed"
[ $BAD = 0 ]

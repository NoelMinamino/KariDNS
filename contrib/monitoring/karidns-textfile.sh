#!/bin/sh
# karidns-textfile.sh - write the counters of karidns for the textfile collector of node_exporter (docs/monitoring.md).
#
#   karidns-textfile.sh OUTFILE [KARICTL-OPTION...]
#
# Writes `karictl stats` and the gauge karidns_up (1: karictl got them, 0: it did not) into OUTFILE, replaced in one step.  The options
# are karictl's own, given before the command, such as -s SOCKET and -c CONFIG.  KARICTL names the program, KARIDNS_STATS_ARGS holds
# options of `stats` (for example "--limit 1000" on a server with very many zones).
# cron's PATH does not have /usr/local/bin, where karictl is
PATH=$PATH:/usr/local/bin
KARICTL=${KARICTL:-karictl}
[ $# -ge 1 ] || { echo "usage: $0 OUTFILE [karictl options...]" >&2; exit 64; }
out=$1
shift
tmp="$out.tmp.$$"
trap 'rm -f "$tmp" "$tmp.stats"' EXIT
trap 'exit 1' HUP INT TERM
umask 022

up=0
# (a partial answer of a failed command is thrown away)
"$KARICTL" -t 10 "$@" stats -f prometheus $KARIDNS_STATS_ARGS > "$tmp.stats" && up=1
{
    echo '# HELP karidns_up 1 when karictl got the counters of the server.'
    echo '# TYPE karidns_up gauge'
    echo "karidns_up $up"
    [ "$up" = 0 ] || cat "$tmp.stats"
} > "$tmp" || exit 1
mv "$tmp" "$out"

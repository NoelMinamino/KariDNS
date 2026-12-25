#!/bin/sh
# t4_long_run.sh - a steady query load on one server for minutes or hours, with its counters and memory sampled per interval.
# Not part of the test suite: it measures.  Meant for a small (512 MB - 1 GB) server: does it keep answering, and what do its drop
# counters and RSS do over time, with or without memory pressure?  Send it only at servers you run.
#
# Usage: sh tests/perf/t4_long_run.sh {--zones-file PATH | --query-file PATH} [options]     (from the top of the source tree)
#   --server HOST:PORT    the server ([ADDR]:PORT for IPv6; default 127.0.0.1:53)
#   --start-karidns CONF  start karidns with CONF and stop it at the end; CONF must listen on --server
#   --ctl-sock PATH       karictl control socket, for the counters
#   --ctl-conf PATH       karictl key file (default: karictl's own)
#   --client dnsqps|dnsswarm   the load generator (default dnsqps); every interval is one run of it
#   --qps N               queries (dnsqps) or lookups (dnsswarm) per second (default 1000)
#   --duration SEC        how long (default 60; 14400 = 4 hours)
#   --interval SEC        sample interval (default 60; 5 for a short run)
#   --zones-file PATH     names, one per line; drawn with Zipf popularity (dnsqps -z, dnsswarm -d)
#   --query-file PATH     "name type" lines (dnsqps -d, dnsswarm -d)
#   --pressure-mb MB      hold MB of memory on THIS host and keep touching it (default 0 = off; needs cc)
#   --pid PID             the server to take the RSS of, when it was not started here
#   --out DIR             report directory (default ./t4_out)
#   --karidns P --karictl P --dnsqps P --dnsswarm P --dag P    binaries (default ./NAME)
# Exit status: 0; 1 when the server ended during the run; 2 for a usage or set-up error or a server that did not start.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/../lib_proc.sh"

die() { echo "t4: $*" >&2; exit 2; }
usage() { sed -n '/^# Usage:/,/^# Exit status:/p' "$0" | sed 's/^# \{0,1\}//'; }

SERVER=127.0.0.1:53; CONF=""; CTLSOCK=""; CTLCONF=""; CLIENT=dnsqps; QPS=1000; DURATION=60; INTERVAL=60
ZFILE=""; QFILE=""; PRESSURE=0; SPID=""; OUT=t4_out
KARIDNS=./karidns; KARICTL=./karictl; DNSQPS=./dnsqps; DNSSWARM=./dnsswarm; DAG=./dag
while [ $# -gt 0 ]; do
    case "$1" in
    -h|--help) usage; exit 0 ;;
    --server|--start-karidns|--ctl-sock|--ctl-conf|--client|--qps|--duration|--interval|--zones-file|--query-file|--pressure-mb|--pid|--out|--karidns|--karictl|--dnsqps|--dnsswarm|--dag)
        [ $# -ge 2 ] || die "$1 needs a value" ;;
    *) die "unknown argument '$1' (--help)" ;;
    esac
    case "$1" in
    --server) SERVER=$2 ;; --start-karidns) CONF=$2 ;; --ctl-sock) CTLSOCK=$2 ;; --ctl-conf) CTLCONF=$2 ;; --client) CLIENT=$2 ;;
    --qps) QPS=$2 ;; --duration) DURATION=$2 ;; --interval) INTERVAL=$2 ;; --zones-file) ZFILE=$2 ;; --query-file) QFILE=$2 ;;
    --pressure-mb) PRESSURE=$2 ;; --pid) SPID=$2 ;; --out) OUT=$2 ;; --karidns) KARIDNS=$2 ;; --karictl) KARICTL=$2 ;;
    --dnsqps) DNSQPS=$2 ;; --dnsswarm) DNSSWARM=$2 ;; --dag) DAG=$2 ;;
    esac
    shift 2
done
for v in "$QPS" "$DURATION" "$INTERVAL" "$PRESSURE"; do
    case "$v" in ''|*[!0-9]*) die "--qps, --duration, --interval and --pressure-mb take whole numbers ('$v')" ;; esac
done
[ "$QPS" -ge 1 ] && [ "$DURATION" -ge 1 ] && [ "$INTERVAL" -ge 1 ] || die "--qps, --duration and --interval must be at least 1"
case "$SERVER" in
\[*\]:*) HOST=${SERVER#\[}; HOST=${HOST%%\]*}; PORT=${SERVER##*:} ;;
*:*) HOST=${SERVER%:*}; PORT=${SERVER##*:} ;;
*) die "--server takes HOST:PORT" ;;
esac
case "$PORT" in ''|*[!0-9]*) die "--server: bad port '$PORT'" ;; esac
[ -n "$ZFILE" ] || [ -n "$QFILE" ] || die "give --zones-file or --query-file"
[ -z "$ZFILE" ] || [ -z "$QFILE" ] || die "--zones-file and --query-file exclude each other"
NAMES=${ZFILE:-$QFILE}
[ -r "$NAMES" ] || die "cannot read $NAMES"
case "$CLIENT" in
dnsqps) [ -x "$DNSQPS" ] || die "$DNSQPS is not executable (make dnsqps)" ;;
dnsswarm) [ -x "$DNSSWARM" ] || die "$DNSSWARM is not executable (make dnsswarm)" ;;
*) die "--client is dnsqps or dnsswarm" ;;
esac
[ -x "$DAG" ] || die "$DAG is not executable (make dag)"
[ -z "$CTLSOCK" ] || [ -x "$KARICTL" ] || die "$KARICTL is not executable (make karictl)"
[ -z "$CONF" ] || { [ -x "$KARIDNS" ] && [ -r "$CONF" ]; } || die "--start-karidns needs $KARIDNS and a readable configuration"

mkdir -p "$OUT" || die "cannot create $OUT"
W=$(mktemp -d "${TMPDIR:-/tmp}/t4run.XXXXXX") || die "mktemp failed"
CPID=""; HPID=""; KPID=""

tree_pids() {
    for _tp in "$@"; do
        echo "$_tp"
        # shellcheck disable=SC2046
        tree_pids $(pgrep -P "$_tp" 2>/dev/null)
    done
}
cleanup() {
    [ -z "$CPID" ] || kari_kill_tree "$CPID"
    [ -z "$HPID" ] || kari_kill_tree "$HPID"
    if [ -n "$KPID" ]; then
        _all=$(tree_pids "$KPID")
        kill "$KPID" 2>/dev/null
        _i=0; _left=$_all
        while [ -n "$_left" ] && [ $_i -lt 100 ]; do
            _left=""
            for _p in $_all; do kari_alive "$_p" && _left="$_left $_p"; done
            [ -z "$_left" ] || sleep 0.1
            _i=$((_i + 1))
        done
        # shellcheck disable=SC2086
        [ -z "$_left" ] || kari_kill_tree $_left
    fi
    wait 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

# ---------------------------------------------------------------- server, pressure
answers() { "$DAG" @"$HOST" -p "$PORT" . SOA +nohexdump +time=1 +tries=1 >/dev/null 2>&1; }
if [ -n "$CONF" ]; then
    ! answers || die "something already answers on $SERVER"
    # lib_proc.sh exports KARIDNS_NO_DEFAULT_STORE=1 for the tests; a measured server runs with the default zone store, as in production
    env -u KARIDNS_NO_DEFAULT_STORE "$KARIDNS" -f "$CONF" > "$OUT/karidns.log" 2>&1 &
    KPID=$!; SPID=$KPID
    i=0
    while ! { answers && { [ -z "$CTLSOCK" ] || [ -S "$CTLSOCK" ]; }; }; do
        kari_alive "$KPID" || die "karidns ended: see $OUT/karidns.log"
        sleep 0.2; i=$((i + 1))
        [ $i -lt 1500 ] || die "karidns does not answer on $SERVER (see $OUT/karidns.log)"
    done
else
    answers || die "no answer from $SERVER"
    [ -z "$SPID" ] || kari_alive "$SPID" || die "--pid: no process $SPID"
fi

PRESSURE_STATE=off
if [ "$PRESSURE" -gt 0 ]; then
    PRESSURE_STATE="skipped (no C compiler)"
    cat > "$W/hog.c" <<'EOF'
/* hold argv[1] MiB and keep touching every page, so that the memory stays in use; wired with mlock() when the limits allow it */
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv) {
    size_t mb = argc > 1 ? (size_t)strtoul(argv[1], NULL, 10) : 0, n = mb << 20, page = (size_t)sysconf(_SC_PAGESIZE);
    volatile unsigned char *p = malloc(n);
    unsigned char v = 1;
    if (!mb || !p) { puts("failed"); return 1; }
    for (size_t i = 0; i < n; i += page) p[i] = v;
    puts(mlock((const void *)p, n) == 0 ? "locked" : "not locked");
    fflush(stdout);
    for (;;) {
        sleep(1);
        v++;
        for (size_t i = 0; i < n; i += page) p[i] = v;
    }
}
EOF
    if command -v "${CC:-cc}" >/dev/null 2>&1 && "${CC:-cc}" -O1 -o "$W/hog" "$W/hog.c" 2>"$W/cc.err"; then
        "$W/hog" "$PRESSURE" > "$W/hog.out" 2>&1 &
        HPID=$!
        i=0
        while [ ! -s "$W/hog.out" ] && kari_alive "$HPID" && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
        case "$(cat "$W/hog.out" 2>/dev/null)" in
        locked|"not locked") PRESSURE_STATE="$PRESSURE MB ($(cat "$W/hog.out"))" ;;
        *)
            if [ ! -s "$W/hog.out" ] && kari_alive "$HPID"; then PRESSURE_STATE="timeout ($PRESSURE MB not held after 60 s, hog stopped)"
            else PRESSURE_STATE="failed (could not allocate $PRESSURE MB)"; fi
            kari_kill_tree "$HPID"; wait "$HPID" 2>/dev/null; HPID="" ;;
        esac
    fi
    echo "t4: memory pressure: $PRESSURE_STATE"
fi

# ---------------------------------------------------------------- sampling
num() {  # num KEY FILE : the number after the first "KEY": of a JSON report ("-" when absent)
    _n=$(grep -o "\"$1\":-\{0,1\}[0-9.]*" "$2" | head -n 1 | cut -d: -f2)
    echo "${_n:--}"
}
ms() { awk -v s="$1" 'BEGIN { if (s == "-") print "-"; else printf "%.3f\n", s * 1000 }'; }
rss() {  # rss NAME : KB of the server's processes called NAME, added up ("-" when there is none or none is known)
    if [ -n "$SPID" ]; then
        _list=$(tree_pids "$SPID" | tr '\n' ',' | sed 's/,$//')
        set -- "$1" -p "$_list"
    else  # not started here and no --pid: every process of that name, only when the server is on this host
        case "$HOST" in 127.*|::1|localhost) set -- "$1" -A ;; *) echo -; return ;; esac
    fi
    _n=$1; shift
    # (the system may cut a command name to 15 characters)
    ps "$@" -o rss= -o comm= 2>/dev/null |
        awk -v n="$_n" '$2 == n || $2 == substr(n, 1, 15) { s += $1; c++ } END { if (c) print s; else print "-" }'
}
# counters : "key=value" lines of the server in $W/ctr: store.* counters and a few lines of status.  $W/ctr is replaced only when
# both karictl calls succeeded, so a failed read leaves the last good one.
: > "$W/ctr"
counters() {
    [ -n "$CTLSOCK" ] || return 1
    set -- -s "$CTLSOCK"
    [ -z "$CTLCONF" ] || set -- "$@" -f "$CTLCONF"
    "$KARICTL" "$@" store -k > "$W/store" 2>/dev/null || return 1
    "$KARICTL" "$@" status > "$W/status" 2>/dev/null || return 1
    { grep -E '^store\.(park|lookup|cold|cold_page|attach|detach)\.' "$W/store" | grep -v -E '\.(hist|p[0-9]+_us|max_us)'
    awk -F ': ' '
        /^number of zones:/ { print "status.zones=" $2 + 0 }
        /^tcp clients:/ { print "status.tcp_clients=" $2 + 0 }
        /^RRL dropped:/ { print "status.rrl_dropped=" $2 + 0 }
        /^IPC dropped/ { print "status.ipc_dropped=" $NF + 0 }
        /^queries not answered while/ { print "status.not_ready_drop=" $NF + 0 }' "$W/status"; } > "$W/ctr.new"
    [ -s "$W/ctr.new" ] || return 1
    mv "$W/ctr.new" "$W/ctr"
}
ctr_sum() {  # ctr_sum PREFIX : the sum of the counters that start with PREFIX ("-" when the server has none)
    awk -F '=' -v p="$1" 'index($1, p) == 1 { s += $2; c++ } END { if (c) printf "%.0f\n", s; else print "-" }' "$W/ctr"
}

pid_alive() {  # retry once after 0.2 s so a transient ps failure under memory pressure is not taken for process death
    kari_alive "$1" && return 0
    sleep 0.2
    kari_alive "$1"
}
DIED_UTC=""; DIED_S=""
watch_server() {  # note when the server (ours, or --pid) is first seen gone
    [ -z "$DIED_UTC" ] && [ -n "$SPID" ] || return 0
    pid_alive "$SPID" && return 0
    DIED_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ); DIED_S=$(($(date +%s) - START))
    echo "t4: the server ended during the run (seen at $DIED_S s)" >&2
}
HOG_DIED_S=""; HOG=off
watch_hog() {  # HOG = off (none running from the start), alive or dead
    [ -n "$HPID" ] || return 0
    if pid_alive "$HPID"; then HOG=alive; return 0; fi
    HOG=dead
    [ -n "$HOG_DIED_S" ] || { HOG_DIED_S=$(($(date +%s) - START)); echo "t4: the memory hog died during the run (seen at $HOG_DIED_S s)" >&2; }
}

run_client() {  # run_client SECONDS : one run, its JSON in $W/json
    if [ "$CLIENT" = dnsqps ]; then
        if [ -n "$ZFILE" ]; then set -- -z "$ZFILE" -l "$1"; else set -- -d "$QFILE" -l "$1"; fi
        "$DNSQPS" -r -s "$HOST" -p "$PORT" -Q "$QPS" -t 2 --json "$@" > "$W/json" 2> "$W/client.err" &
    else
        _s=$SERVER
        "$DNSSWARM" -s "$_s" -d "$NAMES" -Q "$QPS" -l "$1" -j > "$W/json" 2> "$W/client.err" &
    fi
    CPID=$!
    while kari_alive "$CPID"; do watch_server; sleep 0.5; done
    wait "$CPID"; _crc=$?
    CPID=""
    return $_crc
}

printf 'time\telapsed_s\tsent\tanswered\tlost\tloss_pct\tp50_ms\tp99_ms\tmax_ms\trss_karidns_kb\trss_dbloader_kb\tpark_drop\tlookup_drop\tcold_shed_admit\thog\tcounters\n' > "$OUT/t4_samples.tsv"
counters; cp "$W/ctr" "$W/ctr.first"
CTR_S=0; CTR_FAILED=""
[ -z "$CTLSOCK" ] || [ -s "$W/ctr.first" ] || die "karictl gives no counters (check --ctl-sock and --ctl-conf)"
echo "t4: $CLIENT at $QPS/s on $SERVER for $DURATION s, a sample every $INTERVAL s"
START=$(date +%s); DONE=0; ROWS=0
while [ $DONE -lt "$DURATION" ]; do
    step=$INTERVAL
    [ $((DONE + step)) -le "$DURATION" ] || step=$((DURATION - DONE))
    run_client "$step"; rc=$?
    DONE=$((DONE + step))
    watch_server
    if [ $rc -ge 2 ] && [ ! -s "$W/json" ]; then
        cat "$W/client.err" >&2
        [ -n "$DIED_UTC" ] || die "$CLIENT failed (status $rc)"
        break
    fi
    if [ "$CLIENT" = dnsqps ]; then
        sent=$(num sent "$W/json"); got=$(num completed "$W/json"); lost=$(num lost "$W/json")
    else
        sent=$(num lookups "$W/json"); got=$(num ok "$W/json"); lost=$(num failed "$W/json")
    fi
    loss=$(awk -v l="$lost" -v s="$sent" 'BEGIN { if (s + 0 > 0) printf "%.4f\n", 100 * l / s; else print "-" }')
    park="-"; lookup="-"; cold="-"; all="-"
    if counters; then
        CTR_S=$(($(date +%s) - START)); CTR_FAILED=""
        park=$(ctr_sum store.park.drop.); lookup=$(ctr_sum store.lookup.drop.); cold=$(ctr_sum store.cold_page.shed_admit)
        all=$(tr '\n' ';' < "$W/ctr")
    elif [ -n "$CTLSOCK" ]; then
        CTR_FAILED=1
        echo "t4: warning: no counters from karictl at $DONE s" >&2
    fi
    watch_hog
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(($(date +%s) - START))" "$sent" "$got" "$lost" "$loss" \
        "$(ms "$(num p50 "$W/json")")" "$(ms "$(num p99 "$W/json")")" "$(ms "$(num max "$W/json")")" \
        "$(rss karidns)" "$(rss karidns-dbloader)" \
        "$park" "$lookup" "$cold" "$HOG" "$all" >> "$OUT/t4_samples.tsv"
    ROWS=$((ROWS + 1))
    tail -n 1 "$OUT/t4_samples.tsv" | awk -F '\t' '{ print "t4: " $2 " s: sent " $3 ", lost " $5 ", p99 " $8 " ms, RSS " $10 " KB" }'
    [ -z "$DIED_UTC" ] || break
done
watch_server
watch_hog
ELAPSED=$(($(date +%s) - START))

# ---------------------------------------------------------------- summary
{
    echo "# T4 long run"
    echo
    echo "- load generator host: $(uname -srm)"
    echo "- server: $SERVER${CONF:+ (started here)}"
    echo "- client: $CLIENT, $QPS per second, $DURATION s in runs of $INTERVAL s; names: $(wc -l < "$NAMES" | tr -d ' ') lines"
    echo "- memory pressure: $PRESSURE_STATE"
    [ -z "$HOG_DIED_S" ] || echo "- **the memory hog died during the run** (first seen $HOG_DIED_S s after the start): the later samples ran without pressure"
    echo "- actual duration: $ELAPSED s ($ROWS sample(s))"
    [ -z "$DIED_UTC" ] || echo "- **the server ended during the run**: seen at $DIED_UTC, $DIED_S s after the start; the run stopped after $ELAPSED s of $DURATION s"
    echo
    awk -F '\t' '
        function num(v) { return v != "-" }
        NR == 1 { next }
        { n++; sent += $3; got += $4; lost += $5
          if (num($6) && $6 + 0 > wl) wl = $6 + 0
          if (num($7)) p50[++k] = $7 + 0
          if (num($8) && $8 + 0 > p99) p99 = $8 + 0
          if (num($9) && $9 + 0 > max) max = $9 + 0
          for (c = 10; c <= 11; c++) if (num($c)) { if (!(c in first)) first[c] = $c; last[c] = $c; if ($c + 0 > peak[c]) peak[c] = $c + 0 } }
        END {
          for (i = 2; i <= k; i++) { v = p50[i]; for (j = i - 1; j >= 1 && p50[j] > v; j--) p50[j + 1] = p50[j]; p50[j + 1] = v }
          print "| samples | sent | answered | lost | loss % | worst interval loss % | median p50 ms | worst p99 ms | max ms |"
          print "|---|---|---|---|---|---|---|---|---|"
          printf "| %d | %d | %d | %d | %.4f | %.4f | %s | %.3f | %.3f |\n", n, sent, got, lost, sent ? 100 * lost / sent : 0, wl, k ? sprintf("%.3f", p50[int((k + 1) / 2)]) : "-", p99, max
          print ""
          print "| process | RSS first KB | RSS last KB | RSS peak KB |"
          print "|---|---|---|---|"
          name[10] = "karidns"; name[11] = "karidns-dbloader"
          for (c = 10; c <= 11; c++) if (c in first) printf "| %s | %s | %s | %d |\n", name[c], first[c], last[c], peak[c]; else printf "| %s | - | - | - |\n", name[c]
        }' "$OUT/t4_samples.tsv"
    echo
    if [ -n "$CTLSOCK" ]; then
        echo "The status.* values, the counters that changed during the run, and every park / lookup / cold-page drop counter the server has:"
        echo
        [ -z "$CTR_FAILED" ] || printf 'The last read of the counters failed: "after" is the last successful read, %s s after the start.\n\n' "$CTR_S"
        echo "| counter | before | after | change |"
        echo "|---|---|---|---|"
        awk -F '=' 'FILENAME == ARGV[1] { a[$1] = $2; next }
            $1 ~ /^store\.(park\.drop|lookup\.drop|cold_page)\./ || $1 ~ /^status\./ || $2 != a[$1] { printf "| %s | %s | %s | %.0f |\n", $1, a[$1], $2, $2 - a[$1] }' "$W/ctr.first" "$W/ctr"
        grep -q -E '^store\.(park|lookup)\.drop\.' "$W/ctr" ||
            printf '\nThis server has no store.park.drop.* / store.lookup.drop.* counters (no database zone store).\n'
    else
        echo "No counters: no --ctl-sock."
    fi
    echo
    echo "p50 / p99 / max are those the client reported for each interval.  RSS adds up the processes (shared pages counted once per process)."
    echo "All samples: t4_samples.tsv."
} > "$OUT/t4_summary.md"
cat "$OUT/t4_summary.md"
[ -z "$DIED_UTC" ] || exit 1

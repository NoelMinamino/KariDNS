#!/bin/sh
# run_query_log_dropped_test.sh - what the query log (and the response log) is missing is reported to the last query
#
# The log goes to stderr, a pipe whose reader does not read for a while: the logger thread stands still, the ring of a worker fills, and the query log is suspended until it is empty
# again.  Afterwards: lines written + the numbers of "[QueryLog] Dropped N queries" = the queries that were answered, exactly, over UDP and TCP.  Before 0.8 only the queries that met
# the full ring were counted (one or two for each time), not those that came while the log was suspended.  The same for `category responses`, whose drops were not reported at all; and the
# queries over query-log-max-qps have a line of their own.
# Bounded waits only.
#
# Usage: sh tests/run_query_log_dropped_test.sh      (KARIDNS=./karidns-asan for another build)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
BIN="${KARIDNS:-./karidns}"
[ -x "$BIN" ] && [ -x ./dag ] && [ -x ./dnsqps ] || kari_make karidns dag dnsqps >/dev/null 2>&1 || { echo "FAIL: karidns, dag or dnsqps cannot be built"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/qlog_dropped.XXXXXX") || exit 1
SRV=""; RD=""
cleanup() { set +e; kari_kill_tree "${SRV:-}"; [ -n "$RD" ] && kill "$RD" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
USER_OPT=""
if [ "$(id -u)" = 0 ]; then USER_OPT='user "nobody"; group "nobody";'; chmod 777 "$W"; fi
PORT=$(kari_port 0)
cat > "$W/zone" <<'EOZ'
$TTL 300
@ IN SOA ns1.example.test. h.example.test. 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
EOZ
echo "www.example.test A" > "$W/q"

# start CATEGORY OPTIONS: the lines of CATEGORY go to stderr -> a fifo -> $W/lines, once $W/go exists; everything else to $W/gen.log
start() {
    rm -f "$W/go" "$W/fifo" "$W/gen.log" "$W/lines"
    mkfifo "$W/fifo" || exit 1
    perl -e 'open(F, "<", $ARGV[0]) or die; open(O, ">", $ARGV[1]) or die; select(undef, undef, undef, 0.05) until -e $ARGV[2]; while (sysread(F, $b, 65536)) { syswrite(O, $b) }' "$W/fifo" "$W/lines" "$W/go" &
    RD=$!
    cat > "$W/conf" <<EOC
options { port $PORT; bind-address { 127.0.0.1; }; directory "$W"; pid-file "none"; $USER_OPT query-log-buffer-size 1024; $2 };
logging {
    channel slow { stderr; print-category yes; };
    channel gen { file "$W/gen.log"; print-time yes; };
    category default { gen; };
    category $1 { slow; };
};
zone "example.test" { type master; file "$W/zone"; };
EOC
    "$BIN" -f "$W/conf" 2> "$W/fifo" > "$W/out" &
    SRV=$!
    st=$(kari_soa_status ./dag "$PORT" example.test 30)
    case "$st" in "NOERROR "*) ;; *) echo "FAIL: the server did not start ($st)"; cat "$W/gen.log" "$W/out"; exit 1 ;; esac
}
stop() { kill "$SRV"; wait "$SRV" 2>/dev/null; SRV=""; wait "$RD" 2>/dev/null; RD=""; }
# load ARGS: every query is answered (the client waits for the answers: nothing is lost on the loopback); adds to SENT
SENT=0
load() {
    ./dnsqps -r -s 127.0.0.1 -p "$PORT" -d "$W/q" -T 1 --json "$@" > "$W/j" 2> "$W/e" || fail "dnsqps $*: $(cat "$W/e")"
    s=$(sed -n 's/.*"sent":\([0-9]*\),"completed":\([0-9]*\).*/\1 \2/p' "$W/j")
    [ -n "$s" ] && [ "${s% *}" = "${s#* }" ] || fail "dnsqps $*: sent and answered: $s"
    SENT=$((SENT + ${s%% *}))
}
sum() { sed -n "s/$1/\\1/p" "$W/gen.log" | awk '{ n += $1 } END { print n + 0 }'; }
count() { grep -c "$1" "$W/lines"; }
settled() { # PATTERN: until no more lines come (the log is not suspended any more then: its rings are empty)
    a=-1; i=0
    while [ "$i" -lt 60 ]; do b=$(count "$1"); [ "$b" -gt 0 ] && [ "$b" = "$a" ] && return 0; a=$b; sleep 0.5; i=$((i + 1)); done
}

for cat in queries responses; do
    if [ "$cat" = queries ]; then P='query: www\.example\.test'; D='.*\[QueryLog\] Dropped \([0-9]*\) queries due to .*'
    else P='response: www\.example\.test'; D='.*\[ResponseLog\] Dropped \([0-9]*\) responses due to .*'; fi
    start "$cat" "query-log-max-qps 100000000;"
    SENT=0
    load -N 20000 -q 16
    load -N 600 -q 4 +tcp -c 2   # (600 connections)
    : > "$W/go"          # the reader reads: the logger goes on
    settled "$P"
    n=$(count "$P")
    load -N 300 -q 4     # the log is not suspended any more: every one of these is in it
    i=0; while [ "$(count "$P")" -lt $((n + 300)) ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(count "$P")" -eq $((n + 300)) ] || fail "$cat: after the overload $(($(count "$P") - n)) of 300 are in the log"
    stop                 # (the last number is said at the stop)
    L=$(count "$P"); X=$(sum "$D")
    if [ "$SENT" -eq 20900 ] && [ "$X" -ge 5000 ] && [ $((L + X)) -eq "$SENT" ]; then echo "ok: $cat: $SENT = $L lines + $X reported as dropped"
    else fail "$cat: $SENT answered, $L lines, $X reported as dropped: $((SENT - L - X)) are not accounted for; $(grep 'Dropped' "$W/gen.log" | tail -3)"; fi
done

# over the limit on purpose: no drop, and a line of its own
start queries "query-log-max-qps 50;"
: > "$W/go"
SENT=0
load -N 2000 -q 4
settled 'query: www'
stop
L=$(count 'query: www\.example\.test'); X=$(sum '.*\[QueryLog\] Dropped \([0-9]*\) queries .*'); O=$(sum '.*\[QueryLog\] \([0-9]*\) queries not logged: over the limit .*')
# (the SOA queries of the start are in that number too when they came in the same second: a few)
if [ "$X" -eq 0 ] && [ "$L" -ge 1 ] && [ $((L + O)) -ge 2000 ] && [ $((L + O)) -le 2060 ]; then echo "ok: over the limit: 2000 = $L lines + $O over the limit, none dropped"
else fail "over the limit: 2000 answered, $L lines, $O over the limit, $X dropped"; fi

[ "$FAILED" -eq 0 ] && echo "PASS: the query log says what it is missing"
exit "$FAILED"

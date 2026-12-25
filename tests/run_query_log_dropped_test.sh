#!/bin/sh
# run_query_log_dropped_test.sh - what the query log (and the response log) is missing is reported to the last query
#
# The log goes to stderr, a pipe whose reader does not read for a while: the logger thread stands still, the ring of a worker fills, and the query log is suspended until it is empty
# again.  Afterwards: lines written + the numbers of "[QueryLog] Dropped N queries" = the queries that were answered, exactly, over UDP, TCP and TLS.  Before 0.8 only the queries that met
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
Q=q     # the query file of load()
# DNS over TLS, where the program and an openssl command are
TLSBIN="${TLSBIN:-./karidns-tls}"; TPORT=$(kari_port 1); TLS_ST=""; TLS_L=""
if [ -x "$TLSBIN" ] && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=one.example.test -keyout "$W/t.key" -out "$W/t.crt" >/dev/null 2>&1; then
    chmod 600 "$W/t.key"; cp "$TLSBIN" "$W/karidns-tls"; chmod 755 "$W/karidns-tls"
    TLS_ST="tls t { cert-file \"$W/t.crt\"; key-file \"$W/t.key\"; };"; TLS_L="listen-on port $TPORT tls t { 127.0.0.1; }; tls-proxy-path \"$W/karidns-tls\";"
else
    echo "SKIP: karidns-tls not built, or no openssl command: nothing is asked over TLS"
fi

# start CATEGORY OPTIONS: the lines of CATEGORY go to stderr -> a fifo -> $W/lines, once $W/go exists; everything else to $W/gen.log
start() {
    rm -f "$W/go" "$W/fifo" "$W/gen.log" "$W/lines"
    mkfifo "$W/fifo" || exit 1
    perl -e 'open(F, "<", $ARGV[0]) or die; open(O, ">", $ARGV[1]) or die; select(undef, undef, undef, 0.05) until -e $ARGV[2]; while (sysread(F, $b, 65536)) { syswrite(O, $b) }' "$W/fifo" "$W/lines" "$W/go" &
    RD=$!
    cat > "$W/conf" <<EOC
$TLS_ST
options { port $PORT; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; $TLS_L directory "$W"; pid-file "none"; $USER_OPT query-log-buffer-size 1024; $2 };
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
    ./dnsqps -r -s 127.0.0.1 -p "$PORT" -d "$W/$Q" -T 1 --json "$@" > "$W/j" 2> "$W/e" || fail "dnsqps $*: $(cat "$W/e")"
    s=$(sed -n 's/.*"sent":\([0-9]*\),"completed":\([0-9]*\).*/\1 \2/p' "$W/j")
    [ -n "$s" ] && [ "${s% *}" = "${s#* }" ] || fail "dnsqps $*: sent and answered: $s"
    SENT=$((SENT + ${s%% *}))
}
sum() { sed -n "s/$1/\\1/p" "$W/gen.log" | awk '{ n += $1 } END { print n + 0 }'; }
count() { grep -c "$1" "$W/lines"; }
# taken PATTERN: until the log takes queries again: one query after another with a name of its own, until such a line is there (one that comes while the log is suspended is dropped, and
# counted, as the others are)
taken() {
    m=0
    while [ "$m" -lt 60 ]; do
        m=$((m + 1))
        ./dag -r @127.0.0.1 -p "$PORT" "www.mark$m.example.test" A +nohexdump +time=10 +tries=1 > "$W/mark" 2>&1 && SENT=$((SENT + 1)) || { fail "the query for mark$m: $(cat "$W/mark")"; return; }
        i=0
        while [ "$i" -lt 20 ]; do grep -q "$1 www\.mark[0-9]*\.example" "$W/lines" && return; sleep 0.1; i=$((i + 1)); done
    done
    fail "the log takes no query again"
}
# written PATTERN N: until N lines are there
written() { i=0; while [ "$(count "$1")" -lt "$2" ] && [ "$i" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done; }

for cat in queries responses; do
    if [ "$cat" = queries ]; then T=query:; D='.*\[QueryLog\] Dropped \([0-9]*\) queries due to .*'
    else T=response:; D='.*\[ResponseLog\] Dropped \([0-9]*\) responses due to .*'; fi
    P="$T www\\.[a-z0-9.]*example\\.test"
    start "$cat" "query-log-max-qps 100000000;"
    SENT=0
    load -N 20000 -q 16
    load -N 600 -q 4 +tcp -c 2   # (600 connections)
    [ -z "$TLS_ST" ] || load -p "$TPORT" -N 3000 -q 16 -c 2 --tls --tls-insecure +keepopen --pipeline 8
    : > "$W/go"          # the reader reads: the logger goes on
    taken "$T"
    n=$(count "$P")
    load -N 300 -q 4     # the log is not suspended any more: every one of these is in it
    written "$P" $((n + 300))
    [ "$(count "$P")" -eq $((n + 300)) ] || fail "$cat: after the overload $(($(count "$P") - n)) of 300 are in the log"
    if [ "$cat" = queries ]; then      # queries of four kinds: each is in the log, with its own flags
        k=0
        for o in "+noedns|+" "+noedns +norecurse|-" "+dnssec|+E(0)D" "+tcp -c 2 +dnssec +cookie=0102030405060708|+E(0)TDK"; do
            k=$((k + 1)); Q=q.$k; echo "www.kind$k.example.test A" > "$W/$Q"; n=$(count "$P")
            # shellcheck disable=SC2086
            load -N 200 -q 4 ${o%|*}
            written "$P" $((n + 200))
            a=$(grep -F "query: www.kind$k.example.test." "$W/lines" | grep -c " IN A $(printf '%s' "${o#*|}" | sed 's/+/[+]/g')\$")
            [ "$a" -eq 200 ] || fail "$cat: ${o%|*}: $a of 200 lines have the flags ${o#*|}: $(grep "kind$k" "$W/lines" | tail -1)"
        done
        Q=q
    fi
    stop                 # (the last number is said at the stop)
    L=$(count "$P"); X=$(sum "$D")
    if [ "$SENT" -ge 20901 ] && [ "$X" -ge 5000 ] && [ $((L + X)) -eq "$SENT" ]; then echo "ok: $cat: $SENT = $L lines + $X reported as dropped"
    else fail "$cat: $SENT answered, $L lines, $X reported as dropped: $((SENT - L - X)) are not accounted for; $(grep 'Dropped' "$W/gen.log" | tail -3)"; fi
done

# switched off by a reload while the rings are full: what waits in them is not written any more, and it is counted
for cat in queries responses; do
    if [ "$cat" = queries ]; then T=query:; D='.*\[QueryLog\] Dropped \([0-9]*\) queries due to .*'
    else T=response:; D='.*\[ResponseLog\] Dropped \([0-9]*\) responses due to .*'; fi
    P="$T www\\.[a-z0-9.]*example\\.test"
    start "$cat" "query-log-max-qps 100000000;"
    SENT=0
    # a few at a time until the fifo is full and the logger waits with a few lines in its hand: then the ring fills behind it, and the logger finds the log off when it comes to that
    k=0; while [ "$k" -lt 20 ]; do load -N 60 -q 4; sleep 0.1; k=$((k + 1)); done
    load -N 20000 -q 16
    if [ "$cat" = queries ]; then sed "s/^options {/options { querylog no;/" "$W/conf" > "$W/conf.off"
    else sed "/^    category $cat /d" "$W/conf" > "$W/conf.off"; fi     # (the response log is on when its category is there)
    cat "$W/conf.off" > "$W/conf"
    kill -HUP "$SRV"
    kari_wait_log "$W/gen.log" 'onfiguration and zones reloaded' 30 || fail "$cat: no reload: $(tail -3 "$W/gen.log")"
    : > "$W/go"
    i=0          # (reported every five seconds)
    while [ $(($(count "$P") + $(sum "$D"))) -lt "$SENT" ] && [ "$i" -lt 150 ]; do sleep 0.2; i=$((i + 1)); done
    stop
    L=$(count "$P"); X=$(sum "$D")
    if [ $((L + X)) -eq "$SENT" ]; then echo "ok: $cat, switched off with full rings: $SENT = $L lines + $X reported as dropped"
    else fail "$cat, switched off with full rings: $SENT answered, $L lines, $X reported as dropped: $((SENT - L - X)) are not accounted for"; fi
done

# over the limit on purpose: no drop, and a line of its own
start queries "query-log-max-qps 50;"
: > "$W/go"
SENT=0
load -N 2000 -q 4
taken query:            # (then the rings are empty)
stop
L=$(count 'query: www\.[a-z0-9.]*example\.test'); X=$(sum '.*\[QueryLog\] Dropped \([0-9]*\) queries .*'); O=$(sum '.*\[QueryLog\] \([0-9]*\) queries not logged: over the limit .*')
# (the SOA queries of the start are in that number too when they came in the same second: a few)
if [ "$X" -eq 0 ] && [ "$L" -ge 1 ] && [ $((L + O)) -ge "$SENT" ] && [ $((L + O)) -le $((SENT + 60)) ]; then echo "ok: over the limit: $SENT = $L lines + $O over the limit, none dropped"
else fail "over the limit: $SENT answered, $L lines, $O over the limit, $X dropped"; fi

[ "$FAILED" -eq 0 ] && echo "PASS: the query log says what it is missing"
exit "$FAILED"

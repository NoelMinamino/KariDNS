#!/bin/sh
# ==============================================================================
# run_dag_review3_test.sh - dag findings of review 3, against tests/mock_dag_review3_server.pl on 127.0.0.1:
#   dag#1  a --hex packet keeps its own EDNS: no dig default (a random client COOKIE) is expected of the answer, so an answer that echoes
#          the packet's COOKIE is taken (UDP: it was dropped as a "Client COOKIE mismatch" until the timeout; TCP: "(bad)"); +qr shows the
#          packet's OPT (none without one); a BADCOOKIE answer is shown, not retried with a query built from the name (". NS")
#   dag#4  a zone transfer of 2000 messages: each row keeps a copy of its message, not a 64 KiB array (maxrss 282 MB before), checked with -m
#   dag#5  --replay over UDP: an answer larger than the 4096-byte buffer is a failure, said once, as over TCP and TLS (it was compared cut)
# Bounded waits only.  No real names (.test).  SKIP without perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
cd "$DIR/.." || exit 1
DAG="${DAG:-./dag}"
[ -x "$DAG" ] || { echo "SKIP: no $DAG"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
MOCK="$DIR/mock_dag_review3_server.pl"
P1=$(kari_port 0 25771); P2=$(kari_port 1 25772); P3=$(kari_port 2 25773); P4=$(kari_port 3 25774)
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_review3.XXXXXX") || exit 1
PIDS=""
cleanup() {
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
pass() { echo "ok: $*"; }
start_mock() { # name port mode [args]
    _n=$1; _p=$2; _m=$3; shift 3
    perl "$MOCK" --port "$_p" --mode "$_m" "$@" > "$W/$_n.log" 2>&1 &
    PIDS="$PIDS $!"
    kari_wait_log "$W/$_n.log" '^ready' 10 || { cat "$W/$_n.log"; fail "mock $_n did not start"; }
}
Q="+nohexdump +time=10 +tries=1"
# ck.example.test A / bc.example.test A with an OPT (udp 1232) and the COOKIE 0102030405060708; ck.example.test A without an OPT
OPT="00002904d000000000000c000a00080102030405060708"
CK="123401000001000000000001""02636b076578616d706c6504746573740000010001""$OPT"
BC="123401000001000000000001""026263076578616d706c6504746573740000010001""$OPT"
NOOPT="123401000001000000000000""02636b076578616d706c6504746573740000010001"

# ---------------------------------------------------------------- dag#1
# (a --hex packet goes over TCP unless +udp / +notcp: its placeholder type is ANY, which dag sends over TCP as dig does)
start_mock ck "$P1" cookie
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$CK" +udp $Q > "$W/h1.out" 2>&1; rc=$?
if grep -q "status: NOERROR" "$W/h1.out" && grep -q "COOKIE: 0102030405060708a1a2a3a4a5a6a7a8 (good)" "$W/h1.out" && grep -q "(UDP)" "$W/h1.out" &&
   ! grep -q "COOKIE mismatch" "$W/h1.out"; then
    pass "--hex over UDP: the answer that echoes the packet's COOKIE is taken (exit $rc)"
else
    fail "--hex with a COOKIE over UDP: exit $rc: $(head -30 "$W/h1.out")"
fi
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$CK" +tcp $Q > "$W/h2.out" 2>&1; rc=$?
if grep -q "status: NOERROR" "$W/h2.out" && grep -q "(good)" "$W/h2.out" && grep -q "(TCP)" "$W/h2.out" && ! grep -q "(bad)\|mismatch" "$W/h2.out"; then
    pass "--hex over TCP: the COOKIE is good"
else
    fail "--hex with a COOKIE over TCP: exit $rc: $(head -30 "$W/h2.out")"
fi
# +cookie=... names a cookie the packet does not carry: it is not expected of the answer either
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$CK" +udp +cookie=ffeeddccbbaa9988 $Q > "$W/h3.out" 2>&1; rc=$?
if grep -q "status: NOERROR" "$W/h3.out" && grep -q "(good)" "$W/h3.out" && ! grep -q "mismatch" "$W/h3.out"; then
    pass "--hex: +cookie does not change what the answer must echo"
else
    fail "--hex with +cookie=<another>: exit $rc: $(head -30 "$W/h3.out")"
fi
# BADCOOKIE: shown, not retried with a query of dag's own
n0=$(grep -c '^Q ' "$W/ck.log")
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$BC" +udp +cookie=0102030405060708 $Q > "$W/h4.out" 2>&1; rc=$?
kari_wait_log "$W/ck.log" '^Q bc\.example\.test\. 1 udp 0102030405060708' 5 || fail "BADCOOKIE: the packet was not received: $(cat "$W/ck.log")"
n1=$(grep -c '^Q ' "$W/ck.log")
if grep -q "status: BADCOOKIE" "$W/h4.out" && ! grep -q "BADCOOKIE, retrying" "$W/h4.out" && [ $((n1 - n0)) -eq 1 ]; then
    pass "--hex: a BADCOOKIE answer is shown, not retried ($((n1 - n0)) query)"
else
    fail "--hex BADCOOKIE: exit $rc, $((n1 - n0)) queries: $(tail -n +$((n0 + 1)) "$W/ck.log") / $(head -30 "$W/h4.out")"
fi
# +qr shows the packet's OPT: none for a packet without one; the packet's own values otherwise
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$NOOPT" +udp +qr $Q > "$W/h5.out" 2>&1; rc=$?
if grep -q "status: NOERROR" "$W/h5.out" && ! grep -q "OPT PSEUDOSECTION\|COOKIE" "$W/h5.out"; then
    pass "--hex +qr without an OPT: no OPT shown"
else
    fail "--hex without an OPT, +qr: exit $rc: $(head -30 "$W/h5.out")"
fi
kari_wait_log "$W/ck.log" '^Q ck\.example\.test\. 1 udp -$' 5 || fail "the packet without an OPT was changed: $(tail -3 "$W/ck.log")"
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$CK" +udp +qr +bufsize=4096 $Q > "$W/h6.out" 2>&1; rc=$?
sed -n '1,/^;; Got answer/p' "$W/h6.out" > "$W/h6.sent"
if grep -q "udp: 1232" "$W/h6.sent" && grep -q "COOKIE: 0102030405060708" "$W/h6.sent" && ! grep -q "udp: 4096" "$W/h6.out"; then
    pass "--hex +qr: the OPT shown is the packet's"
else
    fail "--hex +qr: the sent OPT is not the packet's: exit $rc: $(head -30 "$W/h6.out")"
fi
# +trace / +nssearch with --hex: only the --hex exchange takes its expectations from the packet; the queries dag builds from names (the
# priming ". NS" of +trace, the NS query of +nssearch) keep the dig defaults, an OPT with a random client COOKIE (the NOOPT packet has none)
t_ok=1
n0=$(grep -c '^Q ' "$W/ck.log")
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$NOOPT" +trace +udp $Q > "$W/t1.out" 2>&1; rc=$?
kari_wait_log "$W/ck.log" '^Q \. 2 udp [0-9a-f]\{16\}$' 5 || { t_ok=0; fail "+trace --hex: the priming query lost the dig default EDNS / COOKIE: exit $rc: $(tail -n +$((n0 + 1)) "$W/ck.log")"; }
n1=$(grep -c '^Q ' "$W/ck.log")
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" "--hex=$NOOPT" example.test +nssearch +udp $Q > "$W/t2.out" 2>&1; rc=$?
kari_wait_log "$W/ck.log" '^Q example\.test\. 2 udp [0-9a-f]\{16\}$' 5 || { t_ok=0; fail "+nssearch --hex: the NS query lost the dig default EDNS / COOKIE: exit $rc: $(tail -n +$((n1 + 1)) "$W/ck.log")"; }
if [ "$t_ok" -eq 1 ]; then pass "+trace / +nssearch with --hex: the queries built from names keep EDNS and COOKIE"; fi
# the same for the NS address lookup of a hop: the first hop answers a referral without glue, the name of its NS is looked up through @server and
# keeps the dig default OPT and COOKIE (the NOOPT packet of the hop itself has none)
start_mock tr "$P4" trace
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P4" "--hex=$NOOPT" +trace +udp $Q > "$W/t3.out" 2>&1; rc=$?
if kari_wait_log "$W/tr.log" '^Q ns2\.example\.test\. 1 udp [0-9a-f]\{16\}$' 5; then
    pass "+trace --hex: the NS address lookup of a hop keeps EDNS and COOKIE"
else
    fail "+trace --hex: the NS address lookup of a hop lost the dig default EDNS / COOKIE: exit $rc: $(cat "$W/tr.log")"
fi

# ---------------------------------------------------------------- dag#4
start_mock xfr "$P2" xfr --count 2000
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P2" example.test AXFR -m +nohexdump +time=10 +tries=1 > "$W/x1.out" 2> "$W/x1.err"; rc=$?
rss=$(sed -n 's/^;; Memory usage: maxrss=\([0-9]*\) KB$/\1/p' "$W/x1.err")
if grep -q "^h2000\.example\.test\..*192\.0\.2\." "$W/x1.out" && grep -q "XFR size: 2002 records (messages 2000" "$W/x1.out"; then
    pass "AXFR of 2000 messages: all records shown"
else
    fail "AXFR of 2000 messages: exit $rc: $(tail -5 "$W/x1.out")"
fi
# (a 64 KiB array in each of the 2000 rows: a maxrss of about 290 MB before; now each row holds its message only)
# (an ASan build keeps shadow memory and a quarantine: its RSS says nothing of the rows, only the records are checked there)
case "$DAG" in
    *asan*) pass "AXFR of 2000 messages: maxrss ${rss:-?} KB not checked ($DAG is an ASan build)" ;;
    *)
        if [ -n "$rss" ] && [ "$rss" -lt 65536 ]; then
            pass "AXFR of 2000 messages: maxrss ${rss:-?} KB"
        else
            fail "AXFR of 2000 messages: maxrss ${rss:-?} KB (64 KiB per message row?): $(cat "$W/x1.err")"
        fi
        ;;
esac
# +ldnsz still has every message
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P2" example.test AXFR +ldnsz +nohexdump +time=10 +tries=1 > "$W/x2.out" 2>&1
if grep -q "/2000-2000|TCP|" "$W/x2.out"; then
    pass "AXFR +ldnsz: the URL has the 2000 messages"
else
    fail "AXFR +ldnsz: the last message is not in the URL: $(tail -c 300 "$W/x2.out")"
fi

# ---------------------------------------------------------------- dag#5 (POSIX: MSG_TRUNC)
start_mock big "$P3" bigudp
printf 'big.example.test TXT\n' > "$W/q.txt"
"$DAG" --replay "$W/q.txt" --server1 "127.0.0.1:$P3" --server2 "127.0.0.1:$P3" --output json --timeout-ms 10000 > "$W/r1.json" 2> "$W/r1.err"; rc=$?
kari_wait_log "$W/big.log" '^Q big\.example\.test\. 16 udp' 5 || fail "replay: the query was not sent: $(cat "$W/r1.err")"
if grep -q "a UDP answer from 127.0.0.1:$P3 is larger than the 4096-byte replay buffer" "$W/r1.err" && [ "$rc" -eq 1 ] && grep -q '"no_answer": 1,' "$W/r1.json"; then
    pass "replay: a cut UDP answer counts as failed, the pair as incomparable (exit $rc)"
else
    fail "replay: a UDP answer over the buffer is not refused: exit $rc: $(cat "$W/r1.err" | head -5) $(head -c 400 "$W/r1.json")"
fi

grep -qE "AddressSanitizer|runtime error:" "$W"/*.out "$W"/*.err 2>/dev/null && fail "sanitizer report"
[ "$FAILED" -eq 0 ] || { echo "FAIL: dag review 3 test"; exit 1; }
echo "PASS: dag review 3 test"
exit 0

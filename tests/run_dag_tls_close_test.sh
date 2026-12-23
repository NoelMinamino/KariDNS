#!/bin/sh
# run_dag_tls_close_test.sh - the end of dag's TLS connections: +tls, +https, dag -f, +keepopen, --replay tls and doh (tools/common/dq_close.h)
#
# The server answers dag's close_notify with its own (RFC 8446 6.1).  dag closed the socket before that came, so the kernel answered with a reset, for every connection.  FreeBSD sends
# about 200 resets a second for the whole host and then none: the server's ends stay behind, and later connections from the same ports hang for seconds.
# tests/dns_tls_mock.c --look-end counts the connections whose client did not take the close_notify: those reset, and those whose close nobody acknowledged.
# A single query is not held up by a server that never closes.  Bounded waits only.  SKIP without perl.
#
# Usage: sh tests/run_dag_tls_close_test.sh      (DAG=./dag-asan, DNS_TLS_MOCK=... for other builds)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"
MOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
[ -x "$MOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1 || { echo "FAIL: no $MOCK"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_tlsclose.XXXXXX") || exit 1
MPID=""
cleanup() { [ -n "$MPID" ] && kill -9 "$MPID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=1; }
mock_start() { # [option...]: MP is its port
    : > "$W/mock.log"
    "$MOCK" --serve "$W" "$@" > "$W/mock.log" 2>&1 &
    MPID=$!
    kari_wait_log "$W/mock.log" '^port ' 10 || { cat "$W/mock.log"; echo "FAIL: dns_tls_mock $* did not start"; exit 1; }
    MP=$(sed -n 's/^port //p' "$W/mock.log")
}
mock_stop() { kill "$MPID" 2>/dev/null; wait "$MPID" 2>/dev/null; MPID=""; }
sv() { sed -n "s/^conns=/ conns=/; s/.* $1=\([0-9]*\).*/\1/p" "$W/mock.log" | head -1; }      # what the server counted (after mock_stop)
# ended NAME CONNS QUERIES: at least so many connections, all the queries, and no more than a few ends that went wrong (a socket is kept for the time of 32 others, or 20 ms at the exit)
ended() {
    mock_stop
    if [ "$(sv conns)" -ge "$2" ] && [ "$(sv queries)" -eq "$3" ] && [ "$(sv bad_ends)" -le $(($2 / 10)) ]; then echo "ok: $1: $(sv conns) connections, $(sv bad_ends) not ended in order"
    else fail "$1: $(tail -1 "$W/mock.log"); dag: $(tail -3 "$W/out")"; fi
}
"$MOCK" --certs "$W" || { echo "FAIL: the certificates"; exit 1; }
i=0; while [ "$i" -lt 150 ]; do echo "www.example.test A"; i=$((i + 1)); done > "$W/batch"

for o in +tls +https; do
    m=""; [ "$o" = +tls ] || m="--doh --no-alpn"
    # shellcheck disable=SC2086
    mock_start --look-end $m
    "$DAG" @127.0.0.1 -p "$MP" $o +nohexdump +time=10 +tries=1 -f "$W/batch" > "$W/out" 2>&1 || fail "dag -f $o: exit status $?"
    n=$(grep -c 'status: NOERROR' "$W/out")
    [ "$n" -eq 150 ] || fail "dag -f $o: $n of 150 answers"
    ended "dag -f $o" 150 150
done
for t in tls doh; do
    m=""; [ "$t" = tls ] || m="--doh --no-alpn"
    # shellcheck disable=SC2086
    mock_start --look-end $m
    "$DAG" --replay "$W/batch" --server1 "127.0.0.1:$MP" --transport "$t" --workers 4 --timeout-ms 10000 > "$W/out" 2>&1 || fail "--replay $t: exit status $?"
    ended "--replay $t, 4 workers" 150 150
done
# a kept connection is ended in order too, and so is the one of a single query
mock_start --look-end
i=0
while [ "$i" -lt 10 ]; do
    "$DAG" @127.0.0.1 -p "$MP" +nohexdump +time=10 +tries=1 +tls +keepopen a.example.test A b.example.test A > "$W/out" 2>&1 || fail "+tls +keepopen: exit status $?"
    "$DAG" @127.0.0.1 -p "$MP" +nohexdump +time=10 +tries=1 +tls a.example.test A > "$W/out" 2>&1 || fail "+tls: exit status $?"
    i=$((i + 1))
done
ended "single runs, half of them +keepopen" 20 30

# the wait at the exit is 20 ms for a connection at most: 20 queries to a server that never closes, one after the other, against the same with one that does
loop() { perl -MTime::HiRes=time -e '$t = time; for (1 .. 20) { system(@ARGV) == 0 or die "dag failed\n" } printf STDERR "%.2f\n", time - $t' "$DAG" @127.0.0.1 -p "$MP" +nohexdump +time=10 +tries=1 +tls a.example.test A 2>&1 > "$W/out" | tail -1; }
mock_start; A=$(loop); mock_stop
mock_start --never-close; B=$(loop); mock_stop
if perl -e 'exit !($ARGV[1] < $ARGV[0] * 3 + 5)' "$A" "$B"; then echo "ok: 20 single queries: $A s, with a server that never closes $B s"
else fail "20 single queries: $A s, with a server that never closes $B s"; fi

[ "$FAILED" -eq 0 ] && echo "PASS: dag ends its TLS connections in order"
exit "$FAILED"

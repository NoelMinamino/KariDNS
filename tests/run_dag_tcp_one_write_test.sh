#!/bin/sh
# run_dag_tcp_one_write_test.sh - dag gives the length and the message to TCP together (RFC 7766 section 8), in every way it sends a query over a stream
#
# Written apart, the message waits (Nagle) for the ACK of the two octets of length, which the server delays by about 40 ms: each TCP query of dag took that long.
# No time is measured: tests/mock_first_read.pl logs how much of a query its first read had (all of it, or the 2 octets of the length), and for TLS how many
# records of application data a query took (TLS 1.2; tests/dns_tls_mock.c behind a relay): one.
#   +tcp, AXFR of a dag -f batch, +tcp +keepopen, +http-plain (POST, GET), --break tcp-zero-length, --replay tcp; +tls, +tls +keepopen, +https, --replay tls and doh
# Bounded waits only.  SKIP without perl.
#
# Usage: sh tests/run_dag_tcp_one_write_test.sh      (DAG=./dag-asan, DNS_TLS_MOCK=... for other builds)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"
TLSMOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
[ -x "$TLSMOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1 || { echo "FAIL: no $TLSMOCK"; exit 1; }
P1=$(kari_port 0 25741); P2=$(kari_port 1 25742)
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_onewrite.XXXXXX") || exit 1
PIDS=""
cleanup() {
    set +e
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=1; }
Q="+nohexdump +time=5 +tries=1"

perl tests/mock_first_read.pl --port "$P1" > "$W/tcp.log" 2>&1 & PIDS="$PIDS $!"
kari_wait_log "$W/tcp.log" '^ready' 10 || { cat "$W/tcp.log"; echo "FAIL: the mock did not start"; exit 1; }
"$TLSMOCK" --certs "$W" || { echo "FAIL: the certificates"; exit 1; }
"$TLSMOCK" --serve "$W" --tls12 --no-alpn > "$W/tls.log" 2>&1 & PIDS="$PIDS $!"
kari_wait_log "$W/tls.log" '^port ' 10 || { cat "$W/tls.log"; echo "FAIL: dns_tls_mock did not start"; exit 1; }
perl tests/mock_first_read.pl --port "$P2" --relay "$(sed -n 's/^port //p' "$W/tls.log")" > "$W/relay.log" 2>&1 & PIDS="$PIDS $!"
kari_wait_log "$W/relay.log" '^ready' 10 || { cat "$W/relay.log"; echo "FAIL: the relay did not start"; exit 1; }

# saw NAME LOG LINE-PATTERN COUNT GOOD-PATTERN: COUNT lines came since the last call for LOG, all of them good
lines_tcp=0; lines_relay=0
saw() {
    eval "_from=\$lines_$2"
    _i=0
    while :; do
        tail -n "+$((_from + 2))" "$W/$2.log" | grep "$3" > "$W/new"
        _n=$(wc -l < "$W/new" | tr -d ' ')
        [ "$_n" -ge "$4" ] && break
        _i=$((_i + 1)); [ "$_i" -le 100 ] || break
        sleep 0.1
    done
    eval "lines_$2=$((_from + _n))"
    if [ "$_n" -eq "$4" ] && [ "$(grep -c "$5" "$W/new")" -eq "$4" ]; then echo "ok: $1: $(tr '\n' ',' < "$W/new")"
    else fail "$1: wanted $4 of '$5', the server saw: $(tr '\n' ',' < "$W/new") dag: $(tail -n 5 "$W/out")"; fi
}
WHOLE='^first \([0-9]*\) of \1 '

# ---------------------------------------------------------------- TCP and plain HTTP: the first read
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" $Q +tcp www.example.test A > "$W/out" 2>&1
saw "+tcp" tcp '^first' 1 "$WHOLE"
grep -q '192\.0\.2\.1' "$W/out" || fail "+tcp: no answer: $(cat "$W/out")"
i=1; while [ $i -le 10 ]; do echo "z$i.example.test AXFR"; i=$((i + 1)); done > "$W/axfr.q"
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" $Q +noall +answer -f "$W/axfr.q" > "$W/out" 2>&1
saw "dag -f, 10 AXFR" tcp '^first' 10 "$WHOLE"
[ "$(grep -c 'SOA' "$W/out")" -eq 20 ] || fail "dag -f: not 10 transfers: $(cat "$W/out")"
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" $Q +tcp +keepopen a.example.test A b.example.test A > "$W/out" 2>&1
saw "+tcp +keepopen" tcp '^first' 2 "$WHOLE"
for m in +http-plain +http-plain-get; do
    # shellcheck disable=SC2086
    "$DAG" @127.0.0.1 -p "$P1" $Q $m www.example.test A > "$W/out" 2>&1
    saw "$m" tcp '^first' 1 "$WHOLE"
done
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P1" $Q +tcp --break tcp-zero-length www.example.test A > "$W/out" 2>&1
saw "--break tcp-zero-length" tcp '^first' 1 '^first 2 of 2 dns'
echo "www.example.test A" > "$W/replay.q"
"$DAG" --replay "$W/replay.q" --server1 "127.0.0.1:$P1" --transport tcp --timeout-ms 5000 > "$W/out" 2>&1
saw "--replay tcp" tcp '^first' 1 "$WHOLE"

# ---------------------------------------------------------------- TLS: the records of a query
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P2" $Q +tls dns.example.test A > "$W/out" 2>&1
saw "+tls" relay '^records' 1 '^records 1$'
# shellcheck disable=SC2086
"$DAG" @127.0.0.1 -p "$P2" $Q +tls +keepopen a.example.test A b.example.test A > "$W/out" 2>&1
saw "+tls +keepopen, two queries" relay '^records' 1 '^records 2$'
"$DAG" --replay "$W/replay.q" --server1 "127.0.0.1:$P2" --transport tls --timeout-ms 5000 > "$W/out" 2>&1
saw "--replay tls" relay '^records' 1 '^records 1$'
# (the server speaks no HTTP: these end with the time limit, the request is counted all the same; the limit also covers the handshake, so 5 s for a loaded host)
"$DAG" @127.0.0.1 -p "$P2" +nohexdump +time=5 +tries=1 +https www.example.test A > "$W/out" 2>&1
saw "+https" relay '^records' 1 '^records 1$'
"$DAG" --replay "$W/replay.q" --server1 "127.0.0.1:$P2" --transport doh --timeout-ms 5000 > "$W/out" 2>&1
saw "--replay doh" relay '^records' 1 '^records 1$'

[ "$FAILED" -eq 0 ] && echo "PASS: dag writes a query in one piece"
exit "$FAILED"

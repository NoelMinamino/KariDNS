#!/bin/sh
# dnsqps over DNS over TLS (--tls; RFC 7858, RFC 7830, RFC 8467; docs/dnsqps.md "DNS over TLS") against tests/dns_tls_mock.c, a small TLS server that says at its end
# what it saw: the version, the ALPN, the SNI, resumed sessions, the padding of every query, the queries of a connection.  What dnsqps reports is held against that.
#   the verification (CA, name, address, a certificate that is over, --tls-insecure), TLS 1.3 and 1.2, full and resumed handshakes, kept connections with a pipeline and
#   --queries-per-conn, a server that closes, cuts an answer, writes garbage, changes its keys, never answers a handshake or is killed, answers in many small records,
#   many idle connections without a busy loop, connections that end in good order, a controller with an agent (and one that gives up), the text and JSON reports
# Bounded waits only.  No real domain names: example.test.
#
# Usage: sh tests/run_dnsqps_tls_test.sh      (DNSQPS=./dnsqps-asan, DNS_TLS_MOCK=... for other builds)
. "$(dirname "$0")/lib_proc.sh"
set -u
cd "$(dirname "$0")/.." || exit 1
DQ="${DNSQPS:-./dnsqps}"
MOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"
[ -x "$DQ" ] || kari_make dnsqps >/dev/null 2>&1 || { echo "FAIL: no $DQ"; exit 1; }
[ -x "$MOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1 || { echo "FAIL: no $MOCK"; exit 1; }
ulimit -n 4096 2>/dev/null || ulimit -n "$(ulimit -H -n)" 2>/dev/null   # (a run and its server with 1000 connections)
W=$(mktemp -d "${TMPDIR:-/tmp}/dnsqps_tls.XXXXXX") || exit 1
MPID=""
APID=""
KPID=""
FAILED=0
BEFORE=0
kpid_stop() { [ -z "$KPID" ] || { kill "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null; }; KPID=""; }   # (the one that kills the server after a second)
cleanup() {
    kpid_stop
    [ -n "$MPID" ] && kill -9 "$MPID" 2>/dev/null
    [ -n "$APID" ] && kill "$APID" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
fail() { echo "FAIL: $*"; FAILED=$((FAILED + 1)); }
ok() { [ "$FAILED" -ne "$BEFORE" ] || echo "ok: $*"; BEFORE=$FAILED; }   # (not after a failure in the same part)

mock_start() { # [option...]: MP is its port
    : > "$W/mock.log"
    "$MOCK" --serve "$W" "$@" > "$W/mock.log" 2>&1 &
    MPID=$!
    kari_wait_log "$W/mock.log" '^port ' 10 || { cat "$W/mock.log"; fail "dns_tls_mock $* did not start"; exit 1; }
    MP=$(sed -n 's/^port //p' "$W/mock.log")
}
mock_stop() { kill "$MPID" 2>/dev/null; wait "$MPID" 2>/dev/null; MPID=""; }
sv() { sed -n "s/^conns=/ conns=/; s/.* $1=\([0-9]*\).*/\1/p" "$W/mock.log" | head -1; }      # what the server counted (after mock_stop)
js() { sed -n "s/.*\"$1\":\([0-9.]*\).*/\1/p" "$W/r.json" | head -1; }                          # what dnsqps counted
run() { # [option...]: a run with --json; RC, $W/r.json, $W/r.err
    "$DQ" -r -s 127.0.0.1 -p "$MP" --tls -d "$W/q.txt" --json "$@" > "$W/r.json" 2> "$W/r.err"
    RC=$?
}
seen() { echo "exit $RC; $(head -c 600 "$W/r.json") $(tail -2 "$W/r.err"); server: $(tail -1 "$W/mock.log")"; }
# what the kernel says about TCP: its counters before a run (tcp_before), and after a failure what they rose by, the connections of the server's port that are left, the agent's log.
# (FreeBSD answers with about 200 resets a second at most, for the whole host: "received after close" and "Limiting tcp reset response" tell of it)
tcp_before() { netstat -s -p tcp > "$W/net0" 2>/dev/null || netstat -s > "$W/net0" 2>/dev/null || :; }
tcp_state() {
    netstat -s -p tcp > "$W/net1" 2>/dev/null || netstat -s > "$W/net1" 2>/dev/null || return 0
    echo "  TCP counters of this host, before (<) and after (>):"; diff "$W/net0" "$W/net1" | grep '^[<>]' | sed 's/^/    /'
    echo "  connections of port $MP by state:"; netstat -an 2>/dev/null | grep "[.:]$MP[^0-9]" | awk '{ n[$NF]++ } END { for (s in n) print "    " s, n[s] }'
    dmesg 2>/dev/null | grep 'Limiting tcp reset' | tail -3 | sed 's/^/    /'
}
agent_state() { echo "  the agent's log:"; sed 's/^/    /' "$W/agent.log"; }
# is EXPR...: every "a OP b" holds (an empty value fails)
is() { [ "$@" ] 2>/dev/null; }

"$MOCK" --certs "$W" || { fail "the certificates"; exit 1; }
CA="$W/ca.pem"
NAME=dns.example.test
cat > "$W/q.txt" <<EOF
www.example.test A
mail.example.test MX +dnssec
a-name-that-is-a-good-deal-longer.than-the-others-so-that-its-query.has-more-than-128-octets-before.the-padding.example.test AAAA +bufsize=4096 +nsid
txt.example.test TXT +cookie=random
ns.example.test NS +subnet=192.0.2.0/24
. NS
EOF

# ---------------------------------------------------------------- 1. a query per connection, TLS 1.3 and 1.2: ALPN, SNI, padding, resumption
for v in 13 12; do
    mock_start --tls$v
    run --tls-ca "$CA" --tls-sni $NAME -N 400 -T 2 -c 4
    mock_stop
    hs=$(js tls_handshakes); re=$(js tls_resumed)
    is "$RC" -eq 0 && is "$(js completed)" -eq 400 && is "$(js lost)" -eq 0 && is "$(js tls_errors)" -eq 0 || fail "TLS 1.${v#1}, a query per connection: $(seen)"
    is "$hs" -ge 380 && is "$re" -ge 300 && is "$re" -le "$hs" || fail "TLS 1.${v#1}: $re of $hs handshakes resumed: $(seen)"
    is "$(sv resumed)" -ge "$re" && is "$(sv tls$v)" -eq "$(($(sv full) + $(sv resumed)))" || fail "TLS 1.${v#1}: the server's count of the handshakes: $(seen)"
    is "$(sv alpn_none)" -eq 0 && is "$(sv alpn_dot)" -ge 400 || fail "TLS 1.${v#1}: ALPN \"dot\": $(seen)"
    is "$(sv sni_ok)" -ge 400 && is "$(sv sni_none)" -eq 0 && is "$(sv sni_other)" -eq 0 || fail "TLS 1.${v#1}: SNI: $(seen)"
    is "$(sv queries)" -eq 400 && is "$(sv unpadded)" -eq 0 && is "$(sv bad_padding)" -eq 0 && is "$(sv no_opt)" -eq 0 && is "$(sv multi_opt)" -eq 0 || fail "TLS 1.${v#1}: queries padded to a multiple of 128: $(seen)"
    is "$(sv close_notify)" -ge 380 || fail "TLS 1.${v#1}: the connections are not closed with close_notify: $(seen)"
    grep -q "^\[Status\] TLSv1.${v#1}, .*, key exchange [A-Za-z0-9][A-Za-z0-9]*, ALPN dot, certificate verified for $NAME" "$W/r.err" || fail "TLS 1.${v#1}: the status line: $(cat "$W/r.err")"
    ok "TLS 1.${v#1}: 400 queries on as many connections, $re of $hs handshakes resumed, every query padded, ALPN and SNI"
done
mock_start
run --tls-ca "$CA" --tls-sni $NAME -N 100 -T 1 -c 2 --no-tls-resume
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 100 && is "$(js tls_resumed)" -eq 0 && is "$(sv resumed)" -eq 0 && grep -q '"resumption":false' "$W/r.json" || fail "--no-tls-resume: $(seen)"
mock_start --no-tickets --no-alpn
run --tls-ca "$CA" --tls-sni $NAME -N 100 -T 1 -c 2 +nopadding
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 100 && is "$(js tls_resumed)" -eq 0 && is "$(sv alpn_none)" -ge 100 && is "$(sv unpadded)" -eq 100 || fail "a server without tickets and ALPN, +nopadding: $(seen)"
ok "--no-tls-resume, a server without tickets or ALPN, +nopadding"

# ---------------------------------------------------------------- 2. the verification
mock_start
refused() { # WHAT PATTERN [option...]
    _w=$1; _p=$2; shift 2
    run -N 10 -t 5 "$@"
    is "$RC" -eq 2 && grep -q -- "$_p" "$W/r.err" || fail "$_w: exit 2 and '$_p' expected: $(seen)"
}
run -N 10 --tls-ca "$CA"
is "$RC" -eq 0 && is "$(js completed)" -eq 10 && grep -q 'verified for 127.0.0.1' "$W/r.err" || fail "the address of the certificate, no --tls-sni: $(seen)"
refused "a name that is not in the certificate" 'the certificate is refused: ' --tls-ca "$CA" --tls-sni other.example.test
refused "an address that is not in the certificate" 'the certificate is refused: ' --tls-ca "$CA" --tls-sni 192.0.2.1
refused "another CA" 'the certificate is refused: ' --tls-ca "$W/other-ca.pem" --tls-sni $NAME
refused "the system's anchors" 'TLS' --tls-sni $NAME
refused "a CA file that does not exist" 'tls-ca .*no-such.pem' --tls-ca "$W/no-such.pem"
refused "a CA file without a certificate" 'tls-ca .*q.txt' --tls-ca "$W/q.txt"
run -N 10 --tls-insecure --tls-sni other.example.test
is "$RC" -eq 0 && is "$(js completed)" -eq 10 && grep -q 'NOT verified' "$W/r.err" || fail "--tls-insecure: $(seen)"
mock_stop
is "$(sv sni_none)" -ge 1 && is "$(sv sni_other)" -ge 1 || fail "SNI: none for an address, the name of --tls-sni else: $(seen)"
is "$(sv queries)" -eq 20 || fail "a query was sent over a connection whose certificate was refused: $(seen)"
mock_start --cert expired
refused "a certificate that is over" 'the certificate is refused: .*expired' --tls-ca "$CA" --tls-sni $NAME
mock_stop
mock_start --cert cn-only
refused "a certificate with the name in its Subject only (RFC 8310 8.1)" 'the certificate is refused: ' --tls-ca "$CA" --tls-sni $NAME
run -N 10 --tls-insecure --tls-sni $NAME
is "$RC" -eq 0 && is "$(js completed)" -eq 10 || fail "the certificate without a subjectAltName, --tls-insecure: $(seen)"
mock_stop
is "$(sv queries)" -eq 10 || fail "a query was sent to a server with the name in the Subject only: $(seen)"
mock_start --tls12
refused "--tls-min 1.3 with a TLS 1.2 server" 'no TLS session with the server' --tls-ca "$CA" --tls-sni $NAME --tls-min 1.3
mock_stop
ok "verification: CA, name, address, dates, a name in the Subject only, --tls-insecure, --tls-min"

# ---------------------------------------------------------------- 3. kept connections: pipeline, --queries-per-conn, records that stay in the TLS layer
T="--tls-ca $CA --tls-sni $NAME"
mock_start --hold 5
# shellcheck disable=SC2086
run $T +keepopen --pipeline 8 -c 2 -T 1 -q 16 -N 800
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 800 && is "$(sv max_depth)" -eq 8 && is "$(sv conns)" -eq 2 && is "$(sv unpadded)" -eq 0 || fail "--pipeline 8 (answers in the reverse order): $(seen)"
mock_start
# shellcheck disable=SC2086
run $T +keepopen --pipeline 4 --queries-per-conn 10 -c 2 -T 1 -N 1000
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 1000 && is "$(js lost)" -eq 0 && is "$(sv max_per_conn)" -eq 10 && is "$(sv conns)" -ge 100 && is "$(sv conns)" -le 104 && is "$(js tls_resumed)" -ge 90 || fail "--queries-per-conn 10: $(seen)"
# a second copy of an answer is not an answer to another query: the connection is not closed with queries outstanding
mock_start --dup
# shellcheck disable=SC2086
run $T +keepopen --pipeline 4 --queries-per-conn 10 -c 2 -T 1 -B 1 -N 1000
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 1000 && is "$(js lost)" -eq 0 && is "$(js unmatched)" -ge 500 && is "$(sv max_per_conn)" -eq 10 && is "$(sv conns)" -le 104 || fail "--queries-per-conn 10, every answer twice: $(seen)"
mock_start --dribble --big 3000 --hold 5
# shellcheck disable=SC2086
run $T +keepopen --pipeline 32 -c 1 -T 1 -q 32 -B 2 -N 640 -t 3
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 640 && is "$(js malformed)" -eq 0 && is "$(js tls_errors)" -eq 0 || fail "answers in records of 7 octets, -B 2: $(seen)"
mock_start --big 40000 --hold 5
# shellcheck disable=SC2086
run $T +keepopen --pipeline 16 -c 2 -T 1 -q 32 -B 3 -N 640 -t 3
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 640 && is "$(js malformed)" -eq 0 || fail "answers of 40000 octets: $(seen)"
mock_start --key-update 20
# shellcheck disable=SC2086
run $T +keepopen --pipeline 4 -c 2 -T 1 -N 1000 -t 3
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 1000 && is "$(js tls_errors)" -eq 0 || fail "key updates: $(seen)"
ok "kept connections: a pipeline of 8, 10 queries per connection, many small records, big answers, key updates"

# ---------------------------------------------------------------- 4. a server that goes: close, cut, garbage; every query is answered or lost
gone() { # WHAT KEY MIN [mock option...]: KEY of the report is at least MIN
    _w=$1; _k=$2; _m=$3; shift 3
    mock_start "$@"
    # shellcheck disable=SC2086
    run $T +keepopen --pipeline 4 -c 2 -T 1 -N 500 -t 3
    mock_stop
    is "$RC" -eq 0 && is "$(($(js completed) + $(js lost)))" -eq "$(js sent)" && is "$(js sent)" -eq 500 && is "$(js completed)" -ge 250 && is "$(js "$_k")" -ge "$_m" || fail "$_w: $_k at least $_m expected: $(seen)"
    is "$(echo "$(js run_s) 3" | awk '{ print ($1 < $2) ? 1 : 0 }')" -eq 1 || fail "$_w: the lost queries were waited for: $(seen)"
}
gone "closed after 20 answers" server_closes 10 --close-after 20
gone "closed without close_notify" server_closes 10 --close-after 20 --abrupt
gone "closed in the middle of an answer" short_reads 10 --cut-after 20
gone "no TLS record after 20 answers" tls_errors 10 --garbage-after 20
ok "a server that closes, cuts an answer or breaks the TLS stream: the connections are made again"

# ---------------------------------------------------------------- 5. handshakes that hang do not hold up the others; a server that never answers one, or is killed
mock_start --stall 2
# shellcheck disable=SC2086
run $T +keepopen -c 6 -T 1 -Q 200 -l 2 -t 1
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -ge 300 && is "$(js lost)" -eq 0 && is "$(sv conns)" -eq 8 && is "$(echo "$(sed -n 's/.*"latency_s":{[^}]*"p99":\([0-9.]*\).*/\1/p' "$W/r.json") 0.2" | awk '{ print ($1 < $2) ? 1 : 0 }')" -eq 1 || fail "two handshakes that hang: $(seen)"
mock_start --stall 1000
# shellcheck disable=SC2086
run $T -c 2 -T 1 -N 10 -t 0.5
is "$RC" -eq 2 && grep -q 'the handshake was not finished in time' "$W/r.err" || fail "no handshake is answered: $(seen)"
mock_stop
mock_start
( sleep 1; kill -9 "$MPID" ) &   # (not a wait for something: the run is under way after a second, whatever it has done)
KPID=$!
# shellcheck disable=SC2086
run $T +keepopen -c 2 -T 1 -Q 200 -l 60 -t 1
kpid_stop   # (before the server is reaped: from then on its PID may be another process)
wait "$MPID" 2>/dev/null
MPID=""
is "$RC" -eq 0 && grep -q 'no TLS connection to the server for 1.0 s: giving up ([0-9]* queries sent); the last error: [A-Za-z]' "$W/r.err" || fail "a server that is killed: $(seen)"
# a connection that brings messages without an end (none of them an answer) does not hold up the other three; its own queries are lost after -t
mock_start --spout
# shellcheck disable=SC2086
run $T +keepopen -c 4 -T 1 -Q 200 -l 2 -t 1
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -ge 200 && is "$(js lost)" -ge 1 && is "$(js lost)" -le 8 && is "$(js unmatched)" -ge 1000 || fail "a connection that never stops sending: $(seen)"
ok "handshakes that hang, a server that is killed, one that never stops sending"

# ---------------------------------------------------------------- 6. many idle connections: no busy loop
case "$(uname -s)" in
Linux|FreeBSD)
    cpu_run() { # [option...]: as run(), and CPU is the CPU time (perl runs it as a list and gives the time of the child and how it ended)
        perl -e '$o = shift; $c = shift; open(STDOUT, ">", $o) or die; $rc = system(@ARGV); @t = times; open(C, ">", $c) or die; printf C "%.2f %d\n", $t[2] + $t[3], $rc >> 8; close C' \
            "$W/r.json" "$W/cpu.txt" "$DQ" -r -s 127.0.0.1 -p "$MP" --tls -d "$W/q.txt" --json "$@" 2> "$W/r.err"
        read -r cpu RC < "$W/cpu.txt"
    }
    # a handshake that hangs is waited for before the run (3 s here), while the other connection has its session tickets to read
    mock_start --stall 1
    # shellcheck disable=SC2086
    cpu_run $T +keepopen -c 2 -T 1 -Q 20 -l 1 -t 3
    mock_stop
    is "$RC" -eq 0 && is "$(echo "$cpu 1.5" | awk '{ print ($1 < $2) ? 1 : 0 }')" -eq 1 || fail "waiting 3 s for a handshake used $cpu s of CPU: $(seen)"
    mock_start
    # shellcheck disable=SC2086
    cpu_run $T +keepopen -c 200 -T 1 -Q 50 -l 4
    mock_stop
    is "$RC" -eq 0 && is "$(js completed)" -ge 180 && is "$(sv conns)" -eq 200 || fail "200 kept connections: $(seen)"
    # (200 handshakes before the run are part of it; a loop that does not sleep takes 4 s)
    is "$(echo "$cpu 2.5" | awk '{ print ($1 < $2) ? 1 : 0 }')" -eq 1 || fail "200 idle connections used $cpu s of CPU in a run of 4 s"
    ok "200 kept connections at 50 queries per second: $cpu s of CPU in 4 s"
    ;;
esac

# ---------------------------------------------------------------- 7. a connection ends in good order; a controller and an agent
# RFC 8446 6.1: the server answers our close_notify with its own; a client that has closed the socket by then resets every connection, and FreeBSD, which limits its resets, leaves
# the server's end behind: the next connection from the same port hangs for seconds.
for m in "" "+keepopen --queries-per-conn 1"; do
    mock_start --look-end
    # shellcheck disable=SC2086
    run $T $m -c 2 -T 1 -N 150
    mock_stop
    is "$RC" -eq 0 && is "$(js completed)" -eq 150 && is "$(sv conns)" -ge 150 && is "$(sv bad_ends)" -le 10 || fail "connections whose client did not take the close_notify of the server ($m): $(seen)"
done
ok "150 connections ended by the client: the close_notify of the server is taken"
# the end of a run: the open connections too, in a run that keeps them; the next run at the same server does not hang on what is left of them
mock_start --look-end
tcp_before
F0=$FAILED
# shellcheck disable=SC2086
run $T +keepopen -c 1000 -T 1 -N 2000 -t 10
is "$RC" -eq 0 && is "$(js completed)" -eq 2000 || fail "a run with 1000 kept connections: $(seen)"
# shellcheck disable=SC2086
run $T -c 4 -T 1 -N 1000 -t 10
CMAX=$(sed -n 's/.*"connect_s":{"avg":[0-9.]*,"max":\([0-9.]*\).*/\1/p' "$W/r.json")
is "$RC" -eq 0 && is "$(js completed)" -eq 1000 && is "$(js connect_failures)" -eq 0 && is "$(echo "${CMAX:-9} 0.9" | awk '{ print ($1 < $2) ? 1 : 0 }')" -eq 1 || fail "the run after it: the longest connect ${CMAX:-?} s: $(seen)"
: > "$W/r.err"
"$DQ" -r -s 127.0.0.1 -p "$MP" --tls -d "$W/q.txt" --json $T +keepopen -c 100 -T 1 -Q 100 -l 60 > "$W/r.json" 2> "$W/r.err" &
KPID=$!
kari_wait_log "$W/r.err" '^\[Status\] TLSv1' 10 || fail "the run that is interrupted did not start: $(cat "$W/r.err")"
sleep 1; kill -INT "$KPID"; wait "$KPID"; RC=$?; KPID=""   # (a second of queries)
is "$RC" -eq 0 && is "$(js completed)" -ge 1 || fail "a run that is interrupted: $(seen)"
mock_stop
is "$(sv conns)" -ge 2100 && is "$(sv bad_ends)" -le 10 || fail "connections that were open at the end of a run and not ended in order: $(seen)"
[ "$FAILED" -eq "$F0" ] || tcp_state
# a server that never closes: the wait is about a second in all, not for each connection, and not in the time of the run
mock_start --never-close
t0=$(perl -MTime::HiRes=time -e 'print time')
# shellcheck disable=SC2086
run $T +keepopen -c 50 -T 2 -N 200
OVER=$(perl -MTime::HiRes=time -e 'printf "%.2f", time - $ARGV[0] - $ARGV[1]' "$t0" "$(js run_s)")
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 200 && is "$(echo "$OVER" | awk '{ print ($1 >= 0.95 && $1 < 10) ? 1 : 0 }')" -eq 1 || fail "a server that never closes: $OVER s beside the run: $(seen)"
ok "the end of a run: 1000 open connections, an interrupted run, a server that never closes"
AP=$(kari_port 0)
"$DQ" -r --agent "127.0.0.1:$AP" > "$W/agent.log" 2>&1 &
APID=$!
kari_wait_log "$W/agent.log" "agent listening" 10 || fail "the agent did not start: $(cat "$W/agent.log")"
mock_start --look-end
# shellcheck disable=SC2086
run $T +keepopen --agents "127.0.0.1:$AP" --agent-timeout 10 -T 1 -c 50 -N 1000
mock_stop
is "$RC" -eq 0 && is "$(js completed)" -eq 1000 && is "$(sv conns)" -ge 51 && is "$(sv bad_ends)" -le 5 || fail "the end of a run with an agent: $(seen)"
mock_start
tcp_before
F0=$FAILED
# shellcheck disable=SC2086
run $T --agents "127.0.0.1:$AP" --agent-timeout 10 -T 1 -c 2 -N 400
mock_stop
is "$RC" -eq 0 && is "$(js sent)" -eq 400 && is "$(js completed)" -eq 400 && is "$(js tls_handshakes)" -ge 380 && is "$(js tls_resumed)" -ge 300 && grep -q '"io":"tls"' "$W/r.json" || fail "a controller and an agent: $(seen)"
is "$(sv queries)" -eq 400 && is "$(sv unpadded)" -eq 0 && is "$(sv alpn_none)" -eq 0 && is "$(sv resumed)" -ge "$(js tls_resumed)" || fail "a controller and an agent, at the server: $(seen)"
grep -q '^\[Agent 127.0.0.1:.*sent 200, completed 200' "$W/r.err" || fail "the agent's half: $(cat "$W/r.err")"
is "$(js gave_up)" -eq 0 || fail "a sender gave up: $(seen)"
[ "$FAILED" -eq "$F0" ] || { tcp_state; agent_state; }
# a sender that has no connection for a whole timeout stops: the controller names it, and the report says that the run is not complete
mock_start
N0=$(grep -c '^\[Status\] TLSv1' "$W/agent.log"); : > "$W/r.err"
( kari_wait_log "$W/r.err" '^\[Status\] TLSv1' 10; kari_wait_log "$W/agent.log" '^\[Status\] TLSv1' 10 $((N0 + 1)); sleep 1; kill -9 "$MPID" ) &   # (both have their connections; then as in part 5)
KPID=$!
# shellcheck disable=SC2086
run $T --agents "127.0.0.1:$AP" --agent-timeout 10 -T 1 -c 2 -Q 100 -l 60 -t 1
kpid_stop
wait "$MPID" 2>/dev/null
MPID=""
is "$RC" -eq 0 && is "$(js gave_up)" -ge 2 && grep -q '^\[Agent 127.0.0.1:.*\] stopped early: [1-9][0-9]* of [0-9]* thread(s) gave up, no connection to the server for 1.0 s' "$W/r.err" && grep -q '^\[Local\] stopped early: ' "$W/r.err" ||
    { fail "senders that gave up: $(seen)"; agent_state; }
# the agent verifies too: its refusal is the controller's error
mock_start
run --tls-ca "$W/other-ca.pem" --agents "127.0.0.1:$AP" --no-local --agent-timeout 10 -N 10
mock_stop
is "$RC" -eq 2 && grep -q 'the certificate is refused' "$W/r.err" || fail "an agent that refuses the certificate: $(seen)"
kill "$APID" 2>/dev/null; wait "$APID" 2>/dev/null; APID=""
ok "a controller and an agent: 200 queries each; both named when they gave up"

# ---------------------------------------------------------------- 8. the text report, the other spellings
mock_start
"$DQ" "@127.0.0.1" -r -p "$MP" --proto=tls --tls-ca "$CA" -d "$W/q.txt" -N 50 -T 1 > "$W/t.out" 2>&1; RC=$?
is "$RC" -eq 0 && grep -q '^  TLS: .*resumption on; handshakes [0-9]* (full [0-9]*, resumed [0-9]*), errors 0' "$W/t.out" && grep -q '^  Handshake time (s): .*max [0-9.]* ' "$W/t.out" && grep -q 'I/O path: tls' "$W/t.out" || fail "the text report: exit $RC: $(cat "$W/t.out")"
"$DQ" "@127.0.0.1" -r -p "$MP" +tls --tls-insecure -d "$W/q.txt" -N 5 > "$W/t.out" 2>&1 || fail "+tls: $(cat "$W/t.out")"
# the open files: ended connections are kept for a while too, and the -c that the error names fits
lim() { ( ulimit -n 200; "$DQ" "@127.0.0.1" -r -p "$MP" --tls --tls-insecure -d "$W/q.txt" -N 100 -T 1 "$@" ) > "$W/t.out" 2>&1; }
lim -c 100; RC=$?
C=$(sed -n 's/.*at most -c \([0-9]*\) with -T 1.*/\1/p' "$W/t.out")
is "$RC" -eq 2 && is "$C" -ge 40 || fail "-c 100 with 200 open files: exit $RC: $(cat "$W/t.out")"
lim -c "${C:-1}" && grep -q 'failed 0, reset 0' "$W/t.out" || fail "-c ${C:-} with 200 open files: $(cat "$W/t.out")"
lim -c 100 +keepopen || fail "-c 100 +keepopen with 200 open files (nothing is kept): $(cat "$W/t.out")"
mock_stop
"$DQ" --help | grep -q -- '--tls-ca FILE' && "$DQ" --version | grep -q '^dnsqps ' || fail "--help or --version"
ok "the text report, --proto=tls, +tls"

[ "$FAILED" -eq 0 ] || { echo "FAIL: dnsqps over TLS"; exit 1; }
echo "PASS: dnsqps over TLS"
exit 0

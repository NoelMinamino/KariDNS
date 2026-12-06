#!/bin/sh
# ==============================================================================
# run_udp_client_stray_test.sh - the load clients of the UDP tests do not take a stray datagram for an answer (CI flake row 98).
#
# tests/udp_router_split_client.pl and tests/ipc_drops_client.pl send from unconnected sockets on ephemeral ports.  In a parallel suite another
# test used such a port a moment before, and a late reply of its server to that port lands on the client's socket: CI 2026-11-27 (run
# 46060950405, run_udp_router_split_test "B backend: 64 source ports") counted "received=20001 answered=20001" for 20000 queries, and
# 2026-11-28 (run 46080406974, "paced single queries") "bad=1" with answered=300 although one query had been given up.  The clients now count a
# datagram from another port as foreign: never received, answered or bad.
#
# A mock server on 127.0.0.1#PORT answers every query (QR AA, NOERROR, one A 192.0.2.1) and, at the first query, sends two strays from a second
# socket (another port) to the client's port: one with an id no query has (40000) and one with the id of a query that is still to come or
# pending (2).  Both clients must see every query answered once, nothing bad, and foreign=2.  The old clients fail it the way CI did: received=42,
# answered=41, unanswered=-1, bad=3 (the stray with id 2 took the place of the real answer, which then counted as bad too).  About 3 s; needs perl, else SKIP.
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -20 | sed 's/^/         /'; }

T=$(mktemp -d "${TMPDIR:-/tmp}/udp_stray.XXXXXX") || exit 1
MOCK_PID=""
cleanup() {
    set +e
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null && wait "$MOCK_PID" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

PORT=$(kari_port 0 $((24000 + $$ % 4000)))
cat > "$T/mock.pl" <<'EOF'
use strict; use warnings; use Socket;
my ($port) = @ARGV;
socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
setsockopt($s, SOL_SOCKET, SO_REUSEADDR, 1);
bind($s, sockaddr_in($port, inet_aton('127.0.0.1'))) or die "bind $port: $!";
socket(my $o, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
bind($o, sockaddr_in(0, inet_aton('127.0.0.1'))) or die "bind: $!";
$| = 1;
print "READY\n";
my $strays = 0;
while (1) {
    my $from = recv($s, my $q, 4096, 0);
    next unless defined $from && length($q) >= 12;
    my $id = unpack('n', $q);
    my $qd = substr($q, 12);                              # the question as sent (name + type + class)
    my $ans = pack('nnnnnn', $id, 0x8400, 1, 1, 0, 0) . $qd . pack('nnnNn', 0xC00C, 1, 1, 300, 4) . pack('C4', 192, 0, 2, 1);
    if (!$strays) {                                       # once, the strays first, from the other port: they reach the client before the answer
        $strays = 1;
        for my $sid (40000, 2) {
            send($o, pack('nnnnnn', $sid, 0x8400, 1, 1, 0, 0) . $qd . pack('nnnNn', 0xC00C, 1, 1, 300, 4) . pack('C4', 192, 0, 2, 1), 0, $from);
        }
    }
    send($s, $ans, 0, $from);
}
EOF

start_mock() {
    [ -n "$MOCK_PID" ] && { kill "$MOCK_PID" 2>/dev/null; wait "$MOCK_PID" 2>/dev/null; }
    : > "$T/mock.log"
    perl "$T/mock.pl" "$PORT" > "$T/mock.log" 2>&1 &
    MOCK_PID=$!
    kari_wait_log "$T/mock.log" '^READY$' 15 || { bad "the mock server did not start" "$(cat "$T/mock.log")"; exit 1; }
}
kv() { echo "$1" | tr ' ' '\012' | sed -n "s/^$2=//p" | head -1; }

echo "=== the UDP load clients and a stray datagram (CI flake row 98) ==="
start_mock
out=$(perl "$SCRIPT_DIR/udp_router_split_client.pl" "$PORT" 40 4 8 2 127.0.0.1 4 0 2>"$T/err1")
if [ "$(kv "$out" sent)" = 40 ] && [ "$(kv "$out" received)" = 40 ] && [ "$(kv "$out" answered)" = 40 ] && [ "$(kv "$out" unanswered)" = 0 ] &&
   [ "$(kv "$out" bad)" = 0 ] && [ "$(kv "$out" foreign)" = 2 ]; then
    ok "udp_router_split_client.pl: the two strays are foreign, every query answered once, nothing bad ($out)"
else
    bad "udp_router_split_client.pl: want sent=received=answered=40, unanswered=0, bad=0, foreign=2: $out" "$(cat "$T/err1")"
fi
grep -q '^foreign datagram: .* id 40000;' "$T/err1" && grep -q '^foreign datagram: .* id 2;' "$T/err1" &&
    ok "udp_router_split_client.pl names both strays on stderr" || bad "udp_router_split_client.pl: no stderr line for the strays" "$(cat "$T/err1")"

start_mock
out=$(perl "$SCRIPT_DIR/ipc_drops_client.pl" "$PORT" 40 8 0 2 4 0 2>"$T/err2")
if [ "$(kv "$out" sent)" = 40 ] && [ "$(kv "$out" received)" = 40 ] && [ "$(kv "$out" answered)" = 40 ] && [ "$(kv "$out" unanswered)" = 0 ] &&
   [ "$(kv "$out" foreign)" = 2 ]; then
    ok "ipc_drops_client.pl: the two strays are foreign, sent = received = answered = 40 ($out)"
else
    bad "ipc_drops_client.pl: want sent=received=answered=40, unanswered=0, foreign=2: $out" "$(cat "$T/err2")"
fi

echo "== passed $PASS, failed $FAILS"
[ "$FAILS" -eq 0 ]

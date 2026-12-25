#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# KariDNS dag(1) Multi-Server Status Match Test Suite
# (Verify [BASE], MATCH_EXACT, MATCH_SEMANTIC, and [DIFF] statuses in summary)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$ROOT_DIR/dag" ]; then
    echo "=== Building dag with make ==="
    [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" dag
fi

DAG="${1:-${DAG:-$ROOT_DIR/dag}}"

if [ "$DAG" = "dig" ] || [ "$(basename "$DAG")" = "dig" ]; then
    echo "[-] dig does not support multi-server comparison summary; skipping."
    exit 0
else
    if [ ! -x "$DAG" ]; then
        DAG="$ROOT_DIR/dag"
    fi
    if [ ! -x "$DAG" ]; then
        echo "Error: dag binary not found at $DAG"
        exit 1
    fi
fi

if ! command -v perl >/dev/null 2>&1; then
    echo "[-] perl is not installed; skipping mock server test."
    exit 0
fi

FAILED=0
TC_PIDS=""
PORT1=$(kari_port 0 $((36000 + $$ % 1500)))
PORT2=$((PORT1 + 1))
PORT3=$((PORT1 + 2))
PORT4=$((PORT1 + 3))
TMP_DIR="/tmp/karidns_semantic_match_test_$$"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$SRV1_PID" ] && kill -9 "$SRV1_PID" 2>/dev/null || true
    [ -n "$SRV2_PID" ] && kill -9 "$SRV2_PID" 2>/dev/null || true
    [ -n "$SRV3_PID" ] && kill -9 "$SRV3_PID" 2>/dev/null || true
    [ -n "$SRV4_PID" ] && kill -9 "$SRV4_PID" 2>/dev/null || true
    for p in $TC_PIDS; do kari_kill_tree "$p"; done
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# Start Mock Server 1: Uncompressed response (Base)
cat <<'PL_EOF' > "$TMP_DIR/mock_srv1.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    my $qid = substr($query, 0, 2);

    # Uncompressed RR format (full domain names in RDATA, len = 29 = 0x1d)
    my $resp = $qid . pack("H*",
        "81000001000000020000" .
        "036d73670473697a65087463707265706c7904746573740000010001" .
        "036d73670473697a65087463707265706c79047465737400000200010000012c001d" .
        "046e733031036d73670473697a65087463707265706c79047465737400" .
        "036d73670473697a65087463707265706c79047465737400000200010000012c001d" .
        "046e733032036d73670473697a65087463707265706c79047465737400"
    );
    send($srv, $resp, 0, $client_addr);
}
PL_EOF

# Start Mock Server 2: Exact byte match to Server 1 (MATCH_EXACT)
cat <<'PL_EOF' > "$TMP_DIR/mock_srv2.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    my $qid = substr($query, 0, 2);

    # Identical wire format to Server 1 (MATCH_EXACT)
    my $resp = $qid . pack("H*",
        "81000001000000020000" .
        "036d73670473697a65087463707265706c7904746573740000010001" .
        "036d73670473697a65087463707265706c79047465737400000200010000012c001d" .
        "046e733031036d73670473697a65087463707265706c79047465737400" .
        "036d73670473697a65087463707265706c79047465737400000200010000012c001d" .
        "046e733032036d73670473697a65087463707265706c79047465737400"
    );
    send($srv, $resp, 0, $client_addr);
}
PL_EOF

# Start Mock Server 3: Compressed response with swapped RR order (MATCH_SEMANTIC)
cat <<'PL_EOF' > "$TMP_DIR/mock_srv3.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    my $qid = substr($query, 0, 2);

    # Compressed RR format with inverted order (ns02 first, ns01 second)
    my $resp = $qid . pack("H*",
        "81000001000000020000" .
        "036d73670473697a65087463707265706c7904746573740000010001" .
        "c00c000200010000012c0007046e733032c00c" .
        "c00c000200010000012c0007046e733031c00c"
    );
    send($srv, $resp, 0, $client_addr);
}
PL_EOF

# Start Mock Server 4: Different response / NXDOMAIN ([DIFF])
cat <<'PL_EOF' > "$TMP_DIR/mock_srv4.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0];
socket(my $srv, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";

while (1) {
    my $client_addr = recv($srv, my $query, 4096, 0);
    next unless $client_addr && length($query) >= 12;
    my $qid = substr($query, 0, 2);

    # NXDOMAIN response ([DIFF])
    my $resp = $qid . pack("H*",
        "81830001000000000000" .
        "036d73670473697a65087463707265706c7904746573740000010001"
    );
    send($srv, $resp, 0, $client_addr);
}
PL_EOF

perl "$TMP_DIR/mock_srv1.pl" "$PORT1" &
SRV1_PID=$!
perl "$TMP_DIR/mock_srv2.pl" "$PORT2" &
SRV2_PID=$!
perl "$TMP_DIR/mock_srv3.pl" "$PORT3" &
SRV3_PID=$!
perl "$TMP_DIR/mock_srv4.pl" "$PORT4" &
SRV4_PID=$!
for _p in "$PORT1" "$PORT2" "$PORT3" "$PORT4"; do kari_wait_port "$_p" || true; done

echo "=== 1. Testing Multi-Server Summary Comparison Matrix ([BASE], MATCH_EXACT, MATCH_SEMANTIC, [DIFF]) ==="
OUT=$($DAG msg.size.tcpreply.test @127.0.0.1#$PORT1,127.0.0.1#$PORT2,127.0.0.1#$PORT3,127.0.0.1#$PORT4 2>&1 || true)

echo -n "Test: Multi-server summary outputs [BASE] for reference server ... "
if echo "$OUT" | grep -q "\[BASE\]"; then
    echo "OK"
else
    echo "FAILED"
    echo "  Expected [BASE] in output"
    echo "  Output:"
    echo "$OUT"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: Multi-server summary outputs MATCH_EXACT for identical server ... "
if echo "$OUT" | grep -q "MATCH_EXACT"; then
    echo "OK"
else
    echo "FAILED"
    echo "  Expected MATCH_EXACT in output"
    echo "  Output:"
    echo "$OUT"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: Multi-server summary outputs MATCH_SEMANTIC for semantically identical server ... "
if echo "$OUT" | grep -q "MATCH_SEMANTIC"; then
    echo "OK"
else
    echo "FAILED"
    echo "  Expected MATCH_SEMANTIC in output"
    echo "  Output:"
    echo "$OUT"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: Multi-server summary outputs [DIFF] for differing server ... "
if echo "$OUT" | grep -q "\[DIFF\]"; then
    echo "OK"
else
    echo "FAILED"
    echo "  Expected [DIFF] in output"
    echo "  Output:"
    echo "$OUT"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: Multi-server summary does NOT contain obsolete MATCH_BASE or MATCH_DIFF ... "
if echo "$OUT" | grep -q -E "MATCH_BASE|MATCH_DIFF"; then
    echo "FAILED"
    echo "  Found obsolete MATCH_BASE or MATCH_DIFF in output!"
    echo "  Output:"
    echo "$OUT"
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi

echo "=== 2. +short: the answers as dig prints them, the summary only for a list of servers ==="
cat <<'PL_EOF' > "$TMP_DIR/mock_tc.pl"
# mock_tc.pl PORT TCPMODE [TC]: UDP answers 192.0.2.1 (truncated unless TC is 0), TCP answers 192.0.2.2: ok none eof silent
use strict; use warnings; use IO::Socket::INET; use IO::Select; $| = 1; $SIG{CHLD} = $SIG{PIPE} = 'IGNORE';
my ($port, $mode, $tc) = (@ARGV, 1);
my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'udp') or die "udp $port: $!\n";
my $t = $mode eq 'none' ? undef : IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Proto => 'tcp', Listen => 9, ReuseAddr => 1);
die "tcp $port: $!\n" unless $t || $mode eq 'none';
print "port $port\n";
sub answer { my ($q, $flags, $last) = @_; my $p = 12; while (my $n = ord substr $q, $p, 1) { $p += 1 + $n } substr($q, 0, 2) . pack('nnnnn', $flags, 1, 1, 0, 0) . substr($q, 12, $p - 7) . "\xC0\x0C" . pack('nnNnC4', 1, 1, 60, 4, 192, 0, 2, $last) }
my $s = IO::Select->new($t ? ($u, $t) : $u);
while (1) { for my $f ($s->can_read) {
    if ($f == $u) { my $c = $u->recv(my $q, 4096) or next; $u->send(answer($q, $tc ? 0x8780 : 0x8580, 1), 0, $c); next }
    my $c = $t->accept or next;
    if (!fork) { sleep 60 if $mode eq 'silent'; exit unless sysread $c, my $h, 2; sysread $c, my $q, unpack 'n', $h; exit if $mode eq 'eof'; my $r = answer($q, 0x8580, 2); syswrite $c, pack('n', length $r) . $r; exit }
    close $c;
} }
PL_EOF
# a truncated UDP answer: ports +4 (TCP answers), +5 (refuses), +6 (closes), +7 (silent); +8: not truncated
n=4
for m in ok none eof silent "ok 0"; do
    # shellcheck disable=SC2086
    perl "$TMP_DIR/mock_tc.pl" $((PORT1 + n)) $m > "$TMP_DIR/tc$n.log" 2>&1 & TC_PIDS="$TC_PIDS $!"
    kari_wait_log "$TMP_DIR/tc$n.log" '^port ' 10 || { cat "$TMP_DIR/tc$n.log"; FAILED=$((FAILED + 1)); }
    n=$((n + 1))
done
DIG=""; dig -v 2>&1 | grep -q 'DiG 9\.20\.' && DIG=dig
# short WHAT STATUS OUTPUT ARGS: the status and the whole stdout, the lines joined with "|"; of dig 9.20 as well (its own line for a refused connection left out)
short() {
    what=$1; want=$2; text=$3; shift 3
    for p in "$DAG" $DIG; do
        rc=0; "$p" -r +nocookie +tries=1 +short "$@" > "$TMP_DIR/out" 2> "$TMP_DIR/err" || rc=$?
        got=$(grep -v '^;; Connection to ' "$TMP_DIR/out" | sed 's/#[0-9]*: /: /' | tr '\n' '|')
        [ "$rc" -eq "$want" ] && [ "$got" = "$text" ] && echo "Test: +short, $what (${p##*/}) ... OK" && continue
        echo "Test: +short, $what (${p##*/}) ... FAILED: status $rc, $want expected; '$got', '$text' expected"; FAILED=$((FAILED + 1))
    done
}
N=';; no servers could be reached|'
short "a truncated answer" 0 '192.0.2.2|' @127.0.0.1 -p $((PORT1 + 4)) x.test A +time=10
short "a truncated answer, +ignore" 0 '192.0.2.1|' @127.0.0.1 -p $((PORT1 + 4)) x.test A +time=10 +ignore
short "a truncated answer, TCP refused" 9 "$N" @127.0.0.1 -p $((PORT1 + 5)) x.test A +time=10
short "a truncated answer, TCP closed" 9 ";; communications error to 127.0.0.1: end of file|$N" @127.0.0.1 -p $((PORT1 + 6)) x.test A +time=10
short "a truncated answer, TCP silent" 9 ";; communications error to 127.0.0.1: timed out|$N" @127.0.0.1 -p $((PORT1 + 7)) x.test A +time=2
short "not truncated" 0 '192.0.2.1|' @127.0.0.1 -p $((PORT1 + 8)) x.test A +time=10
DIG=""
# list WHAT DATA ROWS ARGS: the data in this order, the summary behind them with ROWS (transport and status of each)
list() {
    what=$1; data=$2; rows=$3; shift 3
    "$DAG" -r +nocookie +tries=1 +time=10 "$@" > "$TMP_DIR/out" 2> "$TMP_DIR/err" || true
    d=$(grep '^192' "$TMP_DIR/out" | tr '\n' '|'); r=$(sed '1,/MULTI-SERVER COMPARISON SUMMARY/d' "$TMP_DIR/out" | awk -F'|' '/^127/ { gsub(/ /, ""); printf "%s %s,", $2, $9 }')
    if [ "$d" = "$data" ] && [ "$r" = "$rows" ]; then echo "Test: $what ... OK"; else echo "Test: $what ... FAILED: '$d' '$r', '$data' '$rows' expected"; cat "$TMP_DIR/out" "$TMP_DIR/err"; FAILED=$((FAILED + 1)); fi
}
A=127.0.0.1#$((PORT1 + 8)); T=127.0.0.1#$((PORT1 + 4))
list "+short, a list" '192.0.2.1|192.0.2.1|' 'UDP [BASE],UDP MATCH_EXACT,' "@$A,$A" x.test A +short
list "+short, a list, one is truncated" '192.0.2.1|192.0.2.2|' 'UDP [BASE],UDP MATCH_SEMANTIC,TCP [DIFF],' "@$A,$T" x.test A +short
list "+short, a list, then one server" '192.0.2.1|192.0.2.1|192.0.2.2|' 'UDP [BASE],UDP MATCH_EXACT,' x.test A "@$A,$A" y.test A "@$T" +short
echo "x.test A @$A,$A" > "$TMP_DIR/batch"
list "+short, a list in a batch file" '192.0.2.1|192.0.2.1|' 'UDP [BASE],UDP MATCH_EXACT,' -f "$TMP_DIR/batch" +short
list "+yaml, a list: no summary" '' '' "@$A,$A" x.test A +yaml
"$DAG" -r +nocookie +tries=1 +time=10 +nohexdump "@$T" x.test A > "$TMP_DIR/out" 2>&1 || true
if [ "$(grep -c '^x.test.*192\.0\.2\.[12]$' "$TMP_DIR/out")" -eq 2 ] && grep -q 'MULTI-SERVER' "$TMP_DIR/out"; then echo "Test: the normal format shows both answers and the summary ... OK"
else echo "Test: the normal format shows both answers and the summary ... FAILED"; cat "$TMP_DIR/out"; FAILED=$((FAILED + 1)); fi

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL MULTI-SERVER SEMANTIC MATCH TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED MULTI-SERVER SEMANTIC MATCH TESTS FAILED!"
    exit 1
fi

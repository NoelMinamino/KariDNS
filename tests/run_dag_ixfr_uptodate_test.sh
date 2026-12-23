#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# KariDNS dag(1) IXFR Up-to-Date (Single SOA) Completion Test Suite
# (RFC 1995 §3: Up-to-date zone returns single SOA and closes without hang)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$ROOT_DIR/dag" ]; then
    echo "=== Building dag with make ==="
    [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" dag
fi

DAG="${1:-${DAG:-$ROOT_DIR/dag}}"

if [ "$DAG" = "dig" ] || [ "$(basename "$DAG")" = "dig" ]; then
    DAG="dig"
    if ! command -v "$DAG" >/dev/null 2>&1; then
        echo "Error: dig executable not found"
        exit 1
    fi
else
    if [ ! -x "$DAG" ]; then
        DAG="$ROOT_DIR/dag"
    fi
fi

if ! command -v perl >/dev/null 2>&1; then
    echo "[-] perl is not installed; skipping mock server test."
    exit 0
fi

FAILED=0
PORT=$(kari_port 0 $((19000 + $$ % 10000)))
TMP_DIR="/tmp/dag_ixfr_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$MOCK_PID" ] && kill -9 "$MOCK_PID" 2>/dev/null || true
    [ -n "$MOCK_PID2" ] && kill -9 "$MOCK_PID2" 2>/dev/null || true
    [ -n "$MOCK_PID3" ] && kill -9 "$MOCK_PID3" 2>/dev/null || true
    [ -n "$MOCK_PID4" ] && kill -9 "$MOCK_PID4" 2>/dev/null || true
    [ -n "$MOCK_PID5" ] && kill -9 "$MOCK_PID5" 2>/dev/null || true
    [ -n "$MOCK_PID6" ] && kill -9 "$MOCK_PID6" 2>/dev/null || true
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# Create a mock TCP DNS server that returns a single SOA (RFC 1995 §3 Up-to-Date IXFR response)
# and forks to keep each connection idle for 3 seconds without blocking the accept loop.
cat << 'PL_EOF' > "$TMP_DIR/mock_ixfr_server.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0] or die "Usage: $0 <port>\n";
socket(my $srv, PF_INET, SOCK_STREAM, getprotobyname('tcp')) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";
listen($srv, SOMAXCONN) or die "listen: $!";

while (my $client = accept(my $conn, $srv)) {
    my $pid = fork();
    if (defined $pid && $pid == 0) {
        close($srv);
        my $len_buf;
        if (read($conn, $len_buf, 2) == 2) {
            my $qlen = unpack("n", $len_buf);
            my $query;
            if (read($conn, $query, $qlen) == $qlen && length($query) >= 12) {
                my $qid = substr($query, 0, 2);

                # Build single SOA response:
                # Header: QR=1, AA=1, RCODE=0, QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
                my $resp = $qid . pack("nnnnn", 0x8400, 1, 1, 0, 0);

                # Question section: example.com. IN IXFR (251)
                $resp .= "\x07example\x03com\x00" . pack("nn", 251, 1);

                # Answer section: 1 SOA record (RFC 1995 §3 up-to-date)
                # Name: example.com. (pointer 0xc00c), Type: SOA (6), Class: IN (1), TTL: 300
                my $soa_rdata = "\x03ns1\x07example\x03com\x00" .  # MNAME
                                "\x0ahostmaster\x07example\x03com\x00" . # RNAME
                                pack("NNNNN", 2026090101, 7200, 3600, 1209600, 300); # Serial + Timers
                $resp .= pack("n", 0xc00c) . pack("nnNn", 6, 1, 300, length($soa_rdata)) . $soa_rdata;

                my $resp_len = pack("n", length($resp));
                syswrite($conn, $resp_len . $resp);

                # Sleep to verify dag terminates immediately upon receiving single SOA without hanging
                sleep 3;
            }
        }
        close($conn);
        exit 0;
    }
    close($conn);
}
PL_EOF

perl "$TMP_DIR/mock_ixfr_server.pl" "$PORT" &
MOCK_PID=$!
kari_wait_tcp_port "$PORT" || true

CURRENT_SERIAL="2026090101"

echo "=== 1. Testing IXFR with Current Serial (Up-to-Date: Single SOA) ==="
echo -n "Test: IXFR up-to-date query completes immediately without hanging ... "
START_TIME=$(date +%s)
OUT=$("$DAG" example.com "IXFR=$CURRENT_SERIAL" @127.0.0.1 -p $PORT +tcp +timeout=10 2>&1 || true)
END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))

if [ "$ELAPSED" -ge 2 ]; then
    echo "FAILED (timed out / hung for $ELAPSED seconds)"
    echo "  Output: $OUT"
    FAILED=$((FAILED + 1))
elif echo "$OUT" | grep -q "SOA.*2026090101"; then
    echo "OK (completed in ${ELAPSED}s)"
else
    echo "FAILED (missing SOA in response)"
    echo "  Output: $OUT"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: IXFR up-to-date query contains only 1 SOA and no extra records ... "
SOA_COUNT=$(echo "$OUT" | grep -c "SOA" || true)
if [ "$SOA_COUNT" -eq 1 ]; then
    echo "OK"
else
    echo "FAILED (expected 1 SOA, got $SOA_COUNT)"
    echo "  Output: $OUT"
    FAILED=$((FAILED + 1))
fi

echo "=== 2. Testing IXFR with Current Serial in Short Mode (+short) ==="
echo -n "Test: IXFR up-to-date query in +short mode completes immediately ... "
START_TIME=$(date +%s)
OUT_SHORT=$("$DAG" example.com "IXFR=$CURRENT_SERIAL" @127.0.0.1 -p $PORT +tcp +short +timeout=10 2>&1 || true)
END_TIME=$(date +%s)
ELAPSED_SHORT=$((END_TIME - START_TIME))

if [ "$ELAPSED_SHORT" -ge 2 ]; then
    echo "FAILED (timed out / hung for $ELAPSED_SHORT seconds in +short mode)"
    echo "  Output: $OUT_SHORT"
    FAILED=$((FAILED + 1))
elif echo "$OUT_SHORT" | grep -q "ns1\.example\.com\."; then
    echo "OK (completed in ${ELAPSED_SHORT}s)"
else
    echo "FAILED (missing short SOA rdata)"
    echo "  Output: $OUT_SHORT"
    FAILED=$((FAILED + 1))
fi

# Scripted multi-message IXFR answers. Mode "incr" is an incremental answer (RFC 1995 section 4):
#   [SOA(5), SOA(4), A old] [SOA(5), A new1] [A new2, SOA(5)]
# the new SOA comes back at the start of the addition block and only its second repeat ends the transfer.
# Mode "full" is a whole zone answered to an IXFR (RFC 1995 section 4, last paragraph): it ends at the first repeat.
#   [SOA(5), A full1] [A full2, SOA(5)]
cat << 'PL_EOF' > "$TMP_DIR/mock_ixfr_multi.pl"
use strict;
use warnings;
use Socket;

my ($port, $mode) = @ARGV;
socket(my $srv, PF_INET, SOCK_STREAM, getprotobyname('tcp')) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";
listen($srv, SOMAXCONN) or die "listen: $!";

sub soa {
    my ($serial) = @_;
    my $rd = "\x03ns1\x07example\x03com\x00\x0ahostmaster\x07example\x03com\x00" .
             pack("NNNNN", $serial, 7200, 3600, 1209600, 300);
    return "\x07example\x03com\x00" . pack("nnNn", 6, 1, 300, length($rd)) . $rd;
}
sub arec {
    my ($label, $last) = @_;
    return chr(length($label)) . $label . "\x07example\x03com\x00" . pack("nnNn", 1, 1, 300, 4) . pack("C4", 192, 0, 2, $last);
}
my $QTYPE = 251;
sub msg {
    my ($qid, $withq, @rrs) = @_;
    my $m = $qid . pack("nnnnn", 0x8400, $withq ? 1 : 0, scalar(@rrs), 0, 0);
    $m .= "\x07example\x03com\x00" . pack("nn", $QTYPE, 1) if $withq;
    $m .= join("", @rrs);
    return pack("n", length($m)) . $m;
}

while (my $client = accept(my $conn, $srv)) {
    my $pid = fork();
    if (defined $pid && $pid == 0) {
        close($srv);
        my $len_buf;
        if (read($conn, $len_buf, 2) == 2) {
            my $qlen = unpack("n", $len_buf);
            my $query;
            if (read($conn, $query, $qlen) == $qlen && length($query) >= 12) {
                my $qid = substr($query, 0, 2);
                { my $o = 12; $o += ord(substr($query, $o, 1)) + 1 while ord(substr($query, $o, 1)); $QTYPE = unpack("n", substr($query, $o + 1, 2)); }   # the type that was asked
                my @msgs;
                # a mode ending in "1" sends one RR per message (the first has the question section)
                my @groups = $mode =~ /^incr/ ? ([soa(5), soa(4), arec("old", 1)], [soa(5), arec("new1", 2)], [arec("new2", 3), soa(5)])
                                              : $mode eq "axfrdiff" ? ([soa(5), arec("a1", 1)], [arec("a2", 2), soa(6)])   # an AXFR ends at its second SOA, whatever it holds
                                              : ([soa(5), arec("full1", 1)], [arec("full2", 2), soa(5)]);
                @groups = map { [$_] } map { @$_ } @groups if $mode =~ /1$/;
                my $first = 1;
                for my $g (@groups) {
                    push @msgs, msg($qid, $first, @$g);
                    $first = 0;
                }
                for my $m (@msgs) {
                    syswrite($conn, $m);
                    select(undef, undef, undef, 0.05);
                }
                sleep 3;   # no EOF: dag must stop on the closing SOA
            }
        }
        close($conn);
        exit 0;
    }
    close($conn);
}
PL_EOF

PORT_INCR=$((PORT + 1))
PORT_FULL=$((PORT + 2))
perl "$TMP_DIR/mock_ixfr_multi.pl" "$PORT_INCR" incr &
MOCK_PID2=$!
perl "$TMP_DIR/mock_ixfr_multi.pl" "$PORT_FULL" full &
MOCK_PID3=$!
kari_wait_tcp_port "$PORT_INCR" || true
kari_wait_tcp_port "$PORT_FULL" || true

echo "=== 3. Testing an incremental IXFR answer ends at the second repeat of the new SOA ==="
echo -n "Test: incremental IXFR is read to its closing SOA ... "
START_TIME=$(date +%s)
OUT_INCR=$("$DAG" example.com "IXFR=4" @127.0.0.1 -p $PORT_INCR +tcp +timeout=10 +nohexdump 2>&1 || true)
END_TIME=$(date +%s)
ELAPSED_INCR=$((END_TIME - START_TIME))
SOA_INCR=$(echo "$OUT_INCR" | grep -c "[[:space:]]SOA[[:space:]]" || true)
if [ "$ELAPSED_INCR" -ge 2 ]; then
    echo "FAILED (hung for $ELAPSED_INCR seconds)"
    echo "  Output: $OUT_INCR"
    FAILED=$((FAILED + 1))
elif echo "$OUT_INCR" | grep -q "old\.example\.com" && echo "$OUT_INCR" | grep -q "new1\.example\.com" &&
     echo "$OUT_INCR" | grep -q "new2\.example\.com" && [ "$SOA_INCR" -eq 4 ]; then
    echo "OK"
else
    echo "FAILED (expected old/new1/new2 and 4 SOA records, got $SOA_INCR SOA)"
    echo "  Output: $OUT_INCR"
    FAILED=$((FAILED + 1))
fi

echo -n "Test: a whole zone answered to an IXFR still ends at the first repeat ... "
START_TIME=$(date +%s)
OUT_FULL=$("$DAG" example.com "IXFR=4" @127.0.0.1 -p $PORT_FULL +tcp +timeout=10 +nohexdump 2>&1 || true)
END_TIME=$(date +%s)
ELAPSED_FULL=$((END_TIME - START_TIME))
SOA_FULL=$(echo "$OUT_FULL" | grep -c "[[:space:]]SOA[[:space:]]" || true)
if [ "$ELAPSED_FULL" -ge 2 ]; then
    echo "FAILED (hung for $ELAPSED_FULL seconds)"
    echo "  Output: $OUT_FULL"
    FAILED=$((FAILED + 1))
elif echo "$OUT_FULL" | grep -q "full2\.example\.com" && [ "$SOA_FULL" -eq 2 ]; then
    echo "OK"
else
    echo "FAILED (expected full2 and 2 SOA records, got $SOA_FULL SOA)"
    echo "  Output: $OUT_FULL"
    FAILED=$((FAILED + 1))
fi

# One RR per message (an answer that dig reads to its end, and the "up to date" decision is the serial, not the shape of the first message), and the
# same answers with +yaml (the end of the transfer is found there as well).
PORT_INCR1=$((PORT + 3))
PORT_FULL1=$((PORT + 4))
perl "$TMP_DIR/mock_ixfr_multi.pl" "$PORT_INCR1" incr1 &
MOCK_PID4=$!
perl "$TMP_DIR/mock_ixfr_multi.pl" "$PORT_FULL1" full1 &
MOCK_PID5=$!
PORT_AXFRDIFF=$((PORT + 5))
perl "$TMP_DIR/mock_ixfr_multi.pl" "$PORT_AXFRDIFF" axfrdiff &
MOCK_PID6=$!
kari_wait_tcp_port "$PORT_AXFRDIFF" || true
kari_wait_tcp_port "$PORT_INCR1" || true
kari_wait_tcp_port "$PORT_FULL1" || true
# ixfr_case DESCRIPTION PORT SERIAL SOA_COUNT NEEDLE [dag options]
ixfr_case() {
    _d=$1; _p=$2; _s=$3; _n=$4; _w=$5; shift 5
    echo -n "Test: $_d ... "
    _t0=$(date +%s)
    _o=$("$DAG" example.com "IXFR=$_s" @127.0.0.1 -p "$_p" +tcp +timeout=10 +nohexdump "$@" 2>&1 || true)
    _el=$(( $(date +%s) - _t0 ))
    _c=$(echo "$_o" | grep -c "[[:space:]]SOA[[:space:]]\|\"SOA\"\|type: SOA\| SOA " || true)
    if [ "$_el" -lt 2 ] && echo "$_o" | grep -q "$_w" && [ "$_c" -ge "$_n" ] && ! echo "$_o" | grep -q "missing question section"; then   # (dig does not warn about the messages of a transfer after the first)
        echo "OK"
    else
        echo "FAILED (${_el}s, $_c SOA lines, wanted $_n and '$_w')"
        echo "$_o" | head -40
        FAILED=$((FAILED + 1))
    fi
}
echo "=== 4. One RR per message, +yaml, the serial of the request ==="
ixfr_case "incremental IXFR, one RR per message" "$PORT_INCR1" 4 4 "new2\.example\.com"
ixfr_case "AXFR-style IXFR, one RR per message" "$PORT_FULL1" 4 2 "full2\.example\.com"
ixfr_case "incremental IXFR, +short" "$PORT_INCR" 4 0 "192.0.2.3" +short
ixfr_case "incremental IXFR, +yaml" "$PORT_INCR" 4 1 "new2" +yaml
ixfr_case "AXFR-style IXFR, +yaml" "$PORT_FULL" 4 1 "full2" +yaml
ixfr_case "incremental IXFR, one RR per message, +yaml" "$PORT_INCR1" 4 1 "new2" +yaml
# dig ends an AXFR at its second SOA, whatever it holds (the second one here has another serial)
echo -n "Test: an AXFR ends at its second SOA ... "
_t0=$(date +%s)
_o=$("$DAG" example.com AXFR @127.0.0.1 -p "$PORT_AXFRDIFF" +tcp +timeout=10 +nohexdump 2>&1 || true)
if [ $(( $(date +%s) - _t0 )) -lt 2 ] && echo "$_o" | grep -q "a2\.example\.com"; then
    echo "OK"
else
    echo "FAILED"
    echo "$_o" | head -20
    FAILED=$((FAILED + 1))
fi
# the request serial is at or past the zone's (RFC 1982): up to date, whatever follows the first SOA (here the rest of an answer that the
# server went on to send; dig stops at the first SOA, as the zone is not newer)
echo -n "Test: IXFR with a serial that is not older than the zone's ends at the first SOA ... "
_o=$("$DAG" example.com "IXFR=5" @127.0.0.1 -p "$PORT_INCR1" +tcp +timeout=10 +nohexdump 2>&1 || true)
if echo "$_o" | grep -q "new2\.example\.com"; then
    echo "FAILED"
    echo "$_o" | head -20
    FAILED=$((FAILED + 1))
else
    echo "OK"
fi
[ -n "$MOCK_PID2" ] && kill -9 "$MOCK_PID2" 2>/dev/null || true
[ -n "$MOCK_PID3" ] && kill -9 "$MOCK_PID3" 2>/dev/null || true
[ -n "$MOCK_PID4" ] && kill -9 "$MOCK_PID4" 2>/dev/null || true
[ -n "$MOCK_PID5" ] && kill -9 "$MOCK_PID5" 2>/dev/null || true
[ -n "$MOCK_PID6" ] && kill -9 "$MOCK_PID6" 2>/dev/null || true

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL IXFR UP-TO-DATE COMPLETION TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED IXFR UP-TO-DATE COMPLETION TESTS FAILED!"
    exit 1
fi

#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
DEAD_PORT=$(kari_port 990 10053)
set -e

# ==============================================================================
# KariDNS dag(1) BADCOOKIE Transport, +keepopen, +expire, +allcompare Tests
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ ! -x "$ROOT_DIR/dag" ] || [ ! -x "$ROOT_DIR/karidns" ]; then
    echo "=== Building dag and karidns with make ==="
    [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" dag karidns
fi

DAG="${1:-${DAG:-$ROOT_DIR/dag}}"
KARIDNS="${KARIDNS:-$ROOT_DIR/karidns}"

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
    if [ ! -x "$DAG" ]; then
        DAG="./dag"
    fi
    if [ ! -x "$DAG" ]; then
        echo "Error: dag executable not found at $DAG"
        exit 1
    fi
fi

if [ ! -x "$KARIDNS" ]; then
    KARIDNS="./karidns"
fi
if [ ! -x "$KARIDNS" ]; then
    echo "Error: karidns binary not found at $KARIDNS"
    exit 1
fi

FAILED=0

run_check() {
    NAME="$1"
    CMD="$2"
    EXPECT="$3"
    echo -n "Test: $NAME ... "
    OUT=$(eval "$CMD" 2>&1 || true)
    if echo "$OUT" | grep -E -q "$EXPECT"; then
        echo "OK"
    else
        echo "FAILED"
        echo "  Command: $CMD"
        echo "  Expected: $EXPECT"
        echo "  Output:"
        echo "$OUT" | sed 's/^/    /'
        FAILED=$((FAILED + 1))
    fi
}

run_skip() {
    NAME="$1"
    REASON="${2:-dag-only feature}"
    echo "Test: $NAME ... SKIP ($REASON)"
}

CONF_FILE="/tmp/karidns_badcookie_test_$$.conf"
LOG_FILE="/tmp/karidns_badcookie_test_$$.log"
PORT=$(kari_port 0 $((15000 + $$ % 10000)))
SERVER_PID=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        pkill -P "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$CONF_FILE" "$LOG_FILE" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "=== 1. Testing +keepopen Option Acceptance & Help Message ==="
if [ "$DAG" = "dig" ]; then
    run_skip "--help contains +keepopen RFC 7766 note"
    run_skip "+keepopen flag accepted"
else
    run_check "--help contains +keepopen RFC 7766 note" "$DAG --help" "Keep TCP socket open between consecutive queries \(RFC 7766\)"
    run_check "+keepopen flag accepted" "$DAG @127.0.0.1 -p ${DEAD_PORT} example.com A +tcp +keepopen +timeout=1" "(opcode: QUERY|timed out|no usable response|status:|no servers could be reached)"
fi

echo "=== 2. Testing +expire EDNS Option (RFC 7314) Generation ==="
# +expire should include EDNS Option Code 9 (0x0009) with length 0 (0x0000)
run_check "+expire emits EDNS option 9 in query" "$DAG @127.0.0.1 -p ${DEAD_PORT} example.com A +expire +qr +timeout=1" "(00 09 00 00|EXPIRE)"

echo "=== 3. Testing Real Queries against KariDNS ==="

cat <<EOF > "$CONF_FILE"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};

zone "example.com" {
    type master;
    file "$ROOT_DIR/tests/zones/example.com.zone";
};
EOF

"$KARIDNS" -f "$CONF_FILE" > "$LOG_FILE" 2>&1 &
SERVER_PID=$!
kari_wait_tcp_port "$PORT" || true

# 3.1 +allcompare header test (multi-server comparison summary)
if [ "$DAG" = "dig" ]; then
    run_skip "+allcompare displays SEM_HASH(+TTL) header"
    run_skip "+allcompare with +cookie"
    run_skip "+allcompare with +tcp +timeout=2"
    run_skip "+allcompare with +time=2"
    run_skip "default comparison displays SEM_HASH header"
else
    run_check "+allcompare displays SEM_HASH(+TTL) header" "$DAG @127.0.0.1,127.0.0.1 -p $PORT example.com A +allcompare +timeout=2" "SEM_HASH\(\+TTL\)"
    run_check "+allcompare with +cookie" "$DAG @127.0.0.1,127.0.0.1 -p $PORT example.com A +cookie +allcompare +timeout=2" "SEM_HASH\(\+TTL\)"
    run_check "+allcompare with +tcp +timeout=2" "$DAG @127.0.0.1,127.0.0.1 -p $PORT example.com A +tcp +timeout=2 +allcompare" "SEM_HASH\(\+TTL\)"
    run_check "+allcompare with +time=2" "$DAG @127.0.0.1,127.0.0.1 -p $PORT example.com A +time=2 +allcompare" "SEM_HASH\(\+TTL\)"
    run_check "default comparison displays SEM_HASH header" "$DAG @127.0.0.1,127.0.0.1 -p $PORT example.com A +timeout=2" "SEM_HASH\s*\|"
fi

# 3.2 BADCOOKIE transport retention on retry
run_check "+tcp +cookie retry on KariDNS maintains TCP" "$DAG @127.0.0.1 -p $PORT example.com A +tcp +cookie=0102030405060708 +timeout=2" "\(TCP\)"

# 3.3 +keepopen consecutive queries
if [ "$DAG" = "dig" ]; then
    run_skip "+tcp +keepopen consecutive queries on KariDNS"
else
    run_check "+tcp +keepopen consecutive queries on KariDNS" "$DAG @127.0.0.1 -p $PORT example.com A +tcp +keepopen example.com TXT @127.0.0.1 -p $PORT +tcp +keepopen +timeout=2" "\(TCP\)"
fi

cleanup

# 4. +showbadcookie on a zone transfer: the discarded BADCOOKIE answer must not be printed as a transfer
# ("; Transfer failed." and a failed transfer state truncated the retried AXFR).
# Scripted TCP server: connection 1 answers BADCOOKIE with a server cookie, connection 2 a 3-message AXFR.
if [ "$DAG" = "dig" ]; then
    run_skip "+showbadcookie on AXFR retries and prints the whole transfer"
else
    MOCK_DIR="/tmp/dag_badcookie_axfr_$$"
    mkdir -p "$MOCK_DIR"
    PORT_BC=$((PORT + 1))
    cat << 'PL_EOF' > "$MOCK_DIR/mock_badcookie_axfr.pl"
use strict;
use warnings;
use Socket;

my $port = $ARGV[0] or die "Usage: $0 <port>\n";
socket(my $srv, PF_INET, SOCK_STREAM, getprotobyname('tcp')) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1);
bind($srv, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";
listen($srv, SOMAXCONN) or die "listen: $!";

my $soa_rd = "\x03ns1\x07example\x03com\x00\x0ahostmaster\x07example\x03com\x00" . pack("NNNNN", 5, 7200, 3600, 1209600, 300);
sub soa { return "\x07example\x03com\x00" . pack("nnNn", 6, 1, 300, length($soa_rd)) . $soa_rd; }
sub arec { my ($l, $x) = @_; return chr(length($l)) . $l . "\x07example\x03com\x00" . pack("nnNn", 1, 1, 300, 4) . pack("C4", 192, 0, 2, $x); }
sub msg { my ($qid, $q, @rr) = @_; my $m = $qid . pack("nnnnn", 0x8400, defined $q ? 1 : 0, scalar(@rr), 0, 0) . (defined $q ? $q : "") . join("", @rr); return pack("n", length($m)) . $m; }

my $n = 0;
while (my $client = accept(my $conn, $srv)) {
    $n++;
    my $lb;
    if (read($conn, $lb, 2) == 2) {
        my $ql = unpack("n", $lb);
        my $query;
        if (read($conn, $query, $ql) == $ql) {
            my $qid = substr($query, 0, 2);
            # question = name + type + class: walk the labels
            my $off = 12;
            while (ord(substr($query, $off, 1)) != 0) { $off += ord(substr($query, $off, 1)) + 1; }
            my $q = substr($query, 12, $off + 1 + 4 - 12);
            if ($n % 2 == 1) {   # the first connection of every dag run
                # BADCOOKIE (RCODE 23 = extended 1, low 7) with a server cookie
                my ($cc) = ($query =~ /\x00\x0a\x00\x08(.{8})/s);
                $cc = "\x01\x02\x03\x04\x05\x06\x07\x08" unless defined $cc;
                my $opt = "\x00" . pack("nnNn", 41, 4096, 0x01000000, 4 + 16) . pack("nn", 10, 16) . $cc . "\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8";
                my $m = $qid . pack("nnnnn", 0x8400 | 7, 1, 0, 0, 1) . $q . $opt;
                syswrite($conn, pack("n", length($m)) . $m);
            } else {
                for my $m (msg($qid, $q, soa(), arec("one", 1)), msg($qid, undef, arec("two", 2)), msg($qid, undef, arec("three", 3), soa())) {
                    syswrite($conn, $m);
                    select(undef, undef, undef, 0.1);
                }
            }
        }
    }
    close($conn);
}
PL_EOF
    perl "$MOCK_DIR/mock_badcookie_axfr.pl" "$PORT_BC" &
    MOCK_BC_PID=$!
    kari_wait_tcp_port "$PORT_BC" || true
    run_check "+showbadcookie on AXFR retries and prints the whole transfer" \
        "$DAG @127.0.0.1 -p $PORT_BC example.com AXFR +cookie=0102030405060708 +showbadcookie +nohexdump +timeout=3" \
        "three\.example\.com"
    echo -n "Test: +showbadcookie on AXFR does not print Transfer failed ... "
    OUT=$("$DAG" @127.0.0.1 -p "$PORT_BC" example.com AXFR +cookie=0102030405060708 +showbadcookie +nohexdump +timeout=3 2>&1 || true)
    if echo "$OUT" | grep -q "Transfer failed"; then
        echo "FAILED"
        echo "$OUT" | sed 's/^/    /'
        FAILED=$((FAILED + 1))
    else
        echo "OK"
    fi
    kill -9 "$MOCK_BC_PID" 2>/dev/null || true
    rm -rf "$MOCK_DIR"
fi

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL BADCOOKIE / EXPIRE / KEEPOPEN TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED TESTS FAILED!"
    exit 1
fi

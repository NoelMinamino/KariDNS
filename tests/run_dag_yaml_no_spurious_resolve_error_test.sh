#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# KariDNS dag(1) YAML Clean Stream (No Spurious Resolution Errors) Test Suite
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
PORT=$(kari_port 0 $((27000 + $$ % 4000)))
TMP_DIR="/tmp/karidns_yaml_clean_stream_test_$$"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$SRV_PID" ] && kill -9 "$SRV_PID" 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# Start Mock DNS UDP server on IPv4 127.0.0.1
cat <<'PL_EOF' > "$TMP_DIR/mock_udp.pl"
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
    my $resp = $qid . pack("nnnnn", 0x8180, 1, 0, 0, 0);
    $resp .= "\x07example\x03com\x00" . pack("nn", 1, 1);
    send($srv, $resp, 0, $client_addr);
}
PL_EOF

perl "$TMP_DIR/mock_udp.pl" "$PORT" &
SRV_PID=$!
kari_wait_port "$PORT" || true

echo "=== 1. Testing YAML Output Stream is Free of Resolution Errors ==="
echo -n "Test: No 'Cannot resolve server' errors in output during YAML mode ... "
OUT_COMBINED=$($DAG @127.0.0.1 -p $PORT example.com A +yaml 2>&1 || true)
if echo "$OUT_COMBINED" | grep -q "Cannot resolve server"; then
    echo "FAILED (spurious error message found)"
    echo "  Output:"
    echo "$OUT_COMBINED"
    FAILED=$((FAILED + 1))
elif echo "$OUT_COMBINED" | grep -q -- "- type: MESSAGE"; then
    echo "OK"
else
    echo "FAILED (no message output)"
    echo "  Output:"
    echo "$OUT_COMBINED"
    FAILED=$((FAILED + 1))
fi

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL YAML CLEAN STREAM TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED YAML CLEAN STREAM TESTS FAILED!"
    exit 1
fi

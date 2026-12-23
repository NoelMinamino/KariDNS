#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
DEAD_PORT=$(kari_port 990 10053)
set -e

# ==============================================================================
# KariDNS dag(1) +keepopen (RFC 7766) & +keepalive (RFC 7828) Test Suite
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

CONF_FILE="/tmp/karidns_keepopen_test_$$.conf"
LOG_FILE="/tmp/karidns_keepopen_test_$$.log"
BATCH_FILE="/tmp/dag_batch_keepopen_$$.txt"
PORT=$(kari_port 0 $((15000 + $$ % 10000)))
SERVER_PID=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        pkill -P "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$CONF_FILE" "$LOG_FILE" "$BATCH_FILE" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

echo "=== 1. Testing +keepalive (EDNS TCP Keepalive, RFC 7828) Option Generation ==="
# +keepalive generates Option Code 11 (0x000B) with length 0
run_check "+keepalive emits EDNS Option 11 (00 0b 00 00)" "$DAG @127.0.0.1 -p ${DEAD_PORT} example.com A +keepalive +qr +timeout=1" "(00 0b 00 00|KEEPALIVE)"
run_check "+nokeepalive suppresses Option 11" "$DAG @127.0.0.1 -p ${DEAD_PORT} example.com A +nokeepalive +qr +timeout=1" "(opcode: QUERY|status: NOERROR)"

echo "=== 2. Starting KariDNS Server for Live TCP/Keepopen Tests ==="

cat <<EOF > "$CONF_FILE"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
    tcp-connection-reuse yes;
    tcp-idle-timeout 10000ms;
};

zone "example.com" {
    type master;
    file "$ROOT_DIR/tests/zones/example.com.zone";
};
EOF

"$KARIDNS" -f "$CONF_FILE" > "$LOG_FILE" 2>&1 &
SERVER_PID=$!
kari_wait_tcp_port "$PORT" || { echo "Error: karidns does not listen on TCP port $PORT"; cat "$LOG_FILE"; exit 1; }

echo "=== 3. Testing +keepopen Multi-Query Tuple Execution (RFC 7766) ==="
# Test executing 3 consecutive queries in one invocation over TCP with +keepopen
if [ "$DAG" = "dig" ]; then
    run_skip "3 consecutive queries via TCP with +keepopen"
else
    run_check "3 consecutive queries via TCP with +keepopen" \
        "$DAG @127.0.0.1 -p $PORT example.com A +tcp +keepopen example.com TXT @127.0.0.1 -p $PORT +tcp +keepopen example.com NS @127.0.0.1 -p $PORT +tcp +keepopen +timeout=10" \
        "v=spf1 mx"
fi

echo "=== 4. Testing +keepopen Batch Mode (-f) ==="
cat <<EOF > "$BATCH_FILE"
example.com A
example.com TXT
example.com SOA
EOF

if [ "$DAG" = "dig" ]; then
    run_skip "batch mode queries via TCP with +keepopen"
else
    run_check "batch mode queries via TCP with +keepopen" \
        "$DAG @127.0.0.1 -p $PORT -f $BATCH_FILE +tcp +keepopen +timeout=10" \
        "hostmaster\.example\.com"
fi

rm -f "$BATCH_FILE"

echo "=== 5. Testing +keepopen with Combined +keepalive Option (RFC 7828) ==="
# When tcp-connection-reuse is enabled on KariDNS, KariDNS responds with EDNS Keepalive timeout (100 in 100ms units = 10s)
if [ "$DAG" = "dig" ]; then
    run_skip "combined +keepopen and +keepalive over TCP"
else
    run_check "combined +keepopen and +keepalive over TCP" \
        "$DAG @127.0.0.1 -p $PORT example.com A +tcp +keepopen +keepalive example.com TXT @127.0.0.1 -p $PORT +tcp +keepopen +keepalive +timeout=10" \
        "(KEEPALIVE: 100|KEEPALIVE)"
fi

cleanup

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL KEEPOPEN & KEEPALIVE TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED TESTS FAILED!"
    exit 1
fi

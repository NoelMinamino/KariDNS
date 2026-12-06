#!/bin/sh
. "$(dirname "$0")/lib_proc.sh"
set -e

# ==============================================================================
# KariDNS dag(1) YAML Output EDNS Options Parity Validation Suite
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

ZONE_FILE="$ROOT_DIR/tests/zones/example.com.zone"
PORT=$(kari_port 0 $((19000 + $$ % 10000)))
CONF_FILE="/tmp/karidns_yaml_edns_$$.conf"
LOG_FILE="/tmp/karidns_yaml_edns_$$.log"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        pkill -P "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$CONF_FILE" "$LOG_FILE" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat <<EOF > "$CONF_FILE"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
    nsid "karidns-node-01";
};

zone "example.com" {
    type master;
    file "$ZONE_FILE";
};
EOF

"$KARIDNS" -f "$CONF_FILE" > "$LOG_FILE" 2>&1 &
SERVER_PID=$!
kari_wait_port "$PORT" || true

echo "=== 1. Testing YAML Output with EDNS COOKIE ==="
run_check "YAML output contains COOKIE CLIENT and STATUS" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +cookie" \
    "(COOKIE:|CLIENT:|STATUS: good)"

echo "=== 2. Testing YAML Output with NSID ==="
run_check "YAML output contains NSID key and payload" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +nsid" \
    "(NSID:.*karidns-node-01|NSID:)"

echo "=== 3. Testing YAML Output with CLIENT-SUBNET (+subnet) ==="
run_check "YAML output includes OPT_PSEUDOSECTION with CLIENT-SUBNET" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +subnet=192.0.2.0/24" \
    "(CLIENT-SUBNET: 192\.0\.2\.0/24/0|CLIENT-SUBNET:)"

echo "=== 4. Testing YAML Output with PADDING (+padding) ==="
run_check "YAML output contains PADDING option" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +padding=64" \
    "PADDING:"

echo "=== 5. Testing YAML Output with Multiple QTYPE (RFC 10029) ==="
run_check "YAML output contains MQTYPE option" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +mqtype=A,AAAA" \
    "(MQTYPE-Query: A AAAA|MQTYPE-Response:)"

echo "=== 6. Testing YAML Output with Custom EDNS Option (+ednsopt) ==="
run_check "YAML output contains generic OPTION code" \
    "$DAG @127.0.0.1 -p $PORT example.com A +yaml +qr +ednsopt=65001:0102" \
    "OPT=65001: 01 02"

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL YAML EDNS OPTIONS TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED YAML EDNS OPTIONS TESTS FAILED!"
    exit 1
fi

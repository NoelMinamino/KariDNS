#!/bin/sh
# ==============================================================================
# run_dnstap_capture_test.sh
#
# Integration test for KariDNS dnstap logging via Frame Streams (fstrm).
# Starts mock_dnstap_receiver.pl, launches karidns with dnstap enabled,
# sends queries with dag, and verifies captured dnstap Protobuf frames.
# ==============================================================================

. "$(dirname "$0")/lib_proc.sh"
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

PORT=${KARIDNS_TEST_PORT:-$(kari_port 0 $((26000 + $$ % 4000)))}
TMP_DIR="/tmp/karidns_dnstap_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"

SOCK_PATH="$TMP_DIR/dnstap.sock"
LOG_PATH="$TMP_DIR/dnstap_capture.log"
CONF_PATH="$TMP_DIR/karidns.conf"
ZONE_PATH="$TMP_DIR/example.com.zone"
SERVER_LOG="$TMP_DIR/karidns_server.log"
PID_RECEIVER=""
PID_SERVER=""

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    [ -n "$PID_SERVER" ] && kill -TERM "$PID_SERVER" 2>/dev/null || true
    [ -n "$PID_RECEIVER" ] && kill -TERM "$PID_RECEIVER" 2>/dev/null || true
    pkill -f "$CONF_PATH" 2>/dev/null || true
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

USER_OPT=""
if [ "$(id -u)" = "0" ]; then
    USER_OPT="user \"nobody\"; group \"nobody\";"
fi

echo "=== Running KariDNS dnstap Capture Test ==="

KARIDNS="$ROOT_DIR/karidns"
DAG="$ROOT_DIR/dag"

# Build binaries
[ -x "$KARIDNS" ] || {
    echo "[+] Building karidns..."
    kari_make -C "$ROOT_DIR" karidns
}
[ -x "$DAG" ] || {
    echo "[+] Building dag..."
    kari_make -C "$ROOT_DIR" dag
}

# 1. Create Zone File
cat << 'EOF' > "$ZONE_PATH"
$TTL 300
$ORIGIN example.com.
@   IN  SOA ns1.example.com. hostmaster.example.com. ( 2026091101 3600 900 1209600 300 )
@   IN  NS  ns1.example.com.
ns1 IN  A   127.0.0.1
www IN  A   192.0.2.1
EOF

# Add large TXT records to make AXFR payload exceed 4096 bytes (testing >4096B aux ring support)
TXT_CHUNK="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do
    echo "txt$i IN TXT \"$TXT_CHUNK\"" >> "$ZONE_PATH"
done
chmod 644 "$ZONE_PATH"

# 2. Create Conf File
cat << EOF > "$CONF_PATH"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    $USER_OPT
};

dnstap {
    socket "$SOCK_PATH";
    identity "karidns-test";
    version "0.5.0";
    log-queries yes;
    log-responses yes;
    queue-size 1024;
};

zone "example.com" {
    type primary;
    file "$ZONE_PATH";
    allow-transfer { 127.0.0.1; };
};
EOF
chmod 644 "$CONF_PATH"
chmod 755 "$TMP_DIR"

# 3. Start mock_dnstap_receiver
echo "[+] Starting mock dnstap receiver on $SOCK_PATH..."
perl "$SCRIPT_DIR/mock_dnstap_receiver.pl" --socket "$SOCK_PATH" --output "$LOG_PATH" --max-frames 6 --timeout 10 &
PID_RECEIVER=$!

# Wait for socket to appear
for i in 1 2 3 4 5; do
    if [ -S "$SOCK_PATH" ]; then
        break
    fi
    sleep 0.2
done

if [ ! -S "$SOCK_PATH" ]; then
    echo "FAIL: mock dnstap receiver socket not created."
    exit 1
fi
chmod 777 "$SOCK_PATH" 2>/dev/null || true

# 4. Start karidns
echo "[+] Starting karidns on port $PORT..."
"$KARIDNS" -f -c "$CONF_PATH" > "$SERVER_LOG" 2>&1 &
PID_SERVER=$!
kari_wait_port "$PORT" 15 || true

if ! kill -0 "$PID_SERVER" 2>/dev/null; then
    echo "FAIL: karidns failed to start or crashed immediately. Server log:"
    cat "$SERVER_LOG"
    exit 1
fi

# 5. Send queries via dag
echo "[+] Sending UDP query via dag..."
"$DAG" @127.0.0.1 -p $PORT www.example.com A || true

echo "[+] Sending TCP query via dag..."
"$DAG" @127.0.0.1 -p $PORT +tcp www.example.com A || true

echo "[+] Sending TCP AXFR query via dag..."
"$DAG" @127.0.0.1 -p $PORT +tcp example.com AXFR || true

# 6. Wait for receiver to finish capturing 6 frames (3 queries + 3 responses)
wait $PID_RECEIVER 2>/dev/null || true
PID_RECEIVER=""

# 7. Verify dnstap capture output
echo "[+] Verifying captured dnstap frames..."
if [ ! -s "$LOG_PATH" ]; then
    echo "FAIL: dnstap log file $LOG_PATH is empty or missing."
    if [ -f "$SERVER_LOG" ]; then
        echo "=== karidns server log ==="
        cat "$SERVER_LOG"
    fi
    exit 1
fi

cat "$LOG_PATH"

if grep -q "type=AUTH_QUERY" "$LOG_PATH" && grep -q "type=AUTH_RESPONSE" "$LOG_PATH"; then
    echo "  PASS: Captured both AUTH_QUERY and AUTH_RESPONSE."
else
    echo "FAIL: Missing AUTH_QUERY or AUTH_RESPONSE in dnstap log."
    exit 1
fi

NUM_FRAMES=$(grep -c "^\[DNSTAP\] Frame" "$LOG_PATH" || true)
if [ "$NUM_FRAMES" -ge 6 ]; then
    echo "  PASS: Captured $NUM_FRAMES frames (UDP, TCP, and AXFR responses)."
else
    echo "FAIL: Expected at least 6 frames, got $NUM_FRAMES."
    exit 1
fi

if grep -q "identity=karidns-test" "$LOG_PATH"; then
    echo "  PASS: dnstap identity matched 'karidns-test'."
else
    echo "FAIL: dnstap identity mismatch."
    exit 1
fi

if grep -q "version=0.5.0" "$LOG_PATH"; then
    echo "  PASS: dnstap version matched '0.5.0'."
else
    echo "FAIL: dnstap version mismatch."
    exit 1
fi

# Verify large AXFR response was captured without truncation (> 4096 bytes)
LARGE_WIRE_LEN=$(grep "type=AUTH_RESPONSE" "$LOG_PATH" | tail -n 1 | sed -n 's/.*wire_len=\([0-9]*\).*/\1/p')
if [ -n "$LARGE_WIRE_LEN" ] && [ "$LARGE_WIRE_LEN" -gt 4096 ]; then
    echo "  PASS: Captured large AXFR response wire_len=$LARGE_WIRE_LEN (> 4096B) without truncation."
else
    echo "FAIL: Expected large AXFR response wire_len > 4096, got '$LARGE_WIRE_LEN'."
    exit 1
fi

# 8. Test require-connect yes enforcement
echo "[+] Testing require-connect yes enforcement..."
if [ -n "$PID_SERVER" ]; then
    kill -TERM "$PID_SERVER" 2>/dev/null || true
    wait "$PID_SERVER" 2>/dev/null || true
    PID_SERVER=""
fi
PORT_REQ=$((PORT + 10))
CONF_REQUIRE_CONNECT="$TMP_DIR/karidns_require_connect.conf"
cat << EOF > "$CONF_REQUIRE_CONNECT"
options {
    port $PORT_REQ;
    bind-address { 127.0.0.1; };
    $USER_OPT
};

dnstap {
    socket "$TMP_DIR/non_existent_dnstap.sock";
    require-connect yes;
    log-queries yes;
};

zone "example.com" {
    type primary;
    file "$ZONE_PATH";
};
EOF

set +e
"$KARIDNS" -f -c "$CONF_REQUIRE_CONNECT" > "$TMP_DIR/require_connect.log" 2>&1
RC_EXIT=$?
set -e

if [ $RC_EXIT -ne 0 ]; then
    echo "  PASS: karidns aborted on start with non-zero exit code ($RC_EXIT) when dnstap socket was missing and require-connect was enabled."
else
    echo "FAIL: karidns unexpectedly succeeded or did not abort when require-connect was enabled. Server log:"
    cat "$TMP_DIR/require_connect.log" 2>/dev/null || true
    exit 1
fi

# 9. Message type selection: only log-queries given -> AUTH_QUERY frames only
echo "[+] Testing log-queries only (no AUTH_RESPONSE)..."
PORT_Q=$((PORT + 20))
SOCK_Q="$TMP_DIR/dnstap_q.sock"
LOG_Q="$TMP_DIR/dnstap_q.log"
CONF_Q="$TMP_DIR/karidns_queries_only.conf"
cat << EOF > "$CONF_Q"
options {
    port $PORT_Q;
    bind-address { 127.0.0.1; };
    $USER_OPT
};

dnstap {
    socket "$SOCK_Q";
    log-queries yes;
};

zone "example.com" {
    type primary;
    file "$ZONE_PATH";
};
EOF
chmod 644 "$CONF_Q"
perl "$SCRIPT_DIR/mock_dnstap_receiver.pl" --socket "$SOCK_Q" --output "$LOG_Q" --max-frames 4 --timeout 4 &
PID_RECEIVER=$!
for i in 1 2 3 4 5; do
    [ -S "$SOCK_Q" ] && break
    sleep 0.2
done
chmod 777 "$SOCK_Q" 2>/dev/null || true
"$KARIDNS" -f -c "$CONF_Q" > "$TMP_DIR/queries_only.log" 2>&1 &
PID_SERVER=$!
kari_wait_port "$PORT_Q" 15 || true
"$DAG" @127.0.0.1 -p $PORT_Q www.example.com A > /dev/null 2>&1 || true
"$DAG" @127.0.0.1 -p $PORT_Q +tcp www.example.com A > /dev/null 2>&1 || true
# the receiver stops after 4 frames or after its 4-second timeout (only 2 frames are expected)
wait $PID_RECEIVER 2>/dev/null || true
PID_RECEIVER=""
NUM_Q=$(grep -c "type=AUTH_QUERY" "$LOG_Q" 2>/dev/null || true)
if [ "${NUM_Q:-0}" -ge 2 ] && ! grep -q "type=AUTH_RESPONSE" "$LOG_Q"; then
    echo "  PASS: log-queries only: $NUM_Q AUTH_QUERY frames, no AUTH_RESPONSE."
else
    echo "FAIL: log-queries only: expected AUTH_QUERY frames and no AUTH_RESPONSE."
    cat "$LOG_Q" 2>/dev/null || true
    exit 1
fi
kill -TERM "$PID_SERVER" 2>/dev/null || true
wait "$PID_SERVER" 2>/dev/null || true
PID_SERVER=""

echo "=== KariDNS dnstap Capture Test Passed Successfully ==="

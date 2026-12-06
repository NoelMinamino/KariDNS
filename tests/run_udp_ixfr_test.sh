#!/bin/sh
set -e

# ==============================================================================
# KariDNS UDP IXFR Test Suite (RFC 1995 §4.2)
# ==============================================================================

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
ROOT_DIR="$(cd "$DIR/.." && pwd)"
BIN="$ROOT_DIR/karidns-asan"
DAG="$ROOT_DIR/dag-asan"

if [ ! -x "$DAG" ]; then
    kari_make -C "$ROOT_DIR" dag-asan
fi
if [ ! -x "$BIN" ]; then
    kari_make -C "$ROOT_DIR" asan
fi

ZONE_FILE="$DIR/zones/example.com.zone"

PORT=$(kari_port 0 10053)
TMP_DIR="/tmp/udp_ixfr_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"
# own port and control socket: the shared tests/karidns-test.conf binds 10053 and the default control socket
CONF_FILE="$TMP_DIR/karidns.conf"
kari_test_conf "$DIR/karidns-test.conf" "$CONF_FILE" "$PORT" "$TMP_DIR/ctl.sock"

echo "[*] Starting KariDNS for UDP IXFR tests..."
$BIN -f "$CONF_FILE" > "$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!
kari_wait_answer "$DAG" "$PORT" example.com. || true   # the tests below report a server that did not start

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Stopping KariDNS (PID $SERVER_PID)..."
    kari_kill_tree "${SERVER_PID:-}"
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

check_asan_log() {
    if grep -qE "(AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:)" "$TMP_DIR/server.log"; then
        echo "[FAIL] Sanitizer error detected in server.log:"
        cat "$TMP_DIR/server.log"
        exit 1
    fi
}

# Determine current SOA serial from zone file
CURRENT_SERIAL=$(grep " ; serial" "$ZONE_FILE" | awk '{print $1}')
if [ -z "$CURRENT_SERIAL" ]; then
    echo "[FAIL] Could not determine CURRENT_SERIAL from $ZONE_FILE"
    exit 1
fi
OLD_SERIAL=$((CURRENT_SERIAL - 10))

echo "[*] Zone SOA Serial: $CURRENT_SERIAL, Old Serial: $OLD_SERIAL"

FAILED=0
# The zone has tsig-key "transfer-key" and an allow-transfer list with addresses: an IXFR over UDP is a zone transfer question too (RFC 1995 4.2; allow-transfer is checked
# first, as for TCP), so a client of the list still has to sign it with the key.
TKEY="-y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"

# Test 1: UDP IXFR with Current Serial (Up-to-Date) -> Expect NOERROR, TC=0, 1 SOA in Answer section over UDP
echo -n "[Test 1] UDP IXFR with matching current serial (IXFR=$CURRENT_SERIAL) ... "
OUT_MATCH=$($DAG example.com "IXFR=$CURRENT_SERIAL" @127.0.0.1 -p $PORT +udp +notcp $TKEY 2>&1 || true)
check_asan_log

if echo "$OUT_MATCH" | grep -q "SOA.*$CURRENT_SERIAL" && echo "$OUT_MATCH" | grep -q "SERVER:.*(UDP)" && ! echo "$OUT_MATCH" | grep -q "Truncated"; then
    SOA_COUNT=$(echo "$OUT_MATCH" | grep -c "SOA" || true)
    if [ "$SOA_COUNT" -eq 1 ]; then
        echo "OK (NOERROR, TC=0, 1 SOA returned via UDP)"
    else
        echo "FAIL (Expected 1 SOA, got $SOA_COUNT)"
        echo "$OUT_MATCH"
        FAILED=$((FAILED + 1))
    fi
else
    echo "FAIL (Unexpected response or TC set)"
    echo "$OUT_MATCH"
    FAILED=$((FAILED + 1))
fi

# Test 2: UDP IXFR with Outdated Serial (+ignore) -> Expect TC=1 (Truncated) to prompt TCP retry, 1 SOA in Answer section
echo -n "[Test 2] UDP IXFR with outdated serial (IXFR=$OLD_SERIAL, +udp +notcp +ignore) ... "
OUT_OLD=$($DAG example.com "IXFR=$OLD_SERIAL" @127.0.0.1 -p $PORT +udp +notcp +ignore $TKEY 2>&1 || true)
check_asan_log

if echo "$OUT_OLD" | grep -q "Truncated" && echo "$OUT_OLD" | grep -q "SOA.*$CURRENT_SERIAL" && echo "$OUT_OLD" | grep -q "SERVER:.*(UDP)"; then
    echo "OK (NOERROR, TC=1 Truncated set)"
else
    echo "FAIL (Expected TC=1 / Truncated response)"
    echo "$OUT_OLD"
    FAILED=$((FAILED + 1))
fi

# Test 3: UDP IXFR with Outdated Serial and automatic TCP retry -> Full transfer succeeds over TCP fallback
echo -n "[Test 3] UDP IXFR with outdated serial with TCP fallback (default dag behavior) ... "
OUT_FALLBACK=$($DAG example.com "IXFR=$OLD_SERIAL" @127.0.0.1 -p $PORT +udp +notcp -y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl 2>&1 || true)
check_asan_log

if echo "$OUT_FALLBACK" | grep -q "SOA.*$CURRENT_SERIAL"; then
    echo "OK (TCP fallback retrieved zone data)"
else
    echo "FAIL (TCP fallback did not retrieve zone SOA)"
    echo "$OUT_FALLBACK"
    FAILED=$((FAILED + 1))
fi

# Test 4: UDP IXFR without the key -> REFUSED (allow-transfer applies to UDP IXFR), no records.  The rcode of the answer is what is checked (tests/db/udp_ixfr_probe.pl:
# an IXFR question with the client's SOA over UDP, RFC 1995 4.2); the text dag prints for a transfer that failed says nothing about the rcode.
echo -n "[Test 4] UDP IXFR without the zone's TSIG key (IXFR=$CURRENT_SERIAL, +udp +notcp) ... "
OUT_REFUSED=$(perl "$DIR/db/udp_ixfr_probe.pl" 127.0.0.1 "$PORT" example.com "$CURRENT_SERIAL" 2>&1 || true)
check_asan_log
if echo "$OUT_REFUSED" | grep -q "^rcode=5 .* an=0 ns=0 "; then
    echo "OK (the transfer is refused, no SOA)"
else
    echo "FAIL (Expected a refused transfer)"
    echo "$OUT_REFUSED"
    FAILED=$((FAILED + 1))
fi

echo "========================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "🎉 ALL UDP IXFR (RFC 1995 §4.2) TESTS PASSED!"
    exit 0
else
    echo "❌ $FAILED UDP IXFR TESTS FAILED!"
    exit 1
fi

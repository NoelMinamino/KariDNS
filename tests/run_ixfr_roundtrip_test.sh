#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
ROOT="$(cd "$DIR/.." && pwd)"
cd "$ROOT" || exit 1
BIN="$DIR/../karidns-asan"
KARICTL="$DIR/../karictl-asan"
DAG="$DIR/../dag-asan"

if [ ! -x "$DAG" ]; then
    kari_make dag-asan
fi
if [ ! -x "$BIN" ]; then
    kari_make asan
fi
if [ ! -x "$KARICTL" ]; then
    kari_make karictl-asan
fi

# The test edits the zone (the serial, one record) and writes the server's log: a private directory under TMPDIR holds a copy of tests/zones and of the configuration, so that the tracked
# zone file in the tree is never touched (run as root, the old copy-back with mv left it root-owned).
T=$(mktemp -d "${TMPDIR:-/tmp}/kari_ixfr_rt.XXXXXX") || exit 1
PORT=$(kari_port 0 10053)
kari_private_zones "$ROOT" "$T" "$PORT" || { echo "[FAIL] cannot copy the zone files"; exit 1; }
CONF_FILE="$T/karidns.conf"
SRV_LOG="$T/server_ixfr.log"
CTL_CONF="$DIR/karictl-test.conf"
chmod 0600 "$CTL_CONF" 2>/dev/null || true
ZONE_FILE="$T/zones/example.com.zone"
TEST_ZONE="$ZONE_FILE"

echo "[*] Starting KariDNS..."
$BIN -f "$CONF_FILE" > "$SRV_LOG" 2>&1 &
SERVER_PID=$!
kari_wait_answer "$DAG" "$PORT" example.com 20 || true

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Stopping KariDNS (PID $SERVER_PID)..."
    kari_kill_tree "${SERVER_PID:-}"
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

check_asan_log() {
    if grep -qE "(AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:)" "$SRV_LOG"; then
        echo "[FAIL] AddressSanitizer/UndefinedBehaviorSanitizer error detected in the server log:"
        cat "$SRV_LOG"
        exit 1
    fi
}

# Get current serial from the zone
OLD_SERIAL=$(grep " ; serial" "$TEST_ZONE" | awk '{print $1}')
if [ -z "$OLD_SERIAL" ]; then
    echo "[FAIL] Could not determine OLD_SERIAL."
    exit 1
fi
NEW_SERIAL=$((OLD_SERIAL + 1))
VERY_OLD_SERIAL=$((OLD_SERIAL - 100))

echo "[*] Initial OLD_SERIAL = $OLD_SERIAL"

# 1. Add a record and reload
echo "[*] Modifying zone (adding ixfr-test-record) and reloading..."
sed -i '' -E -e "s/^([[:space:]]*)[0-9]{10}([[:space:]]*;.*serial.*)/\1${NEW_SERIAL}\2/" "$TEST_ZONE"
sed -i '' -E -e "/ixfr-test-record/d" "$TEST_ZONE"
echo "ixfr-test-record IN A 203.0.113.99" >> "$TEST_ZONE"
$KARICTL -f "$CTL_CONF" reload >/dev/null 2>&1
sleep 1
check_asan_log

# 2. IXFR with OLD_SERIAL (expect only the difference)
echo "[*] Running IXFR with OLD_SERIAL=$OLD_SERIAL..."
# Using transfer-key if TSIG is required
IXFR_OUT=$($DAG example.com IXFR=$OLD_SERIAL @127.0.0.1 -p "$PORT" -y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl +tcp)
check_asan_log

if ! echo "$IXFR_OUT" | grep -q "ixfr-test-record"; then
    echo "[FAIL] Added record not found in IXFR response!"
    exit 1
fi

if echo "$IXFR_OUT" | grep -q "192.0.2.1"; then
    echo "[FAIL] IXFR response contains unmodified records (expected only diff)!"
    exit 1
fi
echo "[OK] IXFR returned only the expected differences."

# 3. IXFR with VERY_OLD_SERIAL (expect fallback to full AXFR)
echo "[*] Running IXFR with VERY_OLD_SERIAL=$VERY_OLD_SERIAL..."
AXFR_FB_OUT=$($DAG example.com IXFR=$VERY_OLD_SERIAL @127.0.0.1 -p "$PORT" -y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl +tcp)
check_asan_log

if ! echo "$AXFR_FB_OUT" | grep -q "ixfr-test-record"; then
    echo "[FAIL] Added record not found in fallback full AXFR response!"
    exit 1
fi

if ! echo "$AXFR_FB_OUT" | grep -q "192.0.2.1"; then
    echo "[FAIL] Unmodified records missing in fallback full AXFR response!"
    exit 1
fi
echo "[OK] IXFR correctly fell back to full AXFR for old serial."


echo "[OK] IXFR Round-trip test passed!"
exit 0

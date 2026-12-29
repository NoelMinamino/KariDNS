#!/bin/sh
# FreeBSD Native Sanitizer Smoke Test for KariDNS
#
# A lightweight version with a different purpose than `run_stress_test.sh`:
#   - Does not perform long-running concurrent execution tests using dnsperf/dig
#   - Intended to verify within a few minutes whether ASan, UBSan, TSan, and the fuzzer are “working properly”
#   - Intended to be run after every commit or as part of CI
#
# Usage: ./tests/run_sanitizer_smoke_test.sh
# Exit code: 0 = All tests PASS, 1 = At least one test failed

set -u

export ASAN_OPTIONS=abort_on_error=1:halt_on_error=1
export UBSAN_OPTIONS=abort_on_error=1:print_stacktrace=1
export TSAN_OPTIONS=halt_on_error=1

. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.."

CONF_FILE="tests/karidns-test.conf"
# Absolute path on the server command line, so cleanup can find this instance
# without touching other karidns processes on the host.
SERVER_CONF="$(pwd)/$CONF_FILE"
ZONE_FILE="tests/zones/example.com.zone"
ZONE_NAME="example.com"

# $INCLUDE Test fixture (Use if present; if not, skip and issue a warning only)
# valid_parent.zone includes valid_child.inc and valid_sub.inc (with an origin argument) (X-52)
INCLUDE_VALID_ZONE="tests/include_tests/valid_parent.zone"
INCLUDE_CYCLIC_ZONE="tests/include_tests/cyclic_a.zone"
INCLUDE_ERROR_ZONE="tests/include_tests/error_caret.zone"
INCLUDE_MISSING_ZONE="tests/include_tests/missing_file.zone"
INCLUDE_CYCLIC_3_ZONE="tests/include_tests/cyclic_3_a.zone"

# $GENERATE Test fixture
GENERATE_NORMAL="tests/zones/generate_normal.zone"
GENERATE_BAD_RANGE="tests/zones/generate_bad_range.zone"
GENERATE_BAD_WIDTH="tests/zones/generate_bad_width.zone"

# Only an unset FUZZ_RUNS gets the default: an empty one (FUZZ_RUNS= ) or 0 selects the time limit (X-53).
FUZZ_RUNS="${FUZZ_RUNS-1000}"          # Default runs per fuzz target for quick CI smoke test
FUZZ_SMOKE_SECONDS="${FUZZ_SMOKE_SECONDS:-5}" # Time limit per target (used if FUZZ_RUNS is empty)

# Every log and scratch file of this test goes to OUT (a directory under TMPDIR), never into the source tree (a test run as root would leave root-owned files there).
OUT=$(mktemp -d "${TMPDIR:-/tmp}/kari_san_smoke.XXXXXX") || exit 1
# (the server's configuration with a port and a control socket of this run)
PORT=$(kari_port 0 10053)
kari_test_conf "$CONF_FILE" "$OUT/server.conf" "$PORT" "$OUT/ctl.sock"
kari_ctl_conf tests/karictl-test.conf "$OUT/karictl.conf" "$OUT/ctl.sock"
chmod 755 "$OUT"; chmod 644 "$OUT/server.conf"
SERVER_CONF="$OUT/server.conf"
CTL_CONF="$OUT/karictl.conf"
FAILED=0
log_fail() { echo "  -> FAIL: $1"; FAILED=1; }
log_ok()   { echo "  -> OK: $1"; }
# show_log FILE: what a failed step wrote, so that the CI log alone names the cause (OUT is gone with the VM): the first sanitizer report, every line that says FAIL with
# what follows it up to the next check that passed, and the end of the log
show_log() {
    [ -s "$1" ] || { echo "     (the log $1 is empty or missing)"; return 0; }
    echo "     ----- $1 ($(wc -l < "$1" | tr -d ' ') lines)"
    if grep -a -q -E "$SAN_REPORT" "$1"; then
        echo "     ----- the first sanitizer report"
        awk -v re="$SAN_REPORT" '!on && $0 ~ re { on = 1; print; n = 1; next } on && (/^ *SUMMARY: / || /^ *(PASS|FAIL|SKIP): / || n >= 60) { if (/SUMMARY/) print; exit } on { print; n++ }' "$1" | cut -c1-300
    fi
    if grep -a -q FAIL "$1"; then
        echo "     ----- the lines that say FAIL (at most 40 lines after each, 300 in all)"
        awk '/FAIL/ { left = 41 } !/FAIL/ && /^ *(->|\[\+\])? *(PASS|OK|SKIP)|^\[TEST\]/ { left = 0 } left > 0 && n < 300 { print; left--; n++ }' "$1" | cut -c1-300
    fi
    echo "     ----- the last 15 lines"
    tail -n 15 "$1" | cut -c1-300
    echo "     -----"
}
SAN_REPORT='ERROR: [A-Za-z]*Sanitizer|WARNING: [A-Za-z]*Sanitizer|runtime error: |ERROR: libFuzzer'

cleanup() {
    if [ "${FAILED:-0}" = 0 ]; then rm -rf "$OUT"; else echo "(logs kept in $OUT)"; fi
    kari_kill_tree "${KARIDNS_PID:-}"
    kari_kill_conf "$SERVER_CONF"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

echo "=========================================="
echo "Step 0: Build"
echo "=========================================="
[ -x karidns ] && [ -x dag ] && [ -x karictl ] && [ -x karicheck ] || kari_make all >/dev/null || { log_fail "make all"; exit 1; }
[ -x karidns-asan ] || kari_make asan >/dev/null || { log_fail "make asan"; exit 1; }
[ -x karidns-tsan ] || kari_make tsan >/dev/null || { log_fail "make tsan"; exit 1; }
[ -x karicheck-asan ] && [ -x dag-asan ] && [ -x karictl-asan ] || kari_make tools-asan >/dev/null || { log_fail "make tools-asan (karicheck-asan/dag-asan/karictl-asan)"; exit 1; }
log_ok "build"

echo ""
echo "=========================================="
echo "Step 0.5: karictl tsig-keygen"
echo "=========================================="
./karictl tsig-keygen smoke-test-key > $OUT/tsig_keygen.log 2>&1
if ! grep -q 'key "smoke-test-key"' $OUT/tsig_keygen.log || ! grep -q "algorithm hmac-sha256" $OUT/tsig_keygen.log; then
    log_fail "karictl tsig-keygen produced unexpected output (see $OUT/tsig_keygen.log)"
    show_log $OUT/tsig_keygen.log
else
    log_ok "karictl tsig-keygen"
fi

echo ""
echo "=========================================="
echo "Step 0.6: karictl-asan secret overflow protection (400+ chars base64 secret)"
echo "=========================================="
cat << 'EOF' > $OUT/karictl_overflow_test.conf
key "karictl" {
    algorithm hmac-sha256;
    secret "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
};
EOF
chmod 600 $OUT/karictl_overflow_test.conf   # karictl refuses a karictl.conf with the secret that others can read

./karictl-asan -f $OUT/karictl_overflow_test.conf status > $OUT/karictl_overflow.log 2>&1 || true
if grep -a -qE "$SAN_REPORT" $OUT/karictl_overflow.log; then
    log_fail "karictl-asan stack-buffer-overflow on oversized secret (see $OUT/karictl_overflow.log)"
    show_log $OUT/karictl_overflow.log
elif ! grep -q "Secret in config too long" $OUT/karictl_overflow.log; then
    log_fail "karictl-asan did not reject oversized secret properly (see $OUT/karictl_overflow.log)"
    show_log $OUT/karictl_overflow.log
else
    log_ok "karictl-asan oversized secret safely rejected without ASan error"
fi
rm -f $OUT/karictl_overflow_test.conf $OUT/karictl_overflow.log

echo ""
echo "=========================================="
echo "Step 1: Unit-level ASan/UBSan (dns_wire / dns_zone_parser / dns_config_parser)"
echo "=========================================="
if [ -x test_asan_overflow ]; then
    ./test_asan_overflow > $OUT/unit_asan.log 2>&1
else
    kari_make asan_test > $OUT/unit_asan.log 2>&1
fi
if [ $? -ne 0 ] || grep -a -qE "$SAN_REPORT" $OUT/unit_asan.log; then
    log_fail "make asan_test (see $OUT/unit_asan.log)"
    show_log $OUT/unit_asan.log
else
    log_ok "make asan_test"
fi

echo ""
echo "=========================================="
echo "Step 2: karicheck-asan (conf / zone / \$INCLUDE)"
echo "=========================================="
if [ -f "$CONF_FILE" ]; then
    ./karicheck-asan conf "$CONF_FILE" > $OUT/karicheck_conf_asan.log 2>&1
    rc=$?
    if [ "$rc" -ge 128 ] || grep -a -qE "$SAN_REPORT" $OUT/karicheck_conf_asan.log; then
        log_fail "karicheck-asan conf (see $OUT/karicheck_conf_asan.log)"
        show_log $OUT/karicheck_conf_asan.log
    else
        log_ok "karicheck-asan conf"
    fi
else
    echo "  -> SKIP: $CONF_FILE not found"
fi

for pair in "$ZONE_FILE:$ZONE_NAME:normal" \
            "$INCLUDE_VALID_ZONE:$ZONE_NAME:\$INCLUDE valid" \
            "$INCLUDE_CYCLIC_ZONE:$ZONE_NAME:\$INCLUDE circular (expect reject, not crash)" \
            "$INCLUDE_CYCLIC_3_ZONE:$ZONE_NAME:\$INCLUDE circular 3-level (expect reject, not crash)" \
            "$INCLUDE_ERROR_ZONE:$ZONE_NAME:\$INCLUDE child syntax error (expect reject, not crash)" \
            "$INCLUDE_MISSING_ZONE:$ZONE_NAME:\$INCLUDE missing file (expect reject, not crash)" \
            "$GENERATE_NORMAL:$ZONE_NAME:\$GENERATE valid" \
            "$GENERATE_BAD_RANGE:$ZONE_NAME:\$GENERATE stop<start (expect reject)" \
            "$GENERATE_BAD_WIDTH:$ZONE_NAME:\$GENERATE width out of bounds (expect reject)"; do
    zfile=$(echo "$pair" | cut -d: -f1)
    zname=$(echo "$pair" | cut -d: -f2)
    label=$(echo "$pair" | cut -d: -f3)
    if [ -f "$zfile" ]; then
        ./karicheck-asan zone "$zname" "$zfile" > $OUT/karicheck_zone_asan.log 2>&1
        rc=$?
        if [ "$rc" -ge 128 ] || grep -a -qE "$SAN_REPORT" $OUT/karicheck_zone_asan.log; then
            log_fail "karicheck-asan zone [$label] (see $OUT/karicheck_zone_asan.log)"
            show_log $OUT/karicheck_zone_asan.log
        else
            log_ok "karicheck-asan zone [$label] (ASan clean; pass/reject judged separately by karicheck's own exit code)"
        fi
    else
        echo "  -> SKIP: $label ($zfile not found; add a fixture to cover this path)"
    fi
done

echo ""
echo "=========================================="
echo "Step 2b: karidns-zone-asan (import / export of a SQLite3 database)"
echo "=========================================="
# the whole CLI test of karidns-zone on the ASan/UBSan build; a sanitizer error ends the tool with status 99, which no case expects
if command -v sqlite3 >/dev/null 2>&1; then
    [ -x karidns-zone-asan ] || kari_make karidns-zone-asan DB_DRIVERS="sqlite3 postgresql" >/dev/null 2>&1 || kari_make karidns-zone-asan DB_DRIVERS="sqlite3" >/dev/null 2>&1
    if [ -x karidns-zone-asan ]; then
        ZONE=./karidns-zone-asan sh tests/run_karidns_zone_test.sh > $OUT/karidns_zone_asan.log 2>&1
        if [ $? -eq 0 ]; then
            log_ok "karidns-zone-asan (tests/run_karidns_zone_test.sh)"
        else
            log_fail "karidns-zone-asan (see $OUT/karidns_zone_asan.log)"
            show_log $OUT/karidns_zone_asan.log
        fi
    else
        echo "  -> SKIP: karidns-zone-asan could not be built (no SQLite3 library?)"
    fi
else
    echo "  -> SKIP: the sqlite3 command line tool is not installed"
fi

echo ""
echo "=========================================="
echo "Step 2c: karidns-signzone-asan (the signzone tests on the ASan/UBSan build)"
echo "=========================================="
# every test of karidns-signzone on the sanitizer build (it does not enter capability mode: a report must be printed, not hang; see enter_sandbox());
# the tests that compare with BIND SKIP (or fail with KARIDNS_REQUIRE_BIND_ORACLE=1) as they do on the normal build
[ -x karidns-signzone-asan ] || kari_make karidns-signzone-asan > $OUT/signzone_build.log 2>&1
if [ -x karidns-signzone-asan ]; then
    for t in run_signzone_test run_signzone_bind_oracle_test run_signzone_verify_bind_test run_signzone_chain_bind_test run_signzone_keys_bind_test run_signzone_mldsa_oracle_test run_signzone_delv_test; do
        SIGNZONE=$(pwd)/karidns-signzone-asan sh tests/$t.sh > $OUT/$t.asan.log 2>&1
        if [ $? -eq 0 ]; then
            log_ok "karidns-signzone-asan ($t)"
        else
            log_fail "karidns-signzone-asan ($t, see $OUT/$t.asan.log)"
            show_log $OUT/$t.asan.log
        fi
    done
else
    log_fail "karidns-signzone-asan could not be built"
    show_log $OUT/signzone_build.log
fi

echo ""
echo "=========================================="
echo "Step 3: karidns-asan / karidns-tsan quick start-query-stop"
echo "=========================================="
for variant in asan tsan; do
    bin="./karidns-$variant"
    logf="$OUT/server_${variant}_smoke.log"
    if [ ! -x "$bin" ]; then
        echo "  -> SKIP: $bin not built"
        continue
    fi
    "$bin" -f "$SERVER_CONF" > "$logf" 2>&1 &
    KARIDNS_PID=$!
    sleep 2
    if ! kill -0 "$KARIDNS_PID" 2>/dev/null; then
        log_fail "$variant server crashed on startup (see $logf)"
        cat "$logf"
        continue
    fi
    ./dag-asan "$ZONE_NAME" A "@127.0.0.1" -p "$PORT" +short > "$OUT/tool_${variant}_a.log" 2>&1
    ./karictl-asan -f "$CTL_CONF" reload > "$OUT/tool_${variant}_reload.log" 2>&1

    # status/notify/retransfer/zonestatus のIPCコマンドも一通り実行しておく
    ./karictl-asan -f "$CTL_CONF" status > "$OUT/karictl_status_${variant}.log" 2>&1
    if grep -a -qE "$SAN_REPORT" "$OUT/karictl_status_${variant}.log"; then
        log_fail "$variant karictl status (see $OUT/karictl_status_${variant}.log)"
        show_log "$OUT/karictl_status_${variant}.log"
    fi
    if ! grep -q "version: KariDNS" "$OUT/karictl_status_${variant}.log"; then
        log_fail "$variant karictl status did not return expected output"
        cat "$OUT/karictl_status_${variant}.log"
    fi

    ./karictl-asan -f "$CTL_CONF" zonestatus "$ZONE_NAME" > "$OUT/karictl_zonestatus_${variant}.log" 2>&1
    if grep -a -qE "$SAN_REPORT" "$OUT/karictl_zonestatus_${variant}.log"; then
        log_fail "$variant karictl zonestatus (see $OUT/karictl_zonestatus_${variant}.log)"
        show_log "$OUT/karictl_zonestatus_${variant}.log"
    fi

    ./karictl-asan -f "$CTL_CONF" notify "$ZONE_NAME" > "$OUT/karictl_notify_${variant}.log" 2>&1
    if grep -a -qE "$SAN_REPORT" "$OUT/karictl_notify_${variant}.log"; then
        log_fail "$variant karictl notify (see $OUT/karictl_notify_${variant}.log)"
        show_log "$OUT/karictl_notify_${variant}.log"
    fi

    ./karictl-asan -f "$CTL_CONF" retransfer "$ZONE_NAME" > "$OUT/karictl_retransfer_${variant}.log" 2>&1
    if grep -a -qE "$SAN_REPORT" "$OUT/karictl_retransfer_${variant}.log"; then
        log_fail "$variant karictl retransfer (see $OUT/karictl_retransfer_${variant}.log)"
        show_log "$OUT/karictl_retransfer_${variant}.log"
    fi
    ./dag-asan "$ZONE_NAME" AXFR "@127.0.0.1" -p "$PORT" +tcp +short > "$OUT/tool_${variant}_axfr.log" 2>&1 &
    PID1=$!
    ./dag-asan "$ZONE_NAME" TYPE65280 "@127.0.0.1" -p "$PORT" +short > "$OUT/tool_${variant}_type.log" 2>&1 &
    PID2=$!
    ./dag-asan "network.$ZONE_NAME" APL "@127.0.0.1" -p "$PORT" +short > "$OUT/tool_${variant}_apl.log" 2>&1 &
    PID3=$!
    ./dag-asan "office.$ZONE_NAME" LOC "@127.0.0.1" -p "$PORT" +short > "$OUT/tool_${variant}_loc.log" 2>&1 &
    PID4=$!
    ./dag-asan "$ZONE_NAME" AXFR "@127.0.0.1" -p "$PORT" -y transfer-key:dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl +tcp +short > "$OUT/tool_${variant}_tsig.log" 2>&1 &
    PID5=$!
    wait $PID1 $PID2 $PID3 $PID4 $PID5
    ./karictl-asan -f "$CTL_CONF" stop > "$OUT/tool_${variant}_stop.log" 2>&1
    for f in "$OUT/tool_${variant}_"*.log; do     # (what the queries answered is not looked at here, only that dag and karictl made no report)
        if grep -a -qE "$SAN_REPORT" "$f"; then log_fail "$variant: a report of dag-asan or karictl-asan (see $f)"; show_log "$f"; fi
    done
    for _wait_i in $(seq 1 30); do
        if ! kill -0 "$KARIDNS_PID" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if kill -0 "$KARIDNS_PID" 2>/dev/null; then
        kill -TERM "$KARIDNS_PID" 2>/dev/null
        sleep 0.5
        kari_kill_tree "$KARIDNS_PID"
    fi
    kari_kill_conf "$SERVER_CONF"
    unset KARIDNS_PID
    if grep -a -qE "$SAN_REPORT" "$logf"; then
        log_fail "$variant quick smoke (Sanitizer error, see $logf)"
        cat "$logf"
    elif grep -q "Failed to read file" "$logf" || grep -q "failed to load" "$logf"; then
        log_fail "$variant quick smoke (Zone reload failed in capability mode, see $logf)"
        cat "$logf"
    else
        log_ok "$variant quick smoke (start / query / reload / AXFR / stop)"
    fi
done

echo ""
echo "=========================================="
if [ -n "${FUZZ_RUNS:-}" ] && [ "$FUZZ_RUNS" -gt 0 ]; then
    echo "Step 4: Fuzzer smoke run (${FUZZ_RUNS} runs per target)"
else
    echo "Step 4: Fuzzer smoke run (${FUZZ_SMOKE_SECONDS:-5}s per target)"
fi
echo "=========================================="
[ -x tests/fuzz/fuzz_dns_wire ] && [ -x tests/fuzz/fuzz_dynamic_update ] || kari_make fuzz_all >/dev/null 2>&1

pids=""
# new inputs go to a scratch directory (the first one given to libFuzzer); the corpus in git is only read
FUZZ_NEW_DIR=$(mktemp -d "${TMPDIR:-/tmp}/kari_san_fuzz.XXXXXX") || exit 1
. tests/fuzz/targets.sh
fuzz_targets_check || log_fail "tests/fuzz/targets.sh does not list every harness"
for target in $FUZZ_ALL_TARGETS; do
    bin="tests/fuzz/$target"
    corpus="tests/fuzz/corpus_$target"
    [ -d "$corpus" ] || corpus="tests/fuzz/corpus"
    if [ ! -x "$bin" ]; then
        echo "  -> SKIP: $bin not built"
        continue
    fi
    mkdir -p "$FUZZ_NEW_DIR/$target"
    if [ -n "${FUZZ_RUNS:-}" ] && [ "$FUZZ_RUNS" -gt 0 ]; then
        "$bin" -runs="$FUZZ_RUNS" -close_fd_mask=3 "$FUZZ_NEW_DIR/$target" "$corpus" > "$OUT/fuzz_${target}.log" 2>&1 &
    else
        "$bin" -max_total_time="${FUZZ_SMOKE_SECONDS:-5}" -close_fd_mask=3 "$FUZZ_NEW_DIR/$target" "$corpus" > "$OUT/fuzz_${target}.log" 2>&1 &
    fi
    pids="$pids $target:$!"
done

for tp in $pids; do
    target="${tp%%:*}"
    pid="${tp##*:}"
    wait $pid; rc=$?
    if [ "$rc" -ne 0 ] || grep -a -qE "$SAN_REPORT" "$OUT/fuzz_${target}.log"; then
        log_fail "$target (see $OUT/fuzz_${target}.log)"
        show_log "$OUT/fuzz_${target}.log"
    else
        if [ -n "${FUZZ_RUNS:-}" ] && [ "$FUZZ_RUNS" -gt 0 ]; then
            log_ok "$target (${FUZZ_RUNS} runs, no crash)"
        else
            log_ok "$target (${FUZZ_SMOKE_SECONDS}s, no crash)"
        fi
    fi
done
rm -rf "$FUZZ_NEW_DIR"

echo ""
echo "=========================================="
if [ "$FAILED" -eq 0 ]; then
    echo "All sanitizer smoke tests passed."
    exit 0
else
    echo "One or more sanitizer smoke tests FAILED. See logs above / *.log files."
    exit 1
fi
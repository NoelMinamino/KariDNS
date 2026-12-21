#!/bin/sh
set -e

. "$(cd "$(dirname "$0")" && pwd)/lib_proc.sh"
echo "=== Running karicheck Delegation & Glue Verification Tests ==="

# Check karicheck binary exists, if not build it
if [ ! -f ./karicheck ]; then
    echo "[+] Building karicheck..."
    [ -x karicheck ] || kari_make karicheck
fi

# Test 1: missing_glue.zone: one counted [ERROR] for the apex NS target without A/AAAA (K-02, K-04: no second,
# uncounted [WARNING] for the same NS), exit status 1, as named-checkzone 9.20 ("has no address records")
echo "[+] Test 1: Testing missing in-bailiwick glue record..."
set +e
OUT1=$(./karicheck zone missing-glue.example. tests/zones/missing_glue.zone 2>&1)
EXIT1=$?
set -e
if [ $EXIT1 -eq 1 ] && echo "$OUT1" | grep -q "^\[ERROR\] NS target 'ns1.missing-glue.example.' of the apex of zone 'missing-glue.example.' has no A/AAAA record" \
   && ! echo "$OUT1" | grep -q "^\[WARNING\]" \
   && echo "$OUT1" | grep -q "1 error(s), 0 warning(s)"; then
    echo "  PASS: Missing address of the apex NS target detected successfully."
else
    echo "  FAIL: Expected exactly one missing glue error (exit=$EXIT1):"
    echo "$OUT1"
    exit 1
fi

# Test 2: missing_apex_ns.zone should produce an error and exit with non-zero status
echo "[+] Test 2: Testing missing apex NS record..."
set +e
OUT2=$(./karicheck zone missing-apex-ns.example. tests/zones/missing_apex_ns.zone 2>&1)
EXIT2=$?
set -e

if [ $EXIT2 -ne 0 ] && echo "$OUT2" | grep -q "No NS record found at zone apex"; then
    echo "  PASS: Missing apex NS record correctly failed with error."
else
    echo "  FAIL: Expected missing apex NS error or non-zero exit code (exit=$EXIT2):"
    echo "$OUT2"
    exit 1
fi

# Test 3: Normal valid zone (valid_glue.zone) should pass with exit code 0
echo "[+] Test 3: Testing normal valid zone (valid_glue.zone)..."
OUT3=$(./karicheck zone valid.example. tests/zones/valid_glue.zone 2>&1)
if echo "$OUT3" | grep -q "No NS record found at zone apex"; then
    echo "  FAIL: Unexpected apex NS error on valid zone."
    exit 1
fi
if echo "$OUT3" | grep -q "lacks A/AAAA glue\|of the apex of zone .* has no A/AAAA"; then
    echo "  FAIL: Unexpected missing glue error on valid zone."
    exit 1
fi
echo "  PASS: Normal zone (valid_glue.zone) passed with zero exit code."

# Test 4: Comprehensive zone (example.com.zone) should not have false positive glue warnings or apex NS error
echo "[+] Test 4: Testing comprehensive sample zone (example.com.zone)..."
OUT4=$(./karicheck zone example.com. tests/zones/example.com.zone 2>&1 || true)
if echo "$OUT4" | grep -q "No NS record found at zone apex"; then
    echo "  FAIL: Unexpected apex NS error on example.com.zone."
    exit 1
fi
if echo "$OUT4" | grep -q "lacks A/AAAA glue\|of the apex of zone .* has no A/AAAA"; then
    echo "  FAIL: Unexpected missing glue error on example.com.zone."
    exit 1
fi
# the sample zone is valid as a whole: its ZONEMD matches (RFC 8976 §4) and there are no errors
if ! echo "$OUT4" | grep -q "^\[OK\] ZONEMD (Scheme 1, Hash 1) for 'example.com.' is VALID.$" ||
   ! echo "$OUT4" | grep -q "^\[RESULT\] Zone 'example.com.': 0 error(s), "; then
    echo "  FAIL: example.com.zone is not valid (ZONEMD or other errors):"
    echo "$OUT4" | grep -E "ERROR|ZONEMD|RESULT"
    exit 1
fi
echo "  PASS: example.com.zone passed without false positive delegation/glue warnings."

echo "=== All karicheck Delegation & Glue Tests Passed! ==="

#!/bin/sh
# ==============================================================================
# tests/run_karictl_adversary_test.sh - karictl CLI & Error Handling Matrix
# ==============================================================================
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

if [ ! -x "./karictl" ]; then
    echo "SKIP: karictl binary not found"
    exit 0
fi

# 1. No arguments / Help flag
./karictl -h >/dev/null 2>&1 || true

# 2. Unknown option
if ./karictl -Z >/dev/null 2>&1; then
    echo "FAIL: karictl -Z should return non-zero error"
    exit 1
fi

# 3. Connection to non-existent socket
if ./karictl -s "/tmp/non_existent_karidns_socket_12345.sock" status >/dev/null 2>&1; then
    echo "FAIL: karictl should return error when socket does not exist"
    exit 1
fi

# 4. Unknown sub-command
if ./karictl -s "/tmp/non_existent.sock" invalid_cmd_xyz >/dev/null 2>&1; then
    echo "FAIL: karictl should reject unknown subcommand"
    exit 1
fi

# 5. A secret of blanks is no key (external audit 2026-12, F-27): refused before any connection, exit 2
ADV_TMP="$(mktemp -d "${TMPDIR:-/tmp}/karictl_adv.XXXXXX")"
trap 'rm -rf "$ADV_TMP" || true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP
printf 'socket "%s/none.sock";\nkey "karictl" { algorithm hmac-sha256; secret "   "; };\n' "$ADV_TMP" > "$ADV_TMP/blank.conf"
chmod 600 "$ADV_TMP/blank.conf"
rc=0
./karictl -c "$ADV_TMP/blank.conf" status > "$ADV_TMP/out.txt" 2>&1 || rc=$?
if [ "$rc" -ne 2 ] || ! grep -q "no base64 data" "$ADV_TMP/out.txt"; then
    echo "FAIL: a blank secret in karictl.conf: exit $rc: $(cat "$ADV_TMP/out.txt")"
    exit 1
fi

# 6. A zone or view of stats with a newline or a control character is refused before any connection (F-30)
for bad in "a.test
status" "a.test	x" "a.test"; do
    rc=0
    if [ "$bad" = "a.test" ]; then
        ./karictl -s "$ADV_TMP/none.sock" stats a.test "v
w" > "$ADV_TMP/out.txt" 2>&1 || rc=$?
    else
        ./karictl -s "$ADV_TMP/none.sock" stats "$bad" > "$ADV_TMP/out.txt" 2>&1 || rc=$?
    fi
    if [ "$rc" -ne 2 ] || ! grep -q "must not be empty or contain white space" "$ADV_TMP/out.txt"; then
        echo "FAIL: karictl stats with a bad zone or view: exit $rc: $(cat "$ADV_TMP/out.txt")"
        exit 1
    fi
done

echo "[+] karictl CLI validation tests passed."
exit 0

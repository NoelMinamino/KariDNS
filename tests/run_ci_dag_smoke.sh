#!/bin/sh
# CI smoke test of dag on every platform (FreeBSD, Linux, macOS, Windows MinGW).
# X-09: queries tests/mock_dns_server.pl on the loopback address only; no real domain names and no public
# resolvers (no-real-domains convention), so the CI does not depend on the Internet.
#
# Usage: sh tests/run_ci_dag_smoke.sh          (DAG=./dag.exe on Windows, PORT=10553 by default)
. "$(dirname "$0")/lib_proc.sh"
set -u
cd "$(dirname "$0")/.."

DAG="${DAG:-./dag}"
PORT="${PORT:-$(kari_port 0 10553)}"
# the mock's log goes to KARI_TMP / a temporary directory, not into the tree (a run as root left a root-owned file in the checkout)
LOGDIR=$(mktemp -d "${KARI_TMP:-${TMPDIR:-/tmp}}/ci_smoke.XXXXXX") || exit 1
LOG="$LOGDIR/mock_ci_smoke.log"

perl tests/mock_dns_server.pl --port "$PORT" > "$LOG" 2>&1 &
MOCK_PID=$!
trap 'kill "$MOCK_PID" 2>/dev/null; rm -rf "$LOGDIR" 2>/dev/null || true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

i=0
until "$DAG" ttl-test.example A @127.0.0.1 -p "$PORT" +short +time=1 +tries=1 >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 20 ]; then
        echo "FAIL: mock_dns_server.pl did not answer"
        cat "$LOG"
        exit 1
    fi
    sleep 1
done

FAILED=0
check() { # description pattern dag-arguments...
    desc="$1"; pattern="$2"; shift 2
    echo "Testing $desc..."
    out=$("$DAG" "$@" +nohexdump 2>&1)
    rc=$?
    printf '%s\n' "$out"
    if [ "$rc" -ne 0 ] || ! printf '%s\n' "$out" | grep -q -- "$pattern"; then
        echo "FAIL: $desc (exit code $rc, expected '$pattern')"
        FAILED=1
    fi
}

check "UDP query" "status: NOERROR" ttl-test.example A @127.0.0.1 -p "$PORT"
check "TCP query" "(TCP)" ttl-test.example A @127.0.0.1 -p "$PORT" +tcp
check "multiple UDP queries" "MULTI-SERVER COMPARISON" ttl-test.example A @127.0.0.1,127.0.0.1 -p "$PORT"
check "multiple TCP queries" "MULTI-SERVER COMPARISON" ttl-test.example A @127.0.0.1,127.0.0.1 -p "$PORT" +tcp
check "zone transfer" "XFR size" axfr.example AXFR @127.0.0.1 -p "$PORT"

# a port nobody listens on: the refusal is reported at once, with the reason, on every OS (Windows: the failed connect is in select()'s except set, and
# the errors are Winsock codes, not errno), not after the 10 s that +time=10 allows
DEADPORT=$((PORT + 7))
for tr in "+tcp" ""; do
    t0=$(date +%s)
    out=$("$DAG" ttl-test.example A @127.0.0.1 -p "$DEADPORT" $tr +time=10 +tries=1 +nohexdump 2>&1)
    t1=$(date +%s)
    printf '%s\n' "$out"
    if [ "$((t1 - t0))" -gt 6 ] || ! printf '%s\n' "$out" | grep -qi "refused\|actively refused\|no connection could be made"; then
        echo "FAIL: a refused ${tr:-UDP} query: $((t1 - t0)) s, no 'refused' in the output"
        FAILED=1
    fi
done

if [ "$FAILED" -ne 0 ]; then
    echo "FAIL: dag CI smoke test"
    exit 1
fi
echo "PASS: dag CI smoke test"
exit 0

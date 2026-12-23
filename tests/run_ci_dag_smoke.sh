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
# the errors are Winsock codes, not errno), not after the time that +time= allows
# UDP: the refusal is an ICMP message, and the kernel sends only so many in a second for the whole host (FreeBSD: net.inet.icmp.icmplim, 200).  While another test floods a
# closed port, dag gets none and its timeout is right.  So a query without an answer from the kernel is asked again, at most 15 times; the one that is refused must end at once.
DEADPORT=$((PORT + 7))
for tr in "+tcp" ""; do
    wait_s=60; tries=1   # (TCP: the refusal is a reset, limited in the same way, but the SYN is sent again after 1, 3, 7, 15 ... s: one of them gets it)
    [ -n "$tr" ] || { wait_s=4; tries=15; }
    n=0; refused=0
    while [ "$n" -lt "$tries" ] && [ "$refused" -eq 0 ]; do
        n=$((n + 1))
        t0=$(date +%s)
        # shellcheck disable=SC2086
        out=$("$DAG" ttl-test.example A @127.0.0.1 -p "$DEADPORT" $tr +time=$wait_s +tries=1 +nohexdump 2>&1)
        t1=$(date +%s)
        printf '%s\n' "$out"
        if printf '%s\n' "$out" | grep -qi "refused\|actively refused\|no connection could be made"; then refused=1; fi
    done
    if [ "$refused" -eq 0 ] || [ "$((t1 - t0))" -ge "$((wait_s - 1))" ]; then
        echo "FAIL: a refused ${tr:-UDP} query: refused=$refused after $n queries, the last took $((t1 - t0)) s of $wait_s"
        FAILED=1
    fi
done

# a TLS server that takes the connection and then neither says a word nor closes: dag ends at its timeout and waits a moment only for the close (tools/common/dq_close.h), also with
# --replay.  (The clock of that wait stood still on Windows.)  Nobody accepts here: the kernel makes the connection
perl -MIO::Socket::INET -e '$| = 1; $s = IO::Socket::INET->new(Listen => 16, LocalAddr => "127.0.0.1", LocalPort => 0) or die; print $s->sockport, "\n"; sleep 300' > "$LOGDIR/silent" 2>&1 &
SILENT_PID=$!
trap 'kill "$MOCK_PID" "$SILENT_PID" 2>/dev/null; rm -rf "$LOGDIR" 2>/dev/null || true' EXIT
kari_wait_log "$LOGDIR/silent" '^[0-9]' 10 || { echo "FAIL: the silent server did not start: $(cat "$LOGDIR/silent")"; FAILED=1; }
SP=$(tr -d '\r' < "$LOGDIR/silent")
echo "ttl-test.example A" > "$LOGDIR/one"
ends() { # NAME dag-arguments...: dag ends within 60 s, 2 s of which are its timeout
    n=$1; shift
    "$DAG" "$@" > "$LOGDIR/ends" 2>&1 &
    p=$!; i=0
    while kill -0 "$p" 2>/dev/null; do
        i=$((i + 1))
        [ "$i" -le 600 ] || { kill -9 "$p" 2>/dev/null; echo "FAIL: $n: dag did not end within 60 s with a server that never closes: $(tail -3 "$LOGDIR/ends")"; FAILED=1; return; }
        sleep 0.1
    done
    wait "$p" 2>/dev/null
    grep -q -i 'TLS handshake\|timed out\|no servers could be reached\|Timeouts: *1' "$LOGDIR/ends" || { echo "FAIL: $n: $(tail -5 "$LOGDIR/ends")"; FAILED=1; return; }
    echo "ok: $n ends with a TLS server that never closes"
}
ends "+tls" ttl-test.example A @127.0.0.1 -p "$SP" +tls +time=2 +tries=1 +nohexdump
ends "--replay tls" --replay "$LOGDIR/one" --server1 "127.0.0.1:$SP" --transport tls --timeout-ms 2000

if [ "$FAILED" -ne 0 ]; then
    echo "FAIL: dag CI smoke test"
    exit 1
fi
echo "PASS: dag CI smoke test"
exit 0

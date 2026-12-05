#!/bin/sh
# ==============================================================================
# run_worker_kqueue_test.sh - a worker whose kevent() fails (0.7): it makes a new kqueue, or leaves its sockets to the other workers; never silent
#
# Before 0.7 a worker whose kevent() wait failed (any error but EINTR) left its loop without a word, and its UDP sockets stayed open in their
# SO_REUSEPORT_LB groups: the kernel went on giving them its share of the clients, which nobody answered until a restart.  The test switch
# KARIDNS_TEST_WORKER_KEVENT_FAIL=<worker>:once|always[:<ms>] (test build only) makes that worker's wait fail (EIO) once, or every time, from <ms>
# after its loop started.
#   A  2 workers, worker 0 fails always: after 5 failures in a row it gives up (logged); 64 queries from 64 client ports and 16 new TCP connections
#      are all answered (the other worker reads worker 0's sockets: ipcworker.0.lent > 0; worker 0's TCP listener is closed)
#   B  1 worker, one failure 8 s into its loop: logged, a new kqueue watches its sockets again; a stream of 200 queries/s for 14 s across the failure
#      loses none (all answered), a TCP connection opened before the failure is answered on after it, and 32 client ports are answered after
#   C  1 worker, failing always: no other worker can take over, so it keeps trying (logged) and the server stays up (the Manager does not restart a
#      Backend: its end would end the server)
# Each part fails without the fix (the worker left silently: no log line, A half its clients and B everything unanswered).
# SKIP (exit 0, with the reason) without karictl, perl or the test build (./karidns of make coverage, or ./karidns-evict).  About 40 s.
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
KARICTL=${KARICTL:-$ROOT_DIR/karictl}
[ -x "$KARICTL" ] || { echo "SKIP: $KARICTL is not built"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
has_knob() { [ -x "$1" ] && grep -q 'KARIDNS_TEST_WORKER_KEVENT_FAIL' "$1" 2>/dev/null; }
if has_knob "$KARIDNS"; then :
elif has_knob "$ROOT_DIR/karidns-evict"; then KARIDNS=$ROOT_DIR/karidns-evict; export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0}"
else echo "SKIP: needs the test build with KARIDNS_TEST_WORKER_KEVENT_FAIL (./karidns of make coverage, or make evict)"; exit 0; fi

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

T=$(mktemp -d "${TMPDIR:-/tmp}/worker_kq.XXXXXX") || exit 1
chmod 755 "$T"
SERVER_PID=""
BG_PID=""
stop_server() {
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$T/karidns.conf"
    SERVER_PID=""
}
cleanup() {
    set +e
    [ -n "$BG_PID" ] && kill "$BG_PID" 2>/dev/null
    stop_server
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT INT TERM

PORT=$(kari_port 0 $((38000 + $$ % 4000)))
CTRL_SOCK="$T/control.sock"
LOG="$T/karidns.log"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
CLIENT="$SCRIPT_DIR/worker_kq_client.pl"
FLOW="$SCRIPT_DIR/reply_admission_client.pl"

cat > "$T/example.zone" <<'EOF'
$TTL 300
@ IN SOA ns1 hostmaster 2026120501 3600 600 86400 300
@ IN NS ns1
ns1 IN A 127.0.0.1
* IN A 192.0.2.1
EOF
chmod 644 "$T/example.zone"
cat > "$T/karictl.conf" <<EOF
socket "$CTRL_SOCK";
key "karictl" { algorithm hmac-sha256; secret "d29ya2VyLWtxdWV1ZS10ZXN0LXNlY3JldC0wMDE="; };
EOF
chmod 600 "$T/karictl.conf"
ctl() { "$KARICTL" -s "$CTRL_SOCK" -f "$T/karictl.conf" "$@"; }
kv() { echo "$1" | tr ' ' '\012' | sed -n "s/^$2=//p" | head -1; }

# start WORKERS FAIL: a server with WORKERS workers (1 router) and KARIDNS_TEST_WORKER_KEVENT_FAIL=FAIL; waits until it answers karictl
start() {
    cat > "$T/karidns.conf" <<EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    router-threads 1;
    worker-threads $1;
    udp-receive backend;
    tcp-initial-timeout 300;
    tcp-idle-timeout 300;
    tcp-connection-reuse yes;
    $USER_OPT
};
control-channel { socket "$CTRL_SOCK"; algorithm hmac-sha256; secret "d29ya2VyLWtxdWV1ZS10ZXN0LXNlY3JldC0wMDE="; };
zone "example.test" { type primary; file "$T/example.zone"; };
EOF
    chmod 644 "$T/karidns.conf"
    : > "$LOG"
    KARIDNS_TEST_WORKER_KEVENT_FAIL=$2 "$KARIDNS" -f "$T/karidns.conf" > "$LOG" 2>&1 &
    SERVER_PID=$!
    i=0
    while [ $i -lt 150 ]; do
        ctl status >/dev/null 2>&1 && return 0
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.2
        i=$((i + 1))
    done
    bad "the server did not start (worker-threads $1, $2)" "$(tail -8 "$LOG")"
    return 1
}
# wait_log PATTERN SECONDS: 0 when the log holds PATTERN within SECONDS
wait_log() {
    i=0
    while [ $i -lt $(($2 * 10)) ]; do
        grep -qF "$1" "$LOG" && return 0
        sleep 0.1
        i=$((i + 1))
    done
    return 1
}

GAVE_UP="gave up after"
NEW_KQ="watching its sockets on a new kqueue"
KEEPS="no other worker can read its sockets, so it keeps trying"

echo "== A: 2 workers, worker 0's kevent() fails always"
if start 2 0:always; then
    if wait_log "$GAVE_UP" 10; then
        ok "A: worker 0 gave up, logged: $(grep -F "$GAVE_UP" "$LOG" | head -1 | sed 's/^.*\[Backend\]/[Backend]/' | cut -c1-160)"
    else
        bad "A: no log line says that worker 0 gave up" "$(tail -8 "$LOG")"
    fi
    grep -qF "waiting for its events failed: kevent: " "$LOG" && ok "A: the failure is logged with its errno" || bad "A: the kevent() failure is not logged" "$(tail -8 "$LOG")"
    OUT=$(perl "$CLIENT" udp "$PORT" 64 3)
    [ "$(kv "$OUT" answered)" = 64 ] && ok "A: 64 client ports all answered ($OUT)" || bad "A: not every client port answered: $OUT (worker 0's sockets unread)"
    OUT=$(perl "$CLIENT" tcp "$PORT" 16)
    [ "$(kv "$OUT" answered)" = 16 ] && ok "A: 16 new TCP connections all answered ($OUT)" || bad "A: not every TCP connection answered: $OUT (worker 0's listener left open?)"
    LENT=$(ctl ipcstats 2>/dev/null | sed -n 's/^ipcworker\.0\.lent=//p' | head -1)
    [ "${LENT:-0}" -gt 0 ] && ok "A: worker 1 read worker 0's sockets (ipcworker.0.lent=$LENT)" || bad "A: ipcworker.0.lent=${LENT:-none}"
    kill -0 "$SERVER_PID" 2>/dev/null && ok "A: the server is still running" || bad "A: the server ended" "$(tail -8 "$LOG")"
    stop_server
fi

echo
echo "== B: 1 worker, its kevent() fails once, 8 s into its loop"
if start 1 0:once:8000; then
    perl "$CLIENT" tcphold "$PORT" "$LOG" "$NEW_KQ" 20 > "$T/tcphold.out" 2>&1 &
    BG_PID=$!
    OUT=$(perl "$FLOW" "$PORT" 200 14 3)              # (200 queries/s for 14 s, across the failure)
    wait "$BG_PID"
    BG_PID=""
    HOLD=$(cat "$T/tcphold.out")
    if grep -qF "$NEW_KQ" "$LOG" && grep -qF "waiting for its events failed: kevent: " "$LOG"; then
        ok "B: the failure and the new kqueue are logged: $(grep -F "$NEW_KQ" "$LOG" | head -1 | sed 's/^.*\[Backend\]/[Backend]/' | cut -c1-160)"
    else
        bad "B: no log line of the failure and of a new kqueue" "$(tail -8 "$LOG")"
    fi
    [ "$(kv "$OUT" sent)" -ge 2700 ] && [ "$(kv "$OUT" unanswered)" = 0 ] && ok "B: the stream across the failure lost nothing ($OUT)" \
        || bad "B: the stream across the failure: $OUT"
    if [ "$(kv "$HOLD" first)" = 1 ] && [ "$(kv "$HOLD" before)" = 1 ] && [ "$(kv "$HOLD" seen)" = 1 ] && [ "$(kv "$HOLD" second)" = 1 ]; then
        ok "B: a TCP connection opened before the failure is answered on after it ($HOLD)"
    else
        bad "B: the TCP connection across the failure: $HOLD (before=0: the server started too slowly for the test's 8 s)"
    fi
    OUT=$(perl "$CLIENT" udp "$PORT" 32 3)
    [ "$(kv "$OUT" answered)" = 32 ] && ok "B: 32 client ports answered after the recovery ($OUT)" || bad "B: after the recovery: $OUT"
    stop_server
fi

echo
echo "== C: 1 worker, its kevent() fails always"
if start 1 0:always; then
    wait_log "$KEEPS" 10 && ok "C: logged that no other worker can take over and that it keeps trying" || bad "C: no log line that the worker keeps trying" "$(tail -8 "$LOG")"
    sleep 2
    kill -0 "$SERVER_PID" 2>/dev/null && ctl status >/dev/null 2>&1 && ok "C: the server is still running and answers karictl" || bad "C: the server ended" "$(tail -8 "$LOG")"
    grep -qF "$GAVE_UP" "$LOG" && bad "C: the only worker gave up" "$(grep -F "$GAVE_UP" "$LOG" | head -2)" || ok "C: the only worker did not give up"
    stop_server
fi

echo
echo "run_worker_kqueue_test: $PASS ok, $FAILS failed"
[ "$FAILS" = 0 ]

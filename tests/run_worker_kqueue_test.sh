#!/bin/sh
# ==============================================================================
# run_worker_kqueue_test.sh - a loop whose kevent() fails (0.7): a worker, the control thread or a router makes a new kqueue; never silent
#
# Before 0.7 a worker whose kevent() wait failed (any error but EINTR) left its loop without a word, and its UDP sockets stayed open in their
# SO_REUSEPORT_LB groups: the kernel went on giving them its share of the clients, which nobody answered until a restart.  The control thread's
# loop ended the same way (karictl unanswered), and a router's ended its process with status 0 (the server ended, the Manager said only
# "status=0").  The test switches (test build only) make that loop's wait fail (EIO) once, or every time, from <ms> after the loop started:
# KARIDNS_TEST_WORKER_KEVENT_FAIL=<worker>:once|always[:<ms>], KARIDNS_TEST_ROUTER_KEVENT_FAIL=<router>:..., KARIDNS_TEST_CTRL_KEVENT_FAIL=once|always[:<ms>].
#   A  2 workers, worker 0 fails always: after 5 failures in a row it gives up (logged); 64 queries from 64 client ports and 16 new TCP connections
#      are all answered (the other worker reads worker 0's sockets: ipcworker.0.lent > 0; worker 0's TCP listener is closed)
#   B  1 worker, one failure 8 s into its loop: logged, a new kqueue watches its sockets again; a stream of 200 queries/s for 14 s across the failure
#      loses none (all answered), a TCP connection opened before the failure is answered on after it, an answer its client had not
#      read before the failure is sent to the end after it, and 32 client ports are answered after
#   C  1 worker, failing always: no other worker can take over, so it keeps trying (logged) and the server stays up (the Manager does not restart a
#      Backend: its end would end the server)
#   D  the control thread fails once, 4 s into its loop: logged, a new kqueue; karictl status answers after it, and a reload by karictl works
#   E  udp-receive frontend, router 0 fails once 8 s into its loop: logged, a new kqueue; a stream of 200 queries/s for 14 s across it loses none
#   F  router 0 fails always from 4 s: after 5 failures it logs the cause at LOG_CRIT and ends with status 1; the Manager names it
#      ("Frontend router 0", status=1)
#   G  1 worker, mode nokq (its wait fails twice from 3 s and the kqueue() of the first rebuild fails): both logged, the second rebuild works
# Each part fails without the fix (no log line; A half its clients, B everything unanswered, D karictl unanswered, E and F the server ended with
# "status=0").  SKIP (exit 0, with the reason) without karictl, perl or the test build (./karidns of make coverage, or ./karidns-evict).  About 80 s.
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
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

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
perl -e 'for my $i (1 .. 200) { printf("big IN TXT \"%03d%s\"\n", $i, "x" x 240) }' >> "$T/example.zone"
chmod 644 "$T/example.zone"
cat > "$T/karictl.conf" <<EOF
socket "$CTRL_SOCK";
key "karictl" { algorithm hmac-sha256; secret "d29ya2VyLWtxdWV1ZS10ZXN0LXNlY3JldC0wMDE="; };
EOF
chmod 600 "$T/karictl.conf"
ctl() { "$KARICTL" -s "$CTRL_SOCK" -f "$T/karictl.conf" "$@"; }
kv() { echo "$1" | tr ' ' '\012' | sed -n "s/^$2=//p" | head -1; }

# start WORKERS FAIL [SWITCH [RECEIVE]]: a server with WORKERS workers (1 router), udp-receive RECEIVE (backend) and the test switch SWITCH
# (KARIDNS_TEST_WORKER_KEVENT_FAIL) set to FAIL; waits until it answers karictl
start() {
    cat > "$T/karidns.conf" <<EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    router-threads 1;
    worker-threads $1;
    udp-receive ${4:-backend};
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
    env "${3:-KARIDNS_TEST_WORKER_KEVENT_FAIL}=$2" "$KARIDNS" -f "$T/karidns.conf" > "$LOG" 2>&1 &
    SERVER_PID=$!
    i=0
    while kari_poll i 150; do
        ctl -t 5 status >/dev/null 2>&1 && return 0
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
    perl "$CLIENT" tcpunread "$PORT" "$LOG" "$NEW_KQ" 20 > "$T/tcpunread.out" 2>&1 &
    UNREAD_PID=$!
    OUT=$(perl "$FLOW" "$PORT" 200 14 3)              # (200 queries/s for 14 s, across the failure)
    wait "$BG_PID"
    BG_PID=""
    wait "$UNREAD_PID"
    UNREAD=$(cat "$T/tcpunread.out")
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
    if [ "$(kv "$UNREAD" before)" = 1 ] && [ "$(kv "$UNREAD" seen)" = 1 ] && [ "$(kv "$UNREAD" of)" -gt 48000 ] && [ "$(kv "$UNREAD" octets)" = "$(kv "$UNREAD" of)" ]; then
        ok "B: an answer that the client had not read before the failure goes out on the new kqueue ($UNREAD)"
    else
        bad "B: the answer not read before the failure: $UNREAD"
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
echo "== D: the control thread's kevent() fails once, 4 s into its loop"
CTL_NEW="[Control] watching the control socket on a new kqueue"
if start 1 once:4000 KARIDNS_TEST_CTRL_KEVENT_FAIL; then
    if wait_log "$CTL_NEW" 15 && grep -qF "[Control]: waiting for its events failed: kevent: " "$LOG"; then
        ok "D: the failure and the new kqueue are logged: $(grep -F "$CTL_NEW" "$LOG" | head -1 | sed 's/^.*\[Control\]/[Control]/' | cut -c1-120)"
    else
        bad "D: no log line of the control thread's failure and new kqueue" "$(tail -8 "$LOG")"
    fi
    OUT=$(ctl status 2>&1)
    printf '%s\n' "$OUT" | grep -qi "worker" && ok "D: karictl status answers after the recovery" || bad "D: karictl status after the recovery" "$OUT"
    OUT=$(ctl reload 2>&1)
    printf '%s\n' "$OUT" | grep -q "OK" && ok "D: karictl reload works after the recovery ($(printf '%s' "$OUT" | head -1))" || bad "D: karictl reload after the recovery" "$OUT"
    OUT=$(perl "$CLIENT" udp "$PORT" 8 3)
    [ "$(kv "$OUT" answered)" = 8 ] && ok "D: queries answered ($OUT)" || bad "D: queries: $OUT"
    stop_server
fi

echo
echo "== E: udp-receive frontend, router 0's kevent() fails once, 8 s into its loop"
RT_NEW="[Frontend 0] watching its sockets on a new kqueue"
if start 1 0:once:8000 KARIDNS_TEST_ROUTER_KEVENT_FAIL frontend; then
    OUT=$(perl "$FLOW" "$PORT" 200 14 3)
    if grep -qF "$RT_NEW" "$LOG" && grep -qF "[Frontend 0]: waiting for its events failed: kevent: " "$LOG"; then
        ok "E: the failure and the new kqueue are logged: $(grep -F "$RT_NEW" "$LOG" | head -1 | sed 's/^.*\[Frontend 0\]/[Frontend 0]/' | cut -c1-120)"
    else
        bad "E: no log line of the router's failure and new kqueue" "$(tail -8 "$LOG")"
    fi
    [ "$(kv "$OUT" sent)" -ge 2700 ] && [ "$(kv "$OUT" unanswered)" = 0 ] && ok "E: the stream across the failure lost nothing ($OUT)" \
        || bad "E: the stream across the router's failure: $OUT" "$(grep -F Manager "$LOG" | tail -2)"
    kill -0 "$SERVER_PID" 2>/dev/null && ok "E: the server is still running" || bad "E: the server ended" "$(tail -8 "$LOG")"
    stop_server
fi

echo
echo "== F: router 0's kevent() fails always, from 4 s"
if start 1 0:always:4000 KARIDNS_TEST_ROUTER_KEVENT_FAIL; then
    wait_log "Terminating all children" 20
    grep -qF "[Frontend 0] (proc.thread-lost) router gives up: waiting for its events failed 6 times in a row (kevent: " "$LOG" \
        && ok "F: the router logged the cause before it ended: $(grep -F "router gives up" "$LOG" | head -1 | sed 's/^.*\[Frontend 0\]/[Frontend 0]/' | cut -c1-120)" \
        || bad "F: no LOG_CRIT line of the router's cause" "$(tail -8 "$LOG")"
    grep -q "Child process [0-9]* (Frontend router 0) exited (status=1)" "$LOG" \
        && ok "F: the Manager names the router and its status: $(grep -F "Frontend router 0" "$LOG" | head -1 | sed 's/^.*\[Manager\]/[Manager]/' | cut -c1-120)" \
        || bad "F: the Manager's line does not name the router and status 1" "$(grep -F Manager "$LOG" | tail -3)"
    stop_server
fi

echo
echo "== G: 1 worker, its kevent() fails twice 3 s into its loop and the first new kqueue cannot be made (mode nokq)"
if start 1 0:nokq:3000; then
    # (an idle worker sleeps in kevent() without a timeout: queries every 0.5 s wake it, and the switch fails its waits from 3 s on)
    i=0
    while kari_poll i 60 && ! grep -qF "$NEW_KQ" "$LOG"; do perl "$CLIENT" udp "$PORT" 4 1 > /dev/null; sleep 0.5; i=$((i + 1)); done
    if wait_log "$NEW_KQ" 5 && grep -qF "[Backend] worker 0: cannot make a new kqueue: " "$LOG"; then
        ok "G: the kqueue() that failed is logged, and the next rebuild made one: $(grep -F "cannot make a new kqueue" "$LOG" | head -1 | sed 's/^.*\[Backend\]/[Backend]/' | cut -c1-100)"
    else
        bad "G: no log line of the failed kqueue() and of the new kqueue after it" "$(grep -F '[Backend] worker' "$LOG" | tail -4)"
    fi
    OUT=$(perl "$CLIENT" udp "$PORT" 16 3)
    [ "$(kv "$OUT" answered)" = 16 ] && ok "G: 16 client ports answered after it ($OUT)" || bad "G: after the recovery: $OUT"
    stop_server
fi

echo
echo "run_worker_kqueue_test: $PASS ok, $FAILS failed"
[ "$FAILS" = 0 ]

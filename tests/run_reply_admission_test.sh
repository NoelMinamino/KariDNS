#!/bin/sh
# ==============================================================================
# run_reply_admission_test.sh - a router that cannot keep up: the worker takes only what can be answered in time (0.7 reply admission)
#
# Found on a 1 vCPU VPS under host CPU steal: the router sent ~2-2.5k replies/s, the worker went on answering into its 4 MB queue to the router, the
# queue held seconds of replies and every answer left after the client's 1 s time-out.  Here the router is made slow on purpose (test switch
# KARIDNS_TEST_ROUTER_REPLY_US=1000: it sleeps 1 ms per reply it sends on, about 1000 replies/s) and RATE queries/s come for SECS seconds, each sent
# once; the client counts the answers that came within 1 s of their query (in time) and the later ones (late).
#   A  the admission off (KARIDNS_TEST_REPLY_ADMIT=0, the worker as before): the replies pile up in the queue, most answers are late
#   B  the admission on (the default): the in-time answers stay near what the router can send (at least 60 % of 1000/s x SECS and at least twice A's),
#      few are late (at most 10 % of the answers), worker.admit.paused > 0, and no reply was dropped at the queue (worker.reply.dropped_full 0)
#   C  router fairness (0.7): the router reads at most 4 batches of a worker's queue per turn of its loop, and the queue is EV_CLEAR, so what it
#      leaves there raises no new event.  2000 queries in 0.5 s, the admission off: the replies pile up in the queue (the router sends ~1000/s) and
#      after the last query no event comes; every answer must still leave (at most 2 % unanswered, the loopback's own losses): the queue cut short
#      is remembered and read again without an event.  (run_frontend_router() runs only in a router process: not in a unit test.)
# The switches exist only in the test build (./karidns of make coverage, or ./karidns-evict): skipped without one.
# SKIP (exit 0, with the reason) without karidns, karictl, perl or the test build.  About 40 s.
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
KARIDNS=${KARIDNS:-$ROOT_DIR/karidns}
KARICTL=${KARICTL:-$ROOT_DIR/karictl}
[ -x "$KARICTL" ] || { echo "SKIP: $KARICTL is not built"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
has_knob() { [ -x "$1" ] && grep -q 'KARIDNS_TEST_ROUTER_REPLY_US' "$1" 2>/dev/null; }
if has_knob "$KARIDNS"; then :
elif has_knob "$ROOT_DIR/karidns-evict"; then KARIDNS=$ROOT_DIR/karidns-evict; export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0}"
else echo "SKIP: needs the test build with KARIDNS_TEST_ROUTER_REPLY_US (./karidns of make coverage, or make evict)"; exit 0; fi

RATE=${RATE:-3000}
SECS=${SECS:-6}
ROUTER_US=1000
CAP=$((1000000 / ROUTER_US * SECS))          # (what the router can send in the time)

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

T=$(mktemp -d "${TMPDIR:-/tmp}/reply_admit.XXXXXX") || exit 1
chmod 755 "$T"
SERVER_PID=""
stop_server() {
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$T/karidns.conf"
    SERVER_PID=""
}
cleanup() {
    set +e
    stop_server
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT INT TERM

PORT=$(kari_port 0 $((30000 + $$ % 4000)))
CTRL_SOCK="$T/control.sock"
LOG="$T/karidns.log"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
CLIENT="$SCRIPT_DIR/reply_admission_client.pl"

cat > "$T/example.zone" <<'EOF'
$TTL 300
@ IN SOA ns1 hostmaster 2026120201 3600 600 86400 300
@ IN NS ns1
ns1 IN A 127.0.0.1
* IN A 192.0.2.1
EOF
chmod 644 "$T/example.zone"
cat > "$T/karictl.conf" <<EOF
socket "$CTRL_SOCK";
key "karictl" { algorithm hmac-sha256; secret "c3RhdHMtdGVzdC1zZWNyZXQta2V5LTAwMQ=="; };
EOF
chmod 600 "$T/karictl.conf"
ctl() { "$KARICTL" -s "$CTRL_SOCK" -f "$T/karictl.conf" "$@"; }
ipcv() { ctl ipcstats 2>/dev/null | sed -n "s/^ipc\\.$1=//p" | head -1; }
kv() { echo "$1" | tr ' ' '\012' | sed -n "s/^$2=//p" | head -1; }
cat > "$T/karidns.conf" <<EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    router-threads 1;
    worker-threads 1;
    udp-receive backend;
    $USER_OPT
};
control-channel { socket "$CTRL_SOCK"; algorithm hmac-sha256; secret "c3RhdHMtdGVzdC1zZWNyZXQta2V5LTAwMQ=="; };
zone "example.test" { type primary; file "$T/example.zone"; };
EOF
chmod 644 "$T/karidns.conf"

# run LABEL ADMIT [Q/S SECS WAIT]: a server with the slow router (ADMIT 0: the admission off), RATE q/s for SECS s (or the ones given), the client
# waiting WAIT s (4) after the last query; sets OUT and the counters
run() {
    : > "$LOG"
    if [ "$2" = 0 ]; then export KARIDNS_TEST_REPLY_ADMIT=0; fi
    KARIDNS_TEST_ROUTER_REPLY_US=$ROUTER_US "$KARIDNS" -f "$T/karidns.conf" > "$LOG" 2>&1 &
    SERVER_PID=$!
    unset KARIDNS_TEST_REPLY_ADMIT
    i=0
    while [ $i -lt 100 ]; do
        ctl ipcstats >/dev/null 2>&1 && break
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.2
        i=$((i + 1))
    done
    OUT=$(perl "$CLIENT" "$PORT" 5 1 1)
    if [ "$(kv "$OUT" intime)" != 5 ]; then bad "$1: the server does not answer" "$OUT
$(tail -5 "$LOG")"; stop_server; return 1; fi
    OUT=$(perl "$CLIENT" "$PORT" "${3:-$RATE}" "${4:-$SECS}" "${5:-4}")
    PAUSED=$(ipcv worker.admit.paused); STALE=$(ipcv worker.admit.dropped_stale); FULL=$(ipcv worker.reply.dropped_full)
    echo "  $1: $OUT; worker.admit.paused=$PAUSED paused_ms=$(ipcv worker.admit.paused_ms) dropped_stale=$STALE worker.reply.dropped_full=$FULL"
    stop_server
}

echo "== a router that sends about 1000 replies/s, $RATE queries/s for $SECS s (in time: answered within 1 s)"
run "A (admission off)" 0 || { echo "run_reply_admission_test: $PASS ok, $FAILS failed"; exit 1; }
IA=$(kv "$OUT" intime); LA=$(kv "$OUT" late)
[ "$LA" -gt "$IA" ] && ok "A: without the admission most answers are late ($LA late, $IA in time): the collapse is reproduced" \
    || bad "A: the collapse was not reproduced ($LA late, $IA in time): the test would not show the fix" "$OUT"
run "B (admission on)" 1 || { echo "run_reply_admission_test: $PASS ok, $FAILS failed"; exit 1; }
IB=$(kv "$OUT" intime); LB=$(kv "$OUT" late)
[ "$IB" -ge $((CAP * 6 / 10)) ] && ok "B: $IB answers in time, near what the router can send ($CAP)" || bad "B: only $IB answers in time (the router can send $CAP)" "$OUT"
[ "$IB" -ge $((IA * 2)) ] && ok "B: at least twice the in-time answers of A ($IB against $IA)" || bad "B: not twice A's in-time answers ($IB against $IA)" "$OUT"
[ $((LB * 10)) -le $((IB + LB)) ] && ok "B: few late answers ($LB of $((IB + LB)))" || bad "B: $LB of $((IB + LB)) answers late" "$OUT"
[ "${PAUSED:-0}" -gt 0 ] && ok "B: the worker stopped reading while its replies waited (worker.admit.paused=$PAUSED)" || bad "B: worker.admit.paused did not move" "$OUT"
[ "${FULL:-0}" = 0 ] && ok "B: no reply dropped at the queue to the router (worker.reply.dropped_full=0)" || bad "B: worker.reply.dropped_full=$FULL" "$OUT"

echo
echo "== router fairness: 2000 queries in 0.5 s to a router that sends about 1000 replies/s, the admission off"
run "C (a burst)" 0 4000 0.5 6 || { echo "run_reply_admission_test: $PASS ok, $FAILS failed"; exit 1; }
SC=$(kv "$OUT" sent); UC=$(kv "$OUT" unanswered)
[ "$SC" -ge 1900 ] && [ $((UC * 50)) -le "$SC" ] \
    && ok "C: the router read its queue to the end without a new event ($UC of $SC unanswered)" \
    || bad "C: $UC of $SC unanswered: the queue cut short after 4 batches was not read again" "$OUT"

echo
echo "run_reply_admission_test: $PASS ok, $FAILS failed"
[ "$FAILS" = 0 ]

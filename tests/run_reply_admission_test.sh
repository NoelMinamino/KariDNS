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
#   D  a forward zone (0.7 #402; the asynchronous threads, whose replies share the worker's queue to the router): RATE queries/s for 4 s for a forward
#      zone whose forwarder (tests/mock_alias_upstream.pl) answers at once, the admission on.  Before #402's fix the async replies were not counted by
#      the admission and piled up in the queue (measured: 36-44 % late, up to 3.5 s); now a program / forward query is dropped while the async
#      replies already waiting are 200 ms old: few late (at most 2 % of the answers), and the drops counted (worker.async.dropped_behind /
#      dropped_late > 0).
# The switches exist only in the test build (./karidns of make coverage, or ./karidns-evict): skipped without one.
# SKIP (exit 0, with the reason) without karidns, karictl, perl or the test build.  About 50 s.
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
MOCK_PID=""
cleanup() {
    set +e
    stop_server
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

PORT=$(kari_port 0 $((30000 + $$ % 4000)))
MPORT=$(kari_port 1 $((34000 + $$ % 4000)))   # (the forward zone's forwarder, part D)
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
snapv() { printf '%s\n' "$SNAP" | sed -n "s/^$1=//p" | head -1; }                                        # a line of the snapshot of run()
wsum() { printf '%s\n' "$SNAP" | awk -F= -v n="$1" '$1 ~ ("^ipcworker\\.[0-9]+\\." n "$") { t += $2 } END { print t + 0 }'; }   # the per-worker lines of one name, added up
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
zone "fw.test" { type forward; forwarders { 127.0.0.1 port $MPORT; }; };
EOF
chmod 644 "$T/karidns.conf"
: > "$T/upstream.data"                       # (every name: NOERROR without data, at once)
perl "$SCRIPT_DIR/mock_alias_upstream.pl" --port "$MPORT" --data "$T/upstream.data" > "$T/mock.log" 2>&1 &
MOCK_PID=$!

# run LABEL ADMIT [Q/S SECS WAIT [ZONE]]: a server with the slow router (ADMIT 0: the admission off), RATE q/s for SECS s (or the ones given), the
# client waiting WAIT s (4) after the last query, names under ZONE (example.test); sets OUT and the counters
run() {
    : > "$LOG"
    if [ "$2" = 0 ]; then export KARIDNS_TEST_REPLY_ADMIT=0; fi
    KARIDNS_TEST_ROUTER_REPLY_US=$ROUTER_US "$KARIDNS" -f "$T/karidns.conf" > "$LOG" 2>&1 &
    SERVER_PID=$!
    unset KARIDNS_TEST_REPLY_ADMIT
    i=0
    while kari_poll i 100; do
        ctl -t 5 ipcstats >/dev/null 2>&1 && break
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.2
        i=$((i + 1))
    done
    OUT=$(perl "$CLIENT" "$PORT" 5 1 1)
    if [ "$(kv "$OUT" intime)" != 5 ]; then bad "$1: the server does not answer" "$OUT
$(tail -5 "$LOG")"; stop_server; return 1; fi
    OUT=$(perl "$CLIENT" "$PORT" "${3:-$RATE}" "${4:-$SECS}" "${5:-4}" "${6:-example.test}")
    # (one snapshot: the totals and the per-worker lines read together, taken again until two in a row are equal: a drop that lands between the
    #  totals and the per-worker lines of one read, e.g. a late async task, would make the sums differ from the totals for a moment)
    _adm() { printf '%s\n' "$1" | grep -E '^ipc\.worker\.(admit|async|reply)\.|^ipcworker\.[0-9]+\.(admit_|async_dropped|reply_dropped)'; }   # (only these lines: other counters may move)
    SNAP=$(ctl ipcstats 2>/dev/null); _sn=0
    while kari_poll _sn 150; do _s2=$(ctl -t 5 ipcstats 2>/dev/null); [ "$(_adm "$_s2")" = "$(_adm "$SNAP")" ] && break; SNAP=$_s2; _sn=$((_sn + 1)); sleep 0.2; done
    PAUSED=$(snapv ipc.worker.admit.paused); STALE=$(snapv ipc.worker.admit.dropped_stale); FULL=$(snapv ipc.worker.reply.dropped_full)
    PMS=$(snapv ipc.worker.admit.paused_ms); ALATE=$(snapv ipc.worker.async.dropped_late); ABEHIND=$(snapv ipc.worker.async.dropped_behind)
    echo "  $1: $OUT; worker.admit.paused=$PAUSED paused_ms=$PMS dropped_stale=$STALE worker.reply.dropped_full=$FULL async.dropped_late=$ALATE async.dropped_behind=$ABEHIND"
    echo "      per worker: $(printf '%s\n' "$SNAP" | grep -E '^ipcworker\.[0-9]+\.(admit_|async_dropped|reply_dropped)' | tr '\n' ' ')"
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
# the per-worker lines add up to the totals
[ -n "$PAUSED" ] && [ "$(wsum admit_paused)" = "$PAUSED" ] && [ "$(wsum admit_paused_ms)" = "$PMS" ] && [ "$(wsum admit_dropped_stale)" = "$STALE" ] && [ "$(wsum reply_dropped_full)" = "$FULL" ] \
    && ok "B: ipcworker.<w>.admit_paused / admit_paused_ms / admit_dropped_stale / reply_dropped_full add up to the totals ($PAUSED / $PMS / $STALE / $FULL)" \
    || bad "B: the per-worker admission lines do not add up to the totals" "$SNAP"

echo
echo "== router fairness: 2000 queries in 0.5 s to a router that sends about 1000 replies/s, the admission off"
run "C (a burst)" 0 4000 0.5 6 || { echo "run_reply_admission_test: $PASS ok, $FAILS failed"; exit 1; }
SC=$(kv "$OUT" sent); UC=$(kv "$OUT" unanswered)
[ "$SC" -ge 1900 ] && [ $((UC * 50)) -le "$SC" ] \
    && ok "C: the router read its queue to the end without a new event ($UC of $SC unanswered)" \
    || bad "C: $UC of $SC unanswered: the queue cut short after 4 batches was not read again" "$OUT"

echo
echo "== a forward zone (asynchronous threads): $RATE queries/s for 4 s to the router that sends about 1000 replies/s, the admission on"
MOK=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    perl "$CLIENT" "$MPORT" 5 1 1 fw.test | grep -q 'intime=5' && { MOK=1; break; }
done
if [ -n "$MOK" ]; then
    run "D (forward zone)" 1 "$RATE" 4 4 fw.test || { echo "run_reply_admission_test: $PASS ok, $FAILS failed"; exit 1; }
    ID=$(kv "$OUT" intime); LD=$(kv "$OUT" late)
    [ "$ID" -ge $((1000000 / ROUTER_US * 4 * 4 / 10)) ] && ok "D: $ID forward answers in time" || bad "D: only $ID forward answers in time" "$OUT"
    [ $((LD * 50)) -le $((ID + LD)) ] && ok "D: few late forward answers ($LD of $((ID + LD)))" || bad "D: $LD of $((ID + LD)) forward answers late" "$OUT"
    [ $((${ALATE:-0} + ${ABEHIND:-0})) -gt 0 ] && ok "D: the forward queries that could not be answered in time were dropped and counted (dropped_late=$ALATE dropped_behind=$ABEHIND)" \
        || bad "D: no async drop counted (dropped_late=$ALATE dropped_behind=$ABEHIND)" "$OUT"
    [ "$(wsum async_dropped)" = "$((${ALATE:-0} + ${ABEHIND:-0}))" ] && [ "$(wsum admit_paused)" = "$PAUSED" ] \
        && ok "D: ipcworker.<w>.async_dropped adds up to dropped_late + dropped_behind ($(wsum async_dropped)) and admit_paused to its total" \
        || bad "D: the per-worker async_dropped ($(wsum async_dropped)) / admit_paused do not add up to the totals" "$SNAP"
else
    bad "D: the mock forwarder does not answer" "$(tail -5 "$T/mock.log")"
fi

echo
echo "run_reply_admission_test: $PASS ok, $FAILS failed"
[ "$FAILS" = 0 ]

#!/bin/sh
set -e

# ==============================================================================
# Signals sent to every karidns process (pkill -HUP karidns)
#
# SIGHUP, SIGUSR1 and SIGUSR2 terminate a process by default. karidns forks a
# connect broker, frontend routers and a backend; when one of them died, the
# manager stopped the whole server ("Child process N killed by signal 1").
# Verifies that after SIGHUP/SIGUSR1/SIGUSR2/SIGPIPE are sent to all processes:
#   1. every process is still alive (same PIDs) and the server still answers,
#   2. SIGHUP made the server reload exactly once (and not stop): the backend
#      reloads only on the manager's forward, not on its own copy (P5),
#   3. the same signals sent to the manager only also reload once and do not kill, and
#   4. SIGHUP sent to the backend alone is logged and ignored.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

[ -x "$ROOT_DIR/karidns" ] && [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" karidns dag

KARIDNS="$ROOT_DIR/karidns"
DAG="$ROOT_DIR/dag"

FAILED=0
PORT=$(kari_port 0 $((21000 + $$ % 8000)))
TMP_DIR="/tmp/signal_all_processes_test_$$"
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    kari_kill_tree "${SERVER_PID:-}"
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat > "$TMP_DIR/sig.example.zone" << 'EOF'
$TTL 300
@ IN SOA ns1.sig.example. hostmaster.sig.example. ( 2026090101 3600 600 86400 300 )
@   IN NS ns1.sig.example.
ns1 IN A 127.0.0.1
www IN A 192.0.2.1
EOF

cat > "$TMP_DIR/karidns.conf" << EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};
view "default" {
    match-clients { any; };
    zone "sig.example" {
        type master;
        file "$TMP_DIR/sig.example.zone";
    };
};
EOF

check() {
    if [ "$2" = ok ]; then echo "OK:   $1"; else echo "FAIL: $1"; FAILED=1; fi
}

answers() {
    "$DAG" +nohexdump +short +time=${1:-10} +tries=1 @127.0.0.1 -p "$PORT" www.sig.example A 2>/dev/null | grep -q '^192\.0\.2\.1$'
}

reloads() {
    grep -c "Configuration and zones reloaded successfully" "$TMP_DIR/karidns.log" || true
}

# wait_reloads N : wait (bounded) until the log has at least N reloads
wait_reloads() {
    _i=0
    while [ "$(reloads)" -lt "$1" ] && kari_poll _i 100; do sleep 0.1; _i=$((_i + 1)); done
    [ "$(reloads)" -ge "$1" ]
}

"$KARIDNS" -f "$TMP_DIR/karidns.conf" > "$TMP_DIR/karidns.log" 2>&1 &
SERVER_PID=$!

_i=0
while ! answers 1 && kari_poll _i 100; do sleep 0.1; _i=$((_i + 1)); done
if answers; then check "server answers before signals" ok; else check "server answers before signals" ng; fi

BEFORE=$(kari_conf_pids "$TMP_DIR/karidns.conf" | sort -n | tr '\n' ' ')
NPROC=$(echo "$BEFORE" | wc -w)
if [ "$NPROC" -ge 4 ]; then
    check "supervisor, broker, backend and routers are running ($NPROC)" ok
else
    check "supervisor, broker, backend and routers are running ($NPROC)" ng
fi
R0=$(reloads)

# 1. every signal to every process
for sig in HUP USR1 USR2 PIPE; do
    for p in $BEFORE; do kill -$sig "$p" 2>/dev/null || true; done
done
if wait_reloads $((R0 + 1)); then check "SIGHUP to all processes reloads" ok; else check "SIGHUP to all processes reloads" ng; fi
sleep 1
# P5: the backend gets SIGHUP directly and forwarded by the manager; it must reload once, not twice
if [ "$(reloads)" -eq $((R0 + 1)) ]; then
    check "SIGHUP to all processes reloads exactly once" ok
else
    check "SIGHUP to all processes reloads exactly once ($(($(reloads) - R0)) reloads)" ng
fi
AFTER=$(kari_conf_pids "$TMP_DIR/karidns.conf" | sort -n | tr '\n' ' ')
if [ "$BEFORE" = "$AFTER" ]; then check "no process died (same PIDs)" ok; else check "no process died (before: $BEFORE after: $AFTER)" ng; fi
if grep -q "killed by signal" "$TMP_DIR/karidns.log"; then check "no 'killed by signal' in the log" ng; else check "no 'killed by signal' in the log" ok; fi
if answers; then check "server answers after signals to all processes" ok; else check "server answers after signals to all processes" ng; fi

# 2. the same signals to the manager only
R1=$(reloads)
kill -HUP $SERVER_PID
kill -USR1 $SERVER_PID
kill -USR2 $SERVER_PID
if wait_reloads $((R1 + 1)); then check "SIGHUP to the manager reloads" ok; else check "SIGHUP to the manager reloads" ng; fi
if kill -0 $SERVER_PID 2>/dev/null && answers; then
    check "manager alive and answering after HUP/USR1/USR2" ok
else
    check "manager alive and answering after HUP/USR1/USR2" ng
fi
sleep 1
if [ "$(reloads)" -eq $((R1 + 1)) ]; then check "SIGHUP to the manager reloads exactly once" ok; else check "SIGHUP to the manager reloads exactly once" ng; fi

# 3. SIGHUP to the backend only is not a reload request (only the manager's forward is)
BACKEND_PID=$(sed -n 's/.*Forwarding to backend process \([0-9][0-9]*\).*/\1/p' "$TMP_DIR/karidns.log" | tail -1)
if [ -n "$BACKEND_PID" ]; then
    R2=$(reloads)
    kill -HUP "$BACKEND_PID"
    _i=0
    while ! grep -q "sent to the backend directly is ignored" "$TMP_DIR/karidns.log" && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done
    if grep -q "sent to the backend directly is ignored" "$TMP_DIR/karidns.log" && [ "$(reloads)" -eq "$R2" ]; then
        check "SIGHUP to the backend only is logged and ignored" ok
    else
        check "SIGHUP to the backend only is logged and ignored" ng
    fi
    if kill -0 "$BACKEND_PID" 2>/dev/null && answers; then check "backend alive after direct SIGHUP" ok; else check "backend alive after direct SIGHUP" ng; fi
else
    check "backend PID found in the manager's forwarding log line" ng
fi

if [ $FAILED -ne 0 ]; then
    echo "--- karidns.log tail ---"
    tail -20 "$TMP_DIR/karidns.log"
    exit 1
fi
echo "ALL TESTS PASSED"

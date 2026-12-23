#!/bin/sh
set -e

# ==============================================================================
# SIGTERM with the control socket on any descriptor number (0.7 review core#1)
#
# The Backend's control thread watches the control socket (EVFILT_READ, ident =
# its fd) and SIGTERM / SIGINT / SIGHUP (EVFILT_SIGNAL, ident = the signal
# number) on one kqueue.  The control socket's branch matched the ident alone,
# so with the socket on fd 15 (1 worker: `cpuset -l 0` or worker-threads 1)
# SIGTERM was taken for an accept: the Backend ignored the manager's SIGTERM
# and was killed after 10 s ("did not stop; killing it").
# For a few layouts (1 and 2 workers, the files in one directory or not) the
# test starts karidns with a control channel, sends SIGTERM to the manager and
# checks that every process is gone within 5 s and that the Backend logged
# that it took the signal.  It says which descriptor the control socket had (procstat);
# at least one layout must put it on fd 15 (the case of the review), or the
# test fails: the layouts below would need adjusting to the code.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

[ -x "$ROOT_DIR/karidns" ] && [ -x "$ROOT_DIR/dag" ] || kari_make -C "$ROOT_DIR" karidns dag

KARIDNS="$ROOT_DIR/karidns"
DAG="$ROOT_DIR/dag"

FAILED=0
PORT=$(kari_port 0 $((22000 + $$ % 8000)))
TMP_DIR="/tmp/ctlfd_$$"            # (short: the control socket's path must fit in sun_path)
rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR/z"
SERVER_PID=""

cleanup() {
    set +e
    kari_kill_tree "${SERVER_PID:-}"
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

check() {
    if [ "$2" = ok ]; then echo "OK:   $1"; else echo "FAIL: $1"; FAILED=1; fi
}

SECRET=$(openssl rand -base64 32)
printf '$TTL 300\n@ IN SOA ns1.sigfd.example. h.sigfd.example. ( 1 3600 900 604800 300 )\n@ IN NS ns1.sigfd.example.\nns1 IN A 192.0.2.1\n' > "$TMP_DIR/e.db"
cp "$TMP_DIR/e.db" "$TMP_DIR/z/e.db"

answers() {
    "$DAG" +nohexdump +short +time=${1:-10} +tries=1 @127.0.0.1 -p "$PORT" ns1.sigfd.example A 2>/dev/null | grep -q '^192\.0\.2\.1$'
}

# the descriptor of the control socket in the Backend (procstat -f: a socket (type s) whose name is the one it was bound with: ctl.sock,
# bindat() relative to the directory), "" when not found
ctl_fd() {
    for p in $(kari_conf_pids "$TMP_DIR/$1.conf"); do
        _f=$(procstat -f "$p" 2>/dev/null | awk '$4 == "s" && /ctl\.sock/ && $3 ~ /^[0-9]+$/ {print $3; exit}')
        if [ -n "$_f" ]; then echo "$_f"; return; fi
    done
}

SAW15=0
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT='user "nobody"; group "nobody";'   # (as root the server must drop privileges)
# run NAME OPTIONS ZONEFILE
run() {
    printf 'options { port %s; bind-address { 127.0.0.1; }; %s %s };\ncontrol-channel { socket "%s/ctl.sock"; algorithm hmac-sha256; secret "%s"; };\nzone "sigfd.example" { type master; file "%s"; };\n' \
        "$PORT" "$USER_OPT" "$2" "$TMP_DIR" "$SECRET" "$3" > "$TMP_DIR/$1.conf"
    chmod 600 "$TMP_DIR/$1.conf"
    "$KARIDNS" -f "$TMP_DIR/$1.conf" > "$TMP_DIR/$1.log" 2>&1 &
    SERVER_PID=$!
    _i=0
    while ! answers 1 && kari_poll _i 100; do sleep 0.1; _i=$((_i + 1)); done
    if ! answers; then
        check "$1: the server answers" ng
        kari_log_tail "$TMP_DIR/$1.log"
        kari_kill_tree "$SERVER_PID"
        SERVER_PID=""
        return
    fi
    FD=$(ctl_fd "$1")
    [ "$FD" = 15 ] && SAW15=1
    PIDS=$(kari_conf_pids "$TMP_DIR/$1.conf" | tr '\n' ' ')
    kill -TERM "$SERVER_PID"
    _i=0
    while kill -0 "$SERVER_PID" 2>/dev/null && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        check "$1 (control socket fd ${FD:-?}): the manager is gone within 5 s of SIGTERM" ng
    else
        check "$1 (control socket fd ${FD:-?}): the manager is gone within 5 s of SIGTERM" ok
    fi
    _left=""
    for p in $PIDS; do kill -0 "$p" 2>/dev/null && _left="$_left $p"; done
    if [ -z "$_left" ]; then check "$1: no karidns process is left" ok; else check "$1: no karidns process is left (left:$_left)" ng; fi
    # (the manager logs "did not stop" only after 10 s, later than the 5 s above: the Backend's own line says that it took the signal)
    if grep -q "\[Backend\] Received signal 15; shutting down" "$TMP_DIR/$1.log"; then
        check "$1: the Backend took SIGTERM for the signal (its 'Received signal 15' line)" ok
    else
        check "$1: the Backend took SIGTERM for the signal (its 'Received signal 15' line)" ng
        kari_log_tail "$TMP_DIR/$1.log"
    fi
    kari_kill_tree "$SERVER_PID"
    SERVER_PID=""
    rm -f "$TMP_DIR/ctl.sock"
}

run w1fe 'pid-file "none"; worker-threads 1; router-threads 1; udp-receive frontend;' "$TMP_DIR/e.db"
run w1 'pid-file "none"; worker-threads 1; router-threads 1;' "$TMP_DIR/e.db"
run w1sub 'pid-file "none"; worker-threads 1; router-threads 1;' "$TMP_DIR/z/e.db"
run w1nonotify 'pid-file "none"; worker-threads 1; router-threads 1; notify no;' "$TMP_DIR/e.db"
run w2 'pid-file "none"; worker-threads 2; router-threads 1;' "$TMP_DIR/e.db"

if command -v procstat >/dev/null 2>&1; then
    if [ $SAW15 -eq 1 ]; then check "a layout put the control socket on fd 15 (SIGTERM's number)" ok
    else check "a layout put the control socket on fd 15 (SIGTERM's number): adjust the layouts" ng; fi
fi

if [ $FAILED -ne 0 ]; then exit 1; fi
echo "ALL TESTS PASSED"

#!/bin/sh
# run_child_sup_test.sh - the helper programs of the manager in a running server (0.8 A3; dns_child_sup.c, main() in dns_server_core.c).
#
# karidns-childtest is karidns with one helper more (tests/child_sup_server.c), the program is a copy of test_child_sup.
# 1. what the helper needs is checked before the server is a daemon (refused, exit status 1), and its sockets are made before the forks
# 2. no other process of the server keeps a descriptor of the helper: neither the routers nor the broker, and the Backend only its own end
# 3. an end of the program is not the end of the server: started again, while queries are answered; a flood of messages does not stop the manager
# 4. the stop: the program is ended and collected, its exit status does not count, and one that ignores SIGTERM is killed
# 5. restart-on-crash: the program is gone before the new image binds its port, and is started again by it
# 6. karidns without a helper has no trace of all this
# Root or not.  FreeBSD only.  About 25 seconds.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: the server runs on FreeBSD only"; exit 0; }
KARIDNS=${KARIDNS_CHILDTEST_BIN:-$ROOT/karidns-childtest}
HELPER=${HELPER:-$ROOT/test_child_sup}
[ -x "$KARIDNS" ] && [ -x "$HELPER" ] && [ -x "$ROOT/karidns" ] && [ -x "$ROOT/dag" ] || { echo "SKIP: karidns-childtest, test_child_sup, karidns or dag is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_child.XXXXXX") || exit 1
T=$(cd "$T" && pwd -P)
chmod 755 "$T"
SRV=""
cleanup() {
    [ -n "$SRV" ] && kari_kill_tree "$SRV" 2>/dev/null
    kari_kill_conf "$T/k.conf" k.conf.$$ 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
trap "exit 130" INT TERM
ulimit -c 0
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -25 | sed 's/^/         /'; }
check() { _c_t=$1; shift; if "$@"; then ok "$_c_t"; else bad "$_c_t" "$(tail -n 15 "$LOG" 2>/dev/null)"; fi; }

PORT=$(kari_port 0)
KARIDNS_CHILDTEST_PORT=$(kari_port 1 $((PORT + 1)))
KARIDNS_CHILDTEST=$T/h
export KARIDNS_CHILDTEST KARIDNS_CHILDTEST_PORT
mkdir "$T/h" "$T/run"
cp "$HELPER" "$T/h/prog"; chmod 755 "$T/h" "$T/h/prog"
printf '$ORIGIN example.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' > "$T/ex.zone"
U=""; [ "$(id -u)" = 0 ] && U='user "nobody"; group "nobody";'
conf() {
    cat > "$T/k.conf" <<EOC
options { $U listen-on { 127.0.0.1; }; port $PORT; router-threads 2; pid-file "$T/run/k.pid"; $1 };
zone "example.test" { type primary; file "$T/ex.zone"; };
EOC
}
chmod 644 "$T/ex.zone"
conf ""
mode() { echo "$1" > "$T/h/mode"; }
answers() { [ "$("$ROOT/dag" @127.0.0.1 -p "$PORT" www.example.test A +short +time=2 +tries=1 2>/dev/null)" = 192.0.2.10 ]; }
wait_for() { _w=$1; shift; _i=0; while [ $_i -lt $((_w * 10)) ]; do "$@" && return 0; sleep 0.1; _i=$((_i + 1)); done; return 1; }
# helper: the PID of the running program, a child of the manager
helper() { pgrep -P "$SRV" -f "^test-helper --child"; }
one_helper() { [ "$(helper | wc -l | tr -d ' ')" = 1 ]; }
other_helper() { one_helper && [ "$(helper)" != "$1" ]; }
start() { LOG=$1; "$KARIDNS" -f -c "$T/k.conf" > "$LOG" 2>&1 & SRV=$!; wait_for 15 answers; }
ended() {
    _e=0; while [ $_e -lt $(($1 * 10)) ] && kari_alive "$SRV"; do sleep 0.1; _e=$((_e + 1)); done
    kari_alive "$SRV" && return 1
    wait "$SRV"; RC=$?; SRV=""
}
no_program() { ! pgrep -f "^test-helper --child .*--manager-pid $1\$" > /dev/null; }
has() { grep -q -- "$1" "$2"; }
count_is() { [ "$(grep -c -- "$1" "$2")" -eq "$3" ]; }
kid() { for _k in $(pgrep -P "$SRV"); do procstat -t "$_k" 2>/dev/null | awk 'NR > 1 { print $4 }' | grep -qx -- "$1" && { echo "$_k"; return 0; }; done; return 1; }
RC=""

echo "=== 1. a start that the helper refuses ==="
mode run
: > "$T/h/refuse"
LOG=$T/0.log; "$KARIDNS" -c "$T/k.conf" > "$LOG" 2>&1; rc=$?       # (as a daemon: the reason must reach the terminal)
[ $rc = 1 ] && has "Refusing to start: the test helper does not want $T/k.conf" "$LOG" && ok "refused before the server is a daemon" || bad "exit status $rc" "$(cat "$LOG")"
rm -f "$T/h/refuse"
chmod 666 "$T/h/prog"
"$KARIDNS" -c "$T/k.conf" > "$LOG" 2>&1; rc=$?
[ $rc = 1 ] && has "Refusing to start: test-helper '$T/h/prog' " "$LOG" && ok "a program that cannot be used is a refused start" || bad "exit status $rc" "$(cat "$LOG")"
chmod 755 "$T/h/prog"
: > "$T/h/openfail"
timeout 20 "$KARIDNS" -f -c "$T/k.conf" > "$LOG" 2>&1; rc=$?
[ $rc = 1 ] && has "the test helper has no sockets" "$LOG" && ! has "\[Backend\]" "$LOG" && ok "sockets that cannot be made: no server" || bad "exit status $rc" "$(cat "$LOG")"
rm -f "$T/h/openfail"
[ -e "$T/run/k.pid" ] && bad "the PID file is left" || ok "no PID file is left"

echo "=== 2. the running server ==="
check "the server answers" start "$T/1.log"
check "the program runs" kari_wait_log "$LOG" "\[HELPER\] \[KID\] up" 10
H=$(helper)
[ -n "$H" ] && ok "it is a child of the manager (pid $H)" || bad "no program" "$(ps -axo pid,ppid,command | grep "[t]est-helper")"
[ "$(ps -o user= -p "$H" | tr -d ' ')" = "$([ "$(id -u)" = 0 ] && echo nobody || id -un)" ] && ok "as the run user" || bad "user $(ps -o user= -p "$H")"
# who has a descriptor of the helper: its files by kari_has_file, its UDP socket by the address that procstat gives
holds() { procstat -f "$1" 2>/dev/null | grep -q -- "$2"; }
UDP="UDP *127.0.0.1:$KARIDNS_CHILDTEST_PORT "
kari_has_file "$SRV" "$T/h/mgr.mark" && kari_has_file "$SRV" "$T/h/init.mgr.mark" && ! kari_has_file "$SRV" "$T/h/be.mark" && holds "$SRV" "$UDP" && ok "the manager has its descriptors, and not the Backend's" || bad "the manager's descriptors" "$(procstat -f "$SRV"; fstat -p "$SRV")"
B=$(kid kd-backend); n=0
for k in $(pgrep -P "$SRV"); do
    [ "$k" = "$H" ] && continue
    n=$((n + 1)); w=0
    if kari_has_file "$k" "$T/h/mgr.mark" || kari_has_file "$k" "$T/h/init.mgr.mark" || holds "$k" "$UDP"; then bad "process $k ($(procstat -t "$k" | awk 'NR == 2 { print $4 }')) has a descriptor of the manager" "$(procstat -f "$k")"; w=1; fi
    if [ "$k" = "$B" ]; then kari_has_file "$k" "$T/h/be.mark" || { bad "the Backend lacks its end" "$(procstat -f "$k"; fstat -p "$k")"; w=1; }
    elif kari_has_file "$k" "$T/h/be.mark"; then bad "process $k ($(procstat -t "$k" | awk 'NR == 2 { print $4 }')) has the Backend's end" "$(procstat -f "$k")"; w=1; fi
done
[ $n = 4 ] && [ $w = 0 ] && ok "the Backend, the broker and the routers keep nothing that is not theirs ($n processes)" || bad "$n processes"
holds "$H" "$UDP" && ! kari_has_file "$H" "$T/h/mgr.mark" && ! kari_has_file "$H" "$T/h/init.mgr.mark" && ! kari_has_file "$H" "$T/h/be.mark" && ok "the program has what it was given" || bad "the program's descriptors" "$(procstat -f "$H")"

echo "=== 3. the program ends ==="
kill -9 "$H"
check "killed: the log says so" kari_wait_log "$LOG" "\[Manager\] (test.helper.stopped) test-helper (pid $H) killed by signal 9" 10
check "...and when it is started again" has "Starting test-helper again in 1 s" "$LOG"
check "the server answers meanwhile" answers
check "it is started again" wait_for 15 other_helper "$H"
mode flood
H=$(helper); kill -9 "$H"
check "a program that floods its messages" kari_wait_log "$LOG" "of the test helper's output were not logged" 20
F0=$(wc -l < "$LOG"); S0=$(date +%s); n=0; for i in 1 2 3 4 5 6 7 8 9 10; do answers && n=$((n + 1)); sleep 0.2; done
F1=$(wc -l < "$LOG"); MOST=$((($(date +%s) - S0 + 3) * 110))       # (50 lines a second of errors, 50 of the rest, and what is said about the others)
[ $n = 10 ] && ok "10 queries of 10 are answered" || bad "$n queries of 10 are answered"
[ $((F1 - F0)) -lt $MOST ] && ok "$((F1 - F0)) lines meanwhile" || bad "$((F1 - F0)) lines of the log, expected at most $MOST"
kill -HUP "$SRV"
check "the manager takes its signals" kari_wait_log "$LOG" "Received SIGHUP. Forwarding" 10
mode run
H=$(helper); kill -9 "$H"
check "it runs as before" wait_for 15 other_helper "$H"

echo "=== 4. the stop ==="
P=$SRV
kill -TERM "$SRV"
check "SIGTERM ends the server" ended 20
[ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"
check "the program was collected" has "the test helper is collected" "$LOG"
has "did not stop" "$LOG" && bad "the program was killed, not asked" "$(tail -5 "$LOG")" || ok "it was asked to end, not killed"
no_program "$P" && ok "no program is left" || bad "a program is left"
mode deaf
check "a program that ignores SIGTERM" start "$T/2.log"
check "...runs" kari_wait_log "$LOG" "\[HELPER\] \[KID\] up" 10
P=$SRV
kill -TERM "$SRV"; sleep 1; kill -TERM "$SRV"        # (the second one: at once, not after 10 s)
check "the server ends all the same" ended 20
[ "$RC" = 0 ] && has "test-helper (pid .*) did not stop; killing it" "$LOG" && ok "the program was killed, exit status 0" || bad "exit status $RC" "$(tail -5 "$LOG")"
no_program "$P" && ok "no program is left" || bad "a program is left"
mode "exit 3"
check "a program that ends with an error" start "$T/3.log"
check "...says its status" kari_wait_log "$LOG" "test-helper (pid .*) exited (status=3)" 10
check "...the server answers" answers
kill -TERM "$SRV"
check "SIGTERM while a start waits" ended 20
[ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"

echo "=== 5. restart-on-crash ==="
mode run
conf "restart-on-crash yes;"
check "the server answers" start "$T/4.log"
check "the program runs" kari_wait_log "$LOG" "\[HELPER\] \[KID\] up" 10
H=$(helper); P=$SRV
kill -SEGV "$(kid kd-router1)"
check "a router crashed: the restart is announced" kari_wait_log "$LOG" "the server starts again in 1 s" 20
kari_alive "$H" && bad "the program is alive while the server waits" || ok "the program is gone before the wait"
a=$(grep -n "the test helper is collected" "$LOG" | head -1 | cut -d: -f1); b=$(grep -n "the server starts again" "$LOG" | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] && ok "collected first" || bad "the order: collected in line '$a', the restart in line '$b'"
check "the new image" kari_wait_log "$LOG" "Restarted after a crash" 20
check "...has the port, and starts the program" kari_wait_log "$LOG" "\[HELPER\] \[KID\] up" 20 2
check "...once" one_helper
check "...and answers" wait_for 15 answers
kill -TERM "$SRV"
check "the end" ended 20
no_program "$P" && ok "no program is left" || bad "a program is left"

echo "=== 6. karidns itself ==="
conf ""
KARIDNS=$ROOT/karidns
: > "$T/h/refuse"
check "the server answers" start "$T/5.log"
[ -z "$(helper)" ] && ! has "helper" "$LOG" && [ "$(pgrep -P "$SRV" | wc -l | tr -d ' ')" = 4 ] && ok "no program, no line, four children" || bad "a trace of a helper" "$(grep helper "$LOG"; pgrep -lP "$SRV")"
kill -TERM "$SRV"
check "the end" ended 20
[ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"

echo; echo "=== run_child_sup_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

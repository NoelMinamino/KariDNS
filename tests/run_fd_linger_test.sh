#!/bin/sh
# run_fd_linger_test.sh - descriptors that somebody sends to karidns on a unix socket do not hold it up (0.8; src/server/core/dns_fd_guard.h).
#
# What a unix socket brings besides data is closed by the kernel in the thread that reads, and that close() can wait; dns_fd_guard.h says how the server deals with it.
# 1. the control socket: karictl is answered, a reload works, and the stop works without a SIGKILL while connections wait to be accepted
# 2. dnstap: the server starts and stops, whatever the collector sends
# 3. the database loader (root only): after one that misbehaves the Backend talks to the next one
# 4. a Backend that has to be killed ends with the SIGKILL
# 5. a Backend whose manager was killed ends
# The process that reads is stopped (SIGSTOP) while something is sent, so that the last close() of the socket is always the one of karidns (tests/fd_linger.c).  The limits are far below
# the linger and far above what a loaded host needs; whether the stop took a SIGKILL is read from the log, not from the clock.
# Root or not (3 needs root).  FreeBSD only.  About 30 seconds.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: the server runs on FreeBSD only"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT/karidns}
case "$KARIDNS" in /*) ;; *) KARIDNS=$PWD/$KARIDNS ;; esac
[ -x "$KARIDNS" ] && [ -x "$ROOT/dag" ] && [ -x "$ROOT/karictl" ] || { echo "SKIP: karidns, dag or karictl is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_linger.XXXXXX") || exit 1
T=$(cd "$T" && pwd -P)
chmod 755 "$T"
SRV=""; PEER=""; HELD=""
cleanup() {
    let_go; [ -n "$PEER" ] && kill "$PEER" 2>/dev/null
    [ -n "$SRV" ] && { kill -CONT $(pgrep -P "$SRV") 2>/dev/null; kari_kill_tree "$SRV" 2>/dev/null; }
    kari_kill_conf "$T/k.conf" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
trap "exit 130" INT TERM
ulimit -c 0
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -15 | sed 's/^/         /'; }

${CC:-cc} -O1 -Wall -I"$DIR" -o "$T/linger" "$DIR/fd_linger.c" 2> "$T/cc.log" || { echo "SKIP: tests/fd_linger.c does not compile"; cat "$T/cc.log"; exit 0; }
LINGER=150                                 # longer than every limit below
MOST=40                                    # seconds, for everything that has to work meanwhile
"$T/linger" peer > "$T/peer" & PEER=$!
i=0; while [ ! -s "$T/peer" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
PP=$(cat "$T/peer"); [ -n "$PP" ] || { bad "no peer"; exit 1; }

PORT=$(kari_port 0)
SECRET="ZmQtbGluZ2VyLXRlc3Qta2V5LTAwMDAwMDAwMDAwMDAw"
mkdir "$T/run" "$T/lo"
printf '$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' > "$T/ex.zone"; chmod 644 "$T/ex.zone"
printf 'key "ctl" { algorithm hmac-sha256; secret "%s"; };\n' "$SECRET" > "$T/ctl.conf"; chmod 600 "$T/ctl.conf"
IS_ROOT=0; U=""; AG=""; AS=""
if [ "$(id -u)" = 0 ]; then                # the client: a user of the allow-group, neither root nor the run user
    IS_ROOT=1; U='user "www"; group "www";'; AG='allow-group "nobody";'; AS="su -m nobody -c"
fi
conf() {                                   # conf OPTIONS [OTHER-STATEMENTS]
    cat > "$T/k.conf" <<EOC
options { $U listen-on { 127.0.0.1; }; port $PORT; router-threads 1; worker-threads 2; pid-file "$T/run/k.pid"; $1 };
control-channel { socket "$T/run/c.sock"; secret "$SECRET"; $AG };
zone "example.test" { type primary; file "$T/ex.zone"; };
${2:-}
EOC
}
ctl() { timeout $((MOST + 5)) "$ROOT/karictl" -t $MOST -s "$T/run/c.sock" -c "$T/ctl.conf" "$@" 2>&1; }
answers() { [ "$("$ROOT/dag" @127.0.0.1 -p "$PORT" www.example.test A +short +time=1 +tries=1 2>/dev/null)" = 192.0.2.10 ]; }
up() { _s=$(date +%s); while [ $(($(date +%s) - _s)) -lt $MOST ]; do answers && return 0; sleep 0.1; done; return 1; }
launch() { LOG=$1; "$KARIDNS" -f -c "$T/k.conf" > "$LOG" 2>&1 & SRV=$!; }
start() { launch "$1"; up; }
# until_ COMMAND...: true within MOST seconds
until_() { _u=$(date +%s); while [ $(($(date +%s) - _u)) -lt $MOST ]; do "$@" && return 0; sleep 0.1; done; return 1; }
backend() { B=$(for k in $(pgrep -P "$SRV"); do procstat -t "$k" 2>/dev/null | grep -q kd-control && echo "$k"; done); [ -n "$B" ]; }
stopped() { case "$(ps -o stat= -p "$B")" in T*) return 0 ;; esac; return 1; }
hold() { until_ backend && kill -STOP "$B" && until_ stopped || { bad "the Backend cannot be stopped" "$(ps -axo pid,ppid,stat,command | grep "[k]aridns.*$T")"; return 1; }; }
go_on() { kill -CONT "$B"; }
gone() { ! kill -0 "$B" 2>/dev/null || [ "$(ps -o stat= -p "$B" | cut -c1)" = Z ]; }
# ended: the server has ended by itself, and no process of it is left
srv_gone() { ! kari_alive "$SRV"; }
none_left() { ! ps -axo stat,command | grep -v '^Z' | grep -q -- "[k]aridns.* -c $T/k.conf"; }
ended() { until_ srv_gone || return 1; wait "$SRV"; SRV=""; until_ none_left; }
asked() { ended && ! grep -q "did not stop; killing it" "$LOG"; }
left() { tail -4 "$LOG"; ps -axo pid,stat,wchan,command | grep "[k]aridns.*$T"; }
# hostile N [stay]: N connections to the control socket, a descriptor in each, while the Backend is stopped (stay: it is left so)
hostile() {
    : > "$T/held"
    hold || return 1
    if [ $IS_ROOT = 1 ]; then $AS "exec '$T/linger' send $PP $LINGER '$T/run/c.sock' $1" > "$T/held" 2>&1 & else "$T/linger" send "$PP" $LINGER "$T/run/c.sock" "$1" > "$T/held" 2>&1 & fi
    HELD=$!
    until_ grep -q "^sent $1\$" "$T/held" || { bad "the client could not send its descriptors" "$(cat "$T/held")"; go_on; return 1; }
    [ "${2:-}" = stay ] || go_on
}
# (su stays the parent of what it runs; with SIGKILL, and again: its own exit could wait too)
let_go() {
    while [ -n "$HELD" ] && kari_alive "$HELD"; do pkill -9 -P "$HELD"; kill -9 "$HELD" 2>/dev/null; sleep 0.1; done
    [ -n "$HELD" ] && wait "$HELD" 2>/dev/null; HELD=""
}

echo "=== 1. the control socket ==="
conf ""
start "$T/1.log" && ok "the server answers" || { bad "no server" "$(cat "$T/1.log")"; exit 1; }
hostile 1 && ok "a client without a key sent a descriptor$([ $IS_ROOT = 1 ] && echo ' (user nobody, of the allow-group)')"
out=$(ctl status) && ok "karictl status is answered" || bad "karictl status" "$out"
out=$(ctl reload); case "$out" in OK*) ok "a reload works" ;; *) bad "karictl reload" "$out" ;; esac
until_ answers && ok "queries are answered" || bad "no answer"
let_go; hostile 100 stay
kill -TERM "$SRV"
until_ grep -q "Received termination signal" "$LOG"; sleep 1      # (the Backend, which is stopped, has its SIGTERM: it finds that and the connections together, and takes 64 of them at most)
go_on
asked && ok "SIGTERM ends the server, no process had to be killed" || bad "the server did not end by itself" "$(left)"
let_go
[ -n "$SRV" ] && exit 1

echo "=== 2. dnstap ==="
"$T/linger" collector "$PP" $LINGER "$T/tap.sock" "$T/tap.go" > "$T/tap" 2>&1 & HELD=$!
until_ grep -q listening "$T/tap"
conf "" "dnstap { socket \"$T/tap.sock\"; };"
launch "$T/2.log"
until_ grep -q '^ready' "$T/tap" || bad "the server did not come to the collector" "$(cat "$T/tap" "$LOG")"
hold; : > "$T/tap.go"
until_ grep -q '^sent' "$T/tap" && ok "a collector sent a descriptor" || bad "the collector sent nothing" "$(cat "$T/tap")"
go_on
up && ok "the server starts" || bad "no answer within $MOST s" "$(cat "$LOG")"
kill -TERM "$SRV"
asked && ok "SIGTERM ends the server" || bad "the server did not end by itself" "$(left)"
let_go
[ -n "$SRV" ] && exit 1

echo "=== 3. the streams of the database loader ==="
if [ $IS_ROOT = 0 ]; then
    echo "  (SKIP: the loader runs as another user, which needs root)"
elif [ ! -x "$ROOT/fake_dbloader" ]; then
    echo "  (SKIP: fake_dbloader is not built)"
else
    cp "$ROOT/fake_dbloader" "$T/lo/fake"
    printf '#!/bin/sh\nexec "%s/lo/fake" -s 3 good\n' "$T" > "$T/lo/good"
    ${CC:-cc} -O1 -Wall -I"$DIR" -DHOSTILE_DIR="\"$T/lo\"" -DREAL_LOADER="\"$T/lo/good\"" -o "$T/lo/karidns-dbloader" "$DIR/fd_linger.c" || bad "the hostile loader does not compile"
    chmod 755 "$T/lo" "$T/lo"/*; chown -R 0:0 "$T/lo"
    for fd in 3 4; do
        echo "$fd $PP $LINGER" > "$T/lo/fd"; chmod 644 "$T/lo/fd"
        conf "database { driver sqlite3; database-file \"$T/none.db\"; loader-user \"nobody\"; loader-path \"$T/lo/karidns-dbloader\"; };"
        rm -f "$T/lo/go"
        start "$T/3$fd.log" || bad "no server" "$(cat "$LOG")"
        until_ grep -q "HOSTILE: ready" "$LOG" || bad "the loader was not started" "$(tail -5 "$LOG")"
        hold; : > "$T/lo/go"
        until_ grep -q "HOSTILE: a descriptor on $fd: sent" "$LOG" && ok "a loader sent a descriptor on its stream $fd" || bad "nothing was sent on $fd" "$(tail -5 "$LOG")"
        rm -f "$T/lo/fd"; go_on
        until_ grep -q "\[DB\] batch 1 complete" "$LOG" && ok "the Backend reads what the next loader sends" || bad "the next loader was not heard within $MOST s" "$(tail -8 "$LOG")"
        kill -TERM "$SRV"
        asked && ok "SIGTERM ends the server" || { bad "the server did not end by itself" "$(left)"; exit 1; }
    done
fi

echo "=== 4. a Backend that is killed ==="
conf ""
start "$T/4.log" || bad "no server" "$(cat "$T/4.log")"
hostile 3 stay && ok "the Backend (pid $B) is stopped, with descriptors in its sockets"
kill -TERM "$SRV"
sleep 0.5; kill -TERM "$SRV"              # (a second one: the SIGKILL comes at once, not after 10 s)
ended && ok "the SIGKILL ends it" || bad "a process is left" "$(left)"
grep -q "giving up waiting" "$LOG" && bad "the manager gave up" "$(tail -3 "$LOG")" || ok "the manager did not give up"
let_go
[ -n "$SRV" ] && exit 1

echo "=== 5. the manager is killed ==="
start "$T/5.log" || bad "no server" "$(cat "$T/5.log")"
hostile 80 stay
kill -9 "$SRV"; wait "$SRV" 2>/dev/null; SRV=""
go_on
until_ gone && ok "the Backend ends" || { bad "the Backend is left" "$(left)"; kill -9 "$B"; sleep 0.2; kill -9 "$B"; }
until_ none_left && ok "no process is left" || bad "a process is left" "$(left)"
let_go

echo; echo "fd linger: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]

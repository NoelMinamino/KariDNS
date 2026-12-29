#!/bin/sh
# run_ctrl_supervisor_test.sh - the two processes of the remote control channel under the manager of karidns (0.8 B1; docs/kdctl1-spec.md 14).
#   A  who they are: users, nice, capability mode, no core file, their descriptors; no other process of the server has the UDP port or the admin socket open
#   B  one is killed: both start again, the wait doubles, UDP and TCP miss nothing; the manager is stopped: the channel goes on; the manager is killed: nothing stays
#   C  a reload changes allow-from, the ceiling and the rate without a restart; what needs a restart says so; a file with an error changes nothing
#   D  restart-on-crash: the Backend dies, the server comes up with the same peers, also with a user of remote-control that is wrong by then; a program that cannot do the cryptography (exit 78): DNS goes on
#   E  the sandbox: no call that capability mode refuses, no path that is looked up from the root after cap_enter() (karidns-ctrl) and chroot() (karidns-ctrl-tx) (ktrace on the test build, in which such a call is fatal too);
#      the programs that are shipped have no test hook
# SKIP (exit 0, with the reason) without FreeBSD or root.  With an OpenSSL without ML-KEM (FreeBSD 14) only this is looked at: the channel stays down, and DNS goes on.  About 60 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"; TXTEST="${TXTEST:-$ROOT/karidns-ctrl-tx-test}"
NOPQ=""; ctrl_need NOPQ
[ -x "$CTRLTEST" ] && [ -x "$TXTEST" ] || kari_make -C "$ROOT" karidns-ctrl-test karidns-ctrl-tx-test >/dev/null || exit 1
FAILS=0; CHECKS=0; ASK=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
finish() { set +e; [ -n "$ASK" ] && kill "$ASK" 2>/dev/null; ctrl_cleanup; }
trap finish EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
dns_ok() { "$DAG" @127.0.0.1 -p "$P" www.ex.test A +short +tries=1 +time=2 ${1:-} 2>/dev/null | grep -q '^192.0.2.80$'; }
hello() { echo '{"id":"1","op":"hello"}' | ctrl_call web1 "$@" > "$W/call.out" 2>&1; }
# up PID: another karidns-ctrl than PID serves
up() { _i=0; while { [ "$(ctrl_pid karidns-ctrl)" = "$1" ] || [ -z "$(ctrl_pid karidns-ctrl)" ] || ! remote show > /dev/null 2>&1; } && [ $_i -lt 300 ]; do sleep 0.1; _i=$((_i + 1)); done; [ $_i -lt 300 ]; }
shown() { _i=0; while [ "$(ctrl_show "$1")" != "$2" ] && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done; [ "$(ctrl_show "$1")" = "$2" ]; }

if [ -n "$NOPQ" ]; then        # FreeBSD 14 without the package: the real program with an OpenSSL that cannot do it
    ctrl_conf; : > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
    ctrl_ready 'karidns-ctrl.*status=78' 20 2 && grep -q '(ctrl.selftest)' "$W/s.log" && dns_ok && dns_ok +tcp && pass "the OpenSSL of this system is too old: the log says so, the start is tried again, and DNS answers" || fail "exit 78: $(tail -4 "$W/s.log")"
    ctrl_stop || fail "the server does not end"
    [ "$FAILS" -eq 0 ] || exit 1
    ctrl_no_pq
fi

echo "== A"
ctrl_conf
ctrl_start || { fail "no start: $(tail "$W/s.log")"; exit 1; }
S=$(ctrl_pid karidns-ctrl); X=$(ctrl_pid karidns-ctrl-tx)
_u="$(ps -o user= -p "$S" | tr -d ' ') $(ps -o user= -p "$X" | tr -d ' ') $(ps -o nice= -p "$S" | tr -d ' ') $(ps -o nice= -p "$X" | tr -d ' ')"
_n=$(($(ps -o nice= -p $$) + 10)); [ $_n -le 20 ] || _n=20      # (10 more than the server, which has that of this test)
[ "$_u" = "$CU $TU $_n $_n" ] && pass "two users, nice $_n" || fail "users and nice: $_u, wanted $CU $TU $_n $_n"
procstat -s "$S" | awk 'NR == 2 { exit !($(NF-1) ~ /C/) }' && pass "karidns-ctrl is in capability mode" || fail "capability mode: $(procstat -s "$S")"
procstat -s "$S" "$X" | awk -v a="$(id -u "$CU")" -v b="$(id -u "$TU")" 'NR == 2 && ($3 != a || $4 != a || $5 != a) { exit 1 } NR == 3 && ($3 != b || $4 != b || $5 != b) { exit 1 }' && pass "root is given up for good (effective, real and saved user)" || fail "$(procstat -s "$S" "$X")"
procstat -l "$S" "$X" | awk '/core/ && $(NF-1) != "0" && $(NF-1) != "0B" { bad = 1 } END { exit bad }' && pass "no core file" || fail "$(procstat -l "$S" | grep core)"
for _p in $PID $(pgrep -P "$PID"); do
    case $_p in $PID|$S|$X) _want=1 ;; *) _want=0 ;; esac
    _n=$(procstat -f "$_p" | grep -c "UDP *127.0.0.1:$CP ")
    [ "$_n" = $_want ] || fail "$(ps -o command= -p "$_p"): the UDP port of remote control is open $_n times, not $_want"
    case $_p in $PID|$S) _want=1 ;; *) _want=0 ;; esac
    _n=$(procstat -f "$_p" | grep -c 'adm\.sock')
    [ "$_n" = $_want ] || fail "$(ps -o command= -p "$_p"): the admin socket is open $_n times, not $_want"
done
pass "the UDP port and the admin socket are open in the manager and in the two processes, and nowhere else (every other process of the server was looked at)"
[ "$(procstat -f "$S" | awk 'NR > 1 && $3 ~ /^[0-9]+$/' | wc -l | tr -d ' ')" -le 16 ] && ! procstat -f "$S" "$X" | grep -q 'ctl.sock' && ! kari_has_file "$S" "$W/ex.zone" && ! kari_has_file "$S" "$W/s.conf" && ! kari_has_file "$X" "$W/ex.zone" && ! kari_has_file "$X" "$W/s.conf" \
    && pass "they have no file of the server" || fail "$(procstat -f "$S")"
# (the file system and the inode: procstat gives a path only while the kernel has it in its name cache)
[ "$(fstat -p "$X" | awk '$4 == "root" { print $5, $6 }')" = "$(df /var/empty | awk 'END { print $NF }') $(stat -f %i /var/empty)" ] && pass "the helper is locked into /var/empty" || fail "$(fstat -p "$X" | head -6)"
ctrl_peer web1 web1 read && hello && pass "a client is served" || fail "$(cat "$W/call.out")"

echo "== B"
# (every query of this loop has to be answered, over UDP and TCP.  A line for each turn: a number that is written anew is an empty file for a moment, and the loop is killed at any moment)
( while :; do dns_ok || echo "lost udp" >> "$W/ask"; dns_ok +tcp || echo "lost tcp" >> "$W/ask"; echo x >> "$W/asked"; done ) & ASK=$!
for _who in karidns-ctrl karidns-ctrl-tx; do
    S=$(ctrl_pid karidns-ctrl); X=$(ctrl_pid karidns-ctrl-tx)
    kill -9 "$(ctrl_pid $_who)"
    up "$S" && [ "$(ctrl_pid karidns-ctrl-tx)" != "$X" ] && hello && pass "kill -9 $_who: both are new, and the client is served" || fail "kill -9 $_who: $(cat "$W/call.out"; tail -4 "$W/s.log")"
done
grep -q 'again in 1 s' "$W/s.log" && grep -q 'again in 2 s' "$W/s.log" && grep -q '(ctrl.stopped)' "$W/s.log" && pass "the wait doubles, and the log says what happened" || fail "$(grep 'again in' "$W/s.log")"
S=$(ctrl_pid karidns-ctrl); kill -STOP "$PID"
hello && dns_ok && pass "the manager stands still: remote control and DNS go on" || fail "with a stopped manager: $(cat "$W/call.out")"
kill -CONT "$PID"
kill "$ASK"; wait "$ASK" 2>/dev/null; ASK=""
_n=$(grep -c x "$W/asked")
[ ! -s "$W/ask" ] && [ "$_n" -gt 20 ] && pass "$_n x 2 queries meanwhile, all answered" || fail "$(sort "$W/ask" | uniq -c) of $_n"
X=$(ctrl_pid karidns-ctrl-tx); kill -9 "$PID"; wait "$PID" 2>/dev/null
_i=0; while { kari_alive "$S" || kari_alive "$X"; } && [ $_i -lt 60 ]; do sleep 0.1; _i=$((_i + 1)); done
kari_alive "$S" || kari_alive "$X" && fail "the manager is killed, and they stay" || pass "the manager is killed: both end within $((_i / 10 + 1)) s"
kari_kill_conf "$W/s.conf"; PID=""; sleep 0.5

echo "== C"
ctrl_start || { fail "no start after kill -9 of the manager: $(tail -4 "$W/s.log")"; exit 1; }
pass "the next start takes over the socket file that was left"
S=$(ctrl_pid karidns-ctrl); hello || fail "the peer is lost: $(cat "$W/call.out")"
reload() { "$KARICTL" -c "$W/ctl.conf" reload > "$W/rl.out" 2>&1; }
ctrl_conf "" 'allow-from { 192.0.2.0/24; 2001:db8::/32; }; bulk-rate-limit 200M;'; reload
shown allow-from 2 && shown bulk-rate-limit 200000000 && hello --timeout 3; [ $? = 9 ] && [ "$(ctrl_show drop-address)" -gt 0 ] && pass "allow-from without this client: silence" || fail "allow-from: $(remote show | head -8; cat "$W/call.out")"
ctrl_conf "" 'allow-from { 127.0.0.1; };'; reload
shown allow-from 1 && shown bulk-rate-limit 100000000 && hello && pass "... and with it: served" || fail "allow-from: $(remote show | head -8; cat "$W/call.out")"
printf 'options { nonsense' > "$W/s.conf"; reload; sleep 1.5
[ "$(ctrl_show allow-from)" = 1 ] && hello && pass "a file with an error changes nothing" || fail "after a broken file: $(remote show | head -8)"
ctrl_conf "" ""; sed -i '' "s|admin-socket \"$W/run/adm.sock\"|admin-socket \"$W/run/other.sock\"|" "$W/s.conf"; reload
shown allow-from - && grep -q 'remote-control' "$W/s.log" && [ ! -e "$W/run/other.sock" ] && pass "another admin-socket needs a restart, and the reload says so ($(grep -c 'restart' "$W/s.log") lines)" || fail "$(tail -4 "$W/s.log")"
grep 'restart' "$W/s.log" | grep -q 'remote-control' || fail "no line that says that remote-control needs a restart: $(grep restart "$W/s.log")"
kill -HUP "$PID"; sleep 1.5
[ "$(ctrl_pid karidns-ctrl)" = "$S" ] && hello && pass "one process all the time, also after SIGHUP" || fail "karidns-ctrl was started again by a reload"
ctrl_stop || fail "the server does not end"

echo "== D"
mkdir "$W/crash"; chown nobody "$W/crash"      # (the crash record goes there, not where the test was started)
ctrl_conf "restart-on-crash yes; directory \"$W/crash\";"; ctrl_start || fail "no start: $(tail -4 "$W/s.log")"
S=$(ctrl_pid karidns-ctrl)
_b=$(for _m in $(pgrep -P "$PID"); do echo "$_m"; pgrep -P "$_m"; done | while read -r _p; do procstat -f "$_p" 2>/dev/null | grep -q 'ctl\.sock' && echo "$_p"; done | head -1)
[ -n "$_b" ] && kill -SEGV "$_b" || fail "no Backend to kill"
up "$S" || fail "the channel does not come back"
hello && dns_ok && pass "the Backend dies: the server comes up again, with the channel and its peer" || fail "restart-on-crash: $(cat "$W/call.out"; tail -8 "$W/s.log")"
# the same with a user in the file by then that does not exist: DNS comes up all the same, the log says why the channel does not, and it comes as soon as the file is right
cp "$W/s.conf" "$W/good.conf"; sed -i '' "s|user \"$CU\"; tx-user|user \"no-such-user\"; tx-user|" "$W/s.conf"
_b=$(for _m in $(pgrep -P "$PID"); do echo "$_m"; pgrep -P "$_m"; done | while read -r _p; do procstat -f "$_p" 2>/dev/null | grep -q 'ctl\.sock' && echo "$_p"; done | head -1)
[ -n "$_b" ] && kill -SEGV "$_b" || fail "no Backend to kill"
ctrl_ready "(ctrl.unusable).*user 'no-such-user' does not exist" 30 && dns_ok && dns_ok +tcp && pass "a crash with a wrong user in remote-control: DNS is back, and the log says why the channel is not" || fail "crash with a wrong user: $(tail -8 "$W/s.log")"
cp "$W/good.conf" "$W/s.conf"
_i=0; while ! remote show > /dev/null 2>&1 && [ $_i -lt 700 ]; do sleep 0.1; _i=$((_i + 1)); done
hello && pass "... and it comes up when the file is right, without a restart" || fail "not up after the file was corrected: $(tail -5 "$W/s.log")"
ctrl_stop || kari_kill_conf "$W/s.conf"
cat > "$W/no_pq.c" <<'EOC'
#include <stdio.h>
#include <string.h>
int main(int c, char **v) { fprintf(stderr, "<3>[CTRL] (ctrl.selftest) this OpenSSL has no ML-KEM-1024 and ML-DSA-87\n"); return c > 1 && strcmp(v[1], "x") ? 78 : 1; }
EOC
if "${CC:-cc}" -o "$W/karidns-ctrl.no_pq" "$W/no_pq.c" 2>/dev/null; then
    cp "$W/karidns-ctrl" "$W/keep"; cp "$W/karidns-ctrl.no_pq" "$W/karidns-ctrl"; chmod 755 "$W/karidns-ctrl"
    ctrl_conf; "$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1 && fail "karicheck accepts a program that fails its self-test" || { grep -q 'self-test' "$W/kc.out" && pass "karicheck runs the self-test of karidns-ctrl" || fail "$(cat "$W/kc.out")"; }
    : > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
    ctrl_ready 'status=78' 20 2 && dns_ok && pass "an OpenSSL that is too old (exit 78): tried again and again, and DNS answers" || fail "exit 78: $(tail -4 "$W/s.log")"
    grep 'status=78' "$W/s.log" | head -1 | cut -c1-200
    ctrl_stop; cp "$W/keep" "$W/karidns-ctrl"
else
    echo "SKIP: no compiler for the program that ends with 78"
fi

echo "== E"
for _w in die-after-persist fail-replay fail-peers forbidden= leak=; do
    grep -q -- "$_w" "$CTRLBIN" && fail "karidns-ctrl has the test hook $_w"
    grep -q -- "$_w" "$CTRLTEST" || fail "karidns-ctrl-test has no $_w: this check looks for the wrong words"
done
pass "no test hook in karidns-ctrl"
cp "$CTRLTEST" "$W/karidns-ctrl"; cp "$TXTEST" "$W/karidns-ctrl-tx"; chmod 755 "$W/karidns-ctrl" "$W/karidns-ctrl-tx"; CB="$CTRLBIN"
: > "$W/s.log"
ktrace -i -f "$W/trace" -t cnp "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!
if ctrl_ready 'ready: remote control on' 60; then
    # (every kind of work once: a session, a rotation of either key, a reload, an enrollment, a revocation, a removal, a wrong admin line)
    hello || fail "under ktrace: $(cat "$W/call.out")"
    ctrl_client web1 rotate --server ns1 > /dev/null 2>&1 || fail "rotate under ktrace"
    ctrl_conf "" 'allow-from { 127.0.0.1; };'; reload; shown allow-from 1 || fail "reload under ktrace"
    remote rotate --server-key > /dev/null; hello; remote rotate --server-key --finish > /dev/null || fail "rotate --server-key under ktrace: $(remote peers)"
    ctrl_peer web2 web2 read && remote revoke web2 > /dev/null; remote revoke nobody > /dev/null 2>&1; ctrl_peer web3 web3 read && remote remove web3 > /dev/null; remote peers > /dev/null
    S=$(ctrl_pid karidns-ctrl); X=$(ctrl_pid karidns-ctrl-tx)
    ctrl_stop; ktrace -C 2>/dev/null
    grep -q 'killed by signal' "$W/s.log" && fail "a process was killed: $(grep 'killed by' "$W/s.log")"
    # after(PROGRAM PID, FROM, NOT): what it did after the call FROM
    after() {
        kdump -f "$W/trace" -p "$2" > "$W/dump" 2>/dev/null
        awk -v from="$3" '$0 ~ "CALL  " from { on = 1; next } on' "$W/dump" > "$W/after"
        _n=$(grep -c ' CALL ' "$W/after"); _bad=$(grep -E "$4" "$W/after" | head -3)
        [ "$_n" -gt 20 ] && [ -z "$_bad" ] && pass "$1: $_n calls after $3(): $5" || fail "$1: $_n calls after $3(); $_bad"
    }
    after karidns-ctrl "$S" cap_enter ' CAP |ECAPMODE|ENOTCAPABLE|NAMI  "/' "none refused, no path from the root"
    after karidns-ctrl-tx "$X" 'set(res)?uid' ' NAMI ' "no path at all"
else
    fail "no start under ktrace: $(tail -4 "$W/s.log")"
fi
ctrl_stop
echo "$CHECKS checks, $FAILS failed"
if [ "$FAILS" -eq 0 ]; then echo "PASS: run_ctrl_supervisor_test"; exit 0; fi
echo "FAIL: run_ctrl_supervisor_test"; exit 1

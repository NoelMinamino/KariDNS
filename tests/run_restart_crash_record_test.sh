#!/bin/sh
# run_restart_crash_record_test.sh - restart-on-crash and the crash record of a running karidns (0.8 A4 / B4; dns_restart.c, dns_crash_record.c,
# the manager in dns_server_core.c).
#
# 1. without restart-on-crash: a crash ends the server with an exit status that is not 0, and leaves the record karidns.crash, mode 0600
# 2. with it: a crash of a router, the Backend and the connect broker restarts the server with the same PID, after 1, 2, 4, 8 and 16 s; the PID file stays
#    and stays locked while it waits; the sixth crash ends it
# 3. a SIGTERM during the wait ends it at once (exit status 0); no restart after SIGKILL, `karictl stop` and a SIGTERM to the Backend
#    In 1, 2, 3 and 5: one line (proc.died), of the process that ended the server, also when the manager collects another one first; none after a stop
# 4. a daemon in `directory`, started with a relative configuration file; then with a configuration that was broken since: it stays down and leaves no PID
#    file, and its last record goes to the directory of the start although the path is a symbolic link by then; another PID file in the configuration;
#    a server whose directory was removed
# 5. with the test hooks (karictl crash-test; make evict, or the build of make coverage): faults inside the sandbox of the Backend.  The sanitizer of
#    karidns-evict keeps its own signal handlers, so the records are looked at only with a build without one
# Root or not.  FreeBSD only.  About 70 seconds, nearly all of it the waiting times.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: the server runs on FreeBSD only"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT/karidns}
case "$KARIDNS" in /*) ;; *) KARIDNS=$PWD/$KARIDNS ;; esac
[ -x "$KARIDNS" ] && [ -x "$ROOT/dag" ] && [ -x "$ROOT/karictl" ] || { echo "SKIP: $KARIDNS, dag or karictl is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_crash.XXXXXX") || exit 1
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
# check TEXT COMMAND...: COMMAND is true; a failure shows the end of the log
check() { _c_t=$1; shift; if "$@"; then ok "$_c_t"; else bad "$_c_t" "$(tail -n 15 "$LOG" 2>/dev/null)"; fi; }

PORT=$(kari_port 0)
SECRET="Y3Jhc2gtcmVjb3JkLXRlc3Qta2V5LTAwMDAwMDAwMDA="
MARK="heap-marker-of-the-zone-text"
printf '$ORIGIN example.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\nt IN TXT "%s"\n' "$MARK" > "$T/ex.zone"
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$T/ctl.conf"; chmod 600 "$T/ctl.conf"
U=""; [ "$(id -u)" = 0 ] && U='user "nobody"; group "nobody";'
# conf FILE MORE-OPTIONS
conf() {
    cat > "$1" <<EOC
options { $U listen-on { 127.0.0.1; }; port $PORT; router-threads 2; $2 };
control-channel { socket "$T/ctl.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "example.test" { type primary; file "$T/ex.zone"; };
EOC
    chmod 644 "$1"
}
chmod 644 "$T/ex.zone"
ctl() { "$ROOT/karictl" -t 10 -s "$T/ctl.sock" -f "$T/ctl.conf" "$@" 2>&1; }
answers() { [ "$("$ROOT/dag" @127.0.0.1 -p "$PORT" www.example.test A +short +time=${1:-10} +tries=1 2>/dev/null)" = 192.0.2.10 ]; }
wait_answers() { _wa=0; while kari_poll _wa 300; do answers 1 && return 0; sleep 0.1; _wa=$((_wa + 1)); done; return 1; }
# kid NAME [MANAGER]: the PID of the child whose first thread has that name
kid() { for _k in $(pgrep -P "${2:-$SRV}"); do procstat -t "$_k" 2>/dev/null | awk 'NR > 1 { print $4 }' | grep -qx -- "$1" && { echo "$_k"; return 0; }; done; return 1; }
wait_kid() { _wk=0; while kari_poll _wk 300; do kid "$@" && return 0; sleep 0.1; _wk=$((_wk + 1)); done; return 1; }
starts() { grep -c "Starting KariDNS" "$LOG"; }
starts_are() { [ "$(starts)" = "$1" ]; }
start() { LOG=$1; "$KARIDNS" -f -c "$T/k.conf" > "$LOG" 2>&1 & SRV=$!; wait_answers && wait_kid kd-router1 > /dev/null; }
# ended SECONDS: the server is gone; RC is its exit status
ended() {
    _e=0; while [ $_e -lt $(($1 * 10)) ] && kari_alive "$SRV"; do sleep 0.1; _e=$((_e + 1)); done
    kari_alive "$SRV" && return 1
    wait "$SRV"; RC=$?; SRV=""
}
has() { grep -q -- "$1" "$2"; }
# died COUNT [TEXT]: the log has COUNT lines (proc.died), and TEXT is in the last one
died() {
    _d=$(grep -F '(proc.died)' "$LOG")
    [ "$(printf '%s' "$_d" | grep -c .)" = "$1" ] && printf '%s\n' "$_d" | tail -n 1 | grep -qF -- "${2:-}" && return 0
    echo "         wanted $1 line(s) (proc.died) '${2:-}'; the manager's lines:"; grep -F 'Child process' "$LOG" | sed 's/^/         /'
    return 1
}
mode_600() { [ "$(stat -f %Lp "$1" 2>/dev/null)" = 600 ]; }
# clean_record FILE: lines of the format only (names, numbers, code addresses as module+offset), no text of the server's memory
BADLINES=""
clean_record() {
    BADLINES=$(LC_ALL=C grep -Ev '^(KariDNS crash record, format [0-9]+|(server|time|process|thread|end|signal|si_code|si_errno|si_syscall|si_addr|pc): +[ -~]+|registers:|code addresses on the stack, [ -~]*:|  [a-z0-9]+ +0x[0-9a-f]{16}|  #[0-9]+ +[]A-Za-z0-9._+[-]+\+0x[0-9a-f]+)$' "$1")
    [ -z "$BADLINES" ] || { echo "         not of the format: $BADLINES"; return 1; }
    ! grep -qF -e "$SECRET" -e "$MARK" "$1"
}
# (a sanitizer has handlers of its own: such a build leaves no record)
SAN=no; grep -q __asan_init "$KARIDNS" 2>/dev/null && SAN=yes; grep -q __tsan_init "$KARIDNS" 2>/dev/null && SAN=yes
REC=$T/run/karidns.crash
mkdir "$T/run"
RC=""

echo "=== 1. restart-on-crash no (the default) ==="
conf "$T/k.conf" "pid-file \"$T/run/k.pid\";"
check "the server answers" start "$T/1.log"
B=$(wait_kid kd-backend)
# has_dir PID: it has the directory of the PID file (here the one of the crash records too) open
has_dir() { kari_has_file "$1" "$T/run"; }
check "the manager has the directory of the crash records open" has_dir "$SRV"
n=0; open=""; for k in $(pgrep -P "$SRV"); do n=$((n + 1)); has_dir "$k" && open="$open $k"; done
[ $n -ge 4 ] && [ -z "$open" ] && ok "no child has it ($n children)" || bad "of $n children these have it open:$open"
kill -SEGV "$B"
check "a SIGSEGV of the Backend ends the server" ended 20
[ "$RC" != 0 ] && ok "exit status $RC" || bad "exit status 0 after a crash"
check "no restart" starts_are 1
check "(proc.died) names the Backend" died 1 "Child process $B (the Backend) "
if [ $SAN = no ]; then
    check "the record is there, mode 0600" mode_600 "$REC"
    for w in "^signal: *11 (SIGSEGV)" "^si_code: .*SI_USER" "^pc: *[a-z][^ ]*+0x" "^process: *Backend, pid $B\$" "^thread: *kd-" "^end: *killed by signal 11" "^  #0 "; do check "record: $w" has "$w" "$REC"; done
    check "nothing but the fields of the format is in the record" clean_record "$REC"
    check "the log names the signal, the place, the thread and the file" has "the Backend crashed: signal 11 (SIGSEGV), si_code .*, at .*+0x.*, thread kd-.*; crash record: $T/run/karidns.crash" "$LOG"
fi
[ ! -e "$T/run/k.pid" ] && ok "the PID file is gone" || bad "the PID file is left"
rm -f "$REC"*

echo "=== 2. restart-on-crash yes ==="
conf "$T/k.conf" "pid-file \"$T/run/k.pid\"; restart-on-crash yes;"
check "the server answers" start "$T/2.log"
P=$SRV; n=0
for c in "kd-router1 SEGV 1 router" "kd-backend ABRT 2 Backend" "kd-broker BUS 4 broker" "kd-backend FPE 8 Backend" "kd-router0 ILL 16 router"; do
    set -- $c; n=$((n + 1))
    V=$(wait_kid "$1") || bad "no process $1"
    t0=$(date +%s)
    kill "-$2" "$V"
    check "crash $n (SIG$2 to $1): a restart in $3 s is announced" kari_wait_log "$LOG" "the server starts again in $3 s (restart $n of at most 5" 20
    if [ $n = 4 ]; then
        [ "$(cat "$T/run/k.pid")" = "$P" ] && ok "the PID file stays while the server waits" || bad "PID file: '$(cat "$T/run/k.pid" 2>&1)', expected $P"
        "$KARIDNS" -f -c "$T/k.conf" > "$T/2b.log" 2>&1 && bad "a second server started while the first one waits" "$(cat "$T/2b.log")" || ok "the PID file stays locked: a second server is refused"
        kill -HUP "$P"
    fi
    check "the new image says so" kari_wait_log "$LOG" "Restarted after a crash (restart $n of" $(($3 + 20))
    check "(proc.died) names the process, once" died $n "Child process $V ("
    d=$(($(date +%s) - t0))
    [ $d -ge $3 ] && ok "it waited ($d s)" || bad "it waited $d s only"
    check "the server answers again" wait_answers
    [ "$(cat "$T/run/k.pid")" = "$P" ] && kari_alive "$P" && ok "the same PID, and the PID file has it" || bad "PID file: '$(cat "$T/run/k.pid" 2>&1)', expected $P"
    [ $SAN = no ] && check "the newest record is the one of $1" has "^process: .*$4" "$REC"
done
V=$(wait_kid kd-backend); kill -SEGV "$V"
check "the sixth crash in ten minutes ends the server" ended 20
[ "$RC" != 0 ] && ok "exit status $RC" || bad "exit status 0"
check "the log says that it gives up" has "restart-on-crash gives up, the server stays down" "$LOG"
check "six starts in all" starts_are 6
[ $SAN = no ] && check "the older records are kept" test -f "$REC.5"
rm -f "$REC"*

echo "=== 3. no restart ==="
check "the server answers" start "$T/3a.log"
kill -SEGV "$(wait_kid kd-backend)"
check "a restart is announced" kari_wait_log "$LOG" "the server starts again in 1 s" 20
check "the server answers again" wait_answers
kill -SEGV "$(wait_kid kd-backend)"
check "the second one waits 2 s" kari_wait_log "$LOG" "the server starts again in 2 s" 20
kill -TERM "$SRV"
check "SIGTERM during the wait ends the server" ended 10
[ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"
check "it was not started again" starts_are 2
check "the log says so" has "No restart" "$LOG"
[ ! -e "$T/run/k.pid" ] && ok "the PID file is gone" || bad "the PID file is left"
rm -f "$REC"*
for roc in yes no; do
    conf "$T/k.conf" "pid-file \"$T/run/k.pid\"; restart-on-crash $roc;"
    for how in "kill -KILL of the Backend" "kill -KILL of a router" "kill -TERM of a router alone" "kill -TERM of all, the children first" "karictl stop" "kill -TERM of the Backend" "a reload and kill -TERM of the manager"; do
        check "restart-on-crash $roc: the server answers" start "$T/3b.log"
        V=""; sig=9
        case $how in
            "kill -KILL of the Backend") V=$(wait_kid kd-backend); kill -KILL "$V" ;;
            "kill -KILL of a router") V=$(wait_kid kd-router0); kill -KILL "$V" ;;
            "kill -TERM of a router alone") V=$(wait_kid kd-router0); sig=15; kill -TERM "$V" ;;
            "kill -TERM of all, the children first") kill -TERM $(pgrep -P "$SRV") "$SRV" ;;       # (the order of pkill)
            "karictl stop") ctl stop > /dev/null ;;
            "kill -TERM of the Backend") kill -TERM "$(wait_kid kd-backend)" ;;
            *) check "a reload" ctl reload; kill -TERM "$SRV" ;;
        esac
        check "$how ends the server" ended 20
        if [ -n "$V" ]; then
            [ "$RC" = $((128 + sig)) ] && ok "exit status $RC" || bad "exit status $RC, wanted $((128 + sig))"
            check "(proc.died) names the process, once" died 1 "Child process $V ("
            check "...and the signal" died 1 ") killed by signal $sig "
        else
            [ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"
            check "a stop: no (proc.died)" died 0
        fi
        check "no restart" starts_are 1
        ! has "starts again" "$LOG" && [ ! -e "$REC" ] && ok "none was announced, and there is no record" || bad "a restart or a record" "$(tail -5 "$LOG")"
    done
done
# the stop begins with a child that got the signal first, and the SIGTERM for the manager comes while the Backend is still ending (it stands still here): that one is no second SIGTERM, which
# would kill the Backend at once, in the clean checkpoint of its zone store too (exit status 137 in the CI, "the children first" above)
conf "$T/k.conf" "pid-file \"$T/run/k.pid\";"
check "the server answers" start "$T/3c.log"
B=$(wait_kid kd-backend); V=$(wait_kid kd-router0)
kill -STOP "$B"; kill -TERM "$V"
i=0; while kari_poll i 200 && kari_alive "$V"; do sleep 0.05; i=$((i + 1)); done     # (the manager collects it)
sleep 0.2; kill -TERM "$SRV"; sleep 1
kari_alive "$B" && ! has "did not stop; killing it" "$LOG" && ok "a router ended first: the first SIGTERM to the manager kills nobody" || bad "the first SIGTERM killed the Backend" "$(tail -5 "$LOG")"
kill -CONT "$B"
check "the server ends" ended 20
[ "$RC" = 0 ] && ok "exit status 0" || bad "exit status $RC"
check "the server answers" start "$T/3d.log"
B=$(wait_kid kd-backend)
kill -STOP "$B"; kill -TERM "$SRV"; sleep 0.5; kill -TERM "$SRV"
check "a second SIGTERM kills the Backend at once" ended 5
has "did not stop; killing it" "$LOG" && ok "...and the log says so" || bad "no word about it" "$(tail -5 "$LOG")"

echo "=== 4. a daemon, with a relative configuration file and a directory ==="
mkdir "$T/start" "$T/work"
conf "$T/start/k.conf.$$" "pid-file \"$T/run/d.pid\"; directory \"$T/work\"; restart-on-crash yes;"
(cd "$T/start" && "$KARIDNS" -c "k.conf.$$" > "$T/4.log" 2>&1) || bad "the daemon does not start" "$(cat "$T/4.log")"
LOG=$T/4.log
check "the daemon answers" wait_answers
D=$(cat "$T/run/d.pid"); SRV=$D
V=$(wait_kid kd-backend); kill -SEGV "$V"
i=0; while [ $i -lt 300 ] && kari_alive "$V"; do sleep 0.1; i=$((i + 1)); done
check "it answers again after a crash" wait_answers
[ "$(cat "$T/run/d.pid")" = "$D" ] && kari_alive "$D" && ok "the same PID" || bad "PID file: '$(cat "$T/run/d.pid" 2>&1)', expected $D"
[ $SAN = no ] && check "the record is in the directory of the configuration, mode 0600" mode_600 "$T/work/karidns.crash"
echo "options { no-such-statement yes; };" >> "$T/start/k.conf.$$"
# the path of the directory leads elsewhere by now: the record goes to the directory that was opened at the start
mkdir "$T/trap"; mv "$T/work" "$T/work.real"; ln -s "$T/trap" "$T/work"
kill -SEGV "$(wait_kid kd-backend)"
i=0; while [ $i -lt 300 ] && kari_alive "$D"; do sleep 0.1; i=$((i + 1)); done
kari_alive "$D" && bad "the server runs with a broken configuration" || { SRV=""; ok "a configuration that was broken since: the server stays down"; }
[ ! -e "$T/run/d.pid" ] && ok "it leaves no PID file" || bad "the PID file is left: '$(cat "$T/run/d.pid" 2>&1)'"
[ $SAN = no ] && check "the record is in the directory of the start" test -f "$T/work.real/karidns.crash.1"
[ -z "$(ls "$T/trap")" ] && ok "nothing was written through the symbolic link" || bad "written through the symbolic link: $(ls "$T/trap")"
rm -f "$REC"*
# the configuration names another PID file now
conf "$T/k.conf" "pid-file \"$T/run/k.pid\"; restart-on-crash yes;"
check "the server answers" start "$T/4b.log"
conf "$T/k.conf" "pid-file \"$T/run/k2.pid\"; restart-on-crash yes;"
kill -SEGV "$(wait_kid kd-backend)"
check "the server starts again with another PID file" kari_wait_log "$LOG" "Restarted after a crash (restart 1 of" 20
check "it answers" wait_answers
[ ! -e "$T/run/k.pid" ] && [ "$(cat "$T/run/k2.pid")" = "$SRV" ] && ok "the old PID file is gone, the new one is there" || bad "PID files: $(ls "$T/run")"
kill -TERM "$SRV"
check "the server stops" ended 20
# started in a directory that is removed: said at the start, and after the crash
conf "$T/k.conf" "pid-file \"$T/run/k.pid\"; restart-on-crash yes;"
mkdir "$T/gone"; LOG=$T/4c.log
(cd "$T/gone" && rmdir "$T/gone" && exec "$KARIDNS" -f -c "$T/k.conf") > "$LOG" 2>&1 & SRV=$!
check "a server in a directory that is gone answers" wait_answers
check "it warns that it cannot start again" has "restart-on-crash: the directory karidns was started in has no name" "$LOG"
kill -SEGV "$(wait_kid kd-backend)"
check "a crash ends it" ended 20
[ "$RC" != 0 ] && ok "exit status $RC" || bad "exit status 0"
check "the log says why" has "cannot start .* again: the directory it was started in is not known" "$LOG"
[ ! -e "$T/run/k.pid" ] && ok "the PID file is gone" || bad "the PID file is left"
rm -f "$REC"*

echo "=== 5. faults inside the Backend ==="
hook() { [ -x "$1" ] && grep -q 'ERROR no crash' "$1" 2>/dev/null; }
hook "$KARIDNS" || { KARIDNS=$ROOT/karidns-evict; SAN=yes; }
if ! hook "$KARIDNS"; then
    echo "  part 5 is left out: no server with the test hooks (make evict, or the build of make coverage)"
else
    echo "  ($(basename "$KARIDNS"), sanitizer: $SAN)"
    export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=0:detect_leaks=0}"
    conf "$T/k.conf" "pid-file \"$T/run/k.pid\"; restart-on-crash yes;"
    check "the server answers" start "$T/5.log"
    n=0
    for c in "segv 11 SEGV_MAPERR" "overflow 11 SEGV_" "abort 6 ." "exit 0 ."; do
        set -- $c; n=$((n + 1))
        ctl crash-test "$1" > /dev/null
        check "crash-test $1: the server starts again" kari_wait_log "$LOG" "Restarted after a crash (restart $n of" 40
        check "it answers" wait_answers
        [ $SAN = no ] && [ "$1" != exit ] || continue
        check "record: signal $2" has "^signal: *$2 " "$REC"
        check "record: $3" has "^si_code: .*$3" "$REC"
        check "record: the control thread" has "^thread: *kd-control, tid [1-9]" "$REC"
        check "record: a place in a module, and the stack" has "^  #0 *[a-z].*+0x" "$REC"
        [ "$1" = abort ] || check "record: pc in karidns" has "^pc: *karidns[a-z-]*+0x" "$REC"
        check "nothing but the fields of the format is in the record" clean_record "$REC"
    done
    kill -TERM "$SRV"
    check "the server stops" ended 20
    if [ $SAN = no ]; then
        check "the server answers" start "$T/6.log"
        ctl crash-test trap > /dev/null
        check "a system call the sandbox forbids: the server starts again" kari_wait_log "$LOG" "Restarted after a crash (restart 1 of" 20
        for w in "^signal: *5 (SIGTRAP)" "^si_code: .*TRAP_CAP" "^si_syscall: [1-9]" "^thread: *kd-control"; do check "record: $w" has "$w" "$REC"; done
        check "it answers" wait_answers
        kill -TERM "$SRV"
        check "the server stops" ended 20
    fi
    conf "$T/k.conf" "pid-file \"$T/run/k.pid\";"
    check "restart-on-crash no: the server answers" start "$T/7.log"
    V=$(wait_kid kd-backend)
    ctl crash-test exit > /dev/null
    check "a Backend that ends with status 3 ends the server" ended 20
    [ "$RC" = 3 ] && ok "exit status 3" || bad "exit status $RC, wanted 3"
    check "(proc.died) names it, once" died 1 "Child process $V (the Backend) exited (status=3)"
fi
left=$(kari_conf_pids "$T/k.conf" "k.conf.$$")
[ -z "$left" ] && ok "no process is left" || bad "processes are left: $left"
echo "passed $PASS, failed $FAILS"
[ "$FAILS" = 0 ]

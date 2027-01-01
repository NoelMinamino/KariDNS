# tests/lib_proc.sh - process control scoped to the servers a test started.
#
# Source it before any cd:   . "$(dirname "$0")/lib_proc.sh"
#
# Never use killall or an unscoped pkill/pgrep in tests: other karidns
# instances on the host (another working copy, a long-running server) must
# survive a test run.

# The configuration files a test writes may not be writable by the group (karidns-webadmin and karidns-signer refuse them): Ubuntu gives people the umask 0002.
umask 022

# A terminal or an ssh session that goes away (SIGHUP) ends a script through its EXIT trap, as INT and TERM do: without a trap sh dies of the signal and leaves the
# servers, loopback aliases and directories of the test behind.  (A script's own HUP trap, set after this file is sourced, replaces this one.  A HUP that was ignored
# when the script started -- nohup -- stays ignored.  tests/run_*.sh that do not source this file have the same line beside their EXIT trap.)
# This helps when a terminal goes away (ssh -t).  Without a terminal (ssh host 'sh tests/...') no HUP comes: the script dies of SIGPIPE at its next write, without its EXIT
# trap.  Send the output of such a run to a file.  (A PIPE trap that exits does not help: when the first write that fails is one of the cleanup, the exit ends the cleanup.)
trap 'exit 129' HUP

# The servers a test starts write nothing to the host's system log (0.7 M4): with KARIDNS_NOSYSLOG=1 karidns prints what it would give
# syslog(3) on its stderr only, in the form of the LOG_PERROR copy it prints anyway ("KariDNS <pid> - - <text>"), so a test that reads the
# stderr of a foreground server sees the same lines.  A test that reads the system log on purpose sets KARIDNS_NOSYSLOG=0 after sourcing
# this file (tests/run_log_secrets_test.sh); a value already in the environment is kept.
KARIDNS_NOSYSLOG=${KARIDNS_NOSYSLOG:-1}
export KARIDNS_NOSYSLOG
# A database { } block without `store` would use the default zone store /var/db/karidns/store whenever the host has /var/db/karidns: with
# KARIDNS_NO_DEFAULT_STORE=1 the server runs without a store then, so the result of a test never depends on that directory (docs/karidns.md
# ENVIRONMENT).  A test of the store names its directory (store_stmt below, the *_store_test.sh scripts); a value already in the environment is kept.
KARIDNS_NO_DEFAULT_STORE=${KARIDNS_NO_DEFAULT_STORE:-1}
export KARIDNS_NO_DEFAULT_STORE

# kari_alive PID : the process runs (it exists and is no zombie).  kill -0 succeeds on a zombie too: a program started through su (tests/db/pg_lib.sh
# as_pg) that has exited stays one until su reaps it, and su, asleep in wait() since the start of the test, may be swapped out on a loaded FreeBSD 14
# host (CI flake row 8: "the API did not stop after SIGTERM" with "stopped" in its log; the routers' loop of dns_server_core.c says why), so the
# reap can take seconds.  kari_proc_line PID : the process and its parent (pid, ppid, state, wait channel, command), for the message of a check.
kari_alive() {
    _ka_st=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')
    [ -n "$_ka_st" ] || return 1
    case $_ka_st in Z*) return 1 ;; esac
    return 0
}
kari_proc_line() {
    _kpl_pp=$(ps -o ppid= -p "$1" 2>/dev/null | tr -d ' ')
    ps -o pid,ppid,stat,wchan,command -p "$1${_kpl_pp:+,$_kpl_pp}" 2>&1 | cut -c1-200
}

# kari_wait_no_proc PATTERN SECONDS : wait until no process command line matches PATTERN (pgrep -f), at most SECONDS.  A server that was stopped
# leaves its loader / children for a moment: one look after a fixed sleep reports them as left over on a busy host.
kari_wait_no_proc() {
    _kwn_i=0
    while [ "$_kwn_i" -lt $(($2 * 10)) ]; do
        [ -z "$(pgrep -f "$1")" ] && return 0
        sleep 0.1; _kwn_i=$((_kwn_i + 1))
    done
    return 1
}

# kari_log_tail LOG : the last lines of LOG (at most 12 lines in all: bad() of the webadmin tests prints the first 12 lines of its second argument), for a check that fails
# with nothing else to show (a daemon that did not stop after SIGTERM).
kari_log_tail() {
    echo "tail of $1:"
    tail -n 11 "$1" 2>&1
}

# kari_kill_tree PID... : SIGKILL each PID and all of its descendants.
# karidns runs as supervisor + backend + frontend routers + broker, so killing
# only $! would leave the children behind. Each process is stopped before its
# children are listed, so it cannot fork new ones while the tree is walked.
# It returns when they are gone (at most 10 s): a killed process keeps its sockets and locks until its exit is done, which takes a moment on a busy host, and
# a server that is started meanwhile meets the old control socket ("Another KariDNS instance is already running", CI 52077280461) or the old lock.
kari_kill_tree() {
    local _kt_n
    _kt_list=""
    _kari_kill_walk "$@"
    _kt_n=0
    while [ -n "$_kt_list" ] && [ "$_kt_n" -lt 200 ] && ps -o stat= -p "$_kt_list" 2>/dev/null | grep -qv '^ *Z'; do sleep 0.05; _kt_n=$((_kt_n + 1)); done
    return 0
}
_kari_kill_walk() {
    local _kt_pid
    for _kt_pid in "$@"; do
        case "$_kt_pid" in ''|*[!0-9]*) continue ;; esac
        kill -STOP "$_kt_pid" 2>/dev/null || continue
        _kari_kill_walk $(pgrep -P "$_kt_pid" 2>/dev/null)
        # (a process that was already on its way out when it was stopped -- SIGKILLed a moment before, listed by kari_conf_pids() while it exited -- is a
        # zombie or gone by now and kill says ESRCH.  That is the outcome wanted; a non-zero status here ended a caller under set -e, e.g.
        # `[ -n "$PID" ] && kari_kill_tree "$PID"` as the last command of an AND list: run_secondary_store_test.sh "stopped ... under set -e")
        kill -9 "$_kt_pid" 2>/dev/null || true
        _kt_list="${_kt_list:+$_kt_list,}$_kt_pid"
    done
    return 0
}

# kari_conf_pids CONF... : print the PIDs of karidns/karidns-asan/karidns-tsan/karidns-evict
# processes whose argument list contains one of the CONF paths as a separate
# word. CONF must be specific to the test (an absolute path, or a path under
# its own temporary directory), exactly as it was passed on the command line.
# (karidns-evict, the build with the test knobs, was missing: a wait for the processes of a
# conf saw none, and the next start met the old Backend's control socket, which still answered.)
kari_conf_pids() {
    local _kc_pid _kc_cmd _kc_conf
    for _kc_pid in $(pgrep -x 'karidns(-asan|-tsan|-evict)?' 2>/dev/null); do
        _kc_cmd=$(ps -ww -o command= -p "$_kc_pid" 2>/dev/null) || continue
        for _kc_conf in "$@"; do
            [ -n "$_kc_conf" ] || continue
            case "$_kc_cmd" in
                *" $_kc_conf"|*" $_kc_conf "*) echo "$_kc_pid"; break ;;
            esac
        done
    done
    return 0
}

# kari_kill_conf CONF... : SIGKILL the processes kari_conf_pids finds. Use it
# for servers started without $! and as a fallback for children whose
# supervisor already died.
kari_kill_conf() {
    kari_kill_tree $(kari_conf_pids "$@")
}

# kari_port N [FALLBACK] : a TCP/UDP port for the test: the base of a window of 1000 ports + N, N < 1000.  A test that needs several ports (a
# neighbour, a secondary) takes them as offsets of its window, and offsets used by one script must differ.
# Under tests/run_all_suite.sh (KARI_PORT_BASE set) every test slot has its window.  A script run on its own claims one at its first call
# (kari_window), so that two scripts on one host, of one user or of two, never get the same port: two servers of one user on one port SHARE its
# queries (SO_REUSEPORT_LB) and neither says anything.  Only where no window can be had (no ps -o, no /tmp, every window taken) the result is
# what the script used before: FALLBACK (its old fixed port or PID formula, evaluated by the caller) or 20000 + PID % 20000 + N.
kari_port() {
    if [ -n "${KARI_PORT_BASE:-}" ]; then
        echo $((KARI_PORT_BASE + $1))
    elif _kpt_base=$(kari_window); then
        echo $((_kpt_base + $1))
    else
        echo "${2:-$((20000 + $$ % 20000 + $1))}"
    fi
}

# The claims of the windows: one directory a claim, "w<base>-<pid>-<start time of the pid>", in KARI_CLAIM_DIR (/tmp whatever TMPDIR is: the
# claims must be seen by every user and every script of the host; mode 1777).  A claim counts while its process runs; nothing has to be released,
# so no trap of a script is touched, and a script killed with -9 blocks no window.  A claim is found again by the PID of the script ($$ is the
# same in a $(...) subshell); a child script claims a window of its own, so it never meets the ports of its parent.
KARI_CLAIM_DIR=${KARI_CLAIM_DIR:-/tmp/kari-ports}

# kari_started PID : the start time of a process that runs, digits only; nothing when it is gone (or a zombie).  lstart= is written in the time zone and the language of
# who asks: without the fixed ones a script with another TZ or locale reads the claim of a running one as a dead one's and takes its window.
kari_started() {
    LC_ALL=C TZ=UTC0 ps -o stat= -o lstart= -p "$1" 2>/dev/null | awk '$1 !~ /^Z/ { $1 = ""; print }' | tr -cd '0-9'
}

# kari_ephemeral : the first and the last port that the kernel gives to a client that names none (IP_PORTRANGE_DEFAULT; dig and the other programs of BIND use it).
kari_ephemeral() {
    if [ -r /proc/sys/net/ipv4/ip_local_port_range ]; then
        # (not read: that of dash reads one octet at a time, and this file gives only the first one so)
        _ke_lo=$(cat /proc/sys/net/ipv4/ip_local_port_range | tr -s '\t ' '  '); _ke_hi=${_ke_lo#* }; _ke_lo=${_ke_lo% *}
    else
        _ke_lo=$(sysctl -n net.inet.ip.portrange.first 2>/dev/null)
        _ke_hi=$(sysctl -n net.inet.ip.portrange.last 2>/dev/null)
    fi
    echo "${_ke_lo:-49152} ${_ke_hi:-65535}"
}

# kari_port_outside N : kari_port N, but never an ephemeral port: for a server that a program talks to over TCP which sets SO_REUSEADDR and binds port 0 before it connects.
# FreeBSD can give such a client the port P of a server that listens at 127.0.0.1: it is then connected to itself, the server sees nothing, and the client reads its own octets
# (one connection in as many as there are ephemeral ports).  dig, delv, nsupdate, and named as a secondary do so (libuv's uv_tcp_bind()); dag, dnsqps and karidns do
# not, bound (-b, transfer-source) or not: they set no SO_REUSEADDR on the socket of a TCP client.  Where the window of kari_port is inside the ephemeral ports (the suite on a host with
# FreeBSD's default range, 10000 to 65535) it is a port of 5000 to 6999 that nobody has: no window of kari_port is there.
kari_port_outside() {
    _ko_p=$(kari_port "$1"); set -- "$1" $(kari_ephemeral)
    if [ "$_ko_p" -ge "$2" ] && [ "$_ko_p" -le "$3" ]; then
        _ko_b=" $(kari_bound_ports | tr '\n' ' ') "
        _ko_i=0
        while [ "$_ko_i" -lt 2000 ]; do
            _ko_q=$((5000 + ($$ * 13 + $1 + _ko_i * 151) % 2000)); _ko_i=$((_ko_i + 1))   # (steps of 151: past a port in use not onto that of the next offset)
            [ "$_ko_q" -ge "$2" ] && [ "$_ko_q" -le "$3" ] && continue
            case $_ko_b in *" $_ko_q "*) continue ;; esac
            _ko_p=$_ko_q; break
        done
    fi
    echo "$_ko_p"
}

# kari_windows : the bases of the windows, one a line.  None overlaps the default windows of run_all_suite.sh (20000 to 56999); those outside the
# ephemeral port range of the host come first (a client's source port cannot be a test server's there), then 11000 to 19999, which is inside it
# on a FreeBSD host with the default range (10000 to 65535).  10000 to 10999 is left out: the port of tests/karidns-test.conf, 10053.
kari_windows() {
    _kw_lo=$(kari_ephemeral); _kw_hi=${_kw_lo#* }; _kw_lo=${_kw_lo% *}
    for _kw_b in 11000 12000 13000 14000 15000 16000 17000 18000 19000 57000 58000 59000 60000 61000 62000 63000 64000 3000 4000 7000 8000 9000; do
        if [ $((_kw_b + 999)) -lt "$_kw_lo" ] || [ "$_kw_b" -gt "$_kw_hi" ]; then echo "$_kw_b"; fi
    done
    for _kw_b in 11000 12000 13000 14000 15000 16000 17000 18000 19000; do
        if [ $((_kw_b + 999)) -ge "$_kw_lo" ] && [ "$_kw_b" -le "$_kw_hi" ]; then echo "$_kw_b"; fi
    done
}

# kari_bound_ports : the local ports that a UDP socket or a listening TCP socket of the host has.  A server that a killed script left behind
# holds its ports although its claim is over.
kari_bound_ports() {
    { netstat -an 2>/dev/null || ss -lntu 2>/dev/null | awk '{ print $1, $3, $4, $5, $6, $2 }'; } |
        awk '($1 ~ /^udp/ && /(\*\.\*|\*:\*|0\.0\.0\.0:\*|\]:\*)/) || ($1 ~ /^tcp/ && /LISTEN/) { p = $4; sub(/.*[.:]/, "", p); if (p ~ /^[0-9]+$/) print p }'
}

# kari_claimed BASE MINE : another process that runs holds a claim on the window BASE (claims of processes that are gone are removed where
# the directory lets this user do it: its own, or any as root).
kari_claimed() {
    for _kc_e in "$KARI_CLAIM_DIR/w$1-"*; do
        [ -d "$_kc_e" ] && [ "$_kc_e" != "$2" ] || continue
        _kc_r=${_kc_e##*/w$1-}
        [ "$(kari_started "${_kc_r%%-*}")" = "${_kc_r#*-}" ] && return 0
        rmdir "$_kc_e" 2>/dev/null
    done
    return 1
}

# kari_window : the base of the window of this script, claimed at the first call.  (A subshell: the caller's set -e, -u, -f and IFS do not apply.)
kari_window() (
    set +euf
    unset IFS
    me=$(kari_started $$)
    [ -n "$me" ] || exit 1
    for e in "$KARI_CLAIM_DIR"/w*-$$-"$me"; do
        [ -d "$e" ] && { b=${e##*/w}; echo "${b%%-*}"; exit 0; }
    done
    [ -d "$KARI_CLAIM_DIR" ] || (umask 0; mkdir -m 1777 "$KARI_CLAIM_DIR") 2>/dev/null
    # (a directory that cannot be written: no three rounds of waiting at every call)
    [ -d "$KARI_CLAIM_DIR" ] && [ ! -L "$KARI_CLAIM_DIR" ] && [ -w "$KARI_CLAIM_DIR" ] || exit 1
    list=$(kari_windows)
    bound=" $(kari_bound_ports | awk '{ print int($1 / 1000) * 1000 }' | sort -u | tr '\n' ' ') "
    for round in 1 2 3; do
        for b in $list; do
            case $bound in *" $b "*) continue ;; esac
            mine="$KARI_CLAIM_DIR/w$b-$$-$me"
            kari_claimed "$b" "$mine" && continue
            if ! mkdir "$mine" 2>/dev/null; then
                [ -d "$mine" ] && { echo "$b"; exit 0; }
                continue
            fi
            # (two scripts may have claimed the same window at the same moment: whoever sees the other one gives it up)
            if kari_claimed "$b" "$mine"; then
                rmdir "$mine" 2>/dev/null
                sleep "0.$(($$ % 9 + 1))"
                continue
            fi
            echo "$b"
            exit 0
        done
        sleep 1
    done
    echo "kari_port: no free port window in $KARI_CLAIM_DIR; the script's own port is used" >&2
    exit 1
)

# kari_window_problem : why no window can be claimed on this host; nothing when one can.
kari_window_problem() {
    if [ -z "$(kari_started $$)" ]; then echo "ps -o lstart= does not work here"
    elif [ -L "$KARI_CLAIM_DIR" ]; then echo "$KARI_CLAIM_DIR is a symbolic link"
    elif [ -e "$KARI_CLAIM_DIR" ] && [ ! -d "$KARI_CLAIM_DIR" ]; then echo "$KARI_CLAIM_DIR is not a directory"
    elif [ -d "$KARI_CLAIM_DIR" ] && [ ! -w "$KARI_CLAIM_DIR" ]; then echo "$KARI_CLAIM_DIR cannot be written"
    fi
}
# ---- tests/run_all_suite.sh: the port windows of a whole suite

# kari_suite_take ME WINDOW... : claims every WINDOW (the base of 1000 ports) for this script (ME: kari_started $$), or none of them.
kari_suite_take() {
    _kst_me=$1; shift; _kst_got=""
    for _kst_w; do
        _kst_mine="$KARI_CLAIM_DIR/w$_kst_w-$$-$_kst_me"
        kari_claimed "$_kst_w" "$_kst_mine" && break
        mkdir "$_kst_mine" 2>/dev/null || [ -d "$_kst_mine" ] || break
        _kst_got="$_kst_got $_kst_mine"
        # (two may have claimed it at the same moment: whoever sees the other one gives it up)
        kari_claimed "$_kst_w" "$_kst_mine" && break
        shift
    done
    [ "$#" -eq 0 ] && return 0
    for _kst_mine in $_kst_got; do rmdir "$_kst_mine" 2>/dev/null; done
    return 1
}

# kari_suite_claim GIVEN JOBS EXTRAS : the windows of a suite, claimed as a script's own one is: those of the slots (BASE + slot * 1000, slot < JOBS) and,
# with EXTRAS 1, the 8 extra windows (run_dag_ci_test.sh), those of them that end at or below 65535.  BASE is GIVEN (KARI_PORT_BASE_MIN of the caller) or,
# with "" for it, the first from 20000 whose slot windows nobody holds.  Prints "BASE EXTRA": the extra windows are at BASE + 29000, where those are
# held right behind the slots, and EXTRA is 0 when that is held too.  Status 2: GIVEN (or every base) is held by a script that runs; 1: nothing can be claimed
# on this host.
kari_suite_claim() (
    set +euf
    unset IFS
    given=$1; jobs=$2
    me=$(kari_started $$)
    [ -n "$me" ] || exit 1
    [ -d "$KARI_CLAIM_DIR" ] || (umask 0; mkdir -m 1777 "$KARI_CLAIM_DIR") 2>/dev/null
    [ -d "$KARI_CLAIM_DIR" ] && [ ! -L "$KARI_CLAIM_DIR" ] && [ -w "$KARI_CLAIM_DIR" ] || exit 1
    bases=$given
    if [ -z "$bases" ]; then
        b=20000
        while [ $((b + jobs * 1000)) -le 65536 ]; do bases="$bases $b"; b=$((b + 1000)); done
    fi
    for round in 1 2 3; do
        for b in $bases; do
            slots=""; s=0
            while [ "$s" -lt "$jobs" ]; do slots="$slots $((b + s * 1000))"; s=$((s + 1)); done
            kari_suite_take "$me" $slots || continue
            extra=0
            if [ "$3" = 1 ]; then
                for x in $((b + 29000)) $((b + jobs * 1000)); do
                    list=""; k=0
                    while [ "$k" -lt 8 ]; do
                        [ $((x + k * 1000 + 1000)) -le 65536 ] && list="$list $((x + k * 1000))"
                        k=$((k + 1))
                    done
                    kari_suite_take "$me" $list && { extra=$x; break; }
                done
            fi
            echo "$b $extra"
            exit 0
        done
        sleep "0.$(($$ % 9 + 1))"
    done
    exit 2
)

# kari_suite_release : the claims of this script are given up.
kari_suite_release() {
    rmdir "$KARI_CLAIM_DIR"/w*-$$-* 2>/dev/null
    return 0
}

# ---- the loopback aliases are the host's: one run at a time

KARI_ALIAS_LOCK=${KARI_ALIAS_LOCK:-/tmp/kari-alias.lock}

# kari_alias_held : this script runs under the lock already (lockf -k /tmp/kari-alias.lock sh tests/..., or flock): to wait for it would not end.
kari_alias_held() (
    set -f
    unset IFS
    p=$$
    while [ "${p:-0}" -gt 1 ]; do
        set -- x $(ps -o args= -p "$p" 2>/dev/null)
        _kah_c=${2:-}
        case ${_kah_c##*/} in
            lockf|flock) case " $* " in *" $KARI_ALIAS_LOCK "*) exit 0 ;; esac ;;
        esac
        p=$(ps -o ppid= -p "$p" 2>/dev/null | tr -cd '0-9')
    done
    exit 1
)

# kari_alias_lock DIR : waits for the lock KARI_ALIAS_LOCK (lockf(1) or flock(1)); a helper keeps it until kari_alias_unlock DIR, or until this script is
# gone (its files are in DIR).  A wait ends the shell when DIR is removed or the script is gone (an interrupted suite: no test starts after it).  Nothing where there is neither, or when this script runs under that lock already.
kari_alias_lock() {
    _kal_pid=""
    [ "${KARI_ALIAS_LOCKED:-}" = "$KARI_ALIAS_LOCK" ] && return 0
    kari_alias_held && return 0
    [ -e "$KARI_ALIAS_LOCK" ] || (umask 0; : >> "$KARI_ALIAS_LOCK") 2>/dev/null
    mkdir -p "$1" && : > "$1/alias.hold" || return 0
    rm -f "$1/alias.got"
    _kal_keep=': > "$1/alias.got"; while [ -e "$1/alias.hold" ] && kill -0 "$2" 2>/dev/null; do sleep 0.2; done'
    if command -v lockf >/dev/null 2>&1; then
        lockf -k "$KARI_ALIAS_LOCK" sh -c "$_kal_keep" kari-alias-lock "$1" "$$" &
    elif command -v flock >/dev/null 2>&1; then
        sh -c 'exec 9< "$3" && flock 9 || exit 1; '"$_kal_keep" kari-alias-lock "$1" "$$" "$KARI_ALIAS_LOCK" &
    else
        return 0
    fi
    _kal_pid=$!
    _kal_i=0
    while [ ! -e "$1/alias.got" ]; do
        if ! kari_alive "$_kal_pid" && [ ! -e "$1/alias.got" ]; then
            echo "lib_proc.sh: no lock on $KARI_ALIAS_LOCK: the test runs without it" >&2
            return 0
        fi
        if [ ! -e "$1/alias.hold" ] || ! kill -0 $$ 2>/dev/null; then
            kill "$_kal_pid" 2>/dev/null
            exit 1
        fi
        _kal_i=$((_kal_i + 1))
        [ "$_kal_i" -eq 20 ] && echo "waiting for $KARI_ALIAS_LOCK: another run has the loopback aliases"
        sleep 0.1
    done
    return 0
}

# kari_alias_unlock DIR : gives up the lock of kari_alias_lock DIR.
kari_alias_unlock() {
    rm -f "$1/alias.hold"
    [ -z "${_kal_pid:-}" ] || wait "$_kal_pid" 2>/dev/null
    _kal_pid=""
    return 0
}

# Said once, when the script reads this file: kari_port runs in $(...), which keeps nothing.
if [ -z "${KARI_PORT_BASE:-}${KARI_SUITE_RUNNER:-}" ]; then
    _kwp=$(kari_window_problem)
    [ -z "$_kwp" ] || echo "lib_proc.sh: $_kwp: no port window of its own for this script, its fixed ports are used" >&2
fi

# kari_wait_log LOG PATTERN SECONDS [COUNT] : wait until LOG has COUNT (default 1) lines matching PATTERN (grep basic regex), at
# most SECONDS.  A LOG that does not exist yet has no line: grep -c prints nothing for it, so the count is taken as 0 (an empty
# operand of [ -ge ] is "[: : bad number").
# A LOG that an earlier start wrote is emptied (: > LOG) directly before the next "cmd > LOG ... &": the new process empties
# it only after the script has gone on, so the wait can find the old line and what is read next is empty.
kari_wait_log() {
    _kwl_i=0
    while [ "$_kwl_i" -lt $(($3 * 10)) ]; do
        _kwl_n=$(grep -c -- "$2" "$1" 2>/dev/null)
        [ "${_kwl_n:-0}" -ge "${4:-1}" ] && return 0
        sleep 0.1; _kwl_i=$((_kwl_i + 1))
    done
    return 1
}

# kari_test_conf SRC DST PORT SOCKET : copy the server configuration SRC (tests/karidns-test.conf) to DST with the port of
# its options { } replaced by PORT and a `socket "SOCKET";` added to its control-channel { }.  A control-channel without a
# socket binds /var/run/karidns/control.sock, and the server unlinks and re-binds that path: tests that run side by side
# (tests/run_all_suite.sh -j) would steal it from each other and reach each other's server with karictl.
# SOCKET must be in a directory of the test that is owned by root (or by the caller) and not writable by others.
kari_test_conf() {
    awk -v port="$3" -v sock="$4" '
        !done_port && /^[ \t]*port[ \t]+[0-9]+[ \t]*;/ { sub(/[0-9]+/, port); done_port = 1 }
        { print }
        /^control-channel[ \t]*\{/ { print "    socket \"" sock "\";" }' "$1" > "$2"
}

# kari_private_zones ROOT DIR [PORT] : a private copy of the zone files for a test that edits them (a serial, an appended $INCLUDE): DIR/zones is a copy of ROOT/tests/zones (readable by every
# user: the server runs as nobody) and DIR/karidns.conf is ROOT/tests/karidns-test.conf with the zone files of ./tests/zones/ read from there.  A test must never edit the tracked
# files in the tree: run as root it leaves them root-owned (an edit that is put back by mv of a copy made by root) or changed (a test that was killed).  DIR is a directory under TMPDIR.
# PORT replaces the port of the options block (tests/karidns-test.conf names 10053).  The control channel has the socket DIR/ctl.sock, not the default one, which one
# server of a host has at a time; DIR/karictl.conf is the configuration of karictl for it.
kari_private_zones() {
    mkdir -p "$2/zones" || return 1
    cp -R "$1/tests/zones/." "$2/zones/" || return 1
    chmod 755 "$2" "$2/zones" && chmod -R a+rX "$2/zones" || return 1
    sed "s#\"[.]/tests/zones/#\"$2/zones/#" "$1/tests/karidns-test.conf" > "$2/karidns.tmp" || return 1
    kari_test_conf "$2/karidns.tmp" "$2/karidns.conf" "${3:-10053}" "$2/ctl.sock" || return 1
    rm -f "$2/karidns.tmp"
    chmod 644 "$2/karidns.conf"
    kari_ctl_conf "$1/tests/karictl-test.conf" "$2/karictl.conf" "$2/ctl.sock"
}

# kari_ctl_conf SRC DST SOCKET : the karictl.conf SRC (tests/karictl-test.conf) with the `socket` of the test's server
# (mode 0600, as karictl wants it).
kari_ctl_conf() {
    { printf 'socket "%s";\n' "$3"; cat "$1"; } > "$2"
    chmod 0600 "$2"
}

# kari_soa_status DAG PORT NAME [SECONDS [DAG OPTION...]]: "STATUS SERIAL" of the first answer of 127.0.0.1:PORT to NAME SOA ("SERVFAIL -",
# "NOERROR 7"; "-" when the answer section has no SOA), tries of 1 s for at most SECONDS (default 10); "none" when no try was answered.  For the
# checks that a zone is NOT served: a try that timed out is not an answer, and under +short dag (as dig) prints ";; communications error ...
# timed out" on stdout, so `[ -z "$(dag ... +short)" ]` read one lost answer as a served zone (CI 45941653632, 45959679380).
kari_soa_status() {
    _ks_dag=$1; _ks_port=$2; _ks_name=$3; _ks_secs=${4:-10}
    shift 3; [ $# -gt 0 ] && shift
    _ks_i=0
    while kari_poll _ks_i $((_ks_secs * 2)) $((_ks_secs + 60)); do
        _ks_out=$("$_ks_dag" @127.0.0.1 -p "$_ks_port" "$_ks_name" SOA +nohexdump +time=1 +tries=1 +noall +comments +answer "$@" 2>/dev/null || true)
        _ks_st=$(printf '%s\n' "$_ks_out" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1)
        if [ -n "$_ks_st" ]; then
            _ks_ser=$(printf '%s\n' "$_ks_out" | awk '$4 == "SOA" && $7 ~ /^[0-9]+$/ { print $7; exit }')
            echo "$_ks_st ${_ks_ser:--}"
            return 0
        fi
        sleep 0.5; _ks_i=$((_ks_i + 1))
    done
    echo none
}
# kari_unserved STATUS: true when STATUS (of kari_soa_status) is an answer without the zone's SOA (SERVFAIL, REFUSED, ...); "none" (no answer) is not
kari_unserved() { case "$1" in none|"NOERROR "[0-9]*) return 1 ;; *) return 0 ;; esac; }

# kari_wait_answer DAG PORT NAME [SECONDS]: wait until the server on 127.0.0.1:PORT
# answers NAME SOA, at most SECONDS (default 15).  For a test that starts karidns
# and queries it at once: a fixed sleep is too short when the host is busy (tests
# run in parallel under tests/run_all_suite.sh).
# named: wait for "all zones loaded" in its log first; until it has its views it answers REFUSED, which is an answer.
kari_wait_answer() {
    _kw_i=0
    while kari_poll _kw_i $(( ${4:-15} * 5 )) $((${4:-15} + 60)); do
        # the exit status, not the output: dag prints "no servers could be reached" too (exit 9, as dig)
        "$1" @127.0.0.1 -p "$2" "$3" SOA +short +nohexdump +time=1 +tries=1 >/dev/null 2>&1 && return 0
        sleep 0.2
        _kw_i=$((_kw_i + 1))
    done
    return 1
}

# kari_wait_port PORT [SECONDS]: wait until something listens on (TCP) or is bound to (UDP) local port PORT, at most SECONDS (default 10), polling every 0.1 s.
# For a test that starts a mock server (or karidns) in the background and queries it at once: a fixed `sleep 0.1` is shorter than the time a perl mock needs
# to load its modules on a busy or slow host (dag then got "connection refused" before the one-shot mock had called listen).  It looks at the socket table
# (netstat, else ss) and never connects, so a mock that serves one connection is not used up by the probe.  A listening or bound socket has a wildcard
# foreign address; a connection has not.  Without netstat and ss it sleeps 1 s.  Returns 1 (and says so on stderr) when the port did not appear.
kari_wait_port() {
    if ! command -v netstat >/dev/null 2>&1 && ! command -v ss >/dev/null 2>&1; then sleep 1; return 0; fi
    _kp_i=0
    while [ "$_kp_i" -lt $(( ${2:-10} * 10 )) ]; do
        if [ "${3:-}" = tcp ]; then
            { netstat -an 2>/dev/null || ss -an 2>/dev/null; } | grep -E "[.:]$1[[:space:]]" | grep -q LISTEN && return 0
        else
            { netstat -an 2>/dev/null || ss -an 2>/dev/null; } | grep -Eq "[.:]$1[[:space:]]+[^[:space:]]*[*]" && return 0
        fi
        sleep 0.1
        _kp_i=$((_kp_i + 1))
    done
    echo "kari_wait_port: nothing is ${3:+TCP }listening on port $1 after ${2:-10} s" >&2
    return 1
}

# kari_wait_tcp_port PORT [SECONDS]: like kari_wait_port, but then also waits for a TCP socket in LISTEN state (a server with both sockets is ready for both).  kari_wait_port also matches the UDP socket of the same
# port (its foreign address is `*.*` too), and karidns binds UDP before it listens on TCP: a test whose first query is TCP (+tcp, +vc, +keepopen, AXFR/IXFR,
# DoT, DoH, karictl, +trace over TCP) got "Connection refused" in the gap (CI flake 123).  Use this one there, and do not ignore a time-out (`|| true`).
kari_wait_tcp_port() { kari_wait_port "$1" "${2:-10}" && kari_wait_port "$1" "${2:-10}" tcp; }

# kari_ask_retry DAG PORT NAME EXPECT [TRIES]: ask 127.0.0.1:PORT for NAME (A) until the answer contains EXPECT, at most TRIES times (default 25), 0.2 s apart.
# A query for a database zone that is out of memory is refused at once (SERVFAIL with EDE 14, Not Ready) while the zones in memory are above 110% of memory-limit:
# the cache manager takes zones out every 50 ms (not the ones that came in less than 100 ms ago), and the client asks again, as a resolver does.  How many zones
# the limit holds depends on the allocator's size classes (0.7 counts the blocks the allocator holds), so a test that asks for zones that are out of memory
# one after the other must not count on every one of them being read at the first try.  KARI_ASK_REFUSED is how many of the tries were such refusals, KARI_ASK_ODD
# how many were something else (a time-out, another rcode): a refusal is the server's answer, anything else is a defect.
kari_ask_retry() {
    KARI_ASK_REFUSED=0
    KARI_ASK_ODD=0
    _ka_i=0
    while [ "$_ka_i" -lt "${5:-25}" ]; do
        _ka_out=$("$1" @127.0.0.1 -p "$2" "$3" A +nohexdump +time=5 +tries=1 2>/dev/null)
        case "$_ka_out" in
            *"$4"*) return 0 ;;
            *"status: SERVFAIL"*"EDE: 14"*) KARI_ASK_REFUSED=$((KARI_ASK_REFUSED + 1)) ;;
            *) KARI_ASK_ODD=$((KARI_ASK_ODD + 1)) ;;
        esac
        sleep 0.2
        _ka_i=$((_ka_i + 1))
    done
    return 1
}

# kari_tree_user [DIR] : the user a build in DIR (default .) runs as when the test runs as root: the user who ran sudo, else (a root shell without sudo:
# sudo -i, su -, ssh root@) the owner of DIR/Makefile when that account exists here.  Prints nothing and returns 1 when the build runs as the caller: not root, or a tree that root owns.
kari_tree_user() {
    [ "$(id -u)" = "0" ] || return 1
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then echo "$SUDO_USER"; return 0; fi
    _kt_u=$(stat -f %Su "${1:-.}/Makefile" 2>/dev/null || stat -c %U "${1:-.}/Makefile" 2>/dev/null) || return 1
    # an owner without an account here (a CI VM whose checkout belongs to the runner's uid on the host: stat prints the number) is nobody to su to
    [ -n "$_kt_u" ] && [ "$_kt_u" != root ] && id -u "$_kt_u" >/dev/null 2>&1 || return 1
    echo "$_kt_u"
}

# kari_make [-C DIR] TARGET... : make as the owner of the tree (kari_tree_user).  A test run as root (sudo sh tests/run_all_suite.sh, or a root shell) that runs
# a plain make leaves root-owned objects and binaries in the tree, which the next build as the normal user cannot replace.  Not root: a plain make.
# One make at a time in a tree (lockf or flock on DIR/.kari-make.lock): two tests of a parallel run that both miss a program would both link it, and the second
# takes it away while a third starts it.  Without either tool: a plain make.
kari_make() {
    if [ "${1:-}" = "-C" ]; then _km_dir=${2:-.}; else _km_dir=.; fi
    _km_lock=""
    if command -v lockf >/dev/null 2>&1; then _km_lock="lockf -k"
    elif command -v flock >/dev/null 2>&1; then _km_lock="flock"; fi
    if _km_user=$(kari_tree_user "$_km_dir"); then
        _km_args=""
        for _km_a in "$@"; do _km_args="$_km_args '$_km_a'"; done
        su -m "$_km_user" -c "${_km_lock:+$_km_lock '$_km_dir/.kari-make.lock'} make $_km_args"
    else
        ( : >> "$_km_dir/.kari-make.lock" ) 2>/dev/null || _km_lock=""          # (a tree that this user cannot write to: what is up to date there is still found so)
        ${_km_lock:+$_km_lock "$_km_dir/.kari-make.lock"} make "$@"
    fi
}

# kari_default_db_drivers : the DB_DRIVERS a test build of karidns-dbloader gets when there is no loader to copy them from: "sqlite3 postgresql" when
# libpq is installed (pkg-config or pg_config, like the Makefile's DBPG_HAVE; CI builds both), else "sqlite3".  KARIDNS_DB_DRIVERS overrides it.
# A plain `make karidns-dbloader` builds sqlite3 only, which made every PostgreSQL test SKIP on a host that has libpq and a server.
kari_default_db_drivers() {
    if [ -n "${KARIDNS_DB_DRIVERS:-}" ]; then echo "$KARIDNS_DB_DRIVERS"; return 0; fi
    if { pkg-config --exists libpq || pg_config --version; } >/dev/null 2>&1; then echo "sqlite3 postgresql"; else echo "sqlite3"; fi
}

# kari_make_dbloader : (re)build karictl and karidns-dbloader and KEEP the drivers of the loader that is there.  A plain make of karidns-dbloader
# builds the default DB_DRIVERS (sqlite3 only) when a source is newer than the binary, which silently turned the PostgreSQL tests of the same run
# into SKIPs.  Without a loader yet kari_default_db_drivers applies.
kari_make_dbloader() {
    _kd=""
    [ -x ./karidns-dbloader ] && _kd=$(./karidns-dbloader --drivers 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
    if [ -n "$_kd" ]; then
        kari_make karictl karidns-dbloader "DB_DRIVERS=$_kd"
    else
        kari_make karictl karidns-dbloader "DB_DRIVERS=$(kari_default_db_drivers)"
    fi
}

# kari_make_dbloader_tsan : karidns-dbloader-tsan with the drivers of ./karidns-dbloader (the default drivers when there is none)
kari_make_dbloader_tsan() {
    _kd=""
    [ -x ./karidns-dbloader ] && _kd=$(./karidns-dbloader --drivers 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
    if [ -n "$_kd" ]; then
        kari_make karidns-dbloader-tsan "DB_DRIVERS=$_kd"
    else
        kari_make karidns-dbloader-tsan "DB_DRIVERS=$(kari_default_db_drivers)"
    fi
}

# 0.7 store S3, DB_DIFF_STORE=cold (run_db_file_diff_test.sh, run_db_signed_diff_test.sh): the database server B (pid in SB) was started with a `store` (STORE_STMT in its conf) and has read
# every zone; it is stopped (a clean stop) and started again on the same store with an idle program in the place of the loader, so every answer of B is made from the store alone
# ("store-cold": a zone is attached on the first query for it).  store_cold_restart DIR CONFNAME LOG: the conf file is DIR/CONFNAME, LOG the log of the first run; the caller defines
# wait_log, pass, fail and KARIDNS.  Without DB_DIFF_STORE=cold it does nothing.
# store_stmt DIR: the `store` statement of the database server: a zone store in DIR/store with DB_DIFF_STORE=cold or DB_STORE=on (the store-on variants of the database tests,
# 0.7 WP7b: tests/run_db_<name>_store_test.sh), else `store none;` (the old behaviour whatever /var/db/karidns says on the host)
store_stmt() { if [ "${DB_DIFF_STORE:-}" = cold ] || [ "${DB_STORE:-}" = on ]; then printf 'store "%s/store"; store-hot-list no;' "$1"; else printf 'store none;'; fi; return 0; }
# KARI_STOP_WAIT_TENTHS: how long (tenths of a second) a test waits for a karidns it sent SIGTERM before it kills it.  The Manager gives a Backend in the
# clean checkpoint of its zone store up to 120 s (SHUTDOWN_STORE_KILL_MS, 0.7); a test that kills the Manager sooner leaves that Backend holding the
# store, and its next start finds the store "in use by another server" or the old control socket (suite 2026-11-26: run_db_memdefault_test after a
# 12.4 s stop).  A server that stops at once is not waited for longer.
KARI_STOP_WAIT_TENTHS=${KARI_STOP_WAIT_TENTHS:-1300}
store_cold_restart() {
    [ "${DB_DIFF_STORE:-}" = cold ] || return 0
    kill -TERM "$SB" 2>/dev/null
    # (the Manager gives a Backend in the clean checkpoint of its store up to 120 s, SHUTDOWN_STORE_KILL_MS: a new server started before the old one ended finds the store
    # "in use by another server"; suite 2026-11-26)
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SB" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    printf '#!/bin/sh\nexec sleep 100000\n' > "$1/idle-loader"; chown 0:0 "$1/idle-loader"; chmod 755 "$1/idle-loader"
    sed "s|loader-path \"[^\"]*\"|loader-path \"$1/idle-loader\"|" "$1/$2" > "$1/cold-$2"
    "$KARIDNS" -c "$1/cold-$2" -f > "$3.cold" 2>&1 &
    SB=$!
    if ! wait_log "$3.cold" "\[Store\] the zone store is on" 30; then fail "store-cold: the database server did not open its store again"; sed 's/^/         /' "$3.cold" | tail -10; return 1; fi
    pass "store-cold: the database server runs on its store with an idle loader (every zone is attached on its first query)"
}

# store_prefill (DB_STORE=on, 0.7 WP7b): the zones of a server that has a store are in memory after its first start (the store protocol brings every body in); the tests of the old behaviour
# start from zones that are out of memory.  A server that is started again on its store has exactly that: the zones are stored and not in memory (they are attached on their first query).  So
# after the first start of a test, once the background fetch has put every body in the store, the server is stopped and started again.  Once per test ($T/store.filled).  The caller
# defines SRV, T, KARIDNS, KCTL (the karictl command line), stop_srv; the configuration is $T/k.conf and the log $T/srv.log.
store_prefill() {
    [ "${DB_STORE:-}" = on ] || return 0
    [ -e "$T/store.filled" ] && return 0
    : > "$T/store.filled"
    _sp_i=0
    while kari_poll _sp_i 1800 210; do
        _sp_kv=$($KCTL -t 5 store -k 2>/dev/null)
        _sp_k=$(echo "$_sp_kv" | sed -n 's/^store\.zones\.known=//p')
        _sp_s=$(echo "$_sp_kv" | sed -n 's/^store\.zones\.stored=//p')
        _sp_f=$(echo "$_sp_kv" | sed -n 's/^store\.recon\.bodies\.in_flight=//p')
        _sp_r=$(echo "$_sp_kv" | sed -n 's/^store\.zones\.rejected=//p')          # (a zone the loader cannot read, or the Backend refuses, stays known and is flagged: it is not waited for)
        [ $((${_sp_k:-1} - ${_sp_r:-0})) -le 0 ] && [ "${_sp_s:-0}" -gt 0 ] && [ "${_sp_f:-1}" = 0 ] && break
        sleep 0.1
        _sp_i=$((_sp_i + 1))
    done
    [ $((${_sp_k:-1} - ${_sp_r:-0})) -le 0 ] && [ "${_sp_s:-0}" -gt 0 ] && [ "${_sp_f:-1}" = 0 ] || fail "store_prefill: the store was not filled (known '$_sp_k', stored '$_sp_s', in flight '$_sp_f')"
    $KCTL dbstatus 2>/dev/null | grep '^fetchq:' | tr ' ' '\n' | sed -n 's/^peak=//p' | head -1 > "$T/fill.peak"        # (the most fetches the fill had in flight: tests of fetch-concurrency look at it)
    stop_srv
    : > "$T/srv.log"
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    SRV=$!
    _sp_i=0
    while [ $_sp_i -lt 1800 ] && ! grep -q "\[DB\] initial load complete" "$T/srv.log" 2>/dev/null; do sleep 0.1; _sp_i=$((_sp_i + 1)); done
    grep -q "\[DB\] initial load complete" "$T/srv.log" || fail "store_prefill: no 'initial load complete' after the restart"
    return 0
}

# kari_lab_zones : the zone files of tests/zones/ that are part of the repository (tests/zones/LAB_ZONES), one path relative to the source root per line.  Tests that run
# side by side (tests/run_all_suite.sh -j) write temporary zone files of their own into tests/zones/ while they run (ttl_clamp_test.zone, ...), so a glob of
# tests/zones/*.zone sees files come and go: a test that takes "every lab zone" (run_db_dump_test.sh: reference stream and database must hold the same zones) lists them here.
kari_lab_zones() {
    sed 's#^#tests/zones/#' "${ROOT:-.}/tests/zones/LAB_ZONES"
}

# kari_udp_snap FILE / kari_udp_delta FILE: the counters of `netstat -s -p udp` now, and what changed since the snapshot (the client and the server of a test are on one host, so a datagram that a socket buffer
# could not take, "dropped due to full socket buffers", is counted here whichever side lost it; the server's own counters do not see it).  The lines are "+N label", the drops and errors among them.
kari_udp_snap() { netstat -s -p udp 2>/dev/null | sed -n 's/^[[:space:]]*\([0-9][0-9]*\) \(.*[a-z].*\)$/\2=\1/p' > "$1"; }
kari_udp_delta() {
    netstat -s -p udp 2>/dev/null | sed -n 's/^[[:space:]]*\([0-9][0-9]*\) \(.*[a-z].*\)$/\2=\1/p' | awk -F= 'NR == FNR { a[$1] = $2; next } { d = $2 - a[$1]; if (d != 0) printf "    %+d %s\n", d, $1 }' "$1" -
}

# kari_lost_diag KARICTL PORT ZONE... : zones whose query got no right answer (the first 10 are looked at).  For each: what the server says about the zone (karictl store zone: the record, whether it is in memory,
# where it is on its way there, the claims of the attach and of the fetch) and what a query for www.ZONE gets now (a query that is answered now was lost on the way, or waited for a wake-up that did not come).
kari_lost_diag() {
    _kld_ctl=$1
    _kld_port=$2
    shift 2
    _kld_n=0
    for _kld_z in "$@"; do
        [ "$_kld_n" -ge 10 ] && break
        _kld_n=$((_kld_n + 1))
        echo "  [lost diag] $_kld_z"
        printf '    server: %s\n' "$($_kld_ctl store -k zone "$_kld_z" 2>&1 | grep -E '^store\.zone\.(state|attached|elem|resident|staged|elem_state|att_claim|att_claim_req|att_claim_workers|fetch_claim)=|ERROR' | tr '\n' ' ')"
        printf '    dbstatus: %s\n' "$($_kld_ctl dbstatus "$_kld_z" 2>&1 | head -3 | tr '\n' ' ')"
        printf '    a query now: %s\n' "$(./dag @127.0.0.1 -p "$_kld_port" "www.$_kld_z" A +noall +comments +answer +nohexdump +time=3 +tries=1 2>&1 | grep -E 'status:|timed out|no servers|^www' | head -3 | tr '\n' ' ')"
    done
}

# kari_ipc_diag KARICTL LOG : for a test that lost a query (or got a wrong answer under load) on a server it started.  KARICTL is the command that
# reaches that server ("./karictl -c conf"), LOG its log.  Prints the drop counters between the routers and the workers that are not 0
# (karictl ipcstats, 0.7: a query dropped there was never counted anywhere before) and the lines of the log about the IPC and UDP socket buffers
# and the drops ("[IPC] ... asked N, got M", at debug 1 since 0.7.1, says a buffer did not get the size asked for; ipcbuf.*.got has the sizes).  So the next failure shows whether the loss was there.
kari_ipc_diag() {
    _kid_ctl=$1
    _kid_log=$2
    echo "  [ipc diag] karictl ipcstats (counters that are not 0):"
    _kid_out=$($_kid_ctl ipcstats 2>&1)
    _kid_nz=$(printf '%s\n' "$_kid_out" | grep -v '=0$')
    if [ -n "$_kid_nz" ]; then printf '%s\n' "$_kid_nz" | sed 's/^/    /'; else printf '%s\n' "$_kid_out" | head -3 | sed 's/^/    all 0, or no answer: /'; fi
    echo "  [ipc diag] buffer and drop lines of $_kid_log:"
    grep -h '\[IPC\]\|\[Network\] .*\(SO_RCVBUF\|SO_SNDBUF\)\|dropped [0-9]* UDP message' "$_kid_log" 2>/dev/null | head -6 | cut -c1-500 | sed 's/^/    /'
    echo "  [ipc diag] kern.ipc.maxsockbuf=$(sysctl -n kern.ipc.maxsockbuf 2>/dev/null) net.local.dgram.recvspace=$(sysctl -n net.local.dgram.recvspace 2>/dev/null)"
}

# kari_share_sqlite FILE... : a SQLite3 file the signer uses holds the private keys, and karidns-signer refuses one that other users can read (0.7 review W1-L3).
# A test that shares it with the server's loader (the user nobody) makes nobody the owner of the file and of its -wal / -shm, mode 0660 (the signer of the
# tests runs as root); not root: 0660, ours.  The signer's lock file (*.signer.lock) is left alone: it must stay the signer's.
kari_share_sqlite() {
    for _f in "$@"; do
        case $_f in *.signer.lock) continue ;; esac
        [ -e "$_f" ] || continue
        chmod 660 "$_f"
        if [ "$(id -u)" = 0 ] && id nobody >/dev/null 2>&1; then chown nobody "$_f"; fi
    done
    return 0
}

# kari_now : the time of day (UTC) with milliseconds, for the diagnostics (FreeBSD's date(1) has no %N)
kari_now() { perl -MTime::HiRes=time -MPOSIX=strftime -e '$t = time; print strftime("%H:%M:%S", gmtime($t)), sprintf(".%03d\n", ($t - int($t)) * 1000)' 2>/dev/null || date -u '+%H:%M:%S'; }

# kari_try_snap DIR [KARICTL] / kari_noanswer_diag DIR KARICTL LOG PORT NAME TYPE [PROC] : a query to a server of the test that got no answer (CI flakes rows 9, 10, 34 and
# the gap.test case: one try, or all of them, lost to 127.0.0.1 on a quiet runner).  kari_try_snap, before the try: its time, `netstat -s -p udp`,
# net.inet.ip.intr_queue_drops and (with KARICTL) karictl ipcstats into DIR.  kari_noanswer_diag, when the try got no answer, prints to stdout what tells the
# places apart: the drops of the loopback netisr IP queue and the UDP counters of the host since the try; the server's ipcstats since the try
# (ipcworker.N.queries grew: a worker read the query and udp_one() ran it; ipc.*dropped*: lost between a worker and a router); the store counters of
# queries dropped without an answer (store.park.drop.*, store.lookup.drop.*: parked and dropped at park-timeout, the queue, the room) and the fetchq line;
# the last lines of the server's log; then a query now, and the UDP counters during it: "dropped due to no socket" growing is a reply that came after
# the client had given up (a late reply, not a lost one).  KARICTL empty: only the host's counters.  At most 3 blocks per DIR, so a loop that waits does
# not fill the log.  A diagnostic only: the callers' checks and tries are as before.
# CI flake rows 9, 90 (2026-11-28): on the 14.4 runners the workers read the lost queries (ipcworker.N.queries grew) and the replies left seconds later
# ("dropped due to no socket" after the query), from two workers at once, with the zones in memory (the tests run without a store): something held the
# replies after the workers.  So the diag also says, at the moment it runs: the thread states of the server's processes (PROC, a pgrep -f pattern: the
# configuration file the server was started with) with their wait channels and, as root, their kernel stacks; the page-ins from swap and from files and
# the free memory since the try; the server's log without the diag's own control lines; and how long the server then stays silent.
kari_vm_snap() { sysctl -n vm.stats.vm.v_swappgsin vm.stats.vm.v_swappgsout vm.stats.vm.v_vnodepgsin 2>/dev/null | tr '\n' ' '; echo; }
kari_try_snap() {
    mkdir -p "$1" 2>/dev/null
    kari_now > "$1/t0"
    kari_udp_snap "$1/udp.snap"
    sysctl -n net.inet.ip.intr_queue_drops > "$1/iqd" 2>/dev/null || echo 0 > "$1/iqd"
    kari_vm_snap > "$1/vm.snap"
    if [ -n "${2:-}" ]; then $2 ipcstats 2>/dev/null | grep '^[a-z][a-z0-9._]*=[0-9][0-9]*$' > "$1/ipc.snap"; else : > "$1/ipc.snap"; fi
}
# kari_proc_state PATTERN : the threads of the processes whose command line matches PATTERN (pgrep -f), but those that wait as an idle server's do (a thread of
# a pool in uwait, a nap in nanslp, the manager in sigwait, a pipe read in sbwait, a kevent() in kqread: those only counted), and as root the kernel stacks of
# the ones shown
kari_proc_state() {
    _kps_p=$(pgrep -f -- "$1" 2>/dev/null | tr '\n' ' ')
    [ -n "$_kps_p" ] || { echo "      (no process matches $1)"; return 0; }
    ps -H -o pid,lwp,stat,wchan,time,nvcsw,nivcsw,comm -p "$(echo $_kps_p | tr ' ' ',')" > "${TMPDIR:-/tmp}/kari_ps.$$" 2>&1
    awk 'NR == 1 { print; next } $3 !~ /[TDL]/ && $4 ~ /^(uwait|nanslp|sigwait|sbwait|kqread)$/ { idle[$4]++; next } { print; busy[$2] = 1 }
         END { s = ""; for (w in idle) s = s " " idle[w] " " w; print "(and" s ")" }' "${TMPDIR:-/tmp}/kari_ps.$$" | head -24 | sed 's/^/      /'
    if [ "$(id -u)" = 0 ]; then
        _kps_l=$(awk 'NR > 1 && !($3 !~ /[TDL]/ && $4 ~ /^(uwait|nanslp|sigwait|sbwait|kqread)$/) { print $2 }' "${TMPDIR:-/tmp}/kari_ps.$$" | head -12)
        for _kps_t in $_kps_l; do procstat -kk $_kps_p 2>/dev/null | awk -v t="$_kps_t" '$2 == t' | cut -c1-300 | sed 's/^/      /'; done
    fi
    rm -f "${TMPDIR:-/tmp}/kari_ps.$$"
}
kari_noanswer_diag() {
    _kn_d=$1; _kn_ctl=$2; _kn_log=$3; _kn_port=$4; _kn_name=$5; _kn_type=$6; _kn_proc=${7:-}
    _kn_end=$(kari_now)
    kari_udp_snap "$_kn_d/udp.late"
    _kn_vm1=$(kari_vm_snap)
    _kn_q1=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null || echo 0)
    _kn_n=$(cat "$_kn_d/count" 2>/dev/null || echo 0)
    _kn_n=$((_kn_n + 1)); echo "$_kn_n" > "$_kn_d/count"
    if [ "$_kn_n" -gt 3 ]; then
        [ "$_kn_n" = 4 ] && echo "  [no answer diag] $_kn_name $_kn_type at $_kn_end: one more query without an answer (not described again)"
        return 0
    fi
    echo "  [no answer diag] $_kn_name $_kn_type to 127.0.0.1#$_kn_port: asked at $(cat "$_kn_d/t0" 2>/dev/null) UTC, no answer by $_kn_end UTC"
    echo "    net.inet.ip.intr_queue_drops: $(cat "$_kn_d/iqd" 2>/dev/null) -> $_kn_q1 (intr_queue_maxlen=$(sysctl -n net.inet.ip.intr_queue_maxlen 2>/dev/null) net.isr.dispatch=$(sysctl -n net.isr.dispatch 2>/dev/null) hw.ncpu=$(sysctl -n hw.ncpu 2>/dev/null) load: $(sysctl -n vm.loadavg 2>/dev/null))"
    echo "    netstat -s -p udp since the query (the whole host: other tests count too):"
    kari_udp_delta "$_kn_d/udp.snap" | head -12
    echo "$(cat "$_kn_d/vm.snap" 2>/dev/null) $_kn_vm1" | awk '{ printf "    pages since the query: %+d in from swap, %+d out to swap, %+d in from files", $4 - $1, $5 - $2, $6 - $3 }'
    printf '; free memory %s MB; swap: %s\n' "$(( $(sysctl -n vm.stats.vm.v_free_count 2>/dev/null || echo 0) * $(sysctl -n hw.pagesize 2>/dev/null || echo 4096) / 1048576 ))" "$(swapinfo -m 2>/dev/null | tail -n 1 | awk '{ print $3 " MB used of " $2 }')"
    if [ -n "$_kn_proc" ]; then
        echo "    the server's threads at $(kari_now) (a router waits in kqread, a worker in kqread or for its queries; anything else holds the replies):"
        kari_proc_state "$_kn_proc"
    fi
    if [ -n "$_kn_log" ] && [ -f "$_kn_log" ]; then
        echo "    the last lines of $_kn_log (without the [Control] lines of this diag):"
        grep -v '\[Control\] key "(main)": \(ipcstats\|store -k\|dbstatus\)$' "$_kn_log" | tail -n 10 | cut -c1-300 | sed 's/^/      /'
    fi
    if [ -n "$_kn_ctl" ]; then
        echo "    karictl ipcstats since the query (ipcworker.N.queries: read and run by worker N; ipc.*dropped*: lost between a worker and a router):"
        $_kn_ctl ipcstats 2>&1 | awk -F= 'NR == FNR { a[$1] = $2; next } NF == 2 && $2 ~ /^[0-9]+$/ { d = $2 - a[$1]; if (d != 0) printf "      %+d %s (now %s)\n", d, $1, $2; next } { print "      " $0 }' "$_kn_d/ipc.snap" - | head -20
        echo "    karictl store -k, queries dropped without an answer (not 0; counted since the start):"
        $_kn_ctl store -k 2>&1 | grep -E '^store\.(park\.drop\.|lookup\.(drop\.|shed=|expired=|reask_suppressed=|servfail=))|ERROR' | grep -v '=0$' | head -12 | sed 's/^/      /'
        printf '    dbstatus: %s\n' "$($_kn_ctl dbstatus 2>&1 | grep -E 'fetchq:|ERROR' | head -1 | sed 's/^ *//')"
    fi
    _kn_now=$("${ROOT:-.}/dag" @127.0.0.1 -p "$_kn_port" "$_kn_name" "$_kn_type" +nohexdump +time=3 +tries=1 2>&1 | grep -E 'status:|timed out|no servers' | head -2 | tr '\n' ' ')
    printf '    a query now (%s UTC): %s\n' "$(kari_now)" "$_kn_now"
    echo "    netstat -s -p udp from the end of the query to now ('dropped due to no socket': a reply that came late):"
    kari_udp_delta "$_kn_d/udp.late" | head -8
    case $_kn_now in
        *status:*) ;;
        *)  # still silent: how long it stays so (one try of 1 s at a time, at most 20), and the threads once more when it is over or the time is up
            _kn_i=0
            while [ "$_kn_i" -lt 20 ] && ! "${ROOT:-.}/dag" @127.0.0.1 -p "$_kn_port" "$_kn_name" "$_kn_type" +nohexdump +time=1 +tries=1 2>&1 | grep -q 'status:'; do _kn_i=$((_kn_i + 1)); done
            [ "$_kn_i" -lt 20 ] && echo "    answered again at $(kari_now) UTC, after $_kn_i more tries of 1 s" || echo "    still no answer at $(kari_now) UTC (20 more tries of 1 s)"
            if [ -n "$_kn_proc" ]; then
                echo "    the server's threads at $(kari_now):"
                kari_proc_state "$_kn_proc"
            fi ;;
    esac
}

# kari_kernel_lost DIR [KARICTL] : status 0 when a query that got no answer since kari_try_snap DIR was lost in the host's loopback IP input queue and not by the
# server, so that a test whose client makes one try may ask it again once (CI flake row 104, 2026-11-24: one query of 72 to the primary got no answer in dag's one
# try while the next query to the secondary was answered; reproduced on a loaded FreeBSD host 2026-12-02: three loopback flooders beside 200000 sequential
# queries lost 8 to 23 of them, 6 of 8 never read by a worker and 2 read but their replies lost, ipcstats counting no drop, net.inet.ip.intr_queue_drops +2.4 M).
# Loopback hands every datagram, a query and a reply alike, to the one netisr queue of the host (maxlen 256) and a datagram dropped there reaches no socket and
# is told to nobody but that counter.  The verdict needs both: net.inet.ip.intr_queue_drops grew since the snapshot (the queue dropped something in the time
# of the try; host-wide, so another test's flood counts) and, with KARICTL, the server counts no drop of its own (ipc.dropped.total is 0: everything the
# server drops between a worker and a router is counted there); with the number of before the try in DIR/ipcd (kari_drops) it may be that number instead of 0.  Neither alone: a try that fails with the queue quiet is the server's (or a stalled host's)
# and stays a failure; a counted drop of the server stays one even if the queue dropped too.  Without the sysctl (not FreeBSD): never.
kari_drops() { $1 ipcstats 2>/dev/null | sed -n 's/^ipc\.dropped\.total=//p' | head -1; }      # KARICTL: what the server has dropped so far
kari_kernel_lost() {
    _kl_q0=$(cat "$1/iqd" 2>/dev/null) || return 1
    _kl_q1=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null) || return 1
    case $_kl_q0$_kl_q1 in ""|*[!0-9]*) return 1 ;; esac
    [ "$_kl_q1" -gt "$_kl_q0" ] || return 1
    if [ -n "${2:-}" ]; then
        _kl_d=$(kari_drops "$2"); _kl_d0=$(cat "$1/ipcd" 2>/dev/null)
        [ -n "$_kl_d" ] && [ "$_kl_d" = "${_kl_d0:-0}" ] || return 1                  # (a counted drop of the server, or no answer from karictl: not the kernel's)
    fi
    return 0
}

# kari_dag_retry COMMAND [ARGS...] : runs COMMAND (a dag query of one try) and, when its output says it got no answer ("communications error ... timed out",
# "no servers could be reached") and kari_kernel_lost says the host's loopback IP queue dropped datagrams during the try, runs it once more and tells the
# reason on stderr (CI flake row 104, Rule 4: every test whose one-try query compares or checks an answer has the same exposure).  stdout and stderr of the last
# run are passed on, the status is its status.  At most 3 retries per test process ($$).  No karictl: only the host's counter decides, so a test that has a
# server's own drop counter should use kari_kernel_lost with it (tests/run_dnssec_secondary_test.sh ask_diag()).
kari_dag_retry() {
    _kr_d="${TMPDIR:-/tmp}/kari_dr.$$"
    mkdir -p "$_kr_d" 2>/dev/null
    sysctl -n net.inet.ip.intr_queue_drops > "$_kr_d/iqd" 2>/dev/null || rm -f "$_kr_d/iqd"
    "$@" > "$_kr_d/out" 2> "$_kr_d/err"
    _kr_rc=$?
    _kr_n=$(cat "$_kr_d/n" 2>/dev/null || echo 0)
    if [ "$_kr_n" -lt 3 ] && grep -q 'communications error.*timed out\|no servers could be reached' "$_kr_d/out" "$_kr_d/err" 2>/dev/null && kari_kernel_lost "$_kr_d"; then
        echo "$((_kr_n + 1))" > "$_kr_d/n"
        echo "  [retry] a query got no answer while net.inet.ip.intr_queue_drops grew ($(cat "$_kr_d/iqd") -> $(sysctl -n net.inet.ip.intr_queue_drops)): lost in the loopback IP queue, asked once more: $*" >&2
        "$@" > "$_kr_d/out" 2> "$_kr_d/err"
        _kr_rc=$?
    fi
    cat "$_kr_d/out"
    cat "$_kr_d/err" >&2
    rm -f "$_kr_d/out" "$_kr_d/err" "$_kr_d/iqd"
    [ -f "$_kr_d/n" ] || rmdir "$_kr_d" 2>/dev/null
    return $_kr_rc
}

# kari_noanswer_script FILE DIR KARICTL LOG PORT [PROC] : writes a sh script FILE for a test program that is not sh (webadmin/test/it_versions.mjs, IT_LOST_DIAG):
# `sh FILE snap` before a query, `sh FILE diag NAME TYPE` when it got no answer (kari_try_snap, kari_noanswer_diag above, with these arguments)
kari_noanswer_script() {
    cat > "$1" <<EOF
#!/bin/sh
cd "${ROOT:-.}" || exit 0
. "${ROOT:-.}/tests/lib_proc.sh"
case "\$1" in
    snap) kari_try_snap "$2" "$3" ;;
    diag) kari_noanswer_diag "$2" "$3" "$4" "$5" "\$2" "\$3" "${6:-}" ;;
esac
exit 0
EOF
}

# kari_poll NAME N [SECONDS]: the condition of a poll loop, `while kari_poll i 300 && ! ...`: true while the loop's counter (the variable NAME, 0 before
# the loop) is under N and the loop is younger than SECONDS (90).  The count alone is no bound when a try waits: against a server that hangs with its
# socket open 300 tries of 10 s are 50 minutes.  When the time is up the counter is set to N.
kari_poll() {
    eval "_kp_i=\$$1"
    [ "$_kp_i" -lt "$2" ] || return 1
    if [ "$_kp_i" -le 1 ]; then eval "_kp_end_$1=$(( $(date +%s) + ${3:-90} ))"; return 0; fi
    eval "[ $(date +%s) -lt \"\${_kp_end_$1:-9999999999}\" ]" && return 0
    eval "$1=\$2"; return 1
}

# kari_has_file PID FILE: the process has the file (or directory) open (FreeBSD).  By the inode, with fstat(1): procstat -f gives the path only while the kernel's name
# cache has it, and shows "-" on a host that opens many files.
kari_has_file() { fstat -p "$1" "$2" 2>/dev/null | awk 'NR > 1 { f = 1 } END { exit !f }'; }

# kari_tcp_segments PORT DIR COMMAND...: runs COMMAND, which makes one TCP connection to the server on 127.0.0.1 PORT and ends it, under tcpdump (needs root), and writes the lengths of
# the segments with data from the server, in order, to DIR/segments (one a line; a segment that is sent again counts once; DIR/segments.txt: the packets).  Returns 0, 1 when COMMAND
# failed, 2 when nothing can be captured here.  A test that may be stopped ends ${_ks_pid:-} (tcpdump) in its cleanup.  What was held back and what left at once is seen by the segments, whatever the speed of the host.
kari_tcp_segments() {
    _ks_p=$1; _ks_d=$2; shift 2
    [ "$(id -u)" -eq 0 ] && command -v tcpdump >/dev/null 2>&1 || return 2
    rm -f "$_ks_d/segments.cap"; : > "$_ks_d/segments.log"      # (emptied here: the line of the run before is not that of this one)
    tcpdump -i lo0 -n -s 100 --immediate-mode -U -w "$_ks_d/segments.cap" "tcp port $_ks_p" > /dev/null 2> "$_ks_d/segments.log" &
    _ks_pid=$!
    _ks_i=0; until grep -q 'listening on' "$_ks_d/segments.log" || ! kari_alive $_ks_pid || [ $_ks_i -ge 100 ]; do sleep 0.1; _ks_i=$((_ks_i + 1)); done
    grep -q 'listening on' "$_ks_d/segments.log" || { kill $_ks_pid 2>/dev/null; wait $_ks_pid 2>/dev/null; _ks_pid=""; return 2; }
    _ks_rc=0; "$@" || _ks_rc=1
    _ks_i=0; while [ $_ks_i -lt 100 ]; do               # until the capture has the end of the connection
        tcpdump -n -S -r "$_ks_d/segments.cap" 2>/dev/null > "$_ks_d/segments.txt"
        grep -q "\.$_ks_p > .*Flags \[F" "$_ks_d/segments.txt" && break
        sleep 0.1; _ks_i=$((_ks_i + 1))
    done
    kill $_ks_pid 2>/dev/null; wait $_ks_pid 2>/dev/null; _ks_pid=""
    sed -n "s/.*\.$_ks_p > .* seq \([0-9]*\):\([0-9]*\),.*/\1 \2/p" "$_ks_d/segments.txt" | awk '!s[$0]++ {n = $2 - $1; if (n < 0) n += 4294967296; print n}' > "$_ks_d/segments"
    return $_ks_rc
}

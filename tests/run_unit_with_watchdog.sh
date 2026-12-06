#!/bin/sh
# run_unit_with_watchdog.sh - run one unit test binary with a time limit
#
#   sh tests/run_unit_with_watchdog.sh SECONDS BINARY [ARGS...]
#
# The test's output is unbuffered (stdbuf -o0 -e0 when available), so a log shows how far it got even when it never
# finishes. When the binary is still running after SECONDS, the thread backtraces are printed (procstat -kk and lldb
# on FreeBSD, gdb on Linux, whatever is installed) and the process is killed: the exit status is then 124, as timeout(1)
# reports it. A hung unit test thus fails in minutes with a trace instead of blocking a CI job until its own timeout.
#
# The binary runs in a session (and so a process group) of its own, and the whole group is killed on the time-out and when
# the watchdog itself is stopped by a signal: a test that fork()s (test_store's crash-and-recover children) leaves no
# child behind, and a caller that signals only the watchdog's group (tests/run_all_suite.sh --test-timeout) does not
# strand the group of the binary. Without perl (no setsid) only the binary's own PID is killed.
limit=$1
shift
[ -n "$limit" ] && [ "$#" -gt 0 ] || { echo "usage: $0 SECONDS BINARY [ARGS...]" >&2; exit 2; }

name=$1
# perl's setsid() makes the process a session leader; exec keeps the PID, so $! is the PID of the binary (or of stdbuf, which
# execs it) and also the ID of its process group
if command -v stdbuf >/dev/null 2>&1; then
    set -- stdbuf -o0 -e0 "$@"
fi
if command -v perl >/dev/null 2>&1; then
    perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or exit 127' "$@" &
    grouped=1
else
    "$@" &
    grouped=0
fi
pid=$!

# kill_all [now]: TERM, a second, then KILL, the process group of the binary (the binary alone without a group); "now": KILL at once.  A signal
# to the watchdog takes "now": a caller (tests/run_all_suite.sh kill_group) sends KILL to the watchdog 0.1 s after its TERM, and the group of the
# binary must be gone by then, whatever the binary does with TERM.
kill_all() {
    if [ "$grouped" -eq 1 ]; then
        if [ "${1:-}" != now ]; then
            kill -TERM -- "-$pid" 2>/dev/null
            sleep 1
        fi
        kill -KILL -- "-$pid" 2>/dev/null
    fi
    kill -KILL "$pid" 2>/dev/null
}
trap 'kill_all now; wait "$pid" 2>/dev/null; exit 143' TERM
trap 'kill_all now; wait "$pid" 2>/dev/null; exit 130' INT
trap 'kill_all now; wait "$pid" 2>/dev/null; exit 129' HUP

waited=0
while kill -0 "$pid" 2>/dev/null; do
    if [ "$waited" -ge "$limit" ]; then
        echo "*** TIMEOUT: $name (pid $pid) still running after ${limit} s; thread backtraces follow"
        if command -v procstat >/dev/null 2>&1; then
            procstat -kk "$pid" 2>&1
        fi
        if command -v lldb >/dev/null 2>&1; then
            lldb -p "$pid" --batch -o "thread backtrace all" -o "detach" 2>&1 | head -400
        elif command -v gdb >/dev/null 2>&1; then
            gdb -p "$pid" -batch -ex "thread apply all bt" 2>&1 | head -400
        fi
        kill_all
        wait "$pid" 2>/dev/null
        exit 124
    fi
    # not a plain sleep: a shell runs the handler of a trapped signal only after its foreground command ends, and a caller's KILL may follow
    # its TERM within 0.1 s; wait returns at once
    sleep 1 &
    wait "$!"
    waited=$((waited + 1))
done
wait "$pid"
rc=$?
# whatever the binary left behind (a child it forked and did not wait for, after an exit or a crash) is in its group: the group is no longer
# reachable by a caller that kills only the watchdog's group.  The ID of a group cannot be reused while a member lives.
[ "$grouped" -eq 1 ] && kill -KILL -- "-$pid" 2>/dev/null
exit "$rc"

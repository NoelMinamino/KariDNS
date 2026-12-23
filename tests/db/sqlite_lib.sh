# sqlite_lib.sh - reads and writes of an SQLite3 database with the sqlite3 command line tool, for the tests (source it; T is the test's private directory).
#
# q DB SQL: the output of sqlite3 DB SQL.  A sqlite3 that fails is never an empty result: its status and stderr go to stderr and to $T/q.failed, and the
# output says that it failed.  A test calls q_report before its summary (q may run in a subshell, where fail() cannot count).  A call that is meant to fail
# (a refused row, a locked database) runs sqlite3 itself.
q() {
    sqlite3 "$@" > "$T/q.out" 2> "$T/q.err"; q_st=$?
    if [ "$q_st" -ne 0 ]; then
        printf 'sqlite3 exit status %s (%s): %s\n' "$q_st" "$*" "$(head -3 "$T/q.err")" | tee -a "$T/q.failed" >&2
        echo "(sqlite3 failed, status $q_st)"
        return "$q_st"
    fi
    cat "$T/q.out"
}
q_report() { if [ -s "$T/q.failed" ]; then fail "a sqlite3 call failed" "$(cat "$T/q.failed")"; fi; }

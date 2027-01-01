#!/bin/sh
# ==============================================================================
# KariDNS & dag Integrated Test Suite Runner
# ==============================================================================
# Runs all or categorized test scripts and unit test binaries, performs
# pre/post-test process cleanup, measures execution time, and produces a
# formatted summary report.
#
# Usage:
#   sh tests/run_all_suite.sh [options]
#
# Options:
#   -c, --category <name>   Run tests matching category (unit, xfr, dnssec,
#                           update, edns, rrl, catalog, tinydns, core, dag,
#                           regression, gui, all). Comma-separated or multiple -c.
#   -f, --filter <pattern>  Run tests whose name matches pattern.
#   -e, --exclude <list>    Skip tests whose name contains any of the
#                           comma-separated substrings (e.g. used by
#                           `make coverage` to skip ASan/TSan-only suites).
#   -q, --quick             Run fast unit and core tests only.
#   -x, --stop-on-failure   Abort immediately upon first test failure.
#   -j, --jobs <N>          Run N tests at a time (default: $KARI_JOBS, else the
#                           number of CPUs; -j 1 runs one test at a time in
#                           registration order). Tests registered "group:NAME" run one at a
#                           time next to the others, "serial" ones alone, after the batch. See tests/TEST_MATRIX.md.
#   -t, --tests <list>      Run exactly the listed tests (comma-separated; unknown name = error).
#   --fail-on-skip          A test that exits 0 but prints a SKIP line counts as failed.
#   --skip-allow FILE       Like --fail-on-skip, except for the SKIP lines FILE allows: lines "<test><TAB><ERE>" (the test as the suite names it,
#                           tests/x.sh or test_x; # starts a comment).  A SKIP line no entry of its test matches fails the test; so does a whole-test
#                           SKIP whose reason no entry matches.  tests/ci_skip_allow.txt is the list of the coverage jobs.
#   A SKIP line is one of the forms the tests print (skip_lines below): "SKIP:", "[SKIP]", "... SKIP (reason)", a line that starts with SKIP,
#   "Skipping ", "# SKIP" (node --test); not the counts ("2 skipped").  The summary lists every one of them.
#   --full-log              Print the whole log of a failed test.
#   --test-timeout SECONDS  A test still running after SECONDS is stopped (its process group) and fails with "*** TIMEOUT" in its log.
#   --asan                  Run the unit test binaries as their -asan builds (like make unit-tests-asan).
#   --with-gui              Also run the browser tests of the web interface (category gui: Firefox and geckodriver).  Without it, or
#                           --only-gui, -c gui or -t naming one of them, they are not run and do not count in the result; the summary
#                           says how many were left out.
#   --only-gui              Run only the browser tests (category gui).
#   --serial-as-par         Run the tests registered "serial" next to the others (a list of tests that own their ports, directories and databases).
#                           A test that sources tests/db/pg_lib.sh joins the group "pg" instead (one PostgreSQL test at a time; with --pg-clusters it runs next to the others).
#   --pg-clusters           One PostgreSQL cluster per slot (initdb into a temporary directory, 127.0.0.1, port KARI_PORT_BASE_MIN + slot * 1000 + 999;
#                           stopped at the end); a test gets it as KARIDNS_TEST_PG.  Tests registered with the group "pg" then run next to the others.
#   --shard I/N             Run the I-th of N parts (1 <= I <= N) of the selected tests: a fixed split by the times of tests/suite_durations.tsv
#                           (CI runs the parts on N hosts).  --shard-list prints the split of the selected tests (and an estimate per part) and exits.
#   -v, --verbose           Print verbose real-time test output (implies -j 1).
#   -l, --list              List all registered test cases with categories.
#   -h, --help              Show this help message.
#
# Environment: KARI_SUITE_STATUS=<file>  write "total=N passed=N failed=N skipped=N" and a line "failed_tests=<the failed tests>" there when every test has run
# (make coverage-run fails when the file is missing, i.e. the suite stopped early; make coverage-suite-check fails unless failed=0).
# It also has "shard=I/N" (1/1 without --shard) and "selected=N", the number of tests selected before the split into shards (make coverage-suite-check-shards),
# and "checks=N", the sum of the "N checks, M failed" lines of the logs of this run (also printed in the summary: a dropped test or part shows there).
# ==============================================================================

set -u

# ANSI Color codes (disabled if not terminal or NO_COLOR set)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET="\033[0m"
    C_BOLD="\033[1m"
    C_RED="\033[31m"
    C_GREEN="\033[32m"
    C_YELLOW="\033[33m"
    C_BLUE="\033[34m"
    C_CYAN="\033[36m"
    C_WHITE="\033[37m"
    C_BG_RED="\033[41m\033[37m"
    C_BG_GREEN="\033[42m\033[30m"
else
    C_RESET=""
    C_BOLD=""
    C_RED=""
    C_GREEN=""
    C_YELLOW=""
    C_BLUE=""
    C_CYAN=""
    C_WHITE=""
    C_BG_RED=""
    C_BG_GREEN=""
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}" || exit 1
# the port windows that the run claims and the lock of the loopback aliases (kari_suite_claim, kari_alias_lock)
# (its umask is for the test scripts, which source it themselves; KARI_SUITE_RUNNER: no word about a port window of this script)
_umask=$(umask)
KARI_SUITE_RUNNER=1
. "${SCRIPT_DIR}/lib_proc.sh"
umask "${_umask}"

LOG_DIR="${ROOT_DIR}/tests/.test_logs"
mkdir -p "${LOG_DIR}"

# Run with sudo, the suite and its tests run as root, but nothing they leave in the tree may belong to root (the next build, the next
# git operation, a run as the normal user would fail on it).  as_user runs a command line as the user who ran sudo (like root, without sudo);
# fix_tree_owner gives the files the suite writes itself (tests/.test_logs) back to that user, and, as a safety net, whatever else a test left
# in the tree as root (the output files that tests write to the working directory: karidns.trace, *.log).  The tests themselves restore
# write only to a directory under TMPDIR (kari_private_zones in tests/lib_proc.sh for a test that edits zone files), build through kari_make (tests/lib_proc.sh) or use a directory under TMPDIR.
# TREE_USER: that user, or (a root shell without sudo: sudo -i, su -) the owner of the Makefile when that is not root; empty when not root or root owns the tree
TREE_USER=""
if [ "$(id -u)" = "0" ]; then
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        TREE_USER="${SUDO_USER}"
    else
        TREE_USER=$(stat -f %Su "${ROOT_DIR}/Makefile" 2>/dev/null || stat -c %U "${ROOT_DIR}/Makefile" 2>/dev/null || true)
        # no account here (a CI VM whose checkout belongs to the runner's uid on the host: stat prints the number): build as the caller
        if [ "${TREE_USER}" = "root" ] || ! id -u "${TREE_USER}" >/dev/null 2>&1; then TREE_USER=""; fi
    fi
fi
as_user() {
    if [ -n "${TREE_USER}" ]; then
        su -m "${TREE_USER}" -c "$1"
    else
        sh -c "$1"
    fi
}
fix_tree_owner() {
    if [ -n "${TREE_USER}" ]; then
        _fo_grp=$(id -g "${TREE_USER}")
        chown -R "${TREE_USER}:${_fo_grp}" "${LOG_DIR}" 2>/dev/null || true
        # $1 = warn: first list every root-owned file (a test that starts creating them must stay visible) into $2, one path per line
        [ "${1:-}" = "start" ] && return 0   # at the start only the log directory (files left by an earlier run are not this run's)
        if [ "${1:-}" = "warn" ]; then
            find "${ROOT_DIR}" -xdev -name .git -prune -o -user 0 -print 2>/dev/null > "$2" || true
            while IFS= read -r _fo_f; do
                echo "${C_YELLOW}WARN: root-owned file left in the tree by a test: ${_fo_f}${C_RESET}"
            done < "$2"
        fi
        find "${ROOT_DIR}" -xdev -name .git -prune -o -user 0 -exec chown -h "${TREE_USER}:${_fo_grp}" {} + 2>/dev/null || true
    fi
}
fix_tree_owner start

SELECTED_CATEGORIES=""
NAME_FILTER=""
EXCLUDE_LIST=""
STOP_ON_FAILURE=0
VERBOSE=0
QUICK_MODE=0
LIST_ONLY=0
SKIP_DAG=0
JOBS=""
TEST_LIST=""
FAIL_ON_SKIP=0
SKIP_ALLOW=""       # --skip-allow FILE
TEST_TIMEOUT=0
FULL_LOG=0
ASAN_UNITS=0
SERIAL_AS_PAR=0
PG_CLUSTERS=0       # --pg-clusters: one PostgreSQL cluster per slot
SHARD=""            # --shard I/N
SHARD_I=1
SHARD_N=1
SHARD_LIST=0        # --shard-list
GUI_MODE=0          # 0: the browser tests (category gui) are left out unless named; 1: --with-gui; 2: --only-gui

# Ensure LLVM_PROFILE_FILE is an absolute path so sub-scripts that change directory still write profdata
if [ -n "${LLVM_PROFILE_FILE:-}" ]; then
    case "${LLVM_PROFILE_FILE}" in
        /*) export LLVM_PROFILE_FILE ;; # already absolute
        *)  LLVM_PROFILE_FILE="${ROOT_DIR}/${LLVM_PROFILE_FILE}"
            export LLVM_PROFILE_FILE
            ;;
    esac
else
    LLVM_PROFILE_FILE="${ROOT_DIR}/coverage_raw/karidns_%p_%m.profraw"
    export LLVM_PROFILE_FILE
fi

# Parse arguments
while [ $# -gt 0 ]; do
    case "$1" in
        -c|--category)
            shift
            if [ $# -gt 0 ]; then
                if [ -z "${SELECTED_CATEGORIES}" ]; then
                    SELECTED_CATEGORIES="$1"
                else
                    SELECTED_CATEGORIES="${SELECTED_CATEGORIES},$1"
                fi
            fi
            ;;
        --category=*)
            CAT_VAL="${1#*=}"
            if [ -z "${SELECTED_CATEGORIES}" ]; then
                SELECTED_CATEGORIES="${CAT_VAL}"
            else
                SELECTED_CATEGORIES="${SELECTED_CATEGORIES},${CAT_VAL}"
            fi
            ;;
        -f|--filter)
            shift
            [ $# -gt 0 ] && NAME_FILTER="$1"
            ;;
        --filter=*)
            NAME_FILTER="${1#*=}"
            ;;
        -e|--exclude)
            shift
            [ $# -gt 0 ] && EXCLUDE_LIST="${EXCLUDE_LIST:+${EXCLUDE_LIST},}$1"
            ;;
        --exclude=*)
            EXCLUDE_LIST="${EXCLUDE_LIST:+${EXCLUDE_LIST},}${1#*=}"
            ;;
        -q|--quick)
            QUICK_MODE=1
            ;;
        -x|--stop-on-failure)
            STOP_ON_FAILURE=1
            ;;
        -v|--verbose)
            VERBOSE=1
            ;;
        -j|--jobs)
            shift
            [ $# -gt 0 ] && JOBS="$1"
            ;;
        -j[0-9]*)
            JOBS="${1#-j}"
            ;;
        --jobs=*)
            JOBS="${1#*=}"
            ;;
        -l|--list)
            LIST_ONLY=1
            ;;
        -t|--tests)
            shift
            [ $# -gt 0 ] && TEST_LIST="${TEST_LIST:+${TEST_LIST},}$1"
            ;;
        --tests=*)
            TEST_LIST="${TEST_LIST:+${TEST_LIST},}${1#*=}"
            ;;
        --fail-on-skip)
            FAIL_ON_SKIP=1
            ;;
        --skip-allow)
            shift
            [ -f "${1:-}" ] || { echo "--skip-allow needs a file: '${1:-}'" >&2; exit 1; }
            SKIP_ALLOW=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")   # the suite changes directory
            ;;
        --full-log)
            FULL_LOG=1
            ;;
        --test-timeout)
            shift
            case "${1:-}" in ''|*[!0-9]*) echo "--test-timeout needs a number of seconds" >&2; exit 1 ;; esac
            TEST_TIMEOUT=$1
            ;;
        --asan)
            ASAN_UNITS=1
            ;;
        --serial-as-par)
            SERIAL_AS_PAR=1
            ;;
        --pg-clusters)
            PG_CLUSTERS=1
            ;;
        --shard)
            shift
            SHARD="${1:-}"
            ;;
        --shard=*)
            SHARD="${1#*=}"
            ;;
        --shard-list)
            SHARD_LIST=1
            ;;
        --with-gui)
            GUI_MODE=1
            ;;
        --only-gui)
            GUI_MODE=2
            ;;
        --no-dag|--skip-dag)
            SKIP_DAG=1
            ;;
        -h|--help)
            echo "KariDNS Test Suite Runner"
            echo "Usage: $0 [options]"
            echo ""
            echo "Options:"
            echo "  -c, --category <name>   Filter by category (comma-separated or multiple):"
            echo "                          unit, xfr, dnssec, update, edns, rrl, catalog,"
            echo "                          dnstap, tinydns, core, regression, dag, gui, all"
            echo "                          (gui, the browser tests of the web interface, only when named: -c gui,"
            echo "                          -t, --with-gui or --only-gui)"
            echo "  --with-gui              Also run the browser tests (category gui; Firefox, geckodriver).  Without it"
            echo "                          they are left out of the run and its result, and the summary says so"
            echo "  --only-gui              Run only the browser tests (category gui)"
            echo "  --no-dag, --skip-dag    Skip dag diagnostic client test suite"
            echo "  -f, --filter <pattern>  Filter tests matching name substring"
            echo "  -e, --exclude <list>    Skip tests whose name contains any comma-separated substring"
            echo "  -q, --quick             Run quick unit and core tests only"
            echo "  -x, --stop-on-failure   Stop on first test failure"
            echo "  -j, --jobs <N>          Run N tests at a time (default: \$KARI_JOBS, else the CPU count;"
            echo "                          -j 1 = one at a time, in registration order). 'serial' tests"
            echo "                          run alone after the parallel batch."
            echo "  -t, --tests <list>      Run exactly the listed tests (comma-separated, repeatable): the name of the"
            echo "                          script or binary, with or without tests/ and .sh; an unknown name is an error"
            echo "  --fail-on-skip          A test that exits 0 but prints a SKIP line counts as failed"
            echo "  --skip-allow FILE       Like --fail-on-skip, but the SKIP lines FILE allows (<test><TAB><ERE> per line) do not fail the test"
            echo "  --full-log              Print the whole log (up to 2000 lines) of a failed test, not the failed checks and the tail"
            echo "  --test-timeout SECONDS  Stop a test still running after SECONDS (its process group); it fails with *** TIMEOUT in its log"
            echo "  --asan                  Run the unit test binaries as their -asan builds (make unit-test-bins-asan) under"
            echo "                          tests/run_unit_with_watchdog.sh (UT_TIMEOUT, default 300 s, 900 s for the store tests; UT_ASAN_LEAKS=1 adds leak"
            echo "                          checks) like make unit-tests-asan; only the unit tests are run"
            echo "  --serial-as-par         Run the tests registered \"serial\" next to the others (only for a list whose tests own their ports,"
            echo "                          directories and databases; the group rules stay; a test that sources tests/db/pg_lib.sh"
            echo "                          joins the group pg: one PostgreSQL test at a time, or runs next to the others with --pg-clusters)"
            echo "  --pg-clusters           One PostgreSQL cluster per slot (initdb in a temporary directory, 127.0.0.1, port"
            echo "                          KARI_PORT_BASE_MIN + slot * 1000 + 999, as a non-root user when run as root: KARIDNS_TEST_PG_USER,"
            echo "                          SUDO_USER, postgres, pgsql); a test gets it as KARIDNS_TEST_PG, the group pg is dropped."
            echo "                          Needs initdb and pg_ctl (FreeBSD: postgresql17-server); an error without them"
            echo "  --shard I/N             Run part I of N (1 <= I <= N) of the selected tests; the split is fixed by the times of"
            echo "                          tests/suite_durations.tsv (tests/TEST_MATRIX.md); the status file gets shard= and selected="
            echo "  --shard-list            Print the split of the selected tests into N parts (with --shard I/N; 1/1 without), with"
            echo "                          an estimate per part, and exit"
            echo "  -v, --verbose           Print verbose output during execution (implies -j 1)"
            echo "  -l, --list              List all available tests and exit"
            echo "  -h, --help              Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            echo "Run with -h or --help for usage." >&2
            exit 1
            ;;
    esac
    shift
done

# Parallel execution.  Every test runs in a "slot"; at most JOBS slots are busy
# at a time.  A test gets its own port window and temporary directory:
#   KARI_SLOT       slot number, 0 .. JOBS-1
#   KARI_PORT_BASE  KARI_PORT_BASE_MIN + slot * 1000 (tests take ports from it
#                   with kari_port N, tests/lib_proc.sh, N < 1000)
#   KARI_TMP        a per-slot directory, emptied before each test
# Each test also runs in a session of its own (perl setsid), so the end of a
# test kills only the processes of that test.  The by-name cleanup below
# (cleanup_stale_processes) runs only when nothing else is running: at the
# start, at the end, around serial tests and, with -j 1, between all tests.
# KARI_PORT_BASE_MIN in the environment moves the windows (two suites on one host, e.g. two CI-like runs of agents on a shared build host)
# The run claims its windows as a script's own one is (/tmp/kari-ports, tests/lib_proc.sh), so two suites on one host never share a port: without this variable
# the next free base from 20000 is taken, with it a base that a living suite or script holds is an error (see "claims its windows" below).
KARI_PORT_BASE_GIVEN="${KARI_PORT_BASE_MIN:-}"
KARI_PORT_BASE_MIN="${KARI_PORT_BASE_MIN:-20000}"
KARI_PORT_SLOT_SPAN=1000
# 20000 + 29 * 1000 + 999 = 48999: below the IANA dynamic range (49152 ..), but inside the ephemeral range of FreeBSD (net.inet.ip.portrange.first
# is 10000 by default) and of Linux (32768 ..), so an outgoing connection of another process can hold a port of a window before a test binds it
KARI_MAX_JOBS=29
# KARI_PORT_EXTRA_BASE: 8 more windows of 1000 ports above all slot windows (49000 .. 56999 by default), for the workers of
# tests/run_dag_ci_test.sh, whose sub-tests run up to 8 at a time and each take ports up to KARI_PORT_BASE + 990.  Without
# them the sub-tests fell back to ports derived from their PID (20000 .. 40000), inside the slot windows of the other tests
# and their PostgreSQL clusters (KARI_PORT_BASE + 999 of a slot: "bind: Address already in use" at -j 4)
KARI_PORT_EXTRA_BASE=$((KARI_PORT_BASE_MIN + KARI_MAX_JOBS * KARI_PORT_SLOT_SPAN))
export KARI_PORT_EXTRA_BASE

detect_ncpu() {
    _n=$(sysctl -n hw.ncpu 2>/dev/null) || _n=""
    case "${_n}" in ''|*[!0-9]*) _n=$(nproc 2>/dev/null) || _n="" ;; esac
    case "${_n}" in ''|*[!0-9]*|0) _n=1 ;; esac
    echo "${_n}"
}

# cleanup_stale_processes() stops only the karidns servers that the tests of
# THIS suite run started (tests/lib_proc.sh: never an unscoped pkill).  It used
# to stop every karidns that was not running when the suite began, which also
# hit the servers of another suite or benchmark started on the host meanwhile.
# The tests inherit KARIDNS_SUITE_ID, and so do the servers they start (the
# environment survives the privilege drop); a server whose environment carries
# this suite's id is ours.  Match the process name, not the argument list:
# "-f karidns" would also match any command whose path contains "karidns".
KARIDNS_PROC_RE='karidns(-asan|-tsan|-evict)?'
KARIDNS_SUITE_ID="suite-$$-$(date +%s)"
export KARIDNS_SUITE_ID
# 0.7 M4: the servers of the tests write nothing to the host's system log (their syslog lines go to their stderr only, docs/karidns.md
# ENVIRONMENT).  tests/lib_proc.sh exports it as well, for a script run on its own; this covers the few scripts that do not source it.
KARIDNS_NOSYSLOG=${KARIDNS_NOSYSLOG:-1}
export KARIDNS_NOSYSLOG
# The same for KARIDNS_NO_DEFAULT_STORE=1: a database { } block without `store` never uses /var/db/karidns/store of the host (tests/lib_proc.sh)
KARIDNS_NO_DEFAULT_STORE=${KARIDNS_NO_DEFAULT_STORE:-1}
export KARIDNS_NO_DEFAULT_STORE

suite_karidns_pids() {
    for _p in $(pgrep -x "$KARIDNS_PROC_RE" 2>/dev/null); do
        case "$(ps -e -ww -o command= -p "$_p" 2>/dev/null)" in
            *" KARIDNS_SUITE_ID=$KARIDNS_SUITE_ID"|*" KARIDNS_SUITE_ID=$KARIDNS_SUITE_ID "*) echo "$_p" ;;
        esac
    done
}

# The mock servers of this run: processes with KARIDNS_SUITE_ID=<this run> in their environment, as suite_karidns_pids does for the servers.
# Matching the name alone would also kill the mocks of a second suite on the same host (KARI_PORT_BASE_MIN exists so that two can share one).
suite_mock_pids() {
    for _p in $(pgrep -f 'mock_(server|anomalous_dns_server|dnstap_receiver|dns_server)\.pl|rr_differential_test\.pl' 2>/dev/null); do
        case "$(ps -e -ww -o command= -p "$_p" 2>/dev/null)" in
            *" KARIDNS_SUITE_ID=$KARIDNS_SUITE_ID"|*" KARIDNS_SUITE_ID=$KARIDNS_SUITE_ID "*) echo "$_p" ;;
        esac
    done
}

# Environment cleanup helper.  Scoped to this run (KARIDNS_SUITE_ID): call it only while no test of this run is running (see above).
# The tests keep their sockets and pipes in their own KARI_TMP / temporary directory, so nothing under /tmp is removed host-wide.
cleanup_stale_processes() {
    # 1. Kill stale background servers / mocks of this run gracefully with TERM, then KILL
    _stale="$(suite_karidns_pids) $(suite_mock_pids)"
    [ -n "${_stale# }" ] && kill -TERM $_stale 2>/dev/null || true
    sleep 0.1 2>/dev/null || true
    _stale="$(suite_karidns_pids) $(suite_mock_pids)"
    [ -n "${_stale# }" ] && kill -9 $_stale 2>/dev/null || true

    # 2. Cleanup temporary files of the tests in the tree
    rm -f tests/*.tmp tests/zones/*.tmp 2>/dev/null || true

    # Small pause to allow kernel socket release
    sleep 0.05 2>/dev/null || true
}

# kill_group PGID: TERM, then KILL, every process of the session a test ran in.
kill_group() {
    kill -TERM -- "-$1" 2>/dev/null || return 0
    sleep 0.1 2>/dev/null || true
    kill -KILL -- "-$1" 2>/dev/null || true
    return 0
}

# kill_job_leftovers JOBID: servers and mock servers that carry KARI_JOB_ID=JOBID
# in their environment and escaped the process group of the test (a server that
# daemonizes calls setsid).  A leftover would keep its port (SO_REUSEPORT) and
# answer the next test of the slot with stale data.
kill_job_leftovers() {
    for _lp in $(pgrep -x "$KARIDNS_PROC_RE" 2>/dev/null) $(pgrep -f 'mock_(server|anomalous_dns_server|dnstap_receiver|dns_server)\.pl' 2>/dev/null); do
        case "$(ps -e -ww -o command= -p "${_lp}" 2>/dev/null)" in
            *" KARI_JOB_ID=$1"|*" KARI_JOB_ID=$1 "*) kill -9 "${_lp}" 2>/dev/null || true ;;
        esac
    done
    return 0
}

# reset_slot_tmp SLOT: an empty, world-searchable KARI_TMP for the slot (the
# servers drop privileges and still have to reach the files of the test).
reset_slot_tmp() {
    rm -rf "${SUITE_TMP}/s$1" 2>/dev/null || true
    mkdir -p "${SUITE_TMP}/s$1" && chmod 755 "${SUITE_TMP}/s$1"
}

# Array-like test registration
TEST_COUNT=0
REGISTERED_TESTS=""

# The watchdog limit of an ASan unit test: UT_TIMEOUT (default 300 s), the store tests UT_TIMEOUT_LONG (default 900 s); the list is in
# tests/ut_limit.sh, which make unit-tests-asan uses as well.
ut_limit() {
    sh tests/ut_limit.sh "$1"
}

register_test() {
    # $1: Category, $2: ExecType (bin|sh), $3: Command/Path, $4: Description,
    # $5: optional "par" (default), "group:NAME[+NAME...]" or "serial".  Tests of one group
    # run one at a time but next to the par tests (they share a resource: the
    # loopback aliases, one PostgreSQL server, tests/karidns-test.conf); a test of several groups (group:alias+pg) waits for
    # the running tests of every one of them and holds all of them.  Why "group:pg": the change log cursor of the PostgreSQL driver is the oldest
    # open transaction of the whole server, other databases included (dns_db_pgsql.c), so the tests of one server cannot overlap.  With
    # --pg-clusters every slot has a PostgreSQL server of its own and the member "pg" is dropped from every group (group:pg is par,
    # group:alias+pg is group:alias): the registration says what the test needs, the runner decides how much of it is shared.  "serial"
    # tests run one by one, alone on the host, after the parallel batch: stress,
    # performance, sanitizer and fuzz jobs and tests that edit shared files.
    # With --shard the plan is split by the times of tests/suite_durations.tsv (name = $3 as registered); a group may be split across shards
    # (every shard is a host of its own: the loopback aliases are per host), so a group only has to run one at a time inside a shard.
    _cat="$1"
    _type="$2"
    _cmd="$3"
    _desc="$4"
    [ $# -le 5 ] || { echo "register_test: $# arguments for $3 (at most 5: a second mode is not read)" >&2; exit 1; }
    _mode="${5:-par}"
    case "${_mode}" in
        par|serial) ;;
        group:|group:*[!A-Za-z0-9_+]*|group:+*|group:*+|group:*++*) echo "register_test: bad mode '${_mode}' for ${_cmd}" >&2; exit 1 ;;
        group:*) ;;
        *) echo "register_test: bad mode '${_mode}' for ${_cmd}" >&2; exit 1 ;;
    esac

    TEST_COUNT=$((TEST_COUNT + 1))
    REGISTERED_TESTS="${REGISTERED_TESTS}${_cat}|${_type}|${_cmd}|${_mode}|${_desc}\n"
}

# ==============================================================================
# Test Registry (All Server & Core Tests + Optional dag Suite)
# ==============================================================================

# 1. Unit Tests (C test binaries in ROOT_DIR)
register_test "unit" "bin" "test_vulnerability_fixes" "Vulnerability & Epoch RCU robustness test"
register_test "unit" "bin" "test_query_engine_expanded" "All-RR types, wildcards, DNAME & 0x20 bit preservation"
register_test "unit" "bin" "test_coverage_sweep" "Coverage sweeps: engine matrix/truncation/mutation, wire+TSIG+EDNS, zone/conf parsers, catalog, XFR, UPDATE, RRL/ECS/dnstap"
register_test "unit" "bin" "test_coverage_sweep_dag" "dag coverage sweeps: every option token, print_response display matrix, dns64/SVCB corner cases"
register_test "unit" "bin" "test_coverage_sweep_net" "dag network sweeps: UDP/TCP/DoT/DoH fake server, trace/nssearch, AXFR/IXFR, UPDATE, SIG(0) keys, --replay pcap/dnstap"
register_test "unit" "bin" "test_coverage_sweep_tools" "karicheck lint-rule sweep and karictl control-socket protocol sweep"
register_test "unit" "bin" "test_db_pgsql" "PostgreSQL driver of karidns-dbloader: conninfo-file checks, schema versions, rows, cursors, change log cursor with interleaved transactions, LISTEN, v1 to v2 migration (B10; SKIP without libpq or a PostgreSQL server)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "unit" "bin" "test_db_sqlite3" "SQLite3 driver of karidns-dbloader and the loader itself (karidns_dbloader.c is included): rows, scans, snapshots, change log, poll_version, dump; B11: failed_zones (escaping, caps), reload request batches, server-id, the AUTO_STATUS entry (B10 / B11); the signer-wait functions (item C: which zones are the signer's, the set of the zones that wait; no root needed); SKIP without the SQLite3 driver"
register_test "unit" "bin" "test_db_stream" "KDB1 loader/Backend stream: encoder, framer, decoder and state machine of all message types, one test per rejection rule, byte-at-a-time feeding"
register_test "unit" "bin" "test_db_registry" "DB zone registry: zone install from AXFR-format messages and its rejection rules, registry commit / delete, shadowing, concurrent readers"
register_test "unit" "bin" "test_zone_dir" "Zone directory (D1a) under concurrent readers: lookups, walks and tick lists in read sections while a writer commits, replaces, deletes and publishes deltas across growths and tombstones; also under ASan and TSan"
register_test "unit" "bin" "test_park" "Parked queries (D1a milestone 2): the park table (full, too big, timeout, wake by key, failed fetch, generation mismatch, TCP cancel), the wake and fetch rings, and workers parking while the ingest thread wakes them; also under ASan and TSan"
register_test "unit" "bin" "test_db_fetch" "The Backend side of the fetch stream (D1a milestone 2): the real ingest thread with the test as the loader: FETCH_REQ for a zone that is not in memory, the answer installs it and wakes the worker, failures and summaries, zones nobody asked for, garbage closing the stream, a restarted loader's new streams"
register_test "unit" "bin" "test_park_worker" "A worker parks a UDP query for a zone that is not in memory and answers it later (udp_one, park_service): one fetch request per zone, the answer on the socket it came in on, re-park with the old deadline, SERVFAIL + EDE 14 on timeout, failed fetch, full table, too big request, no park table; 0.7 work stealing: a batch stolen from another worker's socket is answered on the thief's pair with the address's index, the busy mark, the wake-up, a stolen parked query, an owner and 2 thieves on one socket (every datagram once; TSan)"
register_test "unit" "bin" "test_pdns_reader" "PowerDNS 5.1 reader core: every test zone through zone2sql rows and back, per-type row corpus, rejection rules naming records.id, domainmetadata settings, KDB1 encoding"
register_test "unit" "bin" "test_presigned" "Pre-signed DB zones: NSEC / NSEC3 / Opt-Out zones signed at test time equal the signer byte for byte through zone2sql, reader and KDB1 (SKIP part without dnssec-signzone)"
register_test "unit" "bin" "test_zone_text" "Zone-file writer of the ZoneExporter (dns_zone_text.c): every RR type parsed, written and parsed again to the same zone; the BIND format byte for byte (relative and absolute names, canonical order, escapes); tags and tag definitions; hostile owners, names, strings and tags; the tinydns data file (time stamps, countdown TTLs, location codes, % lines); zones from database rows incl. presigned NSEC / NSEC3 zones checked by dnssec-verify (note without the signer tools); the shared field table of dns_zone_rows.c; the zone file and data file loaders; the engine of karidns-zone render (dns_zone_render.c, item F): stored records as the text a change set takes, refused one by one, a fixed point"
register_test "unit" "bin" "test_zone_import" "ZoneImporter and ZoneExporter of 0.6.0 (dns_zone_import.c, dns_zone_export.c, dns_zone_msg.c) with the write functions of the SQLite3 and PostgreSQL drivers (PostgreSQL part: KARIDNS_TEST_PG, SKIP without a server): new zone, replace, RRset merge, the types filter, dry run and report, the serial rules (RFC 1982 grow / equal / 2^31 apart / increment / keep / wrap-around), owned metadata replaced and other metadata kept, tags / tag definitions / tinydns attributes, views, reload requests, the change log triggers, a bad record leaves the database unchanged, every write step failing (a driver that fails on demand), a second importer that waits for the zone, tinydns data files with several zones, round trips file -> import -> export -> the same zone (BIND, tags, tinydns, a signed NSEC zone), standard input, \$INCLUDE, strict mode, warnings, the exporter (views, zone types, keys without PRESIGNED), the writer role file" "group:pg"   # its PostgreSQL part: one PostgreSQL server, one at a time
register_test "unit" "bin" "test_plugin_msg" "0.6.2 program zone plugins: the checks of the manager-Backend messages (size, cut data or descriptors, magic, type, slot, generation, start number, descriptor count, text fields)"
register_test "unit" "bin" "test_crash_record" "0.8 A4 / B4 crash record and restart: which end of a child is a crash, budget and waiting times, the environment text, look-up of modules, words of the stack, a hostile slot, the file; real crashes in a child (SEGV, ABRT, ILL, stack overflow, a wild stack pointer, eight threads at once, a Capsicum violation)"
register_test "unit" "bin" "test_db_supervisor" "Database loader supervisor: loader-path checks (missing, not a regular file, writable, not executable, foreign owner), loader-user / loader-group rules, fd 3 stream and SCM_RIGHTS hand-over on restart, cleared environment, restart backoff 1 .. 60 s and its reset after ten minutes, exits and signals, a loader that lost its mode"
register_test "unit" "bin" "test_dag_iter" "dag +trace2 response classification, bailiwick filtering of glue, truncated-packet sweep, named.root and CLI option parsing"
register_test "unit" "bin" "test_dnsqps" "dnsqps (0.7 P1): the query encoder (RFC 6891 OPT, RFC 7830 padding, RFC 7871 subnet, RFC 7873 cookie, header flags), names, the options and the rc file with every error, the query table and its per-line options, the generated mode (Zipf, misses, type mix, same seed same queries), the answer parser on every cut, the latency histogram and the text / JSON reports, the Ethernet / ARP / IPv4 / IPv6 / UDP frames of the kernel-bypass paths (checksums, parse, neighbor discovery, the raw reflector, the next-hop resolution) and the sendto and sendmmsg paths against the loopback reflector"
register_test "unit" "bin" "test_dq_plat" "the clock of dnsqps, dnsswarm and dag (read without an init, in several threads) and the bounded wait for a peer that never closes; the CI job of Windows runs it too"
register_test "unit" "bin" "test_dnsswarm" "dnsswarm (0.8 A7): the simulated clients on a virtual clock (timeouts and backoff, server selection, dead servers and probes, the EDNS steps, TC to TCP, RFC 7873 cookies and BADCOOKIE), the forwarder's cache (RFC 2308, CNAME chains, DO, eviction), the answer parser on every cut, names, Poisson / bursty / flash / synchronized arrivals, the options and what an agent refuses, the reports and their merge, the event loop, a worker against a socket, the COOKIE option of src/lib/dns_cookie_wire.c" "serial"   # it fills the input queue of lo0, one for the whole host: tests beside it lose UDP messages
register_test "unit" "bin" "test_dnstap_engine" "DNSTAP Protobuf encoder, frame sender & ring buffers"
register_test "unit" "bin" "test_tapstat" "karidns-tapstat core: Frame Streams reader (handshake, every protocol error, split reads), dnstap decoder, aggregator tables, text/json/prom output"
register_test "unit" "bin" "test_edns_ecs_engine" "EDNS Cookies, EDE error codes & ECS subnet LPM resolution"
register_test "unit" "bin" "test_rfc_vectors" "RFC 9018 Server Cookie vectors, SipHash-2-4, RFC 4034 key tag & cookie-secret config"
register_test "unit" "bin" "test_dynamic_update_engine" "RFC 2136 SOA serial bump & NOTIFY deduplication"
register_test "unit" "bin" "test_axfr_ixfr_engine" "RFC 1995 IXFR differential computation & Option 65153"
register_test "unit" "bin" "test_rrl_engine" "SipHash token bucket rate limiter & SLIP responses"
register_test "unit" "bin" "test_catalog_zone_engine" "RFC 9432 Catalog zone processing & broken catalog rejection"
register_test "unit" "bin" "test_snapshot_sandbox_engine" "Capsicum directory caching, sandbox & snapshot RCU"
register_test "unit" "bin" "test_dag_tools" "TCP stream reassembly (in-order, OOO, LRU) & TSIG parser"
register_test "unit" "bin" "test_asan_overflow" "ASan boundary checks, CLASS validation & parsers"
register_test "unit" "bin" "test_tinydns_parser" "tinydns data file syntax & record decoder"
register_test "unit" "bin" "test_cidr" "CIDR prefix matching & binary ACL evaluator"
register_test "unit" "bin" "test_conf_include" "Config file tokenizer & \$INCLUDE nesting"
register_test "unit" "bin" "test_config_directives" "named.conf directives: options/zone/key/logging/dnstap/ecs-tags, ACL negation & validation"
register_test "unit" "bin" "test_dns_diag" "Diagnostic sink: code table, JSON string escaping (control characters, invalid UTF-8), text-mode lines byte for byte, JSON document, caps and truncation"
register_test "unit" "bin" "test_mem_advice" "Memory a database needs (0.7 P-F): the estimate against the W9 measurements, the three bases, the four levels and their edges, the recommended memory-limit, the texts and the dbstatus line, when the lines are said again, the run-time fetch-capacity and overload warning"
register_test "unit" "bin" "test_karictl_report" "karictl support-report (0.8 B4): the anonymizer (zones, hosts, IPv4 / IPv6, prefixes, paths, one pseudonym a name), the secrets (always redacted, --names too), the configuration syntax, the output file (0600, no overwrite, no symbolic link)"
register_test "unit" "bin" "test_error_codes" "The table of the server's error codes (0.8 B4, dns_error_codes.h): form, IDs, levels, prefixes, no code twice and none of karicheck's"
register_test "unit" "bin" "test_said_once" "A line said at most once in an interval (dns_said_once.h): the rule (never, inside, at the end, an older time, 0, reset), 8 threads at the same moments (one winner a round), 8 threads on CLOCK_MONOTONIC (winners an interval apart)"
register_test "unit" "bin" "test_store" "Zone store (0.7 WP1, dns_store.c): put / replace / delete, name and source index, views, cursors, segments in MAP and COPY mode, the redo journal and its replay after kill -9, a torn journal, a damaged superblock, growth, disk full, readers under the epoch RCU, no I/O wait inside the writer mutex (fuzzy checkpoints, index growth built outside it, kill -9 at their steps; 0.7 fix A; the bound of the journal and a close during a fuzzy checkpoint); 0.7 round 10: a reserve whose build is dropped is made again, the first-fill producer waits for the build of the next index; round 12: a bulk fill raises the size at which a checkpoint is forced and the bound of the journal, its end brings them back, a crash during it replays the larger journal; round 15: the blocks of the tables and the next segment file are made by threads of their own (a slow allocation stalls neither the commits nor the ring, the fallback when none is ready, kill -9 with an unused segment file)"
register_test "unit" "bin" "test_db_store" "The zone store is the directory of the database zones (0.7 store S3): an install goes to the store and is attached (no snapshot published), detach leaves a store-only zone, attach at the worker's request (answers are the same bytes), accounting, missing / damaged / forged records, the lookup order (conf zone, catalog member, longer apex, in-view, DS at the apex, depth skip, case), a first fill over the limit, settings by id, a growing attach table under readers; the lookup of a name with the body of the zone (FETCH_REQ mode 3) against a loader that cannot be believed; MAP and COPY; a full store whose room comes back calls the room_again hook once"
register_test "unit" "bin" "test_xfr_store" "The secondaries' copies in the zone store (0.7): the state, the key, identity vs primaries digest, the clock clamped in memory, D7, the up-to-date rule; lifetimes in child processes: the writes after a refresh, every restore decision at a restart, the orphan re-check of a member whose unique-id changed during its transfer, the GC with the catalog exemption, 32 views full, a store that cannot be opened, the 30 s safety net, the restore against a concurrent transfer, a record of another identity put whole on an up-to-date refresh, RX_LOST kept while the whole transfer is asked for, a restore that meets a transferred version, two views of one store tag; P4: the settings of the primaries kept in settings.dat with a cap (R1, R2 past it, hostile records), the KNOWN marking only with is_transferring, the safety net against rebuilds and big items"
register_test "unit" "bin" "test_store_status" "Zone store report (0.7 WP5, dns_store_status.c): attach and cold counters and histograms, text, JSON and key=value forms of a store with fake attach notes, the key list, zone <name>, bounded output"
register_test "unit" "bin" "test_acl_match" "BIND address match lists: first match, ! and key elements, nested lists, acl blocks, localhost/localnets, zone > view > options inheritance, allow-query / allow-query-on / allow-transfer / allow-update / allow-notify decisions"
register_test "unit" "bin" "test_listen_on" "listen-on / listen-on-v6 / bind-address / blackhole: grammar, port per statement, any/none/negation/acl names, union and port-conflict check against a fixed interface table, address limit, -p override"
register_test "unit" "bin" "test_xfr_opts" "BIND transfer / NOTIFY options (batch 4): notify-source(-v6) / transfer-source(-v6) / primaries and also-notify source, min/max-refresh/retry-time, max-transfer-*, notify-delay, notify-to-soa, try-tcp-refresh, request-ixfr, provide-ixfr, request-expire, multi-master, transfers-in/out/per-ns and the rates: grammar, ranges, zone > view > options, source selection, timer clamp, source registry"
register_test "unit" "bin" "test_server_stmt" "BIND server <prefix> { } and key { } in view { } (batch 5): every option of a server statement (values, clamps, warnings for the ones with no effect), errors with the place (unknown / ancient / duplicate option, extra prefix bits, -v6 source for an IPv4 server, duplicate prefix, unknown key per view), most specific prefix wins and a view's statements replace the top-level ones, key precedence (element > server keys > zone tsig-key), server transfer-source / notify-source above the list source, request-ixfr / provide-ixfr / request-expire of the peer, view keys (same name in two views, global-name clash, per-view key checks, TSIG verified with the keys of the view), nested primaries port inheritance"
register_test "unit" "bin" "test_wire_helpers" "Wire helpers: question parser, TSIG position, name pointers/compression, path split"
register_test "unit" "bin" "test_zone_image" "S5-B0 zone image: byte parity with serialize_dns_record(), accessors, canonical/NSEC3 order, thaw round trip"
register_test "unit" "bin" "test_zone_parser_paths" "Zone parser: 91 RR forms, 44 RFC golden RDATA vectors, rejection tables, \$INCLUDE/\$GENERATE/tags"
register_test "unit" "bin" "test_tinydns_paths" "tinydns parser: 23 valid line forms, over-long FQDN rejection in every position, generic/unknown records, mutations"
register_test "unit" "bin" "test_sig0_sign" "RFC 2931 SIG(0) signing verified independently with OpenSSL (RSA/ECDSA/Ed25519)"
register_test "unit" "bin" "test_dnssec_key" "DNSSEC key library (G1): ML-DSA-44 draft-04 section 6, RFC 8080 / 5702 / 6605 / 8032 / 5155 / 4034 vectors, key text reader and writer, sign / verify, DS digest, NSEC3 hash; ML-DSA SKIPs before OpenSSL 3.5"
register_test "unit" "bin" "test_tls" "DNS over TLS (0.8 A3): the certificates of karidns-tls, the manager's side of it (start, reload, restart, files that are no good and repaired later), the reload the Backend asks for, RFC 8467 padding with and without TSIG and never over UDP; one message over TLS and over plain TCP (dns_msg_serve.h)"
register_test "unit" "bin" "test_tls_link" "The link between the Backend and karidns-tls (0.8 A3), both sides without a process: rings of every size round the end and round 2^32, every state and every deadline by a virtual clock, the gate and the pool, every frame that a peer may not send, and 400 runs of a model on the real code (slow, malformed and vanishing clients, late answers, parties that stand still, restarts)"
register_test "unit" "bin" "test_tls_bell" "The bells of the link between the Backend and karidns-tls (0.8 A3): every interleaving and every execution of the C11 memory model without a lost wake-up, with the first rule and each missing fence as controls that lose; two processes with widened windows; peers that change every word of the memory, flood the bell or are killed at any point"
register_test "unit" "bin" "test_tls_peer" "The places of karidns-tls for connections to primaries and NOTIFY targets (0.8 A3): every order in which threads take links and places while the link changes, with each rule left out as a control; the course of a connection, what an UP must say, each limit, and each breach of the rules by either side; many threads while karidns-tls dies"
register_test "unit" "bin" "test_tls_client" "karidns-tls in the client role with real TLS servers (0.8 A3): every way to check a peer against every kind of certificate, settings of the two sides that differ, peers without TLS 1.3 or \"dot\", reasons, reloads with files that cannot be used; no request reaches a peer that was not checked as its tls statement says"
register_test "unit" "bin" "test_tls_proxy" "karidns-tls (0.8 A3) with real TLS clients and the real Backend side of the link: TLS 1.2 and 1.3, octets one at a time, 40 queries in one record, answers in any order, clients that do not read, stop, leave or send garbage, certificates that are no good, resumption until the ticket keys change, 8 clients at once, a Backend that breaks the link, arguments and signals"
register_test "unit" "bin" "test_tls_msg" "The thread of the Backend for DNS over TLS (0.8 A3) with the query engine: the test plays the manager, karidns-tls, the ingest thread and the asynchronous threads: tls-clients, blackhole, zones out of memory, forward zones answered late and in any order, a full ring, updates and transfers that are refused, links that break, die and come back, a kqueue that fails"
register_test "unit" "bin" "test_update_queue" "The queue of the dynamic updates (0.8), with the test as the query engine: the updates of a zone in their order and one at a time, those of others beside them, the quota, one that waited 120 s, the clock of the signature, the stop"
register_test "unit" "bin" "test_child_sup" "The helper programs of the manager (0.8 A3): what a program gets (descriptors, rights, limits, user, environment), fork() refused, restarts with growing waits, a pair, one that hangs, floods or ignores SIGTERM, the Backend's part with a retry, 200 managers killed 0 to 15 ms after the fork"
register_test "unit" "bin" "test_ctl_wire" "KDCTL/1 (src/ctl/), the bytes: header, fragments, params, frames, envelopes, TLVs, bulk messages, key and state files against docs/kdctl1-spec.md, every cut and every wrong value refused"
register_test "unit" "bin" "test_ctl_crypto" "KDCTL/1 keys and algorithms: P-384 shares and shared secrets (nine wrong shares, the leading zero), HKDF-SHA384, AES-256-GCM, tags, the hybrid key schedule against tests/vectors/kdctl1.txt, FIPS 203 / 204 vectors and the start-up self-test (ML-KEM and ML-DSA SKIP before OpenSSL 3.5)"
register_test "unit" "bin" "test_ctl_proto" "KDCTL/1 state machines: budgets, reassembly, replay records and their recovery, handshake, enrollment, approval, key rotation, BUSY rules, each once with toy algorithms and once with ML-KEM-1024 / ML-DSA-87 (these SKIP before OpenSSL 3.5)"
register_test "unit" "bin" "test_ctl_transport" "KDCTL/1 data channel: replay window, ACK ranges, congestion control, streams and credits, the session table, RPC with its idempotence table, bulk transfers with resume, a lossy network"
register_test "unit" "bin" "test_ctl_txrec" "KDCTL/1 egress helper (0.8 B1): records and configuration sets read in pieces of every size, every wrong octet of their headers refused, the guards of karidns-ctrl-tx (type, destination, allow-from, three rates) at each boundary"
register_test "unit" "bin" "test_ctl_kcw" "The frames between karidns-ctrl and the Backend (0.8 B1): each kind written and read, every cut asks for more, every octet that must be refused, the longest request and the longest answer"
register_test "unit" "bin" "test_ctl_kcr" "The frames of the feeds between the Backend and karidns-ctrl (0.8 B3): each kind written and read, every cut asks for more, every octet that must be refused, and which side may say what"
register_test "unit" "bin" "test_ctl_kca" "The frames of the zones that a server takes from others, between karidns-ctrl and the Backend (0.8 B3): each kind written and read, every cut asks for more, every octet that must be refused, and which side may say what"
register_test "unit" "bin" "test_repl_manifest" "What a server knows of a feed that it takes, and whether a zone may go (0.8 B3): a manifest is whole or not there, every case of the decision with up to two feeds"
register_test "unit" "bin" "test_ctrl_feed" "A feed in karidns-ctrl (0.8 B3): manifests and the changes between them, random sets against a plain list, a peer that is several manifests behind"
register_test "unit" "bin" "test_ctrl_ages" "The zones that are older than their feed (0.8 B3): random lists against a table, page by page to another server, pages that are none"
register_test "unit" "bin" "test_ctrl_repl" "The feeds of karidns-ctrl serve (0.8 B3): REPL_HEAD, REPL_CHANGES, REPL_PLAN, the objects, the spool with a full disk, a server that breaks the rules, every allocation that fails"
register_test "unit" "bin" "test_ctrl_sub" "The zones that a server takes from the feeds of others, in karidns-ctrl serve (0.8 B3): against real and hostile upstreams and a stand-in for the server, with a clock of its own; failover, 16 feeds, keys that change, everything that ends, hours of all of it at once, every allocation that fails"
register_test "unit" "bin" "test_repl_pub" "The thread of the feeds in the Backend (0.8 B3) with real zones and reloads: when a set is whole, what is said of the zones, streams, a karidns-ctrl that ends, is replaced or stops reading, every allocation that fails"
register_test "unit" "bin" "test_repl_sub" "The thread that takes the zones of other servers (0.8 B3) with real snapshots and reloads: manifests, zones and deletions, everything that can go wrong on the way, who has a name, the times, a karidns-ctrl that ends or breaks the rules, every allocation that fails"
register_test "unit" "bin" "test_ctrl_bulk" "The bulk transfers of karidns-ctrl serve (0.8 B1) with a whole server and its clients: refusals, objects that say AGAIN, a session that ends in each of 7 ways with transfers under way in both directions, resume in the next session"
register_test "unit" "bin" "test_ctrl_kcw" "The connection between karidns-ctrl and the Backend (0.8 B1), both ends over real pipes: the handover of the pipes, streams cut anywhere, one operation in a turn, a peer that reads nothing, operations that are answered later, answers that belong to no call, the end with calls running, 3,000 damaged streams"
register_test "unit" "bin" "test_ctrl_enc" "The operations of karidns-ctrl on the wire (0.8 B1): what a request of each operation may have, the values of each answer under their names, an answer that has no room, the largest STATUS and the largest page of zones, a long text cut between two characters"
register_test "unit" "bin" "test_ctrl_state" "State files of karidns-ctrl (0.8 B1): server.key, client.key, peers and replay written and read back, each octet changed and each cut refused, a write that fails at every step leaves the old file, the largest file there can be"
register_test "unit" "bin" "test_ctrl_json" "JSON of karidns-ctrl (0.8 B1): the strict reader (RFC 8259; keys twice, nesting, numbers up to 2^64 - 1, surrogates, UTF-8) and the writer (control characters of terminals, a limit), base64 and hexadecimal digits"
register_test "unit" "bin" "test_ctrl_tx" "karidns-ctrl-tx, the egress helper (0.8 B1): the order in which it gives up root and that each step that fails is the end, arguments, records and sets on real pipes and UDP sockets, a narrower allow-from for records that wait, errors of sendto() that must not end it and those that must, partners and a manager that vanish"
register_test "unit" "bin" "test_ctrl_client" "The client commands of karidns-ctrl (0.8 B1) against a server in another process: arguments, profiles, the state directory, enrollment (approved, rejected, killed, out of time, over descriptors), call with every status and exit code, pages, losses, the lock, wrong clocks, both rotations cut off in the middle"
register_test "unit" "bin" "test_ctrl_serve" "karidns-ctrl serve (0.8 B1), with the test as manager, egress helper, root and network: what keeps it from starting, state files whose writes fail, sessions on two sockets, a reload, enrollment and approval, revocation with FLUSH, both rotations, sockets that were connected, a full queue, the governor, the admin protocol"
register_test "unit" "bin" "test_ctrl_sup" "The manager's side of the remote control channel (0.8 B1) with this test as the two programs: what they are given (arguments, descriptors, rights), the sets of a reload and their order, both end when one does, sockets that were connected are replaced, the admin socket, what the other processes keep"
register_test "unit" "bin" "test_karictl_remote" "karictl remote (0.8 B1) against an admin socket and a pty: arguments, what is sent, answers with control characters, unknown or cut off, the question of an enrollment and what is a yes, the window that ends meanwhile, keys given in advance"
register_test "unit" "bin" "test_zone_canon" "Canonical RRs, their order and the ZONEMD SIMPLE digest (RFC 8976 appendix A.1-A.3 digests reproduced), shared by karicheck and the signer"
register_test "unit" "bin" "test_zone_krs" "Distribution formats (docs/krs1-spec.md): canonical record stream and content id, differences, manifest, canonical settings: vectors, hostile input, random zones, failures"
register_test "unit" "bin" "test_zone_sign" "Zone signing engine and verifier against RFC 6605 / 8080 / 5702 and draft-westerbaan-dnssec-mldsa-04 vectors, NSEC / NSEC3 / ZONEMD, signature reuse, the adversarial cases"
register_test "unit" "bin" "test_snapshot_rebuild" "Zone snapshot rebuild across views, zone lookup & reload_master_zone verdicts"
register_test "unit" "bin" "test_dag_reassembly" "dag pcap L4 extraction (all link types, padding, fragments) & randomized TCP reassembly (reorder, retransmit, seq wraparound)"
register_test "unit" "bin" "test_dag_format" "dag RDATA display: RFC 1035 decimal escaping, RFC 8777 AMTRELAY, display->parse round trip of every RR type; 0.7: no syslog line for a malformed answer"
register_test "unit" "bin" "test_query_engine_protocol" "Query engine protocol: BADVERS, FORMERR/NOTIMP, foreign classes, IXFR/UDP, SOA EXPIRE, NOTIFY+TSIG authorization"
register_test "unit" "bin" "test_response_cache" "Shared response cache: fill on miss, byte-identical answers, invalidation by generation"
register_test "unit" "bin" "test_deleg" "Extensible delegations (DELEG, DELEGPARAM, the Delegation Types): the RDATA, the vectors of draft-ietf-deleg-13, zone text, the answers of its Appendix A"
register_test "unit" "bin" "test_dnssec_proofs" "DNSSEC negative proofs: RFC 5155 App A/B (NSEC3) & RFC 4035 App A/B (NSEC) example zones"
register_test "unit" "bin" "test_hash_table" "Fixed-size FNV1a hash table collisions"
register_test "unit" "bin" "test_epoch_rcu" "Epoch RCU publish order, grace period, auxiliary reader slots (R-25)"
register_test "unit" "bin" "test_server_core" "Server Core internals: fast IPv4, log esc/rot, ring buffers, TCP & observatory"
register_test "unit" "bin" "test_fi_parsers" "Fault Injection: Zone, Config, and tinydns parser error path sweeps"
register_test "unit" "bin" "test_fi_wire" "Fault Injection: Wire serialize, TSIG sign/verify error sweeps"
register_test "unit" "bin" "test_fi_snapshot" "Fault Injection: Snapshot RCU rebuild and view allocation error sweeps"
register_test "unit" "bin" "test_fi_xfr" "Fault Injection: AXFR/IXFR stream parse and SOA serial bump sweeps"
register_test "unit" "bin" "test_fi_misc" "Fault Injection: Dynamic update, catalog zone, and dnstap error sweeps"
register_test "unit" "bin" "test_fi_dag" "Fault Injection: dag client query packet build and YAML formatting sweeps"

# 2. Zone Transfer / Redundancy (AXFR / IXFR)
register_test "xfr" "sh" "tests/run_capsicum_axfr_test.sh" "Capsicum sandbox capability mode AXFR" "serial"   # tests/karidns-test.conf (the default control socket); the zone files it edits are a private copy under TMPDIR
register_test "xfr" "sh" "tests/run_ixfr_roundtrip_test.sh" "RFC 1995 IXFR incremental diff roundtrip" "serial"   # tests/karidns-test.conf (the default control socket); the zone files it edits are a private copy under TMPDIR
register_test "xfr" "sh" "tests/run_xfr_out_of_zone_test.sh" "Out-of-zone records ignored by loader/karicheck; KariDNS primary -> secondary transfer (R-27)"
register_test "xfr" "sh" "tests/run_xfr_notify_test.sh" "Outbound NOTIFY retransmission/TSIG/reload, transfer client checks and IXFR->AXFR fallback, IXFR serials, OPT in AXFR, retransfer, catalog group change, IXFR between KariDNS servers (R-15, R-16, R-17, D-09, R-19, R-21, R-28, O-06, X-19, X-24)"
register_test "xfr" "sh" "tests/run_xfr_request_during_transfer_test.sh" "A NOTIFY and karictl retransfer that come while a transfer of the zone runs are kept and served right after it (RFC 1996; BIND NEEDREFRESH)"
register_test "xfr" "sh" "tests/run_ixfr_missing_record_test.sh" "An IXFR that deletes records the secondary does not have (tests/mock_xfr_notify.pl, mode missing): ixfr-missing-record ignore (the default, as BIND 9.20) applies the rest and says it once for the transfer, axfr asks for the whole zone at once; karicheck conf"
register_test "xfr" "sh" "tests/run_repeated_rr_test.sh" "RFC 2181 section 5: an RR that a zone file, tinydns data, an AXFR or an IXFR (tests/mock_xfr_notify.pl, mode repeat) brings twice is answered and transferred once; the same SOA twice (karicheck); a catalog zone with the PTR of a member twice"
register_test "core" "sh" "tests/run_db_refused_zone_test.sh" "A database zone refused for its data, with no version to serve, is answered as a zone whose file could not be loaded (0.8): the same request for a file zone and a database zone with the same defect, octet for octet, over UDP, TCP and TLS, chains into them; repaired, refused again, deleted, after a restart, the database away (SQLite3, PostgreSQL; the zone store and store none; root)" "group:pg"
register_test "core" "sh" "tests/run_cname_other_data_test.sh" "A CNAME beside other data refuses the zone (0.8; RFC 1034 3.6.2, as BIND 9.20.32): zone files and tinydns data at the start and at a reload, a transfer (tests/mock_xfr_notify.pl, mode cname), database zones (SQLite3, PostgreSQL; root, a part SKIPs otherwise) with and without the zone store" "group:pg"
register_test "core" "sh" "tests/run_zone_file_compat_test.sh" "BIND-compatible zone files: case-insensitive mnemonics, CLASSnn/HS, omitted TTL, relative ORIGIN, GENERATE for any type, SINK/ATMA/IPSECKEY gateway 0, tinydns with more than 256 zones (R-22, D-18, D-08, O-11)"
register_test "xfr" "sh" "tests/run_dnssec_secondary_test.sh" "DNSSEC data on KariDNS secondaries: DO=1 answers equal to the primary after Extended AXFR, AXFR and IXFR (R-33; SKIP without dnssec-signzone)"
register_test "xfr" "sh" "tests/run_extended_axfr_test.sh" "KariDNS Extended AXFR (Option 65153)"
register_test "xfr" "sh" "tests/run_ext_axfr_v3_test.sh" "B8t-2: Extended AXFR v3: the SOA set (several / restricted apex SOA RRs) and the zone settings of the primary travel to a KariDNS secondary; v2 interop, a standard AXFR primary, the secondary's own statements win, primary-settings no, a missing TSIG key fails closed, refresh of a secondary outside every SOA location, RRset TTL rule (loopback aliases when root)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "xfr" "sh" "tests/run_ext_axfr_tag_answers_test.sh" "Extended AXFR: with random location-tags / ecs-tags in the primary's karidns.conf the secondary answers every client as the primary does (also the ECS SCOPE); undefined tags, IXFR after changed definitions and restarts, a definition changed without a serial, a database zone" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "xfr" "sh" "tests/run_axfr_letter_case_test.sh" "AXFR and IXFR keep the letters of owner names and names in RDATA (RFC 5936 section 3.4), to a client and to a KariDNS secondary"
register_test "xfr" "sh" "tests/run_ext_axfr_transfer_acl_test.sh" "Extended AXFR: primary and secondary decide alike about allow-transfer, with real transfers: tsig-key and lists of the zone and of options, a secondary as the primary of the next one, a view's own list, a key the secondary does not have, database zones with acl-ceiling and acl-ceiling-match all" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "xfr" "sh" "tests/run_axfr_multikey_tsig_test.sh" "Multi-key TSIG authentication in AXFR"
register_test "xfr" "sh" "tests/run_tsig_error_matrix_test.sh" "RFC 8945 TSIG errors and authorization for UPDATE/AXFR/NOTIFY/QUERY (R-07, R-08, R-10, R-30, D-03)"
register_test "xfr" "sh" "tests/run_udp_ixfr_test.sh" "RFC 1995 IXFR single-UDP packet transfer"
register_test "xfr" "sh" "tests/run_zone_type_secondary_test.sh" "Secondary zone AXFR, REFRESH, EXPIRE (SERVFAIL + EDE 24, serve-stale EDE 3; transfers out follow it, R2-1)"
register_test "xfr" "sh" "tests/run_secondary_store_test.sh" "The secondaries keep what they transferred in the zone store (0.7): restart with the primary down, the expire clock across a restart (EDE 24 / EDE 3, the original schedule), an up-to-date-only zone, IXFR on a stored base, the downstream EXPIRE option, the GC on a type change, D7, a put without room (through the store), a kill between install and put, another boot id, quarantine, catalog zones and members (KNOWN catalog at the restart, change of ownership, new unique-id), secondary-stale-max, the [Zone] secondary-expired: lines, zone-store none and an unusable zone-store; R1 (the settings of the primary restored with the copy, no whole transfer) and R2 past the cap with request-ixfr no, karictl status secondaries expired, the tick that skips an entry waiting for its restore and the safety net of a stuck restore (the test knobs exist only in karidns-evict: SKIP without it)"
register_test "xfr" "sh" "tests/run_secondary_store_db_test.sh" "The database secondaries (SLAVE, CONSUMER) keep what they transferred in the zone store (0.7 P3): their copies are written, a restart with the database file moved away and the primary down answers from them (the restore jobs of the ingest thread, the catalog consumer's member too), the restore jobs and the loader's jobs make one entry per zone, a row deleted, renamed or made NATIVE while stopped takes its copy with it, and another database file (purge_view) drops the copies (root and SQLite3 only, SKIP otherwise)"
register_test "xfr" "sh" "tests/run_db_secondary_not_ready_test.sh" "A secondary of the database without an entry yet (a start while the database cannot be read, no stored copy): nothing or SERVFAIL as not-ready-answer says, never NXDOMAIN from the zone of the store above it (root only, SKIP otherwise)" "group:alias"
register_test "xfr" "sh" "tests/run_db_type_change_test.sh" "domains.type NATIVE -> SLAVE for zones that are in the zone store and not in memory (SQLite3, auto-reload): with the masters down a zone, and one below another zone of the server, answer with the data they had while they change, after it and after a restart; refused settings (domains.master NULL) leave the primary as it was; with the masters up the old data, then the transferred one, and only that after a restart; back to NATIVE, then a restart with the database file moved away: the data of before when the new body cannot be read, else the new one"
register_test "core" "sh" "tests/run_db_unread_test.sh" "A database that cannot be read for a while is no verdict on its zones: it goes away (SQLite3: the directory moved, the file locked by another program; PostgreSQL: a cluster of its own stopped and started) in the middle of a mass change and of a first fill of 2000 zones; every zone gets its version when it is back, only the zone without an SOA is marked, the scan of the wanted bodies stops meanwhile, one WARNING and one NOTICE; five zones with a cell that is no value (SQLite3) are refused and nothing else is (root; SKIP without sqlite3, make karidns-dbloader-evict)"
register_test "xfr" "sh" "tests/run_edns_expire_test.sh" "RFC 7314 EDNS EXPIRE option (primary, secondary, chained secondaries)" "serial"   # real-time 20 s EXPIRE with 1 s retry: secondary AXFR connect failures under load at -j 4, passes alone

# 3. DNSSEC & Message Digests
register_test "dnssec" "sh" "tests/run_zonemd_val_test.sh" "RFC 8976 ZONEMD verification against test vectors"
register_test "dnssec" "sh" "tests/run_dnssec_negative_soa_rrsig_test.sh" "RFC 4035 Negative response SOA covering RRSIG"
register_test "dnssec" "sh" "tests/run_ds_delegation_test.sh" "RFC 4035 3.1.4.1 DS at a delegation point: parent answers, referrals, DS for a hosted child apex from the parent (R-32)"
register_test "dnssec" "sh" "tests/run_dnssec_answer_sections_test.sh" "DNSSEC answers on signed zones: RRSIGs in Authority/Additional, grouped RRsets, NSEC3PARAM choice and 255-octet salt, DS from the parent, delv validation (R-03, R-04, O-16, O-17, R-31, R-32; SKIP without dnssec-signzone)"
register_test "dnssec" "sh" "tests/run_dnssec_denial_gap_test.sh" "DNSSEC: a gap in the NSEC / NSEC3 chain of a signed zone is logged once a minute per zone, whole zones log nothing (0.7, audit Low; SKIP without dnssec-signzone)"
register_test "dnssec" "sh" "tests/run_nsec3_owner_query_test.sh" "RFC 5155 7.2.8 queries for NSEC3 owner names: NXDOMAIN with the NSEC3 proof for every QTYPE (UDP/TCP, MQTYPE, minimal-any), apex wildcard answers them as BIND does, RCODE/Answer equal to named, AXFR keeps the NSEC3 RRs (SKIP without dnssec-signzone)"
register_test "dnssec" "sh" "tests/run_any_rrsig_query_test.sh" "ANY over UDP: empty with TC=1 unless a valid server cookie (RFC 8482 4.4); RRSIG questions: FORMERR + EDE 30, answer-rrsig-queries yes keeps the RRSIG RRset; minimal-any default yes; forward zones relay ANY and RRSIG; nocookie-udp-size (0.7, BIND 2026-11-24)"

# 4. Dynamic Update (RFC 2136)
register_test "update" "sh" "tests/run_dynamic_update_test.sh" "RFC 2136 Prerequisites & Update Section handling"
register_test "update" "sh" "tests/run_update_secondary_refused_test.sh" "RFC 2136 §3.1 UPDATE to a secondary refused, NOTAUTH for unserved zones"
register_test "update" "sh" "tests/run_rdata_canonical_test.sh" "RFC 2136 §1.1 canonical RDATA comparison, RDATA name case, WKS port names, unencodable records (X-16, X-25, X-32, X-37, X-38)"
register_test "update" "sh" "tests/run_ttl_harmonization_update_test.sh" "TTL harmonization on dynamic updates"

# 5. EDNS / Cookies / ECS / Multi-QTYPE
register_test "edns" "sh" "tests/run_bind_ecs_subnet_test.sh" "RFC 7871 \$ECS-SUBNET tag split-horizon routing" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "edns" "sh" "tests/run_mqtype_qdcount0_test.sh" "RFC 10029 Multi-QTYPE & RFC 9619 QDCOUNT=0"
register_test "edns" "sh" "tests/run_response_header_test.sh" "RFC 1035 §4.1.1 / RFC 6891 §7 response header bits and error responses (R-05, R-06, R-12, R-13, R-18)"

# 6. Response Rate Limiting (RRL) & Anti-DoS
register_test "rrl" "sh" "tests/run_rrl_window_test.sh" "RRL sliding window rate limit & SLIP truncated responses"
register_test "rrl" "sh" "tests/run_rrl_view_test.sh" "rate-limit of a view (0.8): one client address in two views (by TSIG key): a flood in one does not limit the other, also after reloads; a view's own limits, and none"
register_test "rrl" "sh" "tests/run_rrl_cookie_test.sh" "rate-limit and DNS cookies (0.8), each kind of answer with each kind of cookie, beside BIND 9.20 when a named is installed: a valid cookie is not limited, one of another address is no valid one, errors are never slipped; all-per-second and program zones limit everybody" "group:alias"
register_test "rrl" "sh" "tests/run_query_log_dropped_test.sh" "A query log and a response log that are too slow (stderr is a pipe that nobody reads for a while): lines written + reported as dropped = the queries answered, exactly, over UDP and TCP; the queries over query-log-max-qps are reported apart"
register_test "rrl" "sh" "tests/run_query_log_flags_test.sh" "The flags of a query log line, as BIND 9.20 writes them (+E(0)STDCV): UDP, TCP, EDNS, DO, CD, RD, cookies, ECS, TSIG; the same queries to named 9.20 when it is there"
register_test "rrl" "sh" "tests/run_query_log_rate_limit_test.sh" "Query log ring buffer rate limiting" "serial"   # qps timing
register_test "rrl" "sh" "tests/run_glue_truncation_test.sh" "Additional section glue truncation & TC bit"

# 7. Catalog Zones (RFC 9432)
register_test "catalog" "sh" "tests/run_catalog_zone_test.sh" "RFC 9432 Catalog Zone member provisioning"
register_test "catalog" "sh" "tests/run_catalog_member_transfer_test.sh" "Who may transfer a member of a catalog zone: the allow-transfer of its view, else of options, over TCP, UDP (IXFR) and TLS, also through a view that shares it, as BIND 9.20 (the comparison is a SKIP without named)"
register_test "catalog" "sh" "tests/run_ctrl_catalog_member_test.sh" "karictl and the remote control channel name the members of a catalog zone: zonestatus, notify, retransfer, reload, rollback as for a secondary zone { }, before the first transfer, in several views, through in-view, beside a database (needs root)"
register_test "catalog" "sh" "tests/run_cve_coo_test.sh" "RFC 9432 CoO tracking under allocation failure"

# 8. DNSTAP Telemetry Logging
register_test "dnstap" "sh" "tests/run_dnstap_capture_test.sh" "DNSTAP frame streams capture verification"
register_test "dnstap" "sh" "tests/run_tapstat_test.sh" "karidns-tapstat: file and socket mode, hostile senders, a real karidns dnstap stream aggregated per zone/qname/qtype/rcode/client prefix; log-queries no sends AUTH_RESPONSE only"
register_test "core" "sh" "tests/run_server_core_matrix_test.sh" "Server runtime matrix: dual-stack wildcard, IPv6 NOTIFY, TCP misuse, RRL/TC, log rotation, control errors, daemon/CLI, primary+secondary" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_server_core_fi_test.sh" "Server fault injection: startup/runtime syscall failures via LD_PRELOAD shim (no crash allowed)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism

# 9. tinydns Format & Location
register_test "tinydns" "sh" "tests/run_tinydns_location_test.sh" "tinydns %location split-horizon resolution" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "tinydns" "sh" "tests/run_tinydns_timestamp_test.sh" "tinydns TTL countdown & TTD expiration"
register_test "tinydns" "sh" "tests/run_tinydns_soa_location_test.sh" "B8t-1: several / restricted apex SOA records (tinydns Z lines per location, \-tagged SOA): first visible SOA, RFC 2308 negative answers, REFUSED + EDE 18 for a client that sees none, standard AXFR = requester's view, serial rule, optional djbdns oracle" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time

# 10. Server Core & Resolution
register_test "core" "sh" "tests/run_paren_check_test.sh" "Zone file multi-line parentheses tokenizer"
register_test "core" "sh" "tests/run_ttl_suffix_test.sh" "TTL time unit suffixes (s, m, h, d, w)"
register_test "core" "sh" "tests/run_roundtrip_test.sh" "Zone parser to wire serialization roundtrip"
register_test "core" "sh" "tests/run_karicheck_glue_test.sh" "karicheck in-bailiwick glue record verification"
register_test "core" "sh" "tests/run_karicheck_semantic_lint_test.sh" "karicheck RFC semantic linter checks"
register_test "core" "sh" "tests/run_karicheck_nsec_soa_test.sh" "karicheck zone: the NSEC chain (order, closure, gaps, bitmaps) and the SOA timers (RFC 4034, RFC 4035, RFC 1912, RFC 2308), warnings only"
register_test "core" "sh" "tests/run_karicheck_generic_catalog_nsec_test.sh" "karicheck zone: the catalog version TXT in the RFC 3597 form, and an NSEC bitmap check of an owner with more than 256 types (R3 PR3)"
register_test "core" "sh" "tests/run_karicheck_matrix_test.sh" "karicheck diagnostic matrix: RDATA/DNSSEC/structure/tinydns/catalog/config lint, exit status contract"
register_test "core" "sh" "tests/run_karicheck_checkzone_flags_test.sh" "karicheck zone / zones with the options of named-checkzone (-k -m -M -n -r -S -T -W -i -l -q): values, usage errors, precedence over the configuration, and the exit status and findings of named-checkzone 9.20 for the same command lines (SKIP without it)"
register_test "core" "sh" "tests/run_karicheck_zonemd_ldns_test.sh" "karicheck ZONEMD digests against ldns-signzone (SKIP without ldns)"
register_test "core" "sh" "tests/run_signzone_test.sh" "karidns-signzone command line: keygen, key import / export, dsfromkey, sign, verify, keys over a descriptor, the Capsicum sandbox, every refusal"
register_test "core" "sh" "tests/run_signzone_bind_oracle_test.sh" "karidns-signzone against BIND 9.20 dnssec-signzone, dnssec-verify and ldns-verify-zone (SKIP without BIND; KARIDNS_REQUIRE_BIND_ORACLE=1 makes that a failure)"
register_test "core" "sh" "tests/run_signzone_verify_bind_test.sh" "karidns-signzone verify against BIND 9.20 dnssec-verify on 63 mutants of a signed zone with good signatures (openssl re-signs what was changed): the default is BIND's verdict, --strict refuses what the RFCs forbid and BIND accepts (SKIP without BIND)"
register_test "core" "sh" "tests/run_signzone_chain_bind_test.sh" "karidns-signzone against BIND 9.20: signing again a zone that has a chain (-3, -H, -A, -u; flags of the apex NSEC3, two NSEC3PARAMs, no apex NSEC3), the salt errors, the chain of wildcard-like names (SKIP without BIND)"
register_test "core" "sh" "tests/run_signzone_keys_bind_test.sh" "karidns-signzone against BIND 9.20: revoked keys (key file and zone in nine states), the order of the keys on the command line and in the key directory, dsset-, the names of the key files (%XX), the dsset- files (%XX), 19 forms of a .key file, dsfromkey -f on 21 zone files (SKIP without BIND)"
register_test "core" "sh" "tests/run_signzone_dnskey_bind_test.sh" "karidns-signzone against BIND 9.20 on DNSKEYs of the zone it cannot read (RSA, ECDSA, EdDSA out of range or cut short) and keys without a private key, in ten modes, and dnssec-verify on the signed zone with each: exit status, messages, zone and dsset- (SKIP without BIND)"
register_test "core" "sh" "tests/run_signzone_eqtag_bind_test.sh" "karidns-signzone against BIND 9.20: two keys with the same algorithm and key tag (named, -S, -x, -z, published, revoked, signed again, --keys-fd), dnssec-verify, dsfromkey, keygen (SKIP without BIND)"
register_test "core" "sh" "tests/run_signzone_rollover_test.sh" "karidns-signzone with the keys and the options that karidns-signer chooses through 27 key rollovers (ZSK, KSK, algorithm, CSK to KSK + ZSK and back; also with equal key tags) while names come and go: every step signs, every RRset has a valid signature of each algorithm; dnssec-verify where installed"
register_test "core" "sh" "tests/run_zone_private_alg_test.sh" "KEY, DNSKEY, CDNSKEY, RKEY, RRSIG, SIG of the private algorithms (RFC 4034 appendix A.1.1) and empty keys / signatures as BIND 9.20 loads them: 261 zones with named-checkzone's verdicts (compared with it when installed)"
register_test "core" "sh" "tests/run_signzone_mldsa_oracle_test.sh" "karidns-signzone ML-DSA-44 signatures verified by an independent Perl oracle and openssl (SKIP before OpenSSL 3.5)"
register_test "core" "sh" "tests/run_signzone_delv_test.sh" "Zones signed by karidns-signzone (algorithms 8, 13, 14, 15, 16; NSEC, NSEC3, opt-out) served by karidns and validated by delv: DNSKEY, positive, NXDOMAIN, NODATA, wildcard, CNAME, DS present and absent"
register_test "core" "sh" "tests/run_phase2_core_audit_test.sh" "Phase 2 Core architecture audit test"
register_test "core" "sh" "tests/run_phase2_audit_part2_test.sh" "Phase 2 Security & boundary validation"
register_test "core" "sh" "tests/run_response_section_order_test.sh" "RFC 1035 Response section ordering"
register_test "core" "sh" "tests/run_sibling_additional_test.sh" "Sibling zone glue synthesis in Additional section"
register_test "core" "sh" "tests/run_deleg_test.sh" "DELEG (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14): every kind of delegation x QTYPE x DE x DO against a model, unsigned, NSEC, NSEC3 and opt-out; the examples of the draft; parent and child on one server; cache, UPDATE, transfer, karicheck, dag +trace +deflag"
register_test "core" "sh" "tests/run_aa_chain_delegation_test.sh" "The AA bit of a CNAME / DNAME chain that ends in a delegation: AA=1 (RFC 1035 4.1.1), the referral itself AA=0, neither comes from the response cache; the same answers as named 9.20 (compared when it is installed)"
register_test "core" "sh" "tests/run_rrl_alias_test.sh" "What rate-limit counts an answer for that begins with a DNAME, a CNAME or a wildcard: the owner of the DNAME, as a response wherever the chain ends (NXDOMAIN, loop, YXDOMAIN, delegation, cut, cached, slip); the same as named 9.20 (compared when it is installed)"
register_test "core" "sh" "tests/run_alias_loop_test.sh" "Loops of CNAMEs and DNAMEs: SERVFAIL with each RR once, a DNAME used twice is in the answer once, a long chain without a loop is no error; the same answers as named 9.20 (compared when it is installed)"
register_test "core" "sh" "tests/run_additional_auth_chain_test.sh" "additional-from-auth and the CNAME / DNAME chains: yes follows them into the other zones, no and in-domain end them where they leave the zone of the question; the zone of the question decides, karictl reconfig, the value a primary sends; the same answers as named 9.20 with recursion no (compared when it is installed)"
register_test "core" "sh" "tests/run_multi_instance_test.sh" "Multi-instance isolation & SO_REUSEPORT"
register_test "core" "sh" "tests/run_forward_zone_test.sh" "RFC 5452 Forward zone upstream resolution & failover"
register_test "core" "sh" "tests/run_program_zone_test.sh" "Dynamic backend records via program zone plugin"
register_test "core" "sh" "tests/run_program_zone_supervisor_test.sh" "program zones 0.6.2: the RELOAD line (program-reload-line), the plugin supervisor (restart, reload, backoff), karictl reload <zone>"
register_test "core" "sh" "tests/run_program_zone_reload_views_test.sh" "program zones 0.6.2: karictl reload <zone> with the zone in two views"
register_test "core" "sh" "tests/run_program_zone_guarded_test.sh" "program zones 0.8 A2: program-zone-mode guarded (user of its own, hardening, descendants killed, program-max-waiting, karictl plugins)"
register_test "core" "sh" "tests/run_karictl_observatory_test.sh" "karictl observatory IPC metrics query"
register_test "core" "sh" "tests/run_karictl_stats_test.sh" "karictl stats (Prometheus text, JSON, paging) and options/zone alerts { } (0.6.1)"
register_test "core" "sh" "tests/run_karictl_store_test.sh" "karictl store (0.7 WP5): text, -j JSON and -k key=value of the zone store report without a store (state=none), zone <name> and bad arguments, a read-only key, polling"
register_test "core" "sh" "tests/run_karictl_support_report_test.sh" "karictl support-report (0.8 B4): with and without a server, mode 0600, no secret (--names too), no name, the same pseudonyms, refused output files, usage, crash records, the examples, the vocabulary against the parser"
register_test "core" "sh" "tests/run_karictl_timeout_test.sh" "karictl -t: a server that never answers ends the wait (0.6.2)"
register_test "core" "sh" "tests/run_control_conn_cap_test.sh" "Control socket: at most 64 connections, DNS answered meanwhile (review 2026-12-11 R2-2)"
register_test "core" "sh" "tests/run_fd_linger_test.sh" "0.8: TCP sockets with SO_LINGER sent to karidns on a unix socket (a control client without a key, a dnstap collector, a loader that was taken over) hold up neither karictl, the start, the database nor the stop; a Backend killed with some of them in its sockets ends"
register_test "core" "sh" "tests/run_karictl_reload_reconfig_test.sh" "karictl reload & dynamic reconfig IPC"
register_test "core" "sh" "tests/run_karictl_reload_failure_test.sh" "karictl reload/reconfig report failures (exit 3), restart-only settings, status values and time format (D-13, O-05, O-09, D-12, T-11)"
register_test "core" "sh" "tests/run_signal_all_processes_test.sh" "SIGHUP/SIGUSR1/SIGUSR2/SIGPIPE to every karidns process: nothing dies, the server reloads and keeps answering"
register_test "core" "sh" "tests/run_control_signal_fd_test.sh" "SIGTERM with the control socket on fd 15 (1 worker): the Backend stops on the signal, not after the manager's 10 s (0.7 review)"
register_test "core" "sh" "tests/run_config_acl_bool_test.sh" "named.conf booleans, category lists, zone type case, named acl statements (D-01, D-02, D-22, D-23)"
register_test "core" "sh" "tests/run_zone_path_dotdot_test.sh" "zone and log file paths with ../ inside the sandbox (D-24)"
register_test "core" "sh" "tests/run_log_rotation_timestamp_test.sh" "suffix timestamp log rotation never overwrites, versions prunes (D-21)"
register_test "core" "sh" "tests/run_tcp_timeouts_test.sh" "TCP first-message and idle timeouts, partial messages do not extend them (D-06, R-24)"
register_test "core" "sh" "tests/run_tcp_stall_rcu_test.sh" "A TCP client that does not read its large answers: the worker's send waits outside the read section, two reloads in a row are not postponed (review H2)"
register_test "core" "sh" "tests/run_tcp_slow_reader_test.sh" "A TCP client that reads its large answers a few bytes at a time: the send gives up after tcp-idle-timeout, the connection is closed, UDP is answered meanwhile by the one worker (review S-1)"
register_test "core" "sh" "tests/run_tcp_unread_answer_test.sh" "TCP clients that do not read their answers hold nobody up: UDP, other TCP clients and a forward zone are answered meanwhile by the one worker; a late reader (also after a half close) gets its answers whole and in order; a reset after tcp-idle-timeout; no connection is left over"
register_test "core" "sh" "tests/run_tcp_pipelining_test.sh" "The answers to pipelined TCP queries leave without the client's delayed ACK (Nagle) and in few segments; what is held back is let go before a connection goes to the async I/O threads or to a transfer"
register_test "core" "sh" "tests/run_update_queue_test.sh" "Dynamic updates in threads of their own (0.8), one worker and a zone of 200,000 records: queries beside its updates, what is pipelined behind one, order in a zone, clients that go, an old signature, a reload and the removal of the zone, update-quota, nsupdate, the stop"
register_test "core" "sh" "tests/run_reload_gives_way_test.sh" "A reload builds its zones beside the queries (0.8), one worker and a zone of 500,000 records: the control thread leaves the CPU again and again while there are queries, and only then; karictl that gives up before the end, a second reload meanwhile, a stop during the reload"
register_test "core" "sh" "tests/run_reload_rules_test.sh" "A reload applies the rules and the zones of the new configuration together: zones that are taken out, get other rules and data, or change their view, asked for over UDP and TCP (query, AXFR, UPDATE, NOTIFY) while a large zone is read; reconfig, a refused configuration, 60 short reloads (as root also a zone of the database)"
register_test "core" "sh" "tests/run_reload_transfer_rules_test.sh" "Who may transfer a zone after a reload: the IXFR differences of other rules go, a secondary with settings of its primary, a reload between the check of a transfer and its beginning (part 3 needs karidns-evict)"
register_test "core" "sh" "tests/run_update_policy_wildcard_test.sh" "update-policy: * is every key and every name, in grant and deny, held against a table and against named of BIND 9.20 where it is installed"
register_test "core" "sh" "tests/run_rcu_reclaim_status_test.sh" "The reclaim queue of the zone snapshots (0.7 R1, K-1; R11): an AXFR client that reads nothing holds no snapshot (a reload answers OK at once, the counts stay 0, a second reload is not postponed); with the test hook (karictl rcu-hold) a reader that holds a read section keeps the retired snapshot: 'retired zone snapshots waiting: 1' with a growing age, the reclaim gauges (Prometheus and JSON), one warning after 60 s names the auxiliary slot, the counts go back to 0 when the hold ends (about 90 s; part 2 skipped without the hook; SKIP without perl)" "par"   # its own port window and directory
register_test "core" "sh" "tests/run_axfr_stall_reload_test.sh" "R11: stalled outbound transfers (about 1 MB, TSIG) hold back only their version: a reload after a file change answers OK within 2 s, an UPDATE is applied at once, an IXFR keeps its differences while they leave the history, reconfig removes / retypes zones, a relaying secondary installs a new version, 140 stalled transfers leave the control channel answering; the transfers deliver the old version (message for message, every TSIG MAC verified); a database zone (root, karidns-evict) is not evicted during its transfer and the loader's replacement does not change it (about 60 s; part E skipped without its prerequisites)" "par"   # its own port window and directory
register_test "core" "sh" "tests/run_reload_long_reader_test.sh" "0.7: a reader that stays in its read section (TEST ONLY karictl rcu-hold) costs memory, not time: a full reload of 3000 zones answers as fast as without it, a second one answers postponed at once and is done after the hold, a database batch of 1500 zones is applied during the hold, and the retired versions are freed after it (about 2 min; SKIP without the test hooks; part 2 needs root and SQLite3)" "par"   # its own port window and directory
register_test "core" "sh" "tests/run_db_memlimit_reader_test.sh" "0.7 memory-limit option B: with a reader that stays (TEST ONLY karictl rcu-hold), the versions a database batch replaced are held (dbstatus held=), not weighed against memory-limit: no served zone is evicted and none is left out for them, and they are freed after the hold (root, SQLite3; SKIP without them or the test hooks)" "par"   # its own port window and directory
register_test "core" "sh" "tests/run_forward_failover_test.sh" "Forward zones share forward-timeout between forwarders, mismatched replies ignored (D-20)"
register_test "core" "sh" "tests/run_forward_cookie_test.sh" "Forward zones (0.7): DNS Cookies (RFC 7873) to the forwarders (client cookie on every query, server cookie learnt, logged once for all threads, the client's reply carries its own cookies never the forwarder's, a forged answer with another client cookie or without COOKIE after cookies were seen is never served, BADCOOKIE then one retry, TCP fallback with the same cookie, a client without EDNS gets no OPT RR, a forwarder without cookies)"
register_test "core" "sh" "tests/run_dnstap_lifecycle_test.sh" "dnstap query_zone, reconnect through the broker, STOP/FINISH at shutdown (O-03); 0.7: dropped (queue full, not connected), connected and reconnects in karictl status / stats"
register_test "core" "sh" "tests/run_rrl_bind_keys_test.sh" "RRL keyed like BIND: name, zone for NXDOMAIN, wildcard, client prefix length (D-05)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_capsicum_enosys_test.sh" "cap_enter ENOSYS logged, failing backend start-up ends cleanly (O-02, O-15)"
register_test "core" "sh" "tests/run_manager_signal_race_test.sh" "Manager ends by itself when the Backend dies while routers start; children that ignore SIGTERM are SIGKILLed after the bounded wait, a second SIGTERM at once"
register_test "core" "sh" "tests/run_tinydns_reload_test.sh" "karictl reload of a tinydns zone inside the sandbox, SOA serial from the file mtime (X-13)"
register_test "core" "sh" "tests/run_cname_child_zone_test.sh" "CNAME/DNAME into a child zone on the same server answered from the child (X-27)"
register_test "core" "sh" "tests/run_xfr_badvers_test.sh" "AXFR/IXFR with an unsupported EDNS version get BADVERS, a malformed EDNS option FORMERR (an MQTYPE-Query option too, RFC 10029 3.3), signed when the TSIG is valid (X-28)"
register_test "core" "sh" "tests/run_xfr_request_shape_test.sh" "A malformed AXFR/IXFR request (OPCODE, RCODE, QDCOUNT, ANCOUNT, NSCOUNT, the IXFR SOA, Additional section, trailing octets) is a FORMERR with no transfer, over TCP and UDP IXFR, after the TSIG and the ACL (a client that may not transfer still gets REFUSED; signed FORMERR), reason in the xfer-out log; a database zone out of memory is not read for it (root for the database part; RFC 5936 2.1, RFC 1995 3)"
register_test "core" "sh" "tests/run_formerr_bind_compat_test.sh" "Error answers as BIND 9.20: a bad question section is a FORMERR without OPT/EDE (any opcode, EDNS version, transport, the TCP transfer dispatch); NOTIMP and BADVERS echo the questions BIND does; UPDATE/NOTIFY of class ANY/NONE = FORMERR; the RCODE of the other classes (query, NOTIFY, UPDATE, transfer) and of a meta-type in a question; AXFR over UDP after the zone and ACL checks; a repeated FORMERR is answered every time (no loop guard, as named 9.20)"
register_test "core" "sh" "tests/run_xfr_dispatch_fault_test.sh" "TCP transfer dispatch fault injection (test-only karictl xfr-fail): no thread / no memory = SERVFAIL + EDE 0 without text, xfer-out error lines (SKIP without the test hook)"
register_test "core" "sh" "tests/run_compressed_qname_test.sh" "Compression pointer in the question name -> FORMERR (X-15)"
register_test "core" "sh" "tests/run_udp_oversize_test.sh" "UDP datagram above the receive buffer is dropped (audit M5)"
register_test "core" "sh" "tests/run_rrl_slip_tsig_test.sh" "RRL slip answers to TSIG-signed queries are signed (X-20)"
register_test "core" "sh" "tests/run_view_same_zone_test.sh" "Same zone name in two views: data, glue and program plugin per view (R-26, O-12)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_name_escape_test.sh" "Owner names with master-file escapes: BIND/tinydns zones, AXFR, NSEC3 hashes (R-29, R-23, O-08)"
register_test "core" "sh" "tests/run_config_duplicate_rejection_test.sh" "Duplicate view/zone rejection in config parser"
register_test "core" "sh" "tests/run_domain_length_rfc1035_test.sh" "RFC 1035 255-byte domain & 63-byte label limits"
register_test "core" "sh" "tests/run_logging_channel_validation_test.sh" "Syslog & file logging channels configuration"
register_test "core" "sh" "tests/run_mx_srv_glue_test.sh" "MX & SRV target additional glue inclusion"
register_test "core" "sh" "tests/run_also_notify_test.sh" "also-notify as in BIND 9.20: options/view/zone, port before the list, remote-servers names, per-address TSIG key; karicheck errors with file:line" "par"
register_test "core" "sh" "tests/run_bind_acl_test.sh" "BIND ACL batch: allow-query in options/view/zone (REFUSED + EDE 18 over UDP and TCP, warm response cache, CNAME into a closed zone, reload), allow-query-on, allow-transfer inheritance and first-match key evaluation, karicheck conf errors and the more-permissive warning (loopback alias when root)" "group:alias"   # loopback alias (ifconfig lo0 alias) as a second client / local address: one at a time
register_test "core" "sh" "tests/run_bind_listen_on_test.sh" "BIND listen batch: listen-on / listen-on-v6 with a port per statement, union with bind-address, interface matching (!A; 127.0.0.0/8;), -p, start-up refusals with file:line, karicheck conf, blackhole over UDP and TCP with a reload, restart needed for a changed listen set (loopback aliases when root)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_xfr_sources_test.sh" "BIND batch 4 sources: notify-source(-v6) / transfer-source(-v6) in options, view and zone (zone > view > options, * = the system chooses), the source of primaries and also-notify lists seen by a NOTIFY sink and by a primary that answers 127.0.0.2 only, a reload with a new source address (restart needed), start-up refusals with file:line, notify-delay / notify-rate / notify-to-soa (loopback aliases 127.0.0.2-5 and 2001:db8:f::2 when root, else SKIP)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_xfr_failover_test.sh" "BIND batch 4 secondary: primaries asked in order (failover, a primary that is behind, multi-master), min/max-refresh/retry-time clamp, request-ixfr no (SOA first), provide-ixfr no, request-expire no, max-transfer-idle-in / time-in, transfers-in, transfers-out / max-transfer-idle-out, serial-query-rate (KARIDNS_XFER_MINUTE_SECS makes a minute a few seconds)"
register_test "core" "sh" "tests/run_server_stmt_test.sh" "BIND batch 5 server <prefix> { } and view keys: karicheck conf warnings / errors with file:line, signed AXFR/IXFR/refresh checks through server keys only (element key > server keys > zone tsig-key, no statement = no transfer), signed NOTIFY verified by a mock receiver, server transfer-source / notify-source above the list source (loopback aliases), transfers per server, same-named keys in two views with different secrets (AXFR and UPDATE accepted in one view and refused in the other, a secondary's view key), nested primaries port inheritance, transfer-format one-answer, provide-ixfr no, max-udp-size, start-up refusal of an unbindable server source, NOTIFY over TCP (tcp-only, retry after UDP, failing / stalling peers, source address; loopback aliases 127.0.0.2-5 when root, else SKIP)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_logging_test.sh" "BIND batch 6 logging { } and controls { }: lint of the [Prefix] to category table, karicheck conf warnings and errors with file:line (channels, categories, severities, print-time, controls inet and unix, statistics-channels), per-category files with severity filtering and the three time formats, the default category, stderr / syslog / null channels, a reload that applies at once and one that needs a restart for a new directory, querylog yes / no and karictl status, rolling inside the sandbox (size, versions n, versions unlimited), size without versions stops the file, controls and statistics-channels in a running server; 0.7: the debug level (karidns -d, karictl trace / notrace, status, the permission trace, a dynamic channel, karidns.run in options { directory }); 0.7 M4: KARIDNS_NOSYSLOG=1 keeps the syslog lines on stderr only"
register_test "core" "sh" "tests/run_logging_aux_test.sh" "0.7 M2: the debug level and logging { } in every process: karictl trace reaches the manager, the Frontend routers, the broker, the plugin supervisor and karidns-dbloader (debug lines in a dynamic channel), a loader restarted at level 2 comes up at 2, notrace silences them, a reload that replaces the channel moves them all, a removed log file is not recreated by the root manager (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_log_refused_start_test.sh" "0.7 M2: a start refused after the log files were made (unsafe pid file directory) leaves the files and the directory it made, and karidns.run, to the run user, keeps the owner of a file from before, and the next start appends and rolls (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_log_secrets_test.sh" "0.7 M3: no secret in any log at any debug level (TSIG keys, the control secret, cookie-secret, a plugin argument, a PostgreSQL password; raw, base64, hex; MACs and server cookies) through start, reload, transfers in and out with TSIG errors, NOTIFY, UPDATE, control commands, a database fetch and a program zone at -d 99; the debug 1 decision lines of every category at level 1 and none at 0 (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_startup_refused_cleanup_test.sh" "0.7: a refused start (allow-group, the fork of the Backend, the IPC tables, daemonize() fork / setsid, a log directory that is, or that it makes above, the pid file or control socket directory) leaves no control socket, no pid file and no root-owned log file it made, keeps what was there and never touches a running server's socket; the next start works (root and the LD_PRELOAD shim, SKIP otherwise)"
register_test "core" "sh" "tests/run_bind_option_values_test.sh" "BIND compat batch 7 option values: tcp-idle/initial-timeout in 100 ms units with the ms suffix and the 1200 limit, masterfile-format raw refused, max-records / max-records-per-type / max-types-per-name / max-zone-ttl on zone files (karicheck zones) and in a running server (a zone over the limit is not loaded, dynamic update lowers the TTL and refuses with SERVFAIL), serial-update-method unixtime, check-* severities (zone > view > options), version.bind / hostname.bind / id.server CH TXT over UDP and TCP, minimal-responses no-auth / no-auth-recursive, require-server-cookie, update-policy, the BIND dnstap grammar, catalog-zones and buffer names"
register_test "core" "sh" "tests/run_in_view_test.sh" "BIND compat batch 8 zone { in-view } and in-view-settings: karicheck conf errors with file:line (the BIND texts), in-view-settings owner / view (loopback aliases, root, else SKIP): shared zone answered the same in both views, AXFR / UPDATE / query ACL chain, one NOTIFY per change, one entry in karictl observatory, reload keeps the share, removing / restoring the in-view, view-level minimal-responses and the shared response cache, sibling-zone glue of a shared zone taken from the client's view" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_view_match_key_test.sh" "BIND compat batch 10 match-clients { key ...; }: the view is chosen by the TSIG key of the request verified in that view's key ring (UDP and TCP queries, AXFR, UPDATE, NOTIFY; an unsigned request, a wrong MAC, an unknown key and a key of the other view fall to the view of the address with NOTAUTH), key views of one name with different secrets, the same after karictl reload, karicheck conf (undefined key is an error with file:line, key through an acl, negated key)"
register_test "core" "sh" "tests/run_view_match_destinations_test.sh" "view { match-destinations }: the view is chosen by the address the request came to, with match-clients and the TSIG key (queries, AXFR, NOTIFY, UPDATE, a forward zone, over UDP and TCP; sockets bound to 127.0.0.1 and ::1 and wildcard ones, udp-receive backend and frontend), karictl reconfig that changes and removes the lists, karicheck conf"
register_test "core" "sh" "tests/run_dst_port_test.sh" "BIND compat batch 10 options { port } as the default port of also-notify / remote-servers / NS-host NOTIFY targets and primaries (mock NOTIFY receivers; a second KariDNS as the primary), an element's own port wins, -p does not change it"
register_test "core" "sh" "tests/run_bind_compat_paths_test.sh" "BIND compat batch 1: options { directory } as the base of zone file / include / \$INCLUDE / pid-file / log files (capability mode, started from another directory, reload into a new sub-directory, \$INCLUDE outside the opened directories refused with the reason, changed directory needs a restart), zone/view class IN, skipped hint/stub/static-stub/mirror/redirect zones, a FreeBSD style BIND named.conf (karicheck conf warnings only, served), karicheck \$INCLUDE verdicts, invalid class / port / TTL errors"
register_test "core" "sh" "tests/run_daemonize_relative_paths_test.sh" "Daemonized karidns (no -f) started from a deep (> 150 characters) directory: relative pid-file, zone file, -c, control-channel socket (karictl status / reload through it), dnstap socket and options { directory } (daemonize() keeps the working directory; pid file written and removed, SIGHUP reload works), a path too long once absolute and a socket path over 103 bytes are start-up errors, root only: relative database-file and loader-path of options { database } (loader restart)"
register_test "core" "sh" "tests/run_refresh_turns_test.sh" "What cannot be done now takes no turn from what can (0.8): 300 zones that wait for karidns-tls, or for a primary at its transfers-per-ns, and the 5 of another primary are fetched within seconds; NOTIFYs for TLS targets take nothing of notify-rate while karidns-tls is away (SKIP without perl, ::1)"
register_test "core" "sh" "tests/run_notify_silent_target_test.sh" "One NOTIFY target that does not answer (UDP, tcp-only with a reload every 5 s, six of seven) does not hold back the others when many zones change; one that answers slowly or fails now and then gets all, and one that comes back gets what has waited"
register_test "core" "sh" "tests/run_notify_source_test.sh" "RFC 1996 notify-source address binding" "serial"   # the loopback alias 127.0.0.2 (the control socket is the test's own)
register_test "core" "sh" "tests/run_privilege_drop_root_test.sh" "FreeBSD setuid/setgid privilege drop"
register_test "core" "sh" "tests/run_nonroot_startup_test.sh" "Non-root startup & fail-closed port/log/pid/control checks"
register_test "core" "sh" "tests/run_aux_wake_test.sh" "The UDP routers and the connect broker of an idle server wake at least once a second (0.7: FreeBSD 14 swaps out a process asleep longer than vm.swap_idle_threshold1, and a swapped-out router held the replies for seconds)"
register_test "core" "sh" "tests/run_thread_names_test.sh" "Role names of the processes and threads of a running server (procstat -t, ps -H: kd-manager, kd-router0, kd-worker0, ...), also inside the Backend sandbox"
register_test "core" "sh" "tests/run_restart_crash_record_test.sh" "0.8 A4 / B4: restart-on-crash (same PID, waiting times, 5 restarts in 10 minutes, SIGTERM while it waits; none after SIGKILL or a stop) and the crash record karidns.crash of a running server (mode 0600, signal, module+offset, thread; no other contents of the memory); with the test hooks also real faults inside the sandbox of the Backend (about 70 s)" "par"   # its own port and directory
register_test "core" "sh" "tests/run_error_codes_test.sh" "0.8 B4: the error codes [Prefix] (code) of the log: the table, src/ and docs/errors.md agree (and the check finds a missing row, an unknown code, a wrong severity), and a running server writes them for real failures (zone files, start, reload, control key, transfers, TSIG, crash and restart, database)" "par"
register_test "core" "sh" "tests/run_monitoring_test.sh" "0.8 B6: docs/monitoring.md and contrib/monitoring/: the code tables, karidns-alert.sh and the syslogd / Fluent Bit expressions agree with the sources; the alert, textfile and probe scripts, the probes against running servers" "par"
register_test "core" "sh" "tests/run_child_sup_test.sh" "The helper programs of the manager in a running server (0.8 A3; karidns-childtest): a start that the helper refuses, no descriptor of it in another process, killed and started again, a flood of messages, one that ignores SIGTERM, restart-on-crash with its port, and karidns itself without a trace of it"
register_test "core" "sh" "tests/run_response_cache_test.sh" "Response cache hit/miss functional verification"
register_test "core" "sh" "tests/run_ttl_harmonization_test.sh" "RRset TTL harmonization on zone load"
register_test "core" "sh" "tests/run_ttl_rfc2181_clamp_test.sh" "TTL range of zone files (BIND 9.20 ARM 3.5.5.4: above 2147483647 is rejected) and the clamp to 2147483647 on the wire (RFC 8767 §4, O-14)"
register_test "core" "sh" "tests/run_zone_oom_partial_load_test.sh" "OOM fail-closed zone loading rollback"
register_test "core" "sh" "tests/run_coverage_merge_test.sh" "Coverage report tolerates corrupt raw profiles (SIGKILL during profile write)"
register_test "core" "sh" "tests/run_malformed_detection_default_test.sh" "Structural malformation detection in default mode (RFC 1035 §4.1.1)"
register_test "core" "sh" "tests/run_matrix_queries_test.sh" "Table-driven Query Engine Matrix: Wildcard, DNAME, Delegation & NSEC proofs"
register_test "core" "sh" "tests/run_server_lifecycle_test.sh" "Server lifecycle: port conflict, bad syntax, signals, and crash recovery (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_tcp_adversary_test.sh" "TCP state machine adversary: slowloris, framing errors, trickle, flood"
register_test "core" "sh" "tests/run_tcp_halfclose_test.sh" "TCP half-close and reset with tcp-connection-reuse: pipelined queries + FIN answered (3, 40), a cut frame + FIN closed at once, resets release the connections"
register_test "core" "sh" "tests/run_tcp_msg_compare_test.sh" "TCP: 1,500 messages (every opcode, EDNS, TSIG, UPDATE, NOTIFY, transfers, forward and program zones, garbage), each alone and in groups in one write, cut anywhere or half-closed: the same answers; and over TLS the same as over TCP"
register_test "core" "sh" "tests/run_allow_transfer_bind_test.sh" "allow-transfer port and transport: karicheck conf against named-checkconf of BIND 9.20 (SKIP without it)"
register_test "core" "sh" "tests/run_dot_test.sh" "DNS over TLS (0.8 A3): a real server with karidns-tls: TLS 1.2 / 1.3, ALPN, padding to 468, capability mode, certificate reload, kill -9 and restart, restart-on-crash with a bad certificate, tls-clients, time limits, updates as over TCP, a transfer, TLS listeners only, views, forward and program zones, karicheck and karictl"
register_test "core" "sh" "tests/run_xot_test.sh" "Zone transfers to secondaries over TLS (0.8 A3, RFC 9103): AXFR and IXFR as over TCP, refusals, transfers and queries mixed on one connection, slow and idle clients, more than 32 at once, and a reload, a kill, a stop and a crash during a transfer"
register_test "core" "sh" "tests/run_xot_interop_test.sh" "BIND 9.20 and NSD as secondaries over TLS: with a TSIG, a client certificate and both, AXFR and IXFR; without a certificate, with an expired or a foreign one, and without the key nothing (SKIP for each program that is not there)"
register_test "core" "sh" "tests/run_xot_in_test.sh" "Zone transfers in over TLS (0.8 A3, RFC 9103): every way to write tls for a primary against a good primary, one with a foreign certificate and a listener that speaks no TLS; what each tls statement checks; hostile primaries; reloads, kill of karidns-tls, a ca-file that is missing, a stored copy; nothing in clear text, no request to a peer that was refused"
register_test "core" "sh" "tests/run_xot_in_interop_test.sh" "BIND 9.20 and NSD as primaries over TLS: with a TSIG, a client certificate, both, by address and with tls ephemeral, AXFR and IXFR; a wrong name, CA, version or date, no certificate, no key, no TLS: nothing, and the reason in the log (SKIP for each program that is not there)"
register_test "core" "sh" "tests/run_dot_load_test.sh" "DNS over TLS (0.8 A3) under load: dig +tls against dig +tcp, resumption, garbage and half messages beside dnsqps, 5000 connections that come and go, reloads while queries run, kill -9 of karidns-tls, a karidns-tls that stands still, a crash of the Backend with and without restart-on-crash, an update of a large zone beside queries, a Backend without descriptors; no query lost, no descriptor left"
register_test "core" "sh" "tests/run_dot_hostile_test.sh" "DNS over TLS (0.8 A3) with a karidns-tls that has been taken over: false frames, scribbling over the shared memory, bells, false counters, a flood of queries, log lines without end, no answers taken; UDP and TCP lose nothing, it is killed when it breaks a rule, and the real one works afterwards"
register_test "core" "sh" "tests/run_ctrl_test.sh" "The remote control channel (0.8 B1) from end to end: what refuses the start, enrollment on a terminal and with a key given in advance, karidns-ctrl call, both rotations, revocation, a restart (needs root)"
register_test "core" "sh" "tests/run_ctrl_supervisor_test.sh" "The remote control channel (0.8 B1) under the manager: users, sandbox, descriptors of every process, kill -9 of each, a manager that stands still or is killed, reloads, restart-on-crash, exit 78, ktrace (needs root)"
register_test "core" "sh" "tests/run_ctrl_silence_test.sh" "The remote control channel (0.8 B1) hears attackers and says nothing: a packet capture between two genuine handshakes, forged, damaged, replayed and flooding datagrams, a damaged replay record, wrong clocks (needs root)" "group:alias"   # a loopback alias (ifconfig lo0 alias)
register_test "core" "sh" "tests/run_ctrl_backend_test.sh" "The operations of the DNS process over the remote control channel (0.8 B1), with real processes and karidns-ctrl call: every operation, the values against karictl stats, pages, an expired secondary, if_serial, rollback, errors with their codes, rights and a permissions-ceiling that a reload takes away, karidns-ctrl killed, the server crashed, a zone of SQLite3 whose loader stands still"
register_test "core" "sh" "tests/run_ctrl_backend_pg_test.sh" "The operations of the remote control channel on zones of a PostgreSQL database (0.8 B1; needs root, a PostgreSQL server)"
register_test "core" "sh" "tests/run_ctrl_bulk_test.sh" "Bulk transfers of the remote control channel over real sockets (0.8 B1), with the object type of the test build: 0 octets to 64 MiB in both directions, 1, 3 and 10 % loss with duplicates and reordering, a client and a karidns-ctrl killed in the middle and the transfer resumed, another peer and DNS beside a transfer, a peer revoked in the middle"
register_test "core" "sh" "tests/run_repl_publish_test.sh" "publish-feed with real processes (0.8 B3): every zone with the id of karicheck, who may have a feed, what changes with a reload, karidns-ctrl killed and stopped in the middle of a zone (about 150 s)"
register_test "core" "sh" "tests/run_replicate_ctrl_test.sh" "karidns-ctrl takes the zones of a feed from a real server (0.8 B3): every zone with the id of karicheck, a key that comes later, a bad path, and everything killed or stopped in the middle (about 200 s)"
register_test "core" "sh" "tests/run_replicate_test.sh" "replicate with two real servers (0.8 B3): zones that come, change and go, a restart without the upstream, a zone {} that is held over, whatever ends and whenever while zones change; every zone answers all the time (about 330 s)"
register_test "core" "sh" "tests/run_replicate_db_test.sh" "replicate beside a database (0.8 B3, SQLite3): the database has its names as soon as it can answer and gives them back, a zone that the loader refuses, restarts, with and without the zone store (about 90 s)"
register_test "core" "sh" "tests/run_replicate_secondaries_test.sh" "publish-feed with secondaries yes (0.8 B3), three real servers: catalog members, a zone of the database that becomes a secondary one, broken and missing catalog zones, a restart without the primary; nothing goes that is still there (about 120 s)"
register_test "core" "sh" "tests/run_replicate_relay_age_test.sh" "How old the zones of a feed are behind a relay (0.8 B3), three real servers: the origin ends, and no server ever shows a later time, whatever comes late, ends and starts again; the origin comes back, and all times go on (needs root; about 200 s)"
register_test "core" "sh" "tests/run_replicate_dead_origin_test.sh" "The origin of a feed is killed while a server catches up with it by steps (0.8 B3), three real servers: the rest comes from the relay, also after that server was killed too; and zones that go and come back at the origin, with a relay that has seen only the one half; and a start beside a relay that has the same list, and has heard of the origin earlier (needs root; about 480 s)"
register_test "core" "sh" "tests/run_replicate_servers_test.sh" "replicate from two servers with a database and a zone store (0.8 B3, SQLite3), three real servers: the one that ends and comes back, whatever ends on both sides and whenever, a full disk and a database that is away at the first one, a start without both; every zone answers all the time (needs root; about 800 s)"
register_test "core" "sh" "tests/run_replicate_servers_pg_test.sh" "The same with the first of the two servers on a PostgreSQL database (0.8 B3; needs root, a PostgreSQL server; about 800 s)"
register_test "core" "sh" "tests/run_replicate_ctrl_two_test.sh" "karidns-ctrl takes two feeds from two real servers that do not have the same (0.8 B3): one of them ends and comes back, the disk of one is full so that it gives lists and no zones, and everything killed or stopped in the middle (needs root; about 400 s)"
register_test "core" "sh" "tests/run_t3_model_test.sh" "The model of the distribution test T3 (0.8 B3) sees every fault that it is there for, in written cases and in simulated histories, and none where there is none"
register_test "core" "sh" "tests/run_t3_files_test.sh" "The distribution test T3 (0.8 B3): zones of files and two servers that take them; edits, kill -9, cut and bad ways, full disks at random, and a model that judges every answer; the origin ends until zones expire; a feed that becomes empty (needs root; about 140 s)"
register_test "core" "sh" "tests/run_t3_db_test.sh" "The distribution test T3 (0.8 B3) with two origins, an SQLite3 database and files (needs root; about 140 s)"
register_test "core" "sh" "tests/run_t3_relay_test.sh" "The distribution test T3 (0.8 B3) with relays: a chain, and two that have each other as the second upstream (needs root; about 300 s)"
register_test "core" "sh" "tests/run_t3_two_test.sh" "The distribution test T3 (0.8 B3) with two feeds from two origins, a server that takes both and gives both on, and one behind it; both have zones that came by AXFR and are older than their feed (needs root; about 780 s)"
register_test "core" "sh" "tests/run_t3_axfr_test.sh" "The distribution test T3 (0.8 B3) with zones that came by AXFR and a catalog zone, from KariDNS and from BIND (needs root; about 300 s)"
register_test "core" "sh" "tests/run_repl_publish_db_test.sh" "publish-feed with the zones of a database (0.8 B3, SQLite3): the ids, with and without the zone store and with a small memory-limit, a transaction over 60 zones, a zone that hides one, the database away, another source; no list ever lacks a zone (about 90 s)"
register_test "core" "sh" "tests/run_ctrl_fake_test.sh" "The test double of karidns-ctrl for the WebAdmin (tests/webadmin/fake_karidns_ctrl.pl) against the real program: command lines, requests, profiles, exit status, lines"
register_test "core" "sh" "tests/run_ctrl_local_compat_test.sh" "Every answer of the control socket and of karictl against the record tests/ctrl_replies.ref: 183 commands, right and wrong, with their lines in the log and with counters that all have values of their own, for zones of files, of a primary, of a program and of a database, several views, a damaged file, a key that may only read (needs root, sqlite3)"
register_test "core" "sh" "tests/run_ctrl_one_zone_test.sh" "The control commands that name one zone look it up: observatory <zone> gives the rows of the whole list, octet for octet, for every kind of zone in 9 views, with and without the zone store; its cost and that of dbstatus <zone> with 100,000 zones (needs root, sqlite3)"
register_test "core" "sh" "tests/run_control_adversary_test.sh" "Control channel adversary: bad AUTH, oversized line, idle client, karictl exit statuses"
register_test "core" "sh" "tests/run_ctl_restricted_key_test.sh" "Restricted control keys (control-channel { keys { } }): karicheck errors with file:line and the TSIG-key warning, a read-only key with allow-commands { reload-zone; } (zonestatus and reload <zone> work, reload / reconfig / stop / notify / retransfer are refused, logged with the key name), full-power key and unnamed secret, refusals keep the connection open, wrong algorithm, reconfig with a bad or changed keys list"
register_test "core" "sh" "tests/run_karictl_rollback_test.sh" "karictl rollback: reload with bad data then rollback (old data, serial +1, secondary follows by IXFR), no redo, reload keeps the rolled-back file until force, signed zone refused (local publishes the old version), rollback-window and its expiry, keys with and without rollback"
register_test "core" "sh" "tests/run_karicheck_rules_test.sh" "karicheck diagnostic rules: SSHFP, RFC 8624, tcp-idle-timeout, program zones"
register_test "core" "sh" "tests/run_karicheck_deep_rules_test.sh" "karicheck static lint rules: delegation, glue, CNAME & ZONEMD"
register_test "core" "sh" "tests/run_zone_parser_error_paths_test.sh" "Zone parser error paths, escape sequences & malformed directives"
register_test "core" "sh" "tests/run_karictl_adversary_test.sh" "karictl command line argument validation and socket error resilience"
register_test "core" "sh" "tests/run_db_dump_test.sh" "karidns-dbloader --dump of a SQLite3 database made by zone2sql equals the KDB1 encoding of the zone files, byte for byte (beta B3; SKIP without sqlite3 or the SQLite3 driver)"
register_test "core" "sh" "tests/run_db_loader_lifecycle_test.sh" "karidns-dbloader under the supervisor: runs as loader-user on fd 3, HELLO/CONFIG/INVENTORY, restart with backoff after kill -9, SIGHUP/reload, fake loaders breaking the protocol, SIGTERM (beta B4a; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_karicheck_database_conf_test.sh" "karicheck conf checks of the database block without a connection: loader/driver/users, SQLite WAL and mode, conninfo-file, UTF-8 paths (beta B4a, B11: server-id, alias-resolver with server-id)"
register_test "core" "sh" "tests/run_db_sqlite_basic_test.sh" "Zones from a SQLite3 database: answers, karictl dbstatus, loader kill -9 and reconciliation, D-PRIO shadowing, a bad row keeps the last good version, SOA serial 0 loaded with one warning, ingest-threads, the 1024 view limit (beta B4b; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_sqlite_readonly_test.sh" "karidns-dbloader opens the SQLite3 file read only: a 0444 root-owned WAL database is dumped and checked as nobody, file unchanged, no O_RDWR open (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_file_diff_test.sh" "GATE file vs DB = 0: every unsigned zone of tests/zones/ answers byte for byte the same from the zone file and from SQLite3 (plain, EDNS, DO; owners x types, NXDOMAIN, NODATA, ANY) ; AXFR of both servers equal and a file-free secondary of the DB server answers as it does (beta B4b, B7b; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_file_diff_zone_test.sh" "GATE file vs DB = 0 with the database filled by karidns-zone import (0.6.0): the same zones as run_db_file_diff_test.sh answer byte for byte the same from the zone file and from the zone the product's importer wrote (plain, EDNS, DO; AXFR; a secondary); needs root (the loader runs as nobody)"
register_test "core" "sh" "tests/run_db_file_diff_store_test.sh" "GATE file vs DB = 0 in the store-cold mode (0.7 store S3): run_db_file_diff_test.sh with the database server restarted on its zone store and an idle loader, so every zone is attached from the store on its first query; the answers are the zone file's byte for byte"
register_test "core" "sh" "tests/run_db_signed_diff_store_test.sh" "GATE file vs DB = 0 for signed zones in the store-cold mode (0.7 store S3): run_db_signed_diff_test.sh with the database server restarted on its zone store and an idle loader (DO=1 answers with the RRSIGs and the proofs from the store alone)"
register_test "core" "sh" "tests/run_db_signed_diff_test.sh" "GATE file vs DB = 0 for signed zones: NSEC, NSEC3 (salt), NSEC3 without salt and NSEC3 Opt-Out zones signed with dnssec-signzone answer the same from the signed file and from SQLite3 in the PowerDNS presigned layout (NSEC3 / NSEC chain rebuilt by the loader), DO=1 included; NSEC3 owner name queries; AXFR equal, dnssec-verify of the AXFR from the DB server and from a file-free secondary of it (beta B5, B7b; root only, SKIP without dnssec-signzone)"
register_test "core" "sh" "tests/run_rdata_name_case_test.sh" "RDATA names keep the case of the zone data in answers and in AXFR (MINFO RP AFSDB RT KX PX SRV NAPTR LP DNAME MX CNAME PTR), file zone and SQLite3 zone identical (beta D17-4; the DB part needs root)"
register_test "core" "sh" "tests/run_db_fetch_test.sh" "The loader's fetch stream (D1a milestone 2): tests/db/fetch_backend.c as the Backend sends FETCH_REQ to the real loader: a zone with its request id, the summary (serial, SOA timers, presigned), a secondary, ZONE_FAILED for an unknown zone / PRODUCER / no SOA / a range, priority order, \"busy\" beyond the queue, garbage closing the fetch stream, a FETCH_REQ on the first stream (no root; SKIP without the sqlite3 tool)"
register_test "core" "sh" "tests/run_db_manifest_test.sh" "The loader's store protocol (0.7 WP7a), SQLite3: tests/db/fetch_backend.c as the Backend (--store, every message through kdb_sm_accept()): a first fill is a MANIFEST pass whose pages cover every offered zone once in ascending id order, a restart with the cursor sends nothing, a change is a CHANGES entry (upsert with its stamp, rename, delete by id, a zone that became a PRODUCER), a gap / a cursor above the log / another database identity / reload -force is a pass again, views that share the source (mapping changes), a zone by name and id on the fetch stream, a plain PowerDNS schema (serials, a one-zone reload, ZONE_DELETE by name), auto reload and signer-wait, and the memory of the loader is the same at 100,000 zones as at 10,000 (a first fill and a drain of every zone) (no root; SKIP without the sqlite3 tool)"
register_test "core" "sh" "tests/run_db_batch_status_test.sh" "The loader and BATCH_RESULT tag 7 (0.7): tests/db/fetch_backend.c --fail-batch answers a batch as not recorded by the store (ENOSPC): the loader offers KDB_FEAT_BATCH_STATUS, logs the error, stays up and sends the same changes again from the same position (a view first filled by the failed batch is listed again); a recorded batch is not sent again (no root; SKIP without the sqlite3 tool)"
register_test "core" "sh" "tests/run_db_pg_manifest_test.sh" "The same store protocol on PostgreSQL (0.7 WP7a): the pass, the drain from the xmin cursor, a cursor above the server's, views, the fetch by id, the plain schema, the memory at 100,000 zones (needs a reachable PostgreSQL: KARIDNS_TEST_PG; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_views_batch_test.sh" "The view mapping of a fetch batch (0.7): fetch_resolve() reads karidns_domain_views for the 14 zones of a batch in one statement (scan_domain_views_in) with the rule of a single zone (no row, other views, case, duplicates, NULL and long names in an edited table) and the mapping of the fetch's snapshot (a zone moved after the pass), SQLite3 and PostgreSQL (the PostgreSQL part needs KARIDNS_TEST_PG; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_batch_reads_test.sh" "The reads of karidns-dbloader that went zone by zone after #324 (0.7): the lookups of a batch (mapping and stamps in one statement each), the names a batch of bodies misses (one find_zones_nocase_in), the apex of a summary (scan_apex_in, not the table); the answers of one zone at a time, SQLite3 and PostgreSQL, where pg_stat_user_tables shows the scans no longer grow per zone (the PostgreSQL part needs KARIDNS_TEST_PG; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_reconcile_test.sh" "The Backend's side of the store protocol (0.7 WP7b), real karidns and loader, SQLite3, 20000 zones: a first fill from an empty store (a manifest pass, the bodies fetched in the background, BATCH_RESULT before the bodies), a restart with the loader running (the cursor and the identity are in the store: no pass, no body fetched), changes after the cursor (a delete, a change, a new zone: no pass), a database that lacks 30 percent of the zones (the mass-delete guard holds the sweep back: nothing deleted, ERROR line, karictl store / dbstatus say so) and karictl reload -force as its release (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_pg_reconcile_test.sh" "The same on PostgreSQL (0.7 WP7b): a first fill of 20000 zones, a restart without a pass, changes, the guard (the change log is cut: the loader makes a pass) and its release by reload -force (root; needs a reachable PostgreSQL: KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_park_store_test.sh" "run_db_park_test.sh with the zone store on (0.7 WP7b, DB_STORE=on): the checks that hold in both modes are the same; a stopped loader no longer gives SERVFAIL for a zone that is stored (it is attached from the store and answered), which the test says for both modes (root; SKIP without karidns-evict / sqlite3 / perl)" "group:alias"   # run_db_park_test.sh adds and removes the loopback alias 127.0.0.2: one alias test at a time (it took the address from run_db_inview_store_test.sh)
register_test "core" "sh" "tests/run_db_bgfetch_store_test.sh" "run_db_bgfetch_test.sh with the zone store on (0.7 WP7b): a CNAME or glue that leads into a stored zone that is not in memory is attached in the background (the store's attach counter, no fetch), once however often the query comes (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_xfer_store_test.sh" "run_db_xfer_test.sh with the zone store on (0.7 WP7b): AXFR / IXFR of stored zones that are not in memory: the transfer waits for the attach of the zone, never reads the loader, and the IXFR rules (one SOA from the current serial, the whole zone from an old one) are the same (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_notify_store_test.sh" "run_db_notify_test.sh with the zone store on (0.7 WP7b): the NOTIFY of a stored zone that changed while it was not in memory goes to its NS hosts, whose addresses are in another stored zone that is attached on the spot (a NOTIFY that waited for the next time was lost), and to nobody else (root; SKIP without sqlite3 / perl; loopback aliases)" "group:alias"
register_test "core" "sh" "tests/run_db_notify_query_test.sh" "A query does not take the NOTIFY of a changed zone away (0.8): a stored zone out of memory changes and a query brings it in before its record is written or after it (karidns-evict holds the commit there); a real secondary gets one NOTIFY and the new serial, also for a catalog zone made from the database; a zone whose NOTIFY waits for notify-delay leaves memory and is notified in time; store map, copy, none (root; SKIP without sqlite3; loopback alias)" "group:alias"
register_test "core" "sh" "tests/run_db_notify_query_pg_test.sh" "run_db_notify_query_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:alias+pg"
register_test "core" "sh" "tests/run_db_notify_tls_test.sh" "NOTIFY over TLS for zones of a database (0.8): the tls is in a profile; a target that is refused or speaks no TLS gets nothing in clear text; a profile that gets a tls while a NOTIFY waits for its answer: the tries that are left go over TLS; store map and none, a real secondary (root; SKIP without sqlite3, openssl)"
register_test "core" "sh" "tests/run_db_notify_tls_pg_test.sh" "run_db_notify_tls_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_notify_reload_test.sh" "Reloads in the middle of a mass change do not stop the NOTIFYs (0.8): 40000 zones of a database change, memory-limit 3m, a slow tcp-only target and a healthy one, a reload every second for 15 s; both go on hearing of zones (root; SKIP without sqlite3, perl, ::1)"
register_test "core" "sh" "tests/run_db_notify_reload_pg_test.sh" "run_db_notify_reload_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_notify_memory_test.sh" "NOTIFYs that wait for notify-delay do not keep their zones in memory (0.8): 130 zones change three times with memory-limit 3m, the memory stays near the limit, the queries are answered and every zone is notified after its last change; 'database none;' while they wait; store none and map (root; SKIP without sqlite3, perl)"
register_test "core" "sh" "tests/run_db_notify_memory_pg_test.sh" "run_db_notify_memory_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_changes_load_test.sh" "Zones that change while queries for more zones than memory-limit holds never stop (0.8): every zone is served in its last version and notified within seconds, the memory stays near the limit, the queries are answered; store none, map, copy (root; SKIP without sqlite3, perl)"
register_test "core" "sh" "tests/run_db_changes_load_pg_test.sh" "run_db_changes_load_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_fetch_order_test.sh" "store none: a zone that changes while it is read for a query is served in its last version within seconds, without another change or a reload (0.8): the server dropped the version of the query, a load sent an older one after it, records changed without a new serial (SKIP without the test builds karidns-evict and karidns-dbloader-evict, sqlite3)"
register_test "core" "sh" "tests/run_db_fetch_order_pg_test.sh" "run_db_fetch_order_test.sh with PostgreSQL (SKIP without a reachable PostgreSQL)" "group:pg"
register_test "core" "sh" "tests/run_store_start_test.sh" "The start with a slow disk (0.8): every fsync() takes 3 s, then 7 s, and the zones of the store and the stored copy of a secondary are answered within a second, before the checkpoint of the start is over; changes come after it; SIGTERM and kill -9 meanwhile, an EIO, a full disk (tmpfs, root) and the room that comes back"
register_test "core" "sh" "tests/run_db_slow_disk_test.sh" "A disk whose fsync() takes 8 s, with the zone store (0.8): a changed and a new zone are served and the NOTIFY goes out while the records of the batch are made durable; the loader and the server are killed there (SKIP without cc, sqlite3)"
register_test "core" "sh" "tests/run_db_slow_fill_test.sh" "Queries during the first fill from a slow database with loader-threads 1 (0.8): a read takes 50 to 350 ms, the queries are answered and the fill goes on (root; SKIP without karidns-dbloader-evict, sqlite3, perl)"
register_test "core" "sh" "tests/run_db_slow_fill_pg_test.sh" "run_db_slow_fill_test.sh with PostgreSQL (root, an unprivileged PostgreSQL user and a reachable PostgreSQL; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_cache_store_test.sh" "run_db_cache_test.sh with the zone store on (0.7 WP7b): memory-limit with 800 zones under 3 MB: the zones are stored and none is in memory at the start, they are attached from the store and taken out again, the zones in memory stay near the limit and the retired ones are all freed after the load (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_apex_store_test.sh" "run_db_apex_test.sh with the zone store on (0.7 WP7b): there is no summary: the SOA question for a stored zone that is not in memory attaches the zone from the store (no fetch) and the answer is the answer of the zone in memory, byte for byte, with the glue of the apex (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_fetchconc_store_test.sh" "run_db_fetchconc_test.sh with the zone store on (0.7 WP7b): fetch-concurrency bounds the background fetch of the bodies and the fetches of the queries (root; SKIP without sqlite3 / perl)" "serial"   # floods 127.0.0.1: udp_burst sends 400 queries back to back over one socket, more than the loopback netisr IP queue holds (net.inet.ip.intr_queue_maxlen 256), and the plain and store variants ran side by side (CI flake row 101: 1 of 400 queries of the other lost, never read)
register_test "core" "sh" "tests/run_db_inview_store_test.sh" "run_db_inview_test.sh with the zone store on (0.7 WP7b): zone x { in-view v1 } of a stored database zone of v1 (root; SKIP without sqlite3 / perl; loopback aliases)" "group:alias"
register_test "core" "sh" "tests/run_db_park_test.sh" "Queries for a database zone that is not in memory (D1a milestone 2), real karidns with the test-only karictl evict + real loader: UDP and TCP queries are parked, fetched and answered; pipelined TCP; EOF while parked; idle timeout; NOTIFY and UPDATE (UDP and TCP) for an evicted zone are REFUSED at once (FORMERR for class ANY / NONE) and fetch nothing, a UDP AXFR is REFUSED or FORMERR without a fetch; a karictl reconfig that adds a zone keeps the evicted zone; loader stopped = SERVFAIL + EDE 14 after park-timeout and the reload timeout; loader kill -9 = fetches work on the new streams (root; SKIP without the test hook / perl / sqlite3)" "group:alias"   # adds the loopback alias 127.0.0.2 (127.0.0.3) when it is not there and removes it at the end: next to another alias test it would take the address away from it
register_test "core" "sh" "tests/run_db_dironly_test.sh" "The start reads the directory only (D1a milestone 4, design 3.3 / 6.3), real karidns and loader: with memory-limit every zone is in the directory at the start and no zone data is in memory (the pinned zone is read by itself), a query loads a zone, a loader restart moves no zone body, a zone changed while it is out of memory reaches the directory as a summary; without memory-limit every zone is loaded at the start as before (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_apex_test.sh" "The SOA question for a zone that is out of memory is answered from its summary (D1a step 6, design 12-12), real karidns and loader: the answer (UDP, EDNS, TCP) is the same bytes as the zone in memory gives and the zone stays out of memory, DO=1 / a sibling NS target / another type read the zone, the addresses of the NS targets inside the zone are in the summary (UDP, EDNS, TCP, additional-from-auth), minimal-responses, notify no keeps no apex unless allow-transfer, the apex follows the database (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_converge_test.sh" "What the loader believes is in the Backend's memory converges (D1a review of 4B / step 6), real karidns and loader: a control client that reads a byte at a time is dropped at the reply deadline, a zone that the cache manager took out is changed in the database and ends as a summary with its apex (NOT_RESIDENT), the apex built from the image that leaves memory, a reload that turns the apex on gives it to zones out of memory (summary fetch), a summary answer larger than 512 bytes on UDP + EDNS is the answer of the zone in memory (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_cache_test.sh" "memory-limit of database { } (D1a step 5): 800 zones (about 12 MB) under a limit of 3 MB, real karidns and loader; four clients with a Zipf load while a sampler reads karictl dbstatus: the limit holds (peak within the documented slack), every answer is right, the miss rate is far below that of a cache that keeps nothing, zones come cold at the start and are taken out under load, a pinned zone stays, a sweep over every zone, karictl reconfig and a loader kill with zones out of memory (root; SKIP without sqlite3 / perl)" "serial"   # the peak of resident + retired (a target, not a cap: docs/karidns.md) depends on how fast the host frees the retired zones; the sweep waits for its zones (a condition, not 10 retries) now
register_test "core" "sh" "tests/run_db_xfer_test.sh" "AXFR / IXFR of database zones that are not in memory (D1a step 7, design 7, 12-6), real karidns and loader: a refused transfer costs no fetch, an AXFR waits for the zone and marks it evict-next (taken out when the transfer is over), the same record set as from memory, an IXFR from an old serial gets the whole zone, an IXFR from the current serial is the one SOA from the summary with no fetch, a change in the database, a zone the loader cannot read is SERVFAIL after transfer-fetch-timeout; transfers, queries and evictions at the same time under memory-limit 1m (root; SKIP without sqlite3 / perl)" "serial"   # transfers + queries + evictions under memory-limit 1m: the resident peak bound has 1 MB of margin and the retired bytes are waited for (30 s); kept alone as the load is heavy (7 parallel rounds on the build host passed)
register_test "core" "sh" "tests/run_db_notify_test.sh" "NOTIFY for database zones that are not in memory (D1a step 7b, design 7), real karidns and loader, one NOTIFY sink per loopback address: no NOTIFY at the start, after a loader restart or a reload that changes nothing; a zone out of memory that changes is notified at the NS hosts the loader found by name in the database (another zone, also out of memory) and at the glue of its apex, a zone in memory as before; notify explicit sends to the also-notify list only, notify no to nobody; karictl notify of a zone out of memory (from its apex; a zone with no apex is read first); with karidns-evict, an NS host in a sibling out of memory that is not in its apex glue: the sibling is read and the NOTIFY waits for it, also for a zone whose apex was made from its image (root; SKIP without sqlite3 / perl / loopback aliases)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_bgfetch_test.sh" "A CNAME or the glue of a name server that leads into a database zone that is not in memory (D1a step 8, design 5), real karidns and loader: the answer is the CNAME alone / without the glue and is not stored in the response cache, the zone is fetched in the background (one request for a zone in a few seconds), the next query gets the whole chain and the glue, a pattern of chaining queries stays within fetch-rate (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_warm_test.sh" "The hot list, the warm-up and warm-before-serve (D1a step 7, design 8.4 / 3.3), real karidns and loader, SQLite3: with memory-limit and loader-state-file the Backend sends the zones most asked for to the loader, which writes them (atomically, header and END line with a checksum) in the order of the frequencies; after a restart the zones are in memory before the first query (no miss), with a small memory-limit the warm-up stops at the high water mark and the hottest zones are the ones in memory without any eviction; a corrupt, truncated, empty or wrongly counted state file is ignored (log, dbstatus) and replaced by the next list; a state file that is a symbolic link is unreadable and is not replaced (failed acknowledgement, the link stays); kill -9 of the loader warms again what the Backend lost (karidns-evict); warm-before-serve holds the queries until the list is read (fetch-rate 1) or the time is up while karictl dbstatus keeps working; the new dbstatus lines; karicheck db / conf check the state file (root; SKIP without sqlite3 / perl; the loader-restart part SKIPs without karidns-evict); 0.7 work stealing: the backlog of one client flow held by warm-before-serve is run by several workers (stolen = lent > 0, every query once, answers from the right address and port)"
register_test "core" "sh" "tests/run_db_fetchconc_test.sh" "The fetches in flight (database { fetch-concurrency }, default loader-threads x 16) and the loader's pool of fetch workers (D1a), real karidns and loader, SQLite3: dbstatus shows the limit, no fetch-rate shows rate=unlimited (0.7 P-A), fetch-concurrency 2: a burst of queries for zones out of memory is all answered, the requests over the limit wait (fetchq: queued / waited, 0.7 P-B), the default with loader-threads 4 sheds nothing and every answer is right, fetch-rate 20 makes the requests over it wait, not fail (root; SKIP without sqlite3 / perl)" "serial"   # floods 127.0.0.1: udp_burst sends 400 queries back to back over one socket, more than the loopback netisr IP queue holds (net.inet.ip.intr_queue_maxlen 256), and the plain and store variants ran side by side (CI flake row 101: 1 of 400 queries of the other lost, never read)
register_test "core" "sh" "tests/run_db_overlimit_test.sh" "Room on demand above the hard limit of memory-limit (0.7 B2 W8, P-B; there is no over-limit option: it was removed before its release), real karidns and loader, SQLite3, memory-limit 1m with 24 zones of about 100 KB and rounds of 4 parallel queries: every query is answered (a first try dropped by the 800 ms park budget is asked again, and counted), nothing is shed, zones are taken out on demand (room_evictions), nothing waits or is held afterwards; the same under fetch-concurrency 2 and fetch-rate 100; eight karictl reconfig (fetch-concurrency, fetch-rate) while the rounds run lose and leak nothing (places, queue, claim marks); karicheck rejects over-limit (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_cold_burst_test.sh" "The cold path of the store (0.7, the cold-path fixes): a database of 100000 zones is stored, the server restarts with nothing in memory and tests/db/udp_cold_burst.pl sends one query for every zone in a random order, as fast as it can, with and without memory-limit: every query is NOERROR (0 SERVFAIL, 0 lost), the loader reads no zone (fetch issued stays 0), karictl answers during the burst" "serial"   # floods 127.0.0.1 (UDP as fast as it can, or 30000 queries a second): fills the loopback netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and the queries of the tests beside it are lost there (CI flakes row 51)
register_test "core" "sh" "tests/run_db_firstfill_latency_test.sh" "The first fill and the queries (0.7 first-fill latency): a first fill of 200000 zones from a slow database (the test loader waits 5 ms a read) under three dnsqps loads in slices with a time-out of 1 s, for loader-threads 1 and 4: no query lost, no SERVFAIL, store.park.drop.* and store.lookup.drop.* 0; the same loads while every mincore(2) of the server is held 1.5 s every 4 s (flake 103: the workers read the residency table) lose nothing; before each gated fill the host is given 1300 MB above the free target or the fill fails (host memory below, flake 103b); the fill alone reads at least 64 zones a read; a database that cannot be read: ordinary queries are not answered and are counted (store.park.drop.failed), an AXFR gets SERVFAIL + EDE 14, one WARNING a window and a NOTICE when it is read again (root; SKIP without sqlite3, perl, dnsqps, make evict karidns-dbloader-evict)" "serial"   # dnsqps sends 650 queries a second to 127.0.0.1 for minutes: kept apart from the tests that count their own queries on the loopback (CI flakes rows 51, 75)
register_test "core" "sh" "tests/run_not_ready_answer_test.sh" "options { not-ready-answer drop | servfail; } (0.7 W6) for a secondary before its first transfer (its primary does not answer): drop (the default) leaves an ordinary query unanswered and counts it (karidns_not_ready_dropped_total), the primary zone beside it is answered, an AXFR gets SERVFAIL + EDE 14 whatever the option; after karictl reload servfail answers SERVFAIL + EDE 14 with AA=0 (not counted as dropped); drop again after another reload"
register_test "core" "sh" "tests/run_db_k6_starting_test.sh" "The state of the database's initial load (0.8 K6), SQLite3: starting while the database is not there (karictl status / dbstatus / stats, one begin line, the 60 s warning with KARIDNS_TEST_START_WARN_S), a name no zone covers is not answered under store none and REFUSED again after the start, karictl reload and a killed loader neither end nor restart it, not-ready-answer servfail, the zone store: an empty store with the database away stays starting, a store that holds every view is ready at once (D2), an empty store gives one begin and one end line, three views of which one database cannot be read: the others answer, a database none view, UPDATE and class ANY are not dropped (D1)" "serial"
register_test "core" "sh" "tests/run_db_k6_starting_pg_test.sh" "The state of the database's initial load (0.8 K6), PostgreSQL: starting while the conninfo names a database that is not there, the engine's gate, a reload does not end it, ready when the database comes, an empty store gives one begin and one end line"
register_test "core" "sh" "tests/run_db_attach_shed_test.sh" "The attach of stored zones above what the store threads make (0.7, attach shed): 40000 zones of 60 records are stored, the server restarts with memory-limit 24m, COPY mode and one store thread, and dnsqps sends 30000 random names a second for 8 s: the store thread takes the newest requests first and drops the requests nobody waits for (store.attach.newest_first, store.attach.shed), the client gets answers in time for at least 40 % of the attaches, no SERVFAIL, no zone read from the database, the attach queue empties after the flood" "serial"   # floods 127.0.0.1 (UDP as fast as it can, or 30000 queries a second): fills the loopback netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and the queries of the tests beside it are lost there (CI flakes row 51)
register_test "core" "sh" "tests/run_db_cold_page_test.sh" "A query worker never waits for a page of the zone store's tables (0.7, cold pages): karidns-evict takes half of the pages a lookup looks at for not resident and makes each walk of a store thread take 2 ms (2 store threads: about 1000 walks a second); with distinct names and a 1 s client time-out every query below the ceiling (0.5x, 0.9x) is answered in time with nothing dropped, the 0.5x after a 3x burst is answered, a 10x overload drops new cold queries at admission and its names are answered at 0.5x afterwards, TCP and names with no zone (REFUSED) take the same hand-off, no zone is read from the database, no SERVFAIL; the shipped defaults with the real mincore(2) drop nothing (root; SKIP without the test build, sqlite3, dnsqps, dag)" "serial"   # floods 127.0.0.1 at 10000 queries a second for 2 s (the loopback netisr IP queue: see run_db_attach_shed_test.sh)
register_test "core" "sh" "tests/run_db_lookup_test.sh" "The lookup of a name on the first start of a store (0.7), real karidns and loader (behind a proxy that holds the first manifest pass; run twice: the loader as it is, and the loader of an earlier version without the body bit), SQLite3, 20000 zones: while the pass has not listed the zones a query for a zone near the end of the manifest order is NOERROR (UDP and TCP) and a name that no zone has is REFUSED; a flood of such names is all REFUSED, with a bounded number of lookups in flight, and the fill is not starved; after the pass an unknown name is refused with no lookup (SKIP without sqlite3 / perl / a C compiler)"
register_test "core" "sh" "tests/run_db_firststart_store_test.sh" "The first start of a store (0.7 M2): the manifest pass applied by the reconcile thread in groups of 32 (real karidns and loader, SQLite3, 30000 zones): a cold burst during the pass is all NOERROR with no drop, store.recon.* and store.ingest.stream_max_us, the longest holds of the store's writer mutex and of the record writers' mutex (store.lock.*, 0.7 fix A); kill -9 of the server and of the loader in the middle of a paced pass (a proxy with -DPACE_US): the pass is made again, every zone is there, no repair (the unlogged first fill of 0.7 says it was cut off and goes on) (SKIP without sqlite3 / perl / a C compiler)" "serial"   # tests/db/udp_cold_burst.pl floods 127.0.0.1: fills the loopback netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and the queries of the tests beside it are lost there (CI flakes rows 51, 75)
register_test "core" "sh" "tests/run_db_zfs_copy_test.sh" "The zone store on a ZFS dataset (0.7 M4, COPY mode): a dataset of its own on the first pool (recordsize 16K, lz4), 50000 zones, the restart attaches hot.list with the threads of the list (store.hot.threads, store.hot.attached_per_s) while a burst of first queries comes: every query NOERROR (0 SERVFAIL, 0 lost, nothing refused by the server), the workers attach nothing, the loader reads nothing, the list ends; store-hot-list no (SKIP without root, ZFS, a pool with 2 GB free, sqlite3 or perl)" "serial"   # floods 127.0.0.1 (UDP as fast as it can, or 30000 queries a second): fills the loopback netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and the queries of the tests beside it are lost there (CI flakes row 51)
register_test "core" "sh" "tests/run_db_store_bulk_test.sh" "The unlogged first fill of an empty zone store (0.7, THE BULK FILL), real karidns-evict (the bulk checkpoints every 8 MiB doubled) and loader, SQLite3, 200000 zones: the fill writes no journal record (store.journal.bytes_written), makes bulk checkpoints in the body fill and ends by itself; kill -9 in the pass and in the body fill after a bulk checkpoint: the restart says the fill was cut off (store.bulk.recoveries=1), the cursor is dropped, the fill goes on, every zone answers NOERROR; a clean stop in the middle: no rebuild, the rest stays unlogged (root; SKIP without root, sqlite3, perl, a C compiler or make evict)" "serial"   # tests/db/udp_cold_burst.pl floods 127.0.0.1: fills the loopback netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and the queries of the tests beside it are lost there (CI flakes rows 51, 75)
register_test "core" "sh" "tests/run_db_store_fill_state_test.sh" "The server says in words that the first fill of its zone store is not on disk (0.8), real karidns and loader, SQLite3, a small tmpfs: no room for the checkpoint that ends the fill: karictl store, dbstatus, status, stats and the log say since when, what is missing and what a crash goes back to; room again: the end is written and the lines are gone; store.new at the first start only (root only, SKIP otherwise and without tmpfs)"
register_test "core" "sh" "tests/run_db_store_stop_wait_test.sh" "The Manager waits up to 120 s for a Backend in the stop of its zone store (0.7, SHUTDOWN_STORE_KILL_MS), real karidns-evict (KARIDNS_TEST_STORE_STOP_DELAY_MS) and loader, SQLite3: a stop of 15 s is not killed and leaves the store clean, a second SIGTERM kills at once (unclean), no store = no wait; another start is refused while the server stops, and a SIGTERM after a kill -9 of the manager does not cut the clean checkpoint short (root; SKIP without the test build / sqlite3)"
register_test "core" "sh" "tests/run_db_store_test.sh" "The zone store in the server (0.7 store S2), real karidns and loader, SQLite3, 2000 zones with memory-limit 1m beside a reference server: write-through, attach instead of fetch (fetch counter flat, answers equal the reference's), kill -9 and restart with the loader stopped, a damaged record, a changed zone, karicheck on the store options, a full store on a small tmpfs (root): the zones kept without an image are fetched again when room is back, without a reload"
register_test "core" "sh" "tests/run_db_memadvice_test.sh" "What the database needs in memory, said by the server (0.7 P-F): INFO with the estimate, NOTICE / WARNING for a memory-limit below it, the dbstatus memory: line, the run-time overload warning, karicheck db (also with options { zone-store }: the directory and its ZFS line)"
register_test "core" "sh" "tests/run_db_memdefault_test.sh" "The default memory-limit (0.7 small-VPS defaults): with the zone store and no memory-limit the server derives one from the RAM (KARIDNS_TEST_PHYSMEM 300 MB: 64M), says it at the start, in dbstatus and in the sizing lines, and keeps 12,000 zones of 63 records (85 MB) under it; memory-limit unlimited is no limit and unset brings the default back; store none keeps no limit and, without the zone store and without memory-limit, logs the CRIT line of audit L12 only when the zones do not fit in the RAM (100 MB: the line, the server goes on); memory-limit <N>% (raised to 64M below it, WARNING) and auto, by reconfig, in dbstatus and karictl store -k, and in force without the store; karicheck db says the default of its host (root, SQLite3; SKIP otherwise)"
register_test "core" "sh" "tests/run_store_default_parent_test.sh" "Audit L12: a start as root makes /var/db/karidns (root 0755, as the package does) when it is missing, so the default zone store is on (the store directory the run user's, 0700, locked; a NOTICE says it was made), and a second start says nothing (root; SKIP when /var/db/karidns exists: an installed server's directory is not touched)"
register_test "core" "sh" "tests/run_db_hotparts_test.sh" "A hot list of several parts, end to end (D1a step 7, design 8.4), real karidns and loader, SQLite3: 8000 zones with 140-byte names (more than the 1 MiB of one message) are asked for once each; the loader puts the parts of the HOT_LIST together (the state file holds all 8000, nothing dropped) and after a restart the Backend receives and reads all 8000 zones of the WARM_LIST (SKIP without root, sqlite3 or perl)"
register_test "core" "sh" "tests/run_db_inview_test.sh" "zone x { in-view v1 } of a zone of the database of v1 (D1a step 9, design 9, in-view phase 2), real karidns and loader, three views: a query, an AXFR and a NOTIFY through the sharing view for a zone in memory and one out of memory (one fetch, in the owner's name), the sibling glue from the view of the query, the ACL by in-view-settings, only the names written are shared (a zone added to or removed from the database changes nothing in the sharing view), karictl reconfig keeps the sharing (root, loopback aliases 127.0.0.2 and 127.0.0.3; SKIP without sqlite3 / perl)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_rcache_chain_test.sh" "A cached CNAME / DNAME chain is not served once a zone holds its target: a zone that comes from the database (store none, and with the zone store), a zone that comes with karictl reconfig while the chain is asked for, a zone shared by in-view of which one view has the target; an unchanged chain stays a hit (root; SKIP without sqlite3 / perl)"
register_test "core" "sh" "tests/run_db_profile_views_test.sh" "Two views that read two databases with a profile p of the same name and another allow-transfer (review 0.7), real karidns and loader (loader-threads 4, the first pass held by a proxy): 400 cold queries in each view at once are answered, and every zone fetched has its own view's profile text (a worker sent the PROFILE only in front of the first zone of a batch, and the other view's text could come in between) (root, loopback alias 127.0.0.2; SKIP without sqlite3 / perl / a C compiler)" "group:alias"   # loopback alias (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_hostile_loader_test.sh" "A fake loader sends bad zone data (wrong counts, owner outside the zone, garbage RRs, oversize frames, ...): the zone is rejected or the stream closed, the Backend survives and keeps serving (beta B4b; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_tags_test.sh" "GATE B8: per-client answers file = SQLite3 = file-free secondary for a zone with \$LOCATION / \$ECS-SUBNET tags and a tinydns zone (locations, activation time stamps, countdown TTLs); ECS from trusted resolvers bounded by acl-ceiling; Extended AXFR of file and database zone byte-identical; a tag edit reaches the answers with karictl reload (root; loopback aliases 127.0.0.2-5)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_soa_set_test.sh" "B8t-1/B8t-2: database zones with several SOA rows / attributes on a SOA row travel in the Extended AXFR v3 encoding: file = database = file-free secondary per client (SOA, negative answers, TTLs), settings cut at acl-ceiling, serial mismatch reported, other zones served (root only, SKIP otherwise)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_reload_test.sh" "Diff reload of a SQLite3 database: karictl reload (all) sends only what changed (serial, change log, nothing), reload <zone> [force] answers applied/unchanged/deleted/failed, a loader restart resends nothing, the control thread never waits for the loader (parked clients, timeout, limit 32), D-PRIO, DB zones win over catalog members (D17-1), zonestatus/notify/retransfer find DB zones (D17-2) (beta B6a; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_karictl_rollback_db_test.sh" "karictl rollback of a SQLite3 database zone (root only, SKIP otherwise): prev from a database install, rollback with serial +1, it stays through reload <zone>, a full reload and a loader restart, force and the next change end it"
register_test "core" "sh" "tests/run_karictl_rollback_db_store_test.sh" "run_karictl_rollback_db_test.sh with the zone store on (0.7, M4): karictl rollback / zonestatus / notify find a stored zone in memory (the entry is held for the command) and answer for one that is not in memory (zonestatus shows the record, rollback says why there is nothing to go back to, notify attaches the zone first) (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_ddl_test.sh" "db/karidns_ext.sqlite3.sql and db/karidns_ext.pgsql.sql: tables, schema version, change-log triggers (OLD and NEW domain ids, one row per domain per statement on PostgreSQL, pg_notify, prune) (beta B6a; SKIP without sqlite3 / PostgreSQL)" "group:pg"   # uses the PostgreSQL server: one PostgreSQL test at a time (its change log cursor is the oldest open transaction of the whole server, so a transaction left open by another test holds a loader back)
register_test "core" "sh" "tests/run_db_auth_schema_test.sh" "The auth schema of 0.6.0 item B (schema version 3): karidns_auth on PostgreSQL and the auth file on SQLite3 -- the group closure kept by triggers (diamond, deleted middle group), cycles, nesting over 8 levels and users as groups refused, credentials for users only with an argon2id / scrypt hash, no DNSSEC-managed type in an rr_policy, the scope / canonical-name / label-boundary CHECKs of grants; the trigger on domains (a deleted zone takes its grants, a rename renames them, another schema's zone is not touched); the audit log (enable_audit, I / U / D with before / after, zone, principal and change set, cryptokeys.content and credential secrets redacted, the cascade of a zone delete, summary mode and its override for karidns_api / karidns_signer, append only for a non-owner role, a writer without rights on karidns_auth); the SQLite3 audit triggers and the actor row; karidns-zone --audit rows|summary on both (SKIP without a PostgreSQL server / the sqlite3 tool / karidns-zone)" "group:pg"
register_test "core" "sh" "tests/run_db_auth_rls_test.sh" "Roles and row level security of 0.6.0 item B (PostgreSQL): the karidns_api / karidns_signer role scripts, a matrix of allowed and denied reads and writes of the API role under SET LOCAL karidns.principal (no / empty / non-numeric / disabled principal, groups, label boundary, wildcard, delegation, DNAME, apex, TTL range, DNSSEC types, SOA only through bump_serial and its serial wrap, one grant per row, cryptokeys.content and credentials unreadable, the audit log append only, redacted and visible by scope), the escalation trigger on grants (every field of the subset rule, subdomain masters, other zones, members of the API role), the signer's writes, and the loader / karidns-zone roles (karidns_rls_trusted) with RLS on in both script orders, with one real karidns-dbloader --dump and one karidns-zone import (SKIP without a PostgreSQL server or a superuser)" "group:pg"
register_test "core" "sh" "tests/run_security_review_test.sh" "Independent security review fixes (2026-10): root by another name (root, toor, wheel) refused as user / group / loader-user / loader-group / program-user by karicheck conf and karidns (P4); karicheck conf run by root never runs a loader that failed the owner / mode checks or without loader-user, runs --drivers as loader-user with an empty environment and no inherited descriptor above 2 (P1, S-5); an existing log directory keeps its owner, a created one is handed over (P2); a hard-linked or third-user log file is refused and the linked file is untouched (P3); a program zone plugin starts with an empty environment (S-1); a 60-string TXT is served, transferred by AXFR and loaded from SQLite3 as it is (I5); max-zone-records of a secondary refuses a larger transfer (I2) (root for most sections, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_reload_during_batch_test.sh" "A reconfig that swaps two database views during the startup batch: the batch keeps the view numbering of its own CONFIG (BATCH_BEGIN tag 5), every zone stays in its own view (review db_ingest [1]; root only, SKIP otherwise)" "group:alias"   # loopback aliases
register_test "core" "sh" "tests/run_db_view_order_test.sh" "A reconfig that gives the views other numbers, or a view another database, while the loader works (SQLite3): int and ext change places during a load, a one-zone reload, a read, the first fill of the store (lookups by name, the mapping of karidns_domain_views, the bodies of the fill); a view leaves, two reconfigs follow each other, the loader is killed: each view is answered from its own database and the loader is not started again (no root; SKIP without sqlite3 or ::1)"
register_test "core" "sh" "tests/run_db_pg_view_order_test.sh" "run_db_view_order_test.sh on PostgreSQL, a schema for each view (needs a reachable PostgreSQL: KARIDNS_TEST_PG; SKIP otherwise)" "group:pg"
register_test "core" "sh" "tests/run_db_views_test.sh" "Per-view database sources: karidns_domain_views (no row = every view of the global source, rows = the named views only, unknown view names logged once), a view with its own database-file, database none, a mapping edit moves a zone, karictl reload <zone> without a view asks every view and answers in one line, no mapping table = D6, --dump --map-view is identical with loader-threads 1 and 4 (beta B6b; root only, SKIP otherwise)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_zoneadd_perf_test.sh" "T-ZONEADD: 100,000 zones in SQLite3, one zone added and karictl reload <zone>: served less than 1 s after the command (times printed), an edit and a delete as fast; 50 one-zone edits in a row each served in less than 500 ms (the tick that walked every zone, the 131 ms grace-period sleeps) (beta B6b; root only, SKIP otherwise)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "core" "sh" "tests/run_db_settings_test.sh" "Settings of database zones: metadata ACLs (AXFR address-or-key, UPDATE address-and-key), acl-ceiling (address, key, none configured), transfer-acl-match / update-acl-match in karidns.conf and for database zones, an undefined TSIG key rejects the zone / closes the ACL after a reconfig, profiles (override per statement, unknown, hostile text), metadata-only and profile edits re-sent, dbstatus settings lines, karicheck conf (beta B7a; root only, SKIP otherwise)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_transfer_rules_test.sh" "Who may transfer a zone of the database changes together with its data (0.8; SQLite3, and PostgreSQL when there is a server): an IXFR has no record that was deleted in the same transaction"
register_test "core" "sh" "tests/run_db_secondary_test.sh" "SLAVE / CONSUMER zones from a database: initial AXFR (TSIG key from AXFR-MASTER-TSIG), NOTIFY then IXFR, retransfer, rejected zones (undefined key, no master, host name, PRODUCER), master change, SLAVE <-> NATIVE, loader restart without a re-transfer, deleted row, catalog consumer members (appear, disappear, yield to a DB zone of the same name) and in-memory data (beta B7b; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_catalog_producer_test.sh" "Catalog zone PRODUCER from the database (0.8 A10, RFC 9432), real karidns + karidns-dbloader + SQLite3: the catalog AXFR (SOA / NS of the rows, version, one PTR per MASTER or PRODUCER member, node names checked against a Perl SHA-1 oracle = PowerDNS 5.1.4, coo / group of domains.options, pdns-member-catalog), NATIVE / bad-unique / no-SOA members left out, a member added / removed / moved / changed with auto reload (serial above the old one, NOTIFY, IXFR of exactly one PTR), nothing changed = same serial and no NOTIFY, the clock and the database serial ahead of it, a restart, a catalog of 1000 members put off in an auto batch only (karictl reload and auto-reload no make it at once, a change put off when the loader was killed is made after it started again), Q1 (a catalog with upper-case letters is not found), Q3 (a signed PRODUCER zone is refused), --check findings (root only, SKIP otherwise)" "group:alias"
register_test "core" "sh" "tests/run_db_catalog_producer_store_test.sh" "run_db_catalog_producer_test.sh with the zone store (the store protocol: stamps with the member list, CHANGES, FETCH_REQ tag 10, the first drain after a restart reads the producers; root only, SKIP otherwise)" "group:alias"
register_test "core" "sh" "tests/run_db_catalog_producer_bulk_test.sh" "A bulk import of members into a catalog zone made from the database (0.8 A10, H3), real karidns + karidns-dbloader + SQLite3: BULK_N members (default 20000) come at once, the catalog lists them all and the loader reads the member list at most 3 times for the whole import (the stamp, the body, a change put off), not once for each page of the change log (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_catalog_producer_bulk_store_test.sh" "run_db_catalog_producer_bulk_test.sh with the zone store (the store protocol: the drain of the change log reads the members once, at its last page; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_catalog_producer_pg_test.sh" "run_db_catalog_producer_test.sh on PostgreSQL (the cursor scans of pg_scan(), LISTEN and the change log with xid; root, an unprivileged PostgreSQL user and a reachable PostgreSQL, SKIP otherwise)" "group:alias+pg"
register_test "core" "sh" "tests/run_db_catalog_producer_pg_store_test.sh" "run_db_catalog_producer_pg_test.sh with the zone store" "group:alias+pg"
register_test "core" "sh" "tests/run_db_catalog_producer_bind_test.sh" "Interop: a BIND 9 secondary (catalog-zones) takes the catalog zone that karidns makes from the database: the members are made and transferred, a member added in the database is served by BIND after the NOTIFY and the transfers, a member that leaves is removed (root, named and a user to run it as, SKIP otherwise)" "group:alias"
register_test "core" "sh" "tests/run_db_catalog_producer_pdns_test.sh" "Migration check: the same SQLite3 database served by pdns_server 5.1 and by karidns: the AXFR of the PRODUCER zone is the same record set (node names, coo, group, version, NS; root and pdns_server, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_catalog_own_zone_test.sh" "A zone of the database wins over a catalog member of its name: the zone first, the member first (no answer of neither during the change), a database SLAVE, two views, reconfig, restart; the zone is deleted: the member is served without a command; with the zone store and without (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_db_autoreload_test.sh" "SQLite3 auto reload (auto-reload yes): PRAGMA data_version polling, coalescing into one auto batch, edits with and without a serial bump, new/deleted zones, mapping changes, a database without karidns_changes (also with karidns_zone_state and the zone store: serials compared), a pruned change log, a replaced and a deleted database file, reconfig on/off, dbstatus; T-AUTORELOAD measured (beta B9; root only, SKIP otherwise)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_signer_wait_test.sh" "The loader waits for the signer (0.6.0 item C, database { signer-wait }; SQLite3, root only, SKIP otherwise): a zone with the metadata X-KARIDNS-SIGNER=1 is not reloaded because of the change log or a moved serial while an ordinary zone follows at once; karictl dbstatus names the zones that wait (count, first six names, and N more); karictl reload <zone> and karictl reload read the zone as it is; a zone new to the Backend, a deleted zone and a restart; signer-wait no and the reconfig between the two; a waiting zone that loses X-KARIDNS-SIGNER; two views with a waiting set each" "group:alias"   # adds the loopback alias 127.0.0.2 (127.0.0.3) when it is not there and removes it at the end: next to another alias test it would take the address away from it
register_test "core" "sh" "tests/run_db_signer_wait_pg_test.sh" "The loader waits for the signer on PostgreSQL (0.6.1, P5 c; root only, SKIP otherwise): the S1 and S2 checks of run_db_signer_wait_test.sh with LISTEN karidns_changes (an ordinary zone follows, the signer zone waits and dbstatus names it, karictl reload clears it, new and deleted zones, a restart, signer-wait no, a zone that loses X-KARIDNS-SIGNER), and the cover marks of a one-zone reload (the xmin of the snapshot): a reload inside the coalesce window keeps the rows the batch reads later from listing the zone, a change after it lists it, an open older transaction: the rows the reload read above the xmin stay covered (changes_cover), a later change is listed" "group:pg"   # an open transaction holds back the change-log position of another test of the same PostgreSQL server: one at a time (no longer alone on the host)
register_test "core" "sh" "tests/run_db_signer_wait_store_test.sh" "run_db_signer_wait_test.sh with the zone store on (0.7, DB_STORE=on): the store protocol sends a changed zone of the signer with KDB_EF_HOLD and the store keeps the version it has (STORE_F_SIGNER_HELD); a zone new to the Backend is read as it is, a restart or a new loader reads a held version as it is when the signer's state does not say it waits (run_db_signer_restart_test.sh) (root; SKIP as run_db_signer_wait_test.sh)" "group:alias"   # (the loopback aliases of S3, as run_db_signer_wait_test.sh)
register_test "core" "sh" "tests/run_db_signer_wait_pg_store_test.sh" "run_db_signer_wait_pg_test.sh with the zone store on (0.7, DB_STORE=on): the metadata X-KARIDNS-SIGNER is read in a snapshot of its own on the store path (PostgreSQL scans are cursors), the held zones are listed by dbstatus, a one-zone reload carries the version stamp (root; SKIP as run_db_signer_wait_pg_test.sh)" "group:pg"   # (an open transaction, as run_db_signer_wait_pg_test.sh)
register_test "core" "sh" "tests/run_db_signer_restart_test.sh" "signer-wait across restarts and under memory-limit (0.7, P3 paths (c) and (d); SQLite3, without the zone store and with it; root only, SKIP otherwise): a restart of the server keeps the signed image serving (store) or serves the zone as it is and says so (no store); a restart of the loader alone keeps the signed version; the loader reads the waiting zones from karidns_signer_state; a zone that lost the signer's metadata while the server was down is read as it is; a manifest pass after a change-log gap (at a start, and while the server runs) keeps the signed image of a waiting zone, also one edited while the pass runs, by a writer's transaction of any age, and one held by the metadata rule (store); a fetched body of an edit the signer has not signed does not replace the signed version; more than 64 zones in karidns_reload_requests keep the holds (PostgreSQL); the parts with test pauses need make karidns-dbloader-evict; the WARNING of a signer that keeps a zone waiting (KARIDNS_SIGNER_STUCK_MS); store none + memory-limit keeps a held zone in memory through a sweep of 200 zones (dbstatus, the WARNING), every zone still answered"
register_test "core" "sh" "tests/run_db_signer_restart_pg_test.sh" "run_db_signer_restart_test.sh with PostgreSQL (0.7, P3 (c) and (d); root only, SKIP otherwise): the signer's state read in a cursor, the restarts and memory-limit as with SQLite3, R12 the writer whose transaction began before the signature (signed_generation)" "group:pg"   # (PostgreSQL tests one at a time)
register_test "core" "sh" "tests/run_db_signer_hold_test.sh" "A reload of one zone holds a version that waits for karidns-signer (0.8; SQLite3, without the zone store and with it; root only, SKIP otherwise): karictl says so, force reads it, the loader looks at the held zones again each poll-interval, 70 zones at once, auto-reload no as before" "par"
register_test "core" "sh" "tests/run_db_signer_hold_pg_test.sh" "run_db_signer_hold_test.sh with PostgreSQL (0.8; root only, SKIP otherwise): the rows of karidns_reload_requests that the signer writes; karidns_server_status is ok only when the server has the version, with slow, outdated and refused bodies and across restarts" "group:pg"   # (PostgreSQL tests one at a time)
register_test "core" "sh" "tests/run_signer_unit_test.sh" "karidns-signer unit tests (signer/test, node --test): configuration, the key records of descriptor 3 and karidns-signzone key dnskey against real dnssec-keygen and PowerDNS keys (and the ML-DSA-44 key of the draft), argv, scheduling arithmetic, the work directory, the SQLite3 and PostgreSQL sides, the pipeline with fake tools, the daemon loop (SKIP without node 22.13)"
register_test "core" "sh" "tests/run_signer_test.sh" "karidns-signer on SQLite3 with karidns-signzone (0.6.0 item C; 0.8: no BIND tool runs, BIND's dnssec-verify is an oracle where installed): first signing by key request for seven algorithms (18 with OpenSSL 3.5), own writes are no change, a change during signing (exit status 3), re-signing before expiry, NSEC3 opt-out, KSK + ZSK, key requests of kind add, a PowerDNS-made key, a broken key, SIGHUP / SIGTERM / kill -9, ZONEMD; root: served only when signed (signer-wait) and the restricted control key (SKIP without node 22.13 or sqlite3)" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_signer_store_test.sh" "karidns-signer on SQLite3 with a server that has a zone store: what is signed is served with no other reload than the signer's, a change between the signature and the reload, a refused reload repeated without a new serial, a signature made anew served before the old one expires, the signer killed before and after it wrote its state (root only, SKIP otherwise)" "par"
register_test "core" "sh" "tests/run_signer_busy_pg_test.sh" "karidns-signer on PostgreSQL and a zone that somebody changes every 0.7 s (0.8): it is served meanwhile, never with the signatures of another version; with bodies that take 9 s no ZSK signs alone before the server has published it (root only, SKIP otherwise and without PostgreSQL)" "group:pg"   # (PostgreSQL tests one at a time)
register_test "core" "sh" "tests/run_signer_lock_test.sh" "karidns-signer's single-instance lock on SQLite3 (0.7, K-2): a kernel lock (F_GETLK names the holder), refused with the holder's pid, gone after kill -9, 50 rounds of 4 simultaneous starts with one winner each and no overlapping holds, a 0.6.x pid file with a live foreign pid does not block, a read-only directory (SKIP without node 22.13 or perl Fcntl)" "par"   # its own directory
register_test "core" "sh" "tests/run_signer_pg_sql_test.sh" "The SQL of karidns-signer's PostgreSQL side against a real server (0.7): the catch-up scan with an SOA word of 21 digits (disabled or not) answers, a disabled SOA is not compared; one advisory lock for schema unset and public; a failed request keeps the note of the stored keys; an add request is done in the statement of its key; signed_at from the server's clock; signed_generation and catchUp of a writer whose transaction began before the signature; the change log in pages (more, every row once, the cursor moves at the end of a drain) and a pruned log is a gap (SKIP without node 22, signer/node_modules/pg or PostgreSQL)" "group:pg"
register_test "core" "sh" "tests/run_signer_pg_test.sh" "karidns-signer on PostgreSQL as the signer role with row level security (0.6.0 item C): the scenarios of run_signer_test.sh, the role cannot write an A record or touch a key, the advisory lock keeps two instances off one zone, reload requests, LISTEN karidns_changes, the conninfo file check (SKIP without PostgreSQL, a role that may create roles, signer/node_modules/pg)" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests (0.6.2: no longer alone)
register_test "core" "sh" "tests/run_webadmin_unit_test.sh" "karidns-webadmin unit tests (webadmin/test and node/test, node --test): configuration, validators, scrypt / TOTP / AES-GCM against the RFC vectors, the permission rules against tests/auth_vectors.json, both database backends, and the HTTP server over SQLite3 (login, sessions, CSRF, TOTP, tokens, grants without escalation, zones, RRsets, audit, limits, the command line); function coverage 100% (SKIP without node 22.13); item F, M1: the files of the GUI (static.js), ?rdata=1, from / contains, tagged, /version, the credentials actions; item F, M2: webadmin/ui (dom, format, router, i18n, the API client, the session timer, the QR encoder against libqrencode, the screens S1 S2 S15 S16 on a fake DOM, the GUI against the real service, the source scan, the catalogs) under the same gate; item F, M3: the zone screens (the draft change set, the pointers of the errors, the diff in pages of 200, S3 S4 S5 S5a S6 S7 S8 S13 S14 and the update button on a fake DOM, and against the real service with a scripted karidns-zone) under the same gate; the stateless mode (0.8: seal.js, fleet.js, stateless.js, the page of it) with mock servers"
register_test "core" "sh" "tests/run_webadmin_test.sh" "karidns-webadmin on SQLite3 (0.6.0 items D and E, M2): --check, --create-admin, the real server on a real port, TOTP enrolment, users / groups / policies / grants, what each role sees, paging, the export through karidns-zone, no escalation, audit log, tokens, CSRF and Origin, lockout, idle sessions, a disabled user, rate limit; the log holds no secret (SKIP without node 22.13, sqlite3 or the binaries)" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_webadmin_pg_test.sh" "karidns-webadmin on PostgreSQL as the role karidns_api with row level security (0.6.0 items D and E, M2): the scenarios of run_webadmin_test.sh, --create-admin needs the owner, the permission vectors against the SQL functions, row level security as the second check with queries the API never sends, RLS never disagreed with the API (SKIP without PostgreSQL, a role that may create roles, webadmin/node_modules/pg)" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests (0.6.2: no longer alone)
register_test "core" "sh" "tests/run_webadmin_write_test.sh" "karidns-webadmin write side on SQLite3 with a running karidns (0.6.0 items D and E, M3): the real karidns-zone and a restricted control key (allow-commands { reload-zone; }); a change set is in the DNS answer after the reload and not before, a write outside the grant is refused, max_rr, a conflict between the check run and the commit run (the API repeats; a zone that changes every time is 409), preconditions, a signer zone the API does not reload, the import, a zone made and deleted (its grants go), metadata, key requests, the audit log, the cost of a change set of a small and of a 20,000-record zone (SKIP without root, node 22.13, sqlite3 or the binaries); item F, M1: the round trip of ?rdata=1 with the real karidns-zone, the search, the credentials actions, the files of the GUI, the cost of the reads" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_webadmin_write_pg_test.sh" "karidns-webadmin write side on PostgreSQL as the role karidns_api with row level security and a running karidns (0.6.0 items D and E, M3): the scenarios of run_webadmin_write_test.sh with the reload requests of the commit runs, the audit under the API role, the grants of a deleted zone gone by trigger, karidns_auth.sweep_expired(), RLS never disagreed with the API; item F, M4: the same history, template, administration and audit scenarios as the domain and subdomain masters under row level security (SKIP without root, PostgreSQL, a role that may create roles, an unprivileged PostgreSQL user, webadmin/node_modules/pg); item F, M1: the same additions on PostgreSQL" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests (0.6.2: no longer alone)
register_test "core" "sh" "tests/run_webadmin_versions_test.sh" "karidns-webadmin history and templates on SQLite3 with a running karidns (0.6.0 items D and E, M4): the operator's import is version 1, changes through the API are versions (who, delta, diff of two versions and against the zone), a rollback is a new change set (a subdomain master restores its own names, a domain master cannot restore the apex, a conflict with what SQL did is 409 and force restores anyway, a rollback of a rollback), the marker for changes outside the versions (SQL yes, the signer no), a signer zone the API does not reload, templates (karicheck refuses a broken one), a zone made from a template, a template applied and rolled back (SKIP without root, node 22.13, sqlite3 or the binaries)" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_webadmin_versions_pg_test.sh" "karidns-webadmin history and templates on PostgreSQL as the role karidns_api with row level security and a running karidns (0.6.0 items D and E, M4): the scenarios of run_webadmin_versions_test.sh, the versions read under the policies of the API role, the audit log tells SQL from the signer, no reload request for the signer's zone, the version rows and the audit rows under the API role, RLS never disagreed with the API; item F, M4: the same history, template, administration and audit scenarios as the domain and subdomain masters under row level security (SKIP without root, PostgreSQL, a role that may create roles, an unprivileged PostgreSQL user, webadmin/node_modules/pg)" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests (0.6.2: no longer alone)
register_test "core" "sh" "tests/run_webadmin_webhooks_test.sh" "The webhooks of karidns-webadmin on SQLite3 (0.8), end to end: zone.created / changed / deleted / changed_outside arrive at a real receiver over HTTP and HTTPS, signed (HMAC-SHA256); a re-sign of the signer only where asked for; retries, a redirect not followed, a certificate of another name, the bound of the queue; 403 for a domain master and for an API token; the refused URLs, webhook-allow and its removal (SIGHUP); the secret redacted in the audit log; --rotate-totp-key wraps the secrets again; the history is pruned (SKIP without node 22.13, openssl, sqlite3 or the binaries)" "par"   # its own ports and directory
register_test "core" "sh" "tests/run_webadmin_webhooks_pg_test.sh" "The webhooks of karidns-webadmin on PostgreSQL (0.8) as the role karidns_api with row level security: the scenarios of run_webadmin_webhooks_test.sh, the queue through the functions karidns_auth.webhook_*, the signer as its own role (SKIP without PostgreSQL, a role that may create roles, webadmin/node_modules/pg, node 22.13, openssl or the binaries)" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests
register_test "gui" "sh" "tests/run_webadmin_gui_test.sh" "The web interface of karidns-webadmin in Firefox (headless, geckodriver, our own WebDriver client; 0.6.0 item F, M2) on SQLite3: the sign-in and its refusals, the TOTP enrolment of a global master (the QR code drawn in the page, the key hidden until asked for, the secret gone afterwards), the code at the second sign-in, API tokens, the password, the keyboard alone, 'log out everywhere' signs out a second tab, the idle warning and the end of the session (no request on its own), Japanese, hostile texts in names (nothing runs), the 429 countdown, the labels of every screen, every resource of the origin, a violation of the page's policy is reported (SKIP without Firefox, geckodriver, fonts, node 22.13, sqlite3 or the binaries); item F, M3, as root with a real karidns: the zone screens (list and search, the records in text form, the MX round trip, an edit with the preview and the commit, the update button checked with dag, conflicts made behind the page in English and Japanese, refusals told where they belong, the draft over the end of the session, a subdomain master, new zones from a template / a form / a zone file, import and export, settings and metadata, a zone deleted after its name is typed again, DNSSEC, read-only zones, hostile zone data, the keyboard alone; item F, M4: the versions of a zone and a rollback (a change made behind the API's back is marked and is a conflict that needs the question about force), templates checked by the real karicheck and applied to a zone, the administration (users, groups, grants, the TOTP reset and the unlock, policies), what a domain master and a subdomain master see, the audit log); that part SKIPs without root" "serial"
register_test "gui" "sh" "tests/run_webadmin_gui_pg_test.sh" "The zone screens of the web interface in Firefox on PostgreSQL as the role karidns_api with row level security and a running karidns (0.6.0 item F, M3): the zone part of run_webadmin_gui_test.sh with the reload request of the update button, the loader, dag and the count of servers that applied it, the audit log under the API role, the zone versions, no reload request for the signer's zone, RLS never disagreed with the API; item F, M4: the same history, template, administration and audit scenarios as the domain and subdomain masters under row level security (SKIP without root, PostgreSQL, a role that may create roles, an unprivileged PostgreSQL user, webadmin/node_modules/pg, Firefox, geckodriver, fonts or the binaries)" "serial"
register_test "core" "sh" "tests/run_webadmin_oidc_test.sh" "The sign-in with an OpenID Connect provider (karidns-webadmin, 0.6.0 item F, M5) against a fake provider on another site of the loopback address: SQLite3 and PostgreSQL as the role karidns_api with row level security (the role has no privilege on karidns_auth.oidc_states, its functions do the work; sweep_expired) run webadmin/test/it_oidc.mjs (link, the flow with PKCE, a replayed state, a state from another browser, spoiled ID tokens, the TOTP step of a global master, unlink, the audit log) (parts 1 and 2; the browser part 3 is run_webadmin_oidc_gui_test.sh, category gui) (SKIP a part without node 22.13, sqlite3, PostgreSQL, webadmin/node_modules/pg or the binaries)" "serial"
register_test "gui" "sh" "tests/run_webadmin_oidc_gui_test.sh" "The browser part of run_webadmin_oidc_test.sh (OIDC_PARTS=3): Firefox (webadmin/test/e2e/gui_oidc.mjs) clicks the button of a fake provider, comes back with a Strict session cookie set by a redirect from another site, is refused for an unlinked identity and links one in the administration (SKIP without node 22.13, sqlite3, Firefox, geckodriver, fonts or the binaries)" "serial"
register_test "core" "sh" "tests/run_webadmin_fleet_test.sh" "The WebAdmin without a database (mode = stateless, 0.8 B2) with the real karidns-ctrl and two real servers: enrollment and what helps when its answer is lost, the state, every action, a reload that ends the own session, a slow loader, a new key of a server with three copies of the list, a revoked peer, no code in a log or an argument (SKIP without root, node or an OpenSSL with ML-KEM)"
register_test "gui" "sh" "tests/run_webadmin_fleet_gui_test.sh" "The page of the WebAdmin without a database in Firefox, with the real karidns-ctrl and two real servers: sign-in, enrollment, state, an action, a new key while a form is filled in, export and import (SKIP without root, node, Firefox, geckodriver, fonts or an OpenSSL with ML-KEM)"
register_test "core" "sh" "tests/run_webadmin_pkg_test.sh" "The FreeBSD package of karidns-webadmin (0.6.0 items D and E, M5): build_webadmin_pkg.sh builds it from a copy of the tree, pkg info (name, version, the dependency on node24, the files, the modes, the pre-install script), the unpacked package runs the program (--version, --check, --create-admin, a real server: health, login, SIGTERM), and as root the rc script with another user: configtest, onestart, both pid files, the user of the daemon, reload (SIGHUP reads public-origin again), onestop; the package karidns-tools (0.8: build_tools_pkg.sh --no-build: karidns-zone and karicheck alone) (SKIP without FreeBSD pkg, node24, npm, sqlite3, the built karidns-zone and karicheck; the rc part without root)" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_signer_pkg_test.sh" "The FreeBSD package of karidns-signer (0.6.0 items C and E, M5): build_signer_pkg.sh builds it from a copy of the tree, pkg info (name, version, the dependency on node24 and none on bind-tools (0.8), the requirement of karidns-signzone, the files, the modes, the pre-install script), the unpacked package runs the program (--version, --check, a daemon on SQLite3: start, SIGHUP, SIGTERM), and as root the rc script with another user: configtest, onestart, both pid files, the user of the daemon, the tmpfs on the work directory, syslog, reload (SIGHUP), onestop (SKIP without FreeBSD pkg, node24, npm, sqlite3, the built karidns-zone, karidns-signzone, karicheck and karictl; the rc part without root; the tmpfs and syslog parts where the system has none)" "par"   # its own ports, directory and roles (0.6.2: next to the others, as CI has run it)
register_test "core" "sh" "tests/run_version_test.sh" "The release number has one source, the file VERSION (docs/RELEASING.md): it is x.y.z, the copies make set-version writes (package.json and package-lock.json of signer and webadmin, the GUI version.js) agree, no C fallback, Node module or packaging script holds a number of its own, the Makefile reads the file, tools/set_version.sh rewrites every copy on a scratch tree and refuses other forms, and the built programs report the number (SKIP line per program not built)"
register_test "core" "sh" "tests/run_layer_lint_test.sh" "The layer rule of the C sources and the sibling map (0.8 R3, tests/check_layer_includes.pl, tests/check_siblings.pl, src/SIBLINGS): no #include goes to a higher layer (src/lib < config < zone < db < zoneio < server; src/ctl includes only src/lib and only src/server includes it), no header base name is used twice, no source sits in the top directory or loose in tools/, no tool includes another tool, the tools stay under their ceilings; each rule is broken once on a scratch tree and must be caught (exit 1, file named); every path of src/SIBLINGS exists, a stale path or a family without a note fails, --diff and a file list stay advisory (exit 0)."
register_test "core" "sh" "tests/run_ctl_crypto_lint_test.sh" "Control channel (KDCTL/1): what src/ctl/ may not call (docs/kdctl1-spec.md 6.7: EVP_PKEY_derive_set_peer_ex(), test-only and mu parameters of ML-KEM / ML-DSA, rand(), memcmp() on a tag, an approval without a question), each broken once on a scratch tree; tests/vectors/kdctl1.txt computed again in Perl without the C code (HKDF, AES-GCM, P-384, transcripts; the openssl command for ML-KEM / ML-DSA, 3.5 or later)."
register_test "core" "sh" "tests/run_configure_test.sh" "./configure and config.mk (0.6.2, docs/building.md), on a scratch copy of the sources: --help and every example of it, the usage errors (exit 2), what config.mk holds for the options (PREFIX, SYSCONFDIR and the -DKARIDNS_SYSCONFDIR of a sysconfdir that is not the default, -march, DB_DRIVERS, CFLAGS and LDFLAGS with $ and # escaped), a library that was asked for and is missing is an error and with auto a line of the summary (a compiler wrapper that fails on the header), the compile and link lines of make -n karidns dag karicheck karictl karidns-dbloader karidns-zone are the same without config.mk and with it (BSD make, GNU make; GNU make 3.81 SKIPs), a sysconfdir adds only its -D, make DB_DRIVERS= after configure, make distclean, the search paths of the Makefile and configure agree, karictl built with --sysconfdir looks there (KARI_CONFIGURE_NOBUILD=1 skips the build)"
register_test "core" "sh" "tests/run_md2man_test.sh" "The manual pages generated from the Markdown manuals (0.7, man/md2man.pl, man/generate.sh): the converter on the fixtures of tests/md2man/ (every construct of the manuals: ordered lists counted from their first number, links whose address holds parentheses; text that roff would take for its own: a leading . or ', backslashes, font escapes, characters outside ASCII, quotes in a heading, table cells _ = T{, a wrapped cell line T}) gives the expected pages byte for byte, only the macros and escapes of the converter in its output and in man/, the usage errors, the committed pages of man/ are fresh (make man; a CR LF checkout is compared without the CRs), mandoc -T lint has nothing at WARNING or worse and every page renders at 80 columns (SKIP without perl; the mandoc part without mandoc; KARIDNS_TEST_REQUIRE=1 makes either a failure)"
register_test "core" "sh" "tests/run_kari_make_test.sh" "kari_make of tests/lib_proc.sh runs one make at a time in a tree: a second call does not link a program while the first one does (SKIP without lockf / flock)"
register_test "core" "sh" "tests/run_kari_port_test.sh" "kari_port of tests/lib_proc.sh outside the suite: a window of ports of its own for every script (six started together, ten rounds), claims of dead processes taken over, running claims and bound ports left alone, the old port when no window is free; KARI_PORT_BASE used as it is; the windows a whole suite claims and the lock of the loopback aliases (SKIP without ps -o lstart=)"
register_test "core" "sh" "tests/run_ci_pkg_install_test.sh" "The pkg calls of the FreeBSD CI jobs (.github/scripts/pkg-install.sh, flake row 110) with a fake pkg: configured mirrors, a mirror outage (override to pkg.FreeBSD.org, mirror_type NONE), pkg upgrading itself and needing pkg update -f, the marker that skips a second update, every mirror down"
register_test "core" "sh" "tests/run_ci_changes_test.sh" "When the macOS job of ci.yml is left out (.github/scripts/ci_changes.sh: only when every changed path is one that cannot matter; unknown paths, the workflows, the Makefile, the test frame and an empty list run it) and when the second nightly try does (ci_mac_night.sh, fake gh)"
register_test "core" "sh" "tests/run_ci_result_test.sh" "The check 'CI result' (.github/scripts/ci_result.pl): a skipped, cancelled, failed, missing or unknown job fails it, a skip passes only where the event does not have the job (pull request, push, run by hand, the three schedules); ci.yml, the needs of ci-result and the script name the same jobs"
register_test "core" "sh" "tests/run_install_test.sh" "make install / make uninstall (0.7, the Makefile Installation, packaging/install.sh) in a scratch copy with the built binaries: for BSD make and GNU make, the staged tree of make install (and the signer and WebAdmin targets, with a node_modules of the test) is tests/install_manifest.txt with its modes and the bytes of the sources, node_modules/.bin left out, the SQL files of the configured drivers; a second install changes nothing and keeps an existing karidns.conf; uninstall removes every installed file and the KariDNS directories, not karidns.conf and no other directory, also with --prefix=/opt/karidns-0.7; MANCOMPRESS=yes and BINMODE; install.sh checks every file before it installs one (an unbuilt loader or page: nothing installed, the make target named), refuses a relative DESTDIR, a symbolic link and a space, leaves no temporary file, uninstalls a tree that is gone or changed in the source and refuses an installed tree with a link; the documented ./configure, make, make karidns-dbloader karidns-zone, make install with a stub compiler; with FreeBSD pkg, build_pkg.sh --no-build for all four server packages (karidns, karidns-sqlite3, karidns-postgresql, karidns-db) and the signer and WebAdmin packages list exactly the staged files with their modes and root:wheel whatever BINDIR, MANDIR, BINMODE ... the environment sets, the user karidns, conflicts, provides, requires and the B5 isolation check (no server package depends on, requires or ships node, npm, yarn, WebAdmin or signer parts; SKIP for what is not built, without pkg, npm or node24)"
register_test "core" "sh" "tests/run_rc_karidns_test.sh" "The log directory of packaging/freebsd/rc.d/karidns (0.7, K-6) with a stub of rc.subr, id(1), install(1), karicheck and karictl: options { user; group; } read with the server's tokens (one-line options, comments of three kinds, quoted and bare values, the last one wins, include one level deep, the cases it cannot tell); an existing log directory is never changed; a missing one is made for karidns_log_owner, else the user and group of the configuration (or the user's primary group); no user to tell or a user that does not exist refuses the start with a message and makes nothing (no fallback to bind); karicheck first, /var/run/karidns root:wheel; the sample names karidns, the package creates it and does not make /var/log/named"
register_test "core" "sh" "tests/run_db_owner_createrole_test.sh" "The documented PostgreSQL install by an owner that is not a superuser (0.7): the owner with CREATEROLE runs db/karidns_ext.pgsql.sql and the API, signer and check role scripts, which create the roles; on PostgreSQL 16 and later its ADMIN-only membership in them does not make it the check role (its writes commit), the signer (it inserts an SOA) or the API (it makes grants, uses summary mode), while the check role still never commits, the signer cannot insert an SOA and the API role is still bound; the file applied again remakes the never-commit triggers; 0.7 follow-up: bump_serial with the database a superuser's and public pg_database_owner's (and refused, also by the role scripts, for a database of another role), createrole_self_grant memberships taken back by the scripts, summary counts the session cannot understate (SKIP without a PostgreSQL server or a superuser)" "group:pg"
register_test "core" "sh" "tests/run_rc_service_dirs_test.sh" "The directories the rc scripts of karidns-signer and karidns-webadmin make (0.7) with a stub of rc.subr, id(1), install(1), su(1), mount(8) and the program: an existing work-dir or directory of the TOTP key is never changed (the signer refuses one that --check would refuse), a missing one is made only in an existing parent (or /var/db/karidns-signer), never /var/tmp; a missing parent, a relative path, .. and a symbolic link in the path are refused; configtest makes nothing; the pid directory is made root's again, a stale supervisor.pid is removed, the WebAdmin's stop finds an instance with the old pid files (FreeBSD only)"
register_test "core" "sh" "tests/run_pkg_rootdir_test.sh" "The install scripts of the FreeBSD packages (packaging/freebsd/MANIFEST.in, MANIFEST.signer.in, MANIFEST.webadmin.in) with PKG_ROOTDIR, the directory of pkg -r (0.7.x, Review 3), with stubs of pw(8) and install(1): every pw call of the three pre-install scripts has -R DIR (none without PKG_ROOTDIR), karidns-signer and karidns-webadmin look for karidns-zone and karicheck below DIR (the host's copy does not count), the post-install of karidns makes /var/run/karidns and /var/db/karidns below DIR and makes /var/db/karidns only when it does not exist (an existing one keeps its owner and mode), the post-install of karidns-signer compares the uid of the user in DIR (FreeBSD) (no root; any system with a POSIX sh)"
register_test "core" "sh" "tests/run_release_roundtrip_test.sh" "The pieces of release 0.6.0 together, end to end, on SQLite3 and PostgreSQL: a zone file imported with karidns-zone, served by karidns from the database, a change set through the karidns-webadmin API with reload (dag sees the new data and the raised serial), the rollback of the API to the import (dag sees the old data, the export equals the imported zone file), the AXFR of karidns equal to karidns-zone export in canonical form after both steps; SQLite3: karidns-signer signs a second zone by key request and the server answers with RRSIG records (root for the DNS parts and PostgreSQL; SKIP without node 22.13, sqlite3, curl, a PostgreSQL server; the signer part without BIND dnssec tools)" "group:pg"   # PostgreSQL: one at a time with the other PostgreSQL tests (0.6.2: no longer alone)
register_test "core" "sh" "tests/run_db_alias_lua_test.sh" "PowerDNS ALIAS and LUA records (B9a): default mode (A/AAAA NODATA at an ALIAS name, LUA never answered, LUA-only names NXDOMAIN, AXFR carries TYPE65401/65402) equal to PowerDNS 5.1.4 (SKIP without pdns_server), alias-resolver expansion against a mock upstream (TTL min rule, SERVFAIL + EDE 22, CNAME chain, TC to TCP, bounded upstream queries, serve-stale and recovery, config and zone reload), zone errors in karicheck and the server, a secondary (Extended AXFR and standard AXFR), database zones as root"
register_test "core" "sh" "tests/run_alias_cookie_refresh_test.sh" "ALIAS resolver hardening (0.7): DNS Cookies (RFC 7873) to the alias-resolver (client cookie on every query, server cookie learnt, a forged answer with another client cookie or without COOKIE after cookies were seen is never served, BADCOOKIE then one retry), a resolver without cookies, alias-max-refresh-time (cap on the refresh, smallest of two zones, reload applies to held results), karicheck range errors"
register_test "core" "sh" "tests/run_db_pg_sqlite_diff_test.sh" "GATE B10 PostgreSQL vs SQLite3 = 0: the same SQL (zone files of tests/zones/, tags, tinydns, signed zones, a fixture with ALIAS / LUA, NULL ttl / prio / disabled, ENT rows, metadata, profile, views, SLAVE, a bad row, cryptokeys) in both; karidns-dbloader --dump bytes identical after the HELLO (also --loader-threads 4, --zone, --map-view) and, as root, two servers answer a generated query list byte for byte and transfer the same RRs (SKIP without PostgreSQL: KARIDNS_TEST_PG)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_pg_autoreload_test.sh" "PostgreSQL auto reload (B10): LISTEN karidns_changes wakes the loader (latency with a 20 s poll-interval), coalescing, ZONE_DELETE, open transactions that took a lower seq or a lower xid lose nothing, terminated loader connections reconnect and catch up, a failed read is reported and recovers, the conninfo is not logged; schema version 1 is served by serial and the migration turns the change log on; karidns_zone_state without karidns_changes with the zone store is compared by serial (root only; SKIP without PostgreSQL)" "group:alias+pg"   # loopback aliases and the PostgreSQL server (an open transaction of one test holds back the change-log position of another): one at a time, no longer alone on the host
register_test "core" "sh" "tests/run_db_key_algorithms_migrate_test.sh" "karidns_key_requests takes algorithm 18 (0.8): a 0.7 SQLite3 database upgraded by db/karidns_ext_key_algorithms.sqlite3.sql (rows, ids, counter, indexes, audit triggers, foreign key kept; 5/7/12/17/19/23 refused; idempotent; a failed copy rolls back) and a 0.7 PostgreSQL database by karidns_ext.pgsql.sql (the PostgreSQL part SKIPs without a server)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_schema_migrate_test.sh" "Extension schema version 2 and the v1 to v2 migration on SQLite3 (tagdefs.id, triggers back, idempotent, same dump bytes) and PostgreSQL (xid8 on karidns_changes, tagdefs.id, old rows xid 0, same dump bytes, version 3 refused) (B10; the PostgreSQL part SKIPs without a server)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_reload_requests_test.sh" "Several servers on one PostgreSQL database (B11): INSERT into karidns_reload_requests (and its NOTIFY) makes two karidns servers (server-id ns1 / ns2) reload and both karidns_server_status rows show the same generation, ok; one zone, requests coalesced, force, an invalid zone name; broken zones give ok = false and failed_zones, then ok again; a stopped server keeps its old row and catches up when restarted; a status table that cannot be written is shown by dbstatus and logged once while both keep serving; two views with schemas of their own; no tables, no report; no server-id = the host name (root only; SKIP without PostgreSQL)" "group:alias+pg"   # loopback aliases and the PostgreSQL server (an open transaction of one test holds back the change-log position of another): one at a time, no longer alone on the host
register_test "core" "sh" "tests/run_db_dual_primary_test.sh" "Dual (multi) primary determinism (B11b): two karidns servers (server-id ns1 / ns2) on one PostgreSQL database serve the same SOA serial and the same AXFR RR sequence (in order) for every zone of the lab set (tests/zones/, tags, tinydns with per-address views of the zone, ALIAS and LUA, signed NSEC / NSEC3 / Opt-Out, a zone the loader rejects) with and without auto-reload and with other ingest-threads / loader-threads, also in two views; karidns-dbloader --dump from two processes is byte for byte the same (loader-threads 4 and 16, --zone, --schema, --map-view); an edit and a reload request converge both; IXFR: the same answer when both servers hold the same chain, the whole zone (AXFR style, RFC 1995 s4) from a server that lacks the serial (restarted, no history) or for a serial older than any history (root only; SKIP without PostgreSQL)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "core" "sh" "tests/run_db_loader_threads_reload_test.sh" "loader-threads 4 with SQLite3 and the extension tables (B11b regression): a reload (karictl reload and auto-reload) of three zones read one query each below bulk-threshold must succeed in the pool workers and serve the new data, no 'tables do not exist' (root only)"
register_test "core" "sh" "tests/run_db_pg_role_test.sh" "The PostgreSQL loader role (db/karidns_loader_role.pgsql.sql, D11): the dump with the role equals the owner's, zones_with_keys works with the column privilege on cryptokeys only, key material and writes are denied, no column privilege = permission denied, conninfo-file mode and password hygiene (B10; SKIP without PostgreSQL or CREATEROLE)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_karicheck_db_test.sh" "karicheck db (B12): every finding of karidns-dbloader --check / karicheck db on SQLite3 and PostgreSQL, one case with and one without the fault: schema (PowerDNS tables and columns, karidns_* tables and version, change log triggers, role privileges), the reader's errors with records.id, NULL ttl, serial 0, ALIAS / LUA, the zone checks of karicheck zone, cryptokeys without PRESIGNED, presigned NSEC3, restricted settings parse, TSIG key names, acl-ceiling, D-PRIO / D-PROG, views and mapping rows, SLAVE / CONSUMER / PRODUCER (warning), a group-writable or foreign-owned loader (error); root drops to loader-user, other users use their own rights; unreadable files name file and permission; no loader (DB support is not installed); exit codes" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_loader_sigterm_test.sh" "The loader ends within 2 s of SIGTERM in the middle of a long load (restarted loader comparing every zone; loader-threads 1 and 2; beta B13; root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_karicheck_unknown_statement_test.sh" "Unknown statements in zone { } and view { } are configuration errors (karicheck conf and karidns); BIND-only options are skipped with a warning (beta B6a)"
register_test "core" "sh" "tests/run_karicheck_db_loader_output_test.sh" "karicheck db against a loader that misbehaves (a shell script that writes what a case needs): line longer than CHK_LINE_MAX, text / NUL byte / bad escape instead of protocol lines, last line without line feed, no final R line, exit status 4 / 3 / 127, death by a signal, findings with records.id, clean run (run as root and as a normal user)"
register_test "core" "sh" "tests/run_karicheck_json_test.sh" "karicheck --json (conf, zones, zone, zone from stdin, db): valid JSON of the documented shape, only the document on stdout, exit statuses equal to the text mode, usage errors, hostile names and texts"
register_test "core" "sh" "tests/run_karicheck_content_id_test.sh" "karicheck zone --content-id: the vectors computed again in Perl, what is content and what is not, zone files and configurations, JSON, errors, a primary and its secondary"
register_test "core" "sh" "tests/run_karicheck_codes_test.sh" "karicheck message codes: the table rules, the docs list generated from it, and that every code is printed by some test (fixtures for the rest, exceptions listed)"
register_test "core" "sh" "tests/run_cds_consistency_test.sh" "CDS / CDNSKEY consistency as BIND 9.20 dns_zone_cdscheck(): karicheck zone (named-checkzone 9.20 exit statuses), karidns-zone import, karidns-dbloader --dump (SQLite3, PostgreSQL when reachable), a primary file not loaded, a reload refused, a secondary file loaded"
register_test "core" "sh" "tests/run_rdata_bind_parity_test.sh" "RDATA as BIND 9.20 decodes it: karicheck zone (named-checkzone 9.20 exit statuses, warnings for the RFC rules BIND does not apply), karidns zone files, UPDATE RCODEs and AXFR from a mock primary (compared with named when installed), karidns-zone import and karidns-dbloader --dump (SQLite3, PostgreSQL when reachable)"
register_test "core" "sh" "tests/run_karicheck_low_l4_test.sh" "karicheck on the review batch low L4: DS/SSHFP length against the type, SSHFP algorithm 6, DNSSEC algorithms 17/23/252-254, CAA issuemail/issuevmc, sibling glue, two CNAMEs/DNAMEs and apex NSEC3PARAM RRs of no supported hash algorithm refused, NSEC3 iterations above 150 a warning, zone file directive/escape/owner errors, tinydns TTL digits and 4096 locations"
register_test "core" "sh" "tests/run_zone_bind_parity_test.sh" "Zone parser BIND parity against named-checkzone: a backslash before a line break, extra fields and directive text, quoted names and numbers, AMTRELAY type 0, the RRSIG Labels field, and KariDNS reading of the RRSIG signer / NSEC next / DSYNC target compared with BIND"
register_test "dnssec" "sh" "tests/run_escaped_owner_signed_test.sh" "Escaped owner names in zones signed by dnssec-signzone (NSEC, NSEC3): karicheck, served, AXFR equal to the signed file and accepted by dnssec-verify (SKIP without BIND tools)"
register_test "core" "sh" "tests/run_karidns_zone_test.sh" "karidns-zone (0.6.0 ZoneImporter / ZoneExporter command line) on SQLite3: usage errors (exit 2, also with --json), import new / replace / merge / types / dry run / serial rules / strict / the read-back that refuses a CNAME or ALIAS beside other data / standard input / tinydns --all, the configuration (database block, views, check-* options and size limits, the file-zone warning), export to stdout / a file / --all --dir (safe file names, no overwrite without --force, links never followed), --json documents, hostile names and contents, and the round trip file -> import -> export -> import -> export of the signed, tagged, tinydns, \$GENERATE and \$INCLUDE zones of tests/ (rows equal zone2sql's, records equal the original's)"
register_test "core" "sh" "tests/run_karidns_zone_pg_test.sh" "karidns-zone on PostgreSQL with the writer role (db/karidns_writer_role.pgsql.sql): import, replace, merge, dry run, serial rules, the read-back rollback, views, reload requests, tinydns, export --all --dir, JSON; the role cannot read cryptokeys.content; the conninfo-file mode; the export equals the SQLite3 export of the same file (SKIP without a PostgreSQL server)" "group:pg"
register_test "core" "sh" "tests/run_karidns_zone_apply_test.sh" "karidns-zone apply (0.6.0 items D and E; the C and SQL foundation of the API): usage errors, --types-list, the change file (stdin, comments, CRLF; hostile lines refused, nothing written), the dry run and its JSON diff (RRsets before and after, generation, serial, version), --expect-generation (exit 3), principal / change set in the audit log and the version row, delete, create, the retention of the versions, --readback changed, a busy database (exit 4), the auth file (sessions, api_tokens, templates: constraints, revision, redaction, cascades); on PostgreSQL the check role (its transactions never commit), the API role under row level security (domain and subdomain masters), the version / session / token / template policies and lookups, the generation conflict (exit 3) and the zone lock (exit 4) (SKIP without the sqlite3 tool / a PostgreSQL server that takes password logins); karidns-zone render --json (item F) and the root name as "." in a diff" "group:pg"   # one PostgreSQL server: one at a time
register_test "core" "sh" "tests/run_karidns_zone_idn_test.sh" "karidns-zone idn --json (0.7, the WebAdmin): names converted by libidn2 exactly as dig 9.20 +idnin / +idnout (the vectors measured on the build host), usage errors, db.idn.input; db.idn.unavailable without libidn2"
register_test "core" "sh" "tests/run_trap_cleanup_status_test.sh" "A failing EXIT-trap cleanup must not change the exit status of a test (FreeBSD sh applies set -e inside the trap): the shell behaviour, and every tests/run_*.sh with set -e and an EXIT trap has set +e in its handler"
register_test "core" "sh" "tests/run_kernel_lost_test.sh" "kari_kernel_lost (tests/lib_proc.sh, CI flake row 104): a silent query is asked again only when the host's loopback IP queue dropped during the try and the server counts no drop of its own (stubs for sysctl and karictl)"
register_test "core" "sh" "tests/run_db_pg_group_reload_test.sh" "PostgreSQL reload of a few hundred changed zones (below bulk-threshold) read several zones at a time (scan_records_in / scan_metadata_in / scan_ext_in): 700 zones, 160 edited in one transaction (address, serial, SLAVE, delete), every changed zone served as in the database, the others untouched, a second reload sends nothing (root only; SKIP without PostgreSQL: KARIDNS_TEST_PG)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_pg_fetch_test.sh" "The D1a parts that read zones on demand, with the PostgreSQL driver: the hot list in the order of the frequencies, the warm-up after a restart (zones in memory before the first query, stop at the high water mark of a small memory-limit), warm-before-serve (UDP and TCP queries held, time up), fetch-concurrency 2 sheds, loader-threads 4 allows 64 and every answer is right, a short stress with memory-limit 1m and reloads (root only; SKIP without PostgreSQL: KARIDNS_TEST_PG)" "group:pg"   # one PostgreSQL server (roles, databases): one at a time
register_test "core" "sh" "tests/run_db_loader_log_test.sh" "The messages of karidns-dbloader in the database log category (batch 14): the loader's stderr is a pipe the supervisor reads; a real loader warning in a file channel exactly once (no syslog copy), a loader that floods and writes NUL / ESC / CR / a 100 KB line / an unterminated line (rate limit, report, cut, escapes), restarts leave no descriptor behind, --log-stderr without -s (root only, SKIP otherwise)"
register_test "core" "sh" "tests/run_log_events_test.sh" "The event messages of update-security, update, xfer-out and query-errors (batch 14): signer approved/denied, update denied (error with an update ACL, info without), update-policy and prerequisite failures, NOTAUTH; AXFR / IXFR started and ended with statistics, fallbacks, IXFR over UDP, refusals, quota, aborted transfers, provide-ixfr no at debug 4; SERVFAIL / FORMERR / REFUSED / NOTIMP reasons at debug 1 / debug 3 / info, UDP and TCP; the per-category rate limit and its report; no channel, no line"

# 11. Regression, Sanitizer & Concurrency Stress
register_test "regression" "sh" "tests/run_sanitizer_smoke_test.sh" "ASan & UBSan runtime memory error smoke test" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_stress_test.sh" "TSan & ASan concurrency stress test (dnsperf + IXFR)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_rcu_tsan_test.sh" "TSan: queries concurrent with reload, UPDATE and AXFR (R-25 RCU publish order); part 4: tests/run_db_cache_test.sh with a TSan karidns (cache manager, eviction, fetches, parks); part 5: tests/run_db_xfer_test.sh with a TSan karidns (transfers of zones out of memory against queries and evictions)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_rcu_tsan_units_test.sh" "TSan: the unit tests of the lock-free parts (R-25 epoch RCU, the zone directory, parked queries, the fetch stream, the registry, the server core threads); split from run_rcu_tsan_test.sh in 0.6.2" "par"   # its own temporary directory, no port
register_test "regression" "sh" "tests/run_nsec3_nxdomain_perf_test.sh" "NSEC3 NXDOMAIN rate vs NSEC with dnsperf, sorted NSEC3 index (R-34; SKIP without dnsperf)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_bind_differential_test.sh" "Differential check against BIND named: wildcard answers (SKIP without named)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_fuzz_smoke_test.sh" "libFuzzer crash-resistance smoke verification" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "regression" "sh" "tests/run_break_duplicate_kind_override_test.sh" "Duplicate --break kind parameter override validation"

# 12. dag Diagnostic Client & Scenario Matrix Suite (Run with -c dag or --include-dag)
register_test "dag" "sh" "tests/run_dag_scenario_matrix_test.sh" "dag scenario matrix: TC fallback, PROXY v2, keepopen, DoH, XFR, replay, TSIG"
register_test "dag" "sh" "tests/run_dag_ci_test.sh" "dag comprehensive CI test suite (Part 1-19 + Part 20-21 parallel sub-suites)" "serial"   # stress, perf, sanitizer, fuzz or its own parallelism
register_test "dag" "sh" "tests/run_dag_cli_anomalous_options_test.sh" "dag CLI anomalous options, YAML escaping & transport errors"
register_test "dag" "sh" "tests/run_dag_batch_advanced_opts_test.sh" "dag Batch mode (-f) with advanced options"
register_test "dag" "sh" "tests/run_dag_fuzzer_test.sh" "dag fuzzer corpus regression (all harnesses, -runs=0)" "par"   # one replay after the other (-runs=0), no parallelism of its own
register_test "dag" "sh" "tests/run_dag_apl_afdlength_overflow_test.sh" "dag APL afdlength buffer overflow regression test"
register_test "dag" "sh" "tests/run_dag_audit_improvements_test.sh" "dag & dig audit improvements validation"
register_test "dag" "sh" "tests/run_dag_axfr_tsig_unsigned_intermediate_test.sh" "dag AXFR TSIG intermediate unsigned message digest chaining"
register_test "dag" "sh" "tests/run_dag_badcookie_transport_test.sh" "dag BADCOOKIE transport, +keepopen, +expire, +all modes"
register_test "dag" "sh" "tests/run_dag_bind_address_family_mismatch_test.sh" "dag -b bind address family mismatch detection"
register_test "dag" "sh" "tests/run_dag_break_help_examples_test.sh" "dag --break help examples syntax and execution test"
register_test "dag" "sh" "tests/run_dag_cli_options_test.sh" "dag CLI Options, IDN, EDNSOPT, Prereq, and Break Validation"
register_test "dag" "sh" "tests/run_dag_idn_test.sh" "dag +idnin / +idnout byte for byte as dig 9.20 (libidn2), from measured vectors"
register_test "dag" "sh" "tests/run_dag_compat_test.sh" "dag BIND 9.20.26 compatibility test suite"
register_test "dag" "sh" "tests/run_dag_cookie_mismatch_discard_test.sh" "dag RFC 7873 DNS Cookie echo verification & mismatch discard"
register_test "dag" "sh" "tests/run_dag_dig_anomalous_suite.sh" "dag & dig anomalous DNS packet comprehensive validation suite"
register_test "dag" "sh" "tests/run_mock_anomalous_tc_test.sh" "Anomalous mock UDP auto-TC (tcp-size/udp-size) in plugin and standalone modes"
register_test "dag" "sh" "tests/run_dag_dns64prefix_short_yaml_test.sh" "dag +dns64prefix in +short and +yaml mode validation"
register_test "dag" "sh" "tests/run_dag_dns64prefix_test.sh" "dag RFC 7050 DNS64 prefix discovery (+dns64prefix)"
register_test "dag" "sh" "tests/run_dag_doh_cache_cleanup_test.sh" "dag DoH connection cache invalidation test"
register_test "dag" "sh" "tests/run_dag_doh_dot_axfr_test.sh" "dag multi-message AXFR streaming & memory lifecycle over DoH/DoT"
register_test "dag" "sh" "tests/run_dag_ede_truncation_regression_test.sh" "dag EDE (0-29) and UDP TC fallback regression test"
register_test "dag" "sh" "tests/run_dag_edge_cases_audit_test.sh" "dag edge cases audit regression test suite"
register_test "dag" "sh" "tests/run_dag_edge_cases_phase3_test.sh" "dag edge cases phase 3 test suite"
register_test "dag" "sh" "tests/run_dag_fixes_validation_test.sh" "dag bug fixes & improvements comprehensive validation"
register_test "dag" "sh" "tests/run_dag_hex_payload_overflow_test.sh" "dag hex payload buffer overflow & sentinel validation"
register_test "dag" "sh" "tests/run_dag_ixfr_uptodate_test.sh" "dag IXFR up-to-date (single SOA) completion test"
register_test "dag" "sh" "tests/run_dag_keepopen_keepalive_test.sh" "dag +keepopen (RFC 7766) & +keepalive (RFC 7828) persistence"
register_test "dag" "sh" "tests/run_dag_keepopen_partial_read_test.sh" "dag +keepopen partial read TCP cache invalidation"
register_test "dag" "sh" "tests/run_dag_keepopen_tls_partial_read_test.sh" "dag +keepopen +tls partial read & desync transparency"
register_test "dag" "sh" "tests/run_dag_long_label_name_expansion_test.sh" "dag long label (63-byte) domain name expansion test"
register_test "dag" "sh" "tests/run_dag_multi_server_semantic_match_test.sh" "dag multi-server status match test suite"
register_test "dag" "sh" "tests/run_dag_multi_server_timeout_test.sh" "dag multi-server partial failure & summary output"
register_test "dag" "sh" "tests/run_dag_multiline_ds_single_line_test.sh" "dag +multiline DS single-line formatting"
register_test "dag" "sh" "tests/run_dag_replay_compare_recorded_test.sh" "dag replay --compare-recorded regression test"
register_test "dag" "sh" "tests/run_dag_replay_diff_test.sh" "dag replay --diff and diff-file validation"
register_test "dag" "sh" "tests/run_dag_review_test.sh" "dag (tools review 2026-11-23): +trace / +nssearch / +trace2 do not follow a response that fails TSIG verification, +trace NS addresses of the NS name only, --replay UDP answers by ID, no cut TCP comparison, bad text names skipped, pcapng refused, nanosecond pcap read, +tls-ca for tls/doh (openssl s_server; SKIP without)"
register_test "dag" "sh" "tests/run_dag_review3_test.sh" "dag (review 3): --hex keeps its own COOKIE and OPT (UDP/TCP, +qr, BADCOOKIE not retried), a 2000-message AXFR without 64 KiB per row (-m), --replay refuses a UDP answer over its buffer"
register_test "dag" "sh" "tests/run_dag_escape_test.sh" "dag (review 3): URI / alpn / CAA tag / DOA media type / EDE EXTRA-TEXT escaped as dig 9.20 in every style, YAML stays valid; compared with dig 9.20 when installed"
register_test "core" "sh" "tests/run_karicheck_root_note_test.sh" "karicheck as root: a zone file is read as root and parsed as nobody (-u user, -u root), -u nobody conf (SKIP unless root)"
register_test "dag" "sh" "tests/run_dag_rr_differential_test.sh" "dag RR wire differential test"
register_test "dag" "sh" "tests/run_dag_sig0_update_test.sh" "dag RFC 3007 / RFC 2931 SIG(0) client-side transaction updates"
register_test "dag" "sh" "tests/run_dag_tcp_connect_timeout_test.sh" "dag TCP/TLS connect timeout test (RFC 7858, RFC 8484)"
register_test "dag" "sh" "tests/run_dag_tcp_one_write_test.sh" "dag writes the length and the message (HTTP: header and body) of a query in one piece over TCP, TLS and DoH, also in dag -f and --replay (RFC 7766 section 8)"
register_test "dag" "sh" "tests/run_dag_tls_close_test.sh" "dag ends its TLS connections in order (RFC 8446 6.1): the close_notify of the server is taken and not reset, in dag -f +tls and +https, +keepopen, --replay tls and doh; a single query is not held up by a server that never closes"
register_test "dag" "sh" "tests/run_dag_trace_cname_glue_test.sh" "dag +trace glue fallback and CNAME chain tracing"
register_test "dag" "sh" "tests/run_dag_trace_deep_cname_stack_test.sh" "dag +trace deep CNAME stack exhaustion test"
register_test "dag" "sh" "tests/run_dag_trace_nssearch_opts_test.sh" "dag +trace and +nssearch options (--hex, +udp)"
register_test "dag" "sh" "tests/run_dag_trace_nssearch_tcp_test.sh" "dag +trace / +nssearch TCP validation suite"
register_test "dag" "sh" "tests/run_dag_system_resolver_test.sh" "the names that dag looks up at the resolver of the system (+trace, +nssearch, @name, --replay) are asked in plain DNS whatever +tls or +https says, as dig 9.20; the chroot part needs root on FreeBSD and 127.0.0.53" "group:alias"   # a loopback alias
register_test "dag" "sh" "tests/run_dag_axfr_cut_test.sh" "A zone transfer that is cut before its last SOA (over TCP, TLS and HTTP, with -f, +short, +yaml, a TSIG, --replay) is no success of dag: status 9 and the words of dig 9.20"
register_test "dag" "sh" "tests/run_dag_run_options_test.sh" "-p, -4, -6, -b, -y, -k, a type or class before the first name and -f hold as in dig 9.20; a huge +tries ends with too many lookups"
register_test "dag" "sh" "tests/run_dag_trace2_test.sh" "dag +trace2 iterative resolution over a KariDNS delegation tree (needs 127.0.0.2-5)" "group:alias"   # loopback aliases (ifconfig lo0 alias): one at a time
register_test "dag" "sh" "tests/run_dag_udp_id_mismatch_discard_test.sh" "dag UDP transaction ID mismatch packet discard and retry"
register_test "dag" "sh" "tests/run_dag_udp_spoofing_source_test.sh" "dag UDP spoofing source rejection per RFC 5452"
register_test "dag" "sh" "tests/run_dag_update_del_exact_ttl_notype_crash_test.sh" "dag --update-del-exact TTL support regression test"
register_test "dag" "sh" "tests/run_dag_update_del_no_type_test.sh" "dag --update-del type omission regression test"
register_test "dag" "sh" "tests/run_dag_update_generic_rdata_test.sh" "dag --update-add / --update-del-exact / --prereq-yxrrset accept the RFC 3597 generic form (D16-2)"
register_test "dag" "sh" "tests/run_dag_yaml_apostrophe_escaping_test.sh" "dag YAML single-quote / apostrophe escaping"
register_test "dag" "sh" "tests/run_dag_yaml_cookie_status_test.sh" "dag YAML DNS cookie status verification"
register_test "dag" "sh" "tests/run_dag_yaml_ede_escaping_test.sh" "dag YAML EDE double-quote escaping"
register_test "dag" "sh" "tests/run_dag_yaml_edns_options_test.sh" "dag YAML output EDNS options parity validation"
register_test "dag" "sh" "tests/run_dag_yaml_expandaaaa_test.sh" "dag YAML AAAA standard notation compatibility"
register_test "dag" "sh" "tests/run_dag_yaml_no_spurious_resolve_error_test.sh" "dag YAML clean stream (no spurious resolution errors)"
register_test "dag" "sh" "tests/run_dag_yaml_nocrypto_test.sh" "dag YAML +nocrypto compatibility test"
register_test "dag" "sh" "tests/run_dag_yaml_rdata_test.sh" "dag YAML output RDATA & section validation"
register_test "dag" "sh" "tests/run_dag_yaml_rrsig_decode_test.sh" "dag YAML RRSIG structured decoding"
register_test "dag" "sh" "tests/run_dag_yaml_socket_family_force_test.sh" "dag YAML -4/-6 socket_family priority & verification"
register_test "dag" "sh" "tests/run_dag_yaml_socket_family_test.sh" "dag YAML socket_family accuracy test"
register_test "dag" "sh" "tests/run_dag_dig_output_compat_test.sh" "dag output compatible with dig 9.20 (EDNS, YAML, TSIG, search, multiline)"
register_test "dag" "sh" "tests/run_dag_malformed_compat_test.sh" "dag malformed-response diagnostics compatible with dig 9.20"
register_test "dag" "sh" "tests/run_dag_discarded_hexdump_test.sh" "dag hexdump of discarded responses (UDP, TCP; not with +short, +yaml, +nohexdump, +nocomments)"
register_test "dag" "sh" "tests/run_dag_columns_test.sh" "dag record and question columns identical to dig 9.20 (tabs, +multiline, +nottlid, +noclass; X-40)"
register_test "dag" "sh" "tests/run_dag_tls_options_test.sh" "The transport and port of dag for +tls, +tls-ca, +tls-hostname, +tls-certfile, +tls-keyfile, +https and +[no]tcp in every order, against dig 9.20: +tls-ca alone is a verified query over TLS, also in dag -f, ~/.digrc and --replay"
register_test "dag" "sh" "tests/run_dag_plus_abbrev_test.sh" "dag +options in dig 9.20 spelling: abbreviations, aliases, case, =value, +http = +https; every prefix compared with dig 9.20"
register_test "dag" "sh" "tests/run_ci_dag_smoke.sh" "dag CI smoke (UDP, TCP, multiple servers, AXFR) against the local mock_dns_server.pl, no real domains (X-09)"
register_test "core" "sh" "tests/run_dnsqps_test.sh" "dnsqps on every platform (0.7 P1): usage errors, ~/.dnsqpsrc and -r, every example of --help, the engine against its own loopback reflector (closed loop, open loop at a rate, the I/O paths of the OS, generated queries, interval lines, the text and JSON reports, the null target as reflector and as sink, a target that does not answer: exit 1), --io=xdp / netmap refused where they do not exist" "serial"   # floods 127.0.0.1 (CI flakes rows 1, 2, 66, 69: the replies of run_db_store_test and run_db_lookup_test beside it were lost in the loopback netisr IP queue, net.inet.ip.intr_queue_maxlen 256)
register_test "core" "sh" "tests/run_dnsqps_karidns_test.sh" "dnsqps against a real karidns on loopback (0.7 P1): a query file with existing and missing names (NOERROR / NXDOMAIN counts add up to the answers), the generated mode with half misses, every option set (+dnssec +bufsize +nsid +cookie +padding +subnet +nord +cd +ad +aa +noedns +class) answered without FORMERR, per-line options (SKIP without ./karidns)" "serial"   # floods 127.0.0.1 (CI flakes rows 1, 2, 66, 69: the replies of run_db_store_test and run_db_lookup_test beside it were lost in the loopback netisr IP queue, net.inet.ip.intr_queue_maxlen 256)
register_test "core" "sh" "tests/run_dnsqps_xdp_test.sh" "dnsqps --io=xdp (AF_XDP) end to end on a veth pair in generic XDP mode, Linux, root: IPv4 with ARP, with --next-hop-mac, the interface found from -b, IPv6 with neighbor discovery, generated queries at a rate, auto with --iface, the refusals and the fallback (SKIP off Linux, without root, ip(8) or libxdp)" "serial"
register_test "core" "sh" "tests/run_dnsqps_netmap_test.sh" "dnsqps --io=netmap end to end on a VALE switch, FreeBSD, root: --next-hop-mac, ARP answered by the raw reflector, generated queries at a rate, the errors for an unanswered ARP and a missing --src-mac (SKIP off FreeBSD, without root or the netmap module)" "serial"
register_test "core" "sh" "tests/run_dnsqps_cookie_test.sh" "dnsqps client cookies (0.7, RFC 7873 4.1): a perl UDP server records the cookie of every query: +cookie=random is new in every query, +cookie one for the run, +cookie=HEX16 that value, none without the option, a query file mixing them line by line; sendto and mmsg"
register_test "core" "sh" "tests/run_dnsqps_agent_test.sh" "dnsqps with several client hosts (0.7): a controller and two agents on loopback against karidns, exact sums and shares, --no-local, refusing / not ready / absent / killed agents (exit 2 or 3, no merged report), the shared key, garbage and banned options sent to an agent" "serial"   # floods 127.0.0.1 (CI flakes rows 1, 2, 66, 69: the replies of run_db_store_test and run_db_lookup_test beside it were lost in the loopback netisr IP queue, net.inet.ip.intr_queue_maxlen 256)
register_test "core" "sh" "tests/run_dnsqps_tls_test.sh" "dnsqps over DNS over TLS (0.8 A7) against tests/dns_tls_mock.c, its report compared with what the server saw: ALPN, SNI, padding to 128 octets, TLS 1.3 and 1.2, full and resumed handshakes, the verification and its refusals, pipelines and --queries-per-conn, servers that close, cut, break or stall, no busy loop with idle connections, a controller and an agent" "serial"   # measures the CPU time of dnsqps and has short time limits
register_test "core" "sh" "tests/run_dnsswarm_test.sh" "dnsswarm against scripted perl servers (0.8 A7), its report compared with the servers' logs: lost queries and backoff, TC to TCP, the EDNS steps, a dead server left alone, probed and used again, a slow server, cookies and BADCOOKIE, the cache (positive, NXDOMAIN, NODATA, CNAME, TTL, DO), source addresses, arrival patterns, JSON, the examples of the manual, a controller with two agents, the key, lost agents" "group:alias"   # 127.0.0.2 (ifconfig lo0 alias, removed at its end)
register_test "core" "sh" "tests/run_swarm_karidns_test.sh" "KariDNS under the simulated clients of dnsswarm: reload, reconfig, stop and start, a secondary that takes over, rate-limit slip and large answers; failed lookups and extra queries, checked against karictl stats"
register_test "core" "sh" "tests/run_thread_counts_test.sh" "Threads follow the CPU set (0.7): under cpuset -l N the routers and workers of that many CPUs, the start-up line, router-threads / worker-threads (set by, one of them, restart needed on reload, karicheck range errors, refused start); SKIP without cpuset(1)" "serial"
register_test "core" "sh" "tests/run_udp_router_split_test.sh" "B3 phase 1 and 2, udp-receive backend and frontend: 4 routers + 4 workers (wildcard addresses, and sockets bound to specific addresses): 20000 queries from 64 source ports all answered and checked (the source address of the answer), ipcstats counts no drop and every router passed queries on (ipcrouter.<r>.queries, sum exact) or, with backend, every worker read its own socket (ipcworker.<w>.queries, sum exact) and the routers none, paced single queries and bursts of 33 (a short recvmmsg batch ends the read loop), allow-query-on from the packet destination (wildcard) and from the bound address (specific socket); loopback alias when root" "serial"   # loopback alias (ifconfig lo0 alias) and floods 127.0.0.1 (CI flakes rows 1, 2, 66, 69: the replies of run_db_store_test and run_db_lookup_test beside it were lost in the loopback netisr IP queue, net.inet.ip.intr_queue_maxlen 256)
register_test "core" "sh" "tests/run_ipc_drops_test.sh" "IPC drops (0.7): a query or reply lost between the Frontend routers and the Backend workers is counted (karictl ipcstats, stats, status): with 16K buffers and a CPU burner on every CPU all 20000 queries are answered within the resend window and sent - received = the drops counted; with the Backend stopped every query that did not fit the queues is counted; the warning for a buffer the kernel refuses names kern.ipc.maxsockbuf; a batch that one worker refuses goes to the next; a router stopped while 400 queries come and a small reply queue: dropped at once without the worker's wait, all answered with it (0.7 IPC backpressure; unit tests in test_server_core)" "serial"   # floods 127.0.0.1 (CI flakes rows 1, 2, 66, 69: the replies of run_db_store_test and run_db_lookup_test beside it were lost in the loopback netisr IP queue, net.inet.ip.intr_queue_maxlen 256)
register_test "core" "sh" "tests/run_reply_admission_test.sh" "Reply admission (0.7): a router held to ~1000 replies/s and 3000 queries/s for 6 s, each sent once: without the admission most answers are late (the collapse of a small VPS under CPU steal), with it the answers within 1 s stay near what the router can send, few late, the worker paused (ipc.worker.admit.paused) and no reply dropped at the queue; router fairness: a burst of 2000 queries (admission off) is all answered although the queue cut after 4 batches raises no new event; needs the test build (karidns-evict), else SKIP" "serial"   # floods 127.0.0.1 for 6 s, timing-sensitive
register_test "core" "sh" "tests/run_worker_kqueue_test.sh" "A worker, the control thread or a router whose kevent() fails (0.7, test switches KARIDNS_TEST_*_KEVENT_FAIL): 2 workers, worker 0 failing always: it gives up (logged) and the other reads its sockets (64 client ports and 16 TCP connections answered); 1 worker failing once: a new kqueue, nothing lost across the failure (UDP stream, a TCP connection opened before it); 1 worker failing always: logged, keeps trying, the server stays up; the control thread failing once: a new kqueue, karictl status / reload answer; router 0 failing once (udp-receive frontend): nothing lost; failing always: LOG_CRIT cause, status 1, the Manager names the router (SKIP without the test build)"
register_test "core" "sh" "tests/run_db_ingest_kqueue_test.sh" "The ingest thread whose kevent() fails (0.7, test switch KARIDNS_TEST_INGEST_KEVENT_FAIL), real karidns + loader + SQLite3: one failure: logged, a new kqueue; a zone evicted after it is fetched and answered, karictl reload of a DB zone answers OK and a database edit reaches the server (root; SKIP without the test build)"
register_test "core" "sh" "tests/run_udp_client_stray_test.sh" "The UDP load clients (udp_router_split_client.pl, ipc_drops_client.pl) count a datagram from another port as foreign, never as an answer: a mock server sends two strays from a second port (an id no query has, the id of a real query) and every query is answered once, nothing bad, foreign=2 (CI flake row 98; SKIP without perl)"
register_test "core" "sh" "tests/run_config_messages_test.sh" "Messages about the configuration (0.7.1): an ordinary secondary and an ordinary BIND named.conf start, reload and pass karicheck without a warning and without a message twice; the same facts once at debug 1; a real mistake once; a refused start shows its reason on the terminal; a dead primary is info, all dead one error"
register_test "core" "sh" "tests/run_bind920_ignored_test.sh" "Options and statements of BIND 9.20 that are read and ignored (0.8), all in one configuration: plugin, dlz, dyndb and the options an operator can notice are one warning each, the others one line at debug 1; karicheck, start and reload"
register_test "core" "sh" "tests/run_access_paths_test.sh" "The same decision on every way to the data (0.8): empty address match lists (match-clients, allow-transfer with a tsig-key, ecs-trusted-resolvers), ECS behind a CNAME into another zone, ALIAS / NS / empty non-terminals that the client does not see, blackhole on an open TCP connection, allow-query of the CHAOS zones; beside named of BIND 9.20 where it is installed"
register_test "core" "sh" "tests/run_acl_bind_compare_test.sh" "Address match lists by chance (0.8): the same lists (any, none, addresses, prefixes, keys, !, nested, named; options, view, zone; match-clients, match-destinations, allow-query, allow-query-on, allow-transfer) and questions to KariDNS and named of BIND 9.20; each decides as the model of it says"
register_test "core" "sh" "tests/run_suite_build_failure_test.sh" "The suite runner and a build that fails: a unit test binary that does not compile is a FAIL with its build log (it was SKIP \"binary not found\" and the suite passed), a target that builds nothing (test_db_pgsql without libpq) stays a SKIP, the unit tests are those of the plan (test_dnsqps and the test_fi_* were not in the list of binaries), a helper of the DB tests that does not build stops the run, the run claims its port windows (held KARI_PORT_BASE_MIN: an error), a test of group:alias holds the lock of the loopback aliases (a scratch tree with stubs and a Makefile of its own; no server, no root)"
register_test "core" "sh" "tests/run_upgrade_files_test.sh" "Upgrade from the previous release with zone files (KARI_OLD_TREE): a primary and a secondary with a zone store on the same files, old and new mixed, and the way back"
register_test "core" "sh" "tests/run_upgrade_db_test.sh" "Upgrade from the previous release of a SQLite3 database with the zone store (KARI_OLD_TREE): the old schema, the new SQL files twice, the way back"
register_test "core" "sh" "tests/run_upgrade_conf_test.sh" "Configurations of 0.7 through karicheck of this tree: what UPGRADING.md and CHANGES.md say happens to them"

# If -l or --list, print tests and exit
if [ "${LIST_ONLY}" -eq 1 ]; then
    printf "${C_BOLD}%-4s %-12s %-6s %-12s %-45s %s${C_RESET}\n" "ID" "CATEGORY" "TYPE" "MODE" "TARGET" "DESCRIPTION"
    printf "%s\n" "-----------------------------------------------------------------------------------------------------"
    _idx=1
    printf "%b" "${REGISTERED_TESTS}" | while IFS='|' read -r _cat _type _cmd _mode _desc; do
        [ -z "${_cat}" ] && continue
        printf "%-4d %-12s %-6s %-12s %-45s %s\n" "${_idx}" "${_cat}" "${_type}" "${_mode}" "${_cmd}" "${_desc}"
        _idx=$((_idx + 1))
    done
    echo ""
    echo "Total registered tests: ${TEST_COUNT}"
    exit 0
fi

# Quick mode defaults to unit + core
if [ "${QUICK_MODE}" -eq 1 ] && [ -z "${SELECTED_CATEGORIES}" ]; then
    SELECTED_CATEGORIES="unit,core"
fi

# Function to check if a category is selected
is_category_selected() {
    _target_cat="$1"
    if [ "${SKIP_DAG}" -eq 1 ] && [ "${_target_cat}" = "dag" ]; then
        return 1
    fi
    # --only-gui: the browser tests and nothing else (no unit binaries are built either)
    if [ "${GUI_MODE}" -eq 2 ] && [ "${_target_cat}" != "gui" ]; then
        return 1
    fi
    if [ -z "${SELECTED_CATEGORIES}" ] || [ "${SELECTED_CATEGORIES}" = "all" ]; then
        return 0
    fi
    OLD_IFS="$IFS"
    IFS=','
    for _c in ${SELECTED_CATEGORIES}; do
        if [ "${_c}" = "${_target_cat}" ] || [ "${_c}" = "all" ]; then
            IFS="$OLD_IFS"
            return 0
        fi
    done
    IFS="$OLD_IFS"
    return 1
}

# Function to check if name filter matches
is_name_matched() {
    _name="$1"
    if [ -n "${EXCLUDE_LIST}" ]; then
        _old_ifs="$IFS"; IFS=","
        for _ex in ${EXCLUDE_LIST}; do
            [ -n "${_ex}" ] || continue
            case "${_name}" in
                *"${_ex}"*) IFS="$_old_ifs"; return 1 ;;
            esac
        done
        IFS="$_old_ifs"
    fi
    if [ -n "${TEST_LIST}" ]; then
        # --tests: the exact name (tests/NAME.sh, ./NAME, or NAME with or without tests/ and .sh)
        _short="${_name#tests/}"
        _short="${_short%.sh}"
        _old_ifs="$IFS"; IFS=","
        for _tn in ${TEST_LIST}; do
            _tn=$(printf "%s" "$_tn" | tr -d '[:space:]')
            _tn="${_tn#tests/}"
            _tn="${_tn%.sh}"
            if [ "${_tn}" = "${_short}" ]; then IFS="$_old_ifs"; return 0; fi
        done
        IFS="$_old_ifs"
        return 1
    fi
    if [ -z "${NAME_FILTER}" ]; then
        return 0
    fi
    case "${_name}" in
        *"${NAME_FILTER}"*) return 0 ;;
        *) return 1 ;;
    esac
}

# Jobs: -j, then KARI_JOBS, then the number of CPUs.  The tests of a slot run
# in a session of their own (perl setsid); without perl, or with --verbose
# (the output of the test goes to the terminal), the tests run one by one.
if [ -z "${JOBS}" ]; then
    JOBS="${KARI_JOBS:-}"
fi
[ -n "${JOBS}" ] || JOBS=$(detect_ncpu)
case "${JOBS}" in
    ''|*[!0-9]*|0)
        echo "Invalid job count: '${JOBS}' (-j N, N >= 1)" >&2
        exit 1
        ;;
esac
if [ "${JOBS}" -gt "${KARI_MAX_JOBS}" ]; then
    echo "NOTE: job count ${JOBS} limited to ${KARI_MAX_JOBS} (port windows of 1000 ports from ${KARI_PORT_BASE_MIN})" >&2
    JOBS="${KARI_MAX_JOBS}"
fi
if [ "${JOBS}" -gt 1 ]; then
    if [ "${VERBOSE}" -eq 1 ]; then
        echo "NOTE: --verbose runs the tests one by one (-j 1)" >&2
        JOBS=1
    elif ! perl -MPOSIX -e 'exit 0' >/dev/null 2>&1; then
        echo "NOTE: perl (POSIX) not found, the tests cannot get a session each: running one by one (-j 1)" >&2
        JOBS=1
    fi
fi

# --shard I/N: 1 <= I <= N
if [ -n "${SHARD}" ]; then
    SHARD_I="${SHARD%%/*}"
    SHARD_N="${SHARD#*/}"
    case "${SHARD}" in */*) ;; *) SHARD_I=0 ;; esac
    case "${SHARD_I}" in ''|*[!0-9]*) SHARD_I=0 ;; esac
    case "${SHARD_N}" in ''|*[!0-9]*) SHARD_N=0 ;; esac
    if [ "${SHARD_I}" -lt 1 ] || [ "${SHARD_I}" -gt "${SHARD_N}" ]; then
        echo "--shard needs I/N with 1 <= I <= N (got '${SHARD}')" >&2
        exit 1
    fi
fi

# Scratch area of this run: the plan, the results, KARI_TMP of every slot
SUITE_TMP=$(mktemp -d "${TMPDIR:-/tmp}/karisuite.XXXXXX") || exit 1
chmod 755 "${SUITE_TMP}"
: > "${SUITE_TMP}/start_stamp"    # the logs newer than this one are the ones of this run (CHECK_TOTAL)
RES_DIR="${SUITE_TMP}/res"
PLAN_FILE="${SUITE_TMP}/plan.tsv"
mkdir -p "${RES_DIR}"

# Slot state: SLOT_PID_<n> (pid of the job, empty = free), SLOT_IDX_<n> (test)
kill_running_groups() {
    _s=0
    while [ "${_s}" -lt "${JOBS}" ]; do
        eval "_idx=\${SLOT_IDX_${_s}:-}"
        if [ -n "${_idx}" ] && [ ! -f "${RES_DIR}/${_idx}.res" ] && [ -f "${RES_DIR}/${_idx}.pgid" ]; then
            kill_group "$(cat "${RES_DIR}/${_idx}.pgid")"
        fi
        _s=$((_s + 1))
    done
}

# --pg-clusters: one PostgreSQL cluster per slot, so that no two tests share a server (the change log cursor of the PostgreSQL driver is the oldest
# open transaction of the whole server: the reason of the group "pg"; the roles are cluster wide too).  The cluster of slot S lives in
# ${SUITE_TMP}/pg<S>: trust authentication, 127.0.0.1 only, port KARI_PORT_BASE_MIN + S * 1000 + 999 (the tests take ports up to 990 of the window of
# their slot), the UNIX socket inside the directory.  A PostgreSQL server refuses to run as root: when the suite is root, initdb and pg_ctl run as
# KARIDNS_TEST_PG_USER, else SUDO_USER, else postgres, else pgsql (the directory belongs to that user; SUITE_TMP is 755).
PG_CLUSTER_COUNT=0
PG_CLUSTER_USER=""
PG_INITDB=""
PG_CTL=""

# pg_find_bin NAME: the program in PATH or where the packages put it (FreeBSD: /usr/local/bin, postgresql17-server; Debian: /usr/lib/postgresql/N/bin)
pg_find_bin() {
    command -v "$1" 2>/dev/null && return 0
    for _fd in /usr/local/bin /usr/local/pgsql/bin /usr/lib/postgresql/*/bin; do
        [ -x "${_fd}/$1" ] && { echo "${_fd}/$1"; return 0; }
    done
    return 1
}

# pg_run COMMAND: as the user of the clusters (a plain sh -c when the suite is not root).  The caller redirects: the shell of su may be csh.
pg_run() {
    if [ "$(id -u)" = "0" ]; then su -m "${PG_CLUSTER_USER}" -c "$1"; else sh -c "$1"; fi
}

# pg_init_slot SLOT: initdb, configuration, pg_ctl start -w (run in a subshell, one per slot, in parallel)
pg_init_slot() {
    _pd="${SUITE_TMP}/pg$1"
    _pp=$((KARI_PORT_BASE_MIN + $1 * KARI_PORT_SLOT_SPAN + 999))
    mkdir "${_pd}" || return 1
    if [ "$(id -u)" = "0" ]; then chown "${PG_CLUSTER_USER}" "${_pd}" || return 1; fi
    chmod 700 "${_pd}"
    pg_run "'${PG_INITDB}' -D '${_pd}' -U postgres --auth=trust -E UTF8 --no-locale --no-sync" < /dev/null > "${SUITE_TMP}/pg$1.init.log" 2>&1 || return 1
    # the role of tests/run_db_pg_role_test.sh logs in with a password (scram-sha-256) over 127.0.0.1, so that its wrong-password case runs here;
    # every other role keeps trust (the first matching line of pg_hba.conf wins)
    { printf 'host all /^karidns_test_ro_ 127.0.0.1/32 scram-sha-256\n'; cat "${_pd}/pg_hba.conf"; } > "${_pd}/pg_hba.conf.new" &&
        cat "${_pd}/pg_hba.conf.new" > "${_pd}/pg_hba.conf" && rm -f "${_pd}/pg_hba.conf.new" || return 1
    {
        echo ""
        echo "# run_all_suite.sh --pg-clusters (slot $1)"
        echo "listen_addresses = '127.0.0.1'"
        echo "port = ${_pp}"
        echo "unix_socket_directories = '${_pd}'"
        echo "shared_buffers = 16MB"
        echo "fsync = off"
        echo "max_connections = 60"
    } >> "${_pd}/postgresql.conf" || return 1
    pg_run "'${PG_CTL}' -D '${_pd}' -l '${_pd}/server.log' -w -t 60 -s start" < /dev/null > "${SUITE_TMP}/pg$1.start.log" 2>&1 || return 1
    return 0
}

pg_clusters_start() {
    PG_INITDB=$(pg_find_bin initdb) && PG_CTL=$(pg_find_bin pg_ctl) || {
        echo "${C_RED}ERROR: --pg-clusters needs initdb and pg_ctl (PATH or /usr/local/bin; FreeBSD: pkg install postgresql17-server)${C_RESET}" >&2
        exit 1
    }
    if [ "$(id -u)" = "0" ]; then
        for _u in "${KARIDNS_TEST_PG_USER:-}" "${SUDO_USER:-}" postgres pgsql; do
            [ -n "${_u}" ] && [ "${_u}" != "root" ] && id "${_u}" >/dev/null 2>&1 && { PG_CLUSTER_USER="${_u}"; break; }
        done
        [ -n "${PG_CLUSTER_USER}" ] || {
            echo "${C_RED}ERROR: --pg-clusters as root needs a user to run PostgreSQL as (KARIDNS_TEST_PG_USER, SUDO_USER, postgres or pgsql)${C_RESET}" >&2
            exit 1
        }
    else
        PG_CLUSTER_USER=$(id -un)
    fi
    PG_CLUSTER_COUNT="${JOBS}"      # before the start: a half started set is stopped by on_exit too
    echo "${C_CYAN}==> Starting ${JOBS} PostgreSQL cluster(s) as ${PG_CLUSTER_USER} (ports $((KARI_PORT_BASE_MIN + 999)) + n * ${KARI_PORT_SLOT_SPAN})...${C_RESET}"
    _pgpids=""
    _s=0
    while [ "${_s}" -lt "${JOBS}" ]; do
        ( pg_init_slot "${_s}" ) &
        _pgpids="${_pgpids} $!"
        _s=$((_s + 1))
    done
    _pgfail=0
    _s=0
    for _p in ${_pgpids}; do
        if ! wait "${_p}"; then
            _pgfail=1
            echo "${C_RED}ERROR: the PostgreSQL cluster of slot ${_s} did not start:${C_RESET}" >&2
            tail -n 15 "${SUITE_TMP}/pg${_s}.init.log" "${SUITE_TMP}/pg${_s}.start.log" "${SUITE_TMP}/pg${_s}/server.log" 2>/dev/null | sed 's/^/    /' >&2
        fi
        _s=$((_s + 1))
    done
    [ "${_pgfail}" -eq 0 ] || exit 1
}

# pg_clusters_stop: pg_ctl stop -m immediate, all in parallel (nothing is kept: the directories go with SUITE_TMP); safe to call twice
pg_clusters_stop() {
    [ "${PG_CLUSTER_COUNT}" -gt 0 ] || return 0
    _pgn="${PG_CLUSTER_COUNT}"
    PG_CLUSTER_COUNT=0
    _pgpids=""
    _s=0
    while [ "${_s}" -lt "${_pgn}" ]; do
        if [ -f "${SUITE_TMP}/pg${_s}/postmaster.pid" ]; then
            pg_run "'${PG_CTL}' -D '${SUITE_TMP}/pg${_s}' -m immediate -w -t 30 -s stop" </dev/null >/dev/null 2>&1 &
            _pgpids="${_pgpids} $!"
        fi
        _s=$((_s + 1))
    done
    for _p in ${_pgpids}; do wait "${_p}" 2>/dev/null || true; done
    # a postmaster that did not stop (pg_ctl failed or timed out) must not outlive the directory it runs in
    _s=0
    while [ "${_s}" -lt "${_pgn}" ]; do
        if [ -f "${SUITE_TMP}/pg${_s}/postmaster.pid" ]; then
            _pgpid=$(sed -n 1p "${SUITE_TMP}/pg${_s}/postmaster.pid" 2>/dev/null)
            case "${_pgpid}" in ''|*[!0-9]*) ;; *) kill -9 "${_pgpid}" 2>/dev/null || true ;; esac
        fi
        _s=$((_s + 1))
    done
    return 0
}

on_exit() {
    kill_running_groups
    pg_clusters_stop
    kari_suite_release
    rm -rf "${SUITE_TMP}" 2>/dev/null || true
    fix_tree_owner
}
on_signal() {
    echo ""
    echo "${C_BG_RED} ABORT ${C_RESET} Interrupted, stopping the running tests."
    kill_running_groups
    pg_clusters_stop
    cleanup_stale_processes
    exit 130
}
trap on_exit EXIT
trap on_signal INT TERM HUP

# --tests: every listed name must be a registered test (a typo or a renamed script must not shrink the run unnoticed)
if [ -n "${TEST_LIST}" ]; then
    _old_ifs="$IFS"; IFS=","
    for _tn in ${TEST_LIST}; do
        [ -n "${_tn}" ] || continue
        _tn=$(printf "%s" "$_tn" | tr -d '[:space:]')
        _tn="${_tn#tests/}"; _tn="${_tn%.sh}"
        [ -n "${_tn}" ] || continue
        if ! printf "%b" "${REGISTERED_TESTS}" | awk -F'|' -v n="${_tn}" '{ c = $3; sub(/^tests\//, "", c); sub(/\.sh$/, "", c); if (c == n) f = 1 } END { exit !f }'; then
            IFS="$_old_ifs"
            echo "${C_RED}ERROR: --tests: '${_tn}' is not a registered test (tests/run_all_suite.sh -l)${C_RESET}" >&2
            exit 1
        fi
    done
    IFS="$_old_ifs"
fi

# drop_pg_group MODE: MODE without the group member "pg" (--pg-clusters: every slot has its own server): group:pg is par, group:alias+pg is group:alias
drop_pg_group() {
    case "$1" in
        group:*) ;;
        *) echo "$1"; return 0 ;;
    esac
    _dg=""
    for _g in $(echo "${1#group:}" | tr '+' ' '); do
        [ "${_g}" = "pg" ] || _dg="${_dg:+${_dg}+}${_g}"
    done
    if [ -n "${_dg}" ]; then echo "group:${_dg}"; else echo "par"; fi
}

# Selected tests: PLAN_FILE = index|category|type|command|mode|description
TOTAL_RUN=0
: > "${PLAN_FILE}"
GUI_LEFT_OUT="${SUITE_TMP}/gui_left_out.txt"
: > "${GUI_LEFT_OUT}"
printf "%b" "${REGISTERED_TESTS}" | {
    _n=0
    while IFS='|' read -r _cat _type _cmd _mode _desc; do
        [ -z "${_cat}" ] && continue
        # the browser tests (category gui) do not decide the verdict of a run unless asked for: --with-gui, --only-gui, -c gui or -t naming one.
        # One that is left out is listed (GUI_LEFT_OUT) so that the summary says it was not run.
        if [ "${_cat}" = "gui" ]; then
            _gui_asked=0
            [ "${GUI_MODE}" -ge 1 ] && _gui_asked=1
            case ",${SELECTED_CATEGORIES}," in *,gui,*) _gui_asked=1 ;; esac
            [ -n "${TEST_LIST}" ] && is_name_matched "${_cmd}" && _gui_asked=1
            if [ "${_gui_asked}" -eq 0 ]; then
                is_category_selected "${_cat}" && [ "${ASAN_UNITS}" -eq 0 ] && is_name_matched "${_cmd}" && echo "${_cmd}" >> "${GUI_LEFT_OUT}"
                continue
            fi
        fi
        is_category_selected "${_cat}" || continue
        # --asan: the unit test binaries only (their -asan builds)
        [ "${ASAN_UNITS}" -eq 1 ] && { [ "${_type}" = "bin" ] || continue; }
        is_name_matched "${_cmd}" || continue
        _n=$((_n + 1))
        # --serial-as-par: a list of tests that own their ports, directories and databases.  A test that uses the PostgreSQL server (tests/db/pg_lib.sh) joins
        # the group "pg" like the other PostgreSQL tests: the change log cursor of PostgreSQL is the oldest open transaction of the whole server (dns_db_pgsql.c),
        # so a transaction of another test's database that stays open holds the cursor of a loader back (the signer-wait list of tests/run_signer_pg_test.sh stays full).
        # With --pg-clusters the group pg is dropped again below: every slot has a server of its own
        if [ "${SERIAL_AS_PAR}" -eq 1 ] && [ "${_mode}" = "serial" ]; then
            if [ "${_type}" = "sh" ] && grep -q 'db/pg_lib.sh' "${_cmd}" 2>/dev/null; then _mode="group:pg"; else _mode="par"; fi
        fi
        [ "${PG_CLUSTERS}" -eq 1 ] && _mode=$(drop_pg_group "${_mode}")
        printf '%s|%s|%s|%s|%s|%s\n' "${_n}" "${_cat}" "${_type}" "${_cmd}" "${_mode}" "${_desc}" >> "${PLAN_FILE}"
    done
}
TOTAL_RUN=$(wc -l < "${PLAN_FILE}" | tr -d ' ')
GUI_LEFT_OUT_COUNT=$(wc -l < "${GUI_LEFT_OUT}" | tr -d ' ')
SELECTED_TOTAL="${TOTAL_RUN}"       # the tests selected before the split into shards
SHARD_NOTE=""
# gui_note: the line that says which browser tests were left out of this run (they did not pass: they did not run)
gui_note() {
    [ "${GUI_LEFT_OUT_COUNT}" -gt 0 ] || return 0
    echo ""
    echo "${C_YELLOW}NOT RUN: ${GUI_LEFT_OUT_COUNT} browser test(s) of the web interface (category gui), not part of this result:${C_RESET}"
    sed 's/^/  - /' "${GUI_LEFT_OUT}"
    echo "  Run them with --with-gui (with the rest) or --only-gui (tests/TEST_MATRIX.md, \"Browser tests\")."
}

# --shard I/N, --shard-list: the plan, split into N parts by the times of tests/suite_durations.tsv (name <TAB> seconds; a test it does not
# list counts 10 s; a test counts at least 1 s, as 0 in the file means under a second), the same split on every host.  The model: a test of
# mode par or group takes d slot-seconds of the JOBS slots, a serial one runs alone, so it takes d * JOBS; the estimate of a part is max(slot-seconds / JOBS + serial seconds, the longest chain of one group in it).
# The tests go in order of their weight (heaviest first, then by name), each to the part whose estimate is lowest with it added (a tie: the
# lowest part number).  A group may be split across parts: a part is a host of its own (own loopback aliases, own PostgreSQL), only inside a part
# do the members of a group run one at a time.  The awk prints M (test, part), T (part, mode, seconds, name) and E (part, tests, estimate,
# serial seconds, longest chain) lines; the model is integer arithmetic, so that every awk gives the same split.
shard_split() {
    awk -F'|' -v N="${SHARD_N}" -v J="${JOBS}" -v durfile="${SHARD_DURATIONS}" '
        function before(a, b) {
            if (w[a] != w[b]) return w[a] > w[b]
            return (name[a] "") < (name[b] "")
        }
        FILENAME == durfile {
            nf = split($0, a, "\t")
            if (nf >= 2 && a[1] !~ /^#/ && a[2] ~ /^[0-9]+$/) dur[a[1]] = a[2] + 0
            next
        }
        {
            cnt++
            idx[cnt] = $1; name[cnt] = $4; mode[cnt] = $5
            if (!(($4 "") in dur)) { unl++; unlnames = unlnames " " $4 }
            d = (($4 "") in dur) ? dur[$4] : 10
            if (d < 1) d = 1
            cost[cnt] = d
            w[cnt] = ($5 == "serial") ? d * J : d
            groups[cnt] = ($5 ~ /^group:/) ? substr($5, 7) : ""
        }
        END {
            for (i = 1; i <= cnt; i++) ord[i] = i
            for (i = 2; i <= cnt; i++) {
                v = ord[i]; j = i - 1
                while (j >= 1 && before(v, ord[j])) { ord[j + 1] = ord[j]; j-- }
                ord[j + 1] = v
            }
            for (k = 1; k <= cnt; k++) {
                t = ord[k]; best = 0; bestE = 0
                ng = split(groups[t], gl, "+")
                for (s = 1; s <= N; s++) {
                    s2 = S[s] + w[t]
                    cm = cmax[s]
                    for (g = 1; g <= ng; g++) { c = chain[s, gl[g]] + cost[t]; if (c > cm) cm = c }
                    e = (J * cm > s2) ? J * cm : s2
                    if (best == 0 || e < bestE) { best = s; bestE = e }
                }
                S[best] += w[t]
                if (mode[t] == "serial") ser[best] += cost[t]
                for (g = 1; g <= ng; g++) { chain[best, gl[g]] += cost[t]; if (chain[best, gl[g]] > cmax[best]) cmax[best] = chain[best, gl[g]] }
                part[t] = best; nt[best]++
            }
            for (i = 1; i <= cnt; i++) printf "M\t%s\t%d\n", idx[i], part[i]
            for (s = 1; s <= N; s++)
                for (i = 1; i <= cnt; i++) if (part[i] == s) printf "T\t%d\t%s\t%d\t%s\n", s, mode[i], cost[i], name[i]
            printf "U\t%d\t%s\n", unl + 0, unlnames
            for (s = 1; s <= N; s++) {
                e = (J * cmax[s] > S[s]) ? J * cmax[s] : S[s]
                printf "E\t%d\t%d\t%.1f\t%d\t%d\n", s, nt[s], e / J, ser[s], cmax[s]
            }
        }
    ' "${SHARD_DURATIONS}" "${PLAN_FILE}"
}

if [ -n "${SHARD}" ] || [ "${SHARD_LIST}" -eq 1 ]; then
    TAB=$(printf '\t')
    SHARD_DURATIONS="${KARI_SUITE_DURATIONS:-${SCRIPT_DIR}/suite_durations.tsv}"
    if [ ! -f "${SHARD_DURATIONS}" ]; then
        echo "WARN: ${SHARD_DURATIONS} not found: every test counts 10 s in the split" >&2
        SHARD_DURATIONS=/dev/null
    fi
    shard_split > "${SUITE_TMP}/shard.out"
    # a test the file does not list counts 10 s: a long one that is missing makes a part late (CI 2026-12-05: run_db_firstfill_latency_test.sh, 473 s)
    _unl=$(grep "^U${TAB}" "${SUITE_TMP}/shard.out" | cut -f2)
    [ "${_unl:-0}" -eq 0 ] || echo "WARN: ${_unl} selected test(s) not in ${SHARD_DURATIONS} count 10 s each (refresh it: tests/TEST_MATRIX.md, Shards):$(grep "^U${TAB}" "${SUITE_TMP}/shard.out" | cut -f3)" >&2
    if [ "${SHARD_LIST}" -eq 1 ]; then
        printf '# %s tests, %s shard(s), %s job(s); durations: %s\n' "${TOTAL_RUN}" "${SHARD_N}" "${JOBS}" "${SHARD_DURATIONS}"
        printf '# shard\tmode\tseconds\tname\n'
        grep "^T${TAB}" "${SUITE_TMP}/shard.out" | cut -f2-
        grep "^E${TAB}" "${SUITE_TMP}/shard.out" | while IFS="${TAB}" read -r _e _s _nt _est _ser _chain; do
            printf '# shard %s/%s: %s tests, estimate %s s (serial %s s, longest group chain %s s)\n' "${_s}" "${SHARD_N}" "${_nt}" "${_est}" "${_ser}" "${_chain}"
        done
        exit 0
    fi
    # keep the tests of this part, in the order of the plan, numbered from 1 again (the runner reads the plan by number)
    grep "^M${TAB}" "${SUITE_TMP}/shard.out" | awk -F"${TAB}" -v i="${SHARD_I}" '$3 == i { print $2 }' > "${SUITE_TMP}/shard.keep"
    awk -v keepfile="${SUITE_TMP}/shard.keep" '
        FILENAME == keepfile { keep[$1] = 1; next }
        { split($0, f, "|"); if (f[1] in keep) { n++; sub(/^[0-9]+\|/, n "|"); print } }
    ' "${SUITE_TMP}/shard.keep" "${PLAN_FILE}" > "${SUITE_TMP}/plan.shard"
    mv "${SUITE_TMP}/plan.shard" "${PLAN_FILE}"
    TOTAL_RUN=$(wc -l < "${PLAN_FILE}" | tr -d ' ')
    _est=$(grep "^E${TAB}" "${SUITE_TMP}/shard.out" | awk -F"${TAB}" -v i="${SHARD_I}" '$2 == i { print $4 }')
    SHARD_NOTE="${SHARD_I}/${SHARD_N}: ${TOTAL_RUN} of ${SELECTED_TOTAL} tests, estimate ${_est} s"
fi

# The run claims its windows before anything is built or run.  (The extra ones only when the one test that uses them is in the plan.)
_extras=0
grep -q '|tests/run_dag_ci_test\.sh|' "${PLAN_FILE}" && _extras=1
if [ "${TOTAL_RUN}" -gt 0 ]; then
    if _claim=$(kari_suite_claim "${KARI_PORT_BASE_GIVEN}" "${JOBS}" "${_extras}"); then
        _was=${KARI_PORT_BASE_MIN}
        KARI_PORT_BASE_MIN=${_claim% *}
        KARI_PORT_EXTRA_BASE=$((KARI_PORT_BASE_MIN + KARI_MAX_JOBS * KARI_PORT_SLOT_SPAN))
        if [ "${_extras}" -eq 1 ]; then
            # (0: none to be had; the sub-tests of run_dag_ci_test.sh then claim their own)
            if [ "${_claim#* }" -gt 0 ]; then KARI_PORT_EXTRA_BASE=${_claim#* }; else unset KARI_PORT_EXTRA_BASE; fi
        fi
        [ "${KARI_PORT_BASE_MIN}" = "${_was}" ] || echo "NOTE: the port windows from ${_was} are held by another run: this one takes those from ${KARI_PORT_BASE_MIN}"
    else
        _claim_rc=$?
        if [ "${_claim_rc}" -eq 2 ] && [ -n "${KARI_PORT_BASE_GIVEN}" ]; then
            echo "${C_RED}ERROR: the port windows from KARI_PORT_BASE_MIN=${KARI_PORT_BASE_GIVEN} are held by a suite or script that runs (${KARI_CLAIM_DIR}): give another number${C_RESET}" >&2
            exit 1
        elif [ "${_claim_rc}" -eq 2 ]; then
            echo "WARNING: no free port windows in ${KARI_CLAIM_DIR}: those from ${KARI_PORT_BASE_MIN} are used, another run may share their ports" >&2
        else
            echo "WARNING: the port windows are not claimed ($(kari_window_problem)): another run may share their ports" >&2
        fi
    fi
fi

# The highest port a test binds: the end of the extra windows (the fixed and PID-derived ports of the scripts stay below 57000 with the
# default KARI_PORT_BASE_MIN).  An ephemeral range that starts at or below it lets a client's source port be a test server's port: the client
# connects to itself and reads back its own query (CI flake row 85).  The CI VMs move the range up (tests/ci_portrange.sh); elsewhere it is
# said here, not changed.
KARI_TEST_PORT_MAX=$((KARI_PORT_BASE_MIN + (KARI_MAX_JOBS + 8) * KARI_PORT_SLOT_SPAN - 1))
[ "$KARI_TEST_PORT_MAX" -lt 56999 ] && KARI_TEST_PORT_MAX=56999
_eph_first=$(sysctl -n net.inet.ip.portrange.first 2>/dev/null || true)
case "$_eph_first" in
    ''|*[!0-9]*) ;;
    *) if [ "$_eph_first" -le "$KARI_TEST_PORT_MAX" ]; then
           echo "WARNING: net.inet.ip.portrange.first is $_eph_first, at or below the highest test port ($KARI_TEST_PORT_MAX): a client's source port can be a test server's port (a self-connect that reads back its own query, CI flake row 85); the CI VMs set it to 60000 (tests/ci_portrange.sh)" >&2
       fi ;;
esac

# Clean environment before starting suite
cleanup_stale_processes

# Build binaries if missing
if [ ! -x "./karidns" ] || [ ! -x "./dag" ] || [ ! -x "./karicheck" ] || [ ! -x "./karictl" ]; then
    echo "${C_CYAN}==> Building core binaries (make all)...${C_RESET}"
    as_user "make all" >/dev/null 2>&1 || {
        echo "${C_RED}ERROR: 'make all' failed to build binaries.${C_RESET}" >&2
        exit 1
    }
fi

echo "${C_BOLD}======================================================================${C_RESET}"
echo "${C_BOLD}             KariDNS Automated Test Suite Runner${C_RESET}"
echo "${C_BOLD}======================================================================${C_RESET}"
[ -n "${SELECTED_CATEGORIES}" ] && echo "  Category Filter : ${C_CYAN}${SELECTED_CATEGORIES}${C_RESET}"
[ -n "${NAME_FILTER}" ]        && echo "  Name Filter     : ${C_CYAN}${NAME_FILTER}${C_RESET}"
[ -n "${EXCLUDE_LIST}" ]       && echo "  Excluded        : ${C_CYAN}${EXCLUDE_LIST}${C_RESET}"
[ "${QUICK_MODE}" -eq 1 ]      && echo "  Mode            : ${C_YELLOW}Quick Mode${C_RESET}"
echo "  Jobs            : ${C_CYAN}${JOBS}${C_RESET}"
# the kernel values that decide whether a datagram on loopback is lost under the load of the parallel tests (CI flake rows 9, 26, 34): printed once,
# so that a log of the 14.4 and the 15.1 VMs can be compared (an empty value: no such sysctl on this system)
command -v sysctl > /dev/null 2>&1 && echo "  Kernel (UDP)    : ${C_CYAN}$(uname -r 2>/dev/null) hw.ncpu=$(sysctl -n hw.ncpu 2>/dev/null) kern.ipc.maxsockbuf=$(sysctl -n kern.ipc.maxsockbuf 2>/dev/null) net.inet.udp.recvspace=$(sysctl -n net.inet.udp.recvspace 2>/dev/null) net.local.dgram.recvspace=$(sysctl -n net.local.dgram.recvspace 2>/dev/null) net.inet.ip.intr_queue_maxlen=$(sysctl -n net.inet.ip.intr_queue_maxlen 2>/dev/null) intr_queue_drops=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null) net.isr.dispatch=$(sysctl -n net.isr.dispatch 2>/dev/null) net.isr.maxthreads=$(sysctl -n net.isr.maxthreads 2>/dev/null) net.isr.defaultqlimit=$(sysctl -n net.isr.defaultqlimit 2>/dev/null)${C_RESET}"
[ -n "${SHARD_NOTE}" ]         && echo "  Shard           : ${C_CYAN}${SHARD_NOTE}${C_RESET}"
[ "${PG_CLUSTERS}" -eq 1 ]      && echo "  PostgreSQL      : ${C_CYAN}one cluster per slot (--pg-clusters; the group pg is dropped)${C_RESET}"
echo ""

# --pg-clusters: an error (no initdb, a cluster that does not start) ends the run here, before any test
[ "${PG_CLUSTERS}" -eq 1 ] && pg_clusters_start

START_TIME=$(date +%s 2>/dev/null || perl -e 'print time')

# A build that fails must not look like a test that was not there (a unit test binary that did not compile was SKIP "binary not found", and the suite passed).
# The unit test binaries of the plan (the registered bin tests that are selected, so a shard builds its own) are made here; the build log of each goes to
# tests/.test_logs/build_<name>.log, and one that failed leaves its exit status in BUILD_FAIL_DIR/<name>: run_job() reports FAIL with the log for it.  A target that
# builds nothing and exits 0 (test_db_pgsql without libpq: "SKIP: libpq is not installed") is the environment's own SKIP, and stays one.  Not with --asan:
# make unit-test-bins-asan builds those, and a missing -asan binary is a FAIL in run_job().
BUILD_FAIL_DIR="${SUITE_TMP}/build_fail"
mkdir -p "${BUILD_FAIL_DIR}"
if [ "${ASAN_UNITS}" -eq 0 ]; then
    _unit_bins=$(awk -F'|' '$3 == "bin" { print $4 }' "${PLAN_FILE}")
    if [ -n "${_unit_bins}" ]; then
        echo "${C_CYAN}==> Ensuring unit test binaries are built...${C_RESET}"
        for _b in ${_unit_bins}; do
            [ -x "./${_b}" ] && continue
            as_user "make ${_b}" > "${LOG_DIR}/build_${_b}.log" 2>&1
            _brc=$?
            if [ "${_brc}" -ne 0 ]; then
                echo "${_brc}" > "${BUILD_FAIL_DIR}/${_b}"
                echo "${C_RED}BUILD FAILED: make ${_b} (exit ${_brc}); the test fails; log: tests/.test_logs/build_${_b}.log${C_RESET}" >&2
            else
                rm -f "${LOG_DIR}/build_${_b}.log"
            fi
        done
    fi
fi

SUMMARY_FILE="${LOG_DIR}/summary.tsv"
# The times of the previous run order this one (longest first, see below).  Clear SUMMARY_FILE before helper builds so an early exit never leaves a stale summary behind.
PREV_SUMMARY="${SUITE_TMP}/prev_summary.tsv"
if [ -f "${SUMMARY_FILE}" ]; then
    cp "${SUMMARY_FILE}" "${PREV_SUMMARY}" 2>/dev/null || : > "${PREV_SUMMARY}"
else
    : > "${PREV_SUMMARY}"
fi
rm -f "${SUMMARY_FILE}"

# build_helper NAME COMMAND: a helper that server/DB shell tests use but only a few Makefile targets build (DB tests SKIP their parts without it).
# Built only when the plan selects at least one non-dag shell test, so unit-only or dag-only runs do not require FreeBSD/DB helpers; when needed, a build
# failure is an error and stops the run before any test, like a failed `make all`.
build_helper() {
    _bh_log="${LOG_DIR}/build_$1.log"
    if as_user "$2" > "${_bh_log}" 2>&1; then
        rm -f "${_bh_log}"
        return 0
    fi
    echo "${C_RED}ERROR: '$2' failed; the tests that use $1 would SKIP their parts, so the run stops here.  Build log ${_bh_log}, its last lines:${C_RESET}" >&2
    tail -n 25 "${_bh_log}" | sed 's/^/    /' >&2
    exit 1
}

if awk -F'|' '$3 == "sh" && $2 != "dag" { found=1; exit } END { exit !found }' "${PLAN_FILE}"; then
    # Test helpers that several DB tests use but only run_db_dump_test.sh builds: built
    # here, before any test starts, or the tests running next to it SKIP their DB parts
    # (as the user who ran sudo, like run_db_dump_test.sh)
    for _h in zone2sql zone2kdb; do
        [ -x "tests/db/${_h}" ] && continue
        build_helper "${_h}" "make ${_h}"
    done
    # karidns-dbloader with the drivers CI builds: sqlite3 and, when libpq is installed (pkg-config or pg_config, as the Makefile looks), postgresql.  A plain
    # make builds sqlite3 only and every PostgreSQL test SKIPped without a word.  KARIDNS_DB_DRIVERS overrides (a loader with exactly those drivers is wanted).
    if [ -n "${KARIDNS_DB_DRIVERS:-}" ]; then _dbd="${KARIDNS_DB_DRIVERS}"
    elif { pkg-config --exists libpq || pg_config --version; } >/dev/null 2>&1; then _dbd="sqlite3 postgresql"
    else _dbd="sqlite3"; fi
    _dbh=$(./karidns-dbloader --drivers 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')
    [ "${_dbh}" = "${_dbd}" ] || build_helper karidns-dbloader "make karidns-dbloader DB_DRIVERS='${_dbd}'"
    # karidns-zone (0.6.0): the command line of the ZoneImporter / ZoneExporter, with the drivers of the loader (its --version lists them)
    _zd=$(./karidns-zone --version 2>/dev/null | sed -n 's/.*(drivers: \(.*\))/\1/p' | tr -d ',')
    [ "${_zd}" = "${_dbd}" ] || build_helper karidns-zone "make karidns-zone DB_DRIVERS='${_dbd}'"
    # the stand-in for the Backend on both loader streams (run_db_fetch_test.sh); it SKIPs without it
    [ -x ./fetch_backend ] || build_helper fetch_backend "make fetch_backend"
    # the hostile loader (run_db_hostile_loader_test.sh, run_db_loader_lifecycle_test.sh part 2): a loader that sends bad zone images, made with the zone parser
    [ -x ./fake_dbloader ] || build_helper fake_dbloader "make fake_dbloader"
    # karidns with the test-only karictl evict (run_db_park_test.sh, run_xfr_dispatch_fault_test.sh): ./karidns has it in the instrumented build of `make coverage`, else ./karidns-evict
    grep -q 'no such zone in memory' ./karidns 2>/dev/null || [ -x ./karidns-evict ] || build_helper karidns-evict "make karidns-evict"
    # karidns with a helper program that only this test has (run_child_sup_test.sh), and the program
    if grep -q 'run_child_sup_test' "${PLAN_FILE}"; then
        [ -x ./test_child_sup ] || build_helper test_child_sup "make test_child_sup"
        [ -x ./karidns-childtest ] || build_helper karidns-childtest "make karidns-childtest"
    fi
fi

touch "${SUMMARY_FILE}"
SKIP_LINES_FILE="${LOG_DIR}/skip_lines.tsv"

# The SKIP lines of a test's log: the forms the tests print ("SKIP: why", "[SKIP] why", "Test: x ... SKIP (why)", a line that starts with SKIP,
# "Skipping ...", "# SKIP" of node --test).  Not "(SKIP without ...)" of a description, not the counts ("=== SKIPPED", "2 skipped"): the lines with the reasons say it
SKIP_RE='SKIP(:|\]| \()|^[[:space:]]*SKIP([^A-Za-z_=]|$)|(^|[^A-Za-z])Skipping |#[[:space:]]*SKIP'
# skip_lines LOG: every SKIP line, without leading blanks and "=", '|' made '/' (the field separator of summary.tsv), at most 200 characters
skip_lines() {
    grep -E "${SKIP_RE}" "$1" 2>/dev/null | sed 's/^[ =]*//' | tr '|' '/' | cut -c1-200
}
# skip_unexpected TEST LINES_FILE: the lines that no entry "<TEST><TAB><ERE>" of --skip-allow matches (all of them without --skip-allow)
skip_unexpected() {
    if [ -z "${SKIP_ALLOW}" ]; then cat "$2"; return 0; fi
    awk -F'\t' -v t="$1" '!/^#/ && $1 == t && $2 != "" { print $2 }' "${SKIP_ALLOW}" > "$2.allow"
    if [ -s "$2.allow" ]; then grep -v -E -f "$2.allow" "$2"; else cat "$2"; fi
    return 0
}

# run_job INDEX SLOT: run test INDEX of the plan in slot SLOT; the result line
# (the line of summary.tsv) goes to ${RES_DIR}/INDEX.res.  Runs in a subshell
# when started in the background.
run_job() {
    _ji="$1"
    _jslot="$2"
    _jline=$(sed -n "${_ji}p" "${PLAN_FILE}")
    IFS='|' read -r _jx _cat _type _cmd _mode _desc <<EOF
${_jline}
EOF
    _log="${LOG_DIR}/test_${_ji}.log"
    rm -f "${_log}"

    KARI_SLOT="${_jslot}"
    KARI_PORT_BASE=$((KARI_PORT_BASE_MIN + _jslot * KARI_PORT_SLOT_SPAN))
    KARI_TMP="${SUITE_TMP}/s${_jslot}"
    KARI_JOB_ID="kj${_ji}x"
    export KARI_SLOT KARI_PORT_BASE KARI_TMP KARI_JOB_ID
    # --pg-clusters: the server of this slot (overrides the environment; a slot runs one test at a time, so no two tests share it).  dbname: pg_lib.sh and the
    # tests add their own database to it (the last dbname of a conninfo wins)
    if [ "${PG_CLUSTERS}" -eq 1 ]; then
        KARIDNS_TEST_PG="host=127.0.0.1 port=$((KARI_PORT_BASE + 999)) user=postgres dbname=postgres"
        export KARIDNS_TEST_PG
    fi
    reset_slot_tmp "${_jslot}"

    # the tests of the loopback aliases: one run of the host at a time (the wait is no part of the test's time or time limit).
    # the "serial" tests that add one are named here (run_suite_build_failure_test.sh looks that none is left out)
    _alias=""
    case "${_mode}:${_cmd}" in
        group:*alias*:*|*:tests/run_udp_router_split_test.sh|*:tests/run_notify_source_test.sh|*:tests/run_db_k6_starting_test.sh) _alias="${SUITE_TMP}/alias${_jslot}"; kari_alias_lock "${_alias}" ;;
    esac

    T_START=$(date +%s 2>/dev/null || perl -e 'print time')
    _status="PASS"
    _exit_code=0
    _skip_reason=""

    if [ "${_type}" = "bin" ]; then
        if [ "${ASAN_UNITS}" -eq 1 ]; then
            # like make unit-tests-asan: the -asan build under the watchdog, UBSan findings fatal.  A missing binary is a FAIL here (the
            # build step must have made it), not a SKIP: a run without its sanitizer builds must not pass
            if [ ! -x "./${_cmd}-asan" ]; then
                _status="FAIL"
                _exit_code=127
                echo "binary ./${_cmd}-asan not found (make unit-test-bins-asan)" > "${_log}"
            else
                set -- env "ASAN_OPTIONS=detect_leaks=${UT_ASAN_LEAKS:-0}:abort_on_error=0:print_summary=1" "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1" \
                    sh tests/run_unit_with_watchdog.sh "$(ut_limit "${_cmd}")" "./${_cmd}-asan"
            fi
        elif [ ! -x "./${_cmd}" ]; then
            if [ -f "${BUILD_FAIL_DIR}/${_cmd}" ]; then
                # make ${_cmd} failed (the build step above): a test that cannot be built is a failure with the build log, not a test that was not there
                _status="FAIL"
                _exit_code=$(cat "${BUILD_FAIL_DIR}/${_cmd}")
                { echo "*** FAIL: ./${_cmd} did not build: make ${_cmd} exited with ${_exit_code}.  Build log (tests/.test_logs/build_${_cmd}.log):"
                  cat "${LOG_DIR}/build_${_cmd}.log" 2>/dev/null; } > "${_log}"
            else
                # the build succeeded and made no binary (test_db_pgsql without libpq): the environment's SKIP
                _status="SKIP"
                _skip_reason="binary ./${_cmd} not found"
            fi
        else
            set -- "./${_cmd}"
        fi
    else
        if [ ! -f "${_cmd}" ]; then
            # a registered script that is not in the tree is an error of the registry or of the checkout, not something the environment lacks
            _status="FAIL"
            _exit_code=127
            echo "*** FAIL: script ${_cmd} is registered but not found" > "${_log}"
        else
            set -- sh "${_cmd}"
        fi
    fi

    if [ "${_status}" = "PASS" ]; then
        [ -z "${_alias}" ] || set -- env "KARI_ALIAS_LOCKED=${KARI_ALIAS_LOCK}" "$@"
        if [ "${VERBOSE}" -eq 1 ]; then
            "$@" 2>&1 | tee "${_log}"
            _exit_code=$?
        elif [ "${JOBS}" -gt 1 ] || [ "${TEST_TIMEOUT}" -gt 0 ]; then
            # own session: the cleanup below reaches only what this test started.  --test-timeout: the session leader waits for the test and, after
            # TEST_TIMEOUT seconds, notes it in the log, sends SIGTERM to the whole group (not to itself), SIGKILL to the test 10 s later, and exits 124
            # (kill_group below takes what is left); a hung test then fails with its log instead of holding the job until the CI timeout
            if [ "${TEST_TIMEOUT}" -gt 0 ]; then
                perl -MPOSIX -e 'my $t = shift; POSIX::setsid(); $SIG{INT} = $SIG{QUIT} = "DEFAULT"; $| = 1;
                    my $pid = fork(); exit 127 unless defined $pid;
                    if (!$pid) { exec @ARGV or exit 127 }
                    $SIG{ALRM} = sub { print "\n*** TIMEOUT: still running after $t s; its process group is stopped\n"; $SIG{TERM} = "IGNORE";
                                       kill "TERM", -$$; sleep 10; kill "KILL", $pid; waitpid($pid, 0); exit 124 };
                    alarm $t; waitpid($pid, 0); exit(($? & 127) ? 128 + ($? & 127) : $? >> 8)' "${TEST_TIMEOUT}" "$@" </dev/null > "${_log}" 2>&1 &
            else
                perl -MPOSIX -e 'POSIX::setsid(); $SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec @ARGV or exit 127' "$@" </dev/null > "${_log}" 2>&1 &
            fi
            _tpid=$!
            echo "${_tpid}" > "${RES_DIR}/${_ji}.pgid"
            wait "${_tpid}"
            _exit_code=$?
            kill_group "${_tpid}"
            kill_job_leftovers "${KARI_JOB_ID}"
        else
            "$@" > "${_log}" 2>&1
            _exit_code=$?
        fi
        [ ${_exit_code} -ne 0 ] && _status="FAIL"
        # A test that SKIPs a part (no PostgreSQL driver in the loader, no PostgreSQL server, ...) and exits 0 is a PASS; all its SKIP lines are kept
        # (the summary lists them), the first one and their number are the note of the PASS, so that a run which silently lost its PostgreSQL tests shows it.
        if [ "${_status}" = "PASS" ] && [ -f "${_log}" ]; then
            skip_lines "${_log}" > "${RES_DIR}/${_ji}.skips"
            _nskip=$(wc -l < "${RES_DIR}/${_ji}.skips" | tr -d ' ')
            if [ "${_nskip}" -gt 0 ]; then
                _skip_reason=$(head -n 1 "${RES_DIR}/${_ji}.skips" | cut -c1-150)
                [ "${_nskip}" -gt 1 ] && _skip_reason="${_skip_reason} (+$((_nskip - 1)) more)"
            fi
            # --fail-on-skip (CI): a skipped part is a failure; --skip-allow: one that the list does not allow
            if [ "${FAIL_ON_SKIP}" -eq 1 ] || [ -n "${SKIP_ALLOW}" ]; then
                skip_unexpected "${_cmd}" "${RES_DIR}/${_ji}.skips" > "${RES_DIR}/${_ji}.bad"
                if [ -s "${RES_DIR}/${_ji}.bad" ]; then
                    _status="FAIL"
                    _exit_code=98
                    { echo "*** FAIL: ${SKIP_ALLOW:+--skip-allow ${SKIP_ALLOW}: }the test skipped a part; the SKIP lines${SKIP_ALLOW:+ the list does not allow}:"
                      sed 's/^/    /' "${RES_DIR}/${_ji}.bad"; } >> "${_log}"
                fi
            fi
        fi
    fi
    # a test that did not run at all (no binary, no script): with --fail-on-skip, or --skip-allow without an entry that allows its reason, a failure
    if [ "${_status}" = "SKIP" ] && { [ "${FAIL_ON_SKIP}" -eq 1 ] || [ -n "${SKIP_ALLOW}" ]; }; then
        printf 'SKIP: %s\n' "${_skip_reason}" > "${RES_DIR}/${_ji}.skips"
        if [ -n "$(skip_unexpected "${_cmd}" "${RES_DIR}/${_ji}.skips")" ]; then
            _status="FAIL"
            _exit_code=98
            echo "*** FAIL: the test did not run (${_skip_reason})${SKIP_ALLOW:+ and --skip-allow ${SKIP_ALLOW} does not allow it}" > "${_log}"
        fi
    fi
    [ -z "${_alias}" ] || kari_alias_unlock "${_alias}"
    _desc=$(printf '%s' "${_desc}" | tr '|' '/')   # '|' is the field separator of summary.tsv (a description with "rows|summary" moved the columns)

    T_END=$(date +%s 2>/dev/null || perl -e 'print time')
    T_ELAPSED=$((T_END - T_START))
    reset_slot_tmp "${_jslot}"

    echo "${_status}|${_cmd}|${_cat}|${T_ELAPSED}|${_exit_code}|${_desc}|${_skip_reason}" > "${RES_DIR}/${_ji}.tmp"
    mv "${RES_DIR}/${_ji}.tmp" "${RES_DIR}/${_ji}.res"
}

# print_result INDEX: the line of the test (and the tail of its log if it failed)
# Returns 1 for a FAIL.
print_result() {
    _pi="$1"
    IFS='|' read -r _status _cmd _cat T_ELAPSED _exit_code _desc _skip_reason < "${RES_DIR}/${_pi}.res"
    if [ "${_status}" = "PASS" ]; then
        printf "  [ ${C_GREEN}PASS${C_RESET} ] %-42s (${T_ELAPSED}s) ${C_WHITE}%s${C_RESET}\n" "${_cmd}" "${_desc}"
        [ -n "${_skip_reason}" ] && printf "           ${C_YELLOW}^ part skipped: %s${C_RESET}\n" "${_skip_reason}"
    elif [ "${_status}" = "SKIP" ]; then
        printf "  [ ${C_YELLOW}SKIP${C_RESET} ] %-42s (${_skip_reason})\n" "${_cmd}"
    else
        printf "  [ ${C_RED}FAIL${C_RESET} ] %-42s (${T_ELAPSED}s) ${C_RED}%s (Exit: ${_exit_code})${C_RESET}\n" "${_cmd}" "${_desc}"
        # the failed checks first (with the two lines after each, where many tests print the details): a test that dumps its server logs
        # when it fails pushes them out of the tail.  "FAIL:", "[FAIL]" and "  FAIL name" (about 25 tests print that one)
        if [ "${FULL_LOG}" -eq 1 ]; then
            echo "  ${C_RED}------------------------- [ Full Log: ${_cmd} ] -------------------------${C_RESET}"
            head -n 2000 "${LOG_DIR}/test_${_pi}.log" | sed 's/^/    /'
            [ "$(wc -l < "${LOG_DIR}/test_${_pi}.log")" -gt 2000 ] && echo "    ... (log cut at 2000 lines; tail below)" && tail -n 25 "${LOG_DIR}/test_${_pi}.log" | sed 's/^/    /'
            echo "  ${C_RED}----------------------------------------------------------------------------------${C_RESET}"
            return 1
        fi
        if grep -Eq '^ *(FAIL:|\[FAIL\]|FAIL )' "${LOG_DIR}/test_${_pi}.log"; then
            echo "  ${C_RED}------------------------- [ Failed checks: ${_cmd} ] -------------------------${C_RESET}"
            grep -E -A2 '^ *(FAIL:|\[FAIL\]|FAIL )' "${LOG_DIR}/test_${_pi}.log" | head -n 30 | sed 's/^/    /'
        fi
        echo "  ${C_RED}------------------------- [ Error Log Tail: ${_cmd} ] -------------------------${C_RESET}"
        tail -n 25 "${LOG_DIR}/test_${_pi}.log" | sed 's/^/    /'
        echo "  ${C_RED}----------------------------------------------------------------------------------${C_RESET}"
        return 1
    fi
    return 0
}

# write_summary: summary.tsv in registration order, whatever the finishing order
write_summary() {
    : > "${SUMMARY_FILE}"
    : > "${SKIP_LINES_FILE}"
    _wi=1
    while [ "${_wi}" -le "${TOTAL_RUN}" ]; do
        [ -f "${RES_DIR}/${_wi}.res" ] && cat "${RES_DIR}/${_wi}.res" >> "${SUMMARY_FILE}"
        # every SKIP line of every test, "<test><TAB><line>" (the summary lists them; summary.tsv keeps the first one as the note)
        if [ -s "${RES_DIR}/${_wi}.skips" ]; then
            _wc=$(cut -d'|' -f2 "${RES_DIR}/${_wi}.res")
            sed "s|^|${_wc}	|" "${RES_DIR}/${_wi}.skips" >> "${SKIP_LINES_FILE}"
        fi
        _wi=$((_wi + 1))
    done
}

abort_on_failure() {
    kill_running_groups
    write_summary
    echo ""
    echo "${C_BG_RED} ABORT ${C_RESET} Test failure encountered with --stop-on-failure. Stopping."
    cleanup_stale_processes
    exit 1
}

# order_file MODE: the tests of MODE, one per line.  MODE "all": plan indexes
# in registration order.  MODE "serial": plan indexes of the serial tests.
# MODE "par": "index|group" of the par tests and of the tests of an exclusive
# group (group empty for par), longest first (LPT: the long tests, group members
# included, start first, so none is left running alone at the end) by the times
# of the previous summary.tsv; tests it does not know count as 10 s (with --shard:
# the times of tests/suite_durations.tsv first, a fresh checkout has no summary);
# without either: registration order.
order_file() {
    ORDER_DURATIONS=/dev/null
    [ -n "${SHARD}" ] && ORDER_DURATIONS="${SHARD_DURATIONS}"
    if [ "$1" = "all" ]; then
        cut -d'|' -f1 "${PLAN_FILE}"
    elif [ "$1" = "serial" ]; then
        awk -F'|' '$5 == "serial" { print $1 }' "${PLAN_FILE}"
    else
        awk -F'|' '
            # FILENAME, not NR == FNR: the previous summary may be empty (a fresh
            # tree), and then NR == FNR would hold for the plan too
            FILENAME == ARGV[1] { if ($4 ~ /^[0-9]+$/) t[$2] = $4; next }
            FILENAME == ARGV[2] { if (split($0, u2, "\t") >= 2 && u2[1] !~ /^#/ && u2[2] ~ /^[0-9]+$/) u[u2[1]] = u2[2]; next }
            $5 == "par" || $5 ~ /^group:/ {
                g = ""
                if ($5 ~ /^group:/) { g = substr($5, 7); gsub(/[^A-Za-z0-9+]/, "_", g) }
                print ((($4 in t) ? t[$4] : (($4 in u) ? u[$4] : 10)) + 0) "|" $1 "|" g
            }
        ' "${PREV_SUMMARY}" "${ORDER_DURATIONS}" "${PLAN_FILE}" | sort -t'|' -k1,1nr -k2,2n | cut -d'|' -f2,3
    fi
}

# run_sequential ORDER: one test at a time, in slot 0, by-name cleanup before
# each (nothing else runs, so that is safe)
run_sequential() {
    for _qi in $(cat "$1"); do
        cleanup_stale_processes
        SLOT_IDX_0="${_qi}"
        run_job "${_qi}" 0
        SLOT_IDX_0=""
        if ! print_result "${_qi}"; then
            [ "${STOP_ON_FAILURE}" -eq 1 ] && abort_on_failure
        fi
    done
}

# grp_busy GROUPS: success when a test of one of the groups (NAME or NAME+NAME)
# runs; grp_set GROUPS VALUE marks / unmarks them.
grp_busy() {
    [ -n "$1" ] || return 1
    for _g in $(echo "$1" | tr '+' ' '); do
        eval "_gr=\${GRP_RUN_${_g}:-}"
        [ -n "${_gr}" ] && return 0
    done
    return 1
}

grp_set() {
    [ -n "$1" ] || return 0
    for _g in $(echo "$1" | tr '+' ' '); do eval "GRP_RUN_${_g}='$2'"; done
}

# pick_next ORDER: "index|group" of the first test of the queue that has not
# started and may start now: a test of an exclusive group waits while another
# test of its group runs (GRP_RUN_<group>).
pick_next() {
    while IFS='|' read -r _pi _pg; do
        [ -f "${SUITE_TMP}/started.${_pi}" ] && continue
        if grp_busy "${_pg}"; then continue; fi
        echo "${_pi}|${_pg}"
        return 0
    done < "$1"
    return 1
}

# run_parallel ORDER: up to JOBS tests at a time, one slot each.  The queue is
# longest first; whichever slot frees up takes the first test that may start
# (tests of one exclusive group run one at a time, next to the others).  No
# by-name cleanup here: it would stop the servers of the other tests.
run_parallel() {
    _remaining=$(wc -l < "$1" | tr -d ' ')
    _running=0
    _s=0
    while [ "${_s}" -lt "${JOBS}" ]; do
        eval "SLOT_PID_${_s}=''; SLOT_IDX_${_s}=''; SLOT_GRP_${_s}=''"
        _s=$((_s + 1))
    done
    while [ "${_remaining}" -gt 0 ] || [ "${_running}" -gt 0 ]; do
        # fill the free slots
        _s=0
        while [ "${_s}" -lt "${JOBS}" ] && [ "${_remaining}" -gt 0 ]; do
            eval "_sp=\${SLOT_PID_${_s}}"
            if [ -z "${_sp}" ]; then
                _pick=$(pick_next "$1") || break
                _qi="${_pick%%|*}"
                _qg="${_pick#*|}"
                : > "${SUITE_TMP}/started.${_qi}"
                grp_set "${_qg}" 1
                eval "SLOT_IDX_${_s}='${_qi}'; SLOT_GRP_${_s}='${_qg}'"
                run_job "${_qi}" "${_s}" &
                eval "SLOT_PID_${_s}=$!"
                _running=$((_running + 1))
                _remaining=$((_remaining - 1))
            fi
            _s=$((_s + 1))
        done
        # collect the finished ones
        _done=0
        _s=0
        while [ "${_s}" -lt "${JOBS}" ]; do
            eval "_sp=\${SLOT_PID_${_s}}; _qi=\${SLOT_IDX_${_s}}; _qg=\${SLOT_GRP_${_s}}"
            if [ -n "${_sp}" ] && [ -f "${RES_DIR}/${_qi}.res" ]; then
                wait "${_sp}" 2>/dev/null || true
                eval "SLOT_PID_${_s}=''; SLOT_IDX_${_s}=''; SLOT_GRP_${_s}=''"
                grp_set "${_qg}" ""
                _running=$((_running - 1))
                _done=1
                if ! print_result "${_qi}"; then
                    [ "${STOP_ON_FAILURE}" -eq 1 ] && abort_on_failure
                fi
            fi
            _s=$((_s + 1))
        done
        [ "${_done}" -eq 1 ] || sleep 0.2
    done
}

if [ "${JOBS}" -le 1 ]; then
    # today's behaviour: registration order, by-name cleanup before each test
    order_file all > "${SUITE_TMP}/order.all"
    run_sequential "${SUITE_TMP}/order.all"
else
    order_file par > "${SUITE_TMP}/order.par"
    order_file serial > "${SUITE_TMP}/order.serial"
    _queued=$(cat "${SUITE_TMP}/order.par" "${SUITE_TMP}/order.serial" | wc -l | tr -d ' ')
    if [ "${_queued}" -ne "${TOTAL_RUN}" ]; then
        echo "${C_RED}ERROR: ${_queued} of ${TOTAL_RUN} selected tests were queued (runner bug)${C_RESET}" >&2
        exit 1
    fi
    cleanup_stale_processes
    run_parallel "${SUITE_TMP}/order.par"
    # serial tests: alone on the host, one by one, with the by-name cleanup
    run_sequential "${SUITE_TMP}/order.serial"
fi

write_summary
cleanup_stale_processes

# every selected test must have a result: a test that never ran must not let the suite pass
_results=$(wc -l < "${SUMMARY_FILE}" | tr -d ' ')
if [ "${TOTAL_RUN}" -gt 0 ] && [ "${_results}" -ne "${TOTAL_RUN}" ]; then
    echo "${C_RED}ERROR: ${_results} results for ${TOTAL_RUN} selected tests (runner bug)${C_RESET}" >&2
    exit 1
fi

if [ ! -f "${SUMMARY_FILE}" ] || [ ! -s "${SUMMARY_FILE}" ]; then
    echo "${C_YELLOW}No matching tests found for execution.${C_RESET}"
    gui_note
    exit 0
fi

TOTAL_COUNT=0
PASSED_COUNT=0
FAILED_COUNT=0
SKIPPED_COUNT=0
FAILED_TESTS=""
PARTLY_SKIPPED_COUNT=0   # passed with a SKIP line

while IFS='|' read -r _s _c _cat _t _code _d _skip_r; do
    [ -z "${_s}" ] && continue
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    case "${_s}" in
        PASS) PASSED_COUNT=$((PASSED_COUNT + 1)); [ -z "${_skip_r}" ] || PARTLY_SKIPPED_COUNT=$((PARTLY_SKIPPED_COUNT + 1)) ;;
        FAIL) FAILED_COUNT=$((FAILED_COUNT + 1)); FAILED_TESTS="${FAILED_TESTS:+${FAILED_TESTS} }${_c}" ;;
        SKIP) SKIPPED_COUNT=$((SKIPPED_COUNT + 1)) ;;
    esac
done < "${SUMMARY_FILE}"

# The checks the tests of this run counted: the sum of their "N checks, M failed" lines (the unit tests and some scripts print them; a test with
# several parts prints one per part), from the logs this run wrote.  The same tests give the same sum, so a CI change that drops a test or a part of
# one shows here even when every test passes (the logs of a passing test are not printed).
CHECK_SUM=$(find "${LOG_DIR}" -name 'test_*.log' -newer "${SUITE_TMP}/start_stamp" -exec cat {} + 2>/dev/null |
    grep -a -o -E '(^|[^0-9])[0-9]+ checks, [0-9]+ failed' | tr -cs '0-9\n' ' ' |
    awk '{ s += $1; n++ } END { printf "%d %d", s, n }')
CHECK_TOTAL=${CHECK_SUM% *}
CHECK_LINES=${CHECK_SUM#* }

# KARI_SUITE_STATUS=<file>: the counts are written there once every test has run, so a caller that ignores the exit status (make
# coverage-run) can tell a suite that finished, with or without failing tests, from one that stopped before running them (the file is missing).
if [ -n "${KARI_SUITE_STATUS:-}" ]; then
    printf 'total=%d passed=%d failed=%d skipped=%d\nfailed_tests=%s\ngui_not_run=%d\nshard=%d/%d\nselected=%d\npartly_skipped=%d\nchecks=%d\n' "${TOTAL_COUNT}" "${PASSED_COUNT}" "${FAILED_COUNT}" "${SKIPPED_COUNT}" "${FAILED_TESTS}" "${GUI_LEFT_OUT_COUNT}" "${SHARD_I}" "${SHARD_N}" "${SELECTED_TOTAL}" "${PARTLY_SKIPPED_COUNT}" "${CHECK_TOTAL}" >"${KARI_SUITE_STATUS}" ||
        echo "WARN: could not write ${KARI_SUITE_STATUS}" >&2
fi

ROOT_FILES_LIST="${SUITE_TMP}/root_files.txt"
: > "${ROOT_FILES_LIST}"
fix_tree_owner warn "${ROOT_FILES_LIST}"

END_TIME=$(date +%s 2>/dev/null || perl -e 'print time')
TOTAL_DURATION=$((END_TIME - START_TIME))
# (the count at the start is in the line "Kernel (UDP)": packets that the loopback IP queue of the host dropped meanwhile)
LOOPBACK_DROPS=$(sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null) && echo "Loopback IP queue at the end: intr_queue_drops=${LOOPBACK_DROPS}"

echo ""
echo "${C_BOLD}======================================================================${C_RESET}"
echo "${C_BOLD}                     Test Suite Summary Report${C_RESET}"
echo "${C_BOLD}======================================================================${C_RESET}"
printf "  Total Tests Executed : ${C_BOLD}%d${C_RESET}\n" "${TOTAL_COUNT}"
printf "  Passed               : ${C_GREEN}%d${C_RESET}\n" "${PASSED_COUNT}"
if [ "${FAILED_COUNT}" -gt 0 ]; then
    printf "  Failed               : ${C_RED}%d${C_RESET}\n" "${FAILED_COUNT}"
else
    printf "  Failed               : %d\n" "${FAILED_COUNT}"
fi
if [ "${SKIPPED_COUNT}" -gt 0 ]; then
    printf "  Skipped              : ${C_YELLOW}%d${C_RESET}\n" "${SKIPPED_COUNT}"
fi
if [ "${PARTLY_SKIPPED_COUNT}" -gt 0 ]; then
    printf "  Passed, part skipped : ${C_YELLOW}%d${C_RESET} (%d SKIP lines, listed below)\n" "${PARTLY_SKIPPED_COUNT}" "$(wc -l < "${SKIP_LINES_FILE}" | tr -d ' ')"
fi
if [ "${GUI_LEFT_OUT_COUNT}" -gt 0 ]; then
    printf "  Not run (browser)    : ${C_YELLOW}%d${C_RESET} (category gui; --with-gui)\n" "${GUI_LEFT_OUT_COUNT}"
fi
printf "  Checks counted       : %d (%d \"N checks\" lines in the logs of this run)\n" "${CHECK_TOTAL}" "${CHECK_LINES}"
printf "  Total Execution Time : %ds (jobs: %d)\n" "${TOTAL_DURATION}" "${JOBS}"
echo "${C_BOLD}======================================================================${C_RESET}"
if [ -s "${ROOT_FILES_LIST}" ]; then
    echo "${C_YELLOW}WARN: $(wc -l < "${ROOT_FILES_LIST}" | tr -d ' ') root-owned file(s) were left in the tree by the tests (chowned back to ${TREE_USER}; the suite result is not affected):${C_RESET}"
    sed 's/^/  - /' "${ROOT_FILES_LIST}"
fi

if [ "${SKIPPED_COUNT}" -gt 0 ]; then
    echo ""
    echo "${C_YELLOW}Skipped Tests:${C_RESET}"
    while IFS='|' read -r _s _c _cat _t _code _d _skip_r; do
        if [ "${_s}" = "SKIP" ]; then
            printf "  - ${C_YELLOW}%-45s${C_RESET} [Category: %s, Reason: %s]\n" "${_c}" "${_cat}" "${_skip_r:-unknown}"
        fi
    done < "${SUMMARY_FILE}"
fi

if grep -q '^PASS|[^|]*|[^|]*|[^|]*|[^|]*|.*|.' "${SUMMARY_FILE}"; then
    echo ""
    echo "${C_YELLOW}Passed with a skipped part ($(grep -c '^PASS|[^|]*|[^|]*|[^|]*|[^|]*|.*|.' "${SUMMARY_FILE}") tests; every SKIP line of their logs, also in ${SKIP_LINES_FILE}):${C_RESET}"
    while IFS='|' read -r _s _c _cat _t _code _d _skip_r; do
        if [ "${_s}" = "PASS" ] && [ -n "${_skip_r}" ]; then
            printf "  - ${C_YELLOW}%s${C_RESET}\n" "${_c}"
            awk -F'\t' -v t="${_c}" '$1 == t { sub(/^[^\t]*\t/, ""); print "      " $0 }' "${SKIP_LINES_FILE}"
        fi
    done < "${SUMMARY_FILE}"
fi

if [ "${FAILED_COUNT}" -gt 0 ]; then
    echo ""
    echo "${C_RED}Failed Tests:${C_RESET}"
    while IFS='|' read -r _s _c _cat _t _code _d _skip_r; do
        if [ "${_s}" = "FAIL" ]; then
            printf "  - ${C_RED}%-45s${C_RESET} [Category: %s, Exit Code: %s]\n" "${_c}" "${_cat}" "${_code}"
        fi
    done < "${SUMMARY_FILE}"
    gui_note
    echo ""
    echo "${C_BG_RED} FAILURE ${C_RESET} One or more tests failed. Check logs in ${LOG_DIR}."
    exit 1
else
    gui_note
    echo ""
    if [ "${GUI_LEFT_OUT_COUNT}" -gt 0 ]; then
        echo "${C_BG_GREEN} SUCCESS ${C_RESET} All ${TOTAL_COUNT} test cases run passed successfully (${GUI_LEFT_OUT_COUNT} browser test(s) not run)."
    else
        echo "${C_BG_GREEN} SUCCESS ${C_RESET} All ${TOTAL_COUNT} test cases passed successfully!"
    fi
    exit 0
fi

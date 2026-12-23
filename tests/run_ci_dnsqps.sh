#!/bin/sh
# CI step of dnsqps on every platform (Linux, macOS, Windows MinGW; FreeBSD builds it with `make all` and runs the suite): build dnsqps from scratch and fail on
# any compiler warning of its sources (-Wall -Wextra is in the Makefile's CFLAGS), then the unit tests plain and under ASan/UBSan, then the CLI and engine
# test (tests/run_dnsqps_test.sh) and DNS over TLS (tests/run_dnsqps_tls_test.sh).  --no-unit: Windows, which only builds dnsqps and runs the CLI test.
#
# Usage: sh tests/run_ci_dnsqps.sh [--no-unit]
set -u
cd "$(dirname "$0")/.." || exit 1
UNIT=1
[ "${1:-}" = "--no-unit" ] && UNIT=0
# the build log goes to a temporary directory, not into the tree
LOGDIR=$(mktemp -d "${KARI_TMP:-${TMPDIR:-/tmp}}/ci_dnsqps.XXXXXX") || exit 1
LOG="$LOGDIR/dnsqps_build.log"
trap 'rm -rf "$LOGDIR" 2>/dev/null || true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

build() { # make target...: the sources of dnsqps and dnsherd are rebuilt, and a warning in them is a failure
    rm -f tools/dnsqps/dnsqps*.o tools/dnsherd/dnsherd*.o tools/common/dq_*.o tests/test_dnsqps*.o tests/test_dnsherd*.o
    make "$@" > "$LOG" 2>&1 || { cat "$LOG"; echo "FAIL: make $*"; exit 1; }
    cat "$LOG"
    if grep -E '(dnsqps|dnsherd|dq_|dns_tls_mock)[a-z_]*\.c:[0-9]+(:[0-9]+)?: (warning|error)' "$LOG"; then
        echo "FAIL: make $*: warnings in the dnsqps or dnsherd sources (above)"
        exit 1
    fi
}

build dnsqps
if [ "$UNIT" = "1" ]; then
    build test_dnsqps
    ./test_dnsqps || { echo "FAIL: test_dnsqps"; exit 1; }
    build test_dnsqps-asan
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" ./test_dnsqps-asan || { echo "FAIL: test_dnsqps-asan"; exit 1; }
    # the engine and its threads under ASan/UBSan too: the CLI test against dnsqps-asan
    build dnsqps-asan
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" DNSQPS=./dnsqps-asan sh tests/run_dnsqps_test.sh || { echo "FAIL: run_dnsqps_test.sh under ASan"; exit 1; }
    # DNS over TLS, plain and under ASan/UBSan (Windows: no, the TLS server of the test needs POSIX)
    build dns_tls_mock
    sh tests/run_dnsqps_tls_test.sh || exit 1
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" DNSQPS=./dnsqps-asan sh tests/run_dnsqps_tls_test.sh || { echo "FAIL: run_dnsqps_tls_test.sh under ASan"; exit 1; }
fi
build dnsherd
if [ "$UNIT" = "1" ]; then   # (Windows builds dnsherd and asks its version; its test needs signals and a perl server)
    # the loop on poll() (tools/dnsherd/dnsherd_loop.c), which no platform of this step has as its own: built and tested here, then built again without it
    rm -f test_dnsherd
    (CFLAGS="${CFLAGS:-} -DHD_LOOP_POLL"; export CFLAGS; build test_dnsherd) || exit 1
    ./test_dnsherd || { echo "FAIL: test_dnsherd with -DHD_LOOP_POLL"; exit 1; }
    rm -f test_dnsherd
    build test_dnsherd
    ./test_dnsherd || { echo "FAIL: test_dnsherd"; exit 1; }
    build test_dnsherd-asan
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" ./test_dnsherd-asan || { echo "FAIL: test_dnsherd-asan"; exit 1; }
    sh tests/run_dnsherd_test.sh || exit 1
fi
if [ -x ./dnsherd.exe ]; then ./dnsherd.exe --version; else ./dnsherd --version; fi || { echo "FAIL: dnsherd --version"; exit 1; }
[ -x ./dnsqps.exe ] && export DNSQPS=./dnsqps.exe
sh tests/run_dnsqps_test.sh || exit 1
"${DNSQPS:-./dnsqps}" --version || { echo "FAIL: dnsqps --version"; exit 1; }
echo "PASS: dnsqps CI step"

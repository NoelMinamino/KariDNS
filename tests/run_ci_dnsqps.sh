#!/bin/sh
# CI step of dnsqps on every platform (Linux, macOS, Windows MinGW; FreeBSD builds it with `make all` and runs the suite): build dnsqps from scratch and fail on
# any compiler warning of its sources (-Wall -Wextra is in the Makefile's CFLAGS), then the unit tests plain and under ASan/UBSan, then the CLI and engine
# test (tests/run_dnsqps_test.sh) and DNS over TLS (tests/run_dnsqps_tls_test.sh).  --no-unit: Windows, which builds dnsqps, runs the unit test of the clock, the CLI
# test and makes TLS handshakes with the server of the openssl command: tests/dns_tls_mock.c is POSIX only (sockets as file
# descriptors, SIGTERM for its report), so the answers over TLS are tested on the other platforms.
#
# Usage: sh tests/run_ci_dnsqps.sh [--no-unit]
set -u
cd "$(dirname "$0")/.." || exit 1
UNIT=1
[ "${1:-}" = "--no-unit" ] && UNIT=0
# the build log goes to a temporary directory, not into the tree
LOGDIR=$(mktemp -d "${KARI_TMP:-${TMPDIR:-/tmp}}/ci_dnsqps.XXXXXX") || exit 1
LOG="$LOGDIR/dnsqps_build.log"
SPID=""
trap '[ -z "$SPID" ] || kill "$SPID" 2>/dev/null; rm -rf "$LOGDIR" 2>/dev/null || true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP

build() { # make target...: the sources of dnsqps and dnsswarm are rebuilt, and a warning in them is a failure
    rm -f tools/dnsqps/dnsqps*.o tools/dnsswarm/dnsswarm*.o tools/common/dq_*.o tests/test_dnsqps*.o tests/test_dnsswarm*.o test_dq_plat test_dq_plat.exe
    make "$@" > "$LOG" 2>&1 || { cat "$LOG"; echo "FAIL: make $*"; exit 1; }
    cat "$LOG"
    if grep -E '(dnsqps|dnsswarm|dq_|dns_tls_mock)[a-z_]*\.c:[0-9]+(:[0-9]+)?: (warning|error)' "$LOG"; then
        echo "FAIL: make $*: warnings in the dnsqps or dnsswarm sources (above)"
        exit 1
    fi
}

# the clock and the bounded wait on it, on every platform (Windows has a clock of its own)
build test_dq_plat
if [ -x ./test_dq_plat.exe ]; then ./test_dq_plat.exe; else ./test_dq_plat; fi || { echo "FAIL: test_dq_plat"; exit 1; }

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
# TLS handshakes of dnsqps with `openssl s_server`: the Winsock side of tools/dnsqps/dnsqps_tls.c.  The server (-www, for HTTP) finishes the handshake and answers no query:
# dnsqps ends with 1 (no answer at all) after its [Status] line, or with 2 when the certificate is refused.
tls_smoke() {
    cat > "$LOGDIR/req.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = dnsqps smoke test
[ext]
subjectAltName = DNS:dns.example.test
EOF
    for n in server other; do
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$LOGDIR/req.cnf" -keyout "$LOGDIR/$n.key" -out "$LOGDIR/$n.pem" > "$LOGDIR/req.log" 2>&1 || { cat "$LOGDIR/req.log"; echo "FAIL: openssl req"; return 1; }
    done
    openssl s_server -www -accept 127.0.0.1:0 -cert "$LOGDIR/server.pem" -key "$LOGDIR/server.key" > "$LOGDIR/s_server.log" 2>&1 < /dev/null &
    SPID=$!
    i=0
    until TP=$(sed -n 's/^ACCEPT.*:\([0-9][0-9]*\)[^0-9]*$/\1/p' "$LOGDIR/s_server.log") && [ -n "$TP" ]; do
        i=$((i + 1))
        [ "$i" -le 100 ] || { cat "$LOGDIR/s_server.log"; echo "FAIL: openssl s_server did not start"; return 1; }
        sleep 0.1
    done
    echo "www.example.test A" > "$LOGDIR/q.txt"
    tls_try() { # EXIT PATTERN option...
        _rc=$1; _p=$2; shift 2
        "${DNSQPS:-./dnsqps}" -r -s 127.0.0.1 -p "$TP" --tls -d "$LOGDIR/q.txt" -N 1 -T 1 -c 1 "$@" > "$LOGDIR/tls.out" 2>&1; rc=$?
        [ "$rc" -eq "$_rc" ] && grep -q -- "$_p" "$LOGDIR/tls.out" && return 0
        echo "FAIL: dnsqps --tls $*: exit $rc, expected $_rc and '$_p'"; cat "$LOGDIR/tls.out" "$LOGDIR/s_server.log"
        return 1
    }
    tls_try 1 "TLSv1.3, .*certificate verified for dns.example.test" --tls-ca "$LOGDIR/server.pem" --tls-sni dns.example.test -t 10 || return 1
    tls_try 2 "the certificate is refused: " --tls-ca "$LOGDIR/other.pem" --tls-sni dns.example.test -t 10 || return 1
    tls_try 2 "the certificate is refused: " --tls-ca "$LOGDIR/server.pem" --tls-sni other.example.test -t 10 || return 1
    kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; SPID=""
    echo "ok: TLS handshakes with openssl s_server: verified, another CA, another name"
}

build dnsswarm
if [ "$UNIT" = "1" ]; then   # (Windows builds dnsswarm and asks its version; its test needs signals and a perl server)
    # the loop on poll() (tools/dnsswarm/dnsswarm_loop.c), which no platform of this step has as its own: built and tested here, then built again without it
    rm -f test_dnsswarm
    (CFLAGS="${CFLAGS:-} -DSW_LOOP_POLL"; export CFLAGS; build test_dnsswarm) || exit 1
    ./test_dnsswarm || { echo "FAIL: test_dnsswarm with -DSW_LOOP_POLL"; exit 1; }
    rm -f test_dnsswarm
    build test_dnsswarm
    ./test_dnsswarm || { echo "FAIL: test_dnsswarm"; exit 1; }
    build test_dnsswarm-asan
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" ./test_dnsswarm-asan || { echo "FAIL: test_dnsswarm-asan"; exit 1; }
    sh tests/run_dnsswarm_test.sh || exit 1
fi
if [ -x ./dnsswarm.exe ]; then ./dnsswarm.exe --version; else ./dnsswarm --version; fi || { echo "FAIL: dnsswarm --version"; exit 1; }
[ -x ./dnsqps.exe ] && export DNSQPS=./dnsqps.exe
sh tests/run_dnsqps_test.sh || exit 1
[ "$UNIT" = "1" ] || tls_smoke || exit 1
"${DNSQPS:-./dnsqps}" --version || { echo "FAIL: dnsqps --version"; exit 1; }
echo "PASS: dnsqps CI step"

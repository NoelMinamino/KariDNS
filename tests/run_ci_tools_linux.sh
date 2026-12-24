#!/bin/sh
# run_ci_tools_linux.sh - karidns-zone and karicheck on Linux (the package karidns-tools, packaging/linux/build_webadmin_deb.sh): built with gcc and with clang, a
# warning is a failure, then their command line tests on the gcc build.
#
# Usage: sh tests/run_ci_tools_linux.sh [--no-build]      # --no-build: only the tests, on the ./karidns-zone and ./karicheck that are there
#
# The tree is left with the build the packages want (gcc, --prefix=/usr --sysconfdir=/etc, both database drivers): build_webadmin_deb.sh --no-build packages it.
# The PostgreSQL parts run on a private cluster (initdb of /usr/lib/postgresql/*/bin, 127.0.0.1, stopped at the end).  A SKIP line that
# tests/ci_skip_allow_linux.txt does not name is a failure (the rules of tests/ci_skip_allow.txt).
set -u
cd "$(dirname "$0")/.." || exit 1
. tests/lib_proc.sh
BUILD=1
[ "${1:-}" = "--no-build" ] && BUILD=0
W=$(mktemp -d "${TMPDIR:-/tmp}/ci_tools.XXXXXX") || exit 1
PGBIN=""
cleanup() { [ ! -f "$W/pg/postmaster.pid" ] || "$PGBIN/pg_ctl" -D "$W/pg" -m immediate stop > /dev/null 2>&1; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

if [ $BUILD = 1 ]; then
    for cc in clang gcc; do
        { ./configure --prefix=/usr --sysconfdir=/etc --libexecdir=/usr/libexec --march=none --with-db-drivers="sqlite3 postgresql" --with-idn2=yes CC=$cc && make clean; } > "$W/conf.log" 2>&1 \
            || { tail -20 "$W/conf.log"; echo "FAIL: ./configure CC=$cc"; exit 1; }
        make -j"${JOBS:-2}" karidns-zone karicheck > "$W/build.log" 2>&1 || { tail -40 "$W/build.log"; echo "FAIL: the build with $cc"; exit 1; }
        # (a warning of a source file; "lto-wrapper: warning: using serial compilation" of gcc is about the speed of its link)
        if grep -A6 -E '^[^ :]+[.][ch]:[0-9]+(:[0-9]+)?: warning' "$W/build.log"; then echo "FAIL: warnings with $cc (above)"; exit 1; fi
        echo "OK: karidns-zone and karicheck built with $cc, no warning"
    done
fi
# what the tests compare with: the parser alone (test_zone_text --dump) and the rows of tests/db/zone2sql
make -j"${JOBS:-2}" test_zone_text zone2sql > "$W/build.log" 2>&1 || { tail -20 "$W/build.log"; echo "FAIL: test_zone_text, zone2sql"; exit 1; }

for d in /usr/lib/postgresql/*/bin; do [ -x "$d/initdb" ] && PGBIN=$d; done
if [ -n "$PGBIN" ] && [ "$(id -u)" != 0 ]; then
    PORT=$(kari_port 0 $((20000 + $$ % 20000)))
    "$PGBIN/initdb" -D "$W/pg" -A trust -E UTF8 --locale=C.UTF-8 > "$W/pg.log" 2>&1 \
        && "$PGBIN/pg_ctl" -D "$W/pg" -w -l "$W/pg.log" -o "-p $PORT -c listen_addresses=127.0.0.1 -k $W" start > /dev/null 2>&1 \
        || { tail -5 "$W/pg.log"; echo "FAIL: the private PostgreSQL cluster"; exit 1; }
    KARIDNS_TEST_PG_USER=$(id -un)
    KARIDNS_TEST_PG="host=127.0.0.1 port=$PORT user=$KARIDNS_TEST_PG_USER dbname=postgres"
    PATH=$PGBIN:$PATH
    export KARIDNS_TEST_PG KARIDNS_TEST_PG_USER PATH
fi

# all of them at once: each works in its own directory, and the PostgreSQL ones in databases of their own
FAIL=0
for t in tests/run_karidns_zone_test.sh tests/run_karidns_zone_apply_test.sh tests/run_karidns_zone_idn_test.sh tests/run_karidns_zone_pg_test.sh tests/run_karicheck_*_test.sh; do
    n=$(basename "$t")
    { KARIDNS_TEST_REQUIRE=1 sh "$t" > "$W/$n.log" 2>&1 < /dev/null; echo $? > "$W/$n.rc"; } &
done
wait
for rc in "$W"/*.rc; do
    n=$(basename "$rc" .rc)
    awk -F'\t' -v t="tests/$n" '!/^#/ && $1 == t && $2 != "" { print $2 }' tests/ci_skip_allow_linux.txt > "$W/allow"
    grep -E 'SKIP(:|\]| \()|^[[:space:]]*SKIP([^A-Za-z_=]|$)' "$W/$n.log" | sed 's/^[ =]*//' > "$W/skips"
    if [ -s "$W/allow" ]; then grep -v -E -f "$W/allow" "$W/skips" > "$W/unexpected"; else cp "$W/skips" "$W/unexpected"; fi
    if [ "$(cat "$rc")" != 0 ]; then
        FAIL=1; echo "FAIL: $n (exit $(cat "$rc"))"; grep -A12 FAIL "$W/$n.log" | head -60
    elif [ -s "$W/unexpected" ]; then
        FAIL=1; echo "FAIL: $n skipped what tests/ci_skip_allow_linux.txt does not name:"; cat "$W/unexpected"
    elif [ -s "$W/skips" ]; then echo "OK: $n ($(head -1 "$W/skips"))"
    else echo "OK: $n"; fi
done
[ $FAIL = 0 ] && echo "=== run_ci_tools_linux: all tests passed ==="
exit $FAIL

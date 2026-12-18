#!/bin/sh
# run_suite_build_failure_test.sh - tests/run_all_suite.sh: a build that fails is a FAIL, never a SKIP or a PASS.
#
# A unit test binary that did not compile used to be "SKIP (binary ./x not found)" (make ran with its output and its status thrown away) and the suite
# exited 0.  The runner is copied into a scratch tree with a Makefile of its own whose targets succeed, fail or build nothing, and run there:
#   1. a unit test that does not build: FAIL with the build log in the output and in its log, a non-zero exit status of the test and of the suite;
#      the unit test next to it still runs and passes
#   2. a target that builds nothing and exits 0 (test_db_pgsql without libpq): still the environment's SKIP, and the suite passes
#   3. a unit test of the plan that the old list of binaries did not name (the list is the registered bin tests now): built
#   4. a helper of the DB tests (zone2sql) that does not build: the run stops before any test, with the build log, and a non-zero exit status
#   5. --fail-on-skip and the plain run agree on 1 (the FAIL is not a SKIP that a flag turns into one)
# No server, no root, no network.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FAILS=0
bad() { echo "  [FAIL] $1"; FAILS=$((FAILS + 1)); }
ok() { echo "  [ OK ] $1"; }

SB=$(mktemp -d "${TMPDIR:-/tmp}/kari_suite_bf.XXXXXX") || exit 1
trap 'rm -rf "$SB"' EXIT
trap 'rm -rf "$SB"; exit 1' INT TERM HUP PIPE

stub() { printf '#!/bin/sh\nexit 0\n' > "$1"; chmod +x "$1"; }

# a scratch tree: the runner, stubs for everything the runner builds or needs before the tests, and a Makefile that decides which test builds
mktree() {
    rm -rf "$SB/t"; mkdir -p "$SB/t/tests/db"
    cp "$ROOT/tests/run_all_suite.sh" "$SB/t/tests/run_all_suite.sh"
    ( cd "$SB/t" || exit 1
      for f in karidns dag karicheck karictl fetch_backend fake_dbloader karidns-evict tests/db/zone2sql tests/db/zone2kdb; do stub "$f"; done
      printf '#!/bin/sh\necho sqlite3\n' > karidns-dbloader; chmod +x karidns-dbloader
      printf '#!/bin/sh\necho "karidns-zone 1 (drivers: sqlite3)"\n' > karidns-zone; chmod +x karidns-zone
      cat > Makefile <<'MK'
all:
	@true
test_dns_diag:
	printf '#!/bin/sh\necho "ok: the good unit test ran"\nexit 0\n' > $@; chmod +x $@
test_cidr:
	@echo "src/lib/dns_cidr.c:42:7: error: use of undeclared identifier 'boom_marker'" >&2; exit 1
test_db_pgsql:
	@echo "SKIP: libpq is not installed (test_db_pgsql is not built)"; rm -f test_db_pgsql; exit 0
test_dnsqps:
	printf '#!/bin/sh\necho "ok: a unit test the old list did not name"\nexit 0\n' > $@; chmod +x $@
zone2sql:
	@echo "tests/db/zone2sql.c:3:1: error: zone2sql_marker" >&2; exit 1
MK
    )
}

# run NAME ARGS...: the suite in the scratch tree -> $SB/NAME.out, $SB/NAME.rc
run() {
    _n=$1; shift
    ( cd "$SB/t" && NO_COLOR=1 KARIDNS_DB_DRIVERS=sqlite3 sh tests/run_all_suite.sh -j 1 "$@" ) > "$SB/$_n.out" 2>&1
    echo $? > "$SB/$_n.rc"
}
rc() { cat "$SB/$1.rc"; }
has() { grep -q -- "$2" "$SB/$1.out"; }

echo "=== 1. a unit test that does not build ==="
mktree
run one -t test_dns_diag,test_cidr
[ "$(rc one)" -ne 0 ] && ok "the suite exits non-zero ($(rc one))" || bad "the suite exited 0 with a unit test that does not compile"
has one '\[ FAIL \] test_cidr' && ok "test_cidr is a FAIL" || bad "test_cidr is not reported as FAIL"
has one 'boom_marker' && ok "the compiler's error is in the output" || bad "the build error is not shown"
has one '\[ SKIP \] test_cidr' && bad "test_cidr is reported as SKIP" || ok "test_cidr is not a SKIP"
has one '\[ PASS \] test_dns_diag' && ok "the good unit test next to it still ran and passed" || bad "test_dns_diag did not pass"
grep -q '^FAIL|test_cidr|unit|[0-9]*|[1-9][0-9]*|' "$SB/t/tests/.test_logs/summary.tsv" && ok "summary.tsv: FAIL with a non-zero exit code" || bad "summary.tsv has no FAIL line with an exit code for test_cidr"
[ -f "$SB/t/tests/.test_logs/build_test_cidr.log" ] && grep -q boom_marker "$SB/t/tests/.test_logs/build_test_cidr.log" && ok "the build log is kept (tests/.test_logs/build_test_cidr.log)" || bad "no build log"
[ -f "$SB/t/tests/.test_logs/build_test_dns_diag.log" ] && bad "the log of a build that worked is left" || ok "the log of a build that worked is removed"

echo "=== 2. a target that builds nothing (no libpq) stays a SKIP ==="
mktree
run two -t test_dns_diag,test_db_pgsql
[ "$(rc two)" -eq 0 ] && ok "the suite passes" || bad "a SKIP of the environment failed the suite ($(rc two))"
has two '\[ SKIP \] test_db_pgsql' && ok "test_db_pgsql is a SKIP" || bad "test_db_pgsql is not a SKIP"

echo "=== 3. a unit test the old list of binaries did not name ==="
mktree
run three -t test_dnsqps
[ "$(rc three)" -eq 0 ] && has three '\[ PASS \] test_dnsqps' && ok "test_dnsqps is built and passes" || bad "test_dnsqps was not built (rc $(rc three))"

echo "=== 4. a helper that does not build ==="
mktree
rm -f "$SB/t/tests/db/zone2sql"
run four -t test_dns_diag
[ "$(rc four)" -ne 0 ] && ok "the suite exits non-zero ($(rc four))" || bad "the suite passed with a helper that does not build"
has four 'zone2sql_marker' && ok "the build error of the helper is shown" || bad "the build error of the helper is not shown"
has four '\[ PASS \] test_dns_diag' && bad "a test ran although the helper failed" || ok "no test ran"

echo "=== 5. --fail-on-skip does not change the verdict on a build failure ==="
mktree
run five --fail-on-skip -t test_dns_diag,test_cidr
[ "$(rc five)" -ne 0 ] && has five '\[ FAIL \] test_cidr' && ok "FAIL with --fail-on-skip as well" || bad "--fail-on-skip: rc $(rc five)"

if [ "$FAILS" -eq 0 ]; then echo "=== suite build failure: all passed ==="; exit 0; fi
echo "=== suite build failure: $FAILS failed ==="
for n in one two three four five; do [ -f "$SB/$n.out" ] && { echo "--- $n (rc $(rc $n)) ---"; tail -n 30 "$SB/$n.out"; }; done
exit 1

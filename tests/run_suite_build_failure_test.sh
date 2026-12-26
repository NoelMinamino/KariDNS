#!/bin/sh
# run_suite_build_failure_test.sh - tests/run_all_suite.sh: a build that fails is a FAIL, never a SKIP or a PASS.
#
# A unit test binary that did not compile used to be "SKIP (binary ./x not found)" (make ran with its output and its status thrown away) and the suite
# exited 0.  The runner is copied into a scratch tree with a Makefile of its own whose targets succeed, fail or build nothing, and run there:
#   1. a unit test that does not build: FAIL with the build log in the output and in its log, a non-zero exit status of the test and of the suite;
#      the unit test next to it still runs and passes
#   2. a target that builds nothing and exits 0 (test_db_pgsql without libpq): still the environment's SKIP, and the suite passes
#   3. a unit test of the plan that the old list of binaries did not name (the list is the registered bin tests now): built
#   4. a helper of the DB tests (zone2sql) that does not build: a non-dag shell run stops before any test with the build log (and clears stale summary.tsv),
#      while a unit-only run does not build server/DB helpers
#   5. --fail-on-skip and the plain run agree on 1 (the FAIL is not a SKIP that a flag turns into one)
#   6. a registered script missing from the tree is FAIL (127), not SKIP
#   7. the port windows: beside a running claim the run takes others; a KARI_PORT_BASE_MIN that is held ends it before any test
#   8. a test of the group alias, and run_udp_router_split_test.sh, run under the lock of the loopback aliases, also when the whole run is under it already
#   9. every script that adds an address to lo0 is registered in that group, or named where the lock is taken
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
    cp "$ROOT/tests/run_all_suite.sh" "$ROOT/tests/lib_proc.sh" "$SB/t/tests/"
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
# Clear SUDO_USER and KARI_SUITE_STATUS so a nested run under sudo or `make coverage-run` never drops into su(1) on root-0700 $SB or overwrites the outer status file.
run() {
    _n=$1; shift
    # (claims and a lock of its own: the suite that runs this test holds the host's.  GIVEN: KARI_PORT_BASE_MIN; UNDER: a command the suite runs under)
    ( cd "$SB/t" && SUDO_USER= KARI_SUITE_STATUS= NO_COLOR=1 KARIDNS_DB_DRIVERS=sqlite3 KARI_CLAIM_DIR="$SB/claims" KARI_ALIAS_LOCK="$SB/alias.lock" KARI_ALIAS_LOCKED= \
        KARI_PORT_BASE_MIN="${GIVEN:-}" ${UNDER:-} sh tests/run_all_suite.sh -j 1 "$@" ) > "$SB/$_n.out" 2>&1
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
stub "$SB/t/tests/run_db_dump_test.sh"
mkdir -p "$SB/t/tests/.test_logs"
echo "PASS|stale|core|0|0|stale|" > "$SB/t/tests/.test_logs/summary.tsv"
rm -f "$SB/t/tests/db/zone2sql"
run four -t run_db_dump_test
[ "$(rc four)" -ne 0 ] && ok "the suite exits non-zero ($(rc four))" || bad "the suite passed with a helper that does not build"
has four 'zone2sql_marker' && ok "the build error of the helper is shown" || bad "the build error of the helper is not shown"
has four '\[ PASS \] tests/run_db_dump_test.sh' && bad "a test ran although the helper failed" || ok "no test ran"
[ ! -f "$SB/t/tests/.test_logs/summary.tsv" ] && ok "stale summary.tsv was cleared before helper build failure" || bad "stale summary.tsv remained after helper build failure"
run four_unit -t test_dns_diag
[ "$(rc four_unit)" -eq 0 ] && has four_unit '\[ PASS \] test_dns_diag' && ok "unit-only run skips server/DB helper builds" || bad "unit-only run failed on missing DB helper (rc $(rc four_unit))"

echo "=== 5. --fail-on-skip does not change the verdict on a build failure ==="
mktree
run five --fail-on-skip -t test_dns_diag,test_cidr
[ "$(rc five)" -ne 0 ] && has five '\[ FAIL \] test_cidr' && ok "FAIL with --fail-on-skip as well" || bad "--fail-on-skip: rc $(rc five)"

echo "=== 6. a registered script missing from the tree is FAIL (127), not SKIP ==="
mktree
run six -t run_config_messages_test
[ "$(rc six)" -ne 0 ] && ok "missing script exits non-zero ($(rc six))" || bad "missing script exited 0"
has six '\[ FAIL \] tests/run_config_messages_test.sh' && ok "missing script is reported as FAIL" || bad "missing script is not reported as FAIL"
has six 'registered but not found' && ok "missing script reason is shown" || bad "missing script reason is missing"
grep -q '^FAIL|tests/run_config_messages_test.sh|core|[0-9]*|127|' "$SB/t/tests/.test_logs/summary.tsv" && ok "summary.tsv: FAIL with exit 127" || bad "summary.tsv missing FAIL 127 for missing script"

echo "=== 7. the port windows of the run ==="
started() { sh -c '. "$1/tests/lib_proc.sh" 2>/dev/null; kari_started "$2"' s "$ROOT" "$1"; }
if [ -n "$(started $$)" ]; then
    mktree
    rm -rf "$SB/claims"; mkdir -m 1777 "$SB/claims"
    mine="$SB/claims/w20000-$$-$(started $$)"; mkdir "$mine"
    run seven -t test_dns_diag
    [ "$(rc seven)" -eq 0 ] && has seven 'from 20000 are held by another run: this one takes those from 21000' && ok "beside a running claim on 20000 the run takes 21000" || bad "not moved (rc $(rc seven))"
    [ "$(ls "$SB/claims" | wc -l | tr -d ' ')" = 1 ] && ok "the run gives its claims up at the end" || bad "claims left: $(ls "$SB/claims")"
    GIVEN=20000; run seven_given -t test_dns_diag; GIVEN=""
    [ "$(rc seven_given)" -ne 0 ] && has seven_given 'KARI_PORT_BASE_MIN=20000 are held' && ! has seven_given 'PASS \]' && ok "KARI_PORT_BASE_MIN=20000, which is held: an error and no test" || bad "given and held (rc $(rc seven_given))"
    rm -rf "$SB/claims"

    echo "=== 8. a test of the group alias holds the lock ==="
    if command -v lockf >/dev/null 2>&1; then free='lockf -s -t 0 -k "$KARI_ALIAS_LOCK" true'; under="lockf -k $SB/alias.lock"
    elif command -v flock >/dev/null 2>&1; then free='flock -n "$KARI_ALIAS_LOCK" true'; under="flock $SB/alias.lock"
    else free=""; fi
    if [ -n "$free" ]; then
        mktree
        printf '#!/bin/sh\nif %s; then echo "FAIL: nobody holds the lock"; exit 1; fi\necho "ok: the lock is held"\n' "$free" > "$SB/t/tests/run_dag_trace2_test.sh"
        cp "$SB/t/tests/run_dag_trace2_test.sh" "$SB/t/tests/run_udp_router_split_test.sh"
        run eight -t run_dag_trace2_test,run_udp_router_split_test
        [ "$(rc eight)" -eq 0 ] && has eight '\[ PASS \] tests/run_dag_trace2_test.sh' && has eight '\[ PASS \] tests/run_udp_router_split_test.sh' && ok "the lock is held while a test of the group alias, and the router split test, run" || bad "alias test (rc $(rc eight))"
        KARI_ALIAS_LOCK="$SB/alias.lock" sh -c "$free" 2>/dev/null && ok "and free after the run" || bad "the lock was left"
        command -v timeout >/dev/null 2>&1 && under="timeout 120 $under"
        UNDER="$under"; run eight_under -t run_dag_trace2_test; UNDER=""
        [ "$(rc eight_under)" -eq 0 ] && has eight_under '\[ PASS \] tests/run_dag_trace2_test.sh' && ok "a run that is under the lock already does not wait for itself" || bad "under the lock (rc $(rc eight_under))"
    else
        echo "  (no lockf and no flock)"
    fi
else
    echo "  (ps -o lstart= does not work here: nothing is claimed)"
fi

echo "=== 9. every script that adds a loopback alias runs under the lock ==="
lockline=$(grep -F 'group:*alias*:*|' "$ROOT/tests/run_all_suite.sh")
seen=0; left=""
for f in "$ROOT"/tests/run_*.sh; do
    n=${f##*/}
    [ "$n" != run_all_suite.sh ] || continue
    grep -v '^[[:space:]]*#' "$f" | grep -Eq 'ifconfig +lo0?( [^|;]*)? alias([ ;)]|$)' || continue
    seen=$((seen + 1))
    grep -Eq "^register_test.*\"tests/$n\".*\"group:[a-z+]*alias[a-z+]*\"" "$ROOT/tests/run_all_suite.sh" && continue
    case $lockline in *"*:tests/$n|"*|*"*:tests/$n)"*) continue ;; esac
    left="$left $n"
done
[ "$seen" -ge 30 ] && [ -z "$left" ] && ok "all $seen of them take the lock" || bad "$seen scripts add a loopback alias, without the lock:$left"

if [ "$FAILS" -eq 0 ]; then echo "=== suite build failure: all passed ==="; exit 0; fi
echo "=== suite build failure: $FAILS failed ==="
for n in one two three four four_unit five six seven seven_given eight eight_under; do [ -f "$SB/$n.out" ] && { echo "--- $n (rc $(rc $n)) ---"; tail -n 30 "$SB/$n.out"; }; done
exit 1

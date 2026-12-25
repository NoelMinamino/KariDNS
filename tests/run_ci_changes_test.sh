#!/bin/sh
# run_ci_changes_test.sh - when the macOS job of .github/workflows/ci.yml may be left out.
#   1. .github/scripts/ci_changes.sh: "not needed" only when every changed path is on its list; an unknown path, the workflows, the
#      Makefile, tests/lib_proc.sh, tests/run_all_suite.sh, a quoted name and an empty list need it; "shared" for dag / dnsqps / dnsswarm;
#   2. .github/scripts/ci_mac_night.sh with a fake gh: "done" only when a scheduled run has a macOS 15 job that passed; a failure, no
#      runner, no run, an API error: "run" (the fake gh gives the number the filter counts; that the filter asks for "success" alone
#      is checked on the text).
# Needs sh, sed, grep.  Writes only to a scratch directory.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FAIL=0
ok()  { echo "  [OK] $1"; }
bad() { echo "  [FAIL] $1"; FAIL=1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_cichg.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT

# expect MAC SHARED path...
expect() {
    want="mac=$1 shared=$2"; shift 2
    if [ "$#" -gt 0 ]; then printf '%s\n' "$@" > "$T/list"; else : > "$T/list"; fi
    got=$(sh "$ROOT/.github/scripts/ci_changes.sh" < "$T/list" 2> "$T/err" | tr '\n' ' ')
    if [ "$got" = "$want " ]; then ok "$want: ${*:-(empty list)}"; else bad "expected $want, got '$got' for: ${*:-(empty list)}"; cat "$T/err"; fi
}

echo "[1/2] ci_changes.sh"
expect false false docs/karidns.md man/karidns.8 README.md CHANGES.md LICENSE tests/TEST_MATRIX.md
expect false false webadmin/lib/db.js signer/lib/cli.js node/lib/version.js db/karidns_schema.sqlite3.sql
expect false false packaging/freebsd/build_pkg.sh packaging/linux/build_webadmin_deb.sh packaging/windows/x
expect false false tests/db/pg_lib.sh tests/run_db_cache_test.sh tests/run_signer_unit_test.sh tests/run_webadmin_test.sh tests/run_signzone_delv_test.sh
expect true true src/lib/dns_wire.c
expect true true tools/dag.c
expect true true tools/dnsqps/dnsqps.c
expect true true tools/dnsswarm/dnsswarm_loop.c
expect true true Makefile
expect true true configure
expect true false src/server/core/dns_server_core.c
expect true false tools/karicheck.c
expect true false .github/workflows/ci.yml
expect true false .github/workflows/freebsd.yml
expect true false .github/scripts/ci_changes.sh
expect true false tests/lib_proc.sh
expect true false tests/run_all_suite.sh
expect true false docs/dnsswarm.md
expect true false tests/run_dnsswarm_test.sh
expect true true VERSION
expect true true tools/cc_deps.sh
expect true false a_new_directory/file
expect true false a_new_file
expect true false packaging/macos/build_dmg.sh
expect true false packaging/version.sh
expect true false sub/README.md
expect true true '"tools/caf\303\251.c"'
expect true false docs/karidns.md tests/test_cidr.c README.md      # one path that matters is enough
expect true true
# the last line without a newline counts
printf 'docs/a.md\nsrc/lib/x.c' > "$T/list"
got=$(sh "$ROOT/.github/scripts/ci_changes.sh" < "$T/list" 2>/dev/null | tr '\n' ' ')
[ "$got" = "mac=true shared=true " ] && ok "last line without a newline" || bad "last line without a newline: '$got'"

echo "[2/2] ci_mac_night.sh"
mkdir "$T/bin"
cat > "$T/bin/gh" <<'X'
#!/bin/sh
# fake gh api: FAKE_RUNS (ids), FAKE_JOBS_<id> (the number the --jq of the script gives), FAKE_MODE=error
[ "${FAKE_MODE:-}" = error ] && exit 1
case "$2" in
    *workflows/ci.yml/runs*) for i in ${FAKE_RUNS:-}; do echo "$i"; done ;;
    */jobs*) id=${2#*actions/runs/}; id=${id%%/*}; eval "echo \"\${FAKE_JOBS_$id:-0}\"" ;;
esac
X
chmod +x "$T/bin/gh"
night() { # WANT VAR=value...
    want=$1; shift
    got=$(env PATH="$T/bin:$PATH" GITHUB_REPOSITORY=example/repo GITHUB_RUN_ID=9 "$@" sh "$ROOT/.github/scripts/ci_mac_night.sh" 2>/dev/null)
    if [ "$got" = "$want" ]; then ok "$want: $*"; else bad "expected $want, got '$got': $*"; fi
}
night done FAKE_RUNS="9 8" FAKE_JOBS_8=1
night run FAKE_RUNS="9 8" FAKE_JOBS_8=0
night run FAKE_RUNS="9" FAKE_JOBS_9=1          # its own run does not count
night run FAKE_RUNS=""
night run FAKE_MODE=error
night done FAKE_RUNS="7 8" FAKE_JOBS_7=0 FAKE_JOBS_8=2
if grep -q '\.conclusion == "success")' "$ROOT/.github/scripts/ci_mac_night.sh" && ! grep -q '"failure"' "$ROOT/.github/scripts/ci_mac_night.sh"
then ok "only a passed job counts"; else bad "the filter of ci_mac_night.sh counts more than success"; fi

[ "$FAIL" -eq 0 ] && echo "PASS: what a CI run needs" || echo "FAIL: what a CI run needs"
exit "$FAIL"

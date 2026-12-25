#!/bin/sh
# run_ci_result_test.sh - the check "CI result" (.github/scripts/ci_result.pl): every way a job can end without having passed is a failure,
# a skip passes only where the event does not have the job; the job list of the script, the "needs" of the job ci-result and the jobs of
# .github/workflows/ci.yml are the same.
# Needs sh and perl (JSON::PP, of the perl5 core).  Writes only to a scratch directory.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
command -v perl > /dev/null 2>&1 && perl -MJSON::PP -e 1 2> /dev/null || { echo "  [SKIP] no perl with JSON::PP"; exit 0; }
FAIL=0
ok()  { echo "  [OK] $1"; }
bad() { echo "  [FAIL] $1"; FAIL=1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_cires.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT

cat > "$T/needs.pl" <<'X'
# needs.pl name=result ... name.key=value ...: a toJSON(needs) where every job is "success" (coverage-pages "skipped") but the ones named;
# name=absent leaves the job out
use strict; use warnings; use JSON::PP;
my %n = map { $_ => { result => 'success', outputs => {} } } qw(changes freebsd unit-tests-portable signer-node webadmin-node webadmin-deb
    build-dag-unix build-dag-windows macos coverage-build coverage-shard coverage-gate coverage-pages);
$n{'coverage-pages'}{result} = 'skipped';
$n{changes}{outputs} = { mac => 'true', shared => 'true', label => 'macOS 26 (ARM64)', why => 'docs only' };
$n{macos}{outputs} = { tested => 'true' };
$n{freebsd}{outputs} = { gui => 'true' };
$n{$_}{outputs} = { run => 'true' } for qw(signer-node webadmin-node webadmin-deb);
for (@ARGV) {
    my ($k, $v) = split /=/, $_, 2;
    if ($k =~ /^([^.]+)\.(.+)$/) { $n{$1}{outputs}{$2} = $v }
    elsif ($v eq 'absent') { delete $n{$k} }
    else { $n{$k}{result} = $v }
}
print encode_json(\%n);
X

PUSH_REF=refs/heads/main
# run EXIT PATTERN EVENT SCHEDULE changes...
run() {
    rc_want=$1; pat=$2; ev=$3; sch=$4; shift 4
    NEEDS=$(perl "$T/needs.pl" "$@") EVENT=$ev SCHEDULE=$sch REF=$PUSH_REF REPO=NoelMinamino/KariDNS GITHUB_STEP_SUMMARY="$T/summary" \
        perl "$ROOT/.github/scripts/ci_result.pl" > "$T/out" 2>&1
    rc=$?
    if [ "$rc" -eq "$rc_want" ] && grep -q -- "$pat" "$T/out"; then ok "exit $rc: $ev $sch $*"
    else bad "expected exit $rc_want and '$pat', got exit $rc: $ev $sch $*"; cat "$T/out"; fi
}

echo "[1/3] pull request, push, run by hand"
run 0 'CI result: OK'                      pull_request ''
run 0 'CI result: OK'                      workflow_dispatch ''
run 1 'coverage-pages: skipped'            push '' coverage-gate.pages=true
run 0 'CI result: OK'                      push '' coverage-gate.pages=true coverage-pages=success
run 0 'CI result: OK'                      push ''
for j in changes freebsd unit-tests-portable signer-node webadmin-node webadmin-deb build-dag-unix build-dag-windows macos coverage-build coverage-shard coverage-gate; do
    run 1 "  - $j: skipped"                pull_request '' "$j=skipped"
    run 1 "  - $j: cancelled"              pull_request '' "$j=cancelled"
    run 1 "  - $j: failure"                push '' "$j=failure"
done
run 1 'coverage-pages: failure'            push '' coverage-pages=failure
run 1 'freebsd: missing from needs'        pull_request '' freebsd=absent
run 1 'a job ci_result.pl does not know'   pull_request '' new-job=success
run 0 'signer-node (nothing'               pull_request '' signer-node.run=false
run 0 'the WebAdmin browser tests (nothing' pull_request '' freebsd.gui=false
run 1 'did not say whether the browser'      pull_request '' freebsd.gui=
for j in signer-node webadmin-node webadmin-deb; do run 1 "$j: success, but it did not say" pull_request '' "$j.run="; done
run 0 'macos (docs only)'                  pull_request '' changes.mac=false
run 1 'did not say that the tests ran'     pull_request '' macos.tested=
run 1 'touches neither dag'                pull_request '' macos=cancelled changes.shared=false
run 1 'run the job again'                  pull_request '' macos=cancelled changes.shared=true
run 1 'run the job again'                  pull_request '' changes=failure macos=skipped changes.shared=
if NEEDS='not json' perl "$ROOT/.github/scripts/ci_result.pl" > "$T/out" 2>&1; then bad "broken JSON passed"; else ok "broken JSON fails"; fi
grep -q 'CI result' "$T/summary" && ok "the report goes to the step summary" || bad "no step summary"

echo "[2/3] schedules"
night='coverage-pages=skipped freebsd=skipped unit-tests-portable=skipped signer-node=skipped webadmin-node=skipped webadmin-deb=skipped build-dag-unix=skipped build-dag-windows=skipped'
# shellcheck disable=SC2086
run 0 'CI result: OK'        schedule '17 18 * * *' $night changes=skipped macos=skipped
# shellcheck disable=SC2086
run 1 'coverage-gate: skipped' schedule '17 18 * * *' $night changes=skipped macos=skipped coverage-gate=skipped
# shellcheck disable=SC2086
run 0 'CI result: OK'        schedule '17 20 * * *' $night coverage-build=skipped coverage-shard=skipped coverage-gate=skipped
# shellcheck disable=SC2086
run 1 'macos: cancelled'     schedule '47 22 * * *' $night coverage-build=skipped coverage-shard=skipped coverage-gate=skipped macos=cancelled

# a cron line the script does not know: nothing may be skipped
# shellcheck disable=SC2086
run 1 'freebsd: skipped'     schedule '0 0 * * *' $night coverage-build=skipped coverage-shard=skipped coverage-gate=skipped

echo "[3/3] the job lists agree"
y="$ROOT/.github/workflows/ci.yml"
jobs=$(sed -n '/^jobs:/,$p' "$y" | sed -n 's/^  \([A-Za-z0-9_-]*\):[[:space:]]*\(#.*\)\{0,1\}$/\1/p' | grep -v '^ci-result$' | sort | tr '\n' ' ')
needs=$(sed -n '/^  ci-result:/,$p' "$y" | sed -n 's/^    needs: \[\(.*\)\]$/\1/p' | tr -d ' ' | tr ',' '\n' | sort | tr '\n' ' ')
known=$(perl -0777 -ne 'print join("\n", split " ", $1), "\n" if /my \@jobs = qw\(([^)]*)\)/' "$ROOT/.github/scripts/ci_result.pl" | sort | tr '\n' ' ')
[ "$jobs" = "$needs" ] && ok "ci-result needs every job of ci.yml" || bad "jobs of ci.yml: $jobs / needs of ci-result: $needs"
[ "$jobs" = "$known" ] && ok "ci_result.pl knows every job of ci.yml" || bad "jobs of ci.yml: $jobs / ci_result.pl: $known"

crons=$(sed -n "s/^    - cron: '\(.*\)'$/\1/p" "$y" | sort | tr '\n' ',')
kcrons=$(perl -ne 'if (/^my (\$coverage_cron|%mac_cron) =/) { print "$_\n" for /\047([0-9*]+(?: [0-9*]+){4})\047/g }' "$ROOT/.github/scripts/ci_result.pl" | sort | tr '\n' ',')
[ "$crons" = "$kcrons" ] && ok "ci_result.pl knows the cron lines of ci.yml" || bad "cron lines of ci.yml: $crons / ci_result.pl: $kcrons"
grep -q "'CI result' || format('CI result ({0})', github.event_name)" "$y" && ok "only a pull request run has a check named 'CI result'" || bad "the name of the job ci-result"

[ "$FAIL" -eq 0 ] && echo "PASS: the CI result check" || echo "FAIL: the CI result check"
exit "$FAIL"

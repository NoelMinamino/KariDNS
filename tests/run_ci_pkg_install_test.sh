#!/bin/sh
# run_ci_pkg_install_test.sh - .github/scripts/pkg-install.sh (the pkg calls of the FreeBSD VM jobs; flake row 110) with a fake pkg on PATH:
#   1. the configured mirrors work: one update, one install, no override;
#   2. the configured mirrors fail: three update tries, then an override that points pkg.FreeBSD.org repositories (latest, kmods_quarterly_1)
#      at http://pkg.FreeBSD.org/ with mirror_type NONE (a repository on another host is left alone), then the update and the install succeed;
#   3. the update works, the first install upgrades pkg itself and then every install fails until "pkg update -f" ran (2026-11-29, pkg 2.7.5 ->
#      2.9.3, "'pkg update' required"): the script updates again with -f and the install succeeds, and no override is written;
#   4. a second call in the same VM does not update again; -f does;
#   5. every mirror fails: the install still runs with the catalogue that is there, and "-f" alone exits 1.
# Every update must have PKG_RWHICH_DATABASE=false (no "files" database, 70-95 s of a VM): the fake pkg fails without it.
# Needs sh, timeout, awk, sed.  Writes only to a scratch directory.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT=$ROOT/.github/scripts/pkg-install.sh
FAIL=0
ok()  { echo "  [OK] $1"; }
bad() { echo "  [FAIL] $1"; FAIL=1; }
command -v timeout > /dev/null 2>&1 || { echo "  [SKIP] no timeout(1)"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_pkginst.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 129' HUP
mkdir "$T/bin" "$T/repos"
cat > "$T/bin/pkg" <<'X'
#!/bin/sh
# fake pkg.  FAKE_MODE: ok | mirror-down (update fails until the override exists) | self-upgrade | all-down
echo "pkg $*" >> "$FAKE_LOG"
case "$1" in
  -vv) cat <<'Y'
Repositories:
  FreeBSD-ports: {
    url             : "pkg+https://pkg.FreeBSD.org/FreeBSD:15:amd64/latest",
    enabled         : yes,
  }
  FreeBSD-ports-kmods: {
    url             : "pkg+https://pkg.FreeBSD.org/FreeBSD:15:amd64/kmods_quarterly_1",
    enabled         : yes,
  }
  Other: {
    url             : "http://example.test/x",
  }
Y
    ;;
  update)
    [ "${PKG_RWHICH_DATABASE:-}" = false ] || { echo "update without PKG_RWHICH_DATABASE=false"; exit 1; }
    case "$FAKE_MODE" in
      mirror-down) [ -f "$FAKE_REPOS/zz-karidns-ci-mirror.conf" ] || { echo "Error updating repositories!"; exit 1; } ;;
      all-down) echo "Error updating repositories!"; exit 1 ;;
    esac
    case "$*" in *-f*) : > "$FAKE_STATE/catalogue_new" ;; esac
    [ "$FAKE_MODE" = self-upgrade ] && [ -f "$FAKE_STATE/upgraded" ] && : > "$FAKE_STATE/catalogue_new"
    exit 0 ;;
  install)
    if [ "$FAKE_MODE" = self-upgrade ]; then
      if [ ! -f "$FAKE_STATE/upgraded" ]; then
        : > "$FAKE_STATE/upgraded"
        echo "pkg: Repository FreeBSD-ports cannot be opened. 'pkg update' required"
        exit 1
      fi
      [ -f "$FAKE_STATE/catalogue_new" ] || { echo "pkg: Repository FreeBSD-ports cannot be opened. 'pkg update' required"; exit 1; }
    fi
    [ "${REPO_AUTOUPDATE:-}" = NO ] || { echo "install without REPO_AUTOUPDATE=NO"; exit 3; }
    exit 0 ;;
esac
exit 0
X
chmod +x "$T/bin/pkg"

# run MODE ARGS...: a fresh VM (no marker, no override, no state) unless FRESH=no
run() {
    mode=$1; shift
    if [ "${FRESH:-yes}" = yes ]; then rm -rf "$T/state" "$T/mark" "$T/repos"/*; mkdir -p "$T/state"; fi
    : > "$T/log"
    FAKE_MODE=$mode FAKE_LOG=$T/log FAKE_REPOS=$T/repos FAKE_STATE=$T/state PKG_REPOS_DIR=$T/repos PKG_UPDATE_MARK=$T/mark \
        PKG_RETRY_SLEEP=0 PKG_TIMEOUT=10 PATH="$T/bin:$PATH" sh "$SCRIPT" "$@" > "$T/out" 2>&1
    RC=$?
}
count() { grep -c "^pkg $1" "$T/log"; }

run ok perl5 sqlite3
# pkg itself first (pkg bootstrap -f), before the first catalogue is fetched: the catalogue is not fetched a second time for the new pkg's schema
[ "$(sed -n 1p "$T/log")" = "pkg bootstrap -f -y" ] && [ "$(count bootstrap)" = 1 ] && ok "pkg is brought up to date before the first update, once" || { bad "pkg bootstrap first"; cat "$T/log"; }
[ $RC = 0 ] && [ "$(count update)" = 1 ] && [ "$(count 'install -y perl5 sqlite3')" = 1 ] && [ ! -f "$T/repos/zz-karidns-ci-mirror.conf" ] \
    && ok "configured mirrors: one update, one install, no override" || { bad "configured mirrors (rc $RC)"; cat "$T/out"; }

run mirror-down perl5
if [ $RC = 0 ] && [ "$(count update)" = 4 ] && grep -q 'url: "http://pkg.FreeBSD.org/FreeBSD:15:amd64/latest";' "$T/repos/zz-karidns-ci-mirror.conf" \
    && grep -q 'url: "http://pkg.FreeBSD.org/FreeBSD:15:amd64/kmods_quarterly_1";' "$T/repos/zz-karidns-ci-mirror.conf" \
    && [ "$(grep -c 'mirror_type: "NONE"' "$T/repos/zz-karidns-ci-mirror.conf")" = 2 ] && ! grep -q example "$T/repos/zz-karidns-ci-mirror.conf" \
    && grep -q 'installed perl5 (repositories: pkg.FreeBSD.org directly)' "$T/out"; then
    ok "mirror outage: 3 failed updates, then 1, override for both pkg.FreeBSD.org repositories, install through it"
else bad "mirror outage (rc $RC)"; cat "$T/out"; fi

run self-upgrade ccache4
if [ $RC = 0 ] && [ "$(count 'install -y ccache4')" = 2 ] && grep -q '^pkg update -f' "$T/log" && [ ! -f "$T/repos/zz-karidns-ci-mirror.conf" ] \
    && grep -q 'installed ccache4 (repositories: the configured mirrors)' "$T/out"; then
    ok "pkg upgrades itself: pkg update -f, then the install works; no override"
else bad "self-upgrade (rc $RC)"; cat "$T/out"; cat "$T/log"; fi

run ok perl5
FRESH=no run ok curl
u=$(count update)
FRESH=no run ok -f
if [ "$u" = 0 ] && [ "$(count 'update -f')" = 1 ]; then ok "a second call does not update; -f does"; else bad "marker (second call updates: $u)"; fi

run all-down perl5
if [ $RC = 0 ] && grep -q 'installed perl5 (repositories: the catalogue and package files already there)' "$T/out"; then
    ok "every mirror down: the install still runs with the catalogue that is there"
else bad "all-down install (rc $RC)"; cat "$T/out"; fi
run all-down -f
[ $RC = 1 ] && ok "-f alone with every mirror down: exit 1" || bad "-f alone (rc $RC)"

# .github/scripts/ci_pkg_trim.sh: only what the list does not have is removed; no list, an empty one: nothing
TRIM=$ROOT/.github/scripts/ci_pkg_trim.sh
mkdir -p "$T/pkg/sub"
: > "$T/pkg/a-1~x.pkg"; : > "$T/pkg/old-1~y.pkg"; : > "$T/pkg/sub/with space"
sh "$TRIM" "$T/pkg" "$T/nolist" > /dev/null && [ -f "$T/pkg/old-1~y.pkg" ] && ok "trim: no list, nothing removed" || bad "trim without a list"
: > "$T/emptylist"
sh "$TRIM" "$T/pkg" "$T/emptylist" > /dev/null && [ -f "$T/pkg/old-1~y.pkg" ] && ok "trim: empty list, nothing removed" || bad "trim with an empty list"
printf "%s\n" "./sub/with space" "./a-1~x.pkg" > "$T/keep"
sh "$TRIM" "$T/pkg" "$T/keep" > /dev/null && [ -f "$T/pkg/a-1~x.pkg" ] && [ -f "$T/pkg/sub/with space" ] && [ ! -e "$T/pkg/old-1~y.pkg" ] && ok "trim: the unlisted file is removed, the listed stay" || bad "trim with a list"

[ $FAIL = 0 ] && echo "ALL PASS" || { echo "FAILED"; exit 1; }

#!/bin/sh
# pkg-install.sh [-f] [PACKAGE...]: pkg update + pkg install in a FreeBSD VM of the CI that survives a package mirror outage.
#
# Run inside the VM (vmactions/freebsd-vm).  The default repositories use mirror_type SRV: pkg asks the DNS for the mirrors of pkg.FreeBSD.org and
# talks to pkgmir.geo.freebsd.org and the like.  When those answer "Unknown HTTP error" pkg update ends in "Error updating repositories!" and the
# job fails before its tests (flake row 110, 2026-11-29).  So:
#   1. pkg update, up to three times, each bounded by PKG_TIMEOUT seconds (default 600: pkg 2.9 fetches the catalogue and then the "files" database, and on a slow mirror one pass took more than 5 minutes; a try that is killed starts again from nothing, the next one finding the catalogue database half written, "attempt to write a readonly database", and fetching all of it again; CI run 47009381442, 2026-12-03, flake row 121);
#   2. if that failed, a repository override in $PKG_REPOS_DIR/ (default /usr/local/etc/pkg/repos) points every repository of pkg.FreeBSD.org at
#      http://pkg.FreeBSD.org/ itself, with mirror_type NONE (no SRV lookup): the same ABI and branch (latest, kmods_quarterly_N, quarterly
#      after the sed of the browser job) as the configured URL says, read from "pkg -vv".  The override stays for later pkg calls of the step;
#   3. if that failed too, the packages are installed with the catalogue and the package files that are there (PKG_CACHEDIR of
#      tests/ci_cache_env.sh holds the .pkg files of the last main run); pkg install fetches what is missing and fails when it cannot.
# The packages are the ones on the command line: nothing is added or left out.  With only -f the script updates the catalogue (pkg update -f) and
# installs nothing.  Without -f a catalogue updated earlier in the same VM is not fetched again (marker file).  Every path taken is logged.
set -u

force=
if [ "${1:-}" = -f ]; then
    force=-f
    shift
fi
PKG_TIMEOUT=${PKG_TIMEOUT:-600}
PKG_RETRY_SLEEP=${PKG_RETRY_SLEEP:-15}
PKG_REPOS_DIR=${PKG_REPOS_DIR:-/usr/local/etc/pkg/repos}
MARK=${PKG_UPDATE_MARK:-/var/tmp/karidns-pkg-updated}
OVERRIDE="$PKG_REPOS_DIR/zz-karidns-ci-mirror.conf"
log() { echo "pkg-install.sh: $*"; }

# pkg 2.9 fetches and indexes a "files" database with every catalogue (for "pkg which -g" of packages not installed): no job asks for that, and it was
# 70-95 s of each VM (the runs of 2026-12-24/25).
PKG_RWHICH_DATABASE=false
export PKG_RWHICH_DATABASE

# The pkg of the VM image (2.7.5) is older than the one of the repository (2.9.4): the first pkg install upgrades pkg itself, and the new pkg cannot read the catalogue
# of the old one ("need to re-create repo ... 'pkg update' required"), so the whole catalogue (and the files database of pkg 2.9) was fetched twice: 5 minutes on a
# mirror of 100 KB/s.  The new pkg is put in before the first catalogue is fetched (pkg bootstrap -f takes pkg itself from the repository, no catalogue needed).
bootstrap_pkg() {
    [ -f "$MARK" ] && return 0
    [ -f "$MARK.pkg" ] && return 0
    : > "$MARK.pkg"
    t0=$(date +%s)
    if timeout -k 15 "$PKG_TIMEOUT" pkg bootstrap -f -y; then
        log "pkg is $(pkg --version) now ($(( $(date +%s) - t0 )) s)"
    else
        log "pkg bootstrap -f failed after $(( $(date +%s) - t0 )) s; pkg is $(pkg --version), the install will upgrade it as before"
    fi
}

# pkg update, three tries
update_pkg() {
    bootstrap_pkg
    for try in 1 2 3; do
        t0=$(date +%s)
        if timeout -k 15 "$PKG_TIMEOUT" pkg update $force; then
            log "pkg update took $(( $(date +%s) - t0 )) s"
            : > "$MARK"
            return 0
        fi
        log "pkg update failed (try $try of 3)"
        [ "$try" -lt 3 ] && sleep "$PKG_RETRY_SLEEP"
    done
    return 1
}

# the override file: every repository whose URL is on pkg.FreeBSD.org, same path, http, no SRV lookup.  pkg -vv prints
#   "  NAME: {" then lines like  'url             : "pkg+http://pkg.FreeBSD.org/FreeBSD:15:amd64/latest",'
# A repository of the same name in a later file overrides only the keys it sets.
use_direct_mirror() {
    [ -f "$OVERRIDE" ] && return 0
    conf=$(pkg -vv 2>/dev/null | awk '
        /^Repositories:/ { inrepo = 1; next }
        !inrepo { next }
        /^[^ ]/ { inrepo = 0; next }
        /^  [A-Za-z0-9_-]+: *[{]/ { name = $1; sub(/:$/, "", name); next }
        name != "" && /^ +url *:/ {
            u = $0; sub(/^[^"]*"/, "", u); sub(/".*$/, "", u)
            if (match(u, /^(pkg[+])?https?:\/\/pkg\.[Ff]ree[Bb][Ss][Dd]\.org\//)) {
                sub(/^(pkg[+])?https?:\/\/pkg\.[Ff]ree[Bb][Ss][Dd]\.org\//, "http://pkg.FreeBSD.org/", u)
                printf "%s: {\n  url: \"%s\";\n  mirror_type: \"NONE\";\n}\n", name, u
            }
        }')
    if [ -z "$conf" ]; then
        log "no repository on pkg.FreeBSD.org found in pkg -vv; no direct-mirror override"
        return 1
    fi
    mkdir -p "$PKG_REPOS_DIR" || return 1
    printf '%s\n' "$conf" > "$OVERRIDE" || return 1
    log "using pkg.FreeBSD.org directly (mirror_type NONE), $OVERRIDE:"
    sed 's/^/pkg-install.sh:   /' "$OVERRIDE"
    return 0
}

path="the configured mirrors"
[ -f "$OVERRIDE" ] && path="pkg.FreeBSD.org directly"

# update the catalogue: the configured mirrors first; pkg.FreeBSD.org directly only when they failed.  Returns 1 when both failed.
refresh() {
    if update_pkg; then
        log "catalogue updated through $path"
        return 0
    fi
    if [ ! -f "$OVERRIDE" ] && use_direct_mirror; then
        path="pkg.FreeBSD.org directly"
    fi
    if [ "$path" = "pkg.FreeBSD.org directly" ] && update_pkg; then
        log "catalogue updated through $path (the configured mirrors failed)"
        return 0
    fi
    log "pkg update failed on the configured mirrors and on pkg.FreeBSD.org"
    return 1
}

if [ -n "$force" ] || [ ! -f "$MARK" ]; then
    if ! refresh; then
        path="the catalogue and package files already there"
        [ "$#" -gt 0 ] || exit 1
    fi
else
    log "catalogue already updated in this VM; not fetched again"
fi
[ "$#" -gt 0 ] || exit 0

# the install: pkg install would update the catalogue again (and fail on the same outage); REPO_AUTOUPDATE=NO leaves that to the step above.  When an
# install fails, the catalogue is forced to be fetched again (pkg update -f) before the next try: an install can upgrade pkg itself (2.7.5 -> 2.9.3 on
# 2026-11-29), and the new pkg cannot open the old catalogue ("need to re-create repo ... 'pkg update' required", "wrong packagesite").
export REPO_AUTOUPDATE=NO
for try in 1 2 3; do
    t0=$(date +%s)
    if pkg install -y "$@"; then
        log "pkg install took $(( $(date +%s) - t0 )) s"
        log "installed $* (repositories: $path)"
        exit 0
    fi
    log "pkg install $* failed (try $try of 3)"
    [ "$try" -lt 3 ] || break
    sleep "$PKG_RETRY_SLEEP"
    force=-f
    refresh
done
exit 1

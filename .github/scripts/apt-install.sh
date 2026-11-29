#!/bin/sh
# apt-install.sh PACKAGE...: apt-get install on a GitHub Ubuntu runner that survives a package mirror it cannot reach.
#
# The runners read the mirror list /etc/apt/apt-mirrors.txt (azure.archive.ubuntu.com first).  When that name cannot be
# resolved, apt-get update only warns ("Failed to fetch"), and apt-get install then fails for lack of package lists.  So:
# update up to three times; if some lists still could not be fetched, use archive.ubuntu.com and update again.
set -eu

# The packages come from the Ubuntu archive only.  The runner image also lists the repositories of its own tools (packages.microsoft.com, ...): one
# that answers 403 or is no longer signed makes every apt-get update fail, and the job with it (CI main run 45926251540, 2026-11-27: exit 100 on
# packages.microsoft.com).  A source file that names neither the Ubuntu archive nor the runner's mirror list (ubuntu.sources: mirror+file:
# /etc/apt/apt-mirrors.txt) is left out for this job.
for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    grep -q -E 'ubuntu\.com|apt-mirrors\.txt' "$f" && continue
    echo "apt-install.sh: leaving out $f (not the Ubuntu archive)"
    sudo mv "$f" "$f.apt-install-off"
done

# Every apt-get call is bounded: a mirror that accepts the connection and then stalls kept apt-get waiting until the job limit (CI PR #257 run
# 45336045265, 2026-11-24: 30 min, the job cancelled; flake row 48).  A connection that sends nothing for 30 s is given up (and retried), and
# a call that has not ended after 10 minutes is killed: an update is then counted as a failed fetch, and an install goes to archive.ubuntu.com once more.
APT="sudo timeout -k 30 600 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30"

# APT_ARCHIVES=DIR (set by the workflow, restored and saved with actions/cache): the .deb files go to DIR instead of /var/cache/apt/archives.  apt-get
# install uses a .deb found there instead of downloading it, and when the package lists cannot be fetched at all (an Ubuntu archive outage, flake
# row 109: every mirror down for 18 minutes) the packages are installed from DIR with dpkg (install_cached below).
CACHED=no
if [ -n "${APT_ARCHIVES:-}" ]; then
    sudo mkdir -p "$APT_ARCHIVES/partial"
    APT="$APT -o Dir::Cache::archives=$APT_ARCHIVES"
    # apt leaves partial/ (mode 700, owned by _apt) and lock behind; actions/cache runs as the runner user and must be able to read every file
    trap 'sudo rm -rf "$APT_ARCHIVES/partial" "$APT_ARCHIVES/lock"; sudo chown -R "$(id -u):$(id -g)" "$APT_ARCHIVES"' EXIT
    ls "$APT_ARCHIVES"/*.deb >/dev/null 2>&1 && CACHED=yes
    echo "apt-install.sh: .deb cache $APT_ARCHIVES ($CACHED = it holds files)"
fi

# Offline path: dpkg -i of every cached .deb.  The cache holds the .debs the earlier run downloaded for the same package list on the same runner image, so
# dependencies that were missing then are in it.  dpkg --dry-run first: it checks the dependencies, so nothing is half-installed when one is missing.
install_cached() {
    [ "$CACHED" = yes ] || return 1
    sudo dpkg -i --dry-run "$APT_ARCHIVES"/*.deb >/dev/null 2>&1 || return 1
    sudo dpkg -i "$APT_ARCHIVES"/*.deb
}

use_archive() {
    echo "apt-install.sh: using http://archive.ubuntu.com/ubuntu/ instead of the runner's mirror list"
    if [ -f /etc/apt/apt-mirrors.txt ]; then
        echo "http://archive.ubuntu.com/ubuntu/" | sudo tee /etc/apt/apt-mirrors.txt >/dev/null
    fi
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do
        [ -f "$f" ] && sudo sed -i 's#http://azure\.archive\.ubuntu\.com/#http://archive.ubuntu.com/#g' "$f"
    done
    ARCHIVE=yes
    $APT update || echo "apt-install.sh: apt-get update exit $? on archive.ubuntu.com"
}

ARCHIVE=no
fetched=no
for try in 1 2 3; do
    rc=0
    out=$($APT update 2>&1) || rc=$?
    printf '%s\n' "$out"
    if [ "$rc" -eq 0 ] && ! printf '%s\n' "$out" | grep -q -E '^(W|E): (Failed to fetch|Some index files failed)'; then
        fetched=yes
        break
    fi
    echo "apt-install.sh: some package lists could not be fetched (try $try of 3, apt-get exit $rc; 124 = stopped after 10 minutes)"
    [ "$try" -lt 3 ] && sleep 15
done

if [ "$fetched" = no ]; then
    if install_cached; then
        echo "apt-install.sh: package lists could not be fetched; installed from the .deb cache ($APT_ARCHIVES), no download"
        exit 0
    fi
    echo "apt-install.sh: package lists could not be fetched and the .deb cache is missing or incomplete; trying archive.ubuntu.com"
    use_archive
fi

rc=0
$APT install -y "$@" || rc=$?
if [ "$rc" -ne 0 ]; then
    echo "apt-install.sh: apt-get install exit $rc (124 = stopped after 10 minutes)"
    [ "$ARCHIVE" = yes ] && exit "$rc"
    use_archive
    $APT install -y "$@"
fi

#!/bin/sh
# ci_pacman_install.sh PACKAGE... - the MSYS2 packages of the Windows jobs (ci.yml, release.yml), with retries.
# The database sync and the upgrade happen together (pacman -Syuu, as setup-msys2's update: true did: MSYS2 does not support partial upgrades),
# up to 4 tries 15 s, 30 s, 60 s apart.  Why: on 2026-12-02 one runner's link to mirror.msys2.org stalled ("Operation too slow. Less than 1
# bytes/sec transferred the last 10 seconds") and the job failed before building anything, while a run 3 minutes later on another runner fetched
# the same files (CI flake row 119).  The packages themselves come from setup-msys2's cache (cache: true) when they are unchanged.
set -u
[ "$#" -gt 0 ] || { echo "usage: $0 PACKAGE..." >&2; exit 2; }
try=1
for wait in 15 30 60 0; do
    # (twice, as setup-msys2 does: the first pass may update only the core -- pacman, msys2-runtime -- and stop)
    if pacman --noconfirm -Syuu --overwrite '*' && pacman --noconfirm -Syuu --needed --overwrite '*' "$@"; then
        echo "ci_pacman_install: done (try $try)"
        exit 0
    fi
    [ "$wait" -gt 0 ] || break
    echo "ci_pacman_install: try $try failed; again in $wait s" >&2
    sleep "$wait"
    try=$((try + 1))
done
echo "ci_pacman_install: pacman failed $try times" >&2
exit 1

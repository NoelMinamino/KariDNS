#!/bin/sh
# ci_pkg_trim.sh DIR KEEP - on the runner, before the package cache is saved: removes from DIR every file that KEEP (made in the VM after
# "pkg clean", tests/ci_pkg_fetch_all.sh: "find . ! -type d" of the cache) does not list.  The copy of the workspace back from the VM
# adds and replaces files but deletes none, so what pkg clean removed in the VM is still here.  Without a list, or with an empty one,
# nothing is removed.  tests/run_ci_pkg_install_test.sh.
set -u
dir=${1:?usage: $0 DIR KEEP}
keep=${2:?usage: $0 DIR KEEP}
[ -d "$dir" ] && [ -s "$keep" ] || { echo "ci_pkg_trim.sh: no list of the files to keep: nothing removed"; exit 0; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/karidns_pkgtrim.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
LC_ALL=C sort "$keep" > "$tmp/keep"
(cd "$dir" && find . ! -type d) | LC_ALL=C sort > "$tmp/have"
n=0
LC_ALL=C comm -23 "$tmp/have" "$tmp/keep" > "$tmp/gone"
while IFS= read -r f; do
    rm -f -- "$dir/$f" && n=$((n + 1))
done < "$tmp/gone"
echo "ci_pkg_trim.sh: removed $n file(s) that pkg clean had removed; $(du -sh "$dir" | cut -f1) left"

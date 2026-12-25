#!/bin/sh
# ci_changes.sh - does a pull request need the macOS job of .github/workflows/ci.yml?  Reads the changed paths on stdin, one per line
# (git diff --name-only --no-renames), and prints two lines for $GITHUB_OUTPUT:
#   mac=true|false      false only when EVERY path is one that cannot change what the macOS job builds or runs (the list below).  A path
#                       that is not on the list, and an empty input (no diff: a push, a run by hand, a diff that failed), give true.
#   shared=true|false   dag, dnsqps, dnsswarm or code they build is touched: the macOS job of such a pull request has to have run before a
#                       merge, also when no runner took it (flake row 116); "CI result" says which it is.
# The list is of what is NOT needed, so that a new directory or file is tested until somebody adds it here.  tests/run_ci_changes_test.sh.
set -u
mac=false
shared=false
n=0
while IFS= read -r f || [ -n "$f" ]; do
    [ -n "$f" ] || continue
    n=$((n + 1))
    case "$f" in
        src/lib/*|tools/dag*|tools/dnsqps/*|tools/dnsswarm/*|tools/common/*|tools/cc_deps.sh|Makefile|configure|VERSION) shared=true ;;
        \"*) shared=true ;;                     # a quoted name (core.quotePath): not looked into
    esac
    case "$f" in
        docs/dnsswarm.md) need=true ;;           # tests/run_dnsswarm_test.sh runs the examples of this page
        docs/*|man/*) need=false ;;
        webadmin/*|signer/*|node/*|db/*) need=false ;;
        packaging/freebsd/*|packaging/linux/*|packaging/windows/*) need=false ;;
        tests/TEST_MATRIX.md|tests/db/*|tests/run_db_*.sh|tests/run_signer_*.sh|tests/run_webadmin_*.sh|tests/run_signzone_*.sh) need=false ;;
        LICENSE) need=false ;;
        */*) need=true ;;
        *.md) need=false ;;                     # in the top directory only (the line above takes every other path with a "/")
        *) need=true ;;
    esac
    if [ "$need" = true ]; then
        [ "$mac" = true ] || echo "ci_changes.sh: the macOS job is needed, first because of: $f" >&2
        mac=true
    fi
done
if [ "$n" -eq 0 ]; then
    echo "ci_changes.sh: no list of changed files: everything runs" >&2
    mac=true
    shared=true
fi
echo "mac=$mac"
echo "shared=$shared"

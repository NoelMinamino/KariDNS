#!/bin/sh
set -e

echo "=== Running Shared Response Cache Tests ==="

# Run from the repository root (the Makefile and the prebuilt binary live there).
cd "$(dirname "$0")/.."
. tests/lib_proc.sh

# CI hands over a prebuilt test_response_cache.  Without one, build it with the Makefile rule, the single source of truth for the
# source list and flags (a list written here went stale: dns_alias.c and others were missing).
[ -x ./test_response_cache ] || kari_make test_response_cache
./test_response_cache

echo "=== Shared Response Cache Tests: ALL PASSED ==="

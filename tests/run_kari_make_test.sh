#!/bin/sh
# tests/run_kari_make_test.sh - kari_make (tests/lib_proc.sh) runs one make at a time in a tree.  Two tests of a parallel run that both miss a program each called
# kari_make for it and both linked it; the second took the program away while a third test was about to start it (run_tsig_error_matrix_test.sh: karidns-asan
# not found).  Needs make, and lockf or flock (SKIP without them).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
command -v lockf >/dev/null 2>&1 || command -v flock >/dev/null 2>&1 || { echo "SKIP: run_kari_make_test (no lockf, no flock)"; exit 0; }
D=$(mktemp -d "${TMPDIR:-/tmp}/kari_make.XXXXXX") || exit 1
A=""; B=""
done_with() {   # the two calls are let through and waited for, then the files this test made go
    : > "$D/go"
    for p in $A $B; do wait "$p" 2>/dev/null; done
    for f in Makefile links go prog a.log b.log .kari-make.lock; do rm -f "$D/$f"; done
    rmdir "$D"
}
trap done_with EXIT
trap 'exit 1' INT TERM
# the "link": the program is taken away and made again when the file go is there (after 30 s at the latest, so that nothing stays behind)
printf 'prog:\n\trm -f prog; echo link >> links; i=0; while [ ! -f go ] && [ $$i -lt 300 ]; do sleep 0.1; i=$$((i + 1)); done; echo made > prog\n' > "$D/Makefile"
chmod 755 "$D"
if u=$(kari_tree_user "$ROOT"); then chown -R "$u" "$D"; fi
links() { if [ -f "$D/links" ]; then wc -l < "$D/links" | tr -d ' '; else echo 0; fi; }

kari_make -C "$D" prog > "$D/a.log" 2>&1 & A=$!
i=0; while [ "$(links)" = 0 ] && [ "$i" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
kari_make -C "$D" prog > "$D/b.log" 2>&1 & B=$!
sleep 2     # something that must not happen: a second link while the first one runs
during=$(links)
: > "$D/go"
wait "$A"; ra=$?; wait "$B"; rb=$?; A=""; B=""
if [ "$during" = 1 ] && [ "$(links)" = 1 ] && [ "$ra" = 0 ] && [ "$rb" = 0 ] && [ -f "$D/prog" ]; then
    echo "PASS: run_kari_make_test"
else
    echo "FAIL: run_kari_make_test: links while the first make ran: $during, in all: $(links) (1 expected), statuses $ra $rb, prog $([ -f "$D/prog" ] && echo there || echo missing)"
    sed 's/^/  a: /' "$D/a.log"; sed 's/^/  b: /' "$D/b.log"
    exit 1
fi

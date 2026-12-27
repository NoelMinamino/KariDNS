#!/bin/sh
# run_layer_lint_test.sh - the layer rule of the C sources and the sibling map (0.8 R3).
#   1. tests/check_layer_includes.pl passes on this tree: no #include goes to a higher layer (lib < config < zone < db < zoneio < server),
#      src/ctl includes only itself and lib and is included only by the server, no header base name is used twice, no source sits in the top directory or loose in tools/, no tool includes another tool,
#      the tools stay under their ceilings (docs: the script's header);
#   2. the check fails when it should: on a scratch tree each rule is broken once and the script must exit 1 and name the file
#      (an upward include, a tool over its ceiling, a collision, a .c in the top directory, a file outside the layers, a cross-tool include,
#      a loose file in tools/);
#   3. tests/check_siblings.pl --check-paths passes on this tree (every path of src/SIBLINGS exists), fails on a stale path, and
#      --diff stays advisory (exit 0);
#   4. tests/check_makefile_lists.pl passes on this tree (the lists of the Makefile agree) and fails when one is broken on a scratch copy.
#   6. tests/check_peer_open.pl passes on this tree (clear text goes to a primary or a NOTIFY target only where the configuration says so), and a second way to connect, a copy that says "clear text" itself and "not
#      verified" from another place are caught.
#   5. tests/check_backend_io.pl passes on this tree (every call that makes a descriptor or names a destination in karidns is in its list with a reason) and fails on a new
#      socketpair(), socket(), open() or mmap(), on a second call in a function that has one, on a pointer to sendto(), on a function of the manager in a file
#      that only the Backend runs and on an entry that is stale.
#   6. tests/check_tls_layout.pl passes on this tree and fails on a change of what karidns and karidns-tls exchange without a new number, on a number without a sum, on a lost mark, on a
#      second place that writes frames and on a bell or a sleep without its fence.
# Needs sh and perl only.  Run from anywhere.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
FAIL=0
ok()  { echo "  [OK] $1"; }
bad() { echo "  [FAIL] $1"; FAIL=1; }

T=$(mktemp -d "${TMPDIR:-/tmp}/layer_lint.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

LINT="perl $ROOT/tests/check_layer_includes.pl"
SIB="perl $ROOT/tests/check_siblings.pl"

# 1. this tree
OUT=$($LINT 2>&1) && ok "this tree: $OUT" || bad "this tree has a layer violation: $OUT"

# 2. a scratch tree, then one rule broken at a time
mk() {  # mk DIR: a clean tree with one file in each layer, each including the layer below
    d=$1
    mkdir -p "$d/src/lib" "$d/src/config" "$d/src/ctl" "$d/src/zone" "$d/src/db" "$d/src/zoneio" "$d/src/server/core" "$d/tools/dag" "$d/tools/dnsqps" "$d/tools/dnsswarm" "$d/tools/tapstat" "$d/tools/admin" "$d/tools/common" "$d/tests"
    echo '/* lib */'                                      > "$d/src/lib/dns_a.h"
    printf '#include "dns_a.h"\n'                         > "$d/src/config/dns_b.h"
    printf '#include "dns_b.h"\n'                         > "$d/src/zone/dns_c.h"
    printf '#include "dns_c.h"\n'                         > "$d/src/db/dns_d.h"
    printf '#include "dns_d.h"\n'                         > "$d/src/zoneio/dns_e.h"
    printf '#include "dns_a.h"\n'                         > "$d/src/ctl/ctl_g.h"
    printf '#include "dns_e.h"\n#include "dns_a.h"\n'     > "$d/src/server/core/dns_f.h"
    printf '#include "ctl_g.h"\n'                         > "$d/src/server/core/dns_g.c"
    printf '#include "dns_a.h"\n#include <stdio.h>\n'     > "$d/tools/dag/dag_x.c"
    printf '#include "dns_d.h"\n'                         > "$d/tools/admin/karicheck.c"
    printf '#include "dns_e.h"\n'                         > "$d/tools/admin/karidns_zone.c"
    echo '/* dag */'                                      > "$d/tools/dag/dag_h.h"
    echo '/* dnsqps */'                                   > "$d/tools/dnsqps/dnsqps_h.h"
    echo '/* admin */'                                    > "$d/tools/admin/admin_h.h"
    echo '/* common */'                                   > "$d/tools/common/common_h.h"
    echo '/* dnsswarm */'                                  > "$d/tools/dnsswarm/dnsswarm_h.h"
    printf '#include "common_h.h"\n'                      > "$d/tools/dnsqps/dnsqps_x.c"
    printf '#include "dnsswarm_h.h"\n#include "common_h.h"\n#include "dns_a.h"\n' > "$d/tools/dnsswarm/dnsswarm_x.c"
    mkdir -p "$d/src"; printf '[f]\nnote: n\nsrc/lib/dns_a.h\n' > "$d/src/SIBLINGS"
}
expect_fail() {  # expect_fail "what" DIR PATTERN
    OUT=$($LINT --root "$2" 2>&1); RC=$?
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q -- "$3"; then ok "$1 is caught"; else bad "$1 not caught (rc=$RC): $OUT"; fi
}

mk "$T/clean"
OUT=$($LINT --root "$T/clean" 2>&1) && ok "the scratch tree is clean" || bad "the scratch tree is not clean: $OUT"

mk "$T/up";    echo '#include "dns_b.h"' >> "$T/up/src/lib/dns_a.h"
expect_fail "an include from lib to config" "$T/up" 'src/lib/dns_a.h:2: includes dns_b.h'
mk "$T/up2";   echo '#include "dns_f.h"' >> "$T/up2/src/zoneio/dns_e.h"
expect_fail "an include from zoneio to server" "$T/up2" 'src/zoneio/dns_e.h:2: includes dns_f.h'
mk "$T/up3";   echo '#include "../../src/config/dns_b.h"' >> "$T/up3/src/lib/dns_a.h"
expect_fail "an include by a path (base name decides)" "$T/up3" 'src/lib/dns_a.h:2: includes dns_b.h'
mk "$T/tool";  echo '#include "dns_f.h"' >> "$T/tool/tools/admin/karidns_zone.c"
expect_fail "a tool that includes a server header" "$T/tool" 'tools/admin/karidns_zone.c:2: includes dns_f.h'
mk "$T/tool2"; echo '#include "dns_c.h"' >> "$T/tool2/tools/dag/dag_x.c"
expect_fail "dag over its ceiling (lib only)" "$T/tool2" 'tools/dag/dag_x.c:3: includes dns_c.h'
mk "$T/tool3"; echo '#include "dns_e.h"' >> "$T/tool3/tools/admin/karicheck.c"
expect_fail "karicheck over its ceiling (db)" "$T/tool3" 'tools/admin/karicheck.c:2: includes dns_e.h'
mk "$T/coll";  echo '/* twin */' > "$T/coll/tools/common/dns_a.h"
expect_fail "a header base name used twice" "$T/coll" 'collides with'
mk "$T/top";   echo 'int x;' > "$T/top/stray.c"
expect_fail "a .c in the top directory" "$T/top" 'stray.c: a .c / .h file in the top directory'
mk "$T/dir";   mkdir "$T/dir/src/other"; echo 'int y;' > "$T/dir/src/other/dns_g.c"
expect_fail "a file outside the layer directories" "$T/dir" 'src/other/dns_g.c: not in a known layer'

mk "$T/anglenos"; echo '#include"dns_b.h"' >> "$T/anglenos/src/lib/dns_a.h"
expect_fail "an include without a space after #include" "$T/anglenos" 'src/lib/dns_a.h:2: includes dns_b.h'
mk "$T/angle"; echo '#include <dns_b.h>' >> "$T/angle/src/lib/dns_a.h"
expect_fail "an include in angle brackets" "$T/angle" 'src/lib/dns_a.h:2: includes dns_b.h'
mk "$T/toolh"; printf '#include "shared_x.h"\n' >> "$T/toolh/tools/dag/dag_x.c"; printf '#include "dns_b.h"\n' > "$T/toolh/tools/common/shared_x.h"
expect_fail "dag -> tools/ header -> config header (the ceiling is transitive)" "$T/toolh" 'tools/common/shared_x.h:1: includes dns_b.h'
mk "$T/toolh2"; echo '#include "dag_t.h"' >> "$T/toolh2/src/lib/dns_a.h"; echo '/* tool */' > "$T/toolh2/tools/dag/dag_t.h"
expect_fail "src/ including a tools/ header" "$T/toolh2" 'src/lib/dns_a.h:2: includes dag_t.h'
mk "$T/toolh3"; printf '#include "shared_y.h"\n' >> "$T/toolh3/tools/admin/karicheck.c"; printf '#include "dns_d.h"\n' > "$T/toolh3/tools/admin/shared_y.h"
OUT=$($LINT --root "$T/toolh3" 2>&1) && ok "a tools/ header under the ceiling of its includer is quiet" || bad "a tools/ header under its ceiling was refused: $OUT"

# src/ctl is an island: only lib below it, only the server above it
mk "$T/ctlup"; echo '#include "dns_f.h"' >> "$T/ctlup/src/ctl/ctl_g.h"
expect_fail "an include from ctl to server" "$T/ctlup" 'src/ctl/ctl_g.h:2: includes dns_f.h (src/server, rank 5) from rank 1 (ctl)'
mk "$T/ctlcf"; echo '#include "dns_b.h"' >> "$T/ctlcf/src/ctl/ctl_g.h"
expect_fail "an include from ctl to config (the same rank)" "$T/ctlcf" 'src/ctl/ctl_g.h:2: includes dns_b.h (src/config): src/ctl/ includes only'
for l in lib/dns_a config/dns_b zone/dns_c zoneio/dns_e; do
    n=ctlin_${l%%/*}; mk "$T/$n"; echo '#include "ctl_g.h"' >> "$T/$n/src/$l.h"
    expect_fail "an include from ${l%%/*} to ctl" "$T/$n" "src/$l.h:[0-9]*: includes ctl_g.h"
done
# src/ctrld: the programs of the control channel include ctl and lib, and nobody includes them
mk "$T/ctrld"; mkdir "$T/ctrld/src/ctrld"; printf '#include "ctl_g.h"\n#include "dns_a.h"\n' > "$T/ctrld/src/ctrld/ctrl_h.h"; echo '#include "ctrl_h.h"' > "$T/ctrld/src/ctrld/ctrl_h.c"
OUT=$($LINT --root "$T/ctrld" 2>&1) && ok "ctrld may include ctl and lib" || bad "ctrld was refused ctl or lib: $OUT"
for l in config/dns_b zone/dns_c server/dns_f; do
    n=ctrldup_${l%%/*}; cp -R "$T/ctrld" "$T/$n"; echo "#include \"${l##*/}.h\"" >> "$T/$n/src/ctrld/ctrl_h.h"
    expect_fail "an include from ctrld to ${l%%/*}" "$T/$n" "src/ctrld/ctrl_h.h:3: includes ${l##*/}.h"
done
for f in src/server/core/dns_g.c src/ctl/ctl_g.h tools/admin/karictl.c; do
    n=ctrldin_$(echo "$f" | tr '/.' '__'); cp -R "$T/ctrld" "$T/$n"; echo '#include "ctrl_h.h"' >> "$T/$n/$f"
    expect_fail "$f including ctrld" "$T/$n" "$f:[0-9]*: includes ctrl_h.h"
done
mk "$T/ctldag"; echo '#include "ctl_g.h"' >> "$T/ctldag/tools/dag/dag_x.c"
expect_fail "dag including ctl" "$T/ctldag" 'tools/dag/dag_x.c:3: includes ctl_g.h (src/ctl, rank 1): over the'

# the per-directory rules of tools/
mk "$T/ctl";   echo '#include "dns_b.h"' > "$T/ctl/tools/admin/karictl.c"
expect_fail "karictl over its ceiling (lib only)" "$T/ctl" 'tools/admin/karictl.c:1: includes dns_b.h'
mk "$T/ctlr";  echo '#include "dns_b.h"' > "$T/ctlr/tools/admin/karictl_report.c"
expect_fail "karictl_report.c has the ceiling of karictl" "$T/ctlr" 'tools/admin/karictl_report.c:1: includes dns_b.h'
mk "$T/ctlc";  printf '#include "helper.c"\n' > "$T/ctlc/tools/admin/karictl.c"; printf '#include "dns_b.h"\n' > "$T/ctlc/tools/admin/helper.c"
expect_fail "karictl -> same-dir .c -> config header (the ceiling propagates across .c includes)" "$T/ctlc" 'tools/admin/helper.c:1: includes dns_b.h'
mk "$T/x1";    echo '#include "dnsqps_h.h"' >> "$T/x1/tools/dag/dag_x.c"
expect_fail "dag including a dnsqps header" "$T/x1" 'tools/dag/dag_x.c:3: includes tools/dnsqps/dnsqps_h.h'
mk "$T/x2";    echo '#include "admin_h.h"' >> "$T/x2/tools/dag/dag_x.c"
expect_fail "dag including an admin header" "$T/x2" 'tools/dag/dag_x.c:3: includes tools/admin/admin_h.h'
mk "$T/x3";    echo '#include "../dag/dag_h.h"' >> "$T/x3/tools/admin/karidns_zone.c"
expect_fail "admin including a dag header by a path" "$T/x3" 'tools/admin/karidns_zone.c:2: includes tools/dag/dag_h.h'
mk "$T/x4";    echo '#include "dag_h.h"' >> "$T/x4/tools/common/common_h.h"
expect_fail "tools/common including a tool header" "$T/x4" 'tools/common/common_h.h:2: includes tools/dag/dag_h.h'
mk "$T/x5";    echo '#include "../dag/dag_x.c"' >> "$T/x5/tools/dnsqps/dnsqps_x.c"
expect_fail "dnsqps including a .c of dag" "$T/x5" 'tools/dnsqps/dnsqps_x.c:2: includes tools/dag/dag_x.c'
mk "$T/x6";    echo '#include "dnsqps_h.h"' >> "$T/x6/tools/dnsswarm/dnsswarm_x.c"
expect_fail "dnsswarm including a dnsqps header" "$T/x6" 'tools/dnsswarm/dnsswarm_x.c:4: includes tools/dnsqps/dnsqps_h.h'
mk "$T/x7";    echo '#include "dag_h.h"' >> "$T/x7/tools/dnsswarm/dnsswarm_x.c"
expect_fail "dnsswarm including a dag header" "$T/x7" 'tools/dnsswarm/dnsswarm_x.c:4: includes tools/dag/dag_h.h'
mk "$T/x8";    echo '#include "dnsswarm_h.h"' >> "$T/x8/tools/dnsqps/dnsqps_x.c"
expect_fail "dnsqps including a dnsswarm header" "$T/x8" 'tools/dnsqps/dnsqps_x.c:2: includes tools/dnsswarm/dnsswarm_h.h'
mk "$T/x9";    echo '#include "dns_b.h"' >> "$T/x9/tools/dnsswarm/dnsswarm_x.c"
expect_fail "dnsswarm over its ceiling (lib only)" "$T/x9" 'tools/dnsswarm/dnsswarm_x.c:4: includes dns_b.h'
mk "$T/x10";   echo '#include "dns_f.h"' >> "$T/x10/tools/dnsswarm/dnsswarm_x.c"
expect_fail "dnsswarm including a server header" "$T/x10" 'tools/dnsswarm/dnsswarm_x.c:4: includes dns_f.h'
mk "$T/loose";  echo 'int x;' > "$T/loose/tools/stray.c"
expect_fail "a .c directly in tools/" "$T/loose" 'tools/stray.c: a .c / .h file directly in tools/'
mk "$T/looseh"; echo '/* h */' > "$T/looseh/tools/stray.h"
expect_fail "a .h directly in tools/" "$T/looseh" 'tools/stray.h: a .c / .h file directly in tools/'
mk "$T/tdir";   mkdir "$T/tdir/tools/other"; echo 'int y;' > "$T/tdir/tools/other/x.c"
expect_fail "a file in an unknown tool directory" "$T/tdir" 'tools/other/x.c: not in a known tool directory'

# only the tracked files count where git is there: an untracked scratch file passes, the same file added fails
mk "$T/git_untracked"
if command -v git >/dev/null 2>&1 && git -C "$T/git_untracked" init -q . >/dev/null 2>&1; then
    G="git -C $T/git_untracked"
    $G add -A >/dev/null 2>&1
    echo 'int x;' > "$T/git_untracked/scratch.c"
    OUT=$($LINT --root "$T/git_untracked" 2>&1) && ok "an untracked scratch.c in the top directory is ignored" || bad "an untracked scratch.c failed the check: $OUT"
    OUT=$($LINT --all-files --root "$T/git_untracked" 2>&1); RC=$?
    [ $RC -eq 1 ] && ok "--all-files looks at the untracked file too" || bad "--all-files did not fail on scratch.c (rc=$RC): $OUT"
    $G add scratch.c >/dev/null 2>&1
    expect_fail "a tracked scratch.c in the top directory" "$T/git_untracked" 'scratch.c: a .c / .h file in the top directory'
else
    # no git in this VM (e.g. coverage image): stub `git ls-files -z` so the tracked-vs-untracked path still runs without skipping
    mkdir -p "$T/fakebin" "$T/git_untracked/.git"
    cat > "$T/fakebin/git" <<'EOF'
#!/bin/sh
exec perl -e 'open my $f, "<", $ENV{FAKE_GIT_LIST} or exit 1; while (<$f>) { chomp; print "$_\0" if length; }'
EOF
    chmod +x "$T/fakebin/git"
    (cd "$T/git_untracked" && find src tools -name '*.[ch]') > "$T/tracked.list"
    echo 'int x;' > "$T/git_untracked/scratch.c"
    OUT=$(PATH="$T/fakebin:$PATH" FAKE_GIT_LIST="$T/tracked.list" $LINT --root "$T/git_untracked" 2>&1) && ok "an untracked scratch.c in the top directory is ignored (stub git)" || bad "an untracked scratch.c failed the check: $OUT"
    OUT=$(PATH="$T/fakebin:$PATH" FAKE_GIT_LIST="$T/tracked.list" $LINT --all-files --root "$T/git_untracked" 2>&1); RC=$?
    [ $RC -eq 1 ] && ok "--all-files looks at the untracked file too (stub git)" || bad "--all-files did not fail on scratch.c (rc=$RC): $OUT"
    echo 'scratch.c' >> "$T/tracked.list"
    OUT=$(PATH="$T/fakebin:$PATH" FAKE_GIT_LIST="$T/tracked.list" $LINT --root "$T/git_untracked" 2>&1); RC=$?
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q -- 'scratch.c: a .c / .h file in the top directory'; then ok "a tracked scratch.c in the top directory is caught (stub git)"; else bad "a tracked scratch.c not caught (rc=$RC): $OUT"; fi
fi

# a downward include and a tool inside its ceiling stay quiet (done by the clean tree: karicheck -> db, karidns_zone -> zoneio, dag -> lib,
# dnsqps -> tools/common, dnsswarm -> its own header, tools/common and lib)

# 3. the sibling map
OUT=$($SIB --check-paths 2>&1) && ok "src/SIBLINGS: $OUT" || bad "src/SIBLINGS has a stale path: $OUT"
OUT=$($SIB --root "$T/clean" --check-paths 2>&1) && ok "the scratch map is accepted" || bad "the scratch map is refused: $OUT"
mk "$T/stale"; echo 'src/lib/no_such_file.c' >> "$T/stale/src/SIBLINGS"
OUT=$($SIB --root "$T/stale" --check-paths 2>&1); RC=$?
if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q 'no_such_file.c: no such file'; then ok "a stale path is caught"; else bad "a stale path is not caught (rc=$RC): $OUT"; fi
mk "$T/nonote"; printf '[g]\nsrc/lib/dns_a.h\n' >> "$T/nonote/src/SIBLINGS"
OUT=$($SIB --root "$T/nonote" --check-paths 2>&1); RC=$?
if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q '\[g\]: no note'; then ok "a family without a note is caught"; else bad "a family without a note is not caught (rc=$RC): $OUT"; fi
OUT=$($SIB --root "$T/clean" src/lib/dns_a.h tests/unrelated.c 2>&1); RC=$?
if [ $RC -eq 0 ] && printf '%s\n' "$OUT" | grep -q '^\[f\] touched: src/lib/dns_a.h'; then ok "FILE names the family (advisory, exit 0)"; else bad "FILE listing failed (rc=$RC): $OUT"; fi
OUT=$($SIB --root "$T/clean" --diff no-such-base 2>&1); RC=$?
[ $RC -eq 0 ] && ok "--diff with a base that does not exist still exits 0" || bad "--diff exited $RC: $OUT"

# 4. the lists of the Makefile (0.8): a scratch copy of the Makefile and the sources it names, one list broken at a time
LISTS="perl $ROOT/tests/check_makefile_lists.pl"
OUT=$($LISTS 2>&1) && ok "this tree: $OUT" || bad "the Makefile lists of this tree disagree: $OUT"
mkdir "$T/lists"
{ find src tools tests -name '*.[ch]'; echo tests/run_all_suite.sh; echo Makefile; } | tar -cf - -T - | tar -xf - -C "$T/lists"
OUT=$($LISTS --root "$T/lists" 2>&1) && ok "the scratch copy passes before a mutation" || bad "the scratch copy failed before a mutation: $OUT"
expect_list_fail() {  # expect_list_fail "what" PERL-SUBSTITUTION PATTERN
    perl -pe "$2" Makefile > "$T/lists/Makefile"
    OUT=$($LISTS --root "$T/lists" 2>&1); RC=$?
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q -- "$3"; then ok "$1 is caught"; else bad "$1 not caught (rc=$RC): $OUT"; fi
}
expect_list_fail "a unit test missing from UT_BINS" 's/^(UT_BINS = .*) test_cidr /$1 /' 'test_cidr: not in UT_BINS'
expect_list_fail "a unit test that coverage-build leaves out" 's/^(\t.*) test_park_worker /$1 / if /MAKE.*test_dns_diag /' 'test_park_worker: coverage-build does not build it'
expect_list_fail "a unit test that clean leaves" 's/^(\trm -f .*) test_cidr /$1 /' 'test_cidr: clean does not remove it'
expect_list_fail "a name listed twice" 's/^(UT_BINS = .*)/$1 test_cidr/' 'UT_BINS: test_cidr is listed 2 times'
expect_list_fail "a source that does not exist" 's/^(WIRE_SRCS = .*)/$1 src\/lib\/no_such.c/' 'src/lib/no_such.c does not exist'

# 5. the Backend makes no I/O of its own: one new call at a time on the scratch copy (complete again)
BIO="perl $ROOT/tests/check_backend_io.pl"
OUT=$($BIO 2>&1) && ok "this tree: $OUT" || bad "a call that is not in the list of check_backend_io.pl: $OUT"
cp Makefile "$T/lists/Makefile"
OUT=$($BIO --root "$T/lists" 2>&1) && ok "the scratch copy passes before a mutation" || bad "the scratch copy failed before a mutation: $OUT"
expect_io_fail() {  # expect_io_fail "what" FILE PERL-SUBSTITUTION PATTERN
    perl -0pe "$3" "$2" > "$T/lists/$2"
    if cmp -s "$2" "$T/lists/$2"; then bad "$1: the mutation changed nothing"; return; fi
    OUT=$($BIO --root "$T/lists" 2>&1); RC=$?
    cp "$2" "$T/lists/$2"
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q -- "$4"; then ok "$1 is caught"; else bad "$1 not caught (rc=$RC): $OUT"; fi
}
L=src/server/core/dns_tls_link.c
expect_io_fail "a socketpair() in the Backend" $L 's/(int tls_reload_wait\(int ms\) \{)/$1\n  int sv[2]; (void)socketpair(AF_UNIX, SOCK_STREAM, 0, sv);/' 'tls_reload_wait() uses socketpair 1 time(s), the list has 0.*explicit approval of the project owner BEFORE'
expect_io_fail "a second call in a function that has one" src/server/core/dns_control.c 's/(static int control_kq_rebuild\([^{]*\{)/$1\n  (void)kqueue();/' 'control_kq_rebuild() uses kqueue 2 time(s), the list has 1'
expect_io_fail "a socket() in another function" $L 's/(uint32_t tls_reload_request\(void\) \{)/$1\n  (void)socket(AF_INET, SOCK_DGRAM, 0);/' 'tls_reload_request() uses socket 1 time(s), the list has 0.*explicit approval'
expect_io_fail "an open() in the query path" src/server/query/dns_edns_resp.c 's/(void edns_resp_transport\(bool tls, bool pad\) \{)/$1 if (pad) (void)open("x", 0);/' 'edns_resp_transport() uses open 1 time(s)'
expect_io_fail "a sendto() behind a pointer" src/server/query/dns_edns_resp.c 's/(void edns_resp_transport\(bool tls, bool pad\) \{)/static void *const g_out = (void *)sendto;\n$1/' 'uses sendto& 1 time(s)'
expect_io_fail "gmtime_r(), which opens a file of the C library," $L 's/(uint32_t tls_reload_request\(void\) \{)/$1\n  time_t t = 0; struct tm tm; (void)gmtime_r(&t, &tm);/' 'tls_reload_request() uses gmtime_r 1 time(s), the list has 0.*dns_utc_text()'
expect_io_fail "a mapping of a descriptor" $L 's/(uint32_t tls_reload_request\(void\) \{)/$1\n  (void)mmap(0, 4096, PROT_READ, MAP_SHARED, g_tls_srv.req_fd, 0);/' 'tls_reload_request() uses mmap 1 time(s), the list has 0'
expect_io_fail "a function of the manager in a file of the Backend" $L 's/(uint32_t tls_reload_request\(void\) \{)/$1\n  (void)child_send_fds(g_tls_srv.req_fd, "x", 1, 0, 0);/' 'names child_send_fds() of src/server/core/dns_child_sup.h: the Backend runs this file'
expect_io_fail "a call in an inline function of a header" src/server/core/dns_tls_link.h 's/(uint32_t tls_reload_request\(void\);)/$1\nstatic inline int one_more(void) { return socket(AF_INET, SOCK_DGRAM, 0); }/' 'dns_tls_link.h:.*one_more() uses socket 1 time(s), the list has 0'
expect_io_fail "a socket() in a header that the Backend's sources include" src/server/core/dns_msg_serve.h 's/(  if \(msg_len < DNS_HEADER_SIZE\) \{)/  (void)socket(AF_INET, SOCK_DGRAM, 0);\n$1/' 'msg_serve() uses socket 1 time(s), the list has 0.*explicit approval'
expect_io_fail "an entry that matches nothing any more" src/server/core/dns_plugin_sup.c 's/socketpair\(AF_UNIX/other_pair(AF_UNIX/' 'matches no call any more'

# 6. clear text to a primary or a NOTIFY target only where the configuration says so
PEER="perl $ROOT/tests/check_peer_open.pl"
OUT=$($PEER 2>&1) && ok "this tree: $OUT" || bad "clear text could go where tls is written: $OUT"
expect_peer_fail() {  # expect_peer_fail "what" FILE PERL-SUBSTITUTION PATTERN
    perl -0pe "$3" "$2" > "$T/lists/$2"
    if cmp -s "$2" "$T/lists/$2"; then bad "$1: the mutation changed nothing"; return; fi
    OUT=$($PEER --root "$T/lists" 2>&1); RC=$?
    cp "$2" "$T/lists/$2"
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q -- "$4"; then ok "$1 is caught"; else bad "$1 not caught (rc=$RC): $OUT"; fi
}
expect_peer_fail "a second way to connect" src/server/xfr/dns_axfr_ixfr.c 's/(static int xfr_port\(const xfr_primary_t \*p\) \{)/static int other(void) {\n  return broker_connect(0, 0, 0, 0);\n}\n$1/' 'dns_axfr_ixfr.c: other() has broker_connect'
expect_peer_fail "a NOTIFY that goes past the look at its value" src/server/xfr/dns_notify.c 's/(static void notify_xmit\(notify_pending_t \*p\) \{)/$1 (void)send(g_notify_ipc[1], p->pkt, p->pkt_len, 0);/' 'notify_xmit() has g_notify_ipc'
expect_peer_fail "a copy that says clear text itself" src/server/core/dns_snapshot_rcu.c 's/(mx->catalog_master->via) = [^;]*;/$1.way = PEER_PLAIN;/' 'dns_snapshot_rcu.c: .* has PEER_PLAIN'
expect_peer_fail "the parser says it too early" src/config/dns_config_parser.c 's/(    memset\(e, 0, sizeof\(\*e\)\);\n    \(\*count\)\+\+;)/$1\n    e->via.way = PEER_PLAIN;/' 'parse_notify_targets() has PEER_PLAIN 2 time(s), the list says 1'
expect_peer_fail "\"not verified\" from another place" src/server/xfr/dns_peer.c 's/(void peer_close\(peer_conn_t \*c\) \{)/$1\n  (void)TLS_V_NONE;/' 'peer_close() has TLS_V_NONE'

# 7. the number of what karidns and karidns-tls exchange
LAY="perl tests/check_tls_layout.pl"
cp tests/check_tls_layout.pl "$T/lists/tests/check_tls_layout.pl"
OUT=$($LAY 2>&1) && ok "this tree: $OUT" || bad "what karidns and karidns-tls exchange: $OUT"
expect_layout() {  # expect_layout RC "what" FILE PERL-SUBSTITUTION PATTERN
    perl -0pe "$4" "$3" > "$T/lists/$3"
    if cmp -s "$3" "$T/lists/$3"; then bad "$2: the mutation changed nothing"; return; fi
    OUT=$(cd "$T/lists" && $LAY 2>&1); RC=$?
    cp "$3" "$T/lists/$3"
    if [ $RC -eq "$1" ] && printf '%s\n' "$OUT" | grep -q -- "$5"; then ok "$2"; else bad "$2: rc=$RC: $OUT"; fi
}
expect_layout 1 "a field more in a frame is caught" src/tls/tls_ring.h 's/(uint32_t qid, aux);/$1, more;/' 'Layout 2 is in no release yet'
expect_layout 1 "another order of the descriptors is caught" src/server/core/dns_tls_sup.c 's/(child_fd\(st, s->ctl_theirs, &in\);\s+)(child_fd\(st, s->shm_fd, &map\);\s+)/$2$1/' 'exchange has changed'
expect_layout 1 "a counter in the middle of the page is caught" src/tls/tls_msg.h 's/(  _Atomic uint64_t late_wakes;)/  _Atomic uint64_t one_more;\n$1/' 'exchange has changed'
expect_layout 1 "a number without a sum is caught" src/tls/tls_msg.h 's/(define TLS_LAYOUT )2u/${1}3u/' 'TLS_LAYOUT is 3, which has no line'
expect_layout 1 "a lost mark is caught" src/tls/tls_ring.h 's/\/\* layout: end \*\///' 'not 1'
expect_layout 0 "another comment and other blanks are no change" src/tls/tls_ring.h 's/(uint32_t len, slot;)/uint32_t  len,slot; \/* a new comment *\//' 'OK (layout 2)'
expect_layout 1 "a second place that ends queries is caught" src/server/core/dns_tls_link.c 's/(uint32_t tls_reload_request\(void\) \{)/$1\n  tls_ring_put(0, 0, 0, 0);/' 'dns_tls_link.c: names tls_ring_put() 1 time(s), not 0'
expect_layout 1 "a bell without its fence is caught" src/tls/tls_ring.c 's/(void tls_bell\([^{]*\{\s*)atomic_thread_fence\(memory_order_seq_cst\);/$1/' 'the first statement of tls_bell()'
expect_layout 1 "a weaker fence of the bell is caught" src/tls/tls_ring.c 's/(void tls_bell\([^{]*\{\s*atomic_thread_fence\(memory_order_)seq_cst/$1acq_rel/' 'the first statement of tls_bell()'
expect_layout 1 "a sleep without its fence is caught" src/tls/tls_ring.c 's/atomic_thread_fence\(memory_order_seq_cst\);(\s*const bool awake)/$1/' 'tls_sleep() must have'
perl -pe "s/released => ''/released => '0.8.0'/" tests/check_tls_layout.pl > "$T/lists/tests/check_tls_layout.pl"
expect_layout 1 "a change of a released layout needs a new number" src/tls/tls_ring.h 's/TLS_OPEN_MAX 16u/TLS_OPEN_MAX 32u/' 'the layout of release 0.8.0: raise it'

[ $FAIL -eq 0 ] && echo "run_layer_lint_test: PASS" || echo "run_layer_lint_test: FAIL"
exit $FAIL

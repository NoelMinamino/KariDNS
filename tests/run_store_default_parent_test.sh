#!/bin/sh
# ==============================================================================
# tests/run_store_default_parent_test.sh - a start as root makes the parent of the default zone store (0.7.x, audit L12)
# ==============================================================================
# The default store /var/db/karidns/store needs /var/db/karidns, which the package and `make install` make.  A binary installed by hand
# ran without the store (a NOTICE only), and a large database then held every zone in memory.  A start as root now makes /var/db/karidns
# (root, 0755, as the package does), in the Frontend before the privileges are dropped, and the store is on:
#  1. no /var/db/karidns: a config-only server with a secondary zone (the default store without a database block) started as root makes it
#     root 0755, the store directory is the run user's with mode 0700 and locked, and the start says so (NOTICE `made /var/db/karidns`)
#  2. a second start finds it: the line is not said again
# The decisions themselves (not root: a WARNING with the path and the fix; a missing /var/db; a file in the way) are in test_db_store
# (`lock` part).  Needs root, and SKIPs when /var/db/karidns exists (an installed server's directory is never touched); it removes what it
# made.  KARIDNS_NO_DEFAULT_STORE (set to 1 by lib_proc.sh for every other test) is 0 for this server only.
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"

[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (only a start as root makes /var/db/karidns)"; exit 0; }
[ -d /var/db ] || { echo "SKIP: no /var/db"; exit 0; }
if [ -e /var/db/karidns ] || [ -L /var/db/karidns ]; then echo "SKIP: /var/db/karidns exists (not touched)"; exit 0; fi
[ -x "$ROOT/karidns" ] || kari_make -C "$ROOT" karidns
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"

W="$(mktemp -d "${TMPDIR:-/tmp}/storeparent.XXXXXX")"
chmod 755 "$W"
PORT=$(kari_port 0 $((30000 + $$ % 5000)))
CONF="$W/karidns.conf"
SPID=""
MADE=0
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }

stop() {
    [ -z "$SPID" ] || kill "$SPID" 2>/dev/null || true
    [ -z "$SPID" ] || wait "$SPID" 2>/dev/null || true
    SPID=""
    kari_kill_conf "$CONF"
    kari_wait_no_proc "$CONF" 10 || true
}
cleanup() {
    _st=$?
    set +e
    stop
    [ "$MADE" = 1 ] && rm -rf /var/db/karidns
    rm -rf "$W"
    exit "$_st"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat > "$CONF" <<EOF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; user "nobody"; group "nobody"; };
zone "sec.test" { type secondary; masters { 127.0.0.1 port $((PORT + 1)); }; };
EOF

start() {
    KARIDNS_NO_DEFAULT_STORE=0 "$ROOT/karidns" -f "$CONF" > "$W/$1.log" 2>&1 &
    SPID=$!
    MADE=1                                                       # (from here on /var/db/karidns may exist: ours)
    _i=0
    while [ ! -e /var/db/karidns/store/lock ] && [ "$_i" -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done
}

echo "== 1. no /var/db/karidns: a start as root makes it"
start s1
if [ -d /var/db/karidns ] && [ "$(stat -f '%Su %Lp' /var/db/karidns)" = "root 755" ]; then
    pass "/var/db/karidns made, root 0755"
else
    fail "/var/db/karidns: $(ls -ld /var/db/karidns 2>&1)"
fi
if [ -e /var/db/karidns/store/lock ] && [ "$(stat -f '%Su %Lp' /var/db/karidns/store)" = "nobody 700" ]; then
    pass "the store directory is the run user's, 0700, with its lock file"
else
    fail "the store: $(ls -la /var/db/karidns/store 2>&1)"
fi
if kari_wait_log "$W/s1.log" "made /var/db/karidns (mode 0755) for the default zone store" 5; then
    pass "the start says it made /var/db/karidns"
elif grep -q "zone store is off" "$W/s1.log"; then
    fail "the store is off: $(grep 'zone store is off' "$W/s1.log")"
else
    echo "  (the server's log has no line of the start: syslog only)"; tail -5 "$W/s1.log"
    fail "no line that /var/db/karidns was made"
fi
stop

echo "== 2. a second start: /var/db/karidns is there, nothing is made"
start s2
sleep 1
if [ -e /var/db/karidns/store/lock ] && ! grep -q "made /var/db/karidns" "$W/s2.log" && ! grep -q "zone store is off" "$W/s2.log"; then
    pass "the store is used, no line about /var/db/karidns"
else
    fail "second start: $(grep -E 'made /var/db/karidns|zone store is off' "$W/s2.log")"
fi
stop

echo "store default parent: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]

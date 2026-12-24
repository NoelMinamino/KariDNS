#!/bin/sh
# run_db_store_fill_state_test.sh - 0.8: the server says in words that the first fill of its zone store is not on disk yet, and why.  The real karidns, karidns-dbloader and SQLite3; the store is on a
# small tmpfs.  Checked:
#   1. the first start with a named store directory: the WARNING store.new (every zone is read; normal at the first start); no such line at a restart
#   2. a disk with too little room for the checkpoint that ends the first fill: karictl store (text, -j), dbstatus, status and stats say that the fill is not on disk, since when, what is missing and what a
#      crash goes back to; the log has the WARNING (store.full)
#   3. room again: the end is written with no reload and the lines are gone; kill -9 and a restart: every zone is in the store
# Root only (the mount, and the loader runs as nobody); SKIP otherwise, and where tmpfs cannot be mounted.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

[ "$(id -u)" = "0" ] || { echo "SKIP: run_db_store_fill_state_test.sh needs root"; exit 0; }
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the sanitizer build leaks what a SIGKILL'd server never frees)

NZ=200
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_fillstate.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; MP=""
cleanup() {
    set +e
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/a.conf"
    [ -n "$MP" ] && umount -f "$MP" > /dev/null 2>&1
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PA=$(kari_port 0 $((26000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

mkdir "$T/db" "$T/small"
sh tests/db/gen_sqlite3_zones.sh "$T/db/z.db" "$NZ" 7 > "$T/gen.log" 2>&1 || { echo "  [FAIL] the database was not made"; cat "$T/gen.log"; exit 1; }
chown -R nobody "$T/db"; chmod 600 "$T/db/"*.db*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
mount -t tmpfs -o size=64m tmpfs "$T/small" 2> "$T/mount.err" || { echo "SKIP: tmpfs cannot be mounted: $(cat "$T/mount.err")"; exit 0; }
MP="$T/small"
chown nobody "$MP"; chmod 700 "$MP"
cat > "$T/ctl.conf" <<EOC
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOC
chmod 600 "$T/ctl.conf"
cat > "$T/a.conf" <<EOC
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PA; notify no;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; };
               park-timeout 5000; store "$MP/store"; store-threads 2; store-segment-size 1m; store-scrub-interval off; };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOC
KA="./karictl -c $T/ctl.conf"
sf() { $KA store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }
prom() { $KA stats 2>/dev/null | sed -n "s/^$1 //p" | head -1; }
waitfor() { w=$1; shift; i=0; while kari_poll i $((w * 10)) $((w + 60)); do "$@" && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
start() {   # start LOG
    "$KARIDNS" -c "$T/a.conf" -f > "$T/$1" 2>&1 &
    SRV=$!
    kari_wait_log "$T/$1" "initial load complete" 60 || { fail "$1: no 'initial load complete'"; tail -20 "$T/$1"; }
}

echo "== 1. and 2. the first start, on a disk with no room for the checkpoint that ends the first fill"
# (the checkpoint wants 8 MiB to stay free, the slack of the journal, and what it writes)
dd if=/dev/zero of="$MP/filler" bs=1m count=$(( ($(df -k "$MP" | awk 'NR == 2 { print $4 }') - 6144) / 1024 )) 2> /dev/null
start a1.log
grep -q "\[Store\] (store.new) the zone store in $MP/store is new and empty: every zone of the database is read and stored (a first fill)\. This is normal at the first start" "$T/a1.log" &&
    pass "the first start says that the store is new (store.new) and that this is normal then" || fail "no store.new line: $(grep Store "$T/a1.log" | head -4)"
grep -q "\[Store\] the zone store was created in $MP/store: " "$T/a1.log" && pass "the line of the new store does not say 'first use' behind it" || fail "the line of the new store: $(grep 'was created' "$T/a1.log" | cut -c1-160)"
blocked() { [ "$(sf store.bulk.on_disk)" = 0 ] && [ "$(sf store.bulk.end_error)" != none ]; }
waitfor 60 blocked && pass "the end of the first fill cannot be written (store.bulk.on_disk=0, end_error=$(sf store.bulk.end_error), it needs $(sf store.bulk.end_need_bytes) bytes)" ||
    fail "the end of the fill is not blocked: $($KA store -k | grep -E '^store\.(bulk|space|state)' | tr '\n' ' ')"
$KA store > "$T/store.txt" 2>&1
W="^first fill: not on disk yet, since 20[0-9-]* [0-9:]* UTC: it ended at 20[0-9-]* [0-9:]* UTC and there is no room for its last checkpoint (about [1-9][0-9]* bytes, [0-9]* free); a crash or a power loss now goes back to 20[0-9-]* [0-9:]* UTC with 0 zone(s) stored, the rest is read from the database again$"
head -1 "$T/store.txt" | grep -q "$W" && pass "karictl store says it in its first line: $(head -1 "$T/store.txt" | cut -c1-110)..." || fail "karictl store: $(head -2 "$T/store.txt")"
$KA dbstatus > "$T/dbs.txt" 2>&1
grep -q "$W" "$T/dbs.txt" && pass "karictl dbstatus says it too" || fail "karictl dbstatus: $(head -4 "$T/dbs.txt")"
$KA store -j 2>/dev/null | grep -q '"store.bulk.on_disk":0,"store.bulk.not_on_disk_since_unix":[1-9][0-9]*,"store.bulk.crash_point_unix":[1-9][0-9]*,"store.bulk.crash_point_stored":0,"store.bulk.end_error":"[^"]*","store.bulk.end_need_bytes":[1-9]' &&
    pass "karictl store -j has the fields" || fail "karictl store -j: $($KA store -j | tr ',' '\n' | grep bulk | tr '\n' ' ')"
$KA status > "$T/st.txt" 2>&1
grep -q "^zone store: first fill not on disk yet, its last checkpoint cannot be written" "$T/st.txt" && pass "karictl status has a line about it" || fail "karictl status: $(grep -i -E 'store|database' "$T/st.txt")"
[ "$(prom karidns_store_fill_not_on_disk)" = 1 ] && [ "$(prom karidns_store_fill_blocked)" = 1 ] && [ "$(prom karidns_store_fill_since_seconds)" -gt 1000000000 ] 2>/dev/null &&
    pass "karictl stats: karidns_store_fill_not_on_disk 1, karidns_store_fill_blocked 1, karidns_store_fill_since_seconds $(prom karidns_store_fill_since_seconds)" || fail "karictl stats: $($KA stats | grep '^karidns_store')"
$KA stats -f json 2>/dev/null | grep -q '"store_fill":"blocked","store_fill_since":[1-9]' && pass "karictl stats -f json: store_fill blocked" || fail "karictl stats -f json has no store_fill"
kari_wait_log "$T/a1.log" "\[Store\] (store.full) store: the first fill is not on disk, 0 min after its end: the checkpoint that ends it needs about [1-9][0-9]* bytes and [0-9]* are free" 5 &&
    pass "the log has the WARNING with what is missing" || fail "no line of the blocked end in the log: $(grep 'store:' "$T/a1.log" | tail -4)"

echo "== 3. room again"
rm -f "$MP/filler"
ended() { [ "$(sf store.bulk.on_disk)" = 1 ] && [ "$(sf store.zones.stored)" = "$NZ" ]; }
waitfor 90 ended && pass "the fill is on disk and all $NZ zones are stored, with no reload" || fail "on_disk=$(sf store.bulk.on_disk) stored=$(sf store.zones.stored) of $NZ, end_error=$(sf store.bulk.end_error)"
$KA store > "$T/store.txt" 2>&1; $KA dbstatus > "$T/dbs.txt" 2>&1; $KA status > "$T/st.txt" 2>&1
grep -q "not on disk" "$T/store.txt" "$T/dbs.txt" "$T/st.txt" && fail "a line about the fill is still there: $(grep -h 'not on disk' "$T/store.txt" "$T/dbs.txt" "$T/st.txt")" || pass "karictl store, dbstatus and status say nothing about it any more"
[ "$(sf store.bulk.end_error)" = none ] && [ "$(sf store.bulk.not_on_disk_since_unix)" = 0 ] && [ "$(prom karidns_store_fill_not_on_disk)" = 0 ] && $KA stats -f json 2>/dev/null | grep -q '"store_fill":"on-disk","store_fill_since":0' &&
    pass "the fields are back to on disk" || fail "the fields: $($KA store -k | grep '^store.bulk' | tr '\n' ' ')"
kari_kill_tree "$SRV"; SRV=""; kari_kill_conf "$T/a.conf"
i=0; while [ -n "$(kari_conf_pids "$T/a.conf")" ] && kari_poll i 600; do sleep 0.1; i=$((i + 1)); done
start a2.log
[ "$(sf store.zones.stored)" = "$NZ" ] && [ "$(sf store.bulk.recoveries)" = 0 ] && pass "after kill -9 the store holds all $NZ zones" || fail "after kill -9: stored=$(sf store.zones.stored), bulk.recoveries=$(sf store.bulk.recoveries)"
grep -q "(store.new)" "$T/a2.log" && fail "a store.new line at a start on a store that is there" || pass "no store.new line at the restart"

echo "run_db_store_fill_state_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]

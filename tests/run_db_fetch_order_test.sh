#!/bin/sh
# run_db_fetch_order_test.sh - store none: a zone that changes while it is being read for a query is served in its last version (0.8), with the real karidns and karidns-dbloader.
#
# With `store none` the loader keeps a list of what the server has.  The versions of a load go to the server on one stream and those a query asked for on another, and the server may drop the second or
# install the two in either order.  The loader took the version that was read for a query as the one the server has: when it was not, the next loads found "the server has this version" and never sent the
# last change (`karictl reload` neither) until the zone changed again or left memory (0.7.0 to 0.7.2).
#   A  the read of version 3 was asked for when the server knew version 1, and version 2 came meanwhile: the server drops 3
#   B  a load that read version 2 sends it after a query has brought version 3
#   C  records change without a new serial while the zone is being read (its data is thought to be in memory: the load sends the zone)
#   D  the same with a zone that was not in memory when the loader started (the load sends its summary)
#   E  as C, and the old records come while the loader is at a load of another zone alone (`karictl reload ZONE`), which looks at no other zone
# Nothing changes after that and nobody reloads: the server has to have what the database has within seconds, and keep it.
# DB_BACKEND=postgresql (run_db_fetch_order_pg_test.sh): the same with PostgreSQL.
# Needs the builds with the test switches: ./karidns or ./karidns-evict, ./karidns-dbloader or ./karidns-dbloader-evict (`make evict karidns-dbloader-evict`; the build of `make coverage` has them).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

has() { [ -x "$2" ] && grep -q "$1" "$2" 2>/dev/null; }
if [ -z "${KARIDNS:-}" ]; then KARIDNS=./karidns; has 'no such zone in memory' ./karidns || KARIDNS=./karidns-evict; fi
if [ -z "${LOADER:-}" ]; then LOADER=./karidns-dbloader; has KARIDNS_TEST_FETCH_HOLD ./karidns-dbloader || LOADER=./karidns-dbloader-evict; fi
has 'no such zone in memory' "$KARIDNS" || { echo "SKIP: $KARIDNS has no test switches (make evict)"; exit 0; }
has KARIDNS_TEST_FETCH_HOLD "$LOADER" || { echo "SKIP: $LOADER has no test switches (make karidns-dbloader-evict)"; exit 0; }
for b in ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
BACKEND=${DB_BACKEND:-sqlite3}
[ "$BACKEND" != sqlite3 ] || command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_forder.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
cleanup() {
    rm -f "$T"/sw/*
    [ $FAILS -ne 0 ] && { echo "--- the server"; tail -40 "$T/k.log" 2>/dev/null | cut -c1-260; }
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/k.conf"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0)
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
ME=$(id -un); [ "$(id -u)" = 0 ] && ME=nobody
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the evict command leaks the entries it takes out of memory on purpose)

mkdir "$T/db" "$T/sw"; DB="$T/db/z.db"
if [ "$BACKEND" = sqlite3 ]; then
    sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$1"; }
    { cat tests/db/pdns_schema.sqlite3.sql; echo "PRAGMA journal_mode=WAL;"; cat db/karidns_ext.sqlite3.sql; } | sqlite3 "$DB" > /dev/null || { fail "the database"; exit 1; }
    DBCONF="driver sqlite3; database-file \"$DB\";"
else
    . "$ROOT/tests/db/pg_lib.sh"
    pg_setup forder || exit 0
    [ -n "$PG_AS" ] && ME=$PG_AS
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\";"
fi
for z in a b c d; do
    sq "INSERT INTO domains (name, type) VALUES ('$z.test', 'NATIVE');
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.x.test host.x.test 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = '$z.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.x.test', 300, 0, false FROM domains WHERE name = '$z.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, false FROM domains WHERE name = '$z.test'"
done
version() { sq "BEGIN; UPDATE records SET content = 'ns1.x.test host.x.test $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1.test'; UPDATE records SET content = '192.0.2.$2' WHERE name = 'www.$1.test'; COMMIT"; }      # version ZONE N: serial N, address 192.0.2.N
edit() { sq "UPDATE records SET content = '192.0.2.$2' WHERE name = 'www.$1.test'"; }      # edit ZONE N: the address alone
[ "$(id -u)" = 0 ] && chown -R "$ME" "$T/db" "$T/sw"
cp "$LOADER" "$T/ldr.real"; chmod 755 "$T/ldr.real"
# (the supervisor clears the environment, so the switches are set by a script)
printf '#!/bin/sh\nexport KARIDNS_TEST_FETCH_PAUSE=%s KARIDNS_TEST_FETCH_HOLD=%s KARIDNS_TEST_PLAN_PAUSE=%s ASAN_OPTIONS=detect_leaks=0\nexec %s "$@"\n' "$T/sw/ask" "$T/sw/hold" "$T/sw/plan" "$T/ldr.real" > "$T/ldr"
chmod 755 "$T/ldr"
cat > "$T/karictl.conf" <<EOT
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOT
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
cat > "$T/k.conf" <<EOT
options { user "$([ "$(id -u)" = 0 ] && echo nobody || echo "$ME")"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT;
    database { $DBCONF loader-user "$ME"; loader-path "$T/ldr"; auto-reload yes; poll-interval 4; coalesce 0; memory-limit 64m; park-timeout 1000; store none; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOT
"$KARIDNS" -c "$T/k.conf" -f > "$T/k.log" 2>&1 & SRV=$!
kari_wait_log "$T/k.log" "\[DB\] initial load complete" 60 || { fail "the server did not start"; exit 1; }

q() { ./dag @127.0.0.1 -p "$PORT" "www.$1.test" A +short +nohexdump +time=2 +tries=1 2>/dev/null | head -1; }
serves() { i=0; while kari_poll i 100 30; do [ "$(q "$1")" = "192.0.2.$2" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }      # serves ZONE N: within some seconds
results() { grep -c "Backend result for batch" "$T/k.log"; }
loaded() { i=0; while kari_poll i 200 40; do [ "$(results)" -gt "$1" ] && return 0; sleep 0.1; i=$((i + 1)); done; fail "no load came"; return 1; }      # loaded N: a load is over after the first N
idle() { i=0; while kari_poll i 100 30; do $KCTL dbstatus 2>/dev/null | grep -q "^fetchq: in_flight=0 " && return 0; sleep 0.1; i=$((i + 1)); done; fail "a read does not end"; }
evict() { i=0; while kari_poll i 50 20; do $KCTL evict "$1.test." 2>&1 | grep -q '^OK' && return 0; sleep 0.1; i=$((i + 1)); done; fail "$1.test cannot be taken out of memory"; return 1; }
stop_at() { rm -f "$T/sw/$1.on"; : > "$T/sw/$1"; chmod 644 "$T/sw/$1"; }      # stop_at SWITCH: the loader waits there from now on
stands() { i=0; while kari_poll i 100 30; do [ -e "$T/sw/$1.on" ] && return 0; sleep 0.1; i=$((i + 1)); done; fail "the loader did not come to '$1'"; return 1; }
go_on() { rm -f "$T/sw/$1"; }
last() {   # last ZONE N TEXT: the server comes to what the database has, and stays there for longer than two looks at the database are apart
    idle; good=0; i=0
    while kari_poll i 100 40 && [ $good -lt 14 ]; do
        if [ "$(q "$1")" = "192.0.2.$2" ]; then good=$((good + 1)); else good=0; fi
        sleep 0.5; i=$((i + 1))
    done
    [ $good -ge 14 ] && pass "$3" || fail "$3: www.$1.test is $(q "$1"), the database has 192.0.2.$2"
}
echo "== store none, $BACKEND"
for z in a b c d; do serves $z 1 || fail "$z.test is not served"; done

# A
evict a; stop_at ask; q a > /dev/null; stands ask
version a 2; serves a 2 || fail "A: version 2 was not installed: $(q a)"
version a 3; go_on ask       # (well before the next look at the database)
last a 3 "A: the server dropped the version that a query had asked for"

# B
stop_at plan; version b 2
stands plan; evict b; version b 3
serves b 3 || fail "B: the query did not read version 3: $(q b)"
go_on plan
last b 3 "B: a load sent an older version after a query had brought the last one"

# C
evict c; stop_at hold; q c > /dev/null; stands hold
n=$(results); edit c 7; loaded "$n"; go_on hold
last c 7 "C: records changed without a new serial while the zone was read (a zone that was in memory)"

# D
evict d; n=$(results)
LP=$(pgrep -f "^$T/ldr.real " | head -1); [ -n "$LP" ] && kill -KILL "$LP" || fail "no loader to kill"
loaded "$n"
stop_at hold; q d > /dev/null; stands hold
n=$(results); edit d 7; loaded "$n"; go_on hold
last d 7 "D: records changed without a new serial while the zone was read (a zone that was not)"

# E (the second request waits behind the first, so that the loader goes from one load to the next without looking up)
evict c; stop_at hold; q c > /dev/null; stands hold
n=$(results); edit c 8; loaded "$n"
n=$(results); stop_at plan
$KCTL reload b.test > "$T/reload.1" 2>&1 & R1=$!
stands plan
$KCTL reload b.test > "$T/reload.2" 2>&1 & R2=$!
sleep 1; go_on hold; idle; sleep 0.5; go_on plan
wait $R1 $R2; loaded "$((n + 1))"
last c 8 "E: the old records came during a load of another zone alone"

grep -qE "ERROR: AddressSanitizer|runtime error:" "$T/k.log" && fail "a sanitizer report"
echo "run_db_fetch_order_test: $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

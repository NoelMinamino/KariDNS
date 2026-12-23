#!/bin/sh
# run_db_catalog_own_zone_test.sh - a zone of the server's own database wins over a member of a catalog zone with the same name.
#
# P1 (an ordinary primary) serves the catalog cat.test and its members m1..m3.  S, the server under test, takes the catalog as a
# secondary in two views, d (any client) and k (clients with the TSIG key vk), and has a SQLite3 database.  Once with a zone store and once without (store none).
#   - the database zone first: no member is made (a WARNING names the zone and the catalog), the other view has the member;
#   - the member first: a database zone of its name takes the name; every answer during the change is the member's or the zone's;
#   - a database SLAVE takes the name as well;
#   - a restart, a reconfig and a change of the catalog leave it so;
#   - the database zone is deleted: the member is made and transferred without a command, nothing but the delete is needed;
#   - a server with nothing to do processes no catalog;
#   - view d leaves the database ("database none;", a restart, or with a store a reconfig): the member answers, not what the store still has of the database zone; back again: the database zone.
# PERF=N (off by default): then a catalog of N members, one of them hidden by a database zone, with a database zone deleted every second: the longest answer time of queries meanwhile.
#
# Needs root (the loader must be root-owned and runs as nobody).  SKIP otherwise, and when a binary or the sqlite3 CLI is missing.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
. "$ROOT/tests/lib_proc.sh"

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl ./karidns-dbloader; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
./karidns-dbloader --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_ownzone.XXXXXX") || exit 1
chmod 755 "$T"
P1=""; SRV=""; LOOP=""
stop_srv() {   # stop_srv PID: the manager stops its children first (a sanitizer build is slow): a KILL too early orphans them
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$1" 2>/dev/null
}
cleanup() {
    [ -n "$LOOP" ] && kill "$LOOP" 2>/dev/null
    stop_srv "$SRV"; stop_srv "$P1"
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
BASE=$(kari_port 0 $((20000 + $$ % 20000)))
PM=$BASE; PS=$((BASE + 1))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

mkzone() {   # mkzone NAME SERIAL ADDRESS
    printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 host %s 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\nwww A %s\n' "$1" "$2" "$3"
}
catalog() {   # catalog SERIAL MEMBER...
    s=$1; shift
    printf '$ORIGIN cat.test.\n$TTL 300\n@ SOA ns1 host %s 3600 600 86400 60\n@ NS invalid.\nversion TXT "2"\n' "$s"
    for m in "$@"; do printf 'uid-%s.zones PTR %s.\n' "${m%%.*}" "$m"; done
}
for n in 1 2 3 9; do mkzone "m$n.test" 1 "192.0.2.4$n" > "$T/m$n.zone"; done      # (m9.test: in no catalog, for a SLAVE of the database)
{
    echo "options { user \"nobody\"; pid-file \"none\"; listen-on { 127.0.0.1; }; port $PM; };"
    echo "control-channel { socket \"$T/p1.sock\"; secret \"$SECRET\"; };"
    for n in 1 2 3 9; do echo "zone \"m$n.test\" { type primary; file \"$T/m$n.zone\"; allow-transfer { 127.0.0.1; }; };"; done
    echo "zone \"cat.test\" { type primary; file \"$T/cat.zone\"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port $PS; }; notify-retry-interval 1; };"
} > "$T/p1.conf"
for x in p1 s; do
    printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T/$x.sock" "$SECRET" > "$T/$x.ctl"
    chmod 600 "$T/$x.ctl"
done
KS="./karictl -c $T/s.ctl"; KP="./karictl -c $T/p1.ctl"
install -o root -g wheel -m 755 ./karidns-dbloader "$T/karidns-dbloader" 2>/dev/null || { cp ./karidns-dbloader "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }

sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
own() {   # own NAME SERIAL ADDRESS: a database zone of view d
    sq "BEGIN; INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.$1 host.$1 $2 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.$1', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.$1', 'A', '$3', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'd' FROM domains WHERE name = '$1'; COMMIT;"
}
disown() { sq "BEGIN; DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = '$1'); DELETE FROM karidns_domain_views WHERE domain_id = (SELECT id FROM domains WHERE name = '$1'); DELETE FROM domains WHERE name = '$1'; COMMIT;"; }
d_ans() { ./dag @127.0.0.1 -p $PS "$1" A +short +nohexdump ${dt:-} 2>/dev/null; }
d_rc() { ./dag @127.0.0.1 -p $PS "$1" "${2:-A}" +nohexdump +time=${3:-5} +tries=1 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
refused() {   # refused TEXT NAME: no zone of the view has the name, for a query and for a transfer
    i=0; while kari_poll i 300 && [ "$(d_rc "www.$2" A 1)" != REFUSED ]; do sleep 0.1; i=$((i + 1)); done
    n=$(./dag @127.0.0.1 -p $PS "$2" AXFR +nohexdump +noall +answer 2>/dev/null | grep -c 'IN')
    [ "$(d_rc "www.$2")" = REFUSED ] && [ "$(d_rc "$2" SOA)" = REFUSED ] && [ "$n" = 0 ] && pass "$1: $2 REFUSED" || fail "$1: www.$2 $(d_rc "www.$2") '$(d_ans "www.$2")', SOA $(d_rc "$2" SOA), $n records by AXFR"
}
k_ans() { ./dag @127.0.0.1 -p $PS "$1" A +short +nohexdump -y "hmac-sha256:vk:$SECRET" ${dt:-} 2>/dev/null; }
wait_is() {   # wait_is d_ans|k_ans NAME ADDRESS [SECONDS]
    i=0; while kari_poll i $((${4:-20} * 10)) $((${4:-20} + 60)); do [ "$(dt="+time=1 +tries=1"; $1 "$2")" = "$3" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
is() {   # is TEXT d_ans|k_ans NAME ADDRESS
    if wait_is "$2" "$3" "$4"; then pass "$1: $3 $4"; else fail "$1: $3 is '$($2 "$3")', want $4"; grep -E "Catalog|${3#www.}" "$T/s.log" | tail -6 | cut -c1-220 | sed 's/^/         /'; fi
}
processed() { grep -c "\[Catalog\] Processed membership" "$T/s.log"; }
start_s() {
    "$KARIDNS" -c "$T/s.conf" -f >> "$T/s.log" 2>&1 &
    SRV=$!
}

run_mode() {   # run_mode STORE-STATEMENT NAME
    echo "== $2"
    DB="$T/db.$2/z.db"
    mkdir "$T/db.$2" "$T/store.$2"
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq "PRAGMA journal_mode=WAL" > /dev/null
    sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
    own m1.test 7 192.0.2.91
    own away.test 7 192.0.2.99
    chown -R nobody "$T/db.$2" "$T/store.$2"
    : > "$T/s.log"
    CS=1
    catalog $CS m1.test m2.test m3.test > "$T/cat.zone"
    cat > "$T/s.conf" <<EOC
options { user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PS; not-ready-answer servfail;
    database { driver sqlite3; database-file "$DB"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; db-reload-timeout 10; $1 };
};
key "vk" { algorithm hmac-sha256; secret "$SECRET"; };
control-channel { socket "$T/s.sock"; secret "$SECRET"; };
view "k" { match-clients { key "vk"; }; zone "cat.test" { type secondary; primaries { 127.0.0.1 port $PM; }; catalog-zone yes; }; };
view "d" { match-clients { any; }; zone "cat.test" { type secondary; primaries { 127.0.0.1 port $PM; }; catalog-zone yes; }; };
EOC
    "$KARIDNS" -c "$T/p1.conf" -f > "$T/p1.log" 2>&1 &
    P1=$!
    kari_wait_port $PM 20 || fail "P1 does not answer"
    start_s

    is "the database zone, the catalog lists it too" d_ans www.m1.test 192.0.2.91
    is "a member" d_ans www.m2.test 192.0.2.42
    is "a member" d_ans www.m3.test 192.0.2.43
    is "view k has no database zone of the name: the member" k_ans www.m1.test 192.0.2.41
    [ "$(d_ans www.m1.test)" = 192.0.2.91 ] && pass "the database zone answers after the catalog came" || fail "m1.test: $(d_ans www.m1.test)"
    $KS dbstatus m1.test 2>&1 | grep -q "status applied" && pass "dbstatus m1.test: applied" || { fail "dbstatus m1.test"; $KS dbstatus m1.test 2>&1 | sed 's/^/         /'; }
    CS=$((CS + 1)); catalog $CS m1.test m2.test m3.test > "$T/cat.zone"
    P0=$(processed); $KP reload cat.test > /dev/null 2>&1
    kari_wait_log "$T/s.log" "\[Catalog\] Processed membership" 20 $((P0 + 1)) || fail "the new version of the catalog was not processed"      # (the NOTIFY is for view d)
    [ "$(d_ans www.m1.test)" = 192.0.2.91 ] && pass "... and after a new version of the catalog" || fail "m1.test after a new version of the catalog: $(d_ans www.m1.test)"
    grep -q "\[Catalog\] Zone 'cat.test.' lists member 'm1.test.', which is a zone of the database of this server (view 'd')" "$T/s.log" && pass "the WARNING names the zone and the catalog" || fail "no WARNING for m1.test"

    # the member first: a database zone of its name.  A loop asks all the time
    ( while :; do d_ans www.m2.test; done ) > "$T/loop.out" 2>/dev/null &
    LOOP=$!
    own m2.test 8 192.0.2.92
    $KS reload m2.test > "$T/ctl.out" 2>&1
    grep -q "applied, serial 8" "$T/ctl.out" && pass "$(cat "$T/ctl.out")" || fail "reload m2.test: $(cat "$T/ctl.out")"
    is "a database zone that comes later" d_ans www.m2.test 192.0.2.92
    sleep 1; kill "$LOOP" 2>/dev/null; wait "$LOOP" 2>/dev/null; LOOP=""
    BAD=$(grep -v -e '^192\.0\.2\.42$' -e '^192\.0\.2\.92$' "$T/loop.out" | sort | uniq -c | head -3)
    [ -z "$BAD" ] && pass "every one of $(wc -l < "$T/loop.out" | tr -d ' ') answers meanwhile was the member's or the zone's" || fail "answers of neither: $BAD"
    is "the other view keeps its member" k_ans www.m2.test 192.0.2.42
    sq "INSERT INTO domains (name, master, type) VALUES ('m3.test', '127.0.0.1:$PM', 'SLAVE'); INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'd' FROM domains WHERE name = 'm3.test'"
    $KS reload m3.test > /dev/null 2>&1
    i=0; while kari_poll i 300 && ! $KS -t 5 dbstatus m3.test 2>&1 | grep -q "transfer: last successful"; do sleep 0.1; i=$((i + 1)); done
    $KS dbstatus m3.test 2>&1 | grep -q "transfer: last successful" && pass "a database SLAVE took the name and made its transfer" || { fail "m3.test as a SLAVE"; $KS dbstatus m3.test 2>&1 | sed 's/^/         /'; }
    is "the database SLAVE" d_ans www.m3.test 192.0.2.43

    $KS reconfig > /dev/null 2>&1
    sleep 1
    [ "$(d_ans www.m1.test) $(d_ans www.m2.test) $(d_ans www.m3.test)" = "192.0.2.91 192.0.2.92 192.0.2.43" ] && pass "after a reconfig" || fail "after a reconfig: $(d_ans www.m1.test) $(d_ans www.m2.test) $(d_ans www.m3.test)"
    stop_srv "$SRV"; P0=$(processed); start_s
    is "after a restart" d_ans www.m1.test 192.0.2.91
    is "after a restart" d_ans www.m2.test 192.0.2.92
    is "after a restart" d_ans www.m3.test 192.0.2.43
    is "after a restart, view k" k_ans www.m1.test 192.0.2.41
    kari_wait_log "$T/s.log" "\[Catalog\] Processed membership" 20 $((P0 + 2)) || fail "no catalog was processed after the restart"
    [ "$(d_ans www.m1.test) $(d_ans www.m2.test)" = "192.0.2.91 192.0.2.92" ] && pass "after a restart and the catalog" || fail "after a restart: $(d_ans www.m1.test) $(d_ans www.m2.test)"

    # (the first refreshes after the restart may still come: a window of 3 s without one, within 30 s)
    i=0; while P0=$(processed); sleep 3; [ "$(processed)" != "$P0" ] && kari_poll i 10; do i=$((i + 1)); done
    [ "$(processed)" = "$P0" ] && pass "nothing left the database: no catalog is processed ($P0 before and after 3 s)" || fail "the catalogs were processed $P0 -> $(processed) times with nothing to do"

    # the database zone goes: the member is served, without a command for the catalog
    for m in "m1 41" "m2 42"; do
        disown "${m% *}.test"
        $KS reload > /dev/null 2>&1
        is "the database zone was deleted, the member" d_ans "www.${m% *}.test" "192.0.2.${m#* }"
    done
    disown m3.test; $KS reload > /dev/null 2>&1
    kari_wait_log "$T/s.log" "\[Catalog\] Added new member 'm3.test.'" 20 3 && pass "the SLAVE was deleted: the member is made" || fail "no member m3.test after the SLAVE left"
    is "the member" d_ans www.m3.test 192.0.2.43
    sleep 2
    disown away.test; $KS reload > /dev/null 2>&1
    i=0; while kari_poll i 300 && [ -n "$(d_ans www.away.test)" ]; do sleep 0.1; i=$((i + 1)); done
    P0=$(processed); sleep 2
    [ "$(processed)" = "$P0" ] && pass "no member is passed over any more: the delete of another zone processes no catalog" || fail "the delete of away.test processed the catalogs"
    kill -0 "$SRV" 2>/dev/null && pass "the server is up" || fail "the server died"

    # view d leaves the database: the old records of the store are in no member's way (also when the hot list reads them again)
    own m1.test 11 192.0.2.91
    own plain.test 11 192.0.2.93          # (a name that no catalog and no zone { } has)
    $KS reload > /dev/null 2>&1
    is "the database zone is back" d_ans www.m1.test 192.0.2.91
    is "a database zone in no catalog" d_ans www.plain.test 192.0.2.93
    sq "INSERT INTO domains (name, master, type) VALUES ('m9.test', '127.0.0.1:$PM', 'SLAVE'); INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'd' FROM domains WHERE name = 'm9.test'"
    $KS reload > /dev/null 2>&1
    is "a SLAVE of the database in no catalog" d_ans www.m9.test 192.0.2.49
    stop_srv "$SRV"
    cp "$T/s.conf" "$T/s.conf.db"
    sed 's/^view "d" {/& database none;/' "$T/s.conf.db" > "$T/s.conf"
    grep -q '^view "d" { database none;' "$T/s.conf" || fail "the configuration was not changed"
    start_s
    is "view d with database none, after a restart: the member" d_ans www.m1.test 192.0.2.41
    sleep 3
    [ "$(d_ans www.m1.test)" = 192.0.2.41 ] && pass "... and 3 s later" || fail "m1.test 3 s later: $(d_ans www.m1.test)"
    refused "... and the zone in no catalog" plain.test
    if [ "$2" = store ]; then       # (out of memory: what the store has of it)
        $KS zonestatus plain.test d 2>&1 | grep -q 'database none' && pass "... zonestatus says why" || fail "zonestatus plain.test: $($KS zonestatus plain.test d 2>&1 | head -2)"
        # the line goes by a reconfig of the run that started with it; the next start must not take the records for those of another database
        cp "$T/s.conf.db" "$T/s.conf"
        B0=$(grep -c "\[DB\] batch [0-9]* complete" "$T/s.log")
        $KS reconfig > /dev/null 2>&1
        is "the line goes by a reconfig after such a start: the database zone" d_ans www.m1.test 192.0.2.91
        is "... and the one in no catalog" d_ans www.plain.test 192.0.2.93
        is "... and the SLAVE" d_ans www.m9.test 192.0.2.49
        kari_wait_log "$T/s.log" "\[DB\] batch [0-9]* complete" 20 $((B0 + 1)) || fail "no pass of the loader after the reconfig"
        sleep 2                     # (the cursor is written at the end of the pass)
    fi
    stop_srv "$SRV"
    cp "$T/s.conf.db" "$T/s.conf"
    start_s
    is "view d takes the database again, after a restart: the database zone" d_ans www.m1.test 192.0.2.91
    is "... and the one in no catalog" d_ans www.plain.test 192.0.2.93
    if [ "$2" = store ]; then
        if grep "read from another database" "$T/s.log" | grep .; then fail "the store's zones of view d were dropped at the next start"; else pass "... and that start kept the store's zones"; fi
    fi
    # the same with a reconfig and no restart, with nothing new in the database or the catalog
    sleep 3
    sed 's/^view "d" {/& database none;/' "$T/s.conf.db" > "$T/s.conf"
    $KS reconfig > /dev/null 2>&1
    is "database none by a reconfig: the member" d_ans www.m1.test 192.0.2.41
    refused "... and the zone in no catalog" plain.test
    $KS zonestatus plain.test d 2>&1 | grep -q 'database none' && pass "... zonestatus says why" || fail "zonestatus plain.test: $($KS zonestatus plain.test d 2>&1 | head -2)"
    $KS notify plain.test d 2>&1 | grep -q '^ERROR.*database none' && pass "... and notify refuses" || fail "notify plain.test: $($KS notify plain.test d 2>&1 | head -1)"
    cp "$T/s.conf.db" "$T/s.conf"
    $KS reconfig > /dev/null 2>&1
    is "the database again by a reconfig: the database zone" d_ans www.m1.test 192.0.2.91
    is "... and the one in no catalog" d_ans www.plain.test 192.0.2.93
    if [ "$2" = store ]; then       # view d gets another database by a reconfig, one without a change log, and the first one again
        DB2="$T/db.$2/z2.db"
        sqlite3 "$DB2" < tests/db/pdns_schema.sqlite3.sql > /dev/null
        sqlite3 "$DB2" "PRAGMA journal_mode=WAL; INSERT INTO domains (name, type) VALUES ('src.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, 'src.test', 'SOA', 'ns1.src.test host.src.test 1 3600 600 86400 300', 300, 0, 0), (1, 'src.test', 'NS', 'ns1.src.test', 300, 0, 0),
(1, 'www.src.test', 'A', '192.0.2.94', 300, 0, 0);" > /dev/null
        chown -R nobody "$T/db.$2"
        B0=$(grep -c "\[DB\] batch [0-9]* complete" "$T/s.log")
        sed "s|^view \"d\" {|& database-file \"$DB2\";|" "$T/s.conf.db" > "$T/s.conf"
        $KS reconfig > /dev/null 2>&1
        is "another database by a reconfig: its zone" d_ans www.src.test 192.0.2.94
        refused "... and the one of the first database" plain.test
        kari_wait_log "$T/s.log" "\[DB\] batch [0-9]* complete" 20 $((B0 + 1)) || fail "no pass of the loader over the other database"
        sleep 2
        L0=$(grep -c "read from another database" "$T/s.log")
        stop_srv "$SRV"; start_s
        is "... after a restart: its zone" d_ans www.src.test 192.0.2.94
        [ "$(grep -c "read from another database" "$T/s.log")" = "$L0" ] && pass "... and the start kept it in the store" || fail "the zones of the other database were dropped at the next start"
        # there and back while the server runs: the first one's change log says nothing new, and its zones have to come all the same
        cp "$T/s.conf.db" "$T/s.conf"
        $KS reconfig > /dev/null 2>&1
        is "the first database again: its zone" d_ans www.plain.test 192.0.2.93
        refused "... and the one of the other" src.test
        sleep 2
        sed "s|^view \"d\" {|& database-file \"$DB2\";|" "$T/s.conf.db" > "$T/s.conf"
        $KS reconfig > /dev/null 2>&1
        is "there and back in one run: the other" d_ans www.src.test 192.0.2.94
        refused "... without the first one's" plain.test
        cp "$T/s.conf.db" "$T/s.conf"
        $KS reconfig > /dev/null 2>&1
        is "... and back" d_ans www.plain.test 192.0.2.93
        refused "... without the other's" src.test
        # there and back at once (the loader may see only the second configuration), and another change during the pass
        sleep 2
        B0=$(grep -c "\[DB\] batch [0-9]* complete" "$T/s.log")
        sed "s|^view \"d\" {|& database-file \"$DB2\";|" "$T/s.conf.db" > "$T/s.conf"; $KS reconfig > /dev/null 2>&1
        cp "$T/s.conf.db" "$T/s.conf"; $KS reconfig > /dev/null 2>&1; $KS reconfig > /dev/null 2>&1
        kari_wait_log "$T/s.log" "\[DB\] batch [0-9]* complete" 10 $((B0 + 1)) || echo "  (no batch: the server saw only the last configuration)"
        is "there and back at once" d_ans www.plain.test 192.0.2.93
        refused "... without the other's" src.test
        sleep 2
        L0=$(grep -c "read from another database" "$T/s.log")
        stop_srv "$SRV"; start_s
        is "... after a restart" d_ans www.plain.test 192.0.2.93
        [ "$(grep -c "read from another database" "$T/s.log")" = "$L0" ] && pass "... and the start kept the zones in the store" || fail "the zones were dropped at the start after there and back at once"
    fi
    disown m1.test; disown plain.test; $KS reload > /dev/null 2>&1

    [ "$2" = store ] && [ -n "${PERF:-}" ] && perf
    stop_srv "$SRV"; SRV=""; stop_srv "$P1"; P1=""
    if grep -E "ERROR: AddressSanitizer|WARNING: ThreadSanitizer|runtime error:" "$T/s.log" | head -3 | grep .; then fail "a sanitizer report"; fi
}

perf() {
    echo "== $PERF members, one of them hidden, a database zone deleted every second"
    own m1.test 9 192.0.2.91
    sq "BEGIN; WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 12) INSERT INTO domains (name, type) SELECT 'gone' || i || '.test', 'NATIVE' FROM c;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.test host.test 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name LIKE 'gone%';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.test', 300, 0, 0 FROM domains WHERE name LIKE 'gone%'; COMMIT;"
    $KS reload > /dev/null 2>&1
    perl -e 'print "\$ORIGIN cat.test.\n\$TTL 300\n@ SOA ns1 host 100 3600 600 86400 60\n@ NS invalid.\nversion TXT \"2\"\nuid-m1.zones PTR m1.test.\n"; printf "u%d.zones PTR p%d.bulk.test.\n", $_, $_ for 1 .. $ARGV[0] - 1' "$PERF" > "$T/cat.zone"
    $KP reload cat.test > /dev/null 2>&1
    kari_wait_log "$T/s.log" "Processed membership for 'cat.test.', desired members: $((PERF - 1))" 120 || fail "the big catalog was not processed"
    is "the database zone" d_ans www.m1.test 192.0.2.91
    sleep 20
    for n in $(seq 1 12); do disown "gone$n.test"; $KS reload > /dev/null 2>&1; sleep 1; done &
    LOOP=$!
    perl -MIO::Socket::INET -MTime::HiRes=time -e '
my ($port, $secs) = @ARGV; my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Proto => "udp") or die; my ($n, $max, $lost, @t) = (0, 0, 0); my $end = time + $secs;
while (time < $end) { my $q = pack("n6", ++$n & 65535, 256, 1, 0, 0, 0) . "\3www\2m1\4test\0" . pack("n2", 1, 1); my $a = time; send $s, $q, 0; my $r = ""; vec($r, fileno $s, 1) = 1;
  if (select($r, undef, undef, 2)) { recv $s, my $b, 1500, 0; push @t, time - $a } else { $lost++ } select undef, undef, undef, 0.0005 }
@t = sort { $a <=> $b } @t; printf "  queries %d, no answer %d, median %.2f ms, 99.9 %% %.2f ms, longest %.2f ms\n", $n, $lost, 1000 * $t[@t / 2], 1000 * $t[@t * 0.999], 1000 * $t[-1]; exit($lost ? 1 : 0)' "$PS" 16 && pass "every query was answered meanwhile" || fail "queries without an answer"
    wait "$LOOP"; LOOP=""
    echo "  catalogs processed: $(processed)"
}

run_mode "store none;" nostore
run_mode "store \"$T/store.store\";" store
echo "--------------------------------------------------------"
echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

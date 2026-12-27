#!/bin/sh
# run_db_notify_query_test.sh - a query must not take the NOTIFY of a changed zone away (0.8), with the real karidns, karidns-dbloader and a real secondary (a second karidns).
#
# A zone of the database is stored and not in memory; it changes, and a query for it comes while the new version is committed: before its record is written (the query loads the old version), or after it (it loads
# the new one).  In both cases no NOTIFY was sent (0.7.0 to 0.7.2): the secondary kept the old version until its refresh, which is an hour here.  The test build holds the commit at the two moments
# (KARIDNS_TEST_COMMIT_WINDOW).  Checked, for the store in the modes map and copy:
#   - nq0.test (a query before), nq1.test (a query after), nqn.test (none), cat.test (a catalog zone made from the database, a query before): the secondary gets exactly one NOTIFY and has the new serial within seconds
#   - nqd.test, in memory, changes twice within notify-delay and leaves memory while its second NOTIFY waits: the NOTIFY comes all the same, once, at the end of notify-delay (it went with the zone)
#   - a reload that changes nothing, the start of the server: no NOTIFY
# and with `store none` that a zone out of memory that changes is notified once, as before.
# DB_BACKEND=postgresql (run_db_notify_query_pg_test.sh): the same with PostgreSQL.
# Needs root (the loader runs as another user, a loopback alias of its own) and karidns-evict (or the instrumented karidns of `make coverage`).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user, a loopback alias)"; exit 0; fi
has_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_COMMIT_WINDOW "$1" 2>/dev/null; }
if has_knob ./karidns; then PRIMARY=./karidns; else PRIMARY=./karidns-evict; fi
has_knob "$PRIMARY" || { echo "SKIP: no karidns with the test switches (make karidns-evict)"; exit 0; }
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_notifyq.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SEC=""; ALIASES=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
stop_pid() {   # stop_pid PID
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$1" 2>/dev/null
}
cleanup() {
    if [ $FAILS -ne 0 ]; then
        echo "--- primary"; grep -E "Notify|Test|DB\]|ERR|WARN" "$T/p.log" 2>/dev/null | tail -25 | cut -c1-240
        echo "--- secondary"; grep -E "Notify|NOTIFY|AXFR|IXFR|ERR|WARN" "$T/s.log" 2>/dev/null | tail -25 | cut -c1-240
    fi
    stop_pid "$SRV"; stop_pid "$SEC"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0); PORT2=$((PORT + 1))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
# the secondary's address: one of this run alone, from its port window (two copies at once shared 127.0.0.2, and the first to end took it away from the other: "Can't assign requested address")
SIP=127.53.$((PORT / 1000 % 256)).2
if ifconfig lo0 inet $SIP/32 alias 2>/dev/null; then ALIASES="$SIP"; else echo "SKIP: loopback alias $SIP cannot be made"; exit 0; fi
mkdir "$T/db"
DB="$T/db/z.db"
if [ "$BACKEND" = sqlite3 ]; then
    sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq "PRAGMA journal_mode=WAL" > /dev/null
    sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
    DBCONF="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
else
    . "$ROOT/tests/db/pg_lib.sh"
    pg_setup notifyq || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
ZONES="nq0.test nq1.test nqn.test nqd.test"
for z in $ZONES; do sq "INSERT INTO domains (name, type) VALUES ('$z', 'MASTER')"; done
sq "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER')"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, false FROM domains WHERE type = 'MASTER'"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.0/8' FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '$SIP:$PORT2' FROM domains"
[ "$BACKEND" = sqlite3 ] && { chown -R nobody "$T/db"; chmod 600 "$DB"*; }
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader"

cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf "STORE STATEMENTS"
    cat > "$T/p.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify explicit; notify-rate 100; notify-delay 5;
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload no; acl-ceiling { 127.0.0.0/8; }; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
    {
        echo "options { user \"nobody\"; pid-file \"none\"; directory \"$T/sec\"; listen-on { $SIP; }; port $PORT2; notify no; transfer-source $SIP; };"
        for z in $ZONES cat.test; do echo "zone \"$z\" { type secondary; masters { 127.0.0.1 port $PORT; }; };"; done
    } > "$T/s.conf"
}
start_primary() {
    : > "$T/p.log"
    KARIDNS_TEST_COMMIT_WINDOW="0:4000:nq0.test.,1:4000:nq1.test.,0:4000:cat.test." "$PRIMARY" -c "$T/p.conf" -f > "$T/p.log" 2>&1 &
    SRV=$!
    kari_wait_log "$T/p.log" "\[DB\] initial load complete" 90
}
serial() { ./dag @"$1" -p "$2" "$3" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk 'NR == 1 && $3 ~ /^[0-9]+$/ { print $3 }'; }      # (not the words of "no servers could be reached")
wait_serial() {   # wait_serial ZONE SERIAL SECONDS: the secondary has it
    i=0; while kari_poll i $(($3 * 10)) $(($3 + 30)); do [ "$(serial $SIP "$PORT2" "$1")" = "$2" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
acks() { grep -c "zone '$1.': NOTIFY acknowledged by" "$T/p.log"; }
out_of_memory() { $KCTL dbstatus "$1" 2>/dev/null | grep -qE "out of memory|not in memory"; }
evict() {   # evict ZONE: until it is out of memory (a transfer that just ended holds it for a moment)
    i=0; while kari_poll i 200 40; do $KCTL evict "$1" > "$T/evict.out" 2>&1; out_of_memory "$1" && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
# no commit is under way: a zone can come twice at the start (the first fill, and a transfer that did not wait for it), and the second commit, in its long moment, would bring a zone back that has been taken out of memory
quiet() {
    i=0; while kari_poll i 12 70; do n=$(grep -c "\[DB\] test: the commit of zone" "$T/p.log"); sleep 5; [ "$(grep -c "\[DB\] test: the commit of zone" "$T/p.log")" -eq "$n" ] && return 0; i=$((i + 1)); done; return 1      # (a moment lasts 4 s)
}
set_serial() { sq "UPDATE records SET content = 'ns1.$1 host.$1 $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1'"; }

# change ZONE SERIAL WHEN: the zone changes in the database and is read; WHEN: none, or the moment (0, 1) in which the query comes
change() {
    n0=$(acks "$1"); w0=$(grep -c "\[DB\] test: the commit of zone '$1.' waits" "$T/p.log")
    $KCTL reload "$1" > "$T/reload.$1" 2>&1 & rp=$!
    if [ "$3" != none ]; then
        i=0; while kari_poll i 300 60 && [ "$(grep -c "\[DB\] test: the commit of zone '$1.' waits" "$T/p.log")" -le "$w0" ]; do sleep 0.1; i=$((i + 1)); done
        [ "$(grep -c "\[DB\] test: the commit of zone '$1.' waits" "$T/p.log")" -gt "$w0" ] || fail "$1: the commit did not come to the moment $3"
        i=0; while kari_poll i 30 10 && [ -z "$(serial 127.0.0.1 "$PORT" "$1")" ]; do sleep 0.1; i=$((i + 1)); done
        out_of_memory "$1" && fail "$1: the query did not bring the zone into memory" || pass "$1: a query brought the zone into memory while its new version was committed (moment $3)"
    fi
    wait $rp
    wait_serial "$1" "$2" 15 && pass "$1: the secondary has serial $2" || fail "$1: the secondary has serial $(serial $SIP "$PORT2" "$1") after 15 s (want $2): $(cat "$T/reload.$1")"
    sleep 2
    [ "$(acks "$1")" -eq $((n0 + 1)) ] && pass "$1: one NOTIFY, answered" || fail "$1: $(($(acks "$1") - n0)) NOTIFY(s) answered (want 1)"
}

for mode in map copy none; do
    echo "== store $mode ($BACKEND)"
    stop_pid "$SRV"; stop_pid "$SEC"; SRV=""; SEC=""
    rm -rf "$T/store" "$T/sec"; mkdir "$T/sec"; chown nobody "$T/sec"
    for z in $ZONES; do set_serial $z 1; done
    if [ $mode = none ]; then conf "store none; memory-limit 64m;"; else conf "store \"$T/store\"; store-mode $mode; store-hot-list no;"; fi
    start_primary || { fail "the primary did not start"; tail -20 "$T/p.log"; exit 1; }
    : > "$T/s.log"; "$KARIDNS" -c "$T/s.conf" -f > "$T/s.log" 2>&1 & SEC=$!
    ok=1; for z in $ZONES; do wait_serial $z 1 60 || ok=0; done
    i=0; while kari_poll i 600 90 && [ -z "$(serial $SIP "$PORT2" cat.test)" ]; do sleep 0.1; i=$((i + 1)); done
    C0=$(serial $SIP "$PORT2" cat.test)
    [ $ok = 1 ] && [ -n "$C0" ] && pass "the secondary has every zone" || { fail "the secondary did not get the zones"; exit 1; }
    n=$(grep -c "NOTIFY acknowledged by" "$T/p.log"); [ "$n" -eq 0 ] && pass "no NOTIFY at the start" || fail "$n NOTIFY(s) at the start"
    $KCTL reload > /dev/null 2>&1; sleep 3
    n=$(grep -c "NOTIFY acknowledged by" "$T/p.log"); [ "$n" -eq 0 ] && pass "no NOTIFY after a reload that changed nothing" || fail "$n NOTIFY(s) after a reload that changed nothing"
    quiet || fail "the commits of the start do not end"
    ok=1; for z in nq0.test nq1.test nqn.test cat.test; do evict $z || { ok=0; fail "$z stays in memory: $(cat "$T/evict.out")"; }; done
    [ $ok = 1 ] && pass "the zones are out of memory"
    set_serial nqn.test 2; change nqn.test 2 none
    if [ $mode != none ]; then
        set_serial nq0.test 2; change nq0.test 2 0
        set_serial nq1.test 2; change nq1.test 2 1
        sq "INSERT INTO domains (name, type, catalog) VALUES ('m$mode.test', 'MASTER', 'cat.test')"
        sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'm$mode.test'"
        n0=$(acks cat.test)
        $KCTL reload cat.test > "$T/reload.cat" 2>&1 & rp=$!
        kari_wait_log "$T/p.log" "\[DB\] test: the commit of zone 'cat.test.' waits" 30 || fail "cat.test: the commit did not come to the moment 0"
        i=0; while kari_poll i 30 10 && [ -z "$(serial 127.0.0.1 "$PORT" cat.test)" ]; do sleep 0.1; i=$((i + 1)); done
        wait $rp
        i=0; while kari_poll i 150 40 && [ "$(serial $SIP "$PORT2" cat.test)" = "$C0" ]; do sleep 0.1; i=$((i + 1)); done
        C1=$(serial $SIP "$PORT2" cat.test); P1=$(serial 127.0.0.1 "$PORT" cat.test)
        [ "$C1" != "$C0" ] && [ "$C1" = "$P1" ] && pass "cat.test: the secondary has the catalog with the new member ($C0 -> $C1)" || fail "cat.test: the secondary has serial $C1 after 15 s (it had $C0, the primary has $P1)"
        sleep 2; [ "$(acks cat.test)" -eq $((n0 + 1)) ] && pass "cat.test: one NOTIFY, answered" || fail "cat.test: $(($(acks cat.test) - n0)) NOTIFY(s) answered (want 1)"
    fi
    # in memory, and two changes within notify-delay (5 s): the second NOTIFY waits; the zone is asked to leave memory all that time
    serial 127.0.0.1 "$PORT" nqd.test > /dev/null; n0=$(acks nqd.test)
    set_serial nqd.test 2; $KCTL reload nqd.test > /dev/null 2>&1; wait_serial nqd.test 2 15 || fail "nqd.test: the secondary did not get serial 2"
    t0=$(date +%s)
    serial 127.0.0.1 "$PORT" nqd.test > /dev/null
    set_serial nqd.test 3; $KCTL reload nqd.test > /dev/null 2>&1; 
    evict nqd.test && pass "nqd.test leaves memory while its second NOTIFY waits" || fail "nqd.test stays in memory while its second NOTIFY waits: $(cat "$T/evict.out")"
    i=0; while kari_poll i 120 40 && [ "$(serial $SIP "$PORT2" nqd.test)" != 3 ]; do sleep 0.1; i=$((i + 1)); done
    t1=$(date +%s)
    [ "$(serial $SIP "$PORT2" nqd.test)" = 3 ] && pass "nqd.test: two changes within notify-delay, the zone is out of memory: the secondary has serial 3" ||
        fail "nqd.test: the secondary has serial $(serial $SIP "$PORT2" nqd.test) after 12 s (want 3): the NOTIFY went with the zone"
    [ $((t1 - t0)) -ge 2 ] && pass "nqd.test: the second NOTIFY waited for notify-delay ($((t1 - t0)) s after the first was followed)" || fail "nqd.test: the second NOTIFY came $((t1 - t0)) s after the first (notify-delay 5)"
    sleep 2; [ "$(acks nqd.test)" -eq $((n0 + 2)) ] && pass "nqd.test: two NOTIFYs, answered" || fail "nqd.test: $(($(acks nqd.test) - n0)) NOTIFY(s) answered (want 2)"
    kill -0 "$SRV" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:" "$T/p.log" || fail "the primary died, or a sanitizer report"
done
echo "run_db_notify_query_test ($BACKEND): $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

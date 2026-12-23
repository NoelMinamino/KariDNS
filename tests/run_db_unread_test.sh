#!/bin/sh
# run_db_unread_test.sh - a database that cannot be read for a while is no verdict on its zones (real karidns and loader; SQLite3, and PostgreSQL with a cluster of its own).
#
# The loader answers a body that it could not read with ZONE_FAILED, and the Backend marked every such zone as refused (STORE_F_REJECTED_NEW, on disk): a restart of PostgreSQL or a locked SQLite3 file in
# the middle of a first fill or of a mass change left zones that were never asked for again, also after a restart.  The cases, for UNREAD_ZONES (2000) zones and a slow loader (every read of its fetch pool
# waits, and at a chosen read the pool is held until the outage has begun, so that the outage comes in the middle):
#   1. a mass change, the database goes away while the bodies are read, and comes back: every zone gets its new version, no zone is marked; the zone without an SOA stays marked and answers as before.
#      While the database is away the zones go on answering, the scan of the wanted bodies stops after the first failures (it does not fail through every zone), and the log has one WARNING of the view
#      and one NOTICE at the end, not a line a zone
#   2. a first fill, the same
#   3. (SQLite3) the server is stopped in the middle of a mass change and started while another program has the file locked (SQLITE_BUSY)
#   4. (SQLite3) five zones have a cell that is no value: these are refused, and nothing else is: not the zones read with them, not the view (no WARNING), in a first fill and after a change
#   5. (SQLite3) a cell that is no value in domains, karidns_zone_state and karidns_changes, which are read for all zones at once: it costs its own zone, no zone is taken for deleted, the log says it
#      once, and a repair is read without a restart
# The outage is the directory moved away (SQLite3: the file cannot be opened) and `pg_ctl stop -m immediate` (PostgreSQL: the connections are lost, then refused).
#
# Needs root (the loader runs as another user), sqlite3, ./dag, ./karictl, the server, and the loader with the test switches (./karidns-dbloader of `make coverage`, else ./karidns-dbloader-evict:
# make karidns-dbloader-evict).  The PostgreSQL part needs initdb and pg_ctl and the driver in the loader.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
has_ldr_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_FETCH_DELAY_MS "$1" 2>/dev/null; }
KARIDNS=${KARIDNS:-./karidns}
if [ -z "${LOADER:-}" ]; then
    if has_ldr_knob ./karidns-dbloader; then LOADER=./karidns-dbloader; else LOADER=./karidns-dbloader-evict; fi
fi
for b in "$KARIDNS" "$LOADER" ./karictl ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
has_ldr_knob "$LOADER" || { echo "SKIP: $LOADER has no test switches (make karidns-dbloader-evict)"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

NZ=${UNREAD_ZONES:-2000}
DELAY=${UNREAD_DELAY_MS:-300}
OUT_S=${UNREAD_OUTAGE_S:-8}                   # the outage goes on for this long after its first failures (a window: the scan must not fail through the zones in it)
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_unread.XXXXXX") || exit 1
chmod 755 "$T"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"
SRV=""; LOCKP=""; PGD=""; PG_AS=""
pg_stop() { [ -n "$PGD" ] && [ -f "$PGD/postmaster.pid" ] && as_pg pg_ctl -D "$PGD" -m immediate -w stop > /dev/null 2>&1; }
stop_srv() {
    [ -n "$SRV" ] || return 0
    kill -TERM "$SRV" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -0 "$SRV" 2>/dev/null && { echo "  (the server did not stop after TERM: killed)"; kari_kill_tree "$SRV"; }
    wait "$SRV" 2>/dev/null
    cat "$T/a.log" >> "$T/all.log"
    kari_kill_conf "$T/a.conf"
    i=0; while [ $i -lt 300 ] && [ -n "$(kari_conf_pids "$T/a.conf")" ]; do sleep 0.1; i=$((i + 1)); done
    SRV=""
}
cleanup() {
    : > "$T/unlock"
    stop_srv
    pg_stop
    [ -n "$LOCKP" ] && wait "$LOCKP" 2>/dev/null
    if [ -n "${KARI_KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
slog() { grep -E "$1" "$T/a.log" | tail -n 8 | cut -c1-260 | sed 's/^/         /'; }
PORT=$(kari_port 0 $((21000 + $$ % 18000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader.real" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader.real"; chown 0:0 "$T/karidns-dbloader.real"; chmod 755 "$T/karidns-dbloader.real"; }
# the supervisor starts the loader with a cleared environment: a script in loader-path sets the switch
HOLD="$T/hold.d/hold"; mkdir "$T/hold.d"; chmod 777 "$T/hold.d"                # (the loader, another user, makes hold.on there)
printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nKARIDNS_TEST_FETCH_PAUSE=%s; export KARIDNS_TEST_FETCH_PAUSE\nexec %s "$@"\n' "$DELAY" "$HOLD" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"
chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
cat > "$T/ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/ctl.conf"
KCTL="./karictl -c $T/ctl.conf"
conf() {   # conf LOADER-USER "the statements that say where the database is"
    cat > "$T/a.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify no;
    database { $2 loader-user "$1"; loader-path "$T/karidns-dbloader"; auto-reload yes; poll-interval 1; loader-threads 2; store "$T/store"; store-hot-list no; };
};
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
}
start_srv() {
    "$KARIDNS" -c "$T/a.conf" -f > "$T/a.log" 2>&1 &
    SRV=$!
    s_end=$(($(date +%s) + 30))
    while ! $KCTL -t 5 status > /dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$s_end" ] || ! kill -0 "$SRV" 2>/dev/null; then fail "the server did not start"; tail -n 20 "$T/a.log" | sed 's/^/         /'; exit 1; fi
        sleep 0.1
    done
}
key() { k_v=$($KCTL -t 5 store -k 2>/dev/null | awk -F= -v k="$1" '$1 == k { print $2 }'); echo "${k_v:-0}"; }
within() {   # within SECONDS COMMAND... : the command is run until it succeeds, for at most this time by the clock
    wi_end=$(($(date +%s) + $1)); shift
    until "$@"; do
        [ "$(date +%s)" -lt "$wi_end" ] || return 1
        sleep 0.1
    done
}
hold() { o_f=$(key store.recon.bodies.fetched); rm -f "$HOLD.on"; echo 3 > "$HOLD.new"; mv "$HOLD.new" "$HOLD"; }      # three reads of the pool go on, the next one waits (at most 30 s) until let_go
let_go() { rm -f "$HOLD"; }
held() {   # held WHAT: a read waits, and bodies came before it
    within 60 test -e "$HOLD.on" || { fail "$1: no read of the pool is held: nothing is shown"; slog 'DB'; }
    within 60 over store.recon.bodies.fetched "$o_f" || fail "$1: no body came before: nothing is shown"
}
over() { [ "$(key "$1")" -gt "$2" ]; }                                    # over KEY N
look() {
    ./dag @127.0.0.1 -p "$PORT" "www.$1" A +nohexdump +time=10 +tries=1 2>/dev/null | awk -v n="www.$1." '
        /status: / { s = $0; sub(/.*status: /, "", s); sub(/[^A-Z0-9].*/, "", s) }
        $4 == "A" && tolower($1) == n { a = $5 }
        END { if (a != "") print a; else if (s != "") print s; else print "none" }'
}
looks() { [ "$(look "$2")" = "$1" ]; }                                    # looks WANT ZONE
z1_here() { Z1=$(look z1.test); case "$Z1" in 192.0.2.*) ;; *) return 1 ;; esac; }
# the body that every zone but z1.test has in the end; z1.test has no SOA
new_everywhere() {   # new_everywhere ADDRESS SECONDS: every 10th zone answers with it, all within this time
    ne_end=$(($(date +%s) + $2)); ne_bad=0; ne_first=""
    i=2
    while [ $i -le "$NZ" ]; do
        ne_a=$(look "z$i.test")
        while [ "$ne_a" != "$1" ] && [ "$(date +%s)" -lt "$ne_end" ]; do sleep 0.2; ne_a=$(look "z$i.test"); done
        [ "$ne_a" = "$1" ] || { ne_bad=$((ne_bad + 1)); [ -n "$ne_first" ] || ne_first="z$i.test: $ne_a"; }
        i=$((i + 10))
    done
    [ "$ne_bad" = 0 ]
}
# What may be asked for in an outage of N seconds, as reads that fail:
#   the bodies that are on their way when it begins: at most FILL, the fill's limit for loader-threads 2 (conf(); ING_FILL_NFREQ_MIN, store.ingest.fill_limit)
#   the requests that take the places of the first BAD that fail: the scan stops when so many failed in a row (ING_DBV_BAD)
#   one zone after 1, 3, 7, 15 ... seconds (pauses of 1, 2, 4, 8 ...), and one more as the clock has whole seconds
#   z1.test, which has no SOA, in a first fill
# A scan that goes on, or zones that failed and are asked for again at times of their own, are some hundreds more
FILL=256; BAD=8
may_ask() {   # may_ask SECONDS
    ma_n=$((FILL + BAD + 1 + 1)); ma_at=1; ma_step=2
    while [ "$ma_at" -le "$1" ]; do ma_n=$((ma_n + 1)); ma_at=$((ma_at + ma_step)); ma_step=$((ma_step * 2)); done
    echo "$ma_n"
}
# the database is away in the middle of the work: outage WHAT.  Called with the server at the work, after hold(); returns after the database is back
outage() {
    held "$1"
    o_x=$(key store.recon.bodies.failed); o_l=$(wc -l < "$T/a.log" | tr -d ' ')
    o_lim=$(key store.ingest.fill_limit)
    [ "$o_lim" -le "$FILL" ] || fail "$1: the fill may have $o_lim bodies on their way: the limit of this test is for $FILL"
    o_t=$(date +%s)
    db_off
    let_go
    within 90 over store.recon.bodies.failed "$((o_x + 8))" && pass "$1: reads fail while the database is away (bodies fetched before: $(key store.recon.bodies.fetched))" || { fail "$1: no read failed"; slog 'DB'; }
    sleep "$OUT_S"
    o_n=$(($(key store.recon.bodies.failed) - o_x))
    o_may=$(may_ask $(($(date +%s) - o_t)))
    [ "$o_n" -le "$o_may" ] && pass "$1: one zone at a time is tried: $o_n of $NZ zones asked for in the outage (at most $o_may)" || fail "$1: $o_n reads failed in $(($(date +%s) - o_t)) s (want at most $o_may): the scan goes on, or the zones that failed are asked for again and again"
    o_lines=$(tail -n "+$((o_l + 1))" "$T/a.log" | wc -l | tr -d ' ')
    [ "$o_lines" -le 100 ] && pass "$1: $o_lines lines in the log" || { fail "$1: $o_lines lines in the log in the outage"; tail -n 5 "$T/a.log" | cut -c1-200 | sed 's/^/         /'; }
    o_w=$(tail -n "+$((o_l + 1))" "$T/a.log" | grep -c "the database of view '__default__' cannot be read")
    [ "$o_w" = 1 ] && pass "$1: one WARNING: $(grep "the database of view '__default__' cannot be read" "$T/a.log" | tail -n 1 | sed 's/.*\[DB\] //' | cut -c1-200)" || fail "$1: $o_w lines that the database of the view cannot be read (want 1)"
    db_on
}
the_end() {   # the_end WHAT ADDRESS: after the outage
    new_everywhere "$2" 150 && pass "$1: every zone that was looked at has its version ($2)" || { fail "$1: $ne_bad zones do not have their version 150 s after the database is back (the first: $ne_first, want $2)"; slog 'DB'; }
    within 60 rejected_is 1 && pass "$1: one zone is marked, the one without an SOA" || fail "$1: store.zones.rejected $(key store.zones.rejected) (want 1: z1.test)"
    within 20 grep -q "the database of view '__default__' can be read again" "$T/a.log" && pass "$1: the NOTICE that the database is back" || fail "$1: no NOTICE that the database can be read again"
}
rejected_is() { [ "$(key store.zones.rejected)" = "$1" ]; }
stored_is() { [ "$(key store.zones.stored)" = "$1" ]; }
change() { sql "UPDATE records SET content = '$1' WHERE type = 'A' AND name LIKE 'www.%'"; }

cases() {   # cases DRIVER
    echo "== $1: $NZ zones in the store"
    start_srv
    within 180 stored_is "$NZ" && pass "$1: all $NZ zones are stored" || { fail "$1: store.zones.stored $(key store.zones.stored) of $NZ"; slog 'DB|Store'; return; }
    within 30 z1_here || { fail "$1: z1.test: $Z1"; return; }
    echo "== $1: the database goes away in the middle of a mass change"
    sql "DELETE FROM records WHERE type = 'SOA' AND name = 'z1.test'"
    within 60 rejected_is 1 || fail "$1: z1.test without an SOA is not marked (store.zones.rejected $(key store.zones.rejected))"
    hold
    change 192.0.2.251
    outage "$1, a mass change"
    the_end "$1, a mass change" 192.0.2.251
    within 30 looks "$Z1" z1.test && pass "$1: z1.test, which cannot be read, answers as before ($Z1)" || fail "$1: z1.test: $(look z1.test), want $Z1"
    stop_srv
    echo "== $1: the database goes away in the middle of a first fill"
    rm -rf "$T/store"; mkdir "$T/store"
    hold
    start_srv
    outage "$1, a first fill"
    the_end "$1, a first fill" 192.0.2.251
    within 60 stored_is "$((NZ - 1))" && pass "$1: the fill ended, $((NZ - 1)) zones are stored" || fail "$1: store.zones.stored $(key store.zones.stored), want $((NZ - 1))"
}

# ---------------------------------------------------------------- SQLite3
mkdir "$T/store" "$T/db"
sh tests/db/gen_sqlite3_zones.sh "$T/db/z.db" "$NZ" 7 > "$T/gen.log" 2>&1 || { echo "  [FAIL] the database was not made"; cat "$T/gen.log"; exit 1; }
chown -R nobody "$T/db"; chmod 700 "$T/db"; chmod 600 "$T/db/z.db"*
sql() { sqlite3 -cmd ".timeout 20000" "$T/db/z.db" "$1"; }
db_off() { mv "$T/db" "$T/db.away"; }
db_on() { mv "$T/db.away" "$T/db"; }
conf nobody "driver sqlite3; database-file \"$T/db/z.db\";"
cases SQLite3

echo "== SQLite3: the server is stopped in the middle of a mass change, and the file is locked when it starts"
hold
change 192.0.2.252
held "the server is stopped"
let_go                                                                   # (the loader ends with the server; most of the zones are still to be read)
stop_srv
# (another program that keeps the file for itself: locking_mode EXCLUSIVE keeps the readers out, also of a file in WAL mode)
( echo "PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; CREATE TABLE held (x); COMMIT;"; while [ ! -e "$T/unlock" ]; do sleep 0.1; done; echo "DROP TABLE held;" ) | sqlite3 -cmd ".timeout 20000" "$T/db/z.db" > "$T/lock.out" 2>&1 &
LOCKP=$!
locked() { sqlite3 "$T/db/z.db" "SELECT count(*) FROM domains" 2>&1 | grep -q "locked"; }
within 30 locked && pass "the file is locked" || fail "the file is not locked: $(cat "$T/lock.out")"
start_srv
within 90 over store.recon.bodies.failed 0 && pass "reads fail" || { fail "no read failed while the file was locked"; slog 'DB'; }
within 30 grep -q "database is locked" "$T/a.log" && pass "the log says that the database is locked" || { fail "no line that the database is locked"; slog 'DB'; }
sleep 3                                                                  # (a window: more reads fail)
rejected_is 1 && pass "no other zone is marked while the file is locked" || fail "store.zones.rejected $(key store.zones.rejected) while the file is locked (want 1: z1.test)"
: > "$T/unlock"
wait "$LOCKP"; LOCKP=""
new_everywhere 192.0.2.252 150 && pass "every zone that was looked at has its version" || { fail "$ne_bad zones do not have their version 150 s after the lock went (the first: $ne_first, want 192.0.2.252)"; slog 'DB'; }
rejected_is 1 && pass "one zone is marked, the one without an SOA" || fail "store.zones.rejected $(key store.zones.rejected) (want 1: z1.test)"
stop_srv

echo "== SQLite3: five zones have a cell that is no value"
# (z5 to z9: they are read together with the zones around them.  Nothing else changes afterwards: the zones that were asked for in vain would be the only reads, and eight failures in a row the WARNING)
bad_cells() {
    sql "UPDATE records SET ttl = 'abc' WHERE name = 'www.z5.test';
         UPDATE records SET ttl = 3.5 WHERE name = 'www.z6.test';
         UPDATE records SET disabled = 'false' WHERE name = 'www.z7.test';
         UPDATE records SET content = '192.0.2.253' || char(0) WHERE name = 'www.z8.test';
         INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '192.0.2.9' || char(0) FROM domains WHERE name = 'z9.test'"
}
quiet() {   # quiet WHAT: for 10 s (a window) nothing is asked for, and the database is not said to be away
    q_f=$(key store.recon.bodies.failed); q_w=$(grep -c "cannot be read (" "$T/a.log")
    sleep 10
    q_n=$(($(key store.recon.bodies.failed) - q_f))
    [ "$q_n" = 0 ] && [ "$(grep -c "cannot be read (" "$T/a.log")" = "$q_w" ] && [ "$q_w" = "$2" ] && pass "$1: no zone is asked for again, no line that the database cannot be read" ||
        { fail "$1: $q_n reads failed in 10 s (want 0), lines that the database cannot be read: $q_w, then $(grep -c "cannot be read (" "$T/a.log") (want $2)"; slog 'DB'; }
}
old_ones() {   # old_ones WHAT WANT: the five zones
    for z in z5 z6 z7 z8 z9; do within 30 looks "$2" "$z.test" || fail "$1: $z.test: $(look "$z.test"), want $2"; done
}
start_srv
change 192.0.2.253
new_everywhere 192.0.2.253 150 || fail "$ne_bad zones do not have the version before"
old_ones "before" 192.0.2.253
WN=$(grep -c "cannot be read (" "$T/a.log")
bad_cells
change_but() { sql "UPDATE records SET content = '$1' WHERE type = 'A' AND name LIKE 'www.%' AND name NOT IN ('www.z5.test', 'www.z6.test', 'www.z7.test', 'www.z8.test', 'www.z9.test')"; }
change_but 192.0.2.250
new_everywhere 192.0.2.250 150 && pass "every other zone that was looked at has its version" || { fail "$ne_bad zones do not have their version (the first: $ne_first, want 192.0.2.250)"; slog 'DB'; }
for z in z4 z10 z11; do within 30 looks 192.0.2.250 "$z.test" || fail "$z.test, beside the five: $(look "$z.test"), want 192.0.2.250"; done
within 60 rejected_is 6 && pass "six zones are marked: the five, and the one without an SOA" || { fail "store.zones.rejected $(key store.zones.rejected) (want 6)"; slog 'DB'; }
old_ones "with a cell that is no value (the data of before)" 192.0.2.253
quiet "after the change" "$WN"
for t in "records id [0-9]*: column ttl:2" "records id [0-9]*: column disabled:1" "records id [0-9]*: column content:1" "domainmetadata id [0-9]*: column content:1"; do      # (the rows of the five, each named once)
    n=$(grep "refused: .*table ${t%:*}" "$T/a.log" | grep -o "table ${t%:*}" | sort -u | wc -l | tr -d ' ')
    [ "$n" = "${t##*:}" ] && pass "the log names the rows: $n with 'table ${t%:*}'" || { fail "the log names $n rows with 'table ${t%:*}' (want ${t##*:})"; slog 'DB'; }
done
R=$($KCTL reload z5.test 2>&1)
case "$R" in *"not an integer"*) pass "karictl reload z5.test says why: $(echo "$R" | tail -n 1 | cut -c1-160)" ;; *) fail "karictl reload z5.test: '$(echo "$R" | tail -n 2 | tr '\n' ' ' | cut -c1-300)' (want the column that is not an integer)" ;; esac
sql "UPDATE records SET ttl = 300 WHERE name = 'www.z5.test'; UPDATE records SET content = '192.0.2.250' WHERE name = 'www.z5.test'"
within 60 looks 192.0.2.250 z5.test && within 60 rejected_is 5 && pass "z5.test: the cell is a number again, the zone has its version" || { fail "z5.test after the repair: $(look z5.test), store.zones.rejected $(key store.zones.rejected) (want 5)"; slog 'z5.test'; }
stop_srv
rm -rf "$T/store"; mkdir "$T/store"
start_srv
within 180 stored_is "$((NZ - 5))" && pass "a first fill: $((NZ - 5)) zones are stored, the five that cannot be are not" || { fail "a first fill: store.zones.stored $(key store.zones.stored), want $((NZ - 5))"; slog 'DB'; }
within 60 rejected_is 5 && pass "a first fill: five zones are marked" || fail "a first fill: store.zones.rejected $(key store.zones.rejected) (want 5)"
quiet "a first fill" 0

echo "== SQLite3: a cell that is no value in the tables that are read for all zones at once"
# z20 has no kind that can be read, z21 no version stamp, z23 no name, and one row of the change log names no domain.  Each costs its own zone: the others follow the database, none is taken for deleted
for z in z20 z21 z23 z24; do within 60 looks 192.0.2.250 "$z.test" || fail "before: $z.test: $(look "$z.test"), want 192.0.2.250"; done
LN=$(wc -l < "$T/a.log" | tr -d ' ')
since() { tail -n "+$((LN + 1))" "$T/a.log" | grep -c "$1"; }          # since PATTERN: the lines since then
sql "BEGIN;
     UPDATE records SET content = '192.0.2.249' WHERE type = 'A' AND name LIKE 'www.%' AND name NOT IN ('www.z5.test', 'www.z6.test', 'www.z7.test', 'www.z8.test', 'www.z9.test');
     UPDATE domains SET type = 'NATIVE' || char(0) WHERE name = 'z20.test';
     UPDATE karidns_zone_state SET generation = 'abc' WHERE domain_id = (SELECT id FROM domains WHERE name = 'z21.test');
     UPDATE karidns_changes SET domain_id = 'x' WHERE seq = (SELECT max(seq) FROM karidns_changes);
     UPDATE domains SET name = name || char(0) WHERE name = 'z23.test';
     COMMIT"
new_everywhere 192.0.2.249 150 && pass "every zone that was looked at has its version" || { fail "$ne_bad zones do not have their version (the first: $ne_first, want 192.0.2.249)"; slog 'DB'; }
within 60 looks 192.0.2.249 z21.test && pass "z21.test, whose stamp is no value, has its version" || fail "z21.test: $(look z21.test), want 192.0.2.249"
within 60 rejected_is 6 && pass "one more zone is marked: z20.test" || { fail "store.zones.rejected $(key store.zones.rejected) (want 6)"; slog 'DB'; }
there() {   # there WHAT: the two zones that cannot be read answer with the data of before
    for z in z20 z23; do within 30 looks 192.0.2.250 "$z.test" && pass "$1: $z.test answers with the data of before" || { fail "$1: $z.test: $(look "$z.test"), want 192.0.2.250"; slog 'DB|Store'; }; done
}
there "after the change"
R=$($KCTL reload z23.test 2>&1)
case "$R" in *"cannot be read"*) pass "karictl reload z23.test: $(echo "$R" | tail -n 1 | cut -c1-200)" ;; *) fail "karictl reload z23.test, whose name cannot be read: '$(echo "$R" | tail -n 2 | tr '\n' ' ' | cut -c1-300)'" ;; esac
there "after a reload of z23.test"
sql "BEGIN; DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'z24.test'); DELETE FROM domains WHERE name = 'z24.test'; COMMIT"
within 60 looks REFUSED z24.test && pass "z24.test is deleted in the database: it is gone" || fail "z24.test, deleted in the database: $(look z24.test), want REFUSED"
P0=$(since "could not be read"); M0=$(since "pass"); sleep 10               # (a window of ten polls)
[ "$(since "could not be read")" = "$P0" ] && [ "$(since "pass")" = "$M0" ] && pass "ten polls later: no new line, no new pass" ||
    { fail "lines that say 'could not be read': $P0, ten polls later $(since "could not be read"); of passes: $M0, then $(since "pass")"; slog 'DB|Store'; }
for t in "table domains id [0-9]*: column name" "table domains id [0-9]*: column type" "table karidns_zone_state id [0-9]*: column generation" "table karidns_changes id [0-9]*: column domain_id"; do
    n=$(since "$t")
    [ "$n" -ge 1 ] && [ "$n" -le 4 ] && pass "the log names it ($n): $(tail -n "+$((LN + 1))" "$T/a.log" | grep "$t" | tail -n 1 | sed 's/.*\[/[/' | cut -c1-170)" || { fail "$n lines with '$t' (want 1, or some more with the refusal of the zone)"; slog 'DB|Store'; }
done
there "ten polls later"
stop_srv
start_srv
within 60 looks 192.0.2.249 z30.test || fail "after a restart: z30.test: $(look z30.test)"
sql "UPDATE records SET content = '192.0.2.248' WHERE name = 'www.z30.test'"
within 60 looks 192.0.2.248 z30.test && pass "after a restart: a change is followed" || { fail "after a restart: z30.test: $(look z30.test), want 192.0.2.248"; slog 'DB'; }
there "after a restart"
sql "UPDATE domains SET name = 'z23.test' WHERE name LIKE 'z23.test%'; UPDATE domains SET type = 'NATIVE' WHERE name = 'z20.test'; UPDATE records SET content = '192.0.2.248' WHERE name = 'www.z21.test'"
for z in z20 z23; do within 60 looks 192.0.2.249 "$z.test" && pass "$z.test is repaired: it has its version" || { fail "$z.test after the repair: $(look "$z.test"), want 192.0.2.249"; slog 'DB'; }; done
within 60 looks 192.0.2.248 z21.test && pass "z21.test: the next change makes a stamp again, and is served" || fail "z21.test: $(look z21.test), want 192.0.2.248"
within 60 rejected_is 5 && pass "the five of before are marked" || fail "after the repairs: store.zones.rejected $(key store.zones.rejected) (want 5)"
within 60 stored_is "$((NZ - 6))" && pass "$((NZ - 6)) zones are stored" || fail "store.zones.stored $(key store.zones.stored), want $((NZ - 6))"
stop_srv

# ---------------------------------------------------------------- PostgreSQL
. "$ROOT/tests/db/pg_lib.sh"
PG_WHY=""
PATH="$PATH:/usr/local/bin"; export PATH
"$LOADER" --drivers | grep -qx postgresql || PG_WHY="the loader has no PostgreSQL driver"
command -v initdb > /dev/null 2>&1 && command -v pg_ctl > /dev/null 2>&1 && command -v psql > /dev/null 2>&1 || PG_WHY="initdb, pg_ctl or psql is not installed"
if [ -z "$PG_WHY" ]; then                                                # (PostgreSQL does not run as root: the users of pg_pick_user(), the first that can run a program)
    for u in "${KARIDNS_TEST_PG_USER:-}" "${SUDO_USER:-}" "$(kari_tree_user 2>/dev/null)" postgres pgsql; do
        [ -n "$u" ] && [ "$u" != root ] && id "$u" > /dev/null 2>&1 || continue
        PG_AS=$u
        as_pg pg_ctl --version > /dev/null 2>&1 && break
        PG_AS=""
    done
    [ -n "$PG_AS" ] || PG_WHY="no unprivileged user to run the cluster as (KARIDNS_TEST_PG_USER)"
fi
if [ -n "$PG_WHY" ]; then
    echo "== PostgreSQL: not run ($PG_WHY)"
else
    PGD=$T/pg
    mkdir "$PGD"; chown "$PG_AS" "$PGD"; chmod 700 "$PGD"
    PGPORT_=$(kari_port 1 $((PORT + 1)))
    if as_pg initdb -D "$PGD" -U postgres -A trust -E UTF8 --no-locale > "$T/initdb.log" 2>&1; then
        printf "listen_addresses = ''\nunix_socket_directories = '%s'\nport = %s\nfsync = off\n" "$PGD" "$PGPORT_" > "$T/pg.conf"
        cat "$T/pg.conf" >> "$PGD/postgresql.conf"
    fi
    pg_start() { as_pg pg_ctl -D "$PGD" -l "$PGD/server.log" -w -t 60 start > "$T/pgstart.log" 2>&1; }
    PGX="host=$PGD port=$PGPORT_ user=postgres dbname"
    sql() { psql -X -q -At -v ON_ERROR_STOP=1 "$PGX=k" -c "$1" > /dev/null; }
    db_off() { pg_stop; }
    db_on() { pg_start || { fail "the cluster did not start again"; tail -n 5 "$PGD/server.log"; }; }
    if ! pg_start; then
        fail "the private cluster did not start: $(tail -n 2 "$T/initdb.log" "$PGD/server.log" 2>/dev/null | tr '\n' ' ' | head -c 300)"
    else
        psql -X -q -At "$PGX=postgres" -c "CREATE DATABASE k" > /dev/null
        cp tests/db/pdns_schema.pgsql.sql "$T/schema.sql"; cp db/karidns_ext.pgsql.sql "$T/ext.sql"; chmod 644 "$T/schema.sql" "$T/ext.sql"
        psql -X -q -v ON_ERROR_STOP=1 "$PGX=k" -f "$T/schema.sql" > /dev/null
        sql "INSERT INTO domains (name, type) SELECT 'z' || i || '.test', 'NATIVE' FROM generate_series(1, $NZ) i;
             INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, false FROM domains;
             INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.example.test.', 300, 0, false FROM domains;
             INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.10', 300, 0, false FROM domains"
        psql -X -q -v ON_ERROR_STOP=1 "$PGX=k" -f "$T/ext.sql" > /dev/null
        sql "ANALYZE"
        printf '%s\n' "$PGX=k" > "$T/ci"; chown "$PG_AS" "$T/ci"; chmod 600 "$T/ci"
        rm -rf "$T/store"; mkdir "$T/store"
        conf "$PG_AS" "driver postgresql; conninfo-file \"$T/ci\";"
        cases PostgreSQL
        stop_srv
    fi
fi

stop_srv
if grep -q "AddressSanitizer\|runtime error:" "$T/all.log" 2>/dev/null; then fail "a sanitizer report in the log of the server"; fi
echo
echo "run_db_unread_test: $PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]

#!/bin/sh
# run_db_type_change_test.sh - domains.type NATIVE -> SLAVE for zones that are in the zone store and not in memory (real karidns and loader, SQLite3).
#
# A primary of the database that becomes a secondary answers with the data it had until its first transfer.  The zones here are not in memory when the change comes: the server was started
# again on its store, with no hot list, and nothing has asked for them (`karictl store zone` says so right before the change).  c1.test, k1.par.test and r1.test are not asked for before the
# change of their record is over either: a question would bring them into memory, and a zone in memory was handed over before the fix too.  (What a query gets in between is in
# tests/test_db_store.c `kind`.)  Checked, with every answer of the time counted:
#   c1.test       its masters are down: it answers with its old data after the change, and after a restart
#   k1.par.test   the same below par.test, a zone of this server (it must not get the NXDOMAIN of par.test)
#   r1.test       domains.master is NULL: the settings are refused, it goes on as the primary it was, also after a restart
#   c2.test       its masters are up, with a smaller serial: the old data, then the masters'; after a restart the masters' data, never the old one again
# And back, SLAVE -> NATIVE, then a restart with the database file moved away and every master down:
#   c1.test       its new body cannot be read (no SOA): it goes on with the data it has, also after the restart
#   c2.test       the same, and the data it has is the masters'
#   k1.par.test   its new body was read: the new data, also after the restart
# Needs root (the loader must be root-owned and runs as nobody).  SKIP otherwise, and when a program or the sqlite3 CLI is missing.  KARIDNS=./karidns-asan runs it on the ASan build.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
. "$ROOT/tests/lib_proc.sh"

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl ./karidns-dbloader ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
./karidns-dbloader --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_dbtype.XXXXXX") || exit 1
chmod 755 "$T"
P1=""; SRV=""; w_pids=""; f_pids=""
stop_pid() {   # stop_pid PID CONF: TERM, a bounded wait for the manager (it stops its children first), then whatever is left of CONF is killed
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -0 "$1" 2>/dev/null && { echo "  (pid $1 did not stop after TERM: killed)"; kari_kill_tree "$1"; }
    wait "$1" 2>/dev/null
    kari_kill_conf "$2"
    i=0; while [ $i -lt 300 ] && [ -n "$(kari_conf_pids "$2")" ]; do sleep 0.1; i=$((i + 1)); done
    return 0
}
cleanup() {
    for c_p in $w_pids $f_pids; do kill -TERM "$c_p" 2>/dev/null; done      # (the loops that ask, when the test is stopped in the middle)
    stop_pid "$SRV" "$T/s.conf"
    stop_pid "$P1" "$T/p1.conf"
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
slog() { [ -f "$T/s.log" ] && grep -E "$1" "$T/s.log" | tail -n 6 | sed 's/^/         s: /'; }
BASE=$(kari_port 0 $((20000 + $$ % 20000)))
PM=$BASE; PS=$((BASE + 1)); PD=$((BASE + 2))      # the masters, the server under test, a port where nobody listens
S_CTL="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

# ---------------------------------------------------------------- fixtures
mkdir "$T/db" "$T/z" "$T/store"
mkzone() {   # mkzone NAME SERIAL WWW-ADDRESS (retry 2: a refresh that failed is tried again in seconds)
    printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1.%s. host.%s. %s 3600 2 86400 300\n@ NS ns1\nns1 A 192.0.2.1\nwww A %s\n' "$1" "$1" "$1" "$2" "$3"
}
sq() { sqlite3 -cmd ".timeout 10000" "$T/db/z.db" "$@"; }
sq < tests/db/pdns_schema.sqlite3.sql > /dev/null
sq < db/karidns_ext.sqlite3.sql
NZ=5
for z in par.test c1.test k1.par.test r1.test c2.test; do
    mkzone "$z" 2026010110 192.0.2.60 > "$T/z/$z.db"
    ./tests/db/zone2sql --dialect sqlite3 "$T/z/$z.db" 2>/dev/null | sq
done
n=$(sq "SELECT count(*) FROM domains WHERE type = 'NATIVE'")
[ "$n" = "$NZ" ] || { echo "  [FAIL] the database has $n NATIVE zones, want $NZ"; exit 1; }
mkzone c2.test 100 192.0.2.61 > "$T/z/c2.zone"
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
install -o root -g wheel -m 755 ./karidns-dbloader "$T/karidns-dbloader" 2>/dev/null || { cp ./karidns-dbloader "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<E2
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$S_CTL"; };
E2
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
echo "options { user \"nobody\"; pid-file \"none\"; listen-on { 127.0.0.1; }; port $PM; }; zone \"c2.test\" { type primary; file \"$T/z/c2.zone\"; allow-transfer { 127.0.0.1; }; };" > "$T/p1.conf"
cat > "$T/s.conf" <<E2
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PS; min-retry-time 1; notify no;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; auto-reload yes; poll-interval 1; store "$T/store"; store-hot-list no; };
};
control-channel { socket "$T/ctl.sock"; secret "$S_CTL"; };
E2
start_s() {   # the log of this run is s.log (the one before is appended to s.all)
    [ -f "$T/s.log" ] && cat "$T/s.log" >> "$T/s.all"
    "$KARIDNS" -c "$T/s.conf" -f > "$T/s.log" 2>&1 &
    SRV=$!
    s_end=$(($(date +%s) + 90))      # (a store that is made: ten and more fsync()s before the first answer)
    while ! $KCTL -t 5 status > /dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$s_end" ] || ! kill -0 "$SRV" 2>/dev/null; then fail "S did not start"; tail -n 20 "$T/s.log" | sed 's/^/         s: /'; exit 1; fi
        sleep 0.1
    done
}
zkey() { $KCTL -t 5 store -k zone "$1" 2>/dev/null | awk -F= -v k="store.zone.$2" '$1 == k { print $2 }'; }   # zkey ZONE KEY: a figure of the zone's record
zline() { $KCTL -t 5 store -k zone "$1" 2>&1 | grep -E '^store\.zone\.(state|flags|serial|stamp_gen|attached|staged)=|^ERROR' | tr '\n' ' '; }
key() { $KCTL -t 5 store -k 2>/dev/null | awk -F= -v k="$1" '$1 == k { print $2 }'; }
within() {   # within SECONDS COMMAND... : the command is run until it succeeds, for at most this time (by the clock: a command may take seconds itself)
    wi_end=$(($(date +%s) + $1)); shift
    until "$@"; do
        [ "$(date +%s)" -lt "$wi_end" ] || return 1
        sleep 0.1
    done
    return 0
}
# look ZONE [SECONDS]: the address of www.ZONE in the answer section, or the rcode when there is none, or "none" for no answer in this time (2; one try).  The glue of the zone's NS is an address too: it is not looked at.
look() {
    ./dag @127.0.0.1 -p "$PS" "www.$1" A +nohexdump +time="${2:-2}" +tries=1 2>/dev/null | awk -v n="www.$1." '
        /status: / { s = $0; sub(/.*status: /, "", s); sub(/[^A-Z0-9].*/, "", s) }
        $4 == "A" && tolower($1) == n { a = $5 }
        END { if (a != "") print a; else if (s != "") print s; else print "none" }'
}
looks() { [ "$(look "$2")" = "$1" ]; }                              # looks WANT ZONE
wait_look() { within "$3" looks "$1" "$2"; }                        # wait_look WANT ZONE SECONDS
stored_all() { [ "$(key store.zones.stored)" = "$NZ" ]; }
change_over() { co_f=$(zkey "$1" flags); [ $((${co_f:-0} & 64)) -ne 0 ] && [ "$(zkey "$1" state)" = known ]; }     # change_over ZONE: its record is the memory of a secondary (STORE_F_NONSTORE, 64) and has lost the primary's image
copy_is() { $KCTL -t 5 zonestatus "$1" 2>&1 | grep -q "^Store: copy serial $2, "; }   # copy_is ZONE SERIAL
# watch SECONDS ZONE... : every answer of the zones in this time is added to $T/seen.ZONE.  "none" counts as a wrong one (only()), so each query waits longer than a busy machine stands still (3 s were seen).  Each zone is asked by a loop of its own, so that one that does not answer does not keep the others from being asked.
watch() {
    w_s=$1; shift
    w_pids=""
    for w_z in "$@"; do
        (
            trap - EXIT INT TERM
            w_end=$(($(date +%s) + w_s))
            while [ "$(date +%s)" -lt "$w_end" ]; do look "$w_z" 10 >> "$T/seen.$w_z"; sleep 0.1; done
        ) &
        w_pids="$w_pids $!"
    done
    for w_p in $w_pids; do wait "$w_p"; done
    w_pids=""
}
# first_begin ZONE WANT ... : every zone is asked from now on until it gives WANT, for at most 30 seconds, and all its answers are kept ($T/pre.ZONE).  Called before the server is started.
first_begin() {
    f_pids=""
    while [ $# -gt 0 ]; do
        : > "$T/pre.$1"
        (
            trap - EXIT INT TERM
            f_end=$(($(date +%s) + 30))
            while [ "$(date +%s)" -lt "$f_end" ]; do
                f_a=$(look "$1")
                echo "$f_a" >> "$T/pre.$1"
                [ "$f_a" = "$2" ] && exit 0
                sleep 0.1
            done
        ) &
        f_pids="$f_pids $!"
        shift 2
    done
}
# first_end ZONE WANT ... (the same list): each zone gave WANT, and before that no answer, REFUSED or SERVFAIL alone: the zone is read from the store when it is asked for, but old data is not given meanwhile
first_end() {
    for f_p in $f_pids; do wait "$f_p"; done
    f_pids=""
    while [ $# -gt 0 ]; do
        f_all=$(uniq -c "$T/pre.$1" | awk '{ printf "%s%s x%s", sep, $2, $1; sep = ", " }')
        f_bad=$(awk -v w="$2" '$1 != w && $1 != "none" && $1 != "REFUSED" && $1 != "SERVFAIL" { n++ } END { print n + 0 }' "$T/pre.$1")
        if [ "$(tail -n 1 "$T/pre.$1")" = "$2" ] && [ "$f_bad" = 0 ]; then pass "$1: nothing but $2 from the start of the server on ($f_all)"
        else fail "$1: the answers from the start of the server on: $f_all (want $2, before it only none, REFUSED or SERVFAIL)"; slog "$1"; fi
        shift 2
    done
}
only() {   # only ZONE TEXT ADDRESS... : the answers seen were these addresses alone
    o_z=$1; o_t=$2; shift 2
    o_n=$(wc -l < "$T/seen.$o_z" | tr -d ' ')
    o_bad=$(awk -v ok=" $* " 'index(ok, " " $1 " ") == 0 { n++ } END { print n + 0 }' "$T/seen.$o_z")
    o_all=$(sort "$T/seen.$o_z" | uniq -c | awk '{ printf "%s%s x%s", sep, $2, $1; sep = ", " }')
    if [ "$o_n" -gt 0 ] && [ "$o_bad" = 0 ]; then pass "$o_z $o_t ($o_all)"
    else fail "$o_z $o_t: $o_bad of $o_n answers are not $* ($o_all)"; slog "$o_z"; fi
    : > "$T/seen.$o_z"
}
# no_way_back ZONE OLD NEW: once NEW was seen, OLD is not seen again (asked before only(), which empties the list)
no_way_back() {
    if awk -v o="$2" -v n="$3" '$1 == n { s = 1 } $1 == o && s { b++ } END { exit b > 0 }' "$T/seen.$1"; then pass "$1: $2 does not come back after $3"
    else fail "$1: $2 came back after $3: $(uniq -c "$T/seen.$1" | awk '{ printf "%s x%s ", $2, $1 }')"; fi
}

# ================================================================ 1. the store has the zones, none is in memory
echo "== 1. five NATIVE zones in the store; the server is started again, only par.test is asked for"
start_s
within 30 stored_all
v=$(key store.zones.stored)
[ "$v" = "$NZ" ] && pass "store.zones.stored $v" || { fail "store.zones.stored '$v', want $NZ"; slog "Store|DB"; }
stop_pid "$SRV" "$T/s.conf"; SRV=""
start_s
kari_wait_log "$T/s.log" "the store protocol is on for this loader" 20 || { fail "the loader did not connect"; slog "DB"; }
wait_look 192.0.2.60 par.test 20 && pass "par.test answers" || fail "par.test: $(look par.test)"

# ================================================================ 2. the change
echo "== 2. the four others become SLAVE (c2.test: the masters are up)"
"$KARIDNS" -c "$T/p1.conf" -f > "$T/p1.log" 2>&1 &
P1=$!
kari_wait_answer ./dag "$PM" c2.test. 15 || { fail "the masters did not start"; tail -5 "$T/p1.log"; }
for z in c1.test k1.par.test r1.test c2.test; do
    if [ "$(zkey "$z" state)" = stored ] && [ "$(zkey "$z" attached)" = 0 ] && [ "$(zkey "$z" staged)" = 0 ]; then pass "$z is stored and not in memory before the change"
    else fail "$z must be stored and not in memory before the change: $(zline "$z")"; fi
done
sq "BEGIN; UPDATE domains SET type = 'SLAVE', master = '127.0.0.1:$PD' WHERE name IN ('c1.test', 'k1.par.test');
    UPDATE domains SET type = 'SLAVE', master = '127.0.0.1:$PM' WHERE name = 'c2.test';
    UPDATE domains SET type = 'SLAVE', master = NULL WHERE name = 'r1.test'; COMMIT;"
# not asked for until the record says that the change is over
for z in c1.test k1.par.test; do
    within 20 change_over "$z" && pass "$z: its record is the memory of a secondary" || fail "$z: the change was not recorded in 20 s: $(zline "$z")"
done
kari_wait_log "$T/s.log" "r1.test.*domains.master is NULL" 20 && pass "r1.test: the settings are refused" || { fail "r1.test: no line that domains.master is NULL"; slog "r1.test"; }
watch 8 c1.test k1.par.test r1.test c2.test
only c1.test "answers with its data after the change (masters down)" 192.0.2.60
only k1.par.test "answers with its data after the change (below par.test, masters down)" 192.0.2.60
only r1.test "answers as the primary it was (domains.master is NULL: refused)" 192.0.2.60
no_way_back c2.test 192.0.2.60 192.0.2.61
only c2.test "answers with its data, then with the masters'" 192.0.2.60 192.0.2.61
for z in c1.test k1.par.test; do
    kari_wait_log "$T/s.log" "zone '$z.*becomes a secondary: it answers with the data it had as a primary (serial 2026010110)" 20 && pass "$z is a secondary with the primary's data" \
        || { fail "$z: no 'becomes a secondary: it answers with the data it had' line"; slog "$z"; }
    within 20 copy_is "$z" 2026010110 && pass "$z: the data is stored as the secondary's copy" \
        || { fail "$z: no stored copy of serial 2026010110"; $KCTL zonestatus "$z" 2>&1 | sed 's/^/         /'; }
done
wait_look 192.0.2.61 c2.test 20 && pass "c2.test took the masters' AXFR of serial 100 (< 2026010110)" || { fail "c2.test: $(look c2.test), want 192.0.2.61"; slog "c2.test"; }
within 20 copy_is c2.test 100 && pass "c2.test: the stored copy is the masters'" || { fail "c2.test: no stored copy of serial 100"; $KCTL -t 5 zonestatus c2.test 2>&1 | sed 's/^/         /'; }

# ================================================================ 3. a restart, every master down
echo "== 3. a restart with every master down"
stop_pid "$P1" "$T/p1.conf"; P1=""
stop_pid "$SRV" "$T/s.conf"; SRV=""
first_begin c1.test 192.0.2.60 k1.par.test 192.0.2.60 r1.test 192.0.2.60 c2.test 192.0.2.61
start_s
first_end c1.test 192.0.2.60 k1.par.test 192.0.2.60 r1.test 192.0.2.60 c2.test 192.0.2.61
watch 6 c1.test k1.par.test r1.test c2.test
only c1.test "answers with its data after the restart" 192.0.2.60
only k1.par.test "answers with its data after the restart" 192.0.2.60
only r1.test "answers as the primary it was after the restart" 192.0.2.60
only c2.test "answers with the masters' data after the restart, never with the old one" 192.0.2.61

# ================================================================ 4. back to NATIVE, then a restart without the database
echo "== 4. SLAVE -> NATIVE (c1.test and c2.test: no body can be read), then a restart with the database away"
is_primary_rec() { ip_f=$(zkey "$1" flags); [ -n "$ip_f" ] && [ $((ip_f & 64)) -eq 0 ]; }     # is_primary_rec ZONE: its record is a primary's again
sq "BEGIN; DELETE FROM records WHERE type = 'SOA' AND domain_id IN (SELECT id FROM domains WHERE name IN ('c1.test', 'c2.test'));
    UPDATE records SET content = '192.0.2.62' WHERE name = 'www.k1.par.test' AND type = 'A';
    UPDATE domains SET type = 'NATIVE', master = NULL WHERE name IN ('c1.test', 'c2.test', 'k1.par.test'); COMMIT;"
for z in c1.test c2.test k1.par.test; do
    within 20 is_primary_rec "$z" && pass "$z: the change to NATIVE is recorded" || { fail "$z: the change to NATIVE was not recorded in 20 s: $(zline "$z")"; slog "$z"; }
done
wait_look 192.0.2.62 k1.par.test 20 && pass "k1.par.test has the new body" || { fail "k1.par.test: $(look k1.par.test), want 192.0.2.62"; slog "k1.par.test"; }
watch 4 c1.test c2.test k1.par.test
only c1.test "answers with the data it has while the new body cannot be read" 192.0.2.60
only c2.test "answers with the data it has while the new body cannot be read" 192.0.2.61
only k1.par.test "answers with the new data" 192.0.2.62
for z in c1.test c2.test k1.par.test; do echo "         $z before the restart: $(zline "$z")"; done
stop_pid "$SRV" "$T/s.conf"; SRV=""
mv "$T/db/z.db" "$T/db/z.db.away"
first_begin c1.test 192.0.2.60 c2.test 192.0.2.61 k1.par.test 192.0.2.62 r1.test 192.0.2.60
start_s
first_end c1.test 192.0.2.60 c2.test 192.0.2.61 k1.par.test 192.0.2.62 r1.test 192.0.2.60
watch 6 c1.test c2.test k1.par.test r1.test
for z in c1.test c2.test k1.par.test; do echo "         $z after the restart: $(zline "$z")"; done
only c1.test "answers with the data it had after the restart without the database" 192.0.2.60
only c2.test "answers with the masters' data after the restart without the database" 192.0.2.61
only k1.par.test "answers with its new data after the restart without the database" 192.0.2.62
only r1.test "(a primary all the time) answers after the restart without the database" 192.0.2.60

if grep -q "AddressSanitizer\|runtime error:" "$T/s.log" "$T/s.all" "$T/p1.log" 2>/dev/null; then fail "sanitizer report in a server log"; fi
echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_db_type_change_test: all $PASS checks passed ==="; exit 0; fi
echo "=== run_db_type_change_test: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1

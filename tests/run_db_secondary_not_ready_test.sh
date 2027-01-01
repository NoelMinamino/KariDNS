#!/bin/sh
# tests/run_db_secondary_not_ready_test.sh -- a secondary of the database that the store knows and that has no entry yet (the server was started and the loader cannot read the database; the zone has no stored
# copy) is not answered by the zone above it: nothing, or SERVFAIL with `not-ready-answer servfail;`.  (It was NXDOMAIN from the zone above, which the store has, and REFUSED without one.)  A name that no zone has
# is NXDOMAIN as ever; a row that is deleted while the server is stopped is no zone; one whose settings are refused (by the loader: domains.master NULL; by the server: a TSIG key that karidns.conf does not have) is none either, once the loader has said so; the DS of such a zone is the zone above's; with the masters up the zone answers.
# Needs root (the loader must be root-owned and runs as nobody; the loopback address 127.0.0.2, added and removed here).  SKIP otherwise, and when a program or the sqlite3 CLI is missing.  KARIDNS=./karidns-asan runs it on the ASan build.
cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)
. "$ROOT/tests/lib_proc.sh"

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl ./karidns-dbloader ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
./karidns-dbloader --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_notready.XXXXXX") || exit 1
chmod 755 "$T"
P1=""; SRV=""; ALIAS=""; LOOKS=""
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
    stop_pid "$SRV" "$T/s.conf"
    [ -n "$LOOKS" ] && kill "$LOOKS" 2>/dev/null
    stop_pid "$P1" "$T/p1.conf"
    [ -n "$ALIAS" ] && ifconfig lo0 inet "$ALIAS" -alias 2>/dev/null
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
mkzone par.test 2026010110 192.0.2.60 > "$T/z/par.test.db"
./tests/db/zone2sql --dialect sqlite3 "$T/z/par.test.db" 2>/dev/null | sq
sq "INSERT INTO domains (name, type, master) VALUES ('s.par.test', 'SLAVE', '127.0.0.1:$PD'), ('alone.test', 'SLAVE', '127.0.0.1:$PD');"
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
zline() { $KCTL store -k zone "$1" 2>&1 | grep -E '^store\.zone\.(state|flags|serial|stamp_gen|attached|staged)=|^ERROR' | tr '\n' ' '; }
within() {   # within SECONDS COMMAND... : the command is run until it succeeds, for at most this time (by the clock: a command may take seconds itself)
    wi_end=$(($(date +%s) + $1)); shift
    until "$@"; do
        [ "$(date +%s)" -lt "$wi_end" ] || return 1
        sleep 0.1
    done
    return 0
}
# look ZONE [SECONDS]: the address of www.ZONE in the answer section, or the rcode when there is none, or "none" for no answer in this time (2; one try).  The glue of the zone's NS is an address too: it is not looked at.
AT=127.0.0.1
look() {
    ./dag "@$AT" -p "$PS" "www.$1" A +nohexdump +time="${2:-2}" +tries=1 2>/dev/null | awk -v n="www.$1." '
        /status: / { s = $0; sub(/.*status: /, "", s); sub(/[^A-Z0-9].*/, "", s) }
        $4 == "A" && tolower($1) == n { a = $5 }
        END { if (a != "") print a; else if (s != "") print s; else print "none" }'
}
looks() { [ "$(look "$2")" = "$1" ]; }                              # looks WANT ZONE
wait_look() { within "$3" looks "$1" "$2"; }                        # wait_look WANT ZONE SECONDS

mkzone s.par.test 7 192.0.2.61 > "$T/z/s.zone"
echo "options { user \"nobody\"; pid-file \"none\"; listen-on { 127.0.0.1; }; port $PM; }; zone \"s.par.test\" { type primary; file \"$T/z/s.zone\"; allow-transfer { 127.0.0.1; }; };" > "$T/p1.conf"
sq "UPDATE domains SET master = '127.0.0.1:$PM' WHERE name = 's.par.test';
    INSERT INTO domains (name, type, master) VALUES ('gone.par.test', 'SLAVE', '127.0.0.1:$PD'), ('bad.par.test', 'SLAVE', NULL), ('key.par.test', 'SLAVE', '127.0.0.1:$PD');
    INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'TSIG-ALLOW-AXFR', 'nosuch' FROM domains WHERE name = 'key.par.test';"
# (a query that must get an answer is repeated for a while, as one can be lost on a busy machine; one that must get none is asked once)
is() { within 20 looks "$2" "$1" && pass "$3: www.$1 $2" || { fail "$3: www.$1 is '$(look "$1")', want '$2'"; slog "$1"; }; }       # is ZONE WANT TEXT
silent() { s_g=$(look "$1" 2); [ "$s_g" = none ] && pass "$2: www.$1 is not answered" || { fail "$2: www.$1 is '$s_g', want no answer"; slog "$1"; }; }       # silent ZONE TEXT
known() { [ "$(zkey "$1" state)" = known ]; }
ds() { ./dag @127.0.0.1 -p "$PS" "$1" DS +nohexdump +time=5 +tries=3 2>/dev/null | awk '/status: / { s = $0; sub(/.*status: /, "", s); sub(/[^A-Z0-9].*/, "", s) } $4 == "SOA" { o = $1 } END { print s, o }'; }       # ds NAME: the rcode and the owner of the SOA
ds_is() { d_g=$(ds "$1"); [ "$d_g" = "NXDOMAIN par.test." ] || [ "$d_g" = "NOERROR par.test." ] && pass "$2: the DS of $1 is answered by par.test ($d_g)" || { fail "$2: the DS of $1: '$d_g', want an answer of par.test"; slog "$1"; }; }

echo "== 1. the zones are in the store's directory, no master answers"
start_s
is par.test 192.0.2.60 "a zone of the store"
for z in s.par.test alone.test gone.par.test bad.par.test key.par.test; do within 20 known "$z" && pass "$z is known to the store" || fail "$z: $(zline "$z")"; done
is bad.par.test NXDOMAIN "settings that the loader refuses"
is key.par.test NXDOMAIN "settings that the server refuses"
silent s.par.test "no transfer yet"

echo "== 2. a restart while the database cannot be read"
stop_pid "$SRV" "$T/s.conf"; SRV=""
mv "$T/db/z.db" "$T/db/z.db.away"
start_s
is par.test 192.0.2.60 "a zone of the store"
silent s.par.test "below a zone of the store"
silent alone.test "below no zone"
is nosuch.par.test NXDOMAIN "a name that no zone has"
is bad.par.test NXDOMAIN "settings that the loader refused"
ds_is s.par.test "a zone that is not ready"
sleep 8                                                                      # (the requests for the settings have failed more than once)
silent s.par.test "later"
silent alone.test "later"

echo "== 3. the same with not-ready-answer servfail"
stop_pid "$SRV" "$T/s.conf"; SRV=""
sed 's/notify no;/notify no; not-ready-answer servfail;/' "$T/s.conf" > "$T/s2" && cat "$T/s2" > "$T/s.conf"
start_s
is par.test 192.0.2.60 "a zone of the store"
is s.par.test SERVFAIL "below a zone of the store"
is alone.test SERVFAIL "below no zone"

echo "== 4. the database is back, a row was deleted meanwhile, the masters are up"
stop_pid "$SRV" "$T/s.conf"; SRV=""
mv "$T/db/z.db.away" "$T/db/z.db"; sq "DELETE FROM domains WHERE name = 'gone.par.test'"
"$KARIDNS" -c "$T/p1.conf" -f > "$T/p1.log" 2>&1 &
P1=$!
start_s
is s.par.test 192.0.2.61 "the masters' data"
is gone.par.test NXDOMAIN "no zone any more"
is bad.par.test NXDOMAIN "settings that the loader refuses"
is key.par.test NXDOMAIN "settings that the server refuses"

if [ "$(uname -s)" != "Linux" ] && ! ifconfig lo0 2>/dev/null | grep -q "inet 127.0.0.2 "; then
    if ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null; then ALIAS=127.0.0.2
    else fail "the loopback address 127.0.0.2 cannot be added, the part with two views is not run"; exit 1; fi
fi
echo "== 5. two views, the database of one of them cannot be read"
stop_pid "$SRV" "$T/s.conf"; SRV=""
cp "$T/db/z.db" "$T/db/a.db"; cp "$T/db/z.db" "$T/db/b.db"; chown nobody "$T/db/a.db" "$T/db/b.db"
sqlite3 "$T/db/b.db" "UPDATE domains SET master = '127.0.0.1:$PD' WHERE name = 's.par.test'"
mkdir "$T/store2"
sed -e 's/listen-on { 127.0.0.1; }/listen-on { 127.0.0.1; 127.0.0.2; }/' -e 's/ not-ready-answer servfail;//' -e "s|$T/db/z.db|$T/db/a.db|" -e "s|$T/store\"|$T/store2\"|" "$T/s.conf" > "$T/s2"
{ cat "$T/s2"; echo "view \"a\" { match-clients { 127.0.0.1; }; };"; echo "view \"b\" { match-clients { 127.0.0.2; }; database-file \"$T/db/b.db\"; };"; } > "$T/s.conf"
AT=127.0.0.2
start_s
is par.test 192.0.2.60 "view b, a zone of the store"
is key.par.test NXDOMAIN "view b, settings that the server refuses"
silent s.par.test "view b, no transfer yet"
stop_pid "$SRV" "$T/s.conf"; SRV=""
mv "$T/db/b.db" "$T/db/b.db.away"
sqlite3 "$T/db/a.db" "UPDATE records SET content = '192.0.2.63' WHERE name = 'www.par.test' AND type = 'A'"
start_s
AT=127.0.0.1; is par.test 192.0.2.63 "view a, the change made while the server was stopped"
AT=127.0.0.2; is par.test 192.0.2.60 "view b, a zone of the store"
for n in 1 2 3 4 5 6; do silent s.par.test "view b, look $n"; sleep 1; done                     # (the request is made again after 1, 2, 4 seconds)
$KCTL reconfig > /dev/null 2>&1 || fail "reconfig"
for n in 1 2 3; do silent s.par.test "view b after a reconfig, look $n"; done
mv "$T/db/b.db.away" "$T/db/b.db"
within 90 looks NXDOMAIN key.par.test && pass "view b, the database is back: settings that the server refuses: NXDOMAIN" || { fail "view b: www.key.par.test is '$(look key.par.test)', want NXDOMAIN"; slog key.par.test; }

echo "== 6. a view that takes no zones at the start, or for a while, takes them again by a reconfig"
# (the database stays as it is, so that nothing but the view's return asks for the secondary.  start: its master is down before, so that no copy in the store brings it back; later: it is up, as a refresh that failed
# is tried again later and later)
cp "$T/s.conf" "$T/both"
stop_pid "$SRV" "$T/s.conf"; SRV=""
sqlite3 "$T/db/b.db" "UPDATE domains SET master = '127.0.0.1:$PM' WHERE name = 's.par.test'"
p1_up() { ./dag @127.0.0.1 -p "$PM" s.par.test SOA +short +time=1 +tries=1 2>/dev/null | grep -q '^[^;]'; }
start_p1() {
    "$KARIDNS" -c "$T/p1.conf" -f >> "$T/p1.log" 2>&1 &
    P1=$!
    within 20 p1_up || fail "the master did not start"
}
for how in absent "database none;"; do
    [ "$how" = absent ] && alt="" || alt="view \"b\" { match-clients { 127.0.0.2; }; database none; };"
    for when in start later; do
        stop_pid "$SRV" "$T/s.conf"; SRV=""; stop_pid "$P1" "$T/p1.conf"; P1=""; rm -rf "$T/store2"; mkdir "$T/store2"
        [ "$when" = later ] && start_p1
        cat "$T/both" > "$T/s.conf"; start_s
        is par.test 192.0.2.60 "$how $when: view b before"
        within 20 known s.par.test
        if [ "$when" = start ]; then silent s.par.test "$how $when: before"; stop_pid "$SRV" "$T/s.conf"; SRV=""
        else is s.par.test 192.0.2.61 "$how $when: before"; fi
        { grep -v '^view "b"' "$T/both"; echo "$alt"; } > "$T/s.conf"
        if [ "$when" = start ]; then start_s; else $KCTL reconfig > /dev/null 2>&1 || fail "reconfig"; fi
        AT=127.0.0.1; is par.test 192.0.2.63 "$how $when: view a"; AT=127.0.0.2
        [ "$when" = start ] && start_p1
        cat "$T/both" > "$T/s.conf"; $KCTL reconfig > /dev/null 2>&1 || fail "reconfig"
        is par.test 192.0.2.60 "$how $when: view b is back"
        within 40 looks 192.0.2.61 s.par.test && pass "$how $when: the secondary of view b is back" || { fail "$how $when: www.s.par.test is '$(look s.par.test)', want 192.0.2.61"; slog "s.par.test"; }
    done
done

echo "== 7. the view is back while there is no loader"
# (no CONFIG is sent then, and the secondaries have been sent as far as the server knows: that of the view that is back was answered NXDOMAIN by the zone above until a loader was there.  key.par.test of view a, whose
# settings the server refuses, says whether the secondaries have come: NXDOMAIN, else no answer)
loader_pid() { pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | head -1; }
no_loader() { [ -z "$(loader_pid)" ]; }
loader_away() {   # the loader is stopped, and cannot be started
    mv "$T/karidns-dbloader" "$T/karidns-dbloader.away"
    l_p=$(loader_pid); [ -n "$l_p" ] && kill -9 "$l_p" || fail "no loader process"
    within 20 no_loader || fail "the loader is still there"
}
loader_back() { mv "$T/karidns-dbloader.away" "$T/karidns-dbloader"; }      # (the manager starts it at its next try)
reconf() { $KCTL reconfig > /dev/null 2>&1 || fail "reconfig"; }
came() { AT=127.0.0.1; within 90 looks NXDOMAIN key.par.test && pass "$1" || { fail "$1: www.key.par.test of view a is '$(look key.par.test)', want NXDOMAIN"; slog key.par.test; }; AT=127.0.0.2; }
for how in absent "database none;"; do
    [ "$how" = absent ] && alt="" || alt="view \"b\" { match-clients { 127.0.0.2; }; database none; };"
    stop_pid "$SRV" "$T/s.conf"; SRV=""; stop_pid "$P1" "$T/p1.conf"; P1=""; rm -rf "$T/store2"; mkdir "$T/store2"
    cat "$T/both" > "$T/s.conf"; start_s
    is par.test 192.0.2.60 "$how: view b before"
    within 20 known s.par.test
    stop_pid "$SRV" "$T/s.conf"; SRV=""
    { grep -v '^view "b"' "$T/both"; echo "$alt"; } > "$T/s.conf"; cp "$T/s.conf" "$T/without"; start_s
    came "$how: the secondaries have come"
    loader_away
    reconf; came "$how: a reconfig that brings no view back, no loader: they have come still"
    rm -f "$T/looked"
    ( while [ ! -e "$T/looked" ]; do look s.par.test 1; done > "$T/looks" ) & LOOKS=$!
    cat "$T/both" > "$T/s.conf"; reconf
    silent s.par.test "$how: view b is back, no loader"
    is par.test 192.0.2.60 "$how: view b is back, no loader"
    reconf
    for n in 1 2 3; do silent s.par.test "$how: after another reconfig, look $n"; done
    : > "$T/looked"; wait "$LOOKS"; LOOKS=""
    grep -q none "$T/looks" && ! grep -q NXDOMAIN "$T/looks" && pass "$how: never NXDOMAIN in the queries since before the view was back" || fail "$how: the queries since before the view was back: $(sort "$T/looks" | uniq -c | tr -s '\n ' ' ')"
    start_p1; loader_back
    within 90 looks 192.0.2.61 s.par.test && pass "$how: the loader is back: the secondary of view b is transferred" || { fail "$how: www.s.par.test is '$(look s.par.test)', want 192.0.2.61"; slog "s.par.test"; }
    came "$how: the secondaries have come again"
done
loader_away
cat "$T/without" > "$T/s.conf"; reconf; cat "$T/both" > "$T/s.conf"; reconf
is s.par.test 192.0.2.61 "view b was gone and is back, no loader: a secondary that is registered answers"
loader_back
came "view b was gone and is back while there was no loader: the secondaries have come again"

if grep -q "AddressSanitizer\|runtime error:" "$T/s.log" "$T/s.all" "$T/p1.log" 2>/dev/null; then fail "sanitizer report in a server log"; fi
echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_db_secondary_not_ready_test: all $PASS checks passed ==="; exit 0; fi
echo "=== run_db_secondary_not_ready_test: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1

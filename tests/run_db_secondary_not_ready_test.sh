#!/bin/sh
# tests/run_db_secondary_not_ready_test.sh -- a secondary of the database that the store knows and that has no entry yet (the server was started and the loader cannot read the database; the zone has no stored
# copy) is not answered by the zone above it: nothing, or SERVFAIL with `not-ready-answer servfail;`.  (It was NXDOMAIN from the zone above, which the store has, and REFUSED without one.)  A name that no zone has
# is NXDOMAIN as ever; a row that is deleted while the server is stopped is no zone; one whose settings are refused (domains.master NULL) is none either; with the masters up the zone answers.
# Needs root (the loader must be root-owned and runs as nobody).  SKIP otherwise, and when a program or the sqlite3 CLI is missing.  KARIDNS=./karidns-asan runs it on the ASan build.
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
    i=0; while [ $i -lt 100 ] && [ -n "$(kari_conf_pids "$2")" ]; do sleep 0.1; i=$((i + 1)); done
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
    s_end=$(($(date +%s) + 20))
    while ! $KCTL status > /dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$s_end" ] || ! kill -0 "$SRV" 2>/dev/null; then fail "S did not start"; tail -n 20 "$T/s.log" | sed 's/^/         s: /'; exit 1; fi
        sleep 0.1
    done
}
zkey() { $KCTL store -k zone "$1" 2>/dev/null | awk -F= -v k="store.zone.$2" '$1 == k { print $2 }'; }   # zkey ZONE KEY: a figure of the zone's record
zline() { $KCTL store -k zone "$1" 2>&1 | grep -E '^store\.zone\.(state|flags|serial|stamp_gen|attached|staged)=|^ERROR' | tr '\n' ' '; }
key() { $KCTL store -k 2>/dev/null | awk -F= -v k="$1" '$1 == k { print $2 }'; }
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
copy_is() { $KCTL zonestatus "$1" 2>&1 | grep -q "^Store: copy serial $2, "; }   # copy_is ZONE SERIAL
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

mkzone s.par.test 7 192.0.2.61 > "$T/z/s.zone"
echo "options { user \"nobody\"; pid-file \"none\"; listen-on { 127.0.0.1; }; port $PM; }; zone \"s.par.test\" { type primary; file \"$T/z/s.zone\"; allow-transfer { 127.0.0.1; }; };" > "$T/p1.conf"
sq "UPDATE domains SET master = '127.0.0.1:$PM' WHERE name = 's.par.test';
    INSERT INTO domains (name, type, master) VALUES ('gone.par.test', 'SLAVE', '127.0.0.1:$PD'), ('bad.par.test', 'SLAVE', NULL);"
is() { is_g=$(look "$1" "${4:-1}"); [ "$is_g" = "$2" ] && pass "$3: www.$1 $2" || { fail "$3: www.$1 is '$is_g', want '$2'"; slog "$1"; }; }       # is ZONE WANT TEXT [SECONDS]
known() { [ "$(zkey "$1" state)" = known ]; }
away() { mv "$T/db/z.db" "$T/db/z.db.away"; }
back() { mv "$T/db/z.db.away" "$T/db/z.db"; }

echo "== 1. the zones are in the store's directory, no master answers"
start_s
wait_look 192.0.2.60 par.test 20 && pass "par.test answers" || fail "par.test: $(look par.test)"
for z in s.par.test alone.test gone.par.test; do within 20 known "$z" && pass "$z is known to the store" || fail "$z: $(zline "$z")"; done
is s.par.test none "no transfer yet"
bad0=$(look bad.par.test 1)

echo "== 2. a restart while the database cannot be read"
stop_pid "$SRV" "$T/s.conf"; SRV=""
away; start_s
wait_look 192.0.2.60 par.test 20 && pass "par.test answers from the store" || fail "par.test: $(look par.test)"
is s.par.test none "below a zone of the store"
is alone.test none "below no zone"
is nosuch.par.test NXDOMAIN "a name that no zone has"
is bad.par.test "$bad0" "refused settings, as before the restart"

echo "== 3. the same with not-ready-answer servfail"
stop_pid "$SRV" "$T/s.conf"; SRV=""
sed 's/notify no;/notify no; not-ready-answer servfail;/' "$T/s.conf" > "$T/s2" && cat "$T/s2" > "$T/s.conf"
start_s
wait_look 192.0.2.60 par.test 20 && pass "par.test answers from the store" || fail "par.test: $(look par.test)"
is s.par.test SERVFAIL "below a zone of the store" 8
is alone.test SERVFAIL "below no zone" 8

echo "== 4. the database is back, a row was deleted meanwhile, the masters are up"
stop_pid "$SRV" "$T/s.conf"; SRV=""
back; sq "DELETE FROM domains WHERE name = 'gone.par.test'"
"$KARIDNS" -c "$T/p1.conf" -f > "$T/p1.log" 2>&1 &
P1=$!
start_s
wait_look 192.0.2.61 s.par.test 30 && pass "s.par.test answers with the masters' data" || { fail "s.par.test: $(look s.par.test)"; slog "s.par.test"; }
wait_look NXDOMAIN gone.par.test 20 && pass "gone.par.test is no zone any more: par.test answers" || { fail "gone.par.test: $(look gone.par.test)"; slog "gone.par.test"; }

if grep -q "AddressSanitizer\|runtime error:" "$T/s.log" "$T/s.all" "$T/p1.log" 2>/dev/null; then fail "sanitizer report in a server log"; fi
echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_db_secondary_not_ready_test: all $PASS checks passed ==="; exit 0; fi
echo "=== run_db_secondary_not_ready_test: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1

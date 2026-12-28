#!/bin/sh
# run_db_notify_tls_test.sh - NOTIFY over TLS for the zones of a database (0.8 A3): the `tls` is in a profile (karidns_profiles, X-KARIDNS-PROFILE), with the real karidns, karidns-dbloader, karidns-tls and a real
# secondary (a second karidns, which takes the NOTIFYs on its port for TLS alone).  With the store (map) and with `store none`:
#   - a zone whose profile says `also-notify { ... tls x; }` changes: the secondary hears of it over TLS and fetches it; the log says over which statement, and how the target was verified
#   - a profile with a statement that refuses the target (another CA), and one whose target speaks no TLS: no NOTIFY, a line xfr.tls, and nothing in clear text
#   - a profile that gets a `tls` while a NOTIFY waits for its answer: the tries that are left go out over TLS and no more in clear text (there is no reload of the configuration in between); a zone of its own
#     without a profile, whose metadata says ALSO-NOTIFY, goes on over UDP as before
#   - a zone with a profile with `tls` and an ALSO-NOTIFY of its own, and a profile with a name that no tls statement has: refused, and `karictl reload <zone>` says why
# DB_BACKEND=postgresql (run_db_notify_tls_pg_test.sh): the same with PostgreSQL.
# Needs root (the loader runs as another user), FreeBSD and the openssl command; else SKIP.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
KARIDNS=${KARIDNS:-./karidns}
TLSBIN=${TLSBIN:-./karidns-tls}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$TLSBIN" ./dag ./karictl "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_ntls.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SEC=""; SPIES=""; PASS=0; FAILS=0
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
        echo "--- primary"; grep -E "Notify|TLS|DB\]|ERR|WARN" "$T/p.log" 2>/dev/null | tail -25 | cut -c1-240
        echo "--- secondary"; grep -E "Notify|NOTIFY|AXFR|IXFR|ERR|WARN" "$T/s.log" 2>/dev/null | tail -15 | cut -c1-240
        for f in "$T"/spy*.log; do echo "--- $f"; cut -c1-160 "$f"; done
    fi
    [ -z "$SPIES" ] || kill $SPIES 2>/dev/null
    stop_pid "$SRV"; stop_pid "$SEC"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    rm -rf "${T:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0); PORT2=$((PORT + 1)); TPORT=$((PORT + 2)); SPY=$((PORT + 3)); SWAP=$((PORT + 4)); PLAIN=$((PORT + 5))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
for n in sec other; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$n.example.test" -addext "subjectAltName=DNS:$n.example.test" -keyout "$T/$n.key" -out "$T/$n.crt" >/dev/null 2>&1 ||
        { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
done
chmod 600 "$T"/*.key
install -o root -g wheel -m 755 "$TLSBIN" "$T/karidns-tls"; install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader"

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
    pg_setup notifytls || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
# ZONE PROFILE: the profile has the name of the zone
ZONES="over refused spied swap"
profile() { echo "also-notify { 127.0.0.1 port $1; };"; }
profile_of() { case $1 in over) profile "$TPORT tls sec" ;; refused) profile "$TPORT tls other" ;; spied) profile "$SPY tls sec" ;; swap) profile "$SWAP" ;; both) profile "$TPORT tls sec" ;; noname) profile "$TPORT tls nosuch" ;; esac; }
for z in $ZONES plain both noname; do
    sq "INSERT INTO domains (name, type) VALUES ('$z.test', 'MASTER')"
    [ $z = plain ] && continue
    sq "INSERT INTO karidns_profiles (name, settings) VALUES ('$z', '$(profile_of $z)')"
    sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-PROFILE', '$z' FROM domains WHERE name = '$z.test'"
done
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, false FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.0/8' FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.1:$PLAIN' FROM domains WHERE name IN ('plain.test', 'both.test')"
[ "$BACKEND" = sqlite3 ] && { chown -R nobody "$T/db"; chmod 600 "$DB"*; }

cat > "$T/karictl.conf" <<EOF2
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF2
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf "STORE STATEMENTS"
    cat > "$T/p.conf" <<EOF2
tls sec { ca-file "$T/sec.crt"; remote-hostname "sec.example.test"; };
tls other { ca-file "$T/other.crt"; remote-hostname "sec.example.test"; };
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify explicit; notify-rate 100; notify-delay 0; notify-retries 10; notify-retry-interval 2; tls-proxy-path "$T/karidns-tls";
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload no; acl-ceiling { 127.0.0.0/8; }; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF2
}
{
    echo "tls own { cert-file \"$T/sec.crt\"; key-file \"$T/sec.key\"; };"
    echo "options { user \"nobody\"; pid-file \"none\"; directory \"$T/sec\"; listen-on { 127.0.0.1; }; listen-on port $TPORT tls own { 127.0.0.1; }; port $PORT2; notify no; tls-proxy-path \"$T/karidns-tls\"; };"
    for z in $ZONES; do echo "zone \"$z.test\" { type secondary; masters { 127.0.0.1 port $PORT; }; };"; done
} > "$T/s.conf"
serial() { ./dag @127.0.0.1 -p "$1" "$2.test" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk 'NR == 1 && $3 ~ /^[0-9]+$/ { print $3 }'; }
wait_serial() {   # wait_serial PORT ZONE SERIAL SECONDS
    i=0; while kari_poll i $(($4 * 10)) $(($4 + 30)); do [ "$(serial "$1" "$2")" = "$3" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
wait_count() {   # wait_count NUMBER SECONDS COMMAND...: the command prints at least the number
    _n=$1; _s=$2; shift 2
    i=0; while kari_poll i $((_s * 10)) $((_s + 30)); do [ "$("$@")" -ge "$_n" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
bump() {   # bump ZONE SERIAL: it changes in the database, and the server has read it
    sq "UPDATE records SET content = 'ns1.$1.test host.$1.test $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1.test'"
    $KCTL reload "$1.test" > "$T/reload.$1" 2>&1
    wait_serial "$PORT" "$1" "$2" 20 || fail "$1: the primary has serial '$(serial "$PORT" "$1")', not $2: $(cat "$T/reload.$1")"
}
acks() { grep -c "zone '$1.test.': NOTIFY acknowledged by" "$T/p.log"; }
clear_n() { grep -c CLEAR "$T/spy$1.log"; }
hello_n() { grep -c 'tcp ClientHello' "$T/spy$1.log"; }
refused_n() { grep "(xfr.tls) zone $1.test.: 127.0.0.1 port $2 (tls '$3') gets no NOTIFY" "$T/p.log" | grep -c "$4"; }

for p in $SPY $SWAP $PLAIN; do
    perl tests/xot_primary.pl spy "$p" "$T/spy$p.log" & SPIES="$SPIES $!"
    kari_wait_log "$T/spy$p.log" ready 15 || { fail "the listener on port $p does not run"; exit 1; }
done

for mode in map none; do
    echo "== store $mode ($BACKEND)"
    stop_pid "$SRV"; stop_pid "$SEC"; SRV=""; SEC=""
    rm -rf "$T/store" "$T/sec"; mkdir "$T/sec"; chown nobody "$T/sec"
    for p in $SPY $SWAP $PLAIN; do : > "$T/spy$p.log"; done
    for z in $ZONES plain; do sq "UPDATE records SET content = 'ns1.$z.test host.$z.test 1 3600 600 86400 300' WHERE type = 'SOA' AND name = '$z.test'"; done
    sq "UPDATE karidns_profiles SET settings = '$(profile_of swap)' WHERE name = 'swap'"
    if [ $mode = none ]; then conf "store none; memory-limit 64m;"; else conf "store \"$T/store\"; store-mode $mode; store-hot-list no;"; fi
    : > "$T/p.log"; "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & SRV=$!
    kari_wait_log "$T/p.log" "\[DB\] initial load complete" 90 || { fail "the primary did not start: $(tail -5 "$T/p.log")"; exit 1; }
    : > "$T/s.log"; "$KARIDNS" -c "$T/s.conf" -f > "$T/s.log" 2>&1 & SEC=$!
    ok=1; for z in $ZONES; do wait_serial "$PORT2" $z 1 60 || ok=0; done
    [ $ok = 1 ] && pass "the secondary has every zone" || { fail "the secondary did not get the zones"; exit 1; }

    bump over 2
    wait_serial "$PORT2" over 2 20 && [ "$(acks over)" -eq 1 ] && grep -q "zone 'over.test.': NOTIFY acknowledged by 127.0.0.1 port $TPORT over TLS (tls 'sec', verified: sec.example.test)" "$T/p.log" &&
        pass "over: a profile with a tls: the NOTIFY went over TLS, and the secondary has the new version" || fail "over: serial '$(serial "$PORT2" over)', $(grep "'over.test.'" "$T/p.log" | tail -2)"
    bump refused 2
    wait_count 1 20 refused_n refused "$TPORT" other "its certificate does not come from a CA of ca-file" && pass "refused: no NOTIFY, and the log says why" || fail "refused: $(grep "refused.test" "$T/p.log" | tail -2)"
    bump spied 2
    wait_count 1 20 refused_n spied "$SPY" sec "the peer does not speak TLS" && wait_count 1 20 hello_n "$SPY" && [ "$(clear_n "$SPY")" -eq 0 ] && pass "spied: a target without TLS sees a ClientHello and nothing in clear text" ||
        fail "spied: $(hello_n "$SPY") ClientHello(s), $(clear_n "$SPY") in clear text: $(grep "spied.test" "$T/p.log" | tail -2)"

    # one without an answer waits for the next try (every 2 s, 10 of them); then the profile gets a tls, and the database is read again
    bump plain 2
    bump swap 2
    wait_count 1 20 clear_n "$SWAP" && [ "$(hello_n "$SWAP")" -eq 0 ] && pass "swap: the NOTIFY goes out over UDP and has no answer" || fail "swap: $(clear_n "$SWAP") datagrams, $(hello_n "$SWAP") ClientHello(s)"
    sq "UPDATE karidns_profiles SET settings = '$(profile "$SWAP tls sec")' WHERE name = 'swap'"
    $KCTL reload swap.test > "$T/reload.swap" 2>&1
    if wait_count 1 25 hello_n "$SWAP"; then
        n=$(clear_n "$SWAP"); m=$(clear_n "$PLAIN"); sleep 7
        [ "$(clear_n "$SWAP")" -eq "$n" ] && pass "swap: the profile has a tls now: the next try goes out over TLS, and nothing more in clear text" || fail "swap: $(($(clear_n "$SWAP") - n)) message(s) in clear text after the first over TLS"
        [ "$(clear_n "$PLAIN")" -gt "$m" ] && pass "plain: its tries go on over UDP" || fail "plain: no try over UDP any more ($m)"
    else
        fail "swap: no ClientHello, $(clear_n "$SWAP") datagrams: $(cat "$T/reload.swap"); $(grep "swap.test" "$T/p.log" | tail -3)"
    fi

    for z in both noname; do $KCTL reload $z.test > "$T/reload.$z" 2>&1; done
    grep -q "^ERROR.*rejected.*has a .tls. and would be replaced" "$T/reload.both" && [ "$(clear_n "$PLAIN")" -gt 0 ] && ! grep -q "$(printf 'both\004test' | od -An -tx1 | tr -d ' \n')" "$T/spy$PLAIN.log" && pass "both: a list of the zone does not replace one with a tls: refused, and karictl reload says why" || fail "both: $(cat "$T/reload.both")"
    grep -q "^ERROR.*rejected.*nosuch" "$T/reload.noname" && pass "noname: refused, and karictl reload says why" || fail "noname: $(cat "$T/reload.noname")"
    kill -0 "$SRV" 2>/dev/null && kill -0 "$SEC" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:" "$T/p.log" "$T/s.log" || fail "a server died, or a sanitizer report"
done
echo "run_db_notify_tls_test ($BACKEND): $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

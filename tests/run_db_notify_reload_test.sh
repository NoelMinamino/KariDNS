#!/bin/sh
# run_db_notify_reload_test.sh - reloads in the middle of a mass change do not stop the NOTIFYs (0.8).
# ZONES zones of a database change at once, with a memory-limit that holds a few of them: more NOTIFYs wait than the table of the zones out of memory has places (3072), and more than 32 for a slow target
# (`tcp-only`, it answers after 1 s); a second target is healthy.  The configuration is read again every second for 15 s, so that each NOTIFY that waits is made again.  After that the NOTIFYs have to go on,
# to both.  (Before: one that was made again waited for a place in the table, and the table for the target to have no more than 32 that wait: from the third second on nothing went out any more, to nobody.)
# DB_BACKEND=postgresql (run_db_notify_reload_pg_test.sh): the same with PostgreSQL.  Needs root (the loader runs as another user), ::1 and perl.  About a minute (it needs so many zones: with 20,000 the old server got out of it).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
ZONES=${ZONES:-40000}
for b in "$KARIDNS" ./karictl "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
perl -MSocket=:all -e 'my $s; socket($s, AF_INET6, SOCK_DGRAM, 0) && bind($s, pack_sockaddr_in6(0, inet_pton(AF_INET6, "::1"))) or exit 1' 2>/dev/null || { echo "SKIP: no perl or no ::1"; exit 0; }
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_nrel.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; TGT=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
stop_pid() {   # stop_pid PID
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$1" 2>/dev/null
}
cleanup() {
    if [ $FAILS -ne 0 ]; then echo "--- the server"; grep -E "ERR|WARN|Notify\]|\(db\." "$T/p.log" 2>/dev/null | grep -v acknowledged | tail -15 | cut -c1-260; fi
    [ -z "$TGT" ] || kill "$TGT" 2>/dev/null
    stop_pid "$SRV"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    rm -rf "${T:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0); SLOW=$((PORT + 1)); GOOD=$((PORT + 2))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
mkdir "$T/db"
DB="$T/db/z.db"
if [ "$BACKEND" = sqlite3 ]; then
    sq() { sqlite3 -cmd ".timeout 10000" "$DB" "$@"; }
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq "PRAGMA journal_mode=WAL" > /dev/null
    sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
    DBCONF="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
else
    . "$ROOT/tests/db/pg_lib.sh"
    pg_setup notifyrel || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
sq "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $ZONES) INSERT INTO domains (name, type) SELECT 'z' || i || '.test', 'MASTER' FROM n"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.invalid', 300, 0, false FROM domains"
[ "$BACKEND" = sqlite3 ] && { chown -R nobody "$T/db"; chmod 600 "$DB"*; }
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader"
cat > "$T/karictl.conf" <<EOF2
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF2
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
cat > "$T/p.conf" <<EOF2
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify explicit; notify-rate 1000; notify-delay 0; also-notify { ::1 port $SLOW; 127.0.0.1 port $GOOD; };
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload no; memory-limit 3m; store "$T/store"; store-mode map; store-hot-list no; };
};
server ::1 { tcp-only yes; };
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF2

: > "$T/p.log"; "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & SRV=$!
kari_wait_log "$T/p.log" "\[DB\] initial load complete" 120 || { fail "the server did not start: $(tail -5 "$T/p.log")"; exit 1; }
sleep 5
perl "$ROOT/tests/notify_targets.pl" "$T" "$ZONES" 240 "slow=slow1000:::1:$SLOW" "good=good:127.0.0.1:$GOOD" > "$T/out" 2> "$T/err" & TGT=$!
kari_wait_port "$SLOW" 20 tcp || { fail "the targets do not start: $(cat "$T/err")"; exit 1; }

sq "UPDATE records SET content = replace(content, ' 1 3600', ' 2 3600') WHERE type = 'SOA'"
t0=$(date +%s)
acks() { grep "NOTIFY acknowledged by $1 port" "$T/p.log" | wc -l | tr -d " "; }
k=0; while [ $k -lt 15 ]; do $KCTL reload > /dev/null 2>&1; k=$((k + 1)); sleep 1; done
# the counting begins when NOTIFYs have gone out to both: on a slow host reading the change alone takes longer than the 15 reloads (CI, 2026-12-28).  The reloads do not wait for them: then the old server did not stop
i=0; while kari_poll i 900 120 && { [ "$(acks ::1)" -eq 0 ] || [ "$(acks 127.0.0.1)" -eq 0 ]; }; do sleep 0.2; i=$((i + 1)); done
for part in 1 2; do
    s1=$(acks ::1); g1=$(acks 127.0.0.1); sleep 10; s2=$(acks ::1); g2=$(acks 127.0.0.1)
    [ $((s2 - s1)) -ge 100 ] && [ $((g2 - g1)) -ge 100 ] && pass "after 15 reloads, $part: the slow target has heard of $s2 zones, $((s2 - s1)) of them in the last 10 s, the other of $g2 ($((g2 - g1)))" ||
        fail "after 15 reloads, $part: the slow target has heard of $s2 zones, $((s2 - s1)) of them in the last 10 s, the other of $g2 ($((g2 - g1)))"
done
kill -0 "$SRV" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:" "$T/p.log" || fail "the server died, or a sanitizer report"
echo "run_db_notify_reload_test ($BACKEND): $PASS passed, $FAILS failed ($(($(date +%s) - t0)) s)"
[ $FAILS -eq 0 ]

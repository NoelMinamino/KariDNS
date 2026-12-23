#!/bin/sh
# run_db_ingest_kqueue_test.sh - the ingest thread whose kevent() fails (0.7): it makes a new kqueue and goes on, with the real karidns, the real
# karidns-dbloader and SQLite3.
#
# Before 0.7 the ingest thread stopped at a kevent() error (one log line): no zone came from the database any more and a query for a zone out of
# memory was parked and never fetched.  The test switch KARIDNS_TEST_INGEST_KEVENT_FAIL=once|always[:<ms>] (test build only) makes its wait fail
# (EIO) once, or every time, from <ms> after its loop started.  Checked, with one failure 8 s into the loop:
#   - the failure and the new kqueue are logged (LOG_CRIT with the errno, then "watching the loader streams on a new kqueue")
#   - a zone taken out of memory after it (`karictl evict`, the test build) is fetched again: its query is answered with the data of the database
#   - `karictl reload <zone>` of a database zone is answered OK (the request reaches the loader through the thread, the answer comes back)
#   - an edit in the database after it reaches the server (karictl reload of the zone; the new address is answered)
# Each check fails without the fix (the thread stopped: no line of a new kqueue, the evicted zone unanswered, the reload times out).
# Needs root (the loader runs as nobody).  SKIP when karidns-evict (or the coverage build), dag, karictl, karidns-dbloader (SQLite3), zone2sql,
# sqlite3 or perl is missing.  About 30 s.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
has_hook() { [ -x "$1" ] && grep -q 'KARIDNS_TEST_INGEST_KEVENT_FAIL' "$1" 2>/dev/null && grep -q 'no such zone in memory' "$1" 2>/dev/null; }
if [ -z "${KARIDNS:-}" ]; then
    if has_hook ./karidns; then KARIDNS=./karidns; else KARIDNS=./karidns-evict; fi
fi
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER" ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
has_hook "$KARIDNS" || { echo "SKIP: $KARIDNS has no test switch KARIDNS_TEST_INGEST_KEVENT_FAIL (make evict)"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_ingkq.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -8 | sed 's/^/         /'; }
PORT=$(kari_port 0 $((22000 + $$ % 20000)))
SECRET="aW5nZXN0LWtxdWV1ZS10ZXN0LXNlY3JldC0wMDAwMDE="
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the evict command leaks the entries it takes out of memory on purpose)

mkdir "$T/db" "$T/z"
chown nobody "$T/db"; chmod 777 "$T/db"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
for n in a b; do
    cat > "$T/z/$n.test.zone" <<EOF
\$ORIGIN $n.test.
\$TTL 300
@ SOA ns1.$n.test. host.$n.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.80
EOF
    ./tests/db/zone2sql --dialect sqlite3 "$T/z/$n.test.zone" 2>/dev/null | sqlite3 "$T/db/z.db"
done
chmod 666 "$T/db/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; directory "$T/z"; listen-on { 127.0.0.1; }; port $PORT; allow-query { 127.0.0.1; };
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; store none; park-timeout 3000; acl-ceiling { 127.0.0.1; }; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
q() { ./dag @127.0.0.1 -p "$PORT" "$1" A +short +nohexdump +time=5 +tries=1 2>/dev/null | head -1; }

NEW_KQ="[DB] the ingest thread: watching the loader streams on a new kqueue"
echo "== the ingest thread's kevent() fails once, 8 s into its loop"
KARIDNS_TEST_INGEST_KEVENT_FAIL=once:8000 "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
SRV=$!
kari_wait_log "$T/srv.log" "\[DB\] initial load complete" 60 && pass "the startup batch is complete" || fail "no 'initial load complete' line" "$(tail -8 "$T/srv.log")"
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "the zones answer from memory" || fail "the zones do not answer"
if kari_wait_log "$T/srv.log" "the ingest thread: watching the loader streams on a new kqueue" 20 && grep -qF "[DB] the ingest thread: waiting for its events failed: kevent: " "$T/srv.log"; then
    pass "the failure and the new kqueue are logged: $(grep -F "$NEW_KQ" "$T/srv.log" | head -1 | sed 's/^.*\[DB\]/[DB]/' | cut -c1-140)"
else
    fail "no log line of the ingest thread's failure and new kqueue" "$(grep -F '[DB]' "$T/srv.log" | tail -6)"
fi
o=$($KCTL evict a.test. 2>&1 | head -1)
case $o in OK*) pass "a.test is out of memory (karictl evict)" ;; *) fail "karictl evict a.test.: $o" ;; esac
a=$(q www.a.test)
[ "$a" = "192.0.2.80" ] && pass "the query for the evicted zone is answered: fetched through the thread's new kqueue" || fail "the evicted zone: '$a'" "$(grep -F '[DB]' "$T/srv.log" | tail -4)"
sqlite3 "$T/db/z.db" "UPDATE records SET content = '192.0.2.81' WHERE name = 'www.b.test' AND type = 'A';"
o=$($KCTL reload b.test 2>&1 | head -1)
case $o in OK*) pass "karictl reload b.test is answered: $o" ;; *) fail "karictl reload b.test: $o" ;; esac
i=0; while kari_poll i 150 && [ "$(q www.b.test)" != "192.0.2.81" ]; do sleep 0.2; i=$((i + 1)); done
[ "$(q www.b.test)" = "192.0.2.81" ] && pass "the edit in the database reached the server" || fail "www.b.test is '$(q www.b.test)', not the edited 192.0.2.81"
grep -q "AddressSanitizer\|runtime error:" "$T/srv.log" && fail "a sanitizer report in the server log" "$(grep -A3 'AddressSanitizer\|runtime error:' "$T/srv.log" | head -8)" || pass "no sanitizer report"

echo
echo "run_db_ingest_kqueue_test: $PASS ok, $FAILS failed"
[ "$FAILS" = 0 ]

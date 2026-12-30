#!/bin/sh
# run_db_catalog_producer_bulk_test.sh - a bulk import of members into a catalog zone made from the database (0.8 A10, H3), real karidns, karidns-dbloader and SQLite3.
#
# BULK_N members (default 20000, one transaction: the change log has BULK_N rows, ST_PAGE = 2048 of them in a page) come into the catalog cat.test at once.  The loader reads the members of the catalog once for the
# stamp (at the last page of the change log) and once for the body, not once for each page of the change log: the number of reads of the member list (the debug level 1 line of the loader, `karictl trace 1`)
# is at most 3 for the whole import (the stamp, the body, and one read for a change that was put off), however many pages it has.  With DB_STORE=on (run_db_catalog_producer_bulk_store_test.sh) the server has the zone store (the store protocol, the drain).
# BULK_N=100000 is the measurement of docs/karidns-dbloader.md (MEASUREMENTS); the default is smaller for the test suite.
# Needs root (the loader runs as nobody).  SKIP otherwise, and when a binary, the sqlite3 CLI or perl is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

N=${BULK_N:-20000}
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_catbulk.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    if [ "${FAILS:-0}" -ne 0 ]; then echo "--- server log"; grep -E "catalog producer|ERR|WARN" "$T/s.log" 2>/dev/null | tail -25 | cut -c1-240; fi
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
STORE=off; [ "${DB_STORE:-}" = on ] && STORE=on
mkdir "$T/db" "$T/store"
DB="$T/db/z.db"
sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sq "PRAGMA journal_mode=WAL" > /dev/null
sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
sq "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.cat.test host.cat.test 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'cat.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, false FROM domains WHERE name = 'cat.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name = 'cat.test'"
chown -R nobody "$T/db" "$T/store"; chmod 600 "$DB"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
store_stmt() { [ "$STORE" = on ] && echo "store \"$T/store\";"; return 0; }
cat > "$T/k.conf" <<EOF2
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT;
    database { driver sqlite3; database-file "$DB"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt) auto-reload yes; poll-interval 1; coalesce 100; acl-ceiling { 127.0.0.1; }; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
logging { channel "d" { stderr; severity dynamic; }; category default { "d"; }; category database { "d"; }; };
EOF2
: > "$T/s.log"
cat > "$T/karictl.conf" <<EOF2
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF2
chmod 600 "$T/karictl.conf"
"$KARIDNS" -c "$T/k.conf" -f >> "$T/s.log" 2>&1 &
SRV=$!
kari_wait_port $PORT 20 || { fail "the server does not answer"; exit 1; }
./karictl -c "$T/karictl.conf" trace 1 > /dev/null 2>&1       # (the loader's lines of debug level 1 are logged)
count_members() { ./dag @127.0.0.1 -p $PORT cat.test AXFR +nohexdump +noall +answer +time=${1:-60} +tries=1 2>/dev/null | awk '$4 == "PTR" && $1 ~ /\.zones\.cat\.test\.$/ && $1 !~ /^coo\./ { n++ } END { print n + 0 }'; }
reads() { grep -c "catalog producer 'cat.test.*read, " "$T/s.log"; }

echo "== $N members come at once ($STORE store)"
i=0; while kari_poll i 150 && ! ./dag @127.0.0.1 -p $PORT cat.test SOA +short +time=3 +tries=1 2>/dev/null | grep -q '^[^;]'; do sleep 0.2; i=$((i + 1)); done
sleep 6                                       # (the version the catalog was made with at the start is older than the bound of 5 s: nothing is put off before the import)
R0=$(reads)
T0=$(date +%s)
sq "BEGIN; WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < $N) INSERT INTO domains (name, type, catalog) SELECT 'bm' || x || '.test', 'MASTER', 'cat.test' FROM c;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains WHERE catalog = 'cat.test'; COMMIT"
T1=$(date +%s)
LIMIT=$((120 + N / 1000))
i=0; GOT=0
while kari_poll i $LIMIT $(($LIMIT + 30)); do GOT=$(count_members 10); [ "$GOT" = "$N" ] && break; sleep 1; i=$((i + 1)); done
T2=$(date +%s)
[ "$GOT" = "$N" ] && pass "the catalog lists all $N members ($((T2 - T1)) s after the insert, the insert took $((T1 - T0)) s)" || fail "the catalog lists $GOT of $N members after $LIMIT s"
sleep 7                                       # (a change that was put off, and the 5 s bound after it)
R1=$(reads)
READS=$((R1 - R0))
echo "  member reads of the catalog during the import: $READS ($(grep "catalog producer 'cat.test.*read, " "$T/s.log" | tail -n +$((R0 + 1)) | sed 's/.*: \(.*read\), \([0-9]*\) member(s), \([0-9]*\) ms.*/\1 \3ms/' | tr '\n' ',' | cut -c1-300))"
[ "$READS" -ge 1 ] && [ "$READS" -le 3 ] && pass "the member list of the catalog was read at most 3 times for the whole import ($READS), not once for each page of the change log" || fail "the member list was read $READS times (1 to 3 wanted)"
[ "$(count_members)" = "$N" ] && pass "the catalog is the same after the bound of 5 s" || fail "the catalog changed: $(count_members) members"

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

#!/bin/sh
# run_db_views_batch_test.sh - the view mapping of a fetch batch (0.7): fetch_resolve() of karidns-dbloader reads karidns_domain_views for all the zones of a batch in
# one statement (scan_domain_views_in) instead of one per zone, with the rule of a single zone (lookup_mapped()).
#
# tests/db/fetch_backend.c stands in for the Backend (--store, two views a and b that share the source) and holds the one fetch worker on a big zone, so that
# 14 requests of view a queue and are read as one batch.  Checked, on SQLite3 and (when reachable) PostgreSQL:
#   - the rule of every case: no row; rows of other views only; the view's name in another case; the view and another one; a view that is not defined; two
#     spellings of the view; and, in an edited table (no primary key, text, NULL allowed), a name longer than any view, a NULL name alone, an exact duplicate,
#     a NULL name beside another view
#   - the mapping is the one of the fetch's snapshot: a zone the pass offered to view a and moved to b afterwards fails ("not mapped to this view"), a zone
#     moved from b to a is served (the same as the per-zone lookup at fetch time)
#   - PostgreSQL: the batch reads karidns_domain_views once, not once per zone (pg_stat_user_tables: the scans of the table during the run, less those of a
#     run without the requests)
# No root needed for SQLite3; PostgreSQL as tests/db/pg_lib.sh (KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER).  SKIP when the loader, the harness or the sqlite3
# tool is missing; the PostgreSQL part is skipped when no server is reachable or the loader has no PostgreSQL driver.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

LOADER=${LOADER:-./karidns-dbloader}
[ -x "$LOADER" ] || { echo "SKIP: $LOADER is not built"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: karidns-dbloader has no SQLite3 driver"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
FB=${FETCH_BACKEND:-./fetch_backend}
[ -x "$FB" ] || { echo "SKIP: $FB is not built (make fetch_backend)"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_viewsbatch.XXXXXX") || exit 1
chmod 755 "$T"
PGDB=""
. "$ROOT/tests/db/pg_lib.sh"
cleanup() { pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
has() { grep -Eq -- "$3" "$T/o/$2" && pass "$1" || { fail "$1"; grep -E '^(ANS|FAILED|PROTOCOL)' "$T/o/$2" | head -20 | sed 's/^/         /'; }; }
mkdir "$T/o"

# the mapping (view a is view 0, b view 1); the zones z<i>.test have id i, bigv.test (no row) is the zone that holds the worker
MAP="INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'b'), (3, 'A'), (4, 'a'), (4, 'B'), (5, 'nosuch'), (6, 'nosuch'), (6, 'a'),
       (7, 'A'), (7, 'a'), (8, 'a'), (9, 'b'), (11, NULL), (12, 'a'), (12, 'a'), (13, NULL), (13, 'b')"
# after the pass: 8 moves from a to b, 9 from b to a (one statement); 10 gets a name longer than any view (LONGNAME: 300 times 'a'; after the pass, which
# refuses such a name, db_mgroup_view())
MOVE="UPDATE karidns_domain_views SET view_name = CASE domain_id WHEN 8 THEN 'b' ELSE 'a' END WHERE domain_id IN (8, 9);
      INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (10, LONGNAME)"
ANS_IDS="1 3 4 6 7 9 11 12 14"
FAIL_IDS="2 5 8 10 13"
REQS=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do REQS="$REQS req:$i:z$i.test.:1:0"; done

# check NAME: the answers of a run of the batch
check() {
    has "$1: the harness ran to the end" "$2" '^DONE answers=15 loader=0$'
    has "$1: the pass offered zone 8 to view a (it is moved afterwards)" "$2.log" '^M 0 8 z8\.test\. '
    grep -Eq '^M 0 9 ' "$T/o/$2.log" && fail "$1: the pass offered zone 9 to view a" || pass "$1: the pass did not offer zone 9 to view a (it is moved afterwards)"
    has "$1: the zone that holds the worker is answered" "$2" '^ANS id=100 zone=bigv\.test\. '
    for i in $ANS_IDS; do has "$1: zone $i is served to view a" "$2" "^ANS id=$i zone=z$i\\.test\\. kind=primary "; done
    for i in $FAIL_IDS; do has "$1: zone $i is not view a's" "$2" "^FAILED id=$i zone=z$i\\.test\\. reason=.*not mapped to this view"; done
}

echo "== SQLite3"
DB="$T/z.db"
sh tests/db/gen_sqlite3_zones.sh "$DB" 20 7 > /dev/null || { fail "cannot build the database"; exit 1; }
sqlite3 "$DB" "INSERT INTO domains (name, type) VALUES ('bigv.test', 'NATIVE');
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000)
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || n.i || '.bigv.test', 'A', '192.0.2.1', 300, 0, 0 FROM n, domains d WHERE d.name = 'bigv.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = 'bigv.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.example.test.', 300, 0, 0 FROM domains WHERE name = 'bigv.test';
CREATE TABLE dv_edited (domain_id INTEGER, view_name TEXT);
DROP TABLE karidns_domain_views;
ALTER TABLE dv_edited RENAME TO karidns_domain_views;" > /dev/null || { fail "cannot fill the database"; exit 1; }
sqlite3 "$DB" "$MAP" > /dev/null || { fail "cannot write the mapping"; exit 1; }
printf '%s;\n' "$MOVE" | sed "s/LONGNAME/printf('%.300c', 'a')/" > "$T/move.sql"
KARIDNS_FETCH_AGING_MS=3600000; export KARIDNS_FETCH_AGING_MS
# shellcheck disable=SC2086
"$FB" --small-fetch-buffer --store --views=2 --log="$T/o/sq.log" "$LOADER" "$DB" sleep:300 "sh:sqlite3 '$DB' < '$T/move.sql'" req:100:bigv.test.:1:0 begin:100 $REQS queued wait:15 \
    > "$T/o/sq" 2> "$T/o/sq.err"
[ "$(sqlite3 "$DB" "SELECT length(view_name) FROM karidns_domain_views WHERE domain_id = 10")" = 300 ] || fail "the long name is not 300 characters"
check "SQLite3" sq

echo "== PostgreSQL"
if ! "$LOADER" --drivers | grep -qx postgresql; then
    echo "  SKIP: $LOADER has no PostgreSQL driver"
elif pg_setup viewsbatch; then
    [ -n "$PG_AS" ] && { chown "$PG_AS" "$T/o"; cp "$FB" "$T/fetch_backend" && chmod 755 "$T/fetch_backend" && FB="$T/fetch_backend"; }
    pg_conninfo_file "$T/ci"
    LD=${PGLOADER:-$LOADER}
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "cannot create the schema"; exit 1; }
    pq "INSERT INTO domains (name, type) SELECT 'z' || i || '.test', 'NATIVE' FROM generate_series(1, 20) i;
        INSERT INTO domains (name, type) VALUES ('bigv.test', 'NATIVE');
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
          SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, false FROM domains;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.example.test.', 300, 0, false FROM domains;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
          SELECT d.id, 'h' || i || '.bigv.test', 'A', '192.0.2.1', 300, 0, false FROM generate_series(1, 30000) i, domains d WHERE d.name = 'bigv.test';
        ALTER TABLE karidns_domain_views DROP CONSTRAINT karidns_domain_views_pkey, ALTER COLUMN view_name TYPE text, ALTER COLUMN view_name DROP NOT NULL" > /dev/null ||
        { fail "cannot fill the database"; exit 1; }
    pq "$MAP" > /dev/null || { fail "cannot write the mapping"; exit 1; }
    printf '%s;\n' "$MOVE" | sed "s/LONGNAME/repeat('a', 300)/" > "$T/move.sql"
    chmod 644 "$T/move.sql"
    [ "$(pq "SELECT id FROM domains WHERE name = 'z8.test'")" = 8 ] || fail "the zone ids are not the ones the test expects"
    # the scans of karidns_domain_views so far, once the statistics of the backends that ended are in (a backend reports them when it ends, after the loader's exit)
    scans() {
        _p=-1; _same=0; _k=0
        while [ $_k -lt 40 ]; do
            _v=$(pq "SELECT coalesce(seq_scan, 0) + coalesce(idx_scan, 0) FROM pg_stat_user_tables WHERE relname = 'karidns_domain_views'")
            if [ "$_v" = "$_p" ]; then _same=$((_same + 1)); [ $_same -ge 3 ] && break; else _same=0; fi
            _p=$_v; _k=$((_k + 1)); sleep 0.25
        done
        echo "$_v"
    }
    pgrun() {   # pgrun NAME ITEM...
        _n=$1; shift
        as_pg "$FB" --small-fetch-buffer --store --views=2 --postgresql="$T/ci|public" --log="$T/o/$_n.log" "$LD" - "$@" > "$T/o/$_n" 2> "$T/o/$_n.err"
    }
    S0=$(scans)
    pgrun pgbase sleep:300
    S1=$(scans)
    # shellcheck disable=SC2086
    pgrun pg sleep:300 "sh:psql -X -q -At -v ON_ERROR_STOP=1 '$PGC' -f '$T/move.sql'" req:100:bigv.test.:1:0 begin:100 $REQS queued wait:15
    S2=$(scans)
    check "PostgreSQL" pg
    BASE=$((S1 - S0)); RUN=$((S2 - S1))
    echo "  (scans of karidns_domain_views: $BASE for a run without requests, $RUN with the batch of 14 zones)"
    # the batch: one scan, the zone that holds the worker (a single request) one, the move one; zone by zone it would be 14 more
    [ $BASE -ge 1 ] && [ $RUN -ge $BASE ] && [ $((RUN - BASE)) -le 5 ] && pass "PostgreSQL: the batch read karidns_domain_views once, not once per zone" ||
        fail "PostgreSQL: $((RUN - BASE)) scans of karidns_domain_views more than the run without requests (once per zone is 14 or more)"
fi
unset KARIDNS_FETCH_AGING_MS

echo
echo "PASS=$PASS FAILS=$FAILS"
[ "$FAILS" -eq 0 ]

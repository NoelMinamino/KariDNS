#!/bin/sh
# run_db_batch_reads_test.sh - the reads of karidns-dbloader that went zone by zone after #324 (0.7): the lookups of a batch (the view mapping of every candidate
# zone in one scan_domain_views_in, the stamps of the answers in one manifest_in), the names a batch of bodies misses (one find_zones_nocase_in instead of one
# find_zone each: on PostgreSQL a scan of domains each) and the apex of a summary (scan_apex_in for the zones asked for, not the whole table).
#
# tests/db/fetch_backend.c stands in for the Backend (--store, two views a and b that share the source) and holds the one fetch worker on a big zone, so that the
# requests queue and are read as one batch.  Checked, on SQLite3 and (when reachable) PostgreSQL:
#   - lookups: the zone of each name (no mapping row; a closer zone of the other view does not hide the zone above it; the view's name in another case; a name
#     no zone covers; a zone with a stamp and one without), the answers those of one lookup at a time (tests/test_db_sqlite3.c compares them directly)
#   - bodies: a zone stored with capitals asked for in lower case is served (PostgreSQL: the second statement), names that are not in the database fail
#   - summaries: the apex (NS names, the glue inside the zone, the address of an NS target in another zone) of the zones asked for
#   - PostgreSQL, from pg_stat_user_tables (the scans during a run, less those of a run without requests): the lookups read karidns_domain_views and
#     karidns_zone_state a few times, not once per zone; the missed names scan domains once, not once each; the summaries do not scan records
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

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_batchreads.XXXXXX") || exit 1
chmod 755 "$T"
PGDB=""
. "$ROOT/tests/db/pg_lib.sh"
cleanup() { pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
has() { grep -Eq -- "$3" "$T/o/$2" && pass "$1" || { fail "$1"; grep -E '^(ANS|APEX|LK|FAILED|PROTOCOL|DONE)' "$T/o/$2" | head -30 | sed 's/^/         /'; }; }
mkdir "$T/o"

# The data, the same SQL for both drivers (F is false / 0): z<i>.test (id i, 1..20) with SOA, an NS inside the zone and its address; z7.test has a second NS in
# out.test (id 23), whose address is in that zone; Cap22.test (id 22) is stored with capitals; bigv.test (id 21, 30,000 records) holds the worker.
data_sql() {
    cat <<EOF
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20) INSERT INTO domains (id, name, type) SELECT i, 'z' || i || '.test', 'NATIVE' FROM n;
INSERT INTO domains (id, name, type) VALUES (21, 'bigv.test', 'NATIVE'), (22, 'Cap22.test', 'NATIVE'), (23, 'out.test', 'NATIVE'), (24, 'sub.z1.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || '. host.' || name || '. 1 3600 600 86400 300', 300, 0, $1 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name || '.', 300, 0, $1 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.1', 300, 0, $1 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (7, 'z7.test', 'NS', 'ns2.out.test.', 300, 0, $1), (23, 'ns2.out.test', 'AAAA', '2001:db8::23', 300, 0, $1);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000)
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT 21, 'h' || i || '.bigv.test', 'A', '192.0.2.1', 300, 0, $1 FROM n;
INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'b'), (3, 'A'), (5, 'b'), (24, 'b');
UPDATE karidns_zone_state SET generation = 77, changed_at = 1700000077 WHERE domain_id = 4;
DELETE FROM karidns_zone_state WHERE domain_id = 6;
EOF
}

# lookups (mode 2, view a): the name, the zone that answers (0: none)
LOOKUPS="www.z1.test.:1 www.z2.test.:0 www.z3.test.:3 z4.test.:4 www.nothing.invalid.:0 a.b.z6.test.:6 x.sub.z1.test.:1 www.z8.test.:8 www.z9.test.:9 www.z10.test.:10"
# bodies (mode 0): the requests of a batch with names that are not in the database
BODIES="req:11:cap22.test.:1:0 req:12:gone1.test.:1:0 req:13:gone2.test.:1:0 req:14:gone3.test.:1:0 req:15:gone4.test.:1:0 req:16:z11.test.:1:0 req:17:z12.test.:1:0"
LKREQS=""; n=0
for l in $LOOKUPS; do n=$((n + 1)); LKREQS="$LKREQS req:$n:${l%%:*}:1:2"; done
NLK=$n
SUMREQS="req:31:z7.test.:1:1 req:32:z13.test.:1:1"

check_lk() {    # check_lk NAME FILE
    has "$1: the harness ran to the end" "$2" "^DONE answers=$((NLK + 1)) loader=0\$"
    n=0
    for l in $LOOKUPS; do
        n=$((n + 1)); want=${l##*:}; name=${l%%:*}
        if [ "$want" = 0 ]; then has "$1: $name has no zone in view a" "$2" "^LK id=$n found=0 "
        else has "$1: $name is in zone $want" "$2" "^LK id=$n found=1 source=$want "; fi
    done
    has "$1: a zone with a stamp has it" "$2" '^LK id=4 found=1 source=4 name=z4\.test\. stamped=1 gen=77$'
    has "$1: a zone without a stamp is not stamped" "$2" '^LK id=6 found=1 source=6 name=z6\.test\. stamped=0 '
}
check_bodies() {    # check_bodies NAME FILE
    has "$1: the harness ran to the end" "$2" '^DONE answers=8 loader=0$'
    has "$1: the zone stored with capitals is served" "$2" '^ANS id=11 zone=[Cc]ap22\.test\. kind=primary '
    for i in 12 13 14 15; do has "$1: request $i (no such zone) fails" "$2" "^FAILED id=$i zone=gone$((i - 11))\\.test\\. reason=the zone is not in the database"; done
    has "$1: the other zones of the batch are served" "$2" '^ANS id=17 zone=z12\.test\. kind=primary '
}
check_sum() {    # check_sum NAME FILE ANSWERS
    has "$1: the harness ran to the end" "$2" "^DONE answers=$3 loader=0\$"
    has "$1: the summary of z7.test is sent" "$2" '^ANS id=31 zone=z7\.test\. kind=primary summary=1 '
    has "$1: with its apex: 2 NS, the glue of the one inside" "$2" '^APEX id=31 ns=2 glue=10 '
    # tag 22: the AAAA of ns2.out.test (index, type, 16 octets); before the fix the summary of a fetch carried none (naddr=0)
    has "$1: the NOTIFY address of the NS target outside the zone (tag 22)" "$2" '^APEX id=31 ns=2 glue=10 naddr=18$'
    has "$1: the apex of z13.test, no NS target outside the zone" "$2" '^APEX id=32 ns=1 glue=10 naddr=0$'
}

KARIDNS_FETCH_AGING_MS=3600000; export KARIDNS_FETCH_AGING_MS
HOLD="sleep:300 req:100:bigv.test.:1:0 begin:100"

echo "== SQLite3"
DB="$T/z.db"
sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_ext.sqlite3.sql > /dev/null || { fail "cannot create the schema"; exit 1; }
data_sql 0 | sqlite3 "$DB" > /dev/null || { fail "cannot fill the database"; exit 1; }
# shellcheck disable=SC2086
"$FB" --small-fetch-buffer --store --views=2 "$LOADER" "$DB" $HOLD $LKREQS queued wait:$((NLK + 1)) > "$T/o/sqlk" 2> "$T/o/sqlk.err"
check_lk "SQLite3 lookups" sqlk
# shellcheck disable=SC2086
"$FB" --small-fetch-buffer --store --views=2 "$LOADER" "$DB" $HOLD $BODIES queued wait:8 > "$T/o/sqb" 2> "$T/o/sqb.err"
check_bodies "SQLite3 bodies" sqb
# shellcheck disable=SC2086
"$FB" --store --views=2 "$LOADER" "$DB" sleep:300 $SUMREQS wait:2 > "$T/o/sqs" 2> "$T/o/sqs.err"
check_sum "SQLite3 summaries" sqs 2

echo "== PostgreSQL"
if ! "$LOADER" --drivers | grep -qx postgresql; then
    echo "  SKIP: $LOADER has no PostgreSQL driver"
elif pg_setup batchreads; then
    [ -n "$PG_AS" ] && { chown "$PG_AS" "$T/o"; cp "$FB" "$T/fetch_backend" && chmod 755 "$T/fetch_backend" && FB="$T/fetch_backend"; }
    pg_conninfo_file "$T/ci"
    LD=${PGLOADER:-$LOADER}
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "cannot create the schema"; exit 1; }
    pq "ALTER TABLE domains DROP CONSTRAINT c_lowercase_name; ALTER TABLE records DROP CONSTRAINT c_lowercase_name" > /dev/null || { fail "cannot drop the lower case check"; exit 1; }
    data_sql false > "$T/data.sql"; chmod 644 "$T/data.sql"
    pf "$T/data.sql" > /dev/null || { fail "cannot fill the database"; exit 1; }
    pq "ANALYZE" > /dev/null
    # the scans of a table so far (seq + idx, or seq only), once the statistics of the backends that ended are in
    scans() {   # scans TABLE [seq]
        _c="coalesce(seq_scan, 0) + coalesce(idx_scan, 0)"; [ "${2:-}" = seq ] && _c="coalesce(seq_scan, 0)"
        _p=-1; _same=0; _k=0
        while [ $_k -lt 40 ]; do
            _v=$(pq "SELECT $_c FROM pg_stat_user_tables WHERE relname = '$1'")
            if [ "$_v" = "$_p" ]; then _same=$((_same + 1)); [ $_same -ge 3 ] && break; else _same=0; fi
            _p=$_v; _k=$((_k + 1)); sleep 0.25
        done
        echo "$_v"
    }
    pgrun() {   # pgrun NAME ITEM...
        _n=$1; shift
        as_pg "$FB" --small-fetch-buffer --store --views=2 --postgresql="$T/ci|public" "$LD" - "$@" > "$T/o/$_n" 2> "$T/o/$_n.err"
    }
    snap() { echo "$(scans karidns_domain_views) $(scans karidns_zone_state) $(scans domains seq) $(scans records seq)"; }
    # delta NAME BEFORE AFTER BASE: the scans of each table in a run, less those of the run without requests
    S0=$(snap); pgrun pgbase $HOLD queued wait:1; S1=$(snap)
    # shellcheck disable=SC2086
    pgrun pglk $HOLD $LKREQS queued wait:$((NLK + 1)); S2=$(snap)
    check_lk "PostgreSQL lookups" pglk
    # shellcheck disable=SC2086
    pgrun pgb $HOLD $BODIES queued wait:8; S3=$(snap)
    check_bodies "PostgreSQL bodies" pgb
    # shellcheck disable=SC2086
    pgrun pgs $HOLD $SUMREQS queued wait:3; S4=$(snap)
    check_sum "PostgreSQL summaries" pgs 3
    set -- $S0; b0dv=$1 b0zs=$2 b0d=$3 b0r=$4
    set -- $S1; b1dv=$1 b1zs=$2 b1d=$3 b1r=$4
    set -- $S2; l_dv=$(($1 - b1dv)) l_zs=$(($2 - b1zs)); s2d=$3 s2r=$4
    set -- $S3; m_d=$(($3 - s2d)); s3r=$4
    set -- $S4; s_r=$(($4 - s3r))
    base_dv=$((b1dv - b0dv)); base_zs=$((b1zs - b0zs)); base_d=$((b1d - b0d)); base_r=$((b1r - b0r))
    echo "  (scans, a run without requests / with them: karidns_domain_views $base_dv / $l_dv and karidns_zone_state $base_zs / $l_zs for $NLK lookups;" \
         "seq scans of domains $base_d / $m_d for 4 missed names; seq scans of records $base_r / $s_r for 2 summaries)"
    # measured with the loader before this change: 22, 22, 11 and 6 more scans than the run without requests; with it 2, 3, 2 and 0
    [ $((l_dv - base_dv)) -le 6 ] && pass "PostgreSQL: the lookups read karidns_domain_views once, not once per candidate zone" ||
        fail "PostgreSQL: $((l_dv - base_dv)) scans of karidns_domain_views more than the run without requests (zone by zone: 22 here)"
    [ $((l_zs - base_zs)) -le 6 ] && pass "PostgreSQL: the lookups read karidns_zone_state once, not once per answer" ||
        fail "PostgreSQL: $((l_zs - base_zs)) scans of karidns_zone_state more than the run without requests (zone by zone: 22 here)"
    [ $((m_d - base_d)) -le 4 ] && pass "PostgreSQL: the missed names scan domains once, not once each" ||
        fail "PostgreSQL: $((m_d - base_d)) sequential scans of domains more than the run without requests (one find_zone() per missed name: 11 here)"
    [ $((s_r - base_r)) -le 0 ] && pass "PostgreSQL: the summaries do not scan records" ||
        fail "PostgreSQL: $((s_r - base_r)) sequential scans of records more than the run without requests (the apex of the whole table: 6 here)"
fi
unset KARIDNS_FETCH_AGING_MS

echo
echo "PASS=$PASS FAILS=$FAILS"
[ "$FAILS" -eq 0 ]

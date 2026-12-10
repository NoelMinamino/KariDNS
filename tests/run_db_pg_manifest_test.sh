#!/bin/sh
# run_db_pg_manifest_test.sh - the loader's store protocol (0.7 WP7a) on PostgreSQL; tests/run_db_manifest_test.sh does the same with SQLite3.
#
# tests/db/fetch_backend.c (--store: the Backend's state machine checks every message, every entry is logged) starts the real karidns-dbloader on a PostgreSQL
# database (schema version 3: karidns_zone_state and karidns_changes with the xid column).  Checked:
#   - first fill: a pass whose pages cover every offered zone once, in ascending id order, with the cursor (the xmin of the snapshot) taken before it
#   - a restart with that cursor: no pass; the zones changed meanwhile (a serial change, a new zone, a rename, a delete by id, a zone that became a PRODUCER)
#     are CHANGES entries; a cursor from another database, or above the server's xmin, is a pass again
#   - views that share the source (karidns_domain_views); a zone asked for by name and id; a plain schema (no karidns_zone_state)
#   - memory: the resident size of the loader after a first fill and after a drain of every zone is the same at 100,000 zones as at 10,000
#   - (review of #424) a batch the store could not record while a long transaction holds the cursor: the next drain sends its changes again; an optional
#     hot standby (pg_basebackup -R of the test server, SKIP when it is missing or refused): a transaction open on the primary during a drain is read by the next
# The cursor of PostgreSQL is not the highest seq: a restart may read the transaction that made the last change again (duplicates, never losses); the checks
# allow it.  No root needed when the user can connect to PostgreSQL itself; as root the harness and the loader run as the unprivileged PostgreSQL user.
# SKIP when PostgreSQL is not reachable (tests/db/pg_lib.sh: KARIDNS_TEST_PG, KARIDNS_TEST_PG_USER), the loader has no PostgreSQL driver or a binary is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

LOADER=${LOADER:-./karidns-dbloader}
[ -x "$LOADER" ] || { echo "SKIP: $LOADER is not built"; exit 0; }
"$LOADER" --drivers | grep -qx postgresql || { echo "SKIP: $LOADER has no PostgreSQL driver (make karidns-dbloader DB_DRIVERS=\"sqlite3 postgresql\")"; exit 0; }
FB=${FETCH_BACKEND:-./fetch_backend}
[ -x "$FB" ] || { echo "SKIP: $FB is not built (make fetch_backend)"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_pgmanifest.XXXXXX") || exit 1
chmod 755 "$T"
. "$ROOT/tests/db/pg_lib.sh"
cleanup() { pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pg_setup pgmanifest || exit 0
mkdir "$T/o"
[ -n "$PG_AS" ] && chown "$PG_AS" "$T/o"
chmod 700 "$T/o"
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
NZ=300

pg_conninfo_file "$T/ci"
[ -n "$PG_AS" ] && { cp "$FB" "$T/fetch_backend" && chmod 755 "$T/fetch_backend" && FB="$T/fetch_backend"; }
LD=${PGLOADER:-$LOADER}
SRC="$T/ci|public"

mkzones() {   # mkzones FIRST LAST: z<i>.test with SOA, NS and an address
    pq "INSERT INTO domains (name, type) SELECT 'z' || i || '.test', 'NATIVE' FROM generate_series($1, $2) i;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
          SELECT d.id, d.name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, false FROM domains d WHERE d.name ~ '^z[0-9]+\.test\$' AND d.id >= $1;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
          SELECT d.id, d.name, 'NS', 'ns1.example.test.', 300, 0, false FROM domains d WHERE d.name ~ '^z[0-9]+\.test\$' AND d.id >= $1;
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
          SELECT d.id, 'www.' || d.name, 'A', '192.0.2.' || (d.id % 250 + 1), 300, 0, false FROM domains d WHERE d.name ~ '^z[0-9]+\.test\$' AND d.id >= $1" > /dev/null
}
fresh() {   # fresh: an empty schema of version 3 (the data is loaded before the extension when it is big: see below)
    pq "DROP SCHEMA public CASCADE; CREATE SCHEMA public" > /dev/null
    pf tests/db/pdns_schema.pgsql.sql > /dev/null
}

# run NAME OPTION... -- ITEM...: output in $T/o/NAME.out, entries in $T/o/NAME.log, status in $RC
run() {
    n=$1; shift
    opts=""
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do opts="$opts $1"; shift; done
    [ $# -gt 0 ] && shift
    # shellcheck disable=SC2086
    as_pg "$FB" --store --postgresql="$SRC" --log="$T/o/$n.log" $opts "$LD" - "$@" > "$T/o/$n.out" 2> "$T/o/$n.err"
    RC=$?
}
has() { grep -Eq -- "$3" "$T/o/$2" && pass "$1" || { fail "$1"; head -12 "$T/o/$2" | sed 's/^/         /'; }; }
hasnt() { grep -Eq -- "$3" "$T/o/$2" && { fail "$1"; grep -E -- "$3" "$T/o/$2" | head -5 | sed 's/^/         /'; } || pass "$1"; }
cnt() { grep -Ec -- "$2" "$T/o/$1" 2>/dev/null; }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1 (got '$2', want '$3')"; }
field() { grep -E -- "$2" "$T/o/$1" | head -1 | sed -n "s/.* $3=\([^ ]*\).*/\1/p"; }

echo "== the database: $NZ zones, schema version 3"
fresh
pf db/karidns_ext.pgsql.sql > /dev/null || { fail "cannot apply db/karidns_ext.pgsql.sql"; exit 1; }
mkzones 1 $NZ || { fail "cannot fill the database"; exit 1; }
pq "INSERT INTO domains (name, type, master) VALUES ('slave.test', 'SLAVE', '192.0.2.1');
    INSERT INTO domains (name, type) VALUES ('producer.test', 'PRODUCER')" > /dev/null
NLIST=$(pq "SELECT count(*) FROM domains WHERE type IN ('NATIVE','MASTER','SLAVE','CONSUMER')")

echo "== first fill: a pass over every zone"
run first -- sleep:500
[ $RC -eq 0 ] && pass "the harness ran to the end (every message went through the Backend's state machine)" || { fail "the harness failed (status $RC)"; head -20 "$T/o/first.out" "$T/o/first.err"; }
has "the pass starts with a count, a valid cursor, an identity" first.out "^MB view=0 count=$((NZ + 2)) cursor=[0-9]+ valid=1 ident=postgresql:public:[0-9a-f]{16} flags=0$"
has "the pass ends complete, every entry counted, the ids ascending (ok=1), the PRODUCER zone not offered" first.out "^ME view=0 n=$NLIST seen=$NLIST skipped=1 cursor=[0-9]+ valid=1 complete=1 ident=postgresql:public:[0-9a-f]{16} ok=1$"
is "every offered zone is in the log once" "$(awk '$1 == "M" && $2 == 0 { print $3 }' "$T/o/first.log" | sort -n | uniq | wc -l | tr -d ' ')" "$NLIST"
is "... and no zone twice" "$(awk '$1 == "M" && $2 == 0 { print $3 }' "$T/o/first.log" | sort -n | uniq -d | wc -l | tr -d ' ')" 0
has "a zone has its state row (stamped)" first.log '^M 0 3 z3\.test\. 0 1 '
has "the SLAVE zone is a secondary" first.log '^M 0 301 slave\.test\. 1 '
hasnt "the PRODUCER zone is not offered" first.log 'producer'
grep '^STATE ' "$T/o/first.out" > "$T/st1"
has "the cursor the Backend keeps" first.out '^STATE view=0 cursor=[0-9]+ valid=1 ident=postgresql:public:[0-9a-f]{16}$'

echo "== a restart with the cursor"
run restart --cursor=state:"$T/st1" -- sleep:500
hasnt "no pass" restart.out '^MB '
CH0=$(cnt restart.out '^CH ')
echo "  (the transaction of the last change may be read again: $CH0 CHANGES message(s))"
hasnt "no zone is changed that did not change (only the zones of the last transaction may come again)" restart.log '^C 0 up ([1-9]|[1-9][0-9]|[12][0-9][0-9]) '

echo "== the zones that changed since the cursor"
pq "UPDATE records SET content = 'ns1.example.test. host.example.test. 2 3600 600 86400 300' WHERE domain_id = 5 AND type = 'SOA';
    INSERT INTO domains (name, type) VALUES ('new1.test', 'NATIVE');
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.example.test. host.example.test. 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'new1.test';
    DELETE FROM records WHERE domain_id = 7;
    DELETE FROM domains WHERE id = 7;
    UPDATE domains SET name = 'renamed9.test' WHERE id = 9;
    UPDATE domains SET type = 'PRODUCER' WHERE id = 11" > /dev/null
NEWID=$(pq "SELECT id FROM domains WHERE name = 'new1.test'")
run chg --cursor=state:"$T/st1" -- sleep:500
[ $RC -eq 0 ] && pass "the harness ran to the end" || { fail "the harness failed (status $RC)"; head "$T/o/chg.out"; }
hasnt "no pass" chg.out '^MB '
has "the serial change of z5 is an upsert, stamped" chg.log '^C 0 up 5 z5\.test\. 0 1 0 [1-9][0-9]* [1-9][0-9]* -1$'
has "the new zone is an upsert" chg.log "^C 0 up $NEWID new1\.test\. 0 1 "
has "the rename is an upsert with the new name" chg.log '^C 0 up 9 renamed9\.test\. 0 1 '
has "the deleted zone is a delete by id with no name" chg.log '^C 0 del 7 - '
has "a zone that became a PRODUCER is a delete with its name" chg.log '^C 0 del 11 z11\.test\. '
hasnt "a zone that did not change is not mentioned" chg.log '^C 0 up 6 '
has "the drain ends with last = 1" chg.out '^CH view=0 cursor=[0-9]+ last=1 '
grep '^STATE ' "$T/o/chg.out" > "$T/st2"
is "the cursor moved" "$([ "$(sed -n 's/.* cursor=\([0-9]*\) .*/\1/p' "$T/st2" | head -1)" -gt "$(sed -n 's/.* cursor=\([0-9]*\) .*/\1/p' "$T/st1" | head -1)" ] && echo yes || echo no)" yes

echo "== a cursor above the server's, another database: a pass again"
IDENT1=$(sed -n 's/.* ident=\([^ ]*\).*/\1/p' "$T/st1" | head -1)      # (the identity of this database and server: only the cursor is wrong)
run above --cursor=0:99999999999:$IDENT1 -- sleep:500
has "a cursor above the xmin of the server is a gap: a pass" above.out '^MB view=0 '
run ident --cursor=0:1:postgresql:other -- sleep:500
has "another database identity makes a pass" ident.out '^MB view=0 '
run force --cursor=state:"$T/st2" -- reloadforce batches:2 sleep:500
is "reload -force lists every zone again (a second pass)" "$(cnt force.out '^MB ')" 1

echo "== the fetch stream: a zone by name and id"
run byid -- "req:1:z5.test.:0:0:5" "req:2:z5.test.:0:0:6" wait:2
has "the right id is answered" byid.out '^ANS id=1 zone=z5\.test\. kind=primary summary=0 '
has "another id is refused: renamed or created again" byid.out '^FAILED id=2 zone=z5\.test\. reason=.*domain id 5 now, not 6'

echo "== views that share the source (karidns_domain_views)"
pq "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (1, 'a'), (2, 'b'), (4, 'a'), (4, 'b'), (5, 'other')" > /dev/null
run views --views=2 -- sleep:500
has "a zone mapped to a is offered to a" views.log '^M 0 1 z1\.test\. '
hasnt "... and not to b" views.log '^M 1 1 z1\.test\. '
has "a zone mapped to b is offered to b" views.log '^M 1 2 z2\.test\. '
hasnt "... and not to a" views.log '^M 0 2 z2\.test\. '
has "a zone mapped to both is in both" views.log '^M 1 4 z4\.test\. '
hasnt "a zone mapped only to a view this source does not serve is in neither" views.log '^M [01] 5 '
grep '^STATE ' "$T/o/views.out" > "$T/stv"
pq "UPDATE karidns_domain_views SET view_name = 'b' WHERE domain_id = 1 AND view_name = 'a'" > /dev/null
run views2 --views=2 --cursor=state:"$T/stv" -- sleep:500
hasnt "a changed mapping needs no pass" views2.out '^MB '
has "the view that lost the zone gets a delete, with the name" views2.log '^C 0 del 1 z1\.test\. '
has "the view that got it gets an upsert" views2.log '^C 1 up 1 z1\.test\. '

echo "== auto reload: the notification wakes the loader, a drain follows (poll-interval 20 s)"
T0=$(date +%s)
run auto --auto=20 --cursor=state:"$T/st2" -- sleep:300 "sh:psql -X -q -At '$PGC' -c \"UPDATE records SET ttl = 311 WHERE domain_id = 21 AND type = 'SOA'\"" batches:2 sleep:300
T1=$(date +%s)
has "an auto batch follows the change" auto.out '^BB kind=4 '
has "the zone that changed is an upsert" auto.log '^C 0 up 21 z21\.test\. '
[ $((T1 - T0)) -lt 15 ] && pass "... at once (the notification, not the poll interval of 20 s: $((T1 - T0)) s)" || fail "the change took $((T1 - T0)) s"

echo "== a batch the store could not record while a long transaction holds the cursor: the next drain sends its changes again"
# The transaction on z40 stays open for the whole run, so every drain ends at the same cursor (its xid) and the loader keeps the position of the drain
# before (what it delivered, F-50).  The third batch (a drain that carries z31) is answered with tag 7: the position must be dropped with it, or the next
# drain from the same cursor skips z31 as delivered (external review of #424).
( psql -X -q "$PGC" -c "BEGIN; UPDATE records SET ttl = 401 WHERE domain_id = 40 AND type = 'SOA'; SELECT pg_sleep(8); COMMIT" > /dev/null 2>&1 ) &
LONG=$!
sleep 1
run lng --fail-batch=3 --cursor=state:"$T/st2" -- sleep:300 "sh:psql -X -q -At '$PGC' -c \"UPDATE records SET ttl = 402 WHERE domain_id = 30 AND type = 'SOA'\"" reload batches:2 sleep:300 \
    "sh:psql -X -q -At '$PGC' -c \"UPDATE records SET ttl = 403 WHERE domain_id = 31 AND type = 'SOA'\"" reload batches:3 sleep:300 reload batches:4 sleep:300
wait $LONG
[ $RC -eq 0 ] && pass "the harness ran to the end" || { fail "the harness failed (status $RC)"; head "$T/o/lng.out"; }
is "the third batch is answered with tag 7 (ENOSPC)" "$(grep -E '^BR ' "$T/o/lng.out" | sed -n 3p | sed 's/.* //')" "store_error=28"
is "z31 is sent twice: in the failed batch and again in the next one" "$(cnt lng.log '^C 0 up 31 z31\.test\. ')" 2
hasnt "the open transaction's zone is not sent while it is open" lng.log '^C 0 up 40 '

echo "== a hot standby (optional): a transaction still open on the primary is not taken as committed"
# In recovery pg_current_snapshot() shows no running xids (PostgreSQL keeps them in subxip there), so a drain on a standby must not keep its snapshot: the
# transaction on z50 (a lower seq) is open when the first drain reads z60, and commits before the second (external review of #424).
SB=""; SBPORT=""
sb_stop() { [ -n "$SB" ] && [ -f "$SB/postmaster.pid" ] && as_pg pg_ctl -D "$SB" -m immediate -w stop > /dev/null 2>&1; }
cleanup() { sb_stop; pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
case $PGMAINT in *=*) CS=$PGMAINT ;; *) CS="dbname=$PGMAINT" ;; esac
if ! command -v pg_basebackup > /dev/null 2>&1 || ! command -v pg_ctl > /dev/null 2>&1; then
    echo "  [SKIP] pg_basebackup or pg_ctl is not installed"
else
    SB=$T/sb
    mkdir "$SB" && { [ -z "$PG_AS" ] || chown "$PG_AS" "$SB"; } && chmod 700 "$SB"
    if ! as_pg pg_basebackup -D "$SB" -R -X stream -c fast -d "$CS" > "$T/sb.err" 2>&1; then
        echo "  [SKIP] pg_basebackup was refused (no replication for this user?): $(head -c 200 "$T/sb.err")"
        SB=""
    else
        for p in 0 1 2 3 4 5 6 7; do
            SBPORT=$((20000 + ($$ + p * 977) % 20000))
            as_pg pg_ctl -D "$SB" -o "-p $SBPORT -k $SB -c listen_addresses=''" -l "$SB/server.log" -w -t 60 start > /dev/null 2>&1 && break
            SBPORT=""
        done
    fi
    if [ -n "$SB" ] && [ -z "$SBPORT" ]; then echo "  [SKIP] the standby did not start: $(tail -3 "$SB/server.log" 2>/dev/null)"; SB=""; fi
fi
if [ -n "$SB" ]; then
    SBC="host=$SB port=$SBPORT dbname=$PGDB"
    case $PGC in *user=*) SBC="$SBC user=$(echo "$PGC" | sed -n 's/.*user=\([^ ]*\).*/\1/p')" ;; esac
    is "the standby is in recovery" "$(psql -X -q -At "$SBC" -c "SELECT pg_is_in_recovery()")" t
    printf '%s\n' "$SBC" > "$T/cis"; [ -n "$PG_AS" ] && chown "$PG_AS" "$T/cis"; chmod 600 "$T/cis"
    # waits until the standby replayed what the primary has written (and, with an argument, until that file exists first); each up to 60 s (a slow runner)
    printf '%s\n' 'm=0; [ -n "${1:-}" ] && while [ ! -e "$1" ] && [ $m -lt 300 ]; do sleep 0.2; m=$((m + 1)); done' \
        "L=\$(psql -X -q -At '$PGC' -c 'SELECT pg_current_wal_lsn()')" \
        "n=0; until [ \"\$(psql -X -q -At '$SBC' -c \"SELECT pg_last_wal_replay_lsn() >= '\$L'\")\" = t ] || [ \$n -ge 600 ]; do sleep 0.1; n=\$((n + 1)); done" > "$T/sbwait.sh"
    as_pg sh "$T/sbwait.sh"
    SRC0=$SRC; SRC="$T/cis|public"
    run sb0 -- sleep:500
    grep '^STATE ' "$T/o/sb0.out" > "$T/sbst"
    has "a first fill from the standby" sb0.out '^STATE view=0 cursor=[0-9]+ valid=1 '
    ( psql -X -q "$PGC" -c "BEGIN; UPDATE records SET ttl = 501 WHERE domain_id = 50 AND type = 'SOA'; SELECT pg_sleep(4); COMMIT" > /dev/null 2>&1; : > "$T/long2.done" ) &
    LONG=$!
    sleep 1
    pq "UPDATE records SET ttl = 601 WHERE domain_id = 60 AND type = 'SOA'" > /dev/null
    as_pg sh "$T/sbwait.sh"
    run sb1 --cursor=state:"$T/sbst" -- sleep:300 "sh:sh $T/sbwait.sh $T/long2.done" reload batches:2 sleep:300
    wait $LONG
    SRC=$SRC0
    [ $RC -eq 0 ] && pass "the harness ran to the end (standby)" || { fail "the harness failed on the standby (status $RC)"; head "$T/o/sb1.out"; }
    has "the first drain on the standby has z60" sb1.log '^C 0 up 60 z60\.test\. '
    has "the second drain has z50, whose transaction was open on the primary during the first (its rows are below what the first read)" sb1.log '^C 0 up 50 z50\.test\. '
    # the driver on the standby keeps no position, for the store protocol (changes_page) and the legacy one of `store none` (changes_since)
    TDP=${TEST_DB_PGSQL:-./test_db_pgsql}
    if [ -x "$TDP" ]; then
        [ -n "$PG_AS" ] && { cp "$TDP" "$T/test_db_pgsql" && chmod 755 "$T/test_db_pgsql" && TDP=$T/test_db_pgsql; }
        as_pg env KARIDNS_TEST_PG_STANDBY="$T/cis" "$TDP" > "$T/o/tdp.out" 2>&1
        has "test_db_pgsql on the standby: neither changes_since nor changes_page keeps a snapshot taken in recovery" tdp.out '^[0-9]+ checks, 0 failed$'
    else
        echo "  [SKIP] $TDP is not built: the driver's own check on the standby"
    fi
    sb_stop
fi

echo "== crash recovery (optional, a private cluster): a commit whose WAL was lost gives its xid and seq out again; the position kept before is not used"
# Never the test server: the crash restarts every backend of its cluster.  The cluster is made here (initdb, pg_ctl) with wal_writer_delay = 10 s, so that a
# commit with synchronous_commit = off is still unflushed when a backend is killed; test_db_pgsql does the rest (KARIDNS_TEST_PG_CRASH, review of #424).
TDP=${TEST_DB_PGSQL:-./test_db_pgsql}
CR=""
cr_stop() { [ -n "$CR" ] && [ -f "$CR/postmaster.pid" ] && as_pg pg_ctl -D "$CR" -m immediate -w stop > /dev/null 2>&1; }
cleanup() { sb_stop; cr_stop; pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
if ! command -v initdb > /dev/null 2>&1 || ! command -v pg_ctl > /dev/null 2>&1; then
    echo "  [SKIP] initdb or pg_ctl is not installed"
elif [ ! -x "$TDP" ]; then
    echo "  [SKIP] $TDP is not built"
else
    CR=$T/cr
    mkdir "$CR" && { [ -z "$PG_AS" ] || chown "$PG_AS" "$CR"; } && chmod 700 "$CR"
    [ -n "$PG_AS" ] && { cp "$TDP" "$T/test_db_pgsql_cr" && chmod 755 "$T/test_db_pgsql_cr" && TDP=$T/test_db_pgsql_cr; }
    CRPORT=""
    if as_pg initdb -D "$CR" -A trust > "$T/cr.err" 2>&1; then
        printf "listen_addresses = ''\nunix_socket_directories = '%s'\nwal_writer_delay = 10000\nrestart_after_crash = on\n" "$CR" > "$T/cr.conf"
        as_pg sh -c "cat '$T/cr.conf' >> '$CR/postgresql.conf'"
        for p in 0 1 2 3 4 5 6 7; do
            CRPORT=$((20000 + ($$ + 4099 + p * 977) % 20000))
            as_pg pg_ctl -D "$CR" -o "-p $CRPORT" -l "$CR/server.log" -w -t 60 start > /dev/null 2>&1 && break
            CRPORT=""
        done
    fi
    if [ -z "$CRPORT" ]; then
        echo "  [SKIP] the private cluster did not start: $(tail -2 "$T/cr.err" "$CR/server.log" 2>/dev/null | tr '\n' ' ' | head -c 200)"
    else
        CRU=$(as_pg id -un)                                         # (the initdb user: PGUSER in the environment must not decide)
        CRC="host=$CR port=$CRPORT user=$CRU dbname=postgres"
        as_pg psql -X -q "$CRC" -c "CREATE DATABASE k" > /dev/null
        CRC="host=$CR port=$CRPORT user=$CRU dbname=k"
        as_pg psql -X -q -v ON_ERROR_STOP=1 "$CRC" -f tests/db/pdns_schema.pgsql.sql > /dev/null 2>&1
        as_pg psql -X -q -v ON_ERROR_STOP=1 "$CRC" -f db/karidns_ext.pgsql.sql > /dev/null 2>&1
        as_pg psql -X -q -v ON_ERROR_STOP=1 "$CRC" -c "INSERT INTO domains (id, name, type) VALUES (100, 'a.test', 'NATIVE'), (200, 'b.test', 'NATIVE'), (300, 'c.test', 'NATIVE');
            INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.' || name || ' h.' || name || ' 1 3600 600 86400 300', 300 FROM domains" > /dev/null
        printf '%s\n' "$CRC" > "$T/cic"; [ -n "$PG_AS" ] && chown "$PG_AS" "$T/cic"; chmod 600 "$T/cic"
        as_pg env KARIDNS_TEST_PG_CRASH="$T/cic" "$TDP" > "$T/o/tcr.out" 2>&1
        has "test_db_pgsql on a crash restart: the commit after it is listed, the identity of the server changed" tcr.out '^[0-9]+ checks, 0 failed$'
        grep -q "^[0-9]* checks, 0 failed$" "$T/o/tcr.out" || { grep -E "FAIL" "$T/o/tcr.out" | head -5 | sed 's/^/         /'; echo "         (server.log of the private cluster:)"; tail -8 "$CR/server.log" | sed 's/^/         /'; }
        # The loader across a crash restart without any open transaction (review of #424): X commits with synchronous_commit = off, a drain delivers it and
        # the cursor moves past its xid; the crash loses X, and the next commit takes its xid, below the cursor, where no gap check sees it.  The life of the
        # server (server_epoch()) is part of the identity the cursor belongs to: the next load is a pass.  Then the same after a restart of the server.
        crq() { as_pg psql -X -q -At -v ON_ERROR_STOP=1 "$CRC" -c "$1"; }
        crash_now() {   # kill -9 the backend of an idle session: every backend ends, the postmaster stays and recovers
            _sr=$(crq "SELECT stats_reset FROM pg_stat_bgwriter")       # (crash recovery resets it: the crash is over when it changed and the server answers)
            ( as_pg psql -X -q "$CRC" -c "SELECT pg_sleep(60)" > /dev/null 2>&1 ) &
            _bg=$!; _p=""; _n=0
            while [ -z "$_p" ] && [ $_n -lt 50 ]; do sleep 0.1; _p=$(crq "SELECT pid FROM pg_stat_activity WHERE query = 'SELECT pg_sleep(60)'"); _n=$((_n + 1)); done
            [ -n "$_p" ] && as_pg kill -9 "$_p"
            wait $_bg
            _n=0
            until [ "$(crq "SELECT stats_reset::text <> '$_sr' AND NOT pg_is_in_recovery() FROM pg_stat_bgwriter" 2>/dev/null)" = t ] || [ $_n -ge 300 ]; do sleep 0.2; _n=$((_n + 1)); done
            if [ $_n -ge 300 ]; then fail "the private cluster did not come back from the crash restart within 60 s"; tail -5 "$CR/server.log" | sed 's/^/         /'; fi
        }
        SRC0=$SRC; SRC="$T/cic|public"
        run cr0 -- sleep:500
        grep '^STATE ' "$T/o/cr0.out" > "$T/crst0"
        SEQN=$(crq "SELECT pg_get_serial_sequence('karidns_changes', 'seq')")
        n=0; while [ "$(crq "SELECT log_cnt FROM $SEQN")" != 0 ] && [ $n -lt 100 ]; do crq "UPDATE records SET ttl = ttl + 1 WHERE domain_id = 100" > /dev/null; n=$((n + 1)); done
        crq "SELECT pg_switch_wal()" > /dev/null; crq "CHECKPOINT" > /dev/null
        crq "SET synchronous_commit = off; UPDATE records SET ttl = 555 WHERE domain_id = 200" > /dev/null
        run cr1 --cursor=state:"$T/crst0" -- sleep:500
        grep '^STATE ' "$T/o/cr1.out" > "$T/crst1"
        has "a drain delivers X (synchronous_commit = off) and the cursor moves past it" cr1.log '^C 0 up 200 b\.test\. '
        crash_now
        is "X was lost in the crash" "$(crq "SELECT count(*) FROM records WHERE ttl = 555")" 0
        crq "UPDATE records SET ttl = 999 WHERE domain_id = 300" > /dev/null
        run cr2 --cursor=state:"$T/crst1" -- sleep:500
        has "after the crash the cursor is not followed: a pass (the life of the server changed)" cr2.out '^MB view=0 '
        has "...which lists c.test, whose commit took the xid of the lost one" cr2.log '^M 0 300 c\.test\. '
        grep '^STATE ' "$T/o/cr2.out" > "$T/crst2"
        as_pg pg_ctl -D "$CR" -m fast -w restart -o "-p $CRPORT" -l "$CR/server.log" > /dev/null 2>&1
        run cr3 --cursor=state:"$T/crst2" -- sleep:500
        has "after a restart of the server: a pass" cr3.out '^MB view=0 '
        SRC=$SRC0
        cr_stop
    fi
fi

echo "== a plain PowerDNS schema: no karidns_zone_state"
fresh
pq "INSERT INTO domains (name, type) VALUES ('plain1.test', 'NATIVE'), ('plain2.test', 'NATIVE');
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 77 3600 600 86400 300', 300, 0, false FROM domains;
    INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 300, 0, false FROM domains" > /dev/null
run plain -- reloadzone:0:plain1.test. reloadzone:0:nope.test. batches:3 sleep:500
has "a pass without a cursor, flagged plain" plain.out '^MB view=0 count=2 cursor=0 valid=0 ident= flags=2$'
has "... listing the zones with their serials, unstamped" plain.log '^M 0 1 plain1\.test\. 0 0 0 0 77$'
has "a one-zone reload is a CHANGES entry that forces the body" plain.log '^C 0 up 1 plain1\.test\. 0 0 1 0 0 77$'
has "a one-zone reload of a zone that is not there is a ZONE_DELETE by name" plain.out '^ZD view=0 id=0 name=nope\.test\.$'

echo "== round 3 (review e): signer-wait no holds nothing, and a summary refuses what the body refuses (the SQLite3 checks of test_db_sqlite3, on PostgreSQL)"
fresh
pf db/karidns_ext.pgsql.sql > /dev/null || { fail "cannot apply db/karidns_ext.pgsql.sql"; exit 1; }
mkzones 1 30 || { fail "cannot fill the database"; exit 1; }
pq "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (20, 'X-KARIDNS-SIGNER', '1');
    UPDATE karidns_zone_state SET generation = generation + 5 WHERE domain_id = 20;
    INSERT INTO karidns_signer_state (domain_id, signed_generation) VALUES (20, 0)" > /dev/null      # (z20 waits for the signer: its generation is not the signed one)
for sw in 1 0; do
    SWO=""; [ $sw -eq 0 ] && SWO=--signer-wait=0
    # shellcheck disable=SC2086
    run sw$sw $SWO -- sleep:500
    grep '^STATE ' "$T/o/sw$sw.out" > "$T/sw$sw"
    # (an auto drain: the changed zones of the signer are the ones it holds, as in run_db_manifest_test.sh)
    # shellcheck disable=SC2086
    run swa$sw $SWO --auto=20 --cursor=state:"$T/sw$sw" -- sleep:300 "sh:psql -X -q -At '$PGC' -c \"UPDATE records SET ttl = ttl + 1 WHERE domain_id IN (20, 21) AND type = 'SOA'\"" batches:2 sleep:300
done
has "signer-wait yes: the start (its pass and drain) holds the zone that waits for the signer (the setup holds)" sw1.log '^(M 0|C 0 up) 20 z20\.test\. .* hold$'
has "signer-wait yes: the changed zone of the signer is sent with the hold flag" swa1.log '^C 0 up 20 z20\.test\. .* hold$'
has "signer-wait no: the changed zone of the signer is sent" swa0.log '^C 0 up 20 z20\.test\. '
hasnt "signer-wait no: ... without the hold flag (loader#1: the waiting set was read and the entry held)" swa0.log '^C 0 up 20 .* hold$'
hasnt "signer-wait no: the start holds nothing either (loader#1: the zone that waits was put off and sent held)" sw0.log ' hold$'
pq "INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (22, 257, true, 'x'), (25, 257, true, 'x');
    INSERT INTO domainmetadata (domain_id, kind, content) VALUES (23, 'ENABLE-LUA-RECORDS', '1'), (24, 'X-KARIDNS-PROFILE', 'nosuch'), (25, 'PRESIGNED', '1')" > /dev/null
run refuse -- "req:31:z22.test.:0:1:22" "req:32:z23.test.:0:1:23" "req:33:z24.test.:0:1:24" "req:34:z25.test.:0:1:25" "req:35:z22.test.:0:0:22" wait:5
has "a summary of a zone with cryptokeys and without PRESIGNED is refused (loader#2)" refuse.out '^FAILED id=31 zone=z22\.test\. '
has "a summary of a zone with ENABLE-LUA-RECORDS=1 is refused" refuse.out '^FAILED id=32 zone=z23\.test\. '
has "a summary of a zone whose profile is not defined is refused" refuse.out '^FAILED id=33 zone=z24\.test\. '
has "a summary of a zone with cryptokeys and PRESIGNED=1 is sent, presigned" refuse.out '^ANS id=34 zone=z25\.test\. kind=primary summary=1 presigned=1 '
has "the body of the first is refused the same way" refuse.out '^FAILED id=35 zone=z22\.test\. '

echo "== memory: the loader keeps no table of the zones"
rss() { field "$1" '^RSS' kb; }
BIG=${MANIFEST_BIG:-100000}; SMALL=10000
fresh
mkzones 1 $SMALL || { fail "cannot fill the small database"; exit 1; }
pf db/karidns_ext.pgsql.sql > /dev/null
run m1 -- sleep:500
R1=$(rss m1.out)
grep '^STATE ' "$T/o/m1.out" > "$T/s1"
pq "UPDATE records SET ttl = 301 WHERE type = 'SOA'" > /dev/null
run d1 --cursor=state:"$T/s1" -- sleep:500
R3=$(rss d1.out)
U1=$(grep '^CH ' "$T/o/d1.out" | sed -n 's/.* up=\([0-9]*\) .*/\1/p' | awk '{ s += $1 } END { print s + 0 }')
fresh
mkzones 1 $BIG || { fail "cannot fill the big database"; exit 1; }
pf db/karidns_ext.pgsql.sql > /dev/null
run m2 -- sleep:500
R2=$(rss m2.out)
grep '^STATE ' "$T/o/m2.out" > "$T/s2"
pq "UPDATE records SET ttl = 301 WHERE type = 'SOA'" > /dev/null
run d2 --cursor=state:"$T/s2" -- sleep:500
R4=$(rss d2.out)
U2=$(grep '^CH ' "$T/o/d2.out" | sed -n 's/.* up=\([0-9]*\) .*/\1/p' | awk '{ s += $1 } END { print s + 0 }')
has "the pass over $SMALL zones lists them all" m1.out "^ME view=0 n=$SMALL seen=$SMALL skipped=0 .*ok=1$"
has "the pass over $BIG zones lists them all" m2.out "^ME view=0 n=$BIG seen=$BIG skipped=0 .*ok=1$"
echo "  (resident size of the loader: ${R1:-?} KB at $SMALL zones, ${R2:-?} KB at $BIG zones)"
[ -n "$R1" ] && [ -n "$R2" ] && [ "$R2" -le $((R1 + 8192)) ] && pass "a first fill of $BIG zones needs at most 8 MB more than $SMALL zones" || fail "the resident size grows with the zones: ${R1:-?} KB -> ${R2:-?} KB"
[ -n "$R2" ] && [ "$R2" -le 40960 ] && pass "... and the loader stays under 40 MB" || fail "the loader is above 40 MB (${R2:-?} KB)"
is "the drain of $SMALL changed zones: one upsert for each" "$U1" "$SMALL"
is "the drain of $BIG changed zones: one upsert for each" "$U2" "$BIG"
echo "  (resident size of the loader after the drain: ${R3:-?} KB at $SMALL zones, ${R4:-?} KB at $BIG zones)"
[ -n "$R3" ] && [ -n "$R4" ] && [ "$R4" -le $((R3 + 8192)) ] && pass "a drain of $BIG zones needs at most 8 MB more than $SMALL zones" || fail "the resident size of a drain grows with the zones: ${R3:-?} KB -> ${R4:-?} KB"

echo
echo "PASS=$PASS FAILS=$FAILS"
[ "$FAILS" -eq 0 ]

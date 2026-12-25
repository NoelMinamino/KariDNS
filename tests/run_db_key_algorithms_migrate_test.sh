#!/bin/sh
# run_db_key_algorithms_migrate_test.sh - karidns_key_requests takes algorithm 18 (MLDSA44, 0.8): a fresh schema, and a database made by 0.7 upgraded.
#
# 0.7.x had CHECK (algorithm IN (8, 10, 13, 14, 15, 16)); 0.8 adds 18.  The 0.7 files are made here from the 0.8 ones (the one constraint written back, the ALTER of
# the PostgreSQL file left out), and the test checks that they are what it says.
# SQLite3 (the sqlite3 command line tool; SKIP otherwise): a 0.7 database with requests in every state (an id deleted, so the AUTOINCREMENT counter is above the
# largest id) and the audit triggers refuses 18; karidns_ext.sqlite3.sql applied again does not change that (CREATE TABLE IF NOT EXISTS); after
# db/karidns_ext_key_algorithms.sqlite3.sql and db/karidns_audit.sqlite3.sql (the documented order) the rows are the same (every column, every id), the next id is
# the one 0.7 would have given, the three indexes are there (one open request per zone still refused), the audit triggers are back and are the ones they were and
# they log, the foreign key to domains holds, 18 is taken and 5, 7, 12, 17, 19 and 23 refused, the bits rule holds; the migration applied again changes nothing;
# the table is the table of a fresh 0.8 database (the same CREATE text); a database without the audit triggers gets none.  A copy that cannot take every row
# (a row of algorithm 5 put in with the CHECK switched off) rolls the whole migration back: the table, its rows and triggers are as they were.  A database that
# another connection holds (a RESERVED lock, BEGIN IMMEDIATE) longer than the 5 s of .timeout: the migration stops at its BEGIN IMMEDIATE (.bail on) and nothing
# of it runs after the lock is gone, outside a transaction (the table, its rows, its triggers as they were).  Without the migration, a 0.7 file refuses 18
# (fail-before).  The migrated table has the CREATE text of a fresh one but for the quotes SQLite puts around the name it renamed.
# PostgreSQL (psql and a reachable server, tests/db/pg_lib.sh; SKIP otherwise, with the reason): a 0.7 database (the constraint PostgreSQL named
# karidns_key_requests_algorithm_check) refuses 18; karidns_ext.pgsql.sql applied again takes it, keeps the rows, refuses 5, 7, 12, 17, 19, 23; a second time
# changes nothing; the constraint is CHECK (algorithm IN (8, 10, 13, 14, 15, 16, 18)), as a fresh 0.8 table has it (the CREATE of the file names it so); a CHECK of algorithm under
# another name is found in pg_constraint and dropped too (18 taken), the CHECK of bits stays.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_keyalg.XXXXXX") || exit 1
chmod 755 "$T"
. "$ROOT/tests/db/pg_lib.sh"
. "$ROOT/tests/db/sqlite_lib.sh"
cleanup() { pg_cleanup; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP

PASS=0; FAILS=0; SKIPS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -8 | sed 's/^/         /'; }
skip() { SKIPS=$((SKIPS + 1)); echo "  [SKIP] $1"; }
eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got '$2', wanted '$3')"; fi; }

OLD='CHECK (algorithm IN (8, 10, 13, 14, 15, 16))'
NEW='CHECK (algorithm IN (8, 10, 13, 14, 15, 16, 18))'
# the 0.7 files
sed "s/$NEW/$OLD/" db/karidns_ext.sqlite3.sql > "$T/ext07.sqlite3.sql"
sed "s/$NEW/$OLD/" db/karidns_audit.sqlite3.sql > "$T/audit07.sqlite3.sql"
perl -ne 'if (/^DO \$\$ +-- 0\.8: the CHECK of karidns_key_requests\.algorithm$/) { while (<>) { last if /^END \$\$;$/ } next } s/ CONSTRAINT karidns_key_requests_algorithm_check CHECK \(algorithm IN \(8, 10, 13, 14, 15, 16, 18\)\)/ CHECK (algorithm IN (8, 10, 13, 14, 15, 16))/; print' db/karidns_ext.pgsql.sql > "$T/ext07.pgsql.sql"
for f in ext07.sqlite3.sql audit07.sqlite3.sql ext07.pgsql.sql; do
    if grep -q '13, 14, 15, 16, 18' "$T/$f" || ! grep -q "$OLD" "$T/$f"; then fail "the 0.7 form of $f was not made"; fi
done
grep -v '^ *--' "$T/ext07.pgsql.sql" | grep -q 'karidns_key_requests_algorithm_check' && fail "the 0.7 PostgreSQL file still names the constraint"
for f in db/karidns_ext.sqlite3.sql db/karidns_audit.sqlite3.sql db/karidns_ext_key_algorithms.sqlite3.sql db/karidns_ext.pgsql.sql; do printf '%s:%s ' "$f" "$(grep -v '^ *--' "$f" | grep -c "$NEW")"; done > "$T/n"
eq "the 0.8 files have the constraint with 18 (SQLite3 ext, audit, the migration; PostgreSQL CREATE and ALTER)" "$(cat "$T/n")" "db/karidns_ext.sqlite3.sql:1 db/karidns_audit.sqlite3.sql:1 db/karidns_ext_key_algorithms.sqlite3.sql:1 db/karidns_ext.pgsql.sql:2 "

DATA="INSERT INTO domains (id, name, type) VALUES (1, 'a.test', 'NATIVE'), (2, 'b.test', 'NATIVE'), (3, 'c.test', 'NATIVE');
INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type, nsec, state, message, requested_by, created_at, done_at) VALUES
 (1, 'enable', 13, NULL, 'csk', 'nsec3', 'done', 'signing enabled: key 1 (algorithm 13, flags 257)', 7, 1700000000, 1700000060),
 (1, 'add', 8, 2048, 'zsk', NULL, 'failed', 'it''s a message', NULL, 1700000100, 1700000160),
 (2, 'enable', 16, NULL, 'ksk', 'nsec', 'pending', NULL, 9, 1700000200, NULL),
 (3, 'enable', 10, 1024, 'csk', NULL, 'done', 'x', NULL, 1700000300, 1700000301);
DELETE FROM karidns_key_requests WHERE id = 4;"
ROWS="SELECT id, domain_id, kind, algorithm, quote(bits), key_type, quote(nsec), state, quote(message), quote(requested_by), created_at, quote(done_at) FROM karidns_key_requests ORDER BY id"

# ================================================================ SQLite3
echo "== SQLite3"
if ! command -v sqlite3 >/dev/null 2>&1; then skip "the sqlite3 command line tool is not installed"
else
    sq() { sqlite3 "$DB" "$@"; }
    try18() { sqlite3 "$DB" "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, done_at) VALUES (${2:-3}, 'enable', $1, 'csk', 'done', 1)" 2>&1; }
    DB=$T/s.db
    sq < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq < "$T/ext07.sqlite3.sql" > /dev/null 2> "$T/e.err" || fail "the 0.7 extension file" "$(cat "$T/e.err")"
    sq < "$T/audit07.sqlite3.sql" > /dev/null 2> "$T/e.err" || fail "the 0.7 audit file" "$(cat "$T/e.err")"
    q "$DB" "$DATA"
    q "$DB" "$ROWS" > "$T/rows.before"
    eq "0.7: three requests, ids 1 to 3, the counter at 4" "$(q "$DB" "SELECT count(*) || ' ' || max(id) FROM karidns_key_requests") $(q "$DB" "SELECT seq FROM sqlite_sequence WHERE name = 'karidns_key_requests'")" "3 3 4"
    q "$DB" "SELECT name || '|' || sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'karidns_key_requests' ORDER BY name" > "$T/trig.before"
    eq "0.7: the three audit triggers of the table" "$(q "$DB" "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'karidns_key_requests'")" 3
    case $(try18 18) in *"CHECK constraint failed"*) pass "0.7: algorithm 18 is refused (fail-before)" ;; *) fail "0.7 took algorithm 18" ;; esac
    sq < db/karidns_ext.sqlite3.sql > /dev/null 2> "$T/e.err"
    case $(try18 18) in *"CHECK constraint failed"*) pass "karidns_ext.sqlite3.sql applied again does not change the table (CREATE TABLE IF NOT EXISTS): still refused" ;; *) fail "ext alone changed the table" ;; esac

    # a copy that cannot take every row rolls everything back (a row of algorithm 5, put in with the CHECK off: a 0.8 table refuses it)
    cp "$DB" "$T/bad.db"
    q "$T/bad.db" "PRAGMA ignore_check_constraints = ON; INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, done_at) VALUES (3, 'enable', 5, 'csk', 'done', 1)"
    q "$T/bad.db" "SELECT sql FROM sqlite_master WHERE name = 'karidns_key_requests'" > "$T/bad.schema.before"
    q "$T/bad.db" "$ROWS" > "$T/bad.rows.before"
    q "$T/bad.db" "PRAGMA integrity_check" > "$T/bad.integrity.before"
    sqlite3 "$T/bad.db" < db/karidns_ext_key_algorithms.sqlite3.sql > "$T/bad.out" 2>&1
    grep -q 'CHECK constraint failed' "$T/bad.out" && pass "a row the new table refuses: the copy fails" || fail "the copy did not fail" "$(cat "$T/bad.out")"
    eq "...and the table is the old one (its CREATE text)" "$(q "$T/bad.db" "SELECT sql FROM sqlite_master WHERE name = 'karidns_key_requests'")" "$(cat "$T/bad.schema.before")"
    eq "...with every row" "$(q "$T/bad.db" "$ROWS" | cksum)" "$(cksum < "$T/bad.rows.before")"
    eq "...its triggers, its three indexes, and no table left over" "$(q "$T/bad.db" "SELECT count(*) FROM sqlite_master WHERE tbl_name = 'karidns_key_requests' AND type IN ('trigger', 'index')") $(q "$T/bad.db" "SELECT count(*) FROM sqlite_master WHERE name LIKE 'karidns_key_requests_new%' OR name LIKE 'karidns_mig%'")" "6 0"
    eq "...integrity_check says what it said before (the row of algorithm 5 breaks the CHECK, and nothing else)" "$(q "$T/bad.db" "PRAGMA integrity_check")" "$(cat "$T/bad.integrity.before")"

    # a database another connection holds: a RESERVED lock (BEGIN IMMEDIATE of a second sqlite3, fed through a FIFO) held until the migration has said that its
    # BEGIN IMMEDIATE failed (after the 5 s of .timeout), then given back.  .bail on: the migration has stopped there, so nothing of it runs once the lock is gone
    # (without it the next statements would run one by one outside a transaction: the table made again without the guard).  The migration runs with an init
    # file that has .timeout 3000, as an operator's ~/.sqliterc may: with it a file without .bail waits for the lock in each statement after the failed BEGIN
    # and runs the rest once the lock is gone (fail-before of the 0.8 file before .bail on)
    L=$T/lock.db
    # the holder has given the lock back only when it has exited: closing the last connection of a WAL database takes an exclusive lock (the checkpoint, the
    # -wal deleted), and a read made then fails with "database is locked" (CI flake: it came out as an empty result)
    holder_end() {
        i=0; while [ $i -lt 300 ] && kill -0 "$LK" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        if kill -0 "$LK" 2>/dev/null; then fail "the lock holder did not exit within 30 s" "$(cat "$T/lock.holder")"; kill "$LK" 2>/dev/null; fi
        wait "$LK"; lkrc=$?
    }
    cp "$DB" "$L"
    q "$L" "SELECT sql FROM sqlite_master WHERE name = 'karidns_key_requests'" > "$T/lock.schema.before"
    q "$L" "$ROWS" > "$T/lock.rows.before"
    locked() { sqlite3 "$L" "BEGIN IMMEDIATE; ROLLBACK;" 2>&1 | grep -q 'locked'; }
    mkfifo "$T/lock.fifo"
    sqlite3 "$L" < "$T/lock.fifo" > "$T/lock.holder" 2>&1 &
    LK=$!
    exec 7> "$T/lock.fifo"
    # the holder says when it has the lock (the file lock.held, made only after the INSERT: .bail on).  It waits for a lock itself (.timeout): a probe for the
    # lock takes it for a moment, and a BEGIN IMMEDIATE met by one failed with "database is locked"
    (printf '%s\n' '.bail on' '.timeout 30000' 'BEGIN IMMEDIATE;' "INSERT INTO domains (id, name, type) VALUES (9, 'lock.test', 'NATIVE');" ".system touch '$T/lock.held'" >&7) 2>/dev/null       # (a subshell: a holder that died is no SIGPIPE of the test)
    i=0; while [ $i -lt 300 ] && [ ! -f "$T/lock.held" ] && kill -0 "$LK" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    if [ -f "$T/lock.held" ] && locked; then
        echo ".timeout 3000" > "$T/lock.rc"
        sqlite3 -init "$T/lock.rc" "$L" < db/karidns_ext_key_algorithms.sqlite3.sql > "$T/lock.out" 2>&1 &
        MG=$!
        i=0; while [ $i -lt 300 ] && ! grep -q 'locked' "$T/lock.out"; do sleep 0.1; i=$((i + 1)); done
        grep -q 'locked' "$T/lock.out" && pass "a database another connection holds: the migration says it is locked" || fail "the migration did not report the lock in 30 s" "$(cat "$T/lock.out")"
        (echo "ROLLBACK;" >&7) 2>/dev/null
        exec 7>&-
        i=0; while [ $i -lt 300 ] && kill -0 "$MG" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        if kill -0 "$MG" 2>/dev/null; then fail "the migration did not end within 30 s after the lock was given back" "$(cat "$T/lock.out")"; kill "$MG" 2>/dev/null; fi
        wait "$MG"; rc=$?
        [ "$rc" -ne 0 ] && pass "...it stops with an error (exit status $rc)" || fail "the migration of a locked database exited 0" "$(cat "$T/lock.out")"
        holder_end
        [ "$lkrc" -eq 0 ] && [ ! -s "$T/lock.holder" ] && pass "...the holder rolled back and exited" || fail "the lock holder (exit status $lkrc)" "$(cat "$T/lock.holder")"
        eq "...the table is the old one (its CREATE text), also after the lock was given back" "$(q "$L" "SELECT sql FROM sqlite_master WHERE name = 'karidns_key_requests'")" "$(cat "$T/lock.schema.before")"
        eq "...with every row" "$(q "$L" "$ROWS" | cksum)" "$(cksum < "$T/lock.rows.before")"
        eq "...its triggers, its three indexes, no table left over, and the holder's row rolled back" "$(q "$L" "SELECT count(*) FROM sqlite_master WHERE tbl_name = 'karidns_key_requests' AND type IN ('trigger', 'index')") $(q "$L" "SELECT count(*) FROM sqlite_master WHERE name LIKE 'karidns_key_requests_new%' OR name LIKE 'karidns_mig%'") $(q "$L" "SELECT count(*) FROM domains WHERE id = 9")" "6 0 0"
        sqlite3 "$L" "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, done_at) VALUES (3, 'enable', 18, 'csk', 'done', 1)" > "$T/lock.try18" 2>&1; rc=$?
        case $(cat "$T/lock.try18") in
            *"CHECK constraint failed"*) pass "...and it still refuses algorithm 18 (nothing of the migration ran)" ;;
            *) fail "algorithm 18 was not refused by the CHECK after the lock was gone (exit status $rc; 0: a part of the migration ran)" "$(cat "$T/lock.try18")" ;;
        esac
    else
        exec 7>&-
        fail "the second connection did not get its lock in 30 s" "$(cat "$T/lock.holder")"
        holder_end
    fi

    # the migration, then the audit file (the order of docs/UPGRADING.md)
    sq < db/karidns_ext_key_algorithms.sqlite3.sql > "$T/m1.out" 2>&1 && [ ! -s "$T/m1.out" ] && pass "db/karidns_ext_key_algorithms.sqlite3.sql applies (no error, no row without its zone)" || fail "the migration" "$(cat "$T/m1.out")"
    eq "...and leaves no table behind" "$(q "$DB" "SELECT count(*) FROM sqlite_master WHERE name LIKE 'karidns_key_requests_new%' OR name LIKE 'karidns_mig%'")" 0
    eq "...the triggers went with the old table (karidns_audit.sqlite3.sql makes them again)" "$(q "$DB" "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'karidns_key_requests'")" 0
    sq < db/karidns_audit.sqlite3.sql > /dev/null 2> "$T/e.err" || fail "the audit file" "$(cat "$T/e.err")"
    eq "the rows are the same (every column, every id)" "$(q "$DB" "$ROWS" | cksum)" "$(cksum < "$T/rows.before")"
    q "$DB" "SELECT name || '|' || sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'karidns_key_requests' ORDER BY name" > "$T/trig.after"
    eq "the audit triggers are back, the ones they were" "$(cksum < "$T/trig.after")" "$(cksum < "$T/trig.before")"
    eq "the three indexes" "$(q "$DB" "SELECT group_concat(name, ' ') FROM (SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'karidns_key_requests' AND name NOT LIKE 'sqlite_%' ORDER BY name)")" "karidns_key_requests_domain_idx karidns_key_requests_one_pending_idx karidns_key_requests_pending_idx"
    eq "the counter is kept: the next id is 5, not 4" "$(q "$DB" "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, done_at) VALUES (3, 'enable', 18, 'ksk', 'done', 1) RETURNING id")" 5
    eq "...algorithm 18 is taken now, and the audit log has the row" "$(q "$DB" "SELECT count(*) FROM karidns_audit_log WHERE table_name = 'karidns_key_requests' AND op = 'I' AND row_id = 5 AND json_extract(after, '\$.algorithm') = 18")" 1
    for a in 5 7 12 17 19 23 0 255; do
        case $(try18 $a) in *"CHECK constraint failed"*) pass "algorithm $a is refused" ;; *) fail "algorithm $a was taken" ;; esac
    done
    case $(sq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type, state, done_at) VALUES (3, 'enable', 18, 2048, 'csk', 'done', 1)" 2>&1) in *"CHECK constraint failed"*) pass "bits is still for RSA only" ;; *) fail "bits with algorithm 18 was taken" ;; esac
    case $(sq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (2, 'add', 18, 'zsk')" 2>&1) in *"UNIQUE constraint failed"*) pass "one open request per zone (the unique index)" ;; *) fail "a second open request was taken" ;; esac
    case $(sqlite3 "$DB" "PRAGMA foreign_keys = ON; INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type) VALUES (99, 'enable', 18, 'csk')" 2>&1) in *"FOREIGN KEY constraint failed"*) pass "the foreign key to domains holds" ;; *) fail "a request for a zone that does not exist was taken" ;; esac
    eq "...and a zone deleted takes its requests (ON DELETE CASCADE)" "$(q "$DB" "PRAGMA foreign_keys = ON; DELETE FROM domains WHERE id = 3; SELECT count(*) FROM karidns_key_requests WHERE domain_id = 3")" 0
    eq "integrity_check ok" "$(q "$DB" "PRAGMA integrity_check")" ok
    # a second time: the same
    q "$DB" "SELECT type || '|' || name || '|' || sql FROM sqlite_master WHERE tbl_name = 'karidns_key_requests' ORDER BY type, name" > "$T/schema.1"
    q "$DB" "$ROWS" > "$T/rows.1"; s1=$(q "$DB" "SELECT seq FROM sqlite_sequence WHERE name = 'karidns_key_requests'")
    sq < db/karidns_ext_key_algorithms.sqlite3.sql > "$T/m2.out" 2>&1 && [ ! -s "$T/m2.out" ] && pass "the migration applies a second time" || fail "the second migration" "$(cat "$T/m2.out")"
    sq < db/karidns_audit.sqlite3.sql > /dev/null 2>&1
    q "$DB" "SELECT type || '|' || name || '|' || sql FROM sqlite_master WHERE tbl_name = 'karidns_key_requests' ORDER BY type, name" > "$T/schema.2"
    # (ALTER TABLE ... RENAME writes the new name quoted: CREATE TABLE "karidns_key_requests" (...); a fresh table has it as written)
    sed 's/^table|karidns_key_requests|CREATE TABLE "karidns_key_requests" (/table|karidns_key_requests|CREATE TABLE karidns_key_requests (/' "$T/schema.2" > "$T/schema.2n"
    eq "...and changes nothing (schema, rows, counter)" "$(cksum < "$T/schema.2") $(q "$DB" "$ROWS" | cksum) $(q "$DB" "SELECT seq FROM sqlite_sequence WHERE name = 'karidns_key_requests'")" "$(cksum < "$T/schema.1") $(cksum < "$T/rows.1") $s1"
    # a fresh 0.8 database has the same table
    F=$T/fresh.db
    sqlite3 "$F" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$F" < db/karidns_ext.sqlite3.sql > /dev/null; sqlite3 "$F" < db/karidns_audit.sqlite3.sql > /dev/null
    q "$F" "SELECT type || '|' || name || '|' || sql FROM sqlite_master WHERE tbl_name = 'karidns_key_requests' ORDER BY type, name" > "$T/schema.fresh"
    if cmp -s "$T/schema.fresh" "$T/schema.2n"; then pass "the migrated table is the table of a fresh 0.8 database (CREATE text, indexes, triggers)"; else fail "the migrated table differs from a fresh one" "$(diff "$T/schema.fresh" "$T/schema.2n")"; fi
    q "$F" "INSERT INTO domains (id, name, type) VALUES (1, 'a.test', 'NATIVE')"
    DB=$F
    case $(try18 18 1) in "") pass "a fresh 0.8 database takes algorithm 18" ;; *) fail "a fresh database refused 18" ;; esac
    case $(try18 17 1) in *"CHECK constraint failed"*) pass "...and refuses 17" ;; *) fail "a fresh database took 17" ;; esac
    # a 0.7 database without the audit log (no karidns_audit.sqlite3.sql): it gets no triggers
    N=$T/noaudit.db
    sqlite3 "$N" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$N" < "$T/ext07.sqlite3.sql" > /dev/null; q "$N" "$DATA"
    sqlite3 "$N" < db/karidns_ext_key_algorithms.sqlite3.sql > /dev/null 2>&1
    eq "a 0.7 database without the audit triggers: migrated, no trigger made, the rows kept" "$(q "$N" "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'karidns_key_requests'") $(q "$N" "$ROWS" | cksum)" "0 $(cksum < "$T/rows.before")"
fi

# ================================================================ PostgreSQL
echo "== PostgreSQL"
pg_setup keyalg > "$T/pgsetup.out"; rc=$?
if [ $rc -ne 0 ]; then skip "$(cat "$T/pgsetup.out")"
else
    pin() { pq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, state, done_at) VALUES (${2:-3}, 'enable', $1, 'csk', 'done', now())" 2>&1; }
    PGROWS="SELECT id, domain_id, kind, algorithm, coalesce(bits::text, '-'), key_type, coalesce(nsec, '-'), state, coalesce(message, '-'), coalesce(requested_by::text, '-'), created_at, coalesce(done_at::text, '-') FROM karidns_key_requests ORDER BY id"
    CONDEF="SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'karidns_key_requests'::regclass AND contype = 'c' ORDER BY conname"
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf "$T/ext07.pgsql.sql" > "$T/pg07.out" 2>&1 && pass "the 0.7 PostgreSQL file applies" || fail "the 0.7 PostgreSQL file" "$(head -3 "$T/pg07.out")"
    eq "0.7: PostgreSQL named the column's CHECK karidns_key_requests_algorithm_check" "$(pq "SELECT count(*) FROM pg_constraint WHERE conname = 'karidns_key_requests_algorithm_check' AND pg_get_constraintdef(oid) LIKE '%13, 14, 15, 16])%'")" 1
    pq "INSERT INTO domains (id, name, type) VALUES (1, 'a.test', 'NATIVE'), (2, 'b.test', 'NATIVE'), (3, 'c.test', 'NATIVE')" > /dev/null
    pq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type, nsec, state, message, requested_by, done_at) VALUES
        (1, 'enable', 13, NULL, 'csk', 'nsec3', 'done', 'signing enabled', 7, now()), (1, 'add', 8, 2048, 'zsk', NULL, 'failed', 'it''s', NULL, now()),
        (2, 'enable', 16, NULL, 'ksk', 'nsec', 'pending', NULL, 9, NULL), (3, 'enable', 10, 1024, 'csk', NULL, 'done', 'x', NULL, now())" > /dev/null
    pq "$PGROWS" > "$T/pgrows.before"
    case $(pin 18) in *"violates check constraint"*) pass "0.7: algorithm 18 is refused (fail-before)" ;; *) fail "0.7 took algorithm 18" ;; esac
    pf db/karidns_ext.pgsql.sql > "$T/pg08.out" 2>&1 && pass "karidns_ext.pgsql.sql (0.8) applied again" || fail "the 0.8 PostgreSQL file" "$(head -3 "$T/pg08.out")"
    eq "the rows are the same" "$(pq "$PGROWS" | cksum)" "$(cksum < "$T/pgrows.before")"
    case $(pin 18) in *ERROR*) fail "algorithm 18 refused after the upgrade" ;; *) pass "algorithm 18 is taken now" ;; esac
    for a in 5 7 12 17 19 23 0; do
        case $(pin $a) in *"violates check constraint"*) pass "algorithm $a is refused" ;; *) fail "algorithm $a was taken" ;; esac
    done
    pq "$CONDEF" > "$T/con.1"
    pf db/karidns_ext.pgsql.sql > /dev/null 2>&1
    eq "a second time changes nothing (the constraints)" "$(pq "$CONDEF" | cksum)" "$(cksum < "$T/con.1")"
    grep -q '^karidns_key_requests_algorithm_check CHECK ((algorithm = ANY (ARRAY\[8, 10, 13, 14, 15, 16, 18\])))$' "$T/con.1" && pass "the constraint is CHECK (algorithm IN (8, 10, 13, 14, 15, 16, 18))" || fail "the constraint" "$(cat "$T/con.1")"
    # a CHECK of the column under another name (renamed since it was made, or made by hand): found in pg_constraint and dropped too, so 18 is taken; the
    # CHECK of bits (on bits and algorithm) stays.  NOT VALID: the rows of algorithm 18 above are kept, new rows are checked (fail-before: 18 refused)
    pq "ALTER TABLE karidns_key_requests ADD CONSTRAINT karidns_keyreq_alg_renamed CHECK (algorithm IN (8, 10, 13, 14, 15, 16)) NOT VALID" > /dev/null
    case $(pin 18) in *"karidns_keyreq_alg_renamed"*) pass "a CHECK of algorithm under another name refuses 18 (fail-before)" ;; *) fail "the renamed CHECK did not refuse 18" ;; esac
    pf db/karidns_ext.pgsql.sql > "$T/pg08r.out" 2>&1 || fail "karidns_ext.pgsql.sql over the renamed CHECK" "$(head -3 "$T/pg08r.out")"
    eq "...karidns_ext.pgsql.sql drops it (whatever its name) and makes the one constraint" "$(pq "SELECT count(*) FROM pg_constraint WHERE conrelid = 'karidns_key_requests'::regclass AND conname = 'karidns_keyreq_alg_renamed'") $(pq "$CONDEF" | cksum)" "0 $(cksum < "$T/con.1")"
    case $(pin 18) in *ERROR*) fail "algorithm 18 refused after the renamed CHECK was dropped" ;; *) pass "...and 18 is taken" ;; esac
    case $(pq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type, state, done_at) VALUES (3, 'enable', 18, 2048, 'csk', 'done', now())" 2>&1) in *"violates check constraint"*) pass "...the CHECK of bits is still there (bits only for RSA)" ;; *) fail "bits with algorithm 18 was taken" ;; esac
fi

q_report
echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_db_key_algorithms_migrate_test: all $PASS checks passed ($SKIPS skipped) ==="; exit 0; fi
echo "=== run_db_key_algorithms_migrate_test: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1

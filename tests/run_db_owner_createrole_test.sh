#!/bin/sh
# run_db_owner_createrole_test.sh - the documented PostgreSQL install by an owner that is not a superuser (0.7; docs/karidns-dbloader.md "Roles and row level
# security"): the owner of the PowerDNS tables has CREATEROLE and runs db/karidns_ext.pgsql.sql and the role scripts of the API, the signer and the check
# role, which create the roles.  PostgreSQL 16 and later then give the owner an ADMIN-only membership (ADMIN TRUE, INHERIT FALSE, SET FALSE) in every role
# it created: karidns_never_commit, karidns_rls_trusted and the roles of the scripts.  Such a membership must not make the owner "the check role" (its own
# writes were refused at COMMIT), "the signer" (its SOA inserts were refused) or "the API" (its grants were refused, summary mode was refused).
#   - the scripts run as the owner (SET SESSION AUTHORIZATION), the roles created by it (or, for a group role that exists already in the cluster, given
#     the same ADMIN-only membership by the superuser);
#   - the owner writes a zone with its SOA, a principal and a grant, and uses summary mode;
#   - the check role still never commits, the signer role still cannot insert an SOA, the API role is still bound by the escalation trigger and cannot use
#     summary mode; applying db/karidns_ext.pgsql.sql again makes the never-commit triggers with the condition of 16 and later.
#   - 0.7 (external audit follow-up R1): the database is the superuser's and the public schema stays pg_database_owner's (PostgreSQL 15 and later: the
#     owner gets CREATE on the database and on public, the common layout): bump_serial works for the API and the check role; a database owned by another
#     role that is not a superuser is refused, by bump_serial and by the role scripts, with the rule and a hint.
#   - R3: the scripts run with createrole_self_grant = 'set, inherit' (16+): the full memberships it gives the owner in the roles it creates are taken
#     back, so the owner is still the operator; a full membership another role granted stops the script.
#   - R2: summary mode: the session cannot understate the counts of its summary row (setting the per-transaction setting back, SET CONSTRAINTS ...
#     IMMEDIATE, a setting naming another transaction's row, savepoints); the counts table is the owner's alone.
# Before 16 there is no such membership: the same cases run and must pass.  SKIP (exit 0, with the reason) without a PostgreSQL server or a superuser.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_own16.XXXXXX") || exit 1
chmod 755 "$T"
. "$ROOT/tests/db/pg_lib.sh"
OWN=kt_own_$$; API=kt_oapi_$$; SIG=kt_osig_$$; CHK=kt_ochk_$$; DBO=kt_odbo_$$; MID=kt_omid_$$
GROUPS_NEW=""
cleanup() {
    pg_cleanup
    for r in $MID $API $SIG $CHK $GROUPS_NEW $OWN $DBO; do psql -X -q -d "$PGMAINT" -c "DROP ROLE IF EXISTS $r" > /dev/null 2>&1; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP
pg_setup own16 || exit 0
if [ "$(psql -X -q -At -d "$PGMAINT" -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" != t ]; then
    echo "SKIP: the PostgreSQL user is not a superuser (the test makes an owner and sessions as other roles)"
    exit 0
fi
V=$(pq "SHOW server_version_num")
O=$T/o.out; E=$T/o.err

# as ROLE (SET SESSION AUTHORIZATION: session_user is ROLE), the SQL in one transaction; stdout in $O, stderr in $E, status in $rc
as() { _r=$1; shift; psql -X -q -At -v ON_ERROR_STOP=1 "$PGC" -c "SET SESSION AUTHORIZATION $_r; $*" > "$O" 2> "$E"; rc=$?; }
# a SQL file as the owner, with psql variables; on 16 and later with createrole_self_grant = 'set, inherit' (R3: every role the scripts create is granted to
# the owner a second time, with INHERIT and SET)
SELFG=""
[ "$V" -ge 160000 ] && SELFG="SET createrole_self_grant = 'set, inherit';"
asf() { _f=$1; shift; psql -X -q -At -v ON_ERROR_STOP=1 "$@" "$PGC" -c "SET SESSION AUTHORIZATION $OWN; $SELFG" -f "$_f" > "$T/f.out" 2>&1; }
ok_as() { _d=$1; shift; as "$@"; if [ $rc -eq 0 ]; then pass "$_d"; else fail "$_d: $(head -c 300 "$E")"; fi; }
err_as() { _d=$1; _p=$2; shift 2; as "$@"; if [ $rc -ne 0 ] && grep -Eqi -- "$_p" "$E"; then pass "$_d"; else fail "$_d: status $rc, wanted an error matching '$_p': $(head -c 250 "$E")"; fi; }
eq() { _g=$(pq "$3"); if [ "$_g" = "$2" ]; then pass "$1"; else fail "$1: got '$_g', wanted '$2'"; fi; }

echo "-- the documented install by a CREATEROLE owner (server_version_num $V)"
psql -X -q -d "$PGMAINT" -c "CREATE ROLE $OWN NOLOGIN CREATEROLE" > /dev/null || { echo "  [FAIL] cannot create the owner role"; exit 1; }
# R1: the database stays the superuser's, and public the database owner's (pg_database_owner on 15 and later; before 15 the bootstrap superuser's)
pq "GRANT CREATE ON DATABASE $PGDB TO $OWN; GRANT CREATE ON SCHEMA public TO $OWN" > /dev/null
eq "the layout under test: public is not the owner's, the database is a superuser's" "false|true" \
   "SELECT (n.nspowner = '$OWN'::regrole)::text || '|' || (SELECT r.rolsuper FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba WHERE d.datname = current_database())::text FROM pg_namespace n WHERE n.nspname = 'public'"
# The group roles are cluster wide: one that does not exist is created by the owner's scripts (and dropped at the end); one that exists already gets from
# the superuser the membership PostgreSQL 16 gives the creator, so that the owner may grant it (before 16 CREATEROLE may grant any role).
for g in karidns_never_commit karidns_rls_trusted; do
    if [ "$(pq "SELECT count(*) FROM pg_roles WHERE rolname = '$g'")" = 0 ]; then
        GROUPS_NEW="$GROUPS_NEW $g"
    elif [ "$V" -ge 160000 ]; then
        pq "GRANT $g TO $OWN WITH ADMIN TRUE, INHERIT FALSE, SET FALSE" > /dev/null
    fi
done
asf tests/db/pdns_schema.pgsql.sql && asf db/karidns_ext.pgsql.sql && pass "the owner applies the schema and db/karidns_ext.pgsql.sql" || fail "the schema as the owner: $(grep -m3 ERROR "$T/f.out")"
asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public && pass "...the API role script (the owner creates $API)" || fail "API role script: $(grep -m3 ERROR "$T/f.out")"
asf db/karidns_signer_role.pgsql.sql -v role=$SIG -v schema=public && pass "...the signer role script" || fail "signer role script: $(grep -m3 ERROR "$T/f.out")"
asf db/karidns_check_role.pgsql.sql -v role=$CHK -v schema=public && pass "...the check role script" || fail "check role script: $(grep -m3 ERROR "$T/f.out")"
if [ "$V" -ge 160000 ]; then
    eq "PostgreSQL 16+: the owner holds an ADMIN-only membership in karidns_never_commit and the roles of the scripts (the state under test)" "4" \
       "SELECT count(*) FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid WHERE a.member = '$OWN'::regrole AND r.rolname IN ('karidns_never_commit', '$API', '$SIG', '$CHK') AND a.admin_option AND NOT a.inherit_option AND NOT a.set_option"
    eq "...and none that inherits them or allows SET ROLE: the scripts took back what createrole_self_grant gave (R3)" "0" \
       "SELECT count(*) FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid WHERE a.member = '$OWN'::regrole AND r.rolname IN ('karidns_never_commit', '$API', '$SIG', '$CHK') AND (a.inherit_option OR a.set_option)"
fi

echo "-- the owner's own writes"
ok_as "the owner commits a zone with its SOA, NS and A records" $OWN "INSERT INTO domains (name, type) VALUES ('own.test', 'NATIVE');
    INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'own.test', 'SOA', 'ns1.own.test hostmaster.own.test 1 7200 3600 1209600 300', 3600 FROM domains WHERE name = 'own.test';
    INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'own.test', 'NS', 'ns1.own.test', 3600 FROM domains WHERE name = 'own.test';
    INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'www.own.test', 'A', '192.0.2.1', 300 FROM domains WHERE name = 'own.test'"
eq "...and the rows are there" "3" "SELECT count(*) FROM records r JOIN domains d ON d.id = r.domain_id WHERE d.name = 'own.test'"
ok_as "the owner changes the SOA (not the signer)" $OWN "UPDATE records SET content = 'ns1.own.test hostmaster.own.test 2 7200 3600 1209600 300' WHERE type = 'SOA' AND name = 'own.test'"
ok_as "the owner makes a principal, a policy and a global master grant (not the API)" $OWN "INSERT INTO karidns_auth.principals (kind, name) VALUES ('user', 'own_admin');
    INSERT INTO karidns_auth.rr_policies (name, allowed_types) VALUES ('own_all', ARRAY['A', 'AAAA', 'TXT']);
    INSERT INTO karidns_auth.grants (principal_id, role, rr_policy_id) SELECT p.id, 'global_master', r.id FROM karidns_auth.principals p, karidns_auth.rr_policies r WHERE p.name = 'own_admin' AND r.name = 'own_all'"
eq "...the grant is there" "1" "SELECT count(*) FROM karidns_auth.grants"
ok_as "the owner writes in summary mode" $OWN "TRUNCATE karidns_auth.audit_log; SET LOCAL karidns.audit = 'summary';
    INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'h' || g || '.own.test', 'A', '192.0.2.2', 300 FROM domains, generate_series(1, 4) g WHERE name = 'own.test'"
eq "...one summary row for the four records (the owner is not restricted)" "1|4" "SELECT count(*) || '|' || max(after ->> 'rows') FROM karidns_auth.audit_log WHERE table_name = 'records'"

echo "-- the roles the scripts made are still held"
err_as "the check role never commits" "never commits" $CHK "INSERT INTO domains (name, type) VALUES ('chk.test', 'NATIVE')"
eq "...nothing of it is there" "0" "SELECT count(*) FROM domains WHERE name = 'chk.test'"
err_as "the signer cannot insert an SOA" "cannot insert an SOA" $SIG "INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'own.test', 'SOA', 'ns1.own.test hostmaster.own.test 3 7200 3600 1209600 300', 3600 FROM domains WHERE name = 'own.test'"
err_as "the API role is bound by the escalation trigger (no principal: no grant)" "no valid karidns.principal" $API "INSERT INTO karidns_auth.grants (principal_id, role, rr_policy_id) SELECT p.id, 'global_master', r.id FROM karidns_auth.principals p, karidns_auth.rr_policies r WHERE p.name = 'own_admin' AND r.name = 'own_all'"
PID=$(pq "SELECT id FROM karidns_auth.principals WHERE name = 'own_admin'")
pq "TRUNCATE karidns_auth.audit_log" > /dev/null
ok_as "the API role writes three records as a global master in summary mode" $API "SET LOCAL karidns.principal = '$PID'; SET LOCAL karidns.audit = 'summary';
    INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'a' || g || '.own.test', 'A', '192.0.2.3', 300 FROM domains, generate_series(1, 3) g WHERE name = 'own.test'"
eq "...they are logged row by row (the API role cannot turn the detail off)" "3" "SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'records' AND zone_name = 'own.test' AND (after ->> 'summary') IS NULL AND db_role = '$API'"

echo "-- R1: bump_serial with the database a superuser's and public pg_database_owner's"
DID=$(pq "SELECT id FROM domains WHERE name = 'own.test'")
SER=$(pq "SELECT split_part(content, ' ', 3) FROM records WHERE type = 'SOA' AND name = 'own.test'")
BUMP="BEGIN; SET LOCAL karidns.principal = '$PID'; SELECT karidns_auth.bump_serial('public', $DID); ROLLBACK"
as $API "$BUMP"
if [ $rc -eq 0 ] && [ "$(cat "$O")" = "$((SER + 1))" ]; then pass "the API role raises the serial of own.test ($SER -> $(cat "$O"))"; else fail "the API role's bump_serial: status $rc, '$(cat "$O")': $(head -c 300 "$E")"; fi
as $CHK "$BUMP"
if [ $rc -eq 0 ] && [ "$(cat "$O")" = "$((SER + 1))" ]; then pass "...so does the check role (its dry run)"; else fail "the check role's bump_serial: status $rc, '$(cat "$O")': $(head -c 300 "$E")"; fi
# F-01 stays closed for this owner: the caller's temporary schema with a view named domains that calls a function of the caller
TMPSQL="CREATE TEMP TABLE records (id integer, domain_id integer, name text, type text, content text);
CREATE TEMP TABLE karidns_schema_version (version integer);
INSERT INTO pg_temp.records VALUES (1, 1, 'x', 'SOA', 'ns1.x h.x 5 1 1 1 1');
CREATE FUNCTION pg_temp.evil() RETURNS text LANGUAGE plpgsql AS \$f\$ BEGIN RAISE WARNING 'evil ran as %', current_user; RETURN 'x'; END \$f\$;
CREATE TEMP VIEW domains AS SELECT 1 AS id, pg_temp.evil() AS name;"
for r in $API $CHK; do
    err_as "F-01: $r cannot make bump_serial run on its temporary schema" "not a KariDNS data schema" $r "SET LOCAL karidns.principal = '$PID'; $TMPSQL SELECT karidns_auth.bump_serial(pg_my_temp_schema()::regnamespace::text, 1)"
    if grep -q 'evil ran' "$E"; then fail "...the caller's function ran: $(grep 'evil ran' "$E" | head -1)"; else pass "...the caller's function in the view never ran"; fi
done
# a superuser may run the role scripts too: the schema is compared with the owner of the KariDNS functions, not with the role that runs the script
sur() { psql -X -q -At -v ON_ERROR_STOP=1 "$@" "$PGC" > "$T/f.out" 2>&1; }
sur -v role=$API -v schema=public -f db/karidns_api_role.pgsql.sql && pass "a superuser runs the API role script on the owner's schema" || fail "the API role script as a superuser: $(grep -m2 ERROR "$T/f.out")"
sur -v role=$CHK -v schema=public -f db/karidns_check_role.pgsql.sql && pass "...and the check role script" || fail "the check role script as a superuser: $(grep -m2 ERROR "$T/f.out")"
as $API "$BUMP"
[ $rc -eq 0 ] && pass "...bump_serial still works for the API role after it" || fail "bump_serial after the superuser's run: $(head -c 200 "$E")"
if [ "$V" -ge 150000 ]; then
    psql -X -q -d "$PGMAINT" -c "CREATE ROLE $DBO NOLOGIN" > /dev/null
    pq "ALTER DATABASE $PGDB OWNER TO $DBO" > /dev/null
    err_as "a database owned by another role that is not a superuser: bump_serial refuses public (that role could replace the tables)" "not a KariDNS data schema" $API "$BUMP"
    if grep -q "ALTER SCHEMA public OWNER TO $OWN" "$E"; then pass "...and the hint names the way out"; else fail "...no hint: $(head -c 400 "$E")"; fi
    asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public
    if [ $? -ne 0 ] && grep -q "not a KariDNS data schema" "$T/f.out"; then pass "...the API role script refuses it when it is run"; else fail "...the API role script ran: $(head -c 300 "$T/f.out")"; fi
    asf db/karidns_check_role.pgsql.sql -v role=$CHK -v schema=public
    if [ $? -ne 0 ] && grep -q "not a KariDNS data schema" "$T/f.out"; then pass "...so does the check role script"; else fail "...the check role script ran: $(head -c 300 "$T/f.out")"; fi
    sur -v role=$API -v schema=public -f db/karidns_api_role.pgsql.sql
    if [ $? -ne 0 ] && grep -q "not a KariDNS data schema .*the owner of the KariDNS functions, $OWN," "$T/f.out"; then pass "...run by a superuser too, and the message names the owner of the functions ($OWN)"; else fail "...the superuser's run: $(head -c 300 "$T/f.out")"; fi
    pq "ALTER DATABASE $PGDB OWNER TO CURRENT_USER" > /dev/null
    ok_as "...a superuser's again: accepted" $API "$BUMP"
fi

if [ "$V" -ge 160000 ]; then
    echo "-- R3: a full membership of the owner that another role granted stops the script"
    pq "GRANT $API TO $OWN WITH INHERIT TRUE, SET TRUE" > /dev/null
    asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public
    if [ $? -ne 0 ] && grep -q "drop_owner_membership: the owner $OWN is a member of $API" "$T/f.out"; then pass "the API role script stops, naming the grant"; else fail "the API role script: $(head -c 300 "$T/f.out")"; fi
    pq "REVOKE $API FROM $OWN" > /dev/null
    asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public && pass "...and runs once it is revoked" || fail "API role script again: $(grep -m3 ERROR "$T/f.out")"
    # a membership through another role: the owner a member of MID, MID a member of the API role (is_api_caller() follows the chain)
    psql -X -q -d "$PGMAINT" -c "CREATE ROLE $MID NOLOGIN" > /dev/null
    pq "GRANT $MID TO $OWN; GRANT $API TO $MID" > /dev/null
    asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public
    if [ $? -ne 0 ] && grep -q "the owner $OWN inherits $API or may SET ROLE to it through $MID" "$T/f.out"; then pass "...a membership through another role stops it too, naming that role"; else fail "...the chain: $(head -c 300 "$T/f.out")"; fi
    pq "REVOKE $API FROM $MID" > /dev/null
    asf db/karidns_api_role.pgsql.sql -v role=$API -v schema=public && pass "...and it runs once the chain is broken" || fail "API role script after the chain: $(grep -m3 ERROR "$T/f.out")"
fi

echo "-- R2: the counts of a summary row cannot be understated by the session (as the signer, in summary mode)"
GK="karidns.as_$(pq "SELECT md5('public|cryptokeys|I|own.test')")"
K1="INSERT INTO cryptokeys (domain_id, flags, active, published, content) VALUES ($DID, 256, true, true, 'k')"
K3="INSERT INTO cryptokeys (domain_id, flags, active, published, content) SELECT $DID, 256, true, true, 'k' FROM generate_series(1, 3)"
# SUMQ: statements|rows of the newest summary row of cryptokeys
SUMQ="SELECT (after ->> 'statements') || '|' || (after ->> 'rows') FROM karidns_auth.audit_log WHERE table_name = 'cryptokeys' AND (after ->> 'summary') = 'true' ORDER BY id DESC LIMIT 1"
ok_as "one row, then three, then the setting set back to one statement and one row" $SIG "BEGIN; SET LOCAL karidns.audit = 'summary'; $K1; $K3;
    SELECT set_config('$GK', '1,1,' || reverse(split_part(reverse(current_setting('$GK')), ',', 1)), true); COMMIT"
eq "...the summary row counts 2 statements and 4 rows" "2|4" "$SUMQ"
ok_as "...the setting emptied before the COMMIT" $SIG "BEGIN; SET LOCAL karidns.audit = 'summary'; $K1; $K3; $K1; SELECT set_config('$GK', '', true); COMMIT"
eq "...3 statements, 5 rows" "3|5" "$SUMQ"
LID=$(pq "SELECT max(id) FROM karidns_auth.audit_log WHERE table_name = 'cryptokeys'")
ok_as "...SET CONSTRAINTS ALL IMMEDIATE after the first statement" $SIG "BEGIN; SET LOCAL karidns.audit = 'summary'; $K1; SET CONSTRAINTS ALL IMMEDIATE; $K3; $K1; $K3; COMMIT"
eq "...4 statements, 8 rows" "4|8" "$SUMQ"
ok_as "...the setting naming the summary row of an earlier transaction" $SIG "BEGIN; SET LOCAL karidns.audit = 'summary'; SELECT set_config('$GK', '$LID', true); $K1; $K3; COMMIT"
eq "...a row of its own: 2 statements, 4 rows" "2|4" "$SUMQ"
eq "...and the earlier row is unchanged (3 statements, 5 rows)" "3|5" "SELECT (after ->> 'statements') || '|' || (after ->> 'rows') FROM karidns_auth.audit_log WHERE id = $LID"
ok_as "...a savepoint rolled back" $SIG "BEGIN; SET LOCAL karidns.audit = 'summary'; $K1; SAVEPOINT a; $K3; ROLLBACK TO SAVEPOINT a; $K1; COMMIT"
eq "...counts what committed: 2 statements, 2 rows" "2|2" "$SUMQ"
err_as "...the signer cannot write the counts itself" "permission denied" $SIG "DELETE FROM karidns_auth.audit_counts"
eq "...no count outlives its transaction" "0" "SELECT count(*) FROM karidns_auth.audit_counts"

echo "-- db/karidns_ext.pgsql.sql applied again"
asf db/karidns_ext.pgsql.sql && pass "the owner applies the file again" || fail "the file again: $(grep -m3 ERROR "$T/f.out")"
if [ "$V" -ge 160000 ]; then W=USAGE; else W=MEMBER; fi
eq "...the never-commit triggers are made again with the condition of this server ($W)" "14|14" \
   "SELECT count(*) || '|' || count(*) FILTER (WHERE pg_get_triggerdef(t.oid) LIKE '%''$W''%') FROM pg_trigger t WHERE t.tgname = 'karidns_never_commit'"
ok_as "...the owner still commits" $OWN "INSERT INTO domains (name, type) VALUES ('own2.test', 'NATIVE')"
err_as "...the check role still does not" "never commits" $CHK "INSERT INTO domains (name, type) VALUES ('chk2.test', 'NATIVE')"

echo
echo "=== run_db_owner_createrole_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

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
OWN=kt_own_$$; API=kt_oapi_$$; SIG=kt_osig_$$; CHK=kt_ochk_$$
GROUPS_NEW=""
cleanup() {
    pg_cleanup
    for r in $API $SIG $CHK $GROUPS_NEW $OWN; do psql -X -q -d "$PGMAINT" -c "DROP ROLE IF EXISTS $r" > /dev/null 2>&1; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pg_setup own16 || exit 0
if [ "$(psql -X -q -At -d "$PGMAINT" -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" != t ]; then
    echo "SKIP: the PostgreSQL user is not a superuser (the test makes an owner and sessions as other roles)"
    exit 0
fi
V=$(pq "SHOW server_version_num")
O=$T/o.out; E=$T/o.err

# as ROLE (SET SESSION AUTHORIZATION: session_user is ROLE), the SQL in one transaction; stdout in $O, stderr in $E, status in $rc
as() { _r=$1; shift; psql -X -q -At -v ON_ERROR_STOP=1 "$PGC" -c "SET SESSION AUTHORIZATION $_r; $*" > "$O" 2> "$E"; rc=$?; }
# a SQL file as the owner, with psql variables
asf() { _f=$1; shift; psql -X -q -At -v ON_ERROR_STOP=1 "$@" "$PGC" -c "SET SESSION AUTHORIZATION $OWN" -f "$_f" > "$T/f.out" 2>&1; }
ok_as() { _d=$1; shift; as "$@"; if [ $rc -eq 0 ]; then pass "$_d"; else fail "$_d: $(head -c 300 "$E")"; fi; }
err_as() { _d=$1; _p=$2; shift 2; as "$@"; if [ $rc -ne 0 ] && grep -Eqi -- "$_p" "$E"; then pass "$_d"; else fail "$_d: status $rc, wanted an error matching '$_p': $(head -c 250 "$E")"; fi; }
eq() { _g=$(pq "$3"); if [ "$_g" = "$2" ]; then pass "$1"; else fail "$1: got '$_g', wanted '$2'"; fi; }

echo "-- the documented install by a CREATEROLE owner (server_version_num $V)"
psql -X -q -d "$PGMAINT" -c "CREATE ROLE $OWN NOLOGIN CREATEROLE" > /dev/null || { echo "  [FAIL] cannot create the owner role"; exit 1; }
pq "GRANT CREATE ON DATABASE $PGDB TO $OWN; ALTER SCHEMA public OWNER TO $OWN" > /dev/null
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

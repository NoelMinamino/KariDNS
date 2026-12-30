#!/bin/sh
# run_db_transfer_rules_test.sh - who may transfer a zone of the database changes together with its data (0.8; tests/run_reload_transfer_rules_test.sh has the zones of files and the secondaries).
#
# One transaction deletes a record and lets somebody new in (domainmetadata).  The next IXFR is answered with the whole zone, without that record; another setting that changes with the data keeps the
# differences.  With SQLite3, and with PostgreSQL when a server can be reached (tests/db/pg_lib.sh; RULES_DRIVERS="sqlite3" or "postgresql": only that one).
#
# Needs root (the loader runs as another user).  SKIP without it, and without karidns, dag, karictl, karidns-dbloader or sqlite3.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

[ "$(id -u)" = "0" ] || { echo "SKIP: needs root (the loader runs as another user)"; exit 0; }
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl ./karidns-dbloader; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
id nobody > /dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_dbrules.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; PGUP=""
. "$ROOT/tests/db/pg_lib.sh"
cleanup() {
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    [ -n "$PGUP" ] && pg_cleanup
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILS=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILS=$((FAILS + 1)); }
PORT=$(kari_port 0 $((21000 + $$ % 5000)))
SECRET="ZGItdHJhbnNmZXItcnVsZXMtdGVzdC1rZXktMDAwMDA="
KEY="hmac-sha256:k:$SECRET"
printf 'key "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$SECRET" > "$T/ctl.conf"; chmod 600 "$T/ctl.conf"
ctl() { ./karictl -t 30 -s "$T/ctl.sock" -f "$T/ctl.conf" "$@" 2>&1; }

sql() { if [ "$DRV" = sqlite3 ]; then sqlite3 -cmd ".timeout 5000" "$T/db/r.db" "$1" > /dev/null; else pq "$1" > /dev/null; fi; }
# the statements that make the zone $1 with serial 1, a record that is deleted later, and the metadata $2 $3
zone_sql() {
    _r="INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, "
    echo "INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE');
        $_r name, 'SOA', 'ns1.$1 h.$1 1 3600 600 86400 60', 300 FROM domains WHERE name = '$1'; $_r name, 'NS', 'ns1.$1', 300 FROM domains WHERE name = '$1';
        $_r 'ns1.$1', 'A', '192.0.2.1', 300 FROM domains WHERE name = '$1'; $_r 'gone.$1', 'TXT', '\"deleted\"', 300 FROM domains WHERE name = '$1';
        INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, '$2', '$3' FROM domains WHERE name = '$1';"
}
# ... and a new version of it, with serial $2 instead of $3
next_sql() { echo "UPDATE records SET content = 'ns1.$1 h.$1 $2 3600 600 86400 60' WHERE type = 'SOA' AND name = '$1'; DELETE FROM records WHERE name = 'gone.$1';"; }
meta_sql() { echo "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, '$2', '$3' FROM domains WHERE name = '$1';"; }
ixfr() { ./dag @127.0.0.1 -p "$PORT" "$1" "IXFR=$2" +tcp +nohexdump +time=5 +tries=1 ${3:+-y "$3"} 2>&1; }
has() { # ZONE SERIAL
    i=0
    until ./dag @127.0.0.1 -p "$PORT" "$1" SOA +short +time=1 +tries=1 2>/dev/null | grep -q " $2 3600 "; do
        sleep 0.2; i=$((i + 1))
        [ $i -lt 150 ] || { fail "$1 has no serial $2: $(ctl dbstatus "$1" | head -3) $(tail -3 "$T/srv.log")"; return 1; }
    done
}

for DRV in ${RULES_DRIVERS:-sqlite3 postgresql}; do
    echo "=== $DRV"
    ./karidns-dbloader --drivers | grep -qx "$DRV" || { echo "SKIP: karidns-dbloader has no $DRV driver"; continue; }
    if [ "$DRV" = sqlite3 ]; then
        mkdir "$T/db"
        sqlite3 "$T/db/r.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
        sqlite3 "$T/db/r.db" < db/karidns_ext.sqlite3.sql
        chown -R nobody "$T/db"
        SOURCE="database-file \"$T/db/r.db\"; loader-user \"nobody\";"
    else
        pg_setup dbrules || continue
        PGUP=1
        [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; continue; }
        pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema cannot be made"; continue; }
        pg_conninfo_file "$T/ci"
        SOURCE="conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
    fi
    cp ./karidns-dbloader "$T/loader"; chown 0:0 "$T/loader"; chmod 755 "$T/loader"
    sql "BEGIN; $(zone_sql both.test TSIG-ALLOW-AXFR k) $(zone_sql other.test TSIG-ALLOW-AXFR k) $(zone_sql later.test TSIG-ALLOW-AXFR k) COMMIT;"
    cat > "$T/k.conf" <<EOC
options { port $PORT; pid-file "none"; user "nobody"; group "nobody"; worker-threads 1; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no;
    database { driver $DRV; $SOURCE loader-path "$T/loader"; poll-interval 1; coalesce 100; auto-reload yes; acl-ceiling { any; key "k"; }; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
key "k" { algorithm hmac-sha256; secret "$SECRET"; };
EOC
    rm -f "$T/ctl.sock"
    KARIDNS_NOSYSLOG=1 "$KARIDNS" -f -c "$T/k.conf" > "$T/srv.log" 2>&1 & SRV=$!
    has both.test 1 && has other.test 1 && has later.test 1 || { tail -5 "$T/srv.log"; exit 1; }
    ixfr both.test 1 | grep -q "deleted" && fail "both.test is given to everybody at the start"

    # one transaction: a record is deleted, and everybody may transfer the zone; at other.test the other setting has nothing to do with transfers
    sql "BEGIN; $(next_sql both.test 2) $(meta_sql both.test ALLOW-AXFR-FROM 0.0.0.0/0) $(next_sql other.test 2) $(meta_sql other.test ALLOW-DNSUPDATE-FROM 192.0.2.7) $(next_sql later.test 2) COMMIT;"
    has both.test 2 && has other.test 2 && has later.test 2
    out=$(ixfr both.test 1)
    if echo "$out" | grep -q "deleted"; then fail "who is let in now gets a record that was deleted in the same transaction"
    elif echo "$out" | grep -q "^ns1\.both\.test"; then pass "the rules and the data in one transaction: the whole zone, nothing of before"
    else fail "both.test: no transfer: $(echo "$out" | tail -4)"; fi
    ixfr other.test 1 "$KEY" | grep -q "deleted" && pass "another setting and the data: the difference" || fail "other.test: no difference: $(ixfr other.test 1 "$KEY" | tail -4)"
    # the data first, and the rules a while later: the difference that is there goes too
    ixfr later.test 1 "$KEY" | grep -q "deleted" || fail "later.test: no difference before the change"
    sql "$(meta_sql later.test ALLOW-AXFR-FROM 0.0.0.0/0)"
    i=0; until ixfr later.test 2 | grep -q "SOA" || [ $i -ge 100 ]; do sleep 0.2; i=$((i + 1)); done
    out=$(ixfr later.test 1)
    if echo "$out" | grep -q "deleted"; then fail "later.test: who is let in now gets a record that was deleted before"
    elif echo "$out" | grep -q "^ns1\.later\.test"; then pass "the rules after the data: the whole zone"
    else fail "later.test: no transfer: $(echo "$out" | tail -4)"; fi
    # and a change after that is a difference again
    sql "$(next_sql both.test 3)"
    has both.test 3
    out=$(ixfr both.test 2)
    echo "$out" | grep -q "SOA.* 2 3600" && ! echo "$out" | grep -q "^ns1\." && pass "a change after that is a difference again" || fail "both.test: no difference under the new rules: $(echo "$out" | tail -4)"
    if grep -q "ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer" "$T/srv.log"; then fail "a sanitizer report: $(grep -m1 'Sanitizer\|runtime error:' "$T/srv.log")"; fi
    kari_kill_tree "$SRV"; SRV=""
done
[ $FAILS -eq 0 ] && { echo "ALL PASSED"; exit 0; }
echo "$FAILS FAILED"
exit 1

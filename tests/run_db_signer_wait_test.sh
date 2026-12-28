#!/bin/sh
# run_db_signer_wait_test.sh - the loader waits for the signer (0.6.0 item C, S-5; `database { signer-wait yes; }`), SQLite3.
#
# karidns with options { database { auto-reload yes; } }, the loader run as "nobody".  A zone with the domainmetadata X-KARIDNS-SIGNER=1 is kept
# signed by karidns-signer: a change to it (a record, a serial) must not be served before the signer has signed it, so the loader does not reload
# it because of the change log or a moved serial; it reloads it on a reload request (karictl reload, or the signer's row in karidns_reload_requests).
# Checked:
#   S1  signer-wait yes (the default):
#       - an ordinary zone follows its change at once, the signer's zone keeps the version it has (the old answer), and dbstatus names the zone that waits;
#       - a change that keeps the serial waits as well; two zones wait; the list says "and N more" beyond the first few names (cap);
#       - (0.8) `karictl reload <zone>` and `karictl reload` hold it and say so, `reload <zone> force` and `reload -force` read the zone as it is: the new answer is served and dbstatus stops naming the zone;
#       - a zone that is new to the Backend is read as it is (also with the metadata); a deleted zone leaves the list of waiting zones;
#         with the zone store (DB_STORE=on) it is said: a WARNING in the log, `karictl dbstatus <zone>` ("serving a version the signer has not signed yet"), store.recon.signer.unsigned;
#       - a restart reads the changed zone as it is (it has no state row of the signer; the holds across a restart: run_db_signer_restart_test.sh);
#       - a waiting zone that loses the metadata X-KARIDNS-SIGNER is read as it is at the next batch and leaves the list;
#   S2  signer-wait no: the same change is served by auto reload, nothing waits; karictl reconfig switches between the two;
#   S6  signer-wait no alone (nothing else changes in the configuration or the database) releases the zones that wait (review of 2026-12-11 R1-1); S7: the same with a database that has no karidns_changes
#       (but karidns_zone_state): an ordinary zone follows its serial, the signer's zone waits (with the store: store.recon.signer.held, counted once however many passes name it), with the store
#       a restart keeps it held and reads the change of an ordinary zone made while the server was down; signer-wait no lets it go.  Before the fix (review of 2026-12-11, round 2) the store
#       path sent the stamps of karidns_zone_state, which only the change log moves: no change was ever picked up (auto reload, karictl reload, a restart; only `reload <zone> force`);
#   S4  a reload request that comes before the poll of the loader has read the change rows: the zone does not go on the list afterwards; a later change does;
#   S3  two views (loopback aliases 127.0.0.2 and 127.0.0.3): every view has its own set of waiting zones; a zone of view a that waits does not hold back the
#       same name in view b, an ordinary zone follows in both, and `karictl reload <zone>` clears only the view that has the zone.
#   S5  (the zone store, DB_STORE=on, store-mode copy) the image of a signer's zone is found damaged by the scrub while its copy is in memory (the record is KNOWN):
#       a change that waits for the signer leaves the copy in memory serving (dbstatus: "held there", store.recon.signer.held_in_memory), also after a later batch,
#       until `karictl reload <zone>`.  Before the fix (0.7) the Backend fetched the body of the KNOWN record and served the version the signer had not signed.
#
# Needs root (the server starts as root and drops to nobody, the loader must be root-owned; S3 adds loopback aliases).  SKIP otherwise, and
# when karidns, dag, karictl, karidns-dbloader (SQLite3 driver), zone2sql or the sqlite3 CLI is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER" ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_sigwait.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
stop_server() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
ADDED=""
cleanup() {
    stop_server
    for ip in $ADDED; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
HAVE_ALIASES=1
for ip in 127.0.0.2 127.0.0.3; do
    if ifconfig lo0 2>/dev/null | grep -q "inet $ip " || [ "$(uname -s)" = "Linux" ]; then continue; fi
    if ifconfig lo0 inet "$ip/32" alias 2>/dev/null; then ADDED="$ADDED $ip"; else HAVE_ALIASES=0; fi
done

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

mkdir "$T/db" "$T/z"
chown nobody "$T/db"; chmod 777 "$T/db"
mkzone() {   # mkzone NAME SERIAL WWW-ADDRESS
    cat > "$T/z/$1.zone" <<EOF
\$ORIGIN $1.
\$TTL 300
@ SOA ns1.$1. host.$1. $2 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A $3
EOF
}
DB="$T/db/s.db"
sq() { sqlite3 -cmd ".timeout 10000" "$DB" "$@"; chmod 666 "$DB"* 2>/dev/null; }
newdb() { rm -f "$DB" "$DB-wal" "$DB-shm"; sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null; sqlite3 "$DB" < db/karidns_ext.sqlite3.sql; chmod 666 "$DB"; }
addz() {   # addz NAME SERIAL ADDRESS
    mkzone "$1" "$2" "$3"
    ./tests/db/zone2sql --dialect sqlite3 "$T/z/$1.zone" 2>/dev/null | sqlite3 -cmd ".timeout 10000" "$DB"
    chmod 666 "$DB"*
}
# a signed zone (an NSEC chain, fake signatures) in the presigned layout, with the signer's metadata
addsigned() {   # addsigned NAME SERIAL ADDRESS
    zn=$1
    cat > "$T/z/$zn.zone" <<EOF
\$ORIGIN $zn.
\$TTL 300
@ IN SOA ns1.$zn. host.$zn. $2 3600 600 86400 300
@ IN NS ns1.$zn.
@ IN DNSKEY 257 3 8 AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
@ IN NSEC ns1.$zn. NS SOA RRSIG NSEC DNSKEY
ns1 IN A 192.0.2.1
ns1 IN NSEC www.$zn. A RRSIG NSEC
www IN A $3
www IN NSEC $zn. A RRSIG NSEC
@ IN RRSIG SOA 8 2 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
@ IN RRSIG NS 8 2 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
@ IN RRSIG DNSKEY 8 2 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
@ IN RRSIG NSEC 8 2 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
ns1 IN RRSIG A 8 3 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
ns1 IN RRSIG NSEC 8 3 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
www IN RRSIG A 8 3 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
www IN RRSIG NSEC 8 3 300 20350101000000 20250101000000 12345 $zn. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o
EOF
    ./tests/db/zone2sql --dialect sqlite3 "$T/z/$zn.zone" 2>/dev/null | sqlite3 -cmd ".timeout 10000" "$DB"
    sqlite3 -cmd ".timeout 10000" "$DB" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = '$zn'"
    chmod 666 "$DB"*
}
bump() {   # bump NAME OLD NEW: the serial of the SOA, and the address of www, are changed
    sq "UPDATE records SET content = replace(content, ' $2 3600', ' $3 3600') WHERE type = 'SOA' AND name = '$1'"
}
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf "DATABASE-OPTIONS" [views]
    cat > "$T/s.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT;
    database { driver sqlite3; database-file "$DB"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") db-reload-timeout 10; auto-reload yes; poll-interval ${POLL:-1}; coalesce 300; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
    if [ "${2:-}" = views ]; then
        cat >> "$T/s.conf" <<'EOF'
view "a" { match-clients { 127.0.0.2; }; };
view "b" { match-clients { 127.0.0.3; }; };
EOF
    fi
}
LOG="$T/srv.log"
start_server() {
    : > "$LOG"
    "$KARIDNS" -c "$T/s.conf" -f > "$LOG" 2>&1 &
    SRV=$!
    if kari_wait_log "$LOG" "\[DB\] initial load complete" 30; then pass "the startup batch is complete"; else fail "no 'initial load complete' line"; sed 's/^/         /' "$LOG" | tail -20; fi
}
SRCB=""
qa() { ./dag @127.0.0.1 -p $PORT ${SRCB:+-b $SRCB} "$1" A +short +nohexdump 2>/dev/null; }
wait_ans() {   # wait_ans NAME EXPECTED SECONDS
    i=0
    while kari_poll i $(($3 * 10)) $(($3 + 60)); do
        [ "$(qa "$1")" = "$2" ] && return 0
        sleep 0.1; i=$((i + 1))
    done
    return 1
}
check_ans() { got=$(qa "$3"); [ "$got" = "$2" ] && pass "$1" || fail "$1 (got '$got', want '$2')"; }
dbst() { $KCTL -t 5 dbstatus "$@" 2>&1; }
wait_dbst() {   # wait_dbst PATTERN SECONDS
    i=0
    while kari_poll i $(($2 * 10)) $(($2 + 60)); do dbst | grep -q -- "$1" && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
none_waits() { i=0; while kari_poll i $(($1 * 10)) $(($1 + 60)); do dbst | grep -q "waiting for the signer" || return 0; sleep 0.1; i=$((i + 1)); done; return 1; }
nowait() { ! dbst | grep -q "waiting for the signer"; }
setwww() { sq "UPDATE records SET content = '$2' WHERE name = 'www.$1' AND type = 'A'"; }   # setwww ZONE ADDRESS
sfk() { $KCTL -t 5 store -k 2>/dev/null | sed -n "s/^$1=//p" | head -1; }   # sfk KEY: a value of `karictl -t 5 store -k`
# 0.7 signer-wait with the zone store: a zone of the signer that has no signed version here (new to the Backend) is served as it is, and that is said (a WARNING, dbstatus, the counter)
check_unsigned() {   # check_unsigned ZONE
    [ "${DB_STORE:-}" = on ] || return 0
    if kari_wait_log "$LOG" "zone '$1\.' .*signer-wait: .*a version the signer has not signed yet" 5; then pass "store: a WARNING says that $1 is served with a version the signer has not signed yet"
    else fail "store: no WARNING about the unsigned version of $1"; grep -i "signer" "$LOG" | tail -5 | sed 's/^/         /'; fi
    dbst "$1" | grep -q "serving a version the signer has not signed yet" && pass "store: karictl dbstatus $1 says so" || { fail "store: karictl dbstatus $1 does not say so"; dbst "$1" | sed 's/^/         /'; }
    n=$(sfk store.recon.signer.unsigned)
    [ "${n:-0}" -ge 1 ] 2>/dev/null && pass "store: store.recon.signer.unsigned=$n" || fail "store: store.recon.signer.unsigned='$n'"
}
# damage_image DIR ZONE: one byte of the image of ZONE in the segment files of the zone store DIR (the scrub finds it)
damage_image() {
    perl -e 'my ($d, $z) = @ARGV; for my $seg (glob("$d/seg.*")) { open(my $h, "+<:raw", $seg) or next; local $/; my $b = <$h>; my $p = index($b, "www.$z"); next if $p < 0; seek($h, $p + 3, 0); print $h "#"; close $h; exit 0; } exit 1;' "$1" "$2"
}

# ================================================================ S1
echo "== S1: signer-wait yes (the default)"
newdb
addz plain.test 10 192.0.2.10
addsigned sg.test 1 192.0.2.20
addsigned sg2.test 1 192.0.2.30
conf ""
start_server
check_ans "the signer's zone is served" "192.0.2.20" www.sg.test
nowait && pass "dbstatus: nothing waits for the signer" || { fail "dbstatus names a waiting zone at the start"; dbst | sed 's/^/         /'; }

sq "UPDATE records SET content = '192.0.2.21' WHERE name = 'www.sg.test' AND type = 'A'"
bump sg.test 1 2
sq "UPDATE records SET content = '192.0.2.11' WHERE name = 'www.plain.test'"
if wait_ans www.plain.test 192.0.2.11 8; then pass "an ordinary zone follows its change by auto reload"; else fail "the ordinary zone was not reloaded"; fi
sleep 2
check_ans "the signer's zone keeps the version it has (a changed record, a new serial)" "192.0.2.20" www.sg.test
wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "dbstatus: 1 zone waits for the signer, by name" || { fail "dbstatus does not name the waiting zone"; dbst | sed 's/^/         /'; }
dbst | grep -q "pending changes 0" && pass "...and the change log is read up to date (pending changes 0)" || fail "pending changes"

sq "UPDATE records SET content = '192.0.2.31' WHERE name = 'www.sg2.test' AND type = 'A'"
sleep 3
check_ans "a change that keeps the serial waits as well" "192.0.2.30" www.sg2.test
wait_dbst "^    waiting for the signer: 2 zone(s): sg.test, sg2.test$" 60 && pass "dbstatus: 2 zones wait" || { fail "dbstatus after the second zone"; dbst | sed 's/^/         /'; }
sq "UPDATE records SET content = '192.0.2.12' WHERE name = 'www.plain.test'"
wait_ans www.plain.test 192.0.2.12 8 && pass "...an ordinary zone still follows" || fail "the ordinary zone does not follow any more"
grep -q "(auto) sent" "$LOG" && pass "log: the batches are auto batches" || fail "no auto batch in the log"

OUT=$($KCTL reload sg.test 2>&1); RC=$?
printf '%s\n' "$OUT" | grep -q "^OK zone sg.test.*: held for the signer: " && [ $RC -eq 0 ] && pass "karictl reload sg.test: $OUT" || fail "reload sg.test: rc $RC '$OUT'"
sleep 1
check_ans "...and the signed version keeps serving" "192.0.2.20" www.sg.test
OUT=$($KCTL reload sg.test force 2>&1); RC=$?
printf '%s\n' "$OUT" | grep -q "^OK zone sg.test" && [ $RC -eq 0 ] && pass "karictl reload sg.test force: $OUT" || fail "reload sg.test force: rc $RC '$OUT'"
if wait_ans www.sg.test 192.0.2.21 8; then pass "force reads the zone as it is: the new answer is served"; else fail "reload sg.test: the change is not served"; fi
wait_dbst "^    waiting for the signer: 1 zone(s): sg2.test$" 60 && pass "dbstatus: only sg2.test waits now" || { fail "dbstatus after the reload of sg.test"; dbst | sed 's/^/         /'; }
check_ans "...sg2.test still has the old answer" "192.0.2.30" www.sg2.test
OUT=$($KCTL reload 2>&1); RC=$?
printf '%s\n' "$OUT" | grep -q "^OK.*; 1 zone(s) held for the signer" && [ $RC -eq 0 ] && pass "karictl reload (every zone): $OUT" || fail "reload: rc $RC '$OUT'"
sleep 2
check_ans "...and the signed version of sg2.test keeps serving" "192.0.2.30" www.sg2.test
wait_dbst "^    waiting for the signer: 1 zone(s): sg2.test$" 60 && pass "...and dbstatus names it still" || { fail "dbstatus after the reload"; dbst | sed 's/^/         /'; }
OUT=$($KCTL reload -force 2>&1); RC=$?
[ $RC -eq 0 ] && pass "karictl reload -force: $OUT" || fail "reload -force: rc $RC '$OUT'"
if wait_ans www.sg2.test 192.0.2.31 8; then pass "reload -force reads it as it is"; else fail "reload: sg2.test not served"; fi
none_waits 10 && pass "dbstatus: nothing waits any more" || fail "dbstatus still names a zone"

echo "== S1: new zones, deleted zones, a restart"
addsigned sg3.test 1 192.0.2.40
if wait_ans www.sg3.test 192.0.2.40 8; then pass "a signer's zone that is new to the Backend is read as it is"; else fail "the new signed zone is not served"; fi
nowait && pass "...and nothing waits" || fail "a new zone waits"
check_unsigned sg3.test
sq "UPDATE records SET content = '192.0.2.41' WHERE name = 'www.sg3.test' AND type = 'A'"
wait_dbst "^    waiting for the signer: 1 zone(s): sg3.test$" 60 && pass "a change of it waits" || { fail "sg3.test does not wait"; dbst | sed 's/^/         /'; }
sq "DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'sg3.test'); DELETE FROM domainmetadata WHERE domain_id = (SELECT id FROM domains WHERE name = 'sg3.test'); DELETE FROM domains WHERE name = 'sg3.test'"
sq "UPDATE records SET content = '192.0.2.13' WHERE name = 'www.plain.test'"
wait_ans www.plain.test 192.0.2.13 8 && pass "a deleted zone: the next batch runs" || fail "no batch after the delete"
none_waits 10 && pass "...and the deleted zone left the list of waiting zones" || { fail "the deleted zone still waits"; dbst | sed 's/^/         /'; }
sq "UPDATE records SET content = '192.0.2.22' WHERE name = 'www.sg.test' AND type = 'A'"
sleep 3
check_ans "waiting again" "192.0.2.21" www.sg.test
stop_server
start_server
# (the zone has no row in karidns_signer_state, so the loader does not take it for one that waits (0.7 (d): run_db_signer_restart_test.sh); with the store the held version is let go at the end of the first batch and read in the background; bounded wait in both modes)
if wait_ans www.sg.test 192.0.2.22 10; then pass "a restart reads the changed zone as it is (the full comparison of the start; the store: the held version is fetched)"; else fail "a restart: got '$(qa www.sg.test)', want 192.0.2.22"; dbst | sed 's/^/         /'; fi
nowait && pass "...and nothing waits after the restart" || fail "waiting zones after the restart"

# ================================================================ S2
echo "== S2: signer-wait no"
conf "signer-wait no;"
$KCTL reconfig > /dev/null 2>&1
sleep 2
sq "UPDATE records SET content = '192.0.2.23' WHERE name = 'www.sg.test' AND type = 'A'"
if wait_ans www.sg.test 192.0.2.23 8; then pass "signer-wait no: the change of the signer's zone is picked up by auto reload"; else fail "signer-wait no: not picked up"; fi
nowait && pass "...and nothing waits" || fail "a zone waits with signer-wait no"
conf ""
$KCTL reconfig > /dev/null 2>&1
sleep 2
sq "UPDATE records SET content = '192.0.2.24' WHERE name = 'www.sg.test' AND type = 'A'"
sleep 3.5
check_ans "reconfig back to the default: the zone waits again" "192.0.2.23" www.sg.test
wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "dbstatus names it" || { fail "dbstatus after the reconfig"; dbst | sed 's/^/         /'; }

echo "== S1: a waiting zone that loses X-KARIDNS-SIGNER"
wait_dbst "^    waiting for the signer: 1 zone(s): sg.test$" 60 && pass "sg.test waits (served 192.0.2.23, the database has 192.0.2.24)" || { fail "sg.test does not wait"; dbst | sed 's/^/         /'; }
sq "DELETE FROM domainmetadata WHERE kind = 'X-KARIDNS-SIGNER' AND domain_id = (SELECT id FROM domains WHERE name = 'sg.test')"
if wait_ans www.sg.test 192.0.2.24 8; then pass "without the metadata the zone is no signer's: the next batch reads it as it is"; else fail "the zone that lost the metadata is still held back"; dbst | sed 's/^/         /'; fi
none_waits 10 && pass "...and it left the list of waiting zones" || { fail "the zone is still on the list of waiting zones"; dbst | sed 's/^/         /'; }
sq "UPDATE records SET content = '192.0.2.25' WHERE name = 'www.sg.test' AND type = 'A'"
if wait_ans www.sg.test 192.0.2.25 8; then pass "...and its changes are served at once"; else fail "a change of the zone without the metadata is not served"; fi
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains WHERE name = 'sg.test'"
sleep 3
$KCTL reload -force > /dev/null 2>&1
sleep 1

echo "== S1: the names are capped"
$KCTL reload -force > /dev/null 2>&1
wait_ans www.sg.test 192.0.2.25 8 && pass "reload of every zone" || fail "reload"
n=1; while [ $n -le 8 ]; do addsigned c$n.test 1 192.0.2.5$n; n=$((n + 1)); done
bad=""      # (each zone is served with its first version before it is changed: a body that is read later than the change would be the changed one)
n=1; while [ $n -le 8 ]; do wait_ans www.c$n.test 192.0.2.5$n 30 || bad="$bad c$n.test:$(qa www.c$n.test)"; n=$((n + 1)); done
[ -z "$bad" ] && pass "eight new zones are served" || fail "new zones are not served:$bad"
n=1; while [ $n -le 8 ]; do sq "UPDATE records SET content = '192.0.2.6$n' WHERE name = 'www.c$n.test' AND type = 'A'"; n=$((n + 1)); done
wait_dbst "^    waiting for the signer: 8 zone(s): c1.test, c2.test, c3.test, c4.test, c5.test, c6.test, and 2 more$" 60 && pass "dbstatus: 8 zones wait; six names and 'and 2 more'" || { fail "the capped list"; dbst | sed 's/^/         /'; }
check_ans "...none of them is served changed" "192.0.2.51" www.c1.test
$KCTL reload -force > /dev/null 2>&1
wait_ans www.c8.test 192.0.2.68 8 && pass "a reload of every zone serves them" || fail "reload after the cap"

echo "== S6: signer-wait no alone releases the zones that wait (review of 2026-12-11 R1-1: only a change of the sources made a pass, so the zone kept the old signed version until the database changed again)"
addsigned sg6.test 1 192.0.2.80
wait_ans www.sg6.test 192.0.2.80 10 && pass "sg6.test is served" || fail "sg6.test is not served (got '$(qa www.sg6.test)')"
setwww sg6.test 192.0.2.81
wait_dbst "^    waiting for the signer: 1 zone(s): sg6.test$" 60 && pass "its change waits for the signer" || { fail "sg6.test does not wait"; dbst | sed 's/^/         /'; }
sleep 1
check_ans "...and the signed version keeps serving" "192.0.2.80" www.sg6.test
conf "signer-wait no;"
$KCTL reconfig > /dev/null 2>&1
if wait_ans www.sg6.test 192.0.2.81 10; then pass "signer-wait no, and no change of the database: the held zone is read as it is"; else fail "signer-wait no: the held zone is still held (got '$(qa www.sg6.test)')"; dbst | sed 's/^/         /'; fi
i=0; while kari_poll i 300 && ! nowait; do sleep 0.1; i=$((i + 1)); done
nowait && pass "...and nothing waits" || { fail "a zone still waits after signer-wait no"; dbst | sed 's/^/         /'; }

echo "== S7: a database that has no karidns_changes (every change is a pass, zones are compared by serial); signer-wait no alone lets the held zone go (R1-1)"
stop_server
newdb
addz plain.test 10 192.0.2.10
addsigned sg7.test 1 192.0.2.90
sq "SELECT 'DROP TRIGGER ' || name || ';' FROM sqlite_master WHERE type = 'trigger' AND (name LIKE 'karidns_trg_%' OR name LIKE 'karidns_changes_%')" | sqlite3 -cmd ".timeout 10000" "$DB"
sq "DROP TABLE karidns_changes"
conf ""
start_server
check_ans "sg7.test is served" "192.0.2.90" www.sg7.test
nbatch() { grep -c "\[DB\] batch [0-9]* complete" "$LOG"; }
wait_batch() {   # wait_batch COUNT SECONDS: a batch after the COUNT ones before is complete (the Backend applied its pass)
    i=0; while kari_poll i $(($2 * 10)) $(($2 + 60)) && [ "$(nbatch)" -le "$1" ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(nbatch)" -gt "$1" ]
}
# (review of 2026-12-11, round 2: with the zone store the pass sent the stamps of karidns_zone_state, which only the change log moves, and every zone was "unchanged")
setwww plain.test 192.0.2.11
bump plain.test 10 11
if wait_ans www.plain.test 192.0.2.11 10; then pass "no change log: the serial bump of an ordinary zone is served"
else fail "no change log: the serial bump of an ordinary zone is not served (got '$(qa www.plain.test)')"; dbst | sed 's/^/         /'; grep "\[DB\]\|karidns_changes" "$LOG" | tail -8 | sed 's/^/         /'; fi
sq "INSERT INTO karidns_signer_state (domain_id, signed_serial) SELECT id, 1 FROM domains WHERE name = 'sg7.test'"
setwww sg7.test 192.0.2.91
bump sg7.test 1 2          # (no change log: a change is found by the serial)
wait_dbst "^    waiting for the signer: 1 zone(s): sg7.test$" 60 && pass "its change waits for the signer (the signer's state says so)" || { fail "sg7.test does not wait"; dbst | sed 's/^/         /'; }
sleep 1
check_ans "...and the signed version keeps serving" "192.0.2.90" www.sg7.test
if [ "${DB_STORE:-}" = on ]; then
    i=0; while kari_poll i 300 && ! [ "$(sfk store.recon.signer.held)" -ge 1 ] 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    h1=$(sfk store.recon.signer.held)
    [ "${h1:-0}" -ge 1 ] 2>/dev/null && pass "store: the Backend holds it (store.recon.signer.held=$h1)" || { fail "store: store.recon.signer.held='$h1' (the zone is not held by the store)"; dbst sg7.test | sed 's/^/         /'; }
    nb=$(nbatch)
    setwww plain.test 192.0.2.12
    bump plain.test 11 12
    wait_ans www.plain.test 192.0.2.12 10 && pass "a later pass (an ordinary zone follows)" || fail "no later pass (got '$(qa www.plain.test)')"
    wait_batch "$nb" 10 || fail "no '[DB] batch ... complete' after the change of plain.test ($(nbatch) batches, $nb before)"
    h2=$(sfk store.recon.signer.held)
    [ "$h2" = "$h1" ] && pass "store: the pass that names sg7.test again does not hold it again (store.recon.signer.held=$h2)" || fail "store: store.recon.signer.held went from '$h1' to '$h2' (the held record was held again)"
    check_ans "...and sg7.test keeps the signed version" "192.0.2.90" www.sg7.test
    stop_server
    setwww plain.test 192.0.2.13
    bump plain.test 12 13
    start_server
    if wait_ans www.plain.test 192.0.2.13 10; then pass "store: a restart reads the change of an ordinary zone made while the server was down"
    else fail "store: after a restart the ordinary zone is not read (got '$(qa www.plain.test)')"; dbst | sed 's/^/         /'; fi
    wait_dbst "^    waiting for the signer: 1 zone(s): sg7.test$" 60 && pass "store: after the restart sg7.test still waits" || { fail "store: sg7.test does not wait after the restart"; dbst | sed 's/^/         /'; }
    # (the hold of before the start is carried until the first batch ends: only an entry with the flag of that batch keeps it; one without lets it go at BATCH_END and the body is read)
    wait_batch 0 10 || fail "no '[DB] batch ... complete' after the restart"
    sleep 1                # (a check that something must not happen: the window for the body read after a hold that was let go)
    check_ans "store: ...and the restart keeps it held (the signed version)" "192.0.2.90" www.sg7.test
    i=0; while kari_poll i 300 && ! [ "$(sfk store.recon.signer.carried)" -ge 1 ] 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    hc=$(sfk store.recon.signer.carried)
    [ "${hc:-0}" -ge 1 ] 2>/dev/null && pass "store: the start pass named it with the hold flag (store.recon.signer.carried=$hc)" \
        || { fail "store: the hold of before the restart was not confirmed by the start pass (store.recon.signer.carried='$hc', held='$(sfk store.recon.signer.held)')"; dbst sg7.test | sed 's/^/         /'; }
fi
conf "signer-wait no;"
$KCTL reconfig > /dev/null 2>&1
if wait_ans www.sg7.test 192.0.2.91 10; then pass "signer-wait no, no change log: the held zone is read as it is"; else fail "signer-wait no (no change log): the held zone is still held (got '$(qa www.sg7.test)')"; dbst | sed 's/^/         /'; fi
i=0; while kari_poll i 300 && ! nowait; do sleep 0.1; i=$((i + 1)); done
nowait && pass "...and nothing waits" || { fail "a zone still waits after signer-wait no (no change log)"; dbst | sed 's/^/         /'; }

stop_server

# ================================================================ S3
echo "== S3: two views, every view has its own waiting set"
if [ "$HAVE_ALIASES" != 1 ]; then
    echo "  SKIP: cannot add the loopback aliases 127.0.0.2 and 127.0.0.3"
else
    newdb
    addz plain.test 10 192.0.2.10
    addsigned va.test 1 192.0.2.20
    addsigned vb.test 1 192.0.2.30
    sq "INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'a' FROM domains WHERE name = 'va.test'; INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'b' FROM domains WHERE name = 'vb.test'"
    conf "" views
    start_server
    vwait() {   # vwait VIEW PATTERN SECONDS: the "waiting for the signer" line of the block of a view
        i=0
        while kari_poll i $(($3 * 10)) $(($3 + 60)); do
            dbst | awk -v v="$1" 'index($0, "  view " v ":") == 1 { f = 1; next } /^  view / { f = 0 } /^[^ ]/ { f = 0 } f' | grep -q -- "$2" && return 0
            sleep 0.1; i=$((i + 1))
        done
        return 1
    }
    vnone() { ! dbst | awk -v v="$1" 'index($0, "  view " v ":") == 1 { f = 1; next } /^  view / { f = 0 } /^[^ ]/ { f = 0 } f' | grep -q "waiting for the signer"; }
    # the first queries after the start may go unanswered on a slow host (the coverage build in CI): wait for the answer
    SRCB=127.0.0.2; wait_ans www.va.test 192.0.2.20 10 && pass "view a serves its signer zone" || fail "view a serves its signer zone (got '$(qa www.va.test)', want '192.0.2.20')"
    SRCB=127.0.0.3; wait_ans www.vb.test 192.0.2.30 10 && pass "view b serves its signer zone" || fail "view b serves its signer zone (got '$(qa www.vb.test)', want '192.0.2.30')"
    sq "UPDATE records SET content = '192.0.2.21' WHERE name = 'www.va.test' AND type = 'A'"
    sq "UPDATE records SET content = '192.0.2.11' WHERE name = 'www.plain.test'"
    SRCB=127.0.0.2; wait_ans www.plain.test 192.0.2.11 8 && pass "an ordinary zone follows in view a" || fail "plain.test in view a"
    SRCB=127.0.0.3; wait_ans www.plain.test 192.0.2.11 8 && pass "...and in view b" || fail "plain.test in view b"
    SRCB=127.0.0.2; sleep 1.5; check_ans "the signer's zone of view a keeps its version" "192.0.2.20" www.va.test
    vwait a "waiting for the signer: 1 zone(s): va.test$" 6 && pass "dbstatus: view a names va.test" || { fail "view a does not name va.test"; dbst | sed 's/^/         /'; }
    vnone b && pass "...view b has nothing waiting" || { fail "view b waits for something"; dbst | sed 's/^/         /'; }
    sq "UPDATE records SET content = '192.0.2.31' WHERE name = 'www.vb.test' AND type = 'A'"
    vwait b "waiting for the signer: 1 zone(s): vb.test$" 8 && pass "dbstatus: view b names vb.test (and only that)" || { fail "view b does not name vb.test"; dbst | sed 's/^/         /'; }
    vwait a "waiting for the signer: 1 zone(s): va.test$" 2 && pass "...view a still names va.test only" || { fail "view a changed its list"; dbst | sed 's/^/         /'; }
    OUT=$($KCTL reload va.test force 2>&1)
    SRCB=127.0.0.2
    if wait_ans www.va.test 192.0.2.21 8; then pass "karictl reload va.test force: view a serves the new answer"; else fail "reload va.test: not served ($OUT)"; fi
    vnone a && pass "...view a stops waiting" || { fail "view a still waits"; dbst | sed 's/^/         /'; }
    vwait b "waiting for the signer: 1 zone(s): vb.test$" 2 && pass "...view b still waits for vb.test" || { fail "view b lost vb.test"; dbst | sed 's/^/         /'; }
    SRCB=127.0.0.3; check_ans "...and serves the old answer of vb.test" "192.0.2.30" www.vb.test
    SRCB=""
fi

# ================================================================ S4
# The signer writes the zone and asks for the reload at once: the request comes before the poll of the loader has read the change rows.  The reload reads the zone
# as it is, so those rows are in what it read; when the poll reaches them they must not put the zone on the list again.  (A poll interval of 6 s makes it certain
# that the poll is later than the request.)  A change made after the reload is a change.
echo "== S4: a reload request that comes before the poll has read the change rows"
stop_server
POLL=6
newdb
addsigned sg4.test 1 192.0.2.20
addsigned sg4b.test 1 192.0.2.30
conf ""
start_server
sleep 7
sq "UPDATE records SET content = '192.0.2.21' WHERE name = 'www.sg4.test' AND type = 'A'"
bump sg4.test 1 2
$KCTL reload sg4.test > /dev/null 2>&1
wait_ans www.sg4.test 192.0.2.21 8 && pass "the reload request serves the change at once" || fail "the reload request did not serve the change"
sleep 9
nowait && pass "the poll of the loader has read the rows of the change: sg4.test does not wait" || { fail "sg4.test is on the list of the zones that wait for the signer"; dbst | sed 's/^/         /'; }
sq "UPDATE records SET content = '192.0.2.22' WHERE name = 'www.sg4.test' AND type = 'A'"
wait_dbst "^    waiting for the signer: 1 zone(s): sg4.test$" 60 && pass "a change after the reload is a change: sg4.test waits" || { fail "a change after the reload is not noticed"; dbst | sed 's/^/         /'; }
check_ans "...and is not served" "192.0.2.21" www.sg4.test
$KCTL reload sg4.test force > /dev/null 2>&1
wait_ans www.sg4.test 192.0.2.22 8 && pass "...until a reload with force" || fail "the second reload request did not serve the change"
sleep 9
nowait && pass "...and then the list is empty again" || { fail "the list is not empty after the second reload"; dbst | sed 's/^/         /'; }
# a deleted zone loses its mark: a zone of the same name that is created again waits for the signer like any other
sq "DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'sg4b.test'); DELETE FROM domainmetadata WHERE domain_id = (SELECT id FROM domains WHERE name = 'sg4b.test'); DELETE FROM domains WHERE name = 'sg4b.test'"
sleep 8
nowait && pass "a deleted zone is not on the list" || fail "a deleted zone is on the list"
POLL=1
stop_server


# ================================================================ S5 (the zone store)
# 0.7: the image of a signer's zone is lost (the scrub finds it damaged) while its copy is in memory (store-mode copy): the record is KNOWN.  A change of the zone
# that waits for the signer must leave the copy in memory serving; before the fix the Backend asked for the body of a KNOWN record and served the version the
# signer had not signed.
if [ "${DB_STORE:-}" = on ]; then
    echo "== S5 (the zone store): a signer's zone whose image is lost while its copy is in memory"
    stop_server
    rm -rf "$T/store"
    COALESCE=300
    newdb
    addz plain.test 10 192.0.2.10
    addsigned sl.test 1 192.0.2.70
    conf "store-mode copy; store-scrub-interval off;"
    start_server
    wait_ans www.sl.test 192.0.2.70 10 && pass "sl.test is served (a copy of its image is in memory)" || fail "sl.test is not served (got '$(qa www.sl.test)')"
    damage_image "$T/store" sl.test && pass "a byte of the image of sl.test was damaged" || fail "no image of sl.test in the segments"
    $KCTL store scrub start 2>&1 | grep -q '^OK' && pass "karictl store scrub start" || fail "karictl store scrub start failed"
    i=0; while kari_poll i 300 && ! [ "$(sfk store.scrub.bad_images)" -ge 1 ] 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ "$(sfk store.scrub.bad_images)" -ge 1 ] 2>/dev/null && pass "the scrub found the damaged image (store.scrub.bad_images=$(sfk store.scrub.bad_images))" || fail "the scrub did not find the damage: bad_images='$(sfk store.scrub.bad_images)' passes='$(sfk store.scrub.passes)'"
    check_ans "the copy in memory keeps serving" "192.0.2.70" www.sl.test
    setwww sl.test 192.0.2.71
    wait_dbst "^    waiting for the signer: 1 zone(s): sl.test$" 60 && pass "the change of sl.test waits for the signer" || { fail "sl.test does not wait"; dbst | sed 's/^/         /'; }
    sleep 2
    check_ans "the signer's zone whose image is gone keeps serving the version in memory, not the one the signer has not signed" "192.0.2.70" www.sl.test
    dbst sl.test | grep -q "the version in memory (held there) keeps serving" && pass "karictl dbstatus sl.test: the version in memory is held" || { fail "dbstatus sl.test"; dbst sl.test | sed 's/^/         /'; }
    n=$(sfk store.recon.signer.held_in_memory); [ "${n:-0}" -ge 1 ] 2>/dev/null && pass "store.recon.signer.held_in_memory=$n" || fail "store.recon.signer.held_in_memory='$n'"
    setwww plain.test 192.0.2.14
    wait_ans www.plain.test 192.0.2.14 8 && pass "a later batch runs (an ordinary zone follows)" || fail "no later batch"
    check_ans "...and sl.test still keeps the version in memory" "192.0.2.70" www.sl.test
    OUT=$($KCTL reload sl.test force 2>&1)
    wait_ans www.sl.test 192.0.2.71 8 && pass "karictl reload sl.test force: the new version is served" || { fail "reload sl.test: got '$(qa www.sl.test)' ($OUT)"; dbst sl.test | sed 's/^/         /'; }
    i=0; while kari_poll i 300 && dbst sl.test | grep -q "signer-wait"; do sleep 0.1; i=$((i + 1)); done
    dbst sl.test | grep -q "signer-wait" && { fail "dbstatus sl.test still names signer-wait after the release"; dbst sl.test | sed 's/^/         /'; } || pass "...and dbstatus sl.test has nothing about signer-wait any more"
    stop_server
fi


if grep -q "killed by signal\|AddressSanitizer\|ThreadSanitizer" "$LOG"; then fail "the loader crashed"; grep -E "killed by signal|Sanitizer|#[0-9] " "$LOG" | head -12 | sed 's/^/         /'; fi

echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_db_signer_wait_test: all $PASS checks passed ==="; exit 0; fi
echo "=== run_db_signer_wait_test: $FAILS check(s) FAILED ($PASS passed) ==="
exit 1

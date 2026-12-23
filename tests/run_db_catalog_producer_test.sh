#!/bin/sh
# run_db_catalog_producer_test.sh - a catalog zone made from the database (0.8 A10, RFC 9432), with the real karidns, the real karidns-dbloader and SQLite3.
#
# The server S has a database with the PRODUCER zone cat.test (and cat2.test) and members (domains.catalog); tests/mock_notify_sink.pl is a secondary at 127.0.0.2 (ALSO-NOTIFY).
#   - the catalog as AXFR serves it: SOA and NS of the database, `version` TXT "2", one PTR for each MASTER member (the node names are computed here, by a Perl SHA-1 / base32hex that has nothing in common with the C
#     code: the rule PowerDNS 5.1.4 uses), `coo` and `group` of domains.options (groups sorted, no duplicate), a PRODUCER member with the group pdns-member-catalog; a NATIVE member, a member of another
#     catalog, a member without an SOA and the catalog's own `version` / `zones` rows are not in it
#   - a member added in the database (auto reload): the serial is above the old one (RFC 1982), the NOTIFY is sent, IXFR from the old serial is exactly the one PTR that came; a member that left (catalog NULL), a
#     member that moved to the other catalog (both catalogs change), a property that changed (coo), a member deleted, a member whose type becomes NATIVE (it leaves the list)
#   - nothing changed (karictl reload, an unrelated zone changing): the serial stays and no NOTIFY is sent
#   - a domains.catalog with upper-case letters is not found (the members are looked up by the lower-case value, Q1: the index of the column is used); karicheck says so
#   - a PRODUCER zone with PRESIGNED metadata or cryptokeys is refused, not served unsigned (Q3)
#   - a catalog of 1000 members or more is put off in an auto batch only (H2): karictl reload and a view with auto-reload no make it at once; a change that was put off when the loader was killed is made after
#     the loader started again (H1)
#   - a unique id that is no label leaves the member out, the catalog stays valid (a broken options text too)
#   - a catalog whose SOA serial in the database is ahead of the clock (2026121901): the serial moves up by one with each change, never goes back
#   - a restart of the server (and, with the store, of the loader alone): the catalog is the same, the serial does not go back
# With DB_STORE=on (run_db_catalog_producer_store_test.sh) the server has `store "<dir>";` (the store protocol: stamps with the member list in them, CHANGES, FETCH_REQ with the serial the Backend has).
# Needs root (the loader runs as nobody, loopback alias 127.0.0.2).  SKIP otherwise, and when a binary, the sqlite3 CLI or perl is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user, a loopback alias)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
BACKEND=${DB_BACKEND:-sqlite3}                        # postgresql: run_db_catalog_producer_pg_test.sh
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
perl -MIO::Socket::IP -MDigest::SHA -MMIME::Base64 -e 1 2>/dev/null || { echo "SKIP: perl modules IO::Socket::IP, Digest::SHA, MIME::Base64 missing"; exit 0; }
if [ "$BACKEND" = sqlite3 ]; then
    command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
    "$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
else
    "$LOADER" --drivers | grep -qx postgresql || { echo "SKIP: $LOADER has no PostgreSQL driver"; exit 0; }
fi
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_catprod.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SINK=""; ALIASES=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() {
    if [ "${FAILS:-0}" -ne 0 ]; then echo "--- server log"; grep -E "DB|Catalog|catalog|ERR|WARN" "$T/s.log" 2>/dev/null | tail -25 | cut -c1-260; fi
    [ -n "$SINK" ] && kari_kill_tree $SINK
    stop_srv
    [ "$BACKEND" = postgresql ] && pg_cleanup
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
STORE=off; [ "${DB_STORE:-}" = on ] && STORE=on
as_pg_or_plain() { if [ "$BACKEND" = postgresql ]; then as_pg "$@"; else "$@"; fi; }

ifconfig lo0 2>/dev/null | grep -q "inet 127.0.0.2 " || {
    if ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null || ifconfig lo inet 127.0.0.2/32 alias 2>/dev/null; then ALIASES="127.0.0.2"
    else echo "SKIP: loopback alias 127.0.0.2 is not configured (ifconfig lo0 inet 127.0.0.2/32 alias)"; exit 0; fi
}

# ---- the oracle: the node name PowerDNS 5.1.4 gives a member (SHA-1 of the lower-case wire name and the decimal id, base32hex, lower case)
label() {   # label NAME ID
    perl -MDigest::SHA=sha1 -e '
        my ($n, $id) = @ARGV; $n = lc $n; $n =~ s/\.$//;
        my $w = join("", map { chr(length $_) . $_ } split /\./, $n) . "\0";
        my $h = sha1($w . $id); my $b = unpack("B*", $h);
        my @c = ("0".."9", "a".."v"); my $o = "";
        $b .= "0" x ((5 - length($b) % 5) % 5);
        $o .= $c[oct("0b" . substr($b, $_, 5))] for map { $_ * 5 } 0 .. length($b) / 5 - 1;
        print $o;' "$1" "$2"
}
if [ "$BACKEND" = sqlite3 ]; then
    sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
else
    sq() { pq "$1"; }
fi
id_of() { sq "SELECT id FROM domains WHERE name = '$1'"; }
mem() {   # mem NAME CATALOG TYPE [OPTIONS]: a zone of the database that is a member
    sq "INSERT INTO domains (name, type, catalog, options) VALUES ('$1', '$3', $([ "$2" = NULL ] && echo NULL || echo "'$2'"), $([ -z "${4:-}" ] && echo NULL || echo "'$4'"));
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.$1 host.$1 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = '$1';"
}
axfr() { ./dag @127.0.0.1 -p $PORT "$1" AXFR +nohexdump +noall +answer +time=5 +tries=1 2>/dev/null; }
serial() { axfr "$1" | awk '$4 == "SOA" { print $7; exit }'; }
loader_tail() { grep -iE 'catalog|loader|db' "$T/s.log" | tail -20 | sed 's/^/    | /'; }
gt() { perl -e 'my ($a, $b) = @ARGV; exit(($a < $b && $b - $a > 2147483648) || ($a > $b && $a - $b < 2147483648) ? 0 : 1)' "$1" "$2"; }   # RFC 1982 a > b
members() { axfr "$1" | awk '$4 == "PTR" && $1 ~ /\.zones\.[^.]+\.test\.$/ && $1 !~ /^coo\./ { print tolower($5) }' | sort | tr '\n' ' '; }
wait_members() {   # wait_members CATALOG "m1.test. m2.test. " [SECONDS]
    i=0; while kari_poll i $((${3:-20} * 10)) $((${3:-20} + 60)); do [ "$(members "$1")" = "$2" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}
notifies() { grep -c "qname=cat.test" "$T/notify.log" 2>/dev/null; }
wait_notifies() {   # wait_notifies N: at least N NOTIFYs for cat.test
    i=0; while kari_poll i 300; do [ "$(notifies)" -ge "$1" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1
}

M2N=M2.Test; [ "$BACKEND" = postgresql ] && M2N=m2.test      # (PowerDNS has the names in lower case; the PostgreSQL schema checks it)
mkdir "$T/db" "$T/store"
DB="$T/db/z.db"
if [ "$BACKEND" = sqlite3 ]; then
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq "PRAGMA journal_mode=WAL" > /dev/null
    sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
    DBCONF="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
    CHECKARGS="--driver sqlite3 --database-file $DB"
    LOADER_USER=nobody
else
    . "$ROOT/tests/db/pg_lib.sh"
    pg_setup catprod || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
    CHECKARGS="--driver postgresql --conninfo-file $T/ci"
    LOADER_USER=$PG_AS
fi
# the catalogs: SOA serial 1 (the clock decides), the single NS invalid.; rows that are not the catalog's (a version, a zones node, an A record) must be ignored
sq "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER'), ('cat2.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains WHERE type = 'PRODUCER';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, false FROM domains WHERE type = 'PRODUCER';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'version.' || name, 'TXT', '\"9\"', 300, 0, false FROM domains WHERE name = 'cat.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'a.' || name, 'A', '192.0.2.77', 300, 0, false FROM domains WHERE name = 'cat.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE type = 'PRODUCER';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.2:$PORT' FROM domains WHERE type = 'PRODUCER';"
sq "INSERT INTO domains (name, type) VALUES ('sig1.test', 'PRODUCER'), ('sig2.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name IN ('sig1.test', 'sig2.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, false FROM domains WHERE name IN ('sig1.test', 'sig2.test');
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name IN ('sig1.test', 'sig2.test');
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'PRESIGNED', '1' FROM domains WHERE name = 'sig1.test';
INSERT INTO cryptokeys (domain_id, flags, active, content) SELECT id, 257, '1', 'x' FROM domains WHERE name = 'sig2.test'"
mem m1.test cat.test MASTER
mem up.test CAT.test MASTER
mem "$M2N" cat.test. MASTER '{"producer":{"coo":"New.Test","group":["g2","g1","g1"]}}'
mem n1.test cat.test NATIVE
mem x1.test cat2.test MASTER
mem u1.test cat.test MASTER '{"producer":{"unique":"mine"}}'
mem bad1.test cat.test MASTER '{"producer":{"unique":"two.labels"}}'
mem bad2.test cat.test MASTER 'this is not json'
mem pm.test cat.test PRODUCER
mem nosoa.test cat.test MASTER
sq "DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'nosoa.test')"
if [ "$BACKEND" = sqlite3 ]; then chown -R nobody "$T/db" "$T/store"; chmod 600 "$DB"*; else chown -R nobody "$T/store"; fi
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify yes; notify-rate 100;
    database { $DBCONF loader-path "$T/karidns-dbloader"; $(store_stmt "$T") auto-reload yes; $([ -n "${CATPROD_THREADS:-}" ] && echo "loader-threads $CATPROD_THREADS;") $([ -n "${CATPROD_MEMLIMIT:-}" ] && echo "memory-limit $CATPROD_MEMLIMIT;") poll-interval 1; coalesce 100; acl-ceiling { 127.0.0.1; }; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
: > "$T/notify.log"
perl tests/mock_notify_sink.pl --log "$T/notify.log" --bind "127.0.0.2:$PORT" --answer 2> "$T/sink.err" &
SINK="$!"
sleep 1
: > "$T/s.log"
start_s() { "$KARIDNS" -c "$T/k.conf" -f >> "$T/s.log" 2>&1 & SRV=$!; }
start_s
kari_wait_port $PORT 20 || { fail "the server does not answer"; exit 1; }
[ -n "${CATPROD_PAUSE:-}" ] && { echo "paused: dir $T port $PORT"; sleep "$CATPROD_PAUSE"; }      # (debugging: look at the server by hand)

echo "== the catalog as the database makes it ($STORE store)"
ID1=$(id_of m1.test); ID2=$(id_of m2.test); IDU=$(id_of u1.test); IDP=$(id_of pm.test)
L1=$(label m1.test "$ID1"); L2=$(label m2.test "$ID2"); LP=$(label pm.test "$IDP")
EXPECT="bad2.test. m1.test. m2.test. pm.test. u1.test. "
wait_members cat.test "$EXPECT" 30 && pass "the members: MASTER and PRODUCER zones with catalog cat.test (with the dot or without); not the one whose catalog has upper-case letters, the NATIVE one, the other catalog's, the one without SOA, the bad unique, the bad options text" || { fail "members: $(members cat.test)"; axfr cat.test | head -40; }
# (bad2.test, whose options are no JSON, is listed with its computed name: its properties are dropped)
members cat.test | grep -q "bad2.test." && pass "a member whose options are no JSON is listed (its properties dropped)" || fail "bad2.test is not listed: $(members cat.test)"
A=$(axfr cat.test)
printf '%s\n' "$A" | grep -q "^cat.test\..*[[:space:]]*SOA[[:space:]]*ns1.cat.test. host.cat.test. " && pass "SOA from the row of the database" || fail "SOA: $(printf '%s\n' "$A" | grep SOA | head -1)"
printf '%s\n' "$A" | grep -qi "^cat.test\..*NS[[:space:]]*invalid\.$" && pass "NS from the row of the database (invalid.)" || fail "NS: $(printf '%s\n' "$A" | grep ' NS ' | head -2)"
printf '%s\n' "$A" | grep -q '^version\.cat\.test\.[[:space:]].*TXT[[:space:]]*"2"$' && ! printf '%s\n' "$A" | grep -q '"9"' && pass "version TXT \"2\" made; the row of the database (\"9\") ignored" || fail "version: $(printf '%s\n' "$A" | grep -i ' TXT ' | head -3)"
printf '%s\n' "$A" | grep -q "192.0.2.77" && fail "an A record of the catalog zone itself is served" || pass "the other rows of the catalog zone are ignored"
printf '%s\n' "$A" | grep -qi "^$L1\.zones\.cat\.test\..*PTR[[:space:]]*m1\.test\.$" && pass "m1.test has the node name PowerDNS 5.1.4 gives it ($L1)" || fail "no $L1.zones PTR m1.test: $(printf '%s\n' "$A" | grep -i " PTR m1" | head -2)"
printf '%s\n' "$A" | grep -qi "^$L2\.zones\.cat\.test\..*PTR[[:space:]]*m2\.test\.$" && pass "M2.Test: the node name comes from the lower-case name ($L2)" || fail "no $L2 node for m2.test"
printf '%s\n' "$A" | grep -qi "^coo\.$L2\.zones\.cat\.test\..*PTR[[:space:]]*new\.test\.$" && pass "coo of domains.options" || fail "coo: $(printf '%s\n' "$A" | grep -i coo | head -2)"
[ "$(printf '%s\n' "$A" | grep -ci "^group\.$L2\.zones\.cat\.test\..*TXT[[:space:]]*\"g[12]\"$")" = 2 ] && pass "group of domains.options: sorted, once each" || fail "group: $(printf '%s\n' "$A" | grep -i group | head -4)"
printf '%s\n' "$A" | grep -qi "^group\.$LP\.zones\.cat\.test\..*TXT[[:space:]]*\"pdns-member-catalog\"$" && pass "a PRODUCER member has the group pdns-member-catalog" || fail "pm.test: $(printf '%s\n' "$A" | grep -i "group.$LP" | head -2)"
printf '%s\n' "$A" | grep -qi "^mine\.zones\.cat\.test\..*PTR[[:space:]]*u1\.test\.$" && pass "unique of domains.options is the node name" || fail "unique: $(printf '%s\n' "$A" | grep -i "mine" | head -2)"
printf '%s\n' "$A" | grep -qi "up\.test\." && fail "Q1: a zone whose catalog is CAT.test (upper case) is listed" || pass "Q1: domains.catalog 'CAT.test' (upper case) is not found: the members are looked up by the lower-case value"
printf '%s\n' "$A" | grep -qi "bad1\.test\.\|nosoa\.test\.\|n1\.test\.\|x1\.test\." && fail "a zone that is not a member is listed" || pass "bad1 (unique is no label), nosoa, the NATIVE and the other catalog's zone are not listed"
if [ "$STORE" = off ]; then   # (with the zone store the zone is attached from its record at the first query, and dbstatus reads the mark of the install only, never the image under the registry lock: no catalog line, L5)
    $KCTL dbstatus cat.test 2>&1 | grep -Eq "catalog producer: [0-9]+ member\(s\), serial [0-9]+" && pass "karictl dbstatus: the catalog, its members, the serial" || { fail "dbstatus"; $KCTL dbstatus cat.test 2>&1 | head -12 | sed 's/^/         /'; }
else
    $KCTL dbstatus cat.test 2>&1 | grep -q "status applied" && pass "karictl dbstatus: the catalog zone is applied (the zone store: no catalog line)" || { fail "dbstatus"; $KCTL dbstatus cat.test 2>&1 | head -12 | sed 's/^/         /'; }
fi
S0=$(serial cat.test)
now=$(date +%s)
{ [ -n "$S0" ] && [ "$S0" -ge $((now - 120)) ] && [ "$S0" -le $((now + 5)) ]; } && pass "the serial is the clock (the SOA row says 1): $S0" || fail "the serial $S0, the clock $now"
[ -z "$(serial sig1.test)" ] && [ -z "$(serial sig2.test)" ] && pass "Q3: a PRODUCER zone with PRESIGNED metadata, and one with cryptokeys, are not served (no unsigned catalog)" || fail "Q3: sig1.test serial '$(serial sig1.test)', sig2.test '$(serial sig2.test)'"
$KCTL dbstatus sig1.test 2>&1 | grep -q 'rejected\|no version loaded' && pass "Q3: karictl dbstatus says the zone is not in force" || { fail "Q3: dbstatus sig1.test"; $KCTL dbstatus sig1.test 2>&1 | head -5 | sed 's/^/         /'; }
members cat2.test | grep -q "x1.test." && pass "the other catalog lists its own member" || fail "cat2.test: $(members cat2.test)"
N0=$(notifies)

echo "== nothing changed: the serial stays, nothing is sent"
$KCTL reload cat.test > /dev/null 2>&1
sleep 2
[ "$(serial cat.test)" = "$S0" ] && pass "karictl reload of the catalog: the same serial" || fail "serial after a reload: $(serial cat.test), was $S0"
sq "INSERT INTO domains (name, type) VALUES ('other.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.other.test host.other.test 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'other.test'"
sleep 3
[ "$(serial cat.test)" = "$S0" ] && [ "$(notifies)" = "$N0" ] && pass "an unrelated zone changed: the catalog's serial stays, no NOTIFY" || fail "serial $(serial cat.test) (was $S0), NOTIFYs $(notifies) (was $N0)"

echo "== a member comes, leaves, moves, changes"
sleep 1
mem m3.test cat.test MASTER
i=0; while kari_poll i 300 && ! members cat.test | grep -q "m3.test."; do sleep 0.1; i=$((i + 1)); done
S1=$(serial cat.test)
members cat.test | grep -q "m3.test." && gt "$S1" "$S0" && pass "a member added: it is listed, the serial is higher ($S0 -> $S1)" || fail "m3.test: members $(members cat.test), serial $S1"
wait_notifies $((N0 + 1)) && pass "... and a NOTIFY was sent" || fail "no NOTIFY after the member: $(notifies) (was $N0)"
IX=$(./dag @127.0.0.1 -p $PORT cat.test "IXFR=$S0" +nohexdump +noall +answer +time=5 +tries=1 2>/dev/null)
if [ "$STORE" = off ]; then
    [ "$(printf '%s\n' "$IX" | grep -c 'PTR')" = 1 ] && printf '%s\n' "$IX" | grep -q "PTR[[:space:]]*m3.test.$" && pass "IXFR from the old serial: exactly one PTR (m3.test)" || { fail "IXFR: $(printf '%s\n' "$IX" | grep -c 'PTR') PTR records"; printf '%s\n' "$IX" | head -12 | sed 's/^/         /'; }
else   # (the zone store keeps no history of the versions it fetched: the Backend answers the whole zone, as for every database zone, RFC 1995 4)
    printf '%s\n' "$IX" | grep -q "PTR[[:space:]]*m3.test.$" && pass "IXFR from the old serial has the PTR that came (with the zone store: the whole zone)" || fail "IXFR with the store: no PTR for m3.test"
fi
ID3=$(id_of m3.test); L3=$(label m3.test "$ID3")
printf '%s\n' "$IX" | grep -qi "^$L3\.zones\.cat\.test\." && pass "... with the node name PowerDNS would give it" || fail "node name of m3.test: $(printf '%s\n' "$IX" | grep PTR)"
N1=$(notifies)

sq "UPDATE domains SET catalog = NULL WHERE name = 'm3.test'"
i=0; while kari_poll i 300 && members cat.test | grep -q "m3.test."; do sleep 0.1; i=$((i + 1)); done
S2=$(serial cat.test)
! members cat.test | grep -q "m3.test." && gt "$S2" "$S1" && pass "a member whose catalog is NULL leaves: serial $S1 -> $S2" || fail "m3.test left: members $(members cat.test), serial $S2"
IX=$(./dag @127.0.0.1 -p $PORT cat.test "IXFR=$S1" +nohexdump +noall +answer +time=5 +tries=1 2>/dev/null)
if [ "$STORE" = on ]; then   # (the store answers with the whole zone once the Backend has the new body: ask again for a slow host)
    i=0; while kari_poll i 20 && ! printf '%s\n' "$IX" | grep -qi "PTR[[:space:]]*m2.test.$"; do sleep 0.5; IX=$(./dag @127.0.0.1 -p $PORT cat.test "IXFR=$S1" +nohexdump +noall +answer +time=5 +tries=1 2>/dev/null); i=$((i + 1)); done
fi
if [ "$STORE" = off ]; then
    [ "$(printf '%s\n' "$IX" | grep -c 'PTR')" = 1 ] && pass "IXFR: exactly one PTR (the removed one)" || fail "IXFR after the removal: $(printf '%s\n' "$IX" | grep -c 'PTR') PTR records"
else
    # either answer is right: the whole zone (the Backend has no older body), or the one PTR that left (it has the one the secondary asks for)
    { { ! printf '%s\n' "$IX" | grep -qi "PTR[[:space:]]*m3.test.$" && printf '%s\n' "$IX" | grep -qi "PTR[[:space:]]*m2.test.$"; } || [ "$(printf '%s\n' "$IX" | grep -ci 'PTR[[:space:]]*m3.test.$')" = 1 -a "$(printf '%s\n' "$IX" | grep -c PTR)" = 1 ]; } && pass "IXFR after the removal: the whole zone without the PTR that left, or the PTR that left" || fail "IXFR with the store after the removal: $(printf '%s\n' "$IX" | tr '\n' '|' | cut -c1-600)"
fi

sq "UPDATE domains SET catalog = 'cat2.test' WHERE name = 'm1.test'"
i=0; while kari_poll i 300 && members cat.test | grep -q "m1.test."; do sleep 0.1; i=$((i + 1)); done
S3=$(serial cat.test); C2S=$(serial cat2.test)
i=0; while kari_poll i 300 && ! members cat2.test | grep -q "m1.test."; do sleep 0.1; i=$((i + 1)); done
! members cat.test | grep -q "m1.test." && members cat2.test | grep -q "m1.test." && gt "$S3" "$S2" && pass "a member moved to the other catalog: it left cat.test and came to cat2.test (both changed)" || fail "m1.test moved: cat $(members cat.test), cat2 $(members cat2.test)"
printf '%s\n' "$(axfr cat2.test)" | grep -qi "^$L1\.zones\.cat2\.test\." && pass "... with the same node name (it does not depend on the catalog)" || fail "the node of m1.test in cat2.test is not $L1"

sq "UPDATE domains SET options = '{\"producer\":{\"coo\":\"other.test\",\"group\":[\"g1\"]}}' WHERE name = 'm2.test'"
i=0; while kari_poll i 300 && ! axfr cat.test | grep -qi "coo\.$L2.*PTR[[:space:]]*other\.test\.$"; do sleep 0.1; i=$((i + 1)); done
S4=$(serial cat.test)
axfr cat.test | grep -qi "coo\.$L2.*PTR[[:space:]]*other\.test\.$" && [ "$(axfr cat.test | grep -ci "^group\.$L2.* TXT")" = 1 ] && gt "$S4" "$S3" && pass "the options of a member changed: coo and group follow, the serial moves ($S3 -> $S4)" || fail "options change: $(axfr cat.test | grep -i "$L2" | head -5)"

sq "UPDATE domains SET type = 'NATIVE' WHERE name = 'm2.test'"
i=0; while kari_poll i 300 && members cat.test | grep -q "m2.test."; do sleep 0.1; i=$((i + 1)); done
! members cat.test | grep -q "m2.test." && ! axfr cat.test | grep -qi "$L2" && pass "a member that became NATIVE leaves (with its properties)" || fail "m2.test as NATIVE: $(members cat.test)"
sq "UPDATE domains SET type = 'MASTER' WHERE name = 'm2.test'; DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'u1.test'); DELETE FROM domains WHERE name = 'u1.test'"
i=0; while kari_poll i 300 && { ! members cat.test | grep -q "m2.test." || members cat.test | grep -q "u1.test."; }; do sleep 0.1; i=$((i + 1)); done
members cat.test | grep -q "m2.test." && ! members cat.test | grep -q "u1.test." && pass "a member back as MASTER is listed again, a deleted one is gone" || fail "m2/u1: $(members cat.test)"
SX=$(serial cat.test)

echo "== the serial and a restart"
M0=$(members cat.test)
if [ "$STORE" = on ]; then
    stop_srv; start_s
    kari_wait_port $PORT 20 || fail "the server does not answer after the restart"
    i=0; while kari_poll i 300 && [ -z "$(serial cat.test)" ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(members cat.test)" = "$M0" ] && [ "$(serial cat.test)" = "$SX" ] && pass "after a restart on the store: the same members, the same serial ($SX)" || fail "after a restart: members '$(members cat.test)' serial '$(serial cat.test)', was '$M0' $SX"
    sq "INSERT INTO domains (name, type, catalog) VALUES ('m5.test', 'MASTER', 'cat.test'); INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.m5.test host.m5.test 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'm5.test'"
    i=0; while kari_poll i 300 && ! members cat.test | grep -q "m5.test."; do sleep 0.1; i=$((i + 1)); done
    S5=$(serial cat.test)
    members cat.test | grep -q "m5.test." && gt "$S5" "$SX" && pass "a member added after the restart: the serial goes up ($SX -> $S5), the loader went on from the serial the Backend has" || fail "m5.test after a restart: serial $S5, was $SX"
else
    # (without a store a restart forgets the serial: it is max(the database's, the clock).  Changes faster than 1 a second run the serial ahead of the clock, so the test waits for the clock)
    i=0; while [ "$(date +%s)" -lt "$SX" ] && kari_poll i 240 150; do sleep 0.5; i=$((i + 1)); done      # (bounded: 120 s; a serial that is further ahead is a failure below)
    stop_srv; start_s
    kari_wait_port $PORT 20 || fail "the server does not answer after the restart"
    i=0; while kari_poll i 300 && [ -z "$(serial cat.test)" ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(members cat.test)" = "$M0" ] && pass "after a restart: the same members" || fail "after a restart: members '$(members cat.test)', was '$M0'"
    S5=$(serial cat.test)
    { [ -n "$S5" ] && ! gt "$SX" "$S5"; } && pass "the serial did not go back ($SX -> $S5: the clock)" || fail "the serial after a restart: $S5, was $SX"
fi

echo "== a serial in the database that is ahead of the clock (2026121901)"
sq "UPDATE records SET content = 'ns1.cat2.test host.cat2.test 2026121901 3600 600 86400 300' WHERE type = 'SOA' AND domain_id = (SELECT id FROM domains WHERE name = 'cat2.test')"
i=0; while kari_poll i 300 && [ "$(serial cat2.test)" != 2026121901 ]; do sleep 0.1; i=$((i + 1)); done
[ "$(serial cat2.test)" = 2026121901 ] && pass "the serial of the database wins when it is ahead (a change of the SOA row is a change of the catalog)" || fail "cat2.test serial $(serial cat2.test)"
mem m6.test cat2.test MASTER
i=0; while kari_poll i 300 && ! members cat2.test | grep -q "m6.test."; do sleep 0.1; i=$((i + 1)); done
[ "$(serial cat2.test)" = 2026121902 ] && pass "a member added: the serial is the Backend's + 1 (2026121902), not the database's again" || fail "cat2.test serial after a member: $(serial cat2.test)"
mem m7.test cat2.test MASTER
i=0; while kari_poll i 300 && ! members cat2.test | grep -q "m7.test."; do sleep 0.1; i=$((i + 1)); done
[ "$(serial cat2.test)" = 2026121903 ] && pass "and again (2026121903)" || fail "cat2.test serial after another member: $(serial cat2.test)"

echo "== a big catalog (1000 members or more) is made at most once in 5 s because of its members"
sq "INSERT INTO domains (name, type) VALUES ('big.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.big.test host.big.test 1 3600 600 86400 300', 300, 0, false FROM domains WHERE name = 'big.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, false FROM domains WHERE name = 'big.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name = 'big.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.2:$PORT' FROM domains WHERE name = 'big.test'"
sq "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1100) INSERT INTO domains (name, type, catalog) SELECT 'bm' || x || '.test', 'MASTER', 'big.test' FROM c"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 1 3600 600 86400 300', 300, 0, false FROM domains WHERE catalog = 'big.test'"
i=0; while kari_poll i 600 && [ "$(members big.test | wc -w | tr -d ' ')" != 1100 ]; do sleep 0.1; i=$((i + 1)); done
[ "$(members big.test | wc -w | tr -d ' ')" = 1100 ] && pass "a catalog of 1100 members: all listed" || fail "big.test lists $(members big.test | wc -w) members"
TB0=$(date +%s)                # (the version of 1100 members is visible: the 5 s of the bound count from the version, which is a little earlier)
SB0=$(serial big.test); NB0=$(grep -c "qname=big.test" "$T/notify.log")
TA1=$(date +%s)
mem bn1.test big.test MASTER
sleep 1.5
BN1=$(members big.test | grep -c "bn1.test."); EL=$(($(date +%s) - TB0))
if [ "$EL" -gt 3 ]; then
    echo "  [SKIP] the member was looked for $EL s after the version (more than 3.5 s: the bound of 5 s may be over on a slow host): the negative check is not made"
elif [ "$BN1" = 0 ] && [ "$(serial big.test)" = "$SB0" ]; then pass "a member added 1.5 s after the last version: not in the catalog yet (the bound is 5 s)"
else fail "bn1.test listed at once (listed=$BN1, $EL s after the version), serial $(serial big.test) was $SB0"; fi
i=0; while kari_poll i 600 && ! members big.test | grep -q "bn1.test."; do sleep 0.1; i=$((i + 1)); done
WAIT="$(($(date +%s) - TA1)) s after the add, $(($(date +%s) - TB0)) s after the version before it"
members big.test | grep -q "bn1.test." && gt "$(serial big.test)" "$SB0" && pass "... and in it within the bound: the serial moved ($SB0 -> $(serial big.test)), $WAIT" || { fail "bn1.test did not come: $WAIT, serial $(serial big.test) (was $SB0)"; loader_tail; }
TB1=$(date +%s)
TA2=$(date +%s)
mem bn2.test big.test MASTER
mem bn3.test big.test MASTER
sleep 2
EL=$(($(date +%s) - TB1))
if [ "$EL" -gt 3 ]; then echo "  [SKIP] the members were looked for $EL s after the version (more than 3 s): the negative check is not made"
elif ! members big.test | grep -q "bn2.test."; then pass "two more members within the bound: waiting"
else fail "bn2.test listed at once ($EL s after the version)"; fi
i=0; while kari_poll i 600 && { ! members big.test | grep -q "bn2.test." || ! members big.test | grep -q "bn3.test."; }; do sleep 0.1; i=$((i + 1)); done
WAIT="$(($(date +%s) - TA2)) s after the add, $(($(date +%s) - TB1)) s after the version before it"
members big.test | grep -q "bn2.test." && members big.test | grep -q "bn3.test." && pass "... and both come together, in one version ($WAIT)" || { fail "bn2 / bn3 did not come: $WAIT, serial $(serial big.test)"; loader_tail; }
NB1=$(grep -c "qname=big.test" "$T/notify.log")
[ "$((NB1 - NB0))" -le 3 ] && pass "three changes of members in about 15 s: at most 3 NOTIFYs ($NB0 -> $NB1)" || fail "NOTIFYs of big.test: $NB0 -> $NB1"

# a hit of the members of the 1100-member catalog, whose version was made just now: how long until it is listed
wait_listed() {   # wait_listed NAME [SECONDS]: 0 when big.test lists NAME within the time
    i=0; while kari_poll i $((${2:-30} * 5)) $((${2:-30} + 60)); do members big.test | grep -q "$1\." && return 0; sleep 0.2; i=$((i + 1)); done; return 1
}
echo "== H2: a load that was asked for is never put off (karictl reload), an auto batch is"
sleep 6                          # (the bound is over: the next version is made at once, and starts a new bound)
mem bx0.test big.test MASTER
wait_listed bx0.test 20 || fail "bx0.test is not listed"
TX0=$(date +%s)
mem bx1.test big.test MASTER
$KCTL reload > /dev/null 2>&1
TXI=$(($(date +%s) - TX0))
if wait_listed bx1.test 20; then
    TX1=$(($(date +%s) - TX0))
    if [ "$TXI" -gt 2 ]; then echo "  [SKIP] the reload was asked $TXI s after the version (more than 2 s): the 5 s of the bound may be over"
    else pass "karictl reload makes the catalog (listed $TX1 s after the last version)"; fi
else fail "bx1.test is not listed 20 s after karictl reload"; fi

echo "== H1: a change that was put off when the loader was killed is made after it started again"
sleep 6
mem bh0.test big.test MASTER
wait_listed bh0.test 20 || fail "bh0.test is not listed"
TH0=$(date +%s)
mem bh1.test big.test MASTER
sleep 2                          # (the auto batch has run: the bound of 5 s puts the change off, and the loader keeps that in memory only)
EL=$(($(date +%s) - TH0))
HID=$(members big.test | grep -c "bh1\.test\.")
LP=$(pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | tr '\n' ' ')
if [ -z "$LP" ]; then fail "no loader process to kill"
else
    kill -KILL $LP 2>/dev/null
    if [ "$HID" != 0 ] || [ "$EL" -gt 3 ]; then echo "  [NOTE] bh1.test was listed ($HID) or the loader was killed $EL s after the version: the change may not have been put off, the check below proves less"; fi
    if wait_listed bh1.test 60; then pass "after the loader started again the catalog lists bh1.test (put off, loader killed $EL s after the version)"
    else fail "bh1.test is not listed 60 s after the loader was killed: a change that was put off is lost"; fi
    NLP=$(pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | tr '\n' ' ')
    [ -n "$NLP" ] && [ "$NLP" != "$LP" ] && pass "the loader was started again by the server" || fail "loader processes: before '$LP', after '$NLP'"
fi

echo "== H2: a view with auto-reload no puts nothing off"
stop_srv
sed 's/auto-reload yes/auto-reload no/' "$T/k.conf" > "$T/k2.conf"
grep -q 'auto-reload no' "$T/k2.conf" || fail "the configuration has no auto-reload"
"$KARIDNS" -c "$T/k2.conf" -f >> "$T/s.log" 2>&1 &
SRV=$!
kari_wait_port $PORT 20 || fail "the server does not answer (auto-reload no)"
i=0; while kari_poll i 600 && ! members big.test | grep -q "bh1\.test\."; do sleep 0.1; i=$((i + 1)); done
TZ0=$(date +%s)
mem bz1.test big.test MASTER
$KCTL reload > /dev/null 2>&1
if wait_listed bz1.test 20; then
    TZ1=$(($(date +%s) - TZ0))
    pass "auto-reload no: karictl reload lists the member ($TZ1 s)"
else fail "auto-reload no: bz1.test is not listed 20 s after karictl reload (a change put off is stranded)"; fi

echo "== --check and karicheck say what they leave out"
CH=$(as_pg_or_plain "${PGLOADER:-$LOADER}" --check $CHECKARGS 2>&1)
printf '%s\n' "$CH" | grep -q "n1.test.* has catalog 'cat.test' but is of type NATIVE: it is not listed, as in PowerDNS 5.1 (change the type to MASTER to list it)" && pass "--check: a NATIVE zone with a catalog is not listed, with the way to list it" || fail "--check: $(printf '%s\n' "$CH" | grep -i native | head -3)"
printf '%s\n' "$CH" | grep -q "the unique id in domains.options is not usable; not listed" && pass "--check: the unique id that is no label" || fail "--check: no unique warning"
printf '%s\n' "$CH" | grep -q "options: not a JSON object" && pass "--check: options that are no JSON" || fail "--check: no JSON warning"
printf '%s\n' "$CH" | grep -q "has no enabled apex SOA record; not listed" && pass "--check: a member without an SOA" || fail "--check: no SOA warning"
printf '%s\n' "$CH" | grep -q "other row(s) of the catalog zone itself are ignored" && pass "--check: the rows of the catalog zone itself that are ignored" || fail "--check: no ignored rows warning"
printf '%s\n' "$CH" | grep -q "catalog producer: .* member(s) listed" && pass "--check: the member count of each catalog" || fail "--check: no count"
printf '%s\n' "$CH" | grep -q "domains.catalog 'CAT.test' has upper-case letters" && pass "--check: a catalog value with upper-case letters (Q1)" || fail "--check: no upper-case warning: $(printf '%s\n' "$CH" | grep -i 'upper' | head -2)"
printf '%s\n' "$CH" | grep -c "a catalog producer cannot be signed" | grep -qx 2 && pass "--check: a PRODUCER zone with PRESIGNED metadata and one with cryptokeys are errors (Q3)" || fail "--check: signed producers: $(printf '%s\n' "$CH" | grep -c 'cannot be signed')"

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

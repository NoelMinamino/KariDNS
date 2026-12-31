#!/bin/sh
# run_db_catalog_producer_pdns_test.sh - the catalog zone of KariDNS against the one of PowerDNS 5.1 (0.8 A10, the migration check): the same SQLite3 database is served by pdns_server
# (gsqlite3, an authoritative server that makes the catalog of a PRODUCER zone itself) and by karidns with karidns-dbloader; the AXFR of the producer from both is compared record by record.
#
# What must be equal (the owner names, types and data, compared in lower case; the SOA serial and the TTL are the two things that may differ):
#   the `version` record, the NS, one PTR for each member with the same node name (PowerDNS 5.1.4: base32hex of SHA-1 of the lower-case name and domains.id), `coo` and `group` of domains.options
#   (groups sorted, no duplicate), the group pdns-member-catalog of a PRODUCER member, and the members that PowerDNS leaves out (NATIVE, SLAVE, no SOA) that KariDNS leaves out too.
# Members whose options PowerDNS 5.1.4 cannot take (a unique that is no label, a group that is no array: PowerDNS crashes its transfer) are not in this database: KariDNS leaves them out with a warning
# (tests/run_db_catalog_producer_test.sh).
# Needs root, pdns_server (5.1) with gsqlite3, sqlite3, perl, karidns and karidns-dbloader (SQLite3).  SKIP otherwise.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
PDNS=${PDNS_SERVER:-$(command -v pdns_server 2>/dev/null || echo /usr/local/sbin/pdns_server)}
[ -x "$PDNS" ] || { echo "SKIP: pdns_server is not installed"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_catpdns.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; PDS=""
cleanup() {
    [ -n "$PDS" ] && kill -TERM "$PDS" 2>/dev/null
    if [ -n "$SRV" ]; then
        kill -TERM "$SRV" 2>/dev/null
        i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        kill -KILL "$SRV" 2>/dev/null
    fi
    [ -n "$PDS" ] && { i=0; while [ $i -lt 300 ] && kill -0 "$PDS" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; kill -KILL "$PDS" 2>/dev/null; }
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PK=$(kari_port 0 $((20000 + $$ % 20000)))
PP=$((PK + 1))

DB="$T/db/z.db"
mkdir "$T/db" "$T/pdnsconf"
sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sqlite3 "$DB" "PRAGMA journal_mode=WAL" > /dev/null
sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
mem() {   # mem ID NAME TYPE CATALOG OPTIONS
    sq "INSERT INTO domains (id, name, type, catalog, options) VALUES ($1, '$2', '$3', $([ "$4" = NULL ] && echo NULL || echo "'$4'"), $([ -z "${5:-}" ] && echo NULL || echo "'$5'"));
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES ($1, '$2', 'SOA', 'ns1.$2 host.$2 1 3600 600 86400 300', 300, 0, 0)"
}
# the golden dataset of the design (A10.6): producer cat.test id 1, members with the ids of the PowerDNS run
sq "INSERT INTO domains (id, name, type) VALUES (1, 'cat.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (1, 'cat.test', 'SOA', 'ns1.cat.test host.cat.test 20261220 3600 600 86400 300', 300, 0, 0), (1, 'cat.test', 'NS', 'ns1.cat.test', 300, 0, 0);
INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'ALLOW-AXFR-FROM', '127.0.0.1')"
mem 2 m1.test MASTER cat.test
mem 3 mixedcase.test MASTER cat.test
mem 300 m300.test MASTER cat.test '{"producer":{"coo":"other.test","group":["g2","g1","g1","with space"]}}'
mem 305 prodmember.test PRODUCER cat.test
mem 307 consumerkey.test MASTER cat.test '{"consumer":{"group":["x"]},"other":1}'
mem 308 coo-trail.test MASTER cat.test '{"producer":{"coo":"cooz.test."}}'
mem 4 sub.m2.test MASTER cat.test '{"producer":{"unique":"myunique"}}'
mem 306 myu.test MASTER cat.test '{"producer":{"unique":"MyUnique2"}}'
mem 70000 m70000.test MASTER cat.test
mem 20 native.test NATIVE cat.test
mem 21 slave.test SLAVE cat.test
mem 22 other.test MASTER other-cat.test
chown -R nobody "$T/db"; chmod 600 "$DB"*

# PowerDNS 5.1 on the same file (a private config directory, no daemon, no guardian)
# (setuid / setgid: PowerDNS 5.1.5 changes to the user pdns by default, which cannot read the database of nobody; this test runs as root)
cat > "$T/pdnsconf/pdns.conf" <<EOF
launch=gsqlite3
gsqlite3-database=$DB
gsqlite3-dnssec=no
local-address=127.0.0.1
local-port=$PP
socket-dir=$T
config-dir=$T/pdnsconf
allow-axfr-ips=127.0.0.1
disable-syslog=yes
loglevel=3
primary=yes
setuid=nobody
setgid=nobody
EOF
"$PDNS" --config-dir="$T/pdnsconf" --daemon=no --guardian=no > "$T/pdns.log" 2>&1 &
PDS=$!
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PK; notify no;
    database { driver sqlite3; database-file "$DB"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; store none; acl-ceiling { 127.0.0.1; }; };
};
EOF
"$KARIDNS" -c "$T/k.conf" -f > "$T/k.log" 2>&1 &
SRV=$!
kari_wait_port $PK 20 || { fail "karidns does not answer"; exit 1; }
i=0; while kari_poll i 150 && ! ./dag @127.0.0.1 -p $PP cat.test SOA +short +nohexdump 2>/dev/null | grep -q '^[^;]'; do sleep 0.2; i=$((i + 1)); done
./dag @127.0.0.1 -p $PP cat.test SOA +short +nohexdump 2>/dev/null | grep -q '^[^;]' || { fail "pdns_server does not answer"; sed 's/^/         /' "$T/pdns.log" | tail -15; exit 1; }
i=0; while kari_poll i 150 && [ -z "$(./dag @127.0.0.1 -p $PK cat.test AXFR +noall +answer +nohexdump 2>/dev/null)" ]; do sleep 0.2; i=$((i + 1)); done

norm() {   # norm FILE: owner type rdata in lower case, the SOA and the TTL left out, sorted
    ./dag @127.0.0.1 -p "$2" cat.test AXFR +nohexdump +noall +answer 2>/dev/null | awk '$3 != "IN" || $4 == "SOA" { next } { o = tolower($1); t = $4; r = ""; for (k = 5; k <= NF; k++) r = r (k > 5 ? " " : "") $k; print o, t, (t == "TXT" ? r : tolower(r)) }' | sort > "$1"
}
# (PowerDNS was seen to answer the SOA over UDP and to give no AXFR a moment later, under load, 2026-12-28: wait for the transfer as well, and say what dag said when it never comes)
i=0; while kari_poll i 150 && [ -z "$(./dag @127.0.0.1 -p $PP cat.test AXFR +noall +answer +nohexdump 2>/dev/null)" ]; do sleep 0.2; i=$((i + 1)); done
[ "$i" -gt 0 ] && echo "  (PowerDNS gave its first AXFR after $i more looks)"
norm "$T/karidns.axfr" $PK
norm "$T/pdns.axfr" $PP
NK=$(wc -l < "$T/karidns.axfr" | tr -d ' '); NP=$(wc -l < "$T/pdns.axfr" | tr -d ' ')
echo "== the AXFR of cat.test: $NK records from KariDNS, $NP from PowerDNS"
[ "$NP" -gt 10 ] && pass "PowerDNS made the catalog ($NP records)" || { fail "PowerDNS gave $NP records"; ./dag @127.0.0.1 -p $PP cat.test AXFR +nohexdump 2>&1 | tail -5 | sed 's/^/         /'; sed 's/^/         /' "$T/pdns.log" | tail -10; }
if cmp -s "$T/karidns.axfr" "$T/pdns.axfr"; then pass "the record sets are the same (names, types, data: $NK records)"; else fail "the record sets differ"; diff "$T/karidns.axfr" "$T/pdns.axfr" | head -20 | sed 's/^/         /'; fi
grep -q "pdns-member-catalog" "$T/karidns.axfr" && pass "the PRODUCER member has the group pdns-member-catalog in both" || fail "pdns-member-catalog"
SK=$(./dag @127.0.0.1 -p $PK cat.test AXFR +nohexdump +noall +answer 2>/dev/null | awk '$4 == "SOA" { print $7; exit }')
SP=$(./dag @127.0.0.1 -p $PP cat.test AXFR +nohexdump +noall +answer 2>/dev/null | awk '$4 == "SOA" { print $7; exit }')
echo "  (the SOA serials: KariDNS $SK, PowerDNS $SP)"
echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

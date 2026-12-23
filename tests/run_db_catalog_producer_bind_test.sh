#!/bin/sh
# run_db_catalog_producer_bind_test.sh - a BIND 9 secondary takes the catalog zone that karidns makes from the database (0.8 A10, RFC 9432).
#
# karidns with a SQLite3 database (the PRODUCER zone cat.test, members m1.test and m2.test with an address each) is the primary; named (BIND 9.20, `catalog-zones`) at 127.0.0.2 takes the catalog by
# AXFR, makes the member zones from it and transfers them from the same primary.  Checked: the members answer from BIND once the catalog came; a member added in the database (auto reload: the serial of the
# catalog moves, karidns sends NOTIFY, BIND takes the difference by IXFR / AXFR and makes the zone) answers from BIND; a member that leaves the catalog (domains.catalog NULL) is removed from BIND.
# Needs root (the loader runs as nobody, the loopback alias 127.0.0.2, named runs as the user of the test tree), named (BIND 9.18 or newer: the catalog zone schema 2), sqlite3, perl.  SKIP otherwise.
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
NAMED=${NAMED:-$(command -v named 2>/dev/null || echo /usr/local/sbin/named)}
[ -x "$NAMED" ] || { echo "SKIP: named (BIND 9) is not installed"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }
BU=${KARIDNS_TEST_NAMED_USER:-${SUDO_USER:-$(stat -f %Su "$ROOT" 2>/dev/null || stat -c %U "$ROOT" 2>/dev/null)}}
MKU=0     # no usable account (CI: root in a VM, a root-owned tree, no SUDO_USER): one of its own is made below (pw useradd) and removed at the end
if ! { [ -n "$BU" ] && [ "$BU" != root ] && id "$BU" >/dev/null 2>&1; }; then
    command -v pw >/dev/null 2>&1 || { echo "SKIP: no unprivileged user to run named as (KARIDNS_TEST_NAMED_USER), and no pw to make one"; exit 0; }
    BU="kdcb$$"; MKU=1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_catbind.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; BND=""; ALIASES=""
cleanup() {
    if [ "${FAILS:-0}" -ne 0 ]; then echo "--- named log"; tail -25 "$T/named.log" 2>/dev/null | cut -c1-220; echo "--- karidns log"; grep -E "DB|Catalog|NOTIFY|Notify" "$T/k.log" 2>/dev/null | tail -12 | cut -c1-220; fi
    NPID=$(cat "$T/bind/named.pid" 2>/dev/null)      # (su may not pass the signal on: named by the pid file)
    [ -n "$NPID" ] && kill -TERM "$NPID" 2>/dev/null
    [ -n "$BND" ] && kill -TERM "$BND" 2>/dev/null
    if [ -n "$SRV" ]; then
        kill -TERM "$SRV" 2>/dev/null
        i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
        kill -KILL "$SRV" 2>/dev/null
    fi
    [ -n "$BND" ] && { i=0; while [ $i -lt 300 ] && kill -0 "$BND" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; kill -KILL "$BND" 2>/dev/null; }
    [ -n "$NPID" ] && { i=0; while [ $i -lt 300 ] && kill -0 "$NPID" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; kill -KILL "$NPID" 2>/dev/null; }
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    if [ "$MKU" = 2 ]; then pw userdel -n "$BU" >/dev/null 2>&1; pw groupdel -n "$BU" >/dev/null 2>&1; fi
    if [ -n "${KARI_KEEP:-}" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
if [ "$MKU" = 1 ]; then
    pw useradd -n "$BU" -s /usr/sbin/nologin -d /nonexistent -c "karidns test" >/dev/null 2>&1 && id -u "$BU" >/dev/null 2>&1 || { echo "SKIP: pw useradd failed (no user to run named as)"; exit 0; }
    MKU=2
fi
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PK=$(kari_port 0 $((20000 + $$ % 20000)))
PB=$((PK + 1))
ifconfig lo0 2>/dev/null | grep -q "inet 127.0.0.2 " || {
    if ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null || ifconfig lo inet 127.0.0.2/32 alias 2>/dev/null; then ALIASES="127.0.0.2"
    else echo "SKIP: loopback alias 127.0.0.2 is not configured"; exit 0; fi
}

DB="$T/db/z.db"
mkdir "$T/db" "$T/bind"
sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sqlite3 "$DB" "PRAGMA journal_mode=WAL" > /dev/null
sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
mem() {   # mem NAME ADDRESS: a MASTER zone with its address, in the catalog, that 127.0.0.2 may transfer
    sq "INSERT INTO domains (name, type, catalog) VALUES ('$1', 'MASTER', 'cat.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.$1 host.$1 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.$1', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.$1', 'A', '192.0.2.1', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.$1', 'A', '$2', 300, 0, 0 FROM domains WHERE name = '$1';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.2' FROM domains WHERE name = '$1'"
}
sq "INSERT INTO domains (name, type) VALUES ('cat.test', 'PRODUCER');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.cat.test host.cat.test 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = 'cat.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid.', 300, 0, 0 FROM domains WHERE name = 'cat.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.2' FROM domains WHERE name = 'cat.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.2:$PB' FROM domains WHERE name = 'cat.test'"
mem m1.test 192.0.2.41
mem m2.test 192.0.2.42
chown -R nobody "$T/db"; chmod 600 "$DB"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PK; notify yes; notify-rate 100;
    database { driver sqlite3; database-file "$DB"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; store none; auto-reload yes; poll-interval 1; coalesce 100; acl-ceiling { 127.0.0.2; }; };
};
EOF
"$KARIDNS" -c "$T/k.conf" -f > "$T/k.log" 2>&1 &
SRV=$!
kari_wait_port $PK 20 || { fail "karidns does not answer"; exit 1; }

cat > "$T/bind/named.conf" <<EOF
options {
    directory "$T/bind";
    pid-file "$T/bind/named.pid";
    listen-on port $PB { 127.0.0.2; };
    listen-on-v6 { none; };
    recursion no;
    notify no;
    allow-notify { 127.0.0.1; };
    transfer-source 127.0.0.2;
    dnssec-validation no;
    catalog-zones { zone "cat.test" default-primaries { 127.0.0.1 port $PK; } min-update-interval 1s; };
};
controls { };
zone "cat.test" { type secondary; primaries { 127.0.0.1 port $PK; }; file "cat.test.db"; };
EOF
chown -R "$BU" "$T/bind"
su -m "$BU" -c "exec '$NAMED' -f -c '$T/bind/named.conf'" > "$T/named.log" 2>&1 &
BND=$!
bans() { ./dag @127.0.0.2 -p $PB "$1" A +short +nohexdump +time=${2:-10} +tries=1 2>/dev/null; }
bst() { ./dag @127.0.0.2 -p $PB "$1" A +nohexdump +time=${2:-10} +tries=1 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
wait_ans() {   # wait_ans NAME ADDRESS [SECONDS]
    i=0; while kari_poll i $((${3:-30} * 5)) $((${3:-30} + 60)); do [ "$(bans "$1" 1)" = "$2" ] && return 0; sleep 0.2; i=$((i + 1)); done; return 1
}
wait_gone() {   # wait_gone NAME [SECONDS]: no zone of that name any more (REFUSED)
    i=0; while kari_poll i $((${2:-30} * 5)) $((${2:-30} + 60)); do [ "$(bst "$1" 1)" = REFUSED ] && return 0; sleep 0.2; i=$((i + 1)); done; return 1
}
echo "== a BIND secondary takes the catalog of karidns"
wait_ans www.m1.test 192.0.2.41 40 && pass "BIND made m1.test from the catalog and transferred it from karidns" || fail "www.m1.test from BIND: '$(bans www.m1.test)'"
wait_ans www.m2.test 192.0.2.42 20 && pass "... and m2.test" || fail "www.m2.test from BIND: '$(bans www.m2.test)'"
grep -qi "catalog zone.*cat.test.*\(error\|broken\|invalid\)" "$T/named.log" && fail "BIND complains about the catalog: $(grep -i catalog "$T/named.log" | head -2)" || pass "BIND logs no error about the catalog"
echo "== a member added in the database"
mem m3.test 192.0.2.43
wait_ans www.m3.test 192.0.2.43 40 && pass "m3.test (added to the database) is served by BIND: NOTIFY, the catalog transfer, the member zone" || fail "www.m3.test from BIND: '$(bans www.m3.test)'"
echo "== a member that leaves"
sq "UPDATE domains SET catalog = NULL WHERE name = 'm2.test'"
wait_gone www.m2.test 40 && pass "m2.test left the catalog: BIND removed the zone" || fail "www.m2.test from BIND is still '$(bst www.m2.test)'"
[ "$(bans www.m1.test)" = 192.0.2.41 ] && [ "$(bans www.m3.test)" = 192.0.2.43 ] && pass "the other members are untouched" || fail "m1 / m3: '$(bans www.m1.test)' '$(bans www.m3.test)'"
echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

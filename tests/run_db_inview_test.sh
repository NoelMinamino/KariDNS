#!/bin/sh
# run_db_inview_test.sh - zone "x" { in-view "v1"; } where x is a zone of the database of v1 (D1a step 9, design 9, in-view phase 2; BIND 9.20 bin/named/server.c
# configure_zone(): the zone of the second view is the zone object of the first), with the real karidns, the real karidns-dbloader and SQLite3.
#
#   - a query, an AXFR and a NOTIFY that come through the view that shares the zone are answered as in the owner view, for a zone that is in memory and for one that
#     is not (the Backend asks for the zone in the owner's name, the query waits for it, and the zone is the owner's: one fetch)
#   - the sibling glue comes from the view of the query: an NS host in another zone is glued in the view that names that zone too, and not in the one that does not
#   - the ACL follows `in-view-settings`: with `view` the stub's allow-query refuses a client of the sharing view that the owner view answers
#   - only the names the configuration wrote are shared: a zone that comes into the database of v1 is not served in the sharing view, one that leaves it is gone from
#     both, and comes back in both when it returns, with no change of the configuration; a name that is no zone of v1 is REFUSED
#   - karictl reload with the sharing view's name for a zone that is not in memory and for one that is not in the database
#   - an UPDATE through the sharing view (also for a zone that is not in memory) is in both views; the ACL follows in-view-settings: the owner zone's list
#     (ALLOW-DNSUPDATE-FROM within acl-ceiling), the stub's allow-update (which replaces it), the owner zone's list when the stub says nothing; a view that
#     does not name the zone, and a zone nobody may update, are refused
#   - a reconfiguration that adds a stub hides the zone of the same name in the view's own database (D-PRIO), and removing it brings that zone back
# Needs root (the loader runs as nobody, loopback aliases 127.0.0.2 and 127.0.0.3).  SKIP without karidns, dag, karictl, karidns-dbloader (SQLite3), sqlite3 or perl.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user, loopback aliases)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl ./karicheck "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_inview.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
ALIASES=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() {
    [ $FAILS -ne 0 ] && { echo "--- server log"; tail -30 "$T/srv.log" 2>/dev/null; }
    stop_srv
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
STORE=${DB_STORE:-off}                              # on: the zone store is the directory (run_db_inview_store_test.sh): the zones are stored and not in memory, an attach is no fetch
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

for ip in 127.0.0.2 127.0.0.3; do
    ifconfig lo0 2>/dev/null | grep -q "inet $ip " && continue
    if ifconfig lo0 inet "$ip/32" alias 2>/dev/null || ifconfig lo inet "$ip/32" alias 2>/dev/null; then
        ALIASES="$ALIASES $ip"
    else
        echo "SKIP: loopback alias $ip is not configured (ifconfig lo0 inet $ip/32 alias)"; exit 0
    fi
done

mkdir "$T/db"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
# a, b: shared; g: its NS host is in b (sibling glue); c: the stub of the sharing view has an allow-query; n: not named by any sharing view (added later)
sqlite3 "$T/db/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('a.test', 'NATIVE'), ('b.test', 'NATIVE'), ('g.test', 'NATIVE'), ('c.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 5 3600 600 86400 300', 900, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 3600, 0, 0 FROM domains WHERE name <> 'g.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.b.test', 3600, 0, 0 FROM domains WHERE name = 'g.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.53', 600, 0, 0 FROM domains WHERE name <> 'g.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.80', 300, 0, 0 FROM domains WHERE name <> 'g.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'h' || n.i || '.' || d.name, 'A', '10.0.0.' || (n.i + 1), 300, 0, 0
  FROM domains d, (SELECT 0 AS i UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4) n WHERE d.name = 'a.test';
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains;
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.2' FROM domains;
-- UPDATE (this test's last sections): u: the database lets 127.0.0.1 and 127.0.0.2 update; s: only 127.0.0.1; r: both; w: nobody; d: its stub is added by a reconfiguration (v3 has a d.test of its own)
INSERT INTO domains (name, type) VALUES ('u.test', 'NATIVE'), ('s.test', 'NATIVE'), ('r.test', 'NATIVE'), ('w.test', 'NATIVE'), ('d.test', 'NATIVE'), ('f.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 5 3600 600 86400 300', 900, 0, 0 FROM domains WHERE name IN ('u.test', 's.test', 'r.test', 'w.test', 'd.test', 'f.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 3600, 0, 0 FROM domains WHERE name IN ('u.test', 's.test', 'r.test', 'w.test', 'd.test', 'f.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.53', 600, 0, 0 FROM domains WHERE name IN ('u.test', 's.test', 'r.test', 'w.test', 'd.test', 'f.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.90', 300, 0, 0 FROM domains WHERE name IN ('u.test', 's.test', 'r.test', 'w.test', 'd.test', 'f.test');
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-DNSUPDATE-FROM', '127.0.0.1' FROM domains WHERE name IN ('u.test', 's.test', 'r.test', 'f.test');
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-DNSUPDATE-FROM', '127.0.0.2' FROM domains WHERE name IN ('u.test', 'r.test', 'f.test');
SQL
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
# v3 takes zones from a database of its own: d.test (the name of a zone of v1 that a later reconfiguration shares with v3) and m.test
mkdir "$T/db3"
sqlite3 "$T/db3/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
sqlite3 "$T/db3/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('d.test', 'NATIVE'), ('m.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, name, 'SOA', 'ns1.' || name || ' host.' || name || ' 9 3600 600 86400 300', 900, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.' || name, 3600, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.' || name, 'A', '192.0.2.53', 600, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.77', 300, 0, 0 FROM domains;
SQL
chown -R nobody "$T/db3"; chmod 600 "$T/db3/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf: v1 takes the database, v2 and v3 share some of its zones
    cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify no;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") fetch-rate 5000; park-timeout 4000;
               acl-ceiling { 127.0.0.1; 127.0.0.2; }; memory-limit 64m; auto-reload yes; poll-interval 1; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
view "v1" { match-clients { 127.0.0.1; }; };
view "v2" {
    match-clients { 127.0.0.2; };
    database none;
    in-view-settings view;
    zone "a.test" { in-view "v1"; };
    zone "b.test" { in-view "v1"; };
    zone "g.test" { in-view "v1"; };
    zone "c.test" { in-view "v1"; allow-query { 192.0.2.99; }; };
    zone "ghost.test" { in-view "v1"; };
    zone "u.test" { in-view "v1"; in-view-settings owner; };
    zone "s.test" { in-view "v1"; allow-update { 127.0.0.2; }; };
    zone "r.test" { in-view "v1"; allow-update { 192.0.2.99; }; };
    zone "f.test" { in-view "v1"; };
    zone "w.test" { in-view "v1"; };
${EXTRA_V2:-}
};
view "v3" {
    match-clients { 127.0.0.3; };
    database-file "$T/db3/z.db";
    zone "g.test" { in-view "v1"; };
${EXTRA_V3:-}
};
EOF
}
start_srv() {
    : > "$T/srv.log"
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    SRV=$!
    i=0
    while [ $i -lt 1800 ] && ! grep -q "\[DB\] initial load complete" "$T/srv.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    grep -q "\[DB\] initial load complete" "$T/srv.log" && pass "the startup batch is complete ($((i / 10)) s)" || { fail "no 'initial load complete' after $((i / 10)) s"; tail -20 "$T/srv.log"; }
    store_prefill
    sleep 1
}
issued() { $KCTL dbstatus 2>/dev/null | grep '^fetch:' | sed -n 's/.* issued=\([0-9]*\).*/\1/p' | tail -1; }
oom() { $KCTL -t 5 dbstatus "$1" 2>/dev/null | grep -qE "out of memory|not in memory"; }       # oom ZONE: its data is out of memory
# D SRC ARGS...: dag from the address SRC (127.0.0.1 = v1, 127.0.0.2 = v2, 127.0.0.3 = v3)
D() { s=$1; shift; kari_dag_retry ./dag -b "$s" @127.0.0.1 -p "$PORT" "$@" 2>/dev/null; }
ans() { s=$1; shift; D "$s" "$@" +short +nohexdump +time=5 +tries=1 | head -1; }
rcode() { s=$1; shift; D "$s" "$@" +nohexdump +time=5 +tries=1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
addl() { s=$1; shift; D "$s" "$@" +noall +additional +nohexdump +time=5 +tries=1 | awk '{ print $4 }' | tr '\n' ' '; }
axfr() { s=$1; shift; D "$s" "$@" AXFR +nohexdump +noall +answer | grep -v '^;' | sort; }
wait_oom() {   # wait_oom ZONE SECONDS: the zone's data leaves memory (the cache manager)
    i=0; while kari_poll i $(($2 * 10)) $(($2 + 60)) && ! oom "$1"; do sleep 0.1; i=$((i + 1)); done
    oom "$1"
}
wait_ans() {   # wait_ans SRC NAME EXPECTED SECONDS
    i=0; while kari_poll i $(($4 * 10)) $(($4 + 60)); do [ "$(ans "$1" "$2" A)" = "$3" ] && return 0; sleep 0.1; i=$((i + 1)); done
    return 1
}
upd() {   # upd ZONE SRC NAME: the rcode of an UPDATE that adds NAME.ZONE (A 192.0.2.99), sent from the address SRC
    D "$2" "$1" SOA +nohexdump +time=5 +tries=1 --update-add "$3.$1 300 IN A 192.0.2.99" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1
}
notify_rcode() {   # notify_rcode SRC ZONE: the rcode of a NOTIFY (opcode 4) for ZONE sent from the address SRC
    perl tests/db/udp_notify_probe.pl "$1" 127.0.0.1 "$PORT" "$2"
}

echo "== the configuration is accepted"
conf
./karicheck conf "$T/k.conf" > "$T/kc.out" 2>&1 && pass "karicheck accepts zone { in-view } of zones of the database" || { fail "karicheck: $(head -3 "$T/kc.out")"; }
start_srv

echo "== a zone that is out of memory, through the sharing view"
oom a.test && oom b.test && oom g.test && pass "the zones start out of memory (a summary each)" || fail "a zone is in memory at the start"
I0=$(issued)
R2=$(ans 127.0.0.2 www.a.test)
[ "$R2" = "192.0.2.80" ] && pass "v2: www.a.test is answered (the query waited for the zone of v1)" || fail "v2: www.a.test: '$R2'"
if [ "$STORE" = on ]; then
    [ "$(issued)" = "$I0" ] && ! oom a.test && pass "the zone was attached from the store, in the owner's name (no fetch); it is in memory now" || fail "issued $(issued) (was $I0); a.test out of memory: $(oom a.test && echo yes || echo no)"
    [ "$(ans 127.0.0.1 www.a.test)" = "192.0.2.80" ] && [ "$(issued)" = "$I0" ] && pass "v1 answers from the same zone (no second attach, no fetch)" || fail "v1: $(ans 127.0.0.1 www.a.test); issued $(issued)"
else
    [ "$(issued)" = "$((I0 + 1))" ] && ! oom a.test && pass "one fetch, in the owner's name; the zone is in memory now" || fail "issued $(issued) (was $I0); a.test out of memory: $(oom a.test && echo yes || echo no)"
    [ "$(ans 127.0.0.1 www.a.test)" = "192.0.2.80" ] && [ "$(issued)" = "$((I0 + 1))" ] && pass "v1 answers from the same zone (no second fetch)" || fail "v1: $(ans 127.0.0.1 www.a.test); issued $(issued)"
fi
[ "$(ans 127.0.0.3 www.a.test)" = "" ] && [ "$(rcode 127.0.0.3 www.a.test A)" = "REFUSED" ] && pass "v3 does not name a.test: REFUSED" || fail "v3: www.a.test is served ($(rcode 127.0.0.3 www.a.test A))"
[ "$(rcode 127.0.0.2 www.ghost.test A)" = "REFUSED" ] && pass "v2: a name that is no zone of v1 (ghost.test) is REFUSED" || fail "v2: ghost.test: $(rcode 127.0.0.2 www.ghost.test A)"

echo "== karictl zonestatus / reload name the sharing view"
ZS=$($KCTL zonestatus a.test v2 2>&1)
echo "$ZS" | grep -q "^OK .*source=database view=v1 " && pass "zonestatus a.test v2: the zone of the owner view v1 (the sharing view's name is accepted)" || fail "zonestatus a.test v2: $ZS"
ZS=$($KCTL zonestatus ghost.test v2 2>&1)
echo "$ZS" | grep -q "^OK" && fail "zonestatus ghost.test v2 is answered: $ZS" || pass "zonestatus ghost.test v2: no such zone"
RL=$($KCTL reload a.test v2 2>&1 | head -1)
echo "$RL" | grep -q "^ERROR" && fail "reload a.test v2: $RL" || pass "reload a.test v2: accepted and done in the owner view ($RL)"
grep -q "Received reload command for database zone: a.test (view v1)" "$T/srv.log" && pass "the log says the reload went to view v1" || fail "no 'reload ... (view v1)' line in the log"
# a zone that is out of memory and has not changed is not "not found" (request_clause() took has_entry = false for it)
oom b.test && pass "b.test is out of memory" || fail "b.test is in memory"
RL=$($KCTL reload b.test v2 2>&1 | head -1)
echo "$RL" | grep -q "^OK.*unchanged, serial 5 (not in memory)" && pass "reload b.test v2 (out of memory, unchanged): $RL" || fail "reload b.test v2: $RL"
oom b.test && pass "... and the reload did not read the zone" || fail "b.test was read by the reload"

echo "== AXFR and NOTIFY through the sharing view"
wait_oom a.test 15 > /dev/null
axfr 127.0.0.1 a.test > "$T/a.v1"
wait_oom a.test 15 > /dev/null
axfr 127.0.0.2 a.test > "$T/a.v2"
NA=$(wc -l < "$T/a.v1" | tr -d ' ')
[ "$NA" -ge 10 ] && cmp -s "$T/a.v1" "$T/a.v2" && pass "AXFR of a.test through v2 is the same record set as through v1 ($NA records), also when the zone was out of memory" || { fail "AXFR differs or is short ($NA records)"; diff "$T/a.v1" "$T/a.v2" | head -5; }
axfr 127.0.0.3 a.test > "$T/a.v3"
[ ! -s "$T/a.v3" ] && pass "AXFR through v3 (a.test is not shared there) gives nothing" || fail "AXFR through v3: $(head -2 "$T/a.v3")"
N1=$(notify_rcode 127.0.0.1 a.test)
N2=$(notify_rcode 127.0.0.2 a.test)
[ -n "$N1" ] && [ "$N1" = "$N2" ] && pass "NOTIFY for a.test: the same answer through v1 and v2 (rcode $N1)" || fail "NOTIFY: v1 '$N1', v2 '$N2'"
wait_oom b.test 15 > /dev/null
N1=$(notify_rcode 127.0.0.1 b.test)
N2=$(notify_rcode 127.0.0.2 b.test)
[ -n "$N1" ] && [ "$N1" = "$N2" ] && oom b.test && pass "... and for b.test (out of memory) through v1 and v2 (rcode $N1), and the zone was not read for it" || fail "NOTIFY b.test: v1 '$N1', v2 '$N2'; out of memory: $(oom b.test && echo yes || echo no)"

echo "== sibling glue comes from the view of the query"
ans 127.0.0.1 www.b.test > /dev/null          # b.test in memory
G1=$(addl 127.0.0.1 g.test NS)
G2=$(addl 127.0.0.2 g.test NS)
G3=$(addl 127.0.0.3 g.test NS)
[ "$G1" = "A " ] && [ "$G2" = "A " ] && pass "the glue of ns1.b.test (a sibling) is in the answer in v1 and in v2 (both name b.test)" || fail "glue: v1 '$G1', v2 '$G2'"
[ -z "$G3" ] && [ "$(ans 127.0.0.3 g.test NS)" != "" ] && pass "... and not in v3, which names g.test and not b.test" || fail "glue in v3: '$G3'"

echo "== the ACL follows in-view-settings"
[ "$(rcode 127.0.0.1 www.c.test A)" = "NOERROR" ] && pass "v1: c.test is answered" || fail "v1: c.test $(rcode 127.0.0.1 www.c.test A)"
[ "$(rcode 127.0.0.2 www.c.test A)" = "REFUSED" ] && pass "v2 (in-view-settings view): the stub's allow-query refuses this client" || fail "v2: c.test $(rcode 127.0.0.2 www.c.test A)"
[ "$(rcode 127.0.0.2 www.a.test A)" = "NOERROR" ] && pass "v2: a.test, whose stub has no allow-query, is answered" || fail "v2: a.test $(rcode 127.0.0.2 www.a.test A)"

echo "== only the names written are shared; the database may change"
sqlite3 "$T/db/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('n.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.n.test host.n.test 5 3600 600 86400 300', 900, 0, 0 FROM domains WHERE name = 'n.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.n.test', 'A', '192.0.2.81', 300, 0, 0 FROM domains WHERE name = 'n.test';
SQL
wait_ans 127.0.0.1 www.n.test 192.0.2.81 15 && pass "n.test, added to the database, is served in v1" || fail "v1: n.test is not served"
[ "$(rcode 127.0.0.2 www.n.test A)" = "REFUSED" ] && pass "... and not in v2, which does not name it" || fail "v2: n.test $(rcode 127.0.0.2 www.n.test A)"
sqlite3 "$T/db/z.db" "DELETE FROM records WHERE domain_id = (SELECT id FROM domains WHERE name = 'a.test'); DELETE FROM domainmetadata WHERE domain_id = (SELECT id FROM domains WHERE name = 'a.test'); DELETE FROM domains WHERE name = 'a.test';"
i=0; while kari_poll i 300 && [ "$(rcode 127.0.0.1 www.a.test A)" != "REFUSED" ]; do sleep 0.1; i=$((i + 1)); done
[ "$(rcode 127.0.0.1 www.a.test A)" = "REFUSED" ] && [ "$(rcode 127.0.0.2 www.a.test A)" = "REFUSED" ] && pass "a.test, removed from the database, is gone from v1 and from v2 (the configuration is the same)" || fail "after the removal: v1 $(rcode 127.0.0.1 www.a.test A), v2 $(rcode 127.0.0.2 www.a.test A)"
[ "$(ans 127.0.0.2 www.b.test)" = "192.0.2.80" ] && pass "v2 goes on serving b.test" || fail "v2: b.test: $(ans 127.0.0.2 www.b.test)"
sqlite3 "$T/db/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('a.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.a.test host.a.test 6 3600 600 86400 300', 900, 0, 0 FROM domains WHERE name = 'a.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.a.test', 'A', '192.0.2.82', 300, 0, 0 FROM domains WHERE name = 'a.test';
SQL
wait_ans 127.0.0.2 www.a.test 192.0.2.82 15 && pass "a.test is back in the database: v2 serves it again, with no change of the configuration" || fail "v2: a.test after it returned: '$(ans 127.0.0.2 www.a.test)'"

echo "== karictl reload through the sharing view: a zone that is not in memory, and one that is not in the database"
oom w.test && pass "w.test is out of memory" || fail "w.test is in memory"
RL=$($KCTL reload w.test v2 force 2>&1 | head -1)
RL1=$($KCTL reload w.test v1 force 2>&1 | head -1)
if [ "$STORE" = on ]; then
    # force reads the body whatever the stamp says, also of a zone that is not in memory (nearly every zone of a big server is stored and not in memory: a force that did nothing for them would be of no use)
    echo "$RL" | grep -q "^OK zone w.test. (view v1): applied, serial 5" && [ "$RL" = "$RL1" ] && pass "reload w.test v2 force: the answer of the owner view v1, as for v1 itself; force reads the zone ($RL)" || fail "reload w.test v2 force: '$RL'; v1: '$RL1'"
    ! oom w.test && pass "... and the zone is in memory now" || fail "w.test is not in memory after the forced reload"
else
    echo "$RL" | grep -q "^OK zone w.test. (view v1): unchanged, serial 5 (not in memory)" && [ "$RL" = "$RL1" ] && pass "reload w.test v2 force: the answer of the owner view v1, as for v1 itself, for a zone that is not in memory ($RL)" || fail "reload w.test v2 force: '$RL'; v1: '$RL1'"
    oom w.test && pass "... and the reload did not read the zone" || fail "w.test was read by the reload"
fi
[ "$(ans 127.0.0.2 www.w.test)" = "192.0.2.90" ] && pass "v2 answers www.w.test (a query reads it)" || fail "v2: www.w.test '$(ans 127.0.0.2 www.w.test)'"
RL=$($KCTL reload ghost.test v2 2>&1 | head -1)
echo "$RL" | grep -q "^ERROR.*not in the database" && pass "reload ghost.test v2 (no such zone in v1): $RL" || fail "reload ghost.test v2: $RL"

echo "== UPDATE through the sharing view (one zone: the change is in both views)"
oom u.test && oom s.test && oom r.test && oom f.test && pass "u.test, s.test, r.test and f.test are out of memory (an UPDATE waits for the zone)" || fail "a zone of the UPDATE tests is in memory"
upd_is() {   # upd_is DESCRIPTION WANT ZONE SRC NAME: an UPDATE that adds NAME.ZONE from the address SRC
    d=$1; w=$2; shift 2
    got=$(upd "$@")
    [ "$got" = "$w" ] && pass "$d" || fail "$d (got '$got', want $w)"
}
I0=$(issued)
upd_is "u.test through v2 (in-view-settings owner, 127.0.0.2 is in ALLOW-DNSUPDATE-FROM and in the ceiling): NOERROR" NOERROR u.test 127.0.0.2 via2
if [ "$STORE" = on ]; then
    [ "$(issued)" = "$I0" ] && pass "... the zone was attached from the store, in the owner's name (no fetch)" || fail "fetches: $(issued) (was $I0)"
else
    [ "$(issued)" = "$((I0 + 1))" ] && pass "... the zone was read once, in the owner's name" || fail "fetches: $(issued) (was $I0)"
fi
[ "$(ans 127.0.0.1 via2.u.test)" = "192.0.2.99" ] && [ "$(ans 127.0.0.2 via2.u.test)" = "192.0.2.99" ] && pass "... and the new name is in v1 and in v2 (one zone)" || fail "via2.u.test: v1 '$(ans 127.0.0.1 via2.u.test)', v2 '$(ans 127.0.0.2 via2.u.test)'"
upd_is "u.test through v1: NOERROR" NOERROR u.test 127.0.0.1 via1
[ "$(ans 127.0.0.2 via1.u.test)" = "192.0.2.99" ] && pass "... and the name added through v1 is in v2" || fail "via1.u.test through v2: '$(ans 127.0.0.2 via1.u.test)'"
S1=$(ans 127.0.0.1 u.test SOA | awk '{ print $3 }'); S2=$(ans 127.0.0.2 u.test SOA | awk '{ print $3 }')
[ -n "$S1" ] && [ "$S1" = "$S2" ] && [ "$S1" -gt 5 ] && pass "one SOA serial in both views, bumped by the updates ($S1)" || fail "serial: v1 '$S1', v2 '$S2'"
V3=$(upd u.test 127.0.0.3 via3)
case $V3 in REFUSED|NOTAUTH) pass "u.test through v3 (the view does not name the zone): $V3" ;; *) fail "u.test through v3: '$V3'" ;; esac
[ -z "$(ans 127.0.0.1 via3.u.test)" ] && pass "... and nothing was added" || fail "via3.u.test was added"
upd_is "s.test through v2 (in-view-settings view: the stub's allow-update, which the database does not list): NOERROR" NOERROR s.test 127.0.0.2 via2
upd_is "s.test through v1 (the database lists 127.0.0.1): NOERROR" NOERROR s.test 127.0.0.1 via1
[ "$(ans 127.0.0.1 via2.s.test)" = "192.0.2.99" ] && pass "s.test: the update made through v2 is in v1" || fail "via2.s.test through v1: '$(ans 127.0.0.1 via2.s.test)'"
upd_is "r.test through v2 (in-view-settings view, the stub lists 192.0.2.99 only; the database lists 127.0.0.2): REFUSED" REFUSED r.test 127.0.0.2 via2
upd_is "f.test through v2 (in-view-settings view, the stub has no allow-update: the owner zone's list, which has 127.0.0.2): NOERROR" NOERROR f.test 127.0.0.2 via2
upd_is "r.test through v1 (the database lists 127.0.0.1): NOERROR" NOERROR r.test 127.0.0.1 via1
[ -z "$(ans 127.0.0.2 via2.r.test)" ] && [ "$(ans 127.0.0.2 via1.r.test)" = "192.0.2.99" ] && pass "r.test: the refused name is absent, the accepted one is in v2" || fail "r.test: via2 '$(ans 127.0.0.2 via2.r.test)', via1 '$(ans 127.0.0.2 via1.r.test)'"
upd_is "w.test through v1 (the database lists nobody): REFUSED" REFUSED w.test 127.0.0.1 via1
upd_is "w.test through v2: REFUSED" REFUSED w.test 127.0.0.2 via2
upd_is "ghost.test through v2 (no such zone in v1): NOTAUTH" NOTAUTH ghost.test 127.0.0.2 via2

echo "== a reconfiguration that adds an in-view stub hides the zone of the same name in the view's own database (D-PRIO)"
[ "$(ans 127.0.0.3 www.d.test)" = "192.0.2.77" ] && pass "v3 serves its own d.test" || fail "v3: www.d.test '$(ans 127.0.0.3 www.d.test)'"
EXTRA_V3='    zone "d.test" { in-view "v1"; };'
conf
$KCTL reconfig > /dev/null 2>&1
wait_ans 127.0.0.3 www.d.test 192.0.2.90 15 && pass "after the reconfiguration v3 answers d.test from the zone of v1 (the stub hides v3's own)" || fail "v3: www.d.test '$(ans 127.0.0.3 www.d.test)' after the stub was added"
$KCTL dbstatus d.test 2>&1 | grep "view v3" | grep -q "shadowed" && pass "karictl dbstatus d.test: the zone of v3's database is shadowed" || fail "dbstatus d.test: $($KCTL dbstatus d.test 2>&1 | grep 'view v3')"
[ "$(ans 127.0.0.3 www.m.test)" = "192.0.2.77" ] && pass "m.test (no stub) is still served from v3's database" || fail "v3: www.m.test '$(ans 127.0.0.3 www.m.test)'"
EXTRA_V3=""
conf
$KCTL reconfig > /dev/null 2>&1
wait_ans 127.0.0.3 www.d.test 192.0.2.77 15 && pass "the stub removed again: v3's own d.test is served" || fail "v3: www.d.test '$(ans 127.0.0.3 www.d.test)' after the stub was removed"

echo "== a reload of the configuration keeps the sharing"
$KCTL reconfig > /dev/null 2>&1
sleep 2
[ "$(ans 127.0.0.2 www.b.test)" = "192.0.2.80" ] && pass "after karictl reconfig v2 still serves b.test" || fail "after reconfig: v2 b.test '$(ans 127.0.0.2 www.b.test)'"
[ "$(rcode 127.0.0.3 www.b.test A)" = "REFUSED" ] && pass "and v3 still does not" || fail "v3: b.test $(rcode 127.0.0.3 www.b.test A)"
grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null && fail "sanitizer report in the server log" || pass "no sanitizer report in the server log"
stop_srv

echo
echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

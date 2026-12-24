#!/bin/sh
# run_db_notify_test.sh - NOTIFY for database zones that are not in memory (D1a step 7, design 7 "NOTIFY の送信"), with the real karidns, the real
# karidns-dbloader and SQLite3; tests/mock_notify_sink.pl plays the name servers (one per loopback address, all at the server's port: the NS hosts of a zone are
# notified at options { port }).
#
#   - nothing is sent at the start of the server (every zone is new to the directory), after a restart of the loader, or after `karictl reload` (nothing changed):
#     no NOTIFY storm (RFC 1996 4.5 and the first load of a zone in memory send none either)
#   - a zone that is out of memory and changes in the database (a summary with a new serial) is notified, RFC 1996 3.2: to the addresses of its NS hosts that the
#     loader found by name in the database -- the hosts ns1.prov.test and ns2.prov.test live in another zone (prov.test), which is out of memory as well -- and to the
#     address of a host inside the zone (the glue of the apex); another zone is not notified; the zones stay out of memory
#   - a zone in memory is notified as before (the NS host inside the zone)
#   - notify explicit: only the also-notify list (ALSO-NOTIFY of the zone) is notified, not the NS hosts; notify no: nobody
#   - notify no -> yes by `karictl reconfig` while c1.test has a new serial that was not reloaded: the walk after the reload fetches the summaries (mode 1); that of
#     c1.test carries the new serial and the addresses of the NS hosts outside the zone (tag 22; before 0.7 it did not), and its NOTIFY reaches ns1.prov.test and ns2.prov.test
#   - `karictl notify` of a zone out of memory sends from its apex (before 0.7: "ERROR ... hidden by another zone" and nothing sent); a zone with no apex (nine NS names) is read
#     first; with karidns-evict: a zone in memory whose NS host ns2.prov.test is in prov.test (out of memory, and not an NS host of prov.test, so not in its apex glue) has prov.test
#     read for the address, and a zone taken out of memory (its apex made from its image, which has no address of a host outside the zone) does the same for `karictl notify`
# With the zone store (DB_STORE=on, run_db_notify_store_test.sh) the zones are stored and not in memory after a restart on the store; a changed zone is read when `karictl reload <zone>` asks (the
# new body is installed and the NOTIFY is sent from the zone in memory), the address of an NS host that is in another stored zone comes from that zone, which is attached for the NOTIFY (there is no
# apex block and no address list of the loader), so those zones are in memory afterwards.  The NOTIFYs that are sent, and to whom, are the same in both modes.
# Needs root (the loader runs as nobody, loopback aliases 127.0.0.2 .. 127.0.0.6).  SKIP without karidns, dag, karictl, karidns-dbloader (SQLite3), sqlite3 or perl.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user, loopback aliases)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
perl -MIO::Socket::IP -MDigest::SHA -MMIME::Base64 -e 1 2>/dev/null || { echo "SKIP: perl modules IO::Socket::IP, Digest::SHA, MIME::Base64 missing"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_notify.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
PIDS=""
ALIASES=""
stop_srv() {
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    SRV=""
}
cleanup() {
    if [ $FAILS -ne 0 ]; then echo "--- sink logs"; for n in 2 3 4 5 6; do echo "127.0.0.$n:"; cat "$T/l$n" 2>/dev/null; cat "$T/sink$n.err" 2>/dev/null; done; echo "--- server log (Notify, DB)"; grep -E "Notify|\\[DB\\]" "$T/srv.log" 2>/dev/null | tail -30; echo "--- loopback aliases now"; ifconfig lo0 2>/dev/null | grep "inet 127.0.0\."; fi
    kari_kill_tree $PIDS                     # (the sinks)
    stop_srv
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
STORE=${DB_STORE:-off}                              # on: the zone store is the directory (run_db_notify_store_test.sh)
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

for ip in 127.0.0.2 127.0.0.3 127.0.0.4 127.0.0.5 127.0.0.6; do
    ifconfig lo0 2>/dev/null | grep -q "inet $ip " && continue
    if ifconfig lo0 inet "$ip/32" alias 2>/dev/null || ifconfig lo inet "$ip/32" alias 2>/dev/null; then
        ALIASES="$ALIASES $ip"
    else
        echo "SKIP: loopback alias $ip is not configured (ifconfig lo0 inet $ip/32 alias)"; exit 0
    fi
done

# ensure_aliases: an alias that another test on this host took away (the cleanup of a test removes the aliases it added; the tests of the suite that use them run one at a time, but another run on the same host does not
# know) is put back, with a NOTE: the sinks work again as soon as their address is there.  Called before every change, so that the NOTIFY it causes is not sent to an address that is gone.
ensure_aliases() {
    for ip in 127.0.0.2 127.0.0.3 127.0.0.4 127.0.0.5 127.0.0.6; do
        ifconfig lo0 2>/dev/null | grep -q "inet $ip " && continue
        if ifconfig lo0 inet "$ip/32" alias 2>/dev/null || ifconfig lo inet "$ip/32" alias 2>/dev/null; then
            echo "  [NOTE] the loopback alias $ip was gone (another test on this host took it away): put back"
            case " $ALIASES " in *" $ip "*) ;; *) ALIASES="$ALIASES $ip" ;; esac
        fi
    done
}

mkdir "$T/db"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
# c1, c2: customers whose NS hosts are in prov.test; prov.test: the provider; inz: a host inside the zone; res: the zone that a query loads (its host inside the zone);
# res2: loaded by a query as well, its NS host is in prov.test (out of memory); also: ALSO-NOTIFY
sqlite3 "$T/db/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('c1.test', 'NATIVE'), ('c2.test', 'NATIVE'), ('prov.test', 'NATIVE'), ('inz.test', 'NATIVE'), ('res.test', 'NATIVE'), ('res2.test', 'NATIVE'), ('also.test', 'NATIVE'), ('many.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled)
  SELECT id, name, 'SOA', 'ns0.' || name || ' host.' || name || ' 1 3600 600 86400 300', 900, 0, 0 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.prov.test', 3600, 0, 0 FROM domains WHERE name IN ('c1.test', 'c2.test', 'also.test', 'res2.test');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns2.prov.test', 3600, 0, 0 FROM domains WHERE name = 'c1.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.prov.test', 3600, 0, 0 FROM domains WHERE name = 'prov.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.prov.test', 'A', '127.0.0.2', 600, 0, 0 FROM domains WHERE name = 'prov.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns2.prov.test', 'A', '127.0.0.3', 600, 0, 0 FROM domains WHERE name = 'prov.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.inz.test', 3600, 0, 0 FROM domains WHERE name = 'inz.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.inz.test', 'A', '127.0.0.4', 600, 0, 0 FROM domains WHERE name = 'inz.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.res.test', 3600, 0, 0 FROM domains WHERE name = 'res.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.res.test', 'A', '127.0.0.5', 600, 0, 0 FROM domains WHERE name = 'res.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.80', 300, 0, 0 FROM domains;
INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.6:$PORT' FROM domains WHERE name = 'also.test';
-- many.test: nine NS names (more than an apex holds, ZDIR_APEX_NS_MAX 8): no apex while it is out of memory; every name server has the address 127.0.0.4
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, d.name, 'NS', 'ns' || n.i || '.many.test', 3600, 0, 0 FROM domains d, (SELECT 1 AS i UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) n WHERE d.name = 'many.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'ns' || n.i || '.many.test', 'A', '127.0.0.4', 600, 0, 0 FROM domains d, (SELECT 1 AS i UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) n WHERE d.name = 'many.test';
SQL
chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf NOTIFY-MODE
    cat > "$T/k.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; notify $1; notify-rate 100; minimal-responses yes;
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") fetch-rate 5000; acl-ceiling { 127.0.0.1; }; memory-limit 64m; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF
}
# the name servers: one sink per address, all at the server's port, each with its own log
: > "$T/l2"; : > "$T/l3"; : > "$T/l4"; : > "$T/l5"; : > "$T/l6"
for n in 2 3 4 5 6; do
    perl tests/mock_notify_sink.pl --log "$T/l$n" --bind "127.0.0.$n:$PORT" --answer 2> "$T/sink$n.err" &
    PIDS="$PIDS $!"
done
# (each sink says READY on stderr once it is bound; a slow host is waited for, a sink that died is reported)
i=0
while [ $i -lt 600 ]; do
    r=0
    for n in 2 3 4 5 6; do grep -q READY "$T/sink$n.err" 2>/dev/null && r=$((r + 1)); done
    [ $r -eq 5 ] && break
    sleep 0.1; i=$((i + 1))
done
if [ $r -ne 5 ]; then echo "  [FAIL] only $r of 5 NOTIFY sinks are bound after $((i / 10)) s"; cat "$T"/sink*.err; exit 1; fi
start_srv() {
    : > "$T/srv.log"                     # (the background job truncates it later: the line of the previous server must not be seen as this one's)
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    SRV=$!
    i=0
    while [ $i -lt 1800 ] && ! grep -q "\[DB\] initial load complete" "$T/srv.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    grep -q "\[DB\] initial load complete" "$T/srv.log" && pass "the startup batch is complete ($((i / 10)) s)" || { fail "no 'initial load complete' after $((i / 10)) s"; tail -20 "$T/srv.log"; }
    store_prefill
    sleep 1
}
oom() { $KCTL dbstatus "$1" 2>/dev/null | grep -qE "out of memory|not in memory"; }       # oom ZONE: its data is out of memory
q() { ./dag @127.0.0.1 -p "$PORT" "$1" A +short +nohexdump +time=5 +tries=1 2>/dev/null | head -1; }
got() { grep -c "qname=$2 " "$T/l$1" 2>/dev/null; }                        # got N ZONE: the NOTIFY messages the sink at 127.0.0.N received for the zone
all_empty() { for n in 2 3 4 5 6; do [ -s "$T/l$n" ] && return 1; done; return 0; }
wait_got() {   # wait_got N ZONE SECONDS
    i=0; while kari_poll i $(($3 * 10)) $(($3 + 60)) && [ "$(got "$1" "$2")" -eq 0 ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(got "$1" "$2")" -gt 0 ]
}
bump() {   # bump ZONE SERIAL: the SOA serial changes in the database and the loader reads the zone (karictl reload)
    ensure_aliases
    sqlite3 "$T/db/z.db" "UPDATE records SET content = 'ns0.$1 host.$1 $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1'"
    $KCTL reload "$1" > /dev/null 2>&1
}

echo "== notify yes: the zones are out of memory, nothing is sent at the start"
conf yes
start_srv
oom c1.test && oom prov.test && oom inz.test && oom res.test && pass "the zones start out of memory (a summary each)" || fail "a zone is in memory at the start"
sleep 5
all_empty && pass "no NOTIFY at the start of the server (no storm)" || { fail "NOTIFY at the start"; cat "$T"/l[2-6]; }
LP=$(pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | head -1)
if [ -n "$LP" ]; then
    kill -9 "$LP"
    i=0; while [ $i -lt 300 ]; do NLP=$(pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | head -1); [ -n "$NLP" ] && [ "$NLP" != "$LP" ] && break; sleep 0.1; i=$((i + 1)); done
    sleep 5
    all_empty && pass "no NOTIFY after the loader was restarted (its comparison with the Backend's inventory sends nothing for a zone that did not change)" || { fail "NOTIFY after the loader restart"; cat "$T"/l[2-6]; }
else
    fail "no loader process"
fi
$KCTL reload > /dev/null 2>&1
sleep 4
all_empty && pass "no NOTIFY after a reload that changed nothing" || { fail "NOTIFY after a full reload"; cat "$T"/l[2-6]; }

echo "== a zone that is out of memory changes: its NS hosts live in another zone that is out of memory"
bump c1.test 2
if wait_got 2 c1.test 10 && wait_got 3 c1.test 10; then
    pass "c1.test: NOTIFY to ns1.prov.test (127.0.0.2) and ns2.prov.test (127.0.0.3): the addresses come from the database (the loader), not from a zone in memory"
else fail "c1.test: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test)"; fi
sleep 1
[ "$(got 2 c1.test)" -eq 1 ] && [ "$(got 3 c1.test)" -eq 1 ] && pass "each of the two name servers got exactly one NOTIFY (a NOTIFY that waited for a zone of the store does not repeat the ones that were sent)" || fail "c1.test: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test) NOTIFY messages (one each expected)"
[ "$(got 4 c1.test)" -eq 0 ] && [ "$(got 5 c1.test)" -eq 0 ] && [ "$(got 2 inz.test)" -eq 0 ] && [ "$(got 2 c2.test)" -eq 0 ] && pass "only c1.test was notified, and only its two hosts" || fail "unexpected NOTIFY: $(cat "$T"/l[2-6])"
if [ "$STORE" = on ]; then
    ! oom c1.test && ! oom prov.test && pass "c1.test is in memory with its new serial and prov.test was attached for the addresses of its name servers (no summary, no address list of the loader)" || fail "c1.test / prov.test are not in memory"
else
    oom c1.test && oom prov.test && pass "c1.test and prov.test are still out of memory (nothing was read for the NOTIFY)" || fail "a zone was read"
fi
if [ "$STORE" = on ]; then
    pass "(the zone is in memory when its NOTIFY is sent: the log line of a zone out of memory does not apply)"
else
    grep -q "zone 'c1.test.' (data out of memory): NOTIFY to 2 address" "$T/srv.log" && pass "logged: [Notify] zone 'c1.test.' (data out of memory): NOTIFY to 2 address(es)" || fail "no log line for c1.test: $(grep Notify "$T/srv.log" | tail -3)"
fi
$KCTL dbstatus 2>/dev/null | grep -q "^notify of zones out of memory: queued=[1-9]" && pass "karictl dbstatus counts it (queued)" || fail "dbstatus: $($KCTL dbstatus 2>/dev/null | grep '^notify')"
bump c2.test 2
wait_got 2 c2.test 10 && pass "c2.test (one NS host in prov.test): NOTIFY to ns1.prov.test" || fail "c2.test: 127.0.0.2 got $(got 2 c2.test)"
sleep 1
[ "$(got 3 c2.test)" -eq 0 ] && pass "... and not to ns2.prov.test (c2.test has no such NS host)" || fail "c2.test was sent to 127.0.0.3"

echo "== the NS host is inside the zone: the glue of the apex"
bump inz.test 2
wait_got 4 inz.test 10 && pass "inz.test: NOTIFY to ns1.inz.test (127.0.0.4)" || fail "inz.test: 127.0.0.4 got $(got 4 inz.test)"
if [ "$STORE" = on ]; then
    ! oom inz.test && pass "inz.test is in memory with its new serial (the reload read it)" || fail "inz.test is not in memory"
else
    oom inz.test && pass "inz.test is still out of memory" || fail "inz.test was read"
fi

# (minimal-responses: an answer of res2.test would carry its NS with the glue of ns1.prov.test, and the glue of a sibling that is out of memory is asked for in the
# background since D1a step 8: prov.test must stay out of memory here to show the apex path)
echo "== a zone in memory is notified as before"
[ "$(q www.res.test)" = "192.0.2.80" ] && ! oom res.test && pass "a query loads res.test" || fail "res.test was not loaded"
bump res.test 2
wait_got 5 res.test 10 && pass "res.test (in memory): NOTIFY to ns1.res.test (127.0.0.5), from its image" || fail "res.test: 127.0.0.5 got $(got 5 res.test)"
if [ "$STORE" = on ]; then
    [ "$(q www.res2.test)" = "192.0.2.80" ] && ! oom res2.test && pass "a query loads res2.test, whose NS host ns1.prov.test is in prov.test (attached, as the NOTIFY of c1.test needed it)" || fail "res2.test was not loaded"
else
    [ "$(q www.res2.test)" = "192.0.2.80" ] && ! oom res2.test && oom prov.test && pass "a query loads res2.test, whose NS host ns1.prov.test is in prov.test, which is out of memory" || fail "res2.test was not loaded"
fi
bump res2.test 2
wait_got 2 res2.test 10 && pass "res2.test (in memory): NOTIFY to ns1.prov.test (127.0.0.2): the address is in the glue of the apex of prov.test, which is out of memory" || fail "res2.test: 127.0.0.2 got $(got 2 res2.test)"
if [ "$STORE" = on ]; then
    pass "(prov.test is in memory: its address is the glue of its own zone)"
else
    oom prov.test && pass "prov.test is still out of memory" || fail "prov.test was read"
fi

echo "== a secondary of the database becomes a primary: its own secondaries have the version it served"
sqlite3 "$T/db/z.db" <<SQL
INSERT INTO domains (name, type) VALUES ('turn.test', 'NATIVE');
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns0.turn.test host.turn.test 1 3600 600 86400 300', 900, 0, 0 FROM domains WHERE name = 'turn.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'ns1.turn.test', 3600, 0, 0 FROM domains WHERE name = 'turn.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'ns1.turn.test', 'A', '127.0.0.4', 600, 0, 0 FROM domains WHERE name = 'turn.test';
INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.turn.test', 'A', '192.0.2.80', 300, 0, 0 FROM domains WHERE name = 'turn.test';
SQL
serial() { ./dag @127.0.0.1 -p "$PORT" "$1" SOA +short +nohexdump +time=5 +tries=1 2>/dev/null | awk '{ print $3; exit }'; }
is_sec() { $KCTL -t 5 dbstatus turn.test 2>/dev/null | grep -q "type: secondary"; }
turn() {   # turn TYPE SERIAL SECONDS: the type and the serial change together, and the server has them
    ensure_aliases
    sqlite3 "$T/db/z.db" "BEGIN; UPDATE domains SET type = '$1', master = '127.0.0.1:1' WHERE name = 'turn.test'; UPDATE records SET content = 'ns0.turn.test host.turn.test $2 3600 600 86400 300' WHERE type = 'SOA' AND name = 'turn.test'; COMMIT"
    $KCTL reload turn.test > /dev/null 2>&1
    i=0
    while kari_poll i 150; do
        if [ "$1" = SLAVE ]; then is_sec && [ "$(serial turn.test)" = "$2" ] && return 0
        else ! is_sec && [ "$(serial turn.test)" = "$2" ] && return 0; fi
        sleep 0.1; i=$((i + 1))
    done
    return 1
}
turn NATIVE 1 && [ "$(q www.turn.test)" = "192.0.2.80" ] && pass "turn.test is a primary with serial 1" || fail "turn.test: $(serial turn.test)"
turn SLAVE 1 && pass "turn.test is a secondary that answers with the data it had (its master is down)" || fail "turn.test as a SLAVE: $(serial turn.test)"
turn NATIVE 1 && pass "turn.test is a primary again, with the same serial" || fail "turn.test as a NATIVE: $(serial turn.test)"
sleep 3
[ "$(got 4 turn.test)" -eq 0 ] && pass "no NOTIFY: no version changed" || fail "turn.test: 127.0.0.4 got $(got 4 turn.test) for the same serial"
turn SLAVE 1 && turn NATIVE 2 && pass "a secondary again, then a primary with serial 2" || fail "turn.test: $(serial turn.test)"
wait_got 4 turn.test 10 && pass "turn.test: NOTIFY to ns1.turn.test (127.0.0.4)" || fail "turn.test became a primary with a newer serial: 127.0.0.4 got $(got 4 turn.test)"
sleep 1
[ "$(got 4 turn.test)" -eq 1 ] && pass "... one" || fail "turn.test: 127.0.0.4 got $(got 4 turn.test) (one expected)"
stop_srv
: > "$T/l2"; : > "$T/l3"; : > "$T/l4"; : > "$T/l5"; : > "$T/l6"

echo "== notify explicit: the also-notify list only"
conf explicit
start_srv
sleep 3
all_empty && pass "no NOTIFY at the start" || { fail "NOTIFY at the start"; cat "$T"/l[2-6]; }
bump also.test 2
wait_got 6 also.test 10 && pass "also.test: NOTIFY to the address of its ALSO-NOTIFY metadata (127.0.0.6)" || fail "also.test: 127.0.0.6 got $(got 6 also.test)"
bump c1.test 3
sleep 4
[ "$(got 2 also.test)" -eq 0 ] && [ "$(got 2 c1.test)" -eq 0 ] && [ "$(got 3 c1.test)" -eq 0 ] && pass "the NS hosts (ns1.prov.test, ns2.prov.test) are not notified; a zone with no also-notify list sends nothing" || fail "NOTIFY to an NS host: $(cat "$T"/l[2-6])"
stop_srv
: > "$T/l2"; : > "$T/l3"; : > "$T/l4"; : > "$T/l5"; : > "$T/l6"

echo "== notify no"
conf no
start_srv
bump c1.test 4
bump also.test 3
bump inz.test 3
sleep 5
all_empty && pass "nothing is sent" || { fail "NOTIFY with notify no"; cat "$T"/l[2-6]; }

echo "== notify no -> yes by reconfig: the apex comes from the summary of a fetch (mode 1), with the addresses of the NS hosts outside the zone"
# notify no: the zones out of memory keep no apex.  c1.test changes in the database and nobody reloads it (no auto-reload): the directory still has serial 4.  After the
# reconfig the Backend asks the loader for the summary of each zone out of memory (the walk); that of c1.test has serial 5, so the Backend notifies from it (RFC 1996
# 3.2).  Until 0.7 the summary of a fetch carried tags 15..21 but not 22: c1.test had no address for ns1.prov.test / ns2.prov.test (prov.test is out of memory too) and
# the NOTIFY reached nobody, and the batch of serial 5 that came later notified nobody either (the serial was not new any more).
# With the store the zones are stored and keep no apex block, and the store learns of the change from a reload only: there is nothing to check.
if [ "$STORE" = on ]; then
    pass "(the zone store: no summary of a fetch, no apex walk for stored zones)"
else
    ensure_aliases
    sqlite3 "$T/db/z.db" "UPDATE records SET content = 'ns0.c1.test host.c1.test 5 3600 600 86400 300' WHERE type = 'SOA' AND name = 'c1.test'"
    W0=$($KCTL dbstatus 2>/dev/null | grep "^apex:" | sed -n 's/.*walks=\([0-9]*\).*/\1/p')
    conf yes
    $KCTL reconfig > /dev/null 2>&1
    i=0
    while kari_poll i 300; do
        A=$($KCTL -t 5 dbstatus 2>/dev/null | grep "^apex:")
        AS=$(echo "$A" | sed -n 's/.*asked=\([0-9]*\).*/\1/p'); AN=$(echo "$A" | sed -n 's/.*answered=\([0-9]*\).*/\1/p'); AW=$(echo "$A" | sed -n 's/.*walking=\([0-9]*\).*/\1/p')
        AK=$(echo "$A" | sed -n 's/.*walks=\([0-9]*\).*/\1/p'); AQ=$(echo "$A" | sed -n 's/.*queued=\([0-9]*\).*/\1/p')
        [ "${AK:-0}" -gt "${W0:-0}" ] && [ "$AS" = "${AN:-x}" ] && [ "${AW:-1}" = "0" ] && [ "${AQ:-1}" = "0" ] && break
        sleep 0.1; i=$((i + 1))
    done
    [ "${AK:-0}" -gt "${W0:-0}" ] && [ "${AS:-0}" -gt 0 ] && [ "$AS" = "$AN" ] && pass "the walk after the reconfig asked for the summaries and got them ($A)" || fail "the walk: $A"
    if wait_got 2 c1.test 10 && wait_got 3 c1.test 10; then
        pass "c1.test (serial 5 in the summary of a fetch): NOTIFY to ns1.prov.test (127.0.0.2) and ns2.prov.test (127.0.0.3), the addresses of tag 22"
    else fail "c1.test: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test) (the summary of a fetch without its NOTIFY addresses)"; fi
    oom c1.test && oom prov.test && pass "c1.test and prov.test are still out of memory" || fail "c1.test / prov.test were read"
fi
grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null && fail "sanitizer report in the server log" || pass "no sanitizer report in the server log"
stop_srv
: > "$T/l2"; : > "$T/l3"; : > "$T/l4"; : > "$T/l5"; : > "$T/l6"

echo "== karictl notify of a zone out of memory; a zone taken out of memory (its apex made from its image)"
# the test hook (karictl evict) is in karidns-evict; this phase runs that build when the server of the run is another one
has_hook() { [ -x "$1" ] && grep -q 'no such zone in memory' "$1" 2>/dev/null; }
HOOKBIN=""
if has_hook "$KARIDNS"; then HOOKBIN=$KARIDNS; elif has_hook ./karidns-evict; then HOOKBIN=./karidns-evict; fi
conf yes
KARIDNS_RUN=$KARIDNS
[ -n "$HOOKBIN" ] && KARIDNS=$HOOKBIN
start_srv
KARIDNS=$KARIDNS_RUN
ensure_aliases
# c2.test is out of memory (a summary, or a record of the store): `karictl notify` sends its NOTIFY (until 0.7 it answered "ERROR zone is not served from the database (hidden by
# another zone of the same name)" without the store and sent nothing)
OUT=$($KCTL notify c2.test 2>&1); RC=$?
[ $RC -eq 0 ] && printf '%s\n' "$OUT" | grep -q '^OK' && pass "karictl notify of c2.test (out of memory) is accepted: $OUT" || fail "karictl notify c2.test: rc $RC '$OUT'"
wait_got 2 c2.test 10 && pass "c2.test: NOTIFY to ns1.prov.test (127.0.0.2)" || fail "c2.test: 127.0.0.2 got $(got 2 c2.test)"
if [ "$STORE" != on ]; then
    oom c2.test && pass "c2.test is still out of memory (the NOTIFY came from its apex)" || fail "c2.test was read for the NOTIFY"
fi
# many.test has nine NS names: no apex describes it while it is out of memory, so its name servers are not known without its data; it is read (as a query reads it) and the NOTIFY
# is sent from it (until 0.7 nothing but the also-notify list was sent for such a zone)
OUT=$($KCTL notify many.test 2>&1); RC=$?
[ $RC -eq 0 ] && printf '%s\n' "$OUT" | grep -q '^OK' && pass "karictl notify of many.test (out of memory, no apex) is accepted: $OUT" || fail "karictl notify many.test: rc $RC '$OUT'"
wait_got 4 many.test 10 && pass "many.test: NOTIFY to its name servers (127.0.0.4), once it was read" || fail "many.test: 127.0.0.4 got $(got 4 many.test)"
OUT=$($KCTL notify nothere.test 2>&1); RC=$?
[ $RC -eq 3 ] && printf '%s\n' "$OUT" | grep -q '^ERROR zone not found' && pass "karictl notify of a zone nobody has: $OUT" || fail "karictl notify nothere.test: rc $RC '$OUT'"
if [ "$STORE" = on ]; then
    pass "(the zone store: a zone that leaves memory keeps no apex; run_db_notify_store_test.sh covers the attach)"
elif [ -z "$HOOKBIN" ]; then
    echo "  [SKIP] the evicted zone: needs karidns-evict (make karidns-evict) for karictl evict"
else
    # c1.test comes into memory (a query), changes there, and is taken out again: its apex is made from the image, which has no address of ns1.prov.test / ns2.prov.test
    # (they live in prov.test, out of memory).  A NOTIFY made from that apex must still reach both name servers.
    [ "$(q www.c1.test)" = "192.0.2.80" ] && ! oom c1.test && pass "a query loads c1.test" || fail "c1.test was not loaded"
    bump c1.test 6
    if wait_got 2 c1.test 10 && wait_got 3 c1.test 10; then pass "c1.test (in memory, serial 6): NOTIFY to ns1.prov.test and ns2.prov.test"
    else fail "c1.test in memory: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test)"; fi
    # (prov.test was read for the address of ns2.prov.test, which is not an NS host of prov.test and so not in the glue of its apex; it is taken out again)
    ! oom prov.test && pass "prov.test was read for the address of ns2.prov.test" || fail "prov.test is not in memory"
    for z in c1.test prov.test; do
        i=0; while kari_poll i 300 && ! $KCTL evict $z. 2>&1 | grep -q '^OK'; do sleep 0.1; i=$((i + 1)); done
    done
    oom c1.test && oom prov.test && pass "karictl evict took c1.test and prov.test out of memory" || fail "c1.test or prov.test is still in memory"
    sleep 1
    : > "$T/l2"; : > "$T/l3"
    OUT=$($KCTL notify c1.test 2>&1); RC=$?
    [ $RC -eq 0 ] && printf '%s\n' "$OUT" | grep -q '^OK' && pass "karictl notify of the evicted c1.test: $OUT" || fail "karictl notify c1.test: rc $RC '$OUT'"
    if wait_got 2 c1.test 10 && wait_got 3 c1.test 10; then pass "c1.test (evicted, apex from its image): NOTIFY to ns1.prov.test (the glue of the apex of prov.test) and ns2.prov.test (prov.test is read for it)"
    else fail "c1.test evicted: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test)"; fi
    oom c1.test && pass "c1.test is still out of memory (its NOTIFY came from its apex)" || fail "c1.test was read for its NOTIFY"
    sleep 1
    [ "$(got 2 c1.test)" -eq 1 ] && [ "$(got 3 c1.test)" -eq 1 ] && pass "one NOTIFY each (the look after the wait does not send to ns1.prov.test again)" || fail "c1.test: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test) NOTIFY messages (one each expected)"
    : > "$T/l2"; : > "$T/l3"
    bump c1.test 7
    if wait_got 2 c1.test 10 && wait_got 3 c1.test 10; then pass "c1.test (evicted, changed to serial 7): NOTIFY to ns1.prov.test and ns2.prov.test"
    else fail "c1.test evicted and changed: 127.0.0.2 got $(got 2 c1.test), 127.0.0.3 got $(got 3 c1.test)"; fi
fi
grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null && fail "sanitizer report in the server log" || pass "no sanitizer report in the server log"
stop_srv

echo
echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

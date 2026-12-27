#!/bin/sh
# run_db_park_test.sh - queries for a database zone that is not in memory (D1a milestone 2: the park table, the fetch stream, the wake-up), with
# the real karidns, the real karidns-dbloader and SQLite3.
#
# Nothing in the server takes a zone out of memory yet (that comes with memory-limit), so the test uses karidns-evict: karidns built with
# the TEST-ONLY control command `karictl evict <zone>` (make evict; the command does not exist in any other build), which puts a DB zone
# in the state of an evicted one: in the directory, no data in memory.  `evict` answers OK only for a zone that is in memory, so a second
# `evict` after a query shows that the query brought the zone back through the fetch stream.  Checked:
#   - a UDP query and a TCP query for an evicted zone are answered with the data of the database (parked, fetched, woken)
#   - NOTIFY and UPDATE (UDP and TCP) for an evicted zone are answered at once (NOTIFY NOERROR as BIND 9.20, UPDATE REFUSED; FORMERR without OPT for the class ANY / NONE) and do not fetch
#     the zone; an AXFR over UDP is REFUSED (allow-transfer) or a FORMERR, and does not fetch the zone either
#   - an UPDATE (UDP and TCP) for an evicted zone parks, the zone is read, the UPDATE is applied and the zone stays in memory (pinned, dbstatus); the same when it is taken out while the UPDATE waits for its turn
#   - a karictl reconfig that adds a zone does not drop the zone that is out of memory (it still parks, fetches and answers)
#   - DNS over TLS (0.8 A3; when karidns-tls and the openssl command are there): a query for an evicted zone waits and is answered, and those behind it on the same connection are answered
#     meanwhile; while the loader is stopped only that query gets no answer, the connection and the others go on; a client that goes away while its queries wait does not hurt
#   - TCP: three queries in one write (the first one for the evicted zone) are answered in order; a client that closes while its request
#     is parked does not hurt the server; after a parked query the connection ends by tcp-idle-timeout
#   - the loader does not answer (stopped): the query is dropped when park-timeout is up (0.7: overload is never answered SERVFAIL or REFUSED for a zone the database may have): nothing is answered over UDP,
#     only that TCP message is discarded: the connection stays open, a query for a zone in memory behind it is answered, and so is a later one on the same connection; karictl store counts them (store.park.drop.timeout);
#     `karictl reload <zone>` with db-reload-timeout 1 gets the timeout error (control_park_timeouts)
#   - the stopped loader goes on: its late answer installs the zone
#   - kill -9 of the loader: the supervisor starts another with a new pair of streams and fetches work again
#   - no sanitizer report in the server log (karidns-evict is an ASan + UBSan build)
# With the zone store (DB_STORE=on, run_db_park_store_test.sh) the evicted zone is stored: a query attaches it from the store, so a stopped loader gives no SERVFAIL for it (the zone is answered at once);
# the drop after park-timeout is then that of a zone that is only known (its body is not here yet), which tests/test_db_fetch.c and tests/test_db_store.c check.
# Needs root (the loader runs as nobody).  SKIP when karidns-evict, dag, karictl, karidns-dbloader (SQLite3), zone2sql, sqlite3 or perl is missing.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
# the server with the test hook: ./karidns when it has it (the instrumented build of `make coverage` does), else ./karidns-evict (make evict)
has_hook() { [ -x "$1" ] && grep -q 'no such zone in memory' "$1" 2>/dev/null; }
if [ -z "${KARIDNS:-}" ]; then
    if has_hook ./karidns; then KARIDNS=./karidns; else KARIDNS=./karidns-evict; fi
fi
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER" ./tests/db/zone2sql; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
has_hook "$KARIDNS" || { echo "SKIP: $KARIDNS has no test hook (make evict)"; exit 0; }
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_park.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    LP=$(loader_pid 2>/dev/null)
    [ -n "$LP" ] && kill -CONT "$LP" 2>/dev/null
    [ -n "${_ks_pid:-}" ] && kill "$_ks_pid" 2>/dev/null      # (tcpdump: kari_tcp_segments)
    [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null
    i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null
    for ip in $ADDED; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
ADDED=""
ALIAS=""
if ifconfig lo0 2>/dev/null | grep -q "inet 127.0.0.2 " || [ "$(uname -s)" = "Linux" ]; then ALIAS=127.0.0.2
elif ifconfig lo0 inet 127.0.0.2/32 alias 2>/dev/null; then ALIAS=127.0.0.2; ADDED=127.0.0.2; fi

PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
STORE=${DB_STORE:-off}                              # on: the zone store is the directory of the database zones (run_db_park_store_test.sh)
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=0"      # (the evict command leaks the entries it takes out of memory on purpose; no effect on a build without ASan)

mkdir "$T/db" "$T/z"
chown nobody "$T/db"; chmod 777 "$T/db"
sqlite3 "$T/db/z.db" < tests/db/pdns_schema.sqlite3.sql > /dev/null
for n in a b c d e x; do
    cat > "$T/z/$n.test.zone" <<EOF
\$ORIGIN $n.test.
\$TTL 300
@ SOA ns1.$n.test. host.$n.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.80
EOF
    ./tests/db/zone2sql --dialect sqlite3 "$T/z/$n.test.zone" 2>/dev/null | sqlite3 "$T/db/z.db"
done
sqlite3 "$T/db/z.db" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-DNSUPDATE-FROM', '127.0.0.1' FROM domains WHERE name IN ('b.test', 'c.test', 'e.test');"
sqlite3 "$T/db/z.db" "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALLOW-AXFR-FROM', '127.0.0.1' FROM domains WHERE name = 'x.test';"
chmod 666 "$T/db/z.db"*
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }
cat > "$T/karictl.conf" <<EOF
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
TLSBIN=${TLSBIN:-./karidns-tls}; TLSC=""; TLSO=""; TPORT=$((PORT + 1))
if [ -x "$TLSBIN" ] && command -v openssl >/dev/null 2>&1 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 -subj /CN=park.test -keyout "$T/t.key" -out "$T/t.crt" >/dev/null 2>&1; then
    install -o root -g wheel -m 755 "$TLSBIN" "$T/karidns-tls"
    TLSC="tls t { cert-file \"$T/t.crt\"; key-file \"$T/t.key\"; };"; TLSO="listen-on port $TPORT tls t { 127.0.0.1; }; tls-proxy-path \"$T/karidns-tls\";"
fi
cat > "$T/k.conf" <<EOF
$TLSC
options { $TLSO
    user "nobody"; pid-file "none"; directory "$T/z"; listen-on { 127.0.0.1; }; port $PORT; tcp-idle-timeout 3000ms; tcp-connection-reuse yes; allow-query { 127.0.0.1; }; allow-transfer { 127.0.0.1; }; allow-update { 127.0.0.1; };
    database { driver sqlite3; database-file "$T/db/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; $(store_stmt "$T") db-reload-timeout 1; park-timeout 1000; acl-ceiling { 127.0.0.1; }; };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
EOF

loader_pid() { pgrep -P "$SRV" -f 'karidns-dbloader -s 3' | head -1; }
q() {   # q ZONE-OWNER [dag options]: the A record, short
    n=$1; shift
    ./dag @127.0.0.1 -p "$PORT" "$n" A +short +nohexdump +time=5 +tries=1 "$@" 2>/dev/null | head -1
}
evict() { $KCTL evict "$1" 2>&1; }
# 0.7 M3: with the store the bodies of the first fill go to the store as they are and a zone is attached by its first query: a zone nobody asked for is out of memory already
evicted() {
    o=$(evict "$1" | head -1)
    case $o in
    OK*) pass "$2" ;;
    *"no such zone in memory"*) if [ "$STORE" = on ]; then pass "$2 (the zone was never attached: a body of the fill is stored as it is)"; else fail "$2 (karictl evict: $o)"; fi ;;
    *) fail "$2 (karictl evict: $o)" ;;
    esac
}
resident_again() {   # the zone is in memory again: evict says OK (and takes it out again, so a query brings it back for the next step)
    evict "$1" | grep -q '^OK' && pass "$2" || fail "$2"
    q "www.${1%.}" > /dev/null
}

echo "== start"
KARIDNS_TEST_UPDATE_MS=400 "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &      # (an update waits so long before it is done)
SRV=$!
kari_wait_log "$T/srv.log" "\[DB\] initial load complete" 60 && pass "the startup batch is complete" || { fail "no 'initial load complete' line"; sed 's/^/         /' "$T/srv.log" | tail -20; }
[ "$(q www.a.test)" = "192.0.2.80" ] && [ "$(q www.b.test)" = "192.0.2.80" ] && pass "both zones answer from memory" || fail "the zones do not answer"

echo "== UDP and TCP query for an evicted zone"
evicted a.test. "a.test is out of memory (the test hook)"
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "the UDP query is answered with the data of the database" || fail "UDP: '$(q www.a.test)'"
resident_again a.test. "... and the zone is in memory again (it came through the fetch stream)"
evicted a.test. "a.test is out of memory again"
[ "$(q www.a.test +tcp)" = "192.0.2.80" ] && pass "the TCP query is answered with the data of the database" || fail "TCP: '$(q www.a.test +tcp)'"
resident_again a.test. "... and the zone is in memory again"

# a version that has just been replaced is freed a tick of the control thread later (up to a second); it is no reader, and the zone can leave memory (the first fill brings a zone twice now and then)
sqlite3 "$T/db/z.db" "INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'more.a.test', 'A', '192.0.2.81', 300 FROM domains WHERE name = 'a.test'; UPDATE records SET content = 'ns1.a.test host.a.test 2 3600 600 86400 300' WHERE name = 'a.test' AND type = 'SOA'"
r=$($KCTL reload a.test 2>&1 | head -1); o=$(evict a.test. | head -1)
case $r/$o in OK*/OK*) pass "right behind a new version the zone can be taken out of memory" ;; *) fail "right behind a new version: reload '$r', evict '$o'" ;; esac
[ "$(q more.a.test)" = "192.0.2.81" ] && pass "... and is answered in its new version" || fail "more.a.test: '$(q more.a.test)'"

echo "== DNS over TLS: a query for an evicted zone"
if [ -n "$TLSO" ]; then
    # tq ID NAME: a query for NAME A with its length, as octets; answered FILE: the ids of the answers in the order in which they came
    tq() { perl -e 'my ($id, $n) = @ARGV; my $m = pack("n6", $id, 0x100, 1, 0, 0, 0) . join("", map { chr(length) . $_ } split /\./, $n) . "\0" . pack("nn", 1, 1); $| = 1; print pack("n", length $m) . $m' "$1" "$2"; }
    answered() { perl -e 'local $/; open my $h, "<", $ARGV[0] or exit; my $t = <$h> // ""; my @i; while (length $t >= 14) { my $l = unpack("n", $t); last if length $t < 2 + $l; push @i, unpack("n", substr($t, 2, 2)) . (unpack("n", substr($t, 8, 2)) ? "" : "!"); substr($t, 0, 2 + $l) = ""; } print "@i\n"' "$1"; }
    until_ids() { _i=0; while [ "$(answered "$1")" != "$2" ] && [ $_i -lt 60 ]; do sleep 0.1; _i=$((_i + 1)); done; [ "$(answered "$1")" = "$2" ]; }
    sc() { openssl s_client -quiet -connect "127.0.0.1:$TPORT" 2>/dev/null; }
    evicted a.test. "a.test is out of memory (over TLS)"
    [ "$(q www.a.test +tls -p "$TPORT")" = "192.0.2.80" ] && pass "the query over TLS is answered with the data of the database" || fail "TLS: '$(q www.a.test +tls -p "$TPORT")'"
    resident_again a.test. "... and the zone is in memory again"
    if [ "$STORE" != on ]; then
        LP=$(loader_pid)
        evicted a.test. "a.test is out of memory again"
        kill -STOP "$LP"
        # the first query waits; those behind it are answered at once; when its time is up nothing is said for it, and the connection goes on
        { tq 1 www.a.test; tq 2 www.b.test; tq 3 www.b.test; sleep 2.5; tq 4 www.b.test; sleep 4; } | sc > "$T/tls.1" &
        TP1=$!
        until_ids "$T/tls.1" "2 3" && pass "queries behind the one that waits are answered at once" || fail "over TLS, loader stopped: '$(answered "$T/tls.1")', expected '2 3'"
        until_ids "$T/tls.1" "2 3 4" && pass "a query whose time is up gets no answer, and the connection goes on" || fail "over TLS, after the time was up: '$(answered "$T/tls.1")', expected '2 3 4'"
        # 200 that wait, and their clients are gone
        i=0; while [ $i -lt 20 ]; do ( j=0; while [ $j -lt 10 ]; do tq $j "h$j.a.test"; j=$((j + 1)); done; sleep 0.3 ) | timeout 1 openssl s_client -quiet -no_ign_eof -connect "127.0.0.1:$TPORT" >/dev/null 2>&1 & i=$((i + 1)); done
        sleep 1.5
        # and one that is woken by its zone
        { tq 11 www.a.test; tq 12 www.b.test; sleep 5; } | sc > "$T/tls.2" &
        TP2=$!
        until_ids "$T/tls.2" "12"; kill -CONT "$LP"
        until_ids "$T/tls.2" "12 11" && pass "the loader goes on: the query that waited is answered, behind the later one" || fail "over TLS, loader on again: '$(answered "$T/tls.2")', expected '12 11'"
        wait $TP1 $TP2
        o=$($KCTL tlsstats | grep -E '^tls\.(unanswered|link_broken|starts)=' | tr '\n' ' ')
        [ "$o" = "tls.starts=1 tls.unanswered=0 tls.link_broken=0 " ] && pass "no query was forgotten, and the link is the first one" || fail "tlsstats: $o"
    fi
else
    echo "SKIP: karidns-tls not built, or no openssl command: no query over TLS waits for its zone"
fi

echo "== a TCP transfer whose zone leaves or enters memory while the request is decided (one reading of the zone)"
# `karictl xfr-delay MS` (TEST ONLY, the same build as evict) makes the dispatch wait after it has read the zone's element.  The zone is evicted, or
# brought in by a query, in that window: the transfer must be decided from the one reading (it used to read the zone three times: an eviction in between
# gave REFUSED "non-authoritative zone", a load in between an ACL denial)
xfr_soas() { grep -c 'SOA' "$1" 2>/dev/null; }
[ "$(q www.x.test)" = "192.0.2.80" ] && evict x.test. | grep -q '^OK' && q www.x.test > /dev/null && pass "x.test is in memory" || fail "x.test is not in memory"
$KCTL xfr-delay 1500 | grep -q '^OK' && pass "karictl xfr-delay (the test hook)" || fail "xfr-delay: $($KCTL xfr-delay 1500 2>&1)"
./dag @127.0.0.1 -p "$PORT" x.test AXFR +nohexdump +noall +answer +comments +time=10 +tries=1 > "$T/xa.out" 2>&1 &
XP=$!
sleep 0.5
evict x.test. | grep -q '^OK' && pass "x.test was evicted while its AXFR request was being decided" || fail "the eviction in the window failed"
wait "$XP"
[ "$(xfr_soas "$T/xa.out")" = "2" ] && ! grep -q REFUSED "$T/xa.out" && pass "the AXFR is complete (the zone as it was read), not REFUSED" || fail "AXFR during the eviction: $(head -5 "$T/xa.out")"
./dag @127.0.0.1 -p "$PORT" x.test AXFR +nohexdump +noall +answer +comments +time=10 +tries=1 > "$T/xb.out" 2>&1 &
XP=$!
sleep 0.5
# (three queries at once: one that lands on the worker that is waiting in the dispatch is answered only after the window)
QP=""
for i in 1 2 3; do q www.x.test > "$T/xq$i.out" & QP="$QP $!"; done
for p in $QP; do wait "$p"; done
wait "$XP"
# (flake 114: the zone is looked at once the transfer is over.  A query that landed on the waiting worker is answered when the window ends, which is when the
# transfer starts: an eviction then is refused while the transfer holds the entry (active_axfr; karictl says "evict refused: a zone transfer holds the zone"), and the hold ends
# just after the last message the client reads, so the eviction is tried for a short while)
xqs="$(cat "$T/xq1.out")/$(cat "$T/xq2.out")/$(cat "$T/xq3.out")"
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    xev=$(evict x.test. | head -1)
    case $xev in *"evict refused"*) sleep 0.1 ;; *) break ;; esac
done
xqa=$(q www.x.test)
grep -qx 192.0.2.80 "$T/xq1.out" && [ "${xev#OK}" != "$xev" ] && [ "$xqa" = 192.0.2.80 ] && pass "x.test came into memory while its AXFR request was being decided" ||
    fail "the load in the window failed (the answers of the three queries: '$xqs'; evict: '$xev'; a query after it: '$xqa')"
[ "$(xfr_soas "$T/xb.out")" = "2" ] && ! grep -q REFUSED "$T/xb.out" && pass "the AXFR is complete, not refused as an ACL denial" || fail "AXFR during the load: $(head -5 "$T/xb.out")"
$KCTL xfr-delay 0 > /dev/null
$KCTL xfr-delay 99999 | grep -q '^ERROR' && pass "xfr-delay refuses a delay above 10 s" || fail "xfr-delay 99999 was accepted"

echo "== allow-query is evaluated before the query parks"
if [ -z "$ALIAS" ]; then
    echo "  [SKIP] no loopback alias 127.0.0.2 for a client that may not ask"
else
    evicted a.test. "a.test is out of memory"
    for tr in "" "+tcp"; do
        out=$(./dag @127.0.0.1 -b "$ALIAS" -p "$PORT" www.a.test A $tr +nohexdump +time=5 +tries=1 2>&1)
        echo "$out" | grep -q 'REFUSED' && pass "${tr:-UDP}: a client that may not ask is REFUSED" || fail "${tr:-UDP}: not REFUSED: $(echo "$out" | head -4)"
        echo "$out" | grep -qi 'not ready' && fail "${tr:-UDP}: the refused client learned that the zone is in the database"
    done
    # the zone is still out of memory: nothing was fetched for the refused clients (evict says OK only for a zone in memory)
    evict a.test. | grep -q '^ERROR' && pass "... and the zone was not fetched for them" || fail "the zone was fetched for a client that may not ask"
    [ "$(q www.a.test)" = "192.0.2.80" ] && pass "a client that may ask still waits for the zone and gets the answer" || fail "the allowed client got no answer"
fi

echo "== NOTIFY and UPDATE for an evicted zone neither park nor fetch"
evicted a.test. "a.test is out of memory"
for tr in udp tcp; do
    got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" "$tr-op" 4 a.test 2>&1)
    echo "$got" | grep -q 'rcode=0$' && pass "$tr: NOTIFY to the primary is answered NOERROR at once, as BIND 9.20 ($got)" || fail "$tr: NOTIFY: $got"
    got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" "$tr-op" 5 a.test 2>&1)
    echo "$got" | grep -q 'rcode=5$' && pass "$tr: UPDATE without allow-update is REFUSED at once ($got)" || fail "$tr: UPDATE: $got"
    # a zone section of class ANY / NONE (BIND: the message does not parse): FORMERR without the zone section and without OPT
    tcpopt=""; [ "$tr" = tcp ] && tcpopt=--tcp
    for c in 255 254; do
        got=$(perl tests/tsig_query.pl --port "$PORT" $tcpopt --name a.test --type SOA --opcode 5 --class $c --edns-version 0 2>&1)
        echo "$got" | grep -q '^rcode=1 .* qd=0 .* opt=none' && pass "$tr: UPDATE of class $c is a FORMERR at once ($got)" || fail "$tr: UPDATE class $c: $got"
    done
    got=$(perl tests/tsig_query.pl --port "$PORT" $tcpopt --name a.test --type SOA --opcode 4 --class 255 --edns-version 0 2>&1)
    echo "$got" | grep -q '^rcode=1 .* qd=0 .* opt=none' && pass "$tr: NOTIFY of class ANY is a FORMERR at once ($got)" || fail "$tr: NOTIFY class ANY: $got"
done
# an AXFR over UDP: allow-transfer first (a.test allows none: REFUSED), then the FORMERR (x.test), and the zone is read for neither
got=$(perl tests/tsig_query.pl --port "$PORT" --name a.test --type AXFR --edns-version 0 --show-ede 2>&1)
echo "$got" | grep -q '^rcode=5 .* ede=18' && pass "udp AXFR of an evicted zone the client may not transfer: REFUSED, EDE 18 ($got)" || fail "udp AXFR a.test: $got"
evict a.test. | grep -q '^ERROR' && pass "... and the zone was not fetched for them" || fail "NOTIFY/UPDATE fetched the zone"
evict x.test. > /dev/null
got=$(perl tests/tsig_query.pl --port "$PORT" --name x.test --type AXFR --edns-version 0 2>&1)
echo "$got" | grep -q '^rcode=1 .* qd=1 .* opt=0' && pass "udp AXFR of an evicted zone the client may transfer: FORMERR ($got)" || fail "udp AXFR x.test: $got"
evict x.test. | grep -q '^ERROR' && pass "... and x.test was not fetched for it" || fail "a UDP AXFR fetched x.test"
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "a query still brings the zone back" || fail "a.test does not answer after the NOTIFY/UPDATE probes"

echo "== UPDATE for an evicted zone: the zone is read, the UPDATE is applied, the zone is kept in memory"
evicted b.test. "b.test is out of memory"
got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" udp-update b.test 2>&1)
echo "$got" | grep -q 'rcode=0$' && pass "udp: the UPDATE of an evicted zone is applied (NOERROR: $got)" || fail "udp UPDATE: $got"
[ "$(q new.b.test)" = "192.0.2.99" ] && pass "the added record is served" || fail "new.b.test: '$(q new.b.test)'"
evict b.test. | grep -q '^ERROR' && pass "the zone with the UPDATE is not taken out of memory (design 12-8)" || fail "b.test was taken out of memory after an UPDATE"
$KCTL dbstatus 2>/dev/null | grep -q '^updated: 1 zone' && pass "karictl dbstatus shows the pinned zone" || fail "dbstatus: $($KCTL dbstatus 2>&1 | grep updated)"
evicted c.test. "c.test is out of memory"
got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" tcp-update c.test 2>&1)
echo "$got" | grep -q 'rcode=0$' && pass "tcp: the UPDATE of an evicted zone is applied (NOERROR: $got)" || fail "tcp UPDATE: $got"
[ "$(q new.c.test +tcp)" = "192.0.2.99" ] && pass "the added record is served (TCP)" || fail "new.c.test: '$(q new.c.test +tcp)'"

echo "== a zone is taken out of memory while its UPDATE waits (0.8)"
[ "$(q www.e.test)" = "192.0.2.80" ] || fail "e.test does not answer"
perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" udp-update e.test > "$T/e.upd" 2>&1 & UPD=$!
sleep 0.15
evicted e.test. "e.test is out of memory, 0.15 s after its UPDATE was sent"
wait "$UPD"
grep -q 'rcode=0$' "$T/e.upd" && [ "$(q new.e.test)" = "192.0.2.99" ] && pass "... the UPDATE is applied (NOERROR), the zone was read for it" || fail "UPDATE of e.test: $(cat "$T/e.upd"), new.e.test '$(q new.e.test)'"

echo "== a reconfig that adds a zone keeps the zone that is out of memory"
cat > "$T/z/extra.test.zone" <<EOF
\$ORIGIN extra.test.
\$TTL 300
@ SOA ns1.extra.test. host.extra.test. 1 3600 600 86400 300
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.81
EOF
chmod 644 "$T/z/extra.test.zone"
evicted a.test. "a.test is out of memory"
echo "zone \"extra.test\" { type master; file \"extra.test.zone\"; };" >> "$T/k.conf"      # (the zone directory is opened at the start)
out=$($KCTL reconfig 2>&1)
echo "$out" | grep -qi 'error\|fail' && fail "reconfig: $out"
sleep 1
[ "$(q www.extra.test)" = "192.0.2.81" ] && pass "the new zone answers" || fail "the zone added by the reconfig does not answer"
evict a.test. | grep -q '^ERROR' && pass "a.test is still out of memory after the reconfig (not dropped)" || fail "the reconfig brought a.test back or lost it: $(evict a.test. | head -1)"
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "a query for a.test still parks, fetches and is answered" || fail "a.test does not answer after the reconfig"
resident_again a.test. "... and it came through the fetch stream"

echo "== TCP: pipelining, EOF while parked, idle timeout after a parked query"
evicted a.test. "a.test is out of memory"
got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" pipeline www.a.test www.b.test www.a.test 2>&1)
want=$(printf 'id=101 rcode=0 an=1\nid=102 rcode=0 an=1\nid=103 rcode=0 an=1')
[ "$got" = "$want" ] && pass "three queries in one write: three answers, in order" || { fail "pipelined answers: $got"; }
evicted a.test. "a.test is out of memory"
kari_tcp_segments "$PORT" "$T" perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" pipeline www.b.test www.a.test > "$T/probe.out" 2>&1
case $? in
0)  one=$(awk 'NR == 1' "$T/segments"); two=$(awk 'NR == 2' "$T/segments")      # (both answers have one length: the names have)
    grep -c 'rcode=0 an=1' "$T/probe.out" | grep -q '^2$' && [ -n "$two" ] && [ "$one" = "$two" ] && pass "a query for a zone in memory, and one for a zone that is not, in one write: the first answer leaves before the second zone is brought into memory (a segment each)" ||
        fail "the answers for a zone in memory and one that is not: segments of '$(tr '\n' ' ' < "$T/segments")' octets; $(tr '\n' ' ' < "$T/probe.out")" ;;
2)  echo "  SKIP: no tcpdump here: the segments of two answers" ;;
*)  fail "two queries in one write: $(cat "$T/probe.out")" ;;
esac
evicted a.test. "a.test is out of memory"
perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" eof www.a.test > /dev/null 2>&1
sleep 2
kill -0 "$SRV" 2>/dev/null && [ "$(q www.b.test +tcp)" = "192.0.2.80" ] && pass "a client that closed while its request was parked did not hurt the server" || fail "the server does not answer after an EOF while parked"
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "the zone that was fetched for it answers" || fail "a.test does not answer after the EOF case"
evict a.test. > /dev/null
got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" idle www.a.test 2>&1)
echo "$got" | grep -q '^id=301 rcode=0 an=1' && pass "the parked TCP query is answered" || fail "idle probe: $got"
secs=$(echo "$got" | sed -n 's/^closed after \([0-9]*\)\..*/\1/p')
[ -n "$secs" ] && [ "$secs" -le 5 ] && pass "the connection ends by tcp-idle-timeout (3 s) or at once, not later (${secs} s)" || fail "idle: $got"

echo "== the loader does not answer: the time is up"
LP=$(loader_pid)
[ -n "$LP" ] && kill -STOP "$LP" || fail "no loader process"
evicted a.test. "a.test is out of memory"
T0=$(date +%s)
out=$(./dag @127.0.0.1 -p "$PORT" www.a.test A +nohexdump +time=8 +tries=1 2>&1)
T1=$(date +%s)
if [ "$STORE" = on ]; then
    # With the zone store the zone is in the store: it is attached for the query and answered while the loader is stopped.  The premise of the old checks (a zone that is out of
    # memory is read from the loader, so a loader that does not answer means SERVFAIL after park-timeout) does not hold for a stored zone; the SERVFAIL after park-timeout is
    # that of a zone that is only known (no body yet), which tests/test_db_fetch.c and tests/test_db_store.c check.
    echo "$out" | grep -q 'status: NOERROR' && echo "$out" | grep -q '192.0.2.80' && ! echo "$out" | grep -q 'SERVFAIL' && pass "UDP: the zone of the store is answered with the loader stopped (no SERVFAIL)" || fail "UDP: not answered from the store: $(echo "$out" | head -5)"
    [ $((T1 - T0)) -le 1 ] && pass "... at once, not after park-timeout ($((T1 - T0)) s)" || fail "the answer took $((T1 - T0)) s"
    evict a.test. > /dev/null
    out=$(./dag @127.0.0.1 -p "$PORT" www.a.test A +tcp +nohexdump +time=8 +tries=1 2>&1)
    echo "$out" | grep -q 'status: NOERROR' && echo "$out" | grep -q '192.0.2.80' && pass "TCP: the zone of the store is answered with the loader stopped" || fail "TCP: $(echo "$out" | head -5)"
else
    ! echo "$out" | grep -q 'status:' && pass "UDP: no answer when the time is up (the query is dropped, not SERVFAIL or REFUSED)" || fail "UDP: an answer: $(echo "$out" | head -5)"
    [ $((T1 - T0)) -ge 5 ] && pass "... the client waited for its own timeout ($((T1 - T0)) s)" || fail "the client had an answer or an error after $((T1 - T0)) s"
    out=$(./dag @127.0.0.1 -p "$PORT" www.a.test A +tcp +nohexdump +time=8 +tries=1 2>&1)
    ! echo "$out" | grep -q 'status:' && pass "TCP: no answer when the time is up" || fail "TCP: an answer: $(echo "$out" | head -5)"
    # (a.test is still out of memory: nothing brought it back while the loader is stopped)
    got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" dropwarm www.a.test www.b.test 2>&1)
    want=$(printf 'id=102 rcode=0 an=1\nid=103 rcode=0 an=1')
    [ "$got" = "$want" ] && pass "TCP: the dropped query gets no answer, the connection stays open: the warm query behind it and a later one on the same connection are answered" || fail "dropwarm: $got"
    got=$(perl tests/db/dns_tcp_probe.pl 127.0.0.1 "$PORT" dropcold www.a.test www.b.test 2>&1)
    want=$(printf 'id=107 rcode=0 an=1\nwaited')
    [ "$got" = "$want" ] && pass "TCP: a second query for the zone on that connection waits its own park-timeout: nothing is left of the dropped one" || fail "dropcold: $got"
    [ "$($KCTL store -k 2>/dev/null | sed -n 's/^store.park.drop.timeout=//p' | head -1)" -ge 2 ] 2>/dev/null && pass "karictl store counts the drops (store.park.drop.timeout)" || fail "store.park.drop.timeout: $($KCTL store -k 2>/dev/null | grep 'store.park.drop' | tr '\n' ' ')"
fi
out=$($KCTL reload a.test. 2>&1)
echo "$out" | grep -qi 'timeout' && pass "karictl reload of a zone gets the db-reload-timeout error while the loader does not answer" || fail "reload: $out"
kill -CONT "$LP" 2>/dev/null
sleep 2
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "the loader goes on: the zone answers" || fail "a.test does not answer after SIGCONT"

echo "== the loader is killed: a new pair of streams, fetches work again"
evicted a.test. "a.test is out of memory"
LP=$(loader_pid)
kill -9 "$LP"
kari_wait_log "$T/srv.log" "\[DB\] batch 1 complete" 30 2 && pass "the supervisor started another loader (new startup batch)" || fail "no new startup batch"
sleep 1
# the startup batch of the new loader compares digests: a zone without data in memory is sent again or fetched; either way it answers
[ "$(q www.a.test)" = "192.0.2.80" ] && pass "a query for the zone that was out of memory is answered by the new loader" || fail "a.test does not answer after the loader restart"
evicted d.test. "d.test is out of memory"
[ "$(q www.d.test)" = "192.0.2.80" ] && pass "a fetch on the new fetch stream works" || fail "d.test does not answer"
resident_again d.test. "... and it came through the new fetch stream"

if grep -q "AddressSanitizer\|runtime error:\|ThreadSanitizer" "$T/srv.log" 2>/dev/null; then fail "sanitizer report in the server log"; grep -m3 "AddressSanitizer\|runtime error:" "$T/srv.log"; else pass "no sanitizer report in the server log"; fi
echo
echo "$PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

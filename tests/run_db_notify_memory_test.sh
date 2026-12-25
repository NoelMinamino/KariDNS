#!/bin/sh
# run_db_notify_memory_test.sh - a NOTIFY that waits for the end of notify-delay does not keep its zone in memory (0.8), with the real karidns, karidns-dbloader and a perl responder that takes the NOTIFYs.
#
# 1. many zones in memory change three times within notify-delay and become big, with a memory-limit that holds a few of them, while queries come for other zones that are not in memory: the memory stays near the limit, the queries are
#    answered, and every zone is notified after its last change (a zone that waited stayed in memory: 25 MB of 3 MB, and the queries for the others got no answer)
# 2. zones whose NOTIFY waits are hidden ("database none;" in their view): they leave memory, no NOTIFY comes for them, and the zones of the other view are answered (they stayed for ever)
# for `store none` and for the zone store.
# DB_BACKEND=postgresql (run_db_notify_memory_pg_test.sh): the same with PostgreSQL.
# Needs root (the loader runs as another user).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_notifym.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SINK=""; SINK2=""; SAMPLER=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
stop_pid() {   # stop_pid PID
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    i=0; while [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$1" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    kill -KILL "$1" 2>/dev/null
}
cleanup() {
    rm -f "$T/sampling"
    if [ $FAILS -ne 0 ]; then echo "--- the server"; grep -E "ERR|WARN|\(db\.|before it|NOTIFY is sent" "$T/p.log" 2>/dev/null | tail -25 | cut -c1-260; fi
    stop_pid "$SRV"; stop_pid "$SINK"; stop_pid "$SINK2"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0); PORT2=$((PORT + 1))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
NZ=130; NCOLD=60; NBIG=400; LIMIT_MB=3
mkdir "$T/db"
DB="$T/db/z.db"
if [ "$BACKEND" = sqlite3 ]; then
    sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$@"; }
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null
    sq "PRAGMA journal_mode=WAL" > /dev/null
    sqlite3 "$DB" < db/karidns_ext.sqlite3.sql
    DBCONF="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
else
    . "$ROOT/tests/db/pg_lib.sh"
    pg_setup notifym || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
# w<i>.test: the zones that change; c<i>.test: the zones that nobody changes, big from the start
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NZ - 1))) INSERT INTO domains (name, type) SELECT 'w' || i || '.test', 'MASTER' FROM n"
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NCOLD - 1))) INSERT INTO domains (name, type) SELECT 'c' || i || '.test', 'NATIVE' FROM n"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, false FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.1:$PORT2' FROM domains WHERE type = 'MASTER'"
more() {   # more LETTER: NBIG more records in each of these zones
    sq "WITH RECURSIVE k(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM k WHERE j < $((NBIG - 1))) INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || k.j || '.' || d.name, 'A', '192.0.2.2', 300, 0, false FROM domains d, k WHERE d.name LIKE '$1%.test'"
}
more c
set_serial() {   # set_serial SERIAL: of the zones that change
    sq "UPDATE records SET content = 'ns1.x.test host.x.test $1 3600 600 86400 300' WHERE type = 'SOA' AND name LIKE 'w%.test'"
}
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.x.test host.x.test 1 3600 600 86400 300', 300, 0, false FROM domains"
[ "$BACKEND" = sqlite3 ] && { chown -R nobody "$T/db"; chmod 600 "$DB"*; }
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader"
cat > "$T/karictl.conf" <<EOT
socket "$T/ctl.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOT
chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
conf() {   # conf "STORE STATEMENTS" "STATEMENTS OF VIEW b" NOTIFY-DELAY
    cat > "$T/p.conf" <<EOT
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; port $PORT; notify explicit; notify-rate 1000; notify-delay $3;
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload no; memory-limit ${LIMIT_MB}m; fetch-rate 5000; park-timeout 4000; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
view "a" { match-clients { 127.0.0.1; }; };
view "b" { match-clients { any; }; $2 };
EOT
}
# the secondary: "TIME ZONE" for each NOTIFY it gets, and its answer
cat > "$T/sink.pl" <<'EOT'
use strict; use IO::Socket::INET; use Time::HiRes qw(time); $| = 1;
my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1', LocalPort => $ARGV[0]) or die "bind: $!";
setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 1 << 20));
print "ready\n";
while (defined(my $from = recv($s, my $m, 4096, 0))) {
    next if length($m) < 13 || ((unpack('n', substr($m, 2, 2)) >> 11) & 15) != 4;
    my ($p, @l) = (12);
    while ((my $n = ord(substr($m, $p, 1))) > 0) { push @l, substr($m, $p + 1, $n); $p += $n + 1; }
    printf "%.3f %s\n", time, join('.', @l);
    send($s, substr($m, 0, 2) . pack('n5', 0xA400, 1, 0, 0, 0) . substr($m, 12, $p + 5 - 12), 0, $from);
}
EOT
# (127.0.0.1 asks view a, ::1 view b)
# queries for www.<zone>, one every GAP ms, over and over for SECONDS: how many got an answer with the address
cat > "$T/ask.pl" <<'EOT'
use strict; use IO::Socket::IP; use Socket qw(SOCK_DGRAM); use IO::Select; use Time::HiRes qw(time);
my ($to, $port, $secs, $gap, @z) = @ARGV;
my $s = IO::Socket::IP->new(Type => SOCK_DGRAM, PeerHost => $to, PeerPort => $port) or die;
my $sel = IO::Select->new($s); my (%open, $sent, $ok, $bad) = (); $sent = $ok = $bad = 0;
my $t0 = time; my $next = $t0; my $end = $t0 + $secs;
while (time < $end + 5 && (time < $end || %open)) {
    if (time >= $next && time < $end) {
        my $id = $sent & 0xffff; my $n = $z[$sent % @z];
        send($s, pack('n6', $id, 0, 1, 0, 0, 0) . join('', map { chr(length) . $_ } 'www', split /\./, $n) . "\0" . pack('n2', 1, 1), 0);
        $open{$id} = 1; $sent++; $next += $gap / 1000;
    }
    my $w = time < $end ? $next - time : 0.1;
    next unless $sel->can_read($w > 0 ? $w : 0);
    my $m;
    next unless defined(recv($s, $m, 4096, 0)) && length($m) >= 12;
    my ($id, $fl, $q, $an) = unpack('n4', $m);
    next unless delete $open{$id};
    ($fl & 15) == 0 && $an > 0 ? $ok++ : $bad++;
}
printf "sent=%d ok=%d other=%d none=%d\n", $sent, $ok, $bad, scalar keys %open;
EOT
W=$(i=0; while [ $i -lt $NZ ]; do printf 'w%d.test ' $i; i=$((i + 1)); done)
C=$(i=0; while [ $i -lt $NCOLD ]; do printf 'c%d.test ' $i; i=$((i + 1)); done)
used() { $KCTL dbstatus 2>/dev/null | sed -n 's/^cache:.* resident=\([0-9]*\).* retired=\([0-9]*\).*/\1 \2/p' | awk '{ print $1 + $2; exit }'; }
stat() { sed -n "s/.*$1=\([0-9]*\).*/\1/p" "$2"; }
serial_all() {   # serial_all SERIAL SECONDS: every zone that changes has it
    i=0; while kari_poll i $(($2 * 2)) $(($2 + 20)); do
        [ "$($KCTL dbstatus w0.test 2>/dev/null | grep -c "serial $1,")" -ge 1 ] && [ "$($KCTL dbstatus w$((NZ - 1)).test 2>/dev/null | grep -c "serial $1,")" -ge 1 ] && return 0
        sleep 0.5; i=$((i + 1))
    done; return 1
}
changes() {   # changes FIRST LAST: the zones change that often, about 1.3 s apart; T_LAST: the last change is written
    s=$1; while [ $s -le $2 ]; do set_serial $s; T_LAST=$(date +%s); $KCTL reload > /dev/null 2>&1; s=$((s + 1)); [ $s -le $2 ] && sleep 1; done
}
start_server() {
    stop_pid "$SRV"; SRV=""; : > "$T/p.log"
    "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & SRV=$!
    kari_wait_log "$T/p.log" "\[DB\] initial load complete" 90
}
alive() { kill -0 "$SRV" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$T/p.log" || fail "the server died, or a sanitizer report"; }

perl "$T/sink.pl" $PORT2 > "$T/sink.out" 2>&1 & SINK=$!
kari_wait_log "$T/sink.out" "^ready" 20 || { fail "the responder did not start: $(cat "$T/sink.out")"; exit 1; }

for mode in none map; do
    echo "== store $mode ($BACKEND)"
    if [ $mode = none ]; then ST="store none;"; else rm -rf "$T/store"; ST="store \"$T/store\"; store-mode map; store-hot-list no;"; fi
    sq "DELETE FROM records WHERE name LIKE 'h%.w%.test'"; set_serial 1
    conf "$ST" "database none;" 20
    start_server || { fail "the server did not start"; tail -20 "$T/p.log"; exit 1; }
    perl "$T/ask.pl" 127.0.0.1 $PORT 2 5 $W > "$T/warm.out"
    echo "  every zone asked for: $(cat "$T/warm.out")"
    changes 2 3
    more w; changes 4 4
    serial_all 4 30 || fail "the zones did not get their last version"
    sleep 2
    touch "$T/sampling"; : > "$T/samples"
    ( while [ -f "$T/sampling" ]; do used >> "$T/samples"; sleep 0.2; done ) & SAMPLER=$!
    perl "$T/ask.pl" 127.0.0.1 $PORT 10 10 $C > "$T/ask.out"
    rm -f "$T/sampling"; wait "$SAMPLER"
    MAX=$(sort -n "$T/samples" | tail -1); N=$(stat sent "$T/ask.out"); OK=$(stat ok "$T/ask.out")
    # (80 %: a host that stands still for some seconds loses that many queries; with zones that stay in memory at most half were answered)
    # (what a query brings in is over the limit for a moment; the zones that wait would be some times the limit)
    [ "${MAX:-0}" -gt 0 ] && [ "$MAX" -le $((LIMIT_MB * 2 * 1048576)) ] && pass "the zones hold at most $MAX bytes while their NOTIFYs wait (memory-limit ${LIMIT_MB}m)" || fail "the zones hold up to ${MAX:-?} bytes (memory-limit ${LIMIT_MB}m)"
    [ "${N:-0}" -gt 300 ] && [ "$OK" -ge $((N * 80 / 100)) ] && pass "the queries for the other zones are answered: $(cat "$T/ask.out")" || fail "the queries: $(cat "$T/ask.out")"
    late() { awk -v t="$T_LAST" '$1 >= t && $2 ~ /^w/ { z[$2] = 1 } END { n = 0; for (k in z) n++; print n }' "$T/sink.out"; }
    i=0; while kari_poll i 120 90 && [ "$(late)" -lt $NZ ]; do sleep 0.5; i=$((i + 1)); done
    n=$($KCTL ipcstats 2>/dev/null | sed -n 's/^ipc\.worker\.notify\.answer_dropped=//p')
    [ "$n" = 0 ] && pass "the answers to the NOTIFYs of one tick all reached the control thread" || fail "${n:-?} answers to NOTIFYs did not reach the control thread (their NOTIFYs are sent again)"
    [ "$(late)" -eq $NZ ] && pass "every zone was notified after its last change" || fail "$(late) of $NZ zones were notified after their last change"
    alive

    echo "== store $mode ($BACKEND): the view of the zones that wait gets \"database none;\""
    sq "DELETE FROM records WHERE name LIKE 'h%.w%.test'"; set_serial 5
    conf "$ST" "" 30
    start_server || { fail "the server did not start"; tail -20 "$T/p.log"; exit 1; }
    perl "$T/ask.pl" ::1 $PORT 2 5 $W > "$T/warm.out"
    echo "  every zone asked for in view b: $(cat "$T/warm.out")"
    changes 6 6; serial_all 6 30 || fail "the zones did not get serial 6"; sleep 2
    more w; changes 7 7; serial_all 7 30 || fail "the zones did not get serial 7"
    echo "  the zones hold $(used) bytes when their view is changed"
    conf "$ST" "database none;" 30
    $KCTL reconfig > "$T/reconfig.out" 2>&1 || fail "reconfig: $(cat "$T/reconfig.out")"
    i=0; while kari_poll i 100 40; do U=$(used); [ "${U:-99999999}" -le $((LIMIT_MB * 1048576 * 5 / 4)) ] && break; sleep 0.2; i=$((i + 1)); done
    [ "${U:-99999999}" -le $((LIMIT_MB * 1048576 * 5 / 4)) ] && pass "the hidden zones left memory ($U bytes)" || fail "the zones hold $U bytes (memory-limit ${LIMIT_MB}m)"
    perl "$T/ask.pl" 127.0.0.1 $PORT 3 10 $C > "$T/ask.out"
    N=$(stat sent "$T/ask.out"); OK=$(stat ok "$T/ask.out")
    [ "${N:-0}" -gt 100 ] && [ "$OK" -ge $((N * 80 / 100)) ] && pass "the zones of the other view are answered: $(cat "$T/ask.out")" || fail "the zones of the other view: $(cat "$T/ask.out")"
    alive
done
echo "== store map ($BACKEND): the also-notify list changes without a new serial while the NOTIFYs of zones out of memory wait"
perl "$T/sink.pl" $((PORT + 2)) > "$T/sink2.out" 2>&1 & SINK2=$!
kari_wait_log "$T/sink2.out" "^ready" 20 || fail "the second responder did not start"
rm -rf "$T/store"; conf "store \"$T/store\"; store-mode map; store-hot-list no;" "database none;" 25
sq "DELETE FROM records WHERE name LIKE 'h%.w%.test'"; set_serial 1; more w
start_server || { fail "the server did not start"; tail -20 "$T/p.log"; exit 1; }
# (a zone that is not stored yet when it changes is a new one with that version: nobody is told of it)
i=0; while kari_poll i 300 90 && [ "$($KCTL store -k 2>/dev/null | sed -n 's/^store\.zones\.stored=//p')" != $((NZ + NCOLD)) ]; do sleep 0.2; i=$((i + 1)); done
sleep 1; changes 2 2; serial_all 2 30 || fail "the zones did not get serial 2"
i=0; while kari_poll i 60 30 && [ "$(late)" -lt $NZ ]; do sleep 0.5; i=$((i + 1)); done
[ "$(late)" -eq $NZ ] || fail "$(late) of $NZ zones were notified of serial 2"
changes 3 3; serial_all 3 30 || fail "the zones did not get serial 3"
sq "UPDATE domainmetadata SET content = '127.0.0.1:$((PORT + 2))' WHERE kind = 'ALSO-NOTIFY' AND domain_id % 2 = 0"
sq "DELETE FROM domainmetadata WHERE kind = 'ALSO-NOTIFY' AND domain_id % 2 = 1"
$KCTL reload > /dev/null 2>&1; sleep 3; T_META=$(date +%s); HALF=$(sq "SELECT count(*) FROM domainmetadata WHERE kind = 'ALSO-NOTIFY'")
told2() { awk '$2 ~ /^w/ { z[$2] = 1 } END { n = 0; for (k in z) n++; print n }' "$T/sink2.out"; }
[ "$(told2)" -eq 0 ] || fail "the NOTIFYs went out before the end of notify-delay ($(told2)): the test says nothing"
i=0; while kari_poll i 100 60 && [ "$(told2)" -lt "$HALF" ]; do sleep 0.5; i=$((i + 1)); done
sleep 3; old=$(awk -v t="$T_META" '$1 >= t && $2 ~ /^w/ { n++ } END { print n + 0 }' "$T/sink.out")
[ "$(told2)" -eq "$HALF" ] && [ "$old" -eq 0 ] && pass "the $HALF zones with a new address were notified there, and nobody at the old one" || fail "$(told2) of $HALF zones were notified at the new address, $old NOTIFYs went to the old one"
stop_pid "$SINK2"
# karictl notify of an operator goes before what waits for its turn; inside notify-delay it says so
r=$($KCTL notify c0.test a 2>&1); case "$r" in "OK (sent when notify-delay is over)"*|OK*) pass "karictl notify: $r" ;; *) fail "karictl notify: $r" ;; esac
alive
echo "run_db_notify_memory_test ($BACKEND): $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

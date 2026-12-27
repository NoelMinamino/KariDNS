#!/bin/sh
# run_db_changes_load_test.sh - zones that change while queries never stop and memory-limit is smaller than what they ask for (0.8), with the real karidns, karidns-dbloader and dnsqps.
#
# The versions of zones that no query waits for are read in the background.  With the zones in memory over the limit for as long as the queries went on, none of them was read (0.7.0 to 0.7.2): the server answered with the
# old versions and told no secondary until the load ended.  Checked, for `store none` and the zone store in the modes map and copy, all while the queries go on:
#   - every zone is served in its last version a few seconds after the last change
#   - every zone is notified after its last change (notify-rate 5000)
#   - the queries are answered, and the zones in memory stay near memory-limit
# DB_BACKEND=postgresql (run_db_changes_load_pg_test.sh): the same with PostgreSQL.
# Needs root (the loader runs as another user).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./dag ./karictl ./dnsqps "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_chload.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SINK=""; SAMPLER=""; PASS=0; FAILS=0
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
    stop_pid "$SRV"; stop_pid "$SINK"
    [ "$BACKEND" = postgresql ] && pg_cleanup
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PORT=$(kari_port 0); PORT2=$((PORT + 1))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
NZ=${CHLOAD_ZONES:-1200}; NCOLD=1; NBIG=40; LIMIT_MB=${CHLOAD_LIMIT_MB:-1}; QPS=${CHLOAD_QPS:-5000}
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
    pg_setup chload || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
# w<i>.test: the zones that change
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NZ - 1))) INSERT INTO domains (name, type) SELECT 'w' || i || '.test', 'MASTER' FROM n"
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NCOLD - 1))) INSERT INTO domains (name, type) SELECT 'c' || i || '.test', 'NATIVE' FROM n"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, false FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.1:$PORT2' FROM domains WHERE type = 'MASTER'"
more() {   # more LETTER: NBIG more records in each of these zones
    sq "WITH RECURSIVE k(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM k WHERE j < $((NBIG - 1))) INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || k.j || '.' || d.name, 'A', '192.0.2.2', 300, 0, false FROM domains d, k WHERE d.name LIKE '$1%.test'"
}
more w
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
conf() {   # conf "STORE STATEMENTS" NOTIFY-RATE
    cat > "$T/p.conf" <<EOT
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; port $PORT; notify explicit; notify-rate $2; notify-delay 1;
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload yes; poll-interval 1; coalesce 0; memory-limit ${LIMIT_MB}m; fetch-rate 5000; park-timeout 4000; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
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
# the serial of every zone, asked again and again until it is WANT or SECONDS are over: how many have it
cat > "$T/sweep.pl" <<'EOT'
use strict; use IO::Socket::INET; use IO::Select; use Time::HiRes qw(time);
my ($port, $nz, $want, $secs) = @ARGV;
my $s = IO::Socket::INET->new(Proto => 'udp', PeerAddr => '127.0.0.1', PeerPort => $port) or die;
my $sel = IO::Select->new($s); my %left = map { $_ => -1 } 0 .. $nz - 1; my (%n, %at); my $t0 = time;
sub name { my ($m, $p) = @_; while (1) { my $l = ord(substr($m, $p, 1)); return $p + 2 if $l >= 192; return $p + 1 if !$l; $p += $l + 1; } }
setsockopt($s, SOL_SOCKET, SO_RCVBUF, pack('i', 1 << 20));
sub take {      # take SECONDS: the answers that come meanwhile
    my $end = time + $_[0];
    while (%left && $sel->can_read($end - time > 0 ? $end - time : 0)) {
        my $m; next unless defined(recv($s, $m, 4096, 0)) && length($m) >= 12;
        my ($id, $fl, $q, $an) = unpack('n4', $m);
        next unless $an && exists $left{$id};
        my $p = name($m, name($m, 12) + 4) + 10; $p = name($m, name($m, $p));
        my $v = unpack('N', substr($m, $p, 4));
        if ($v >= $want) { delete $left{$id} } else { $left{$id} = $v; $n{$id}++; $at{$id} = time }
    }
}
while (%left && time - $t0 < $secs) {
    for my $z (keys %left) {
        my $n = "w$z";
        send($s, pack('n6', $z, 0, 1, 0, 0, 0) . chr(length $n) . $n . "\x04test\0" . pack('n2', 6, 1), 0);
        take(0.0005);
    }
    take(keys %left > 20 ? 0.35 : 0.1);      # (the few that are left are asked more often)
}
# (a zone that is left: its last answer, how many old ones came, and how long ago the last: an old answer that comes to the end is a zone that is not up to date, one at the beginning alone is a server that has not answered since)
my @o = map { $left{$_} < 0 ? "w$_: no answer" : sprintf("w$_: serial $left{$_}, $n{$_} answer(s), the last %.1f s ago", time - $at{$_}) } sort { $a <=> $b } keys %left;
printf "%d of %d after %.1f s; the others: %s\n", $nz - @o, $nz, time - $t0, join('; ', @o > 8 ? (@o[0 .. 7], '...') : @o);
EOT
used() { $KCTL dbstatus 2>/dev/null | sed -n 's/^cache:.* resident=\([0-9]*\).* retired=\([0-9]*\).*/\1 \2/p' | awk '{ print $1 + $2; exit }'; }
start_server() {
    stop_pid "$SRV"; SRV=""; : > "$T/p.log"
    "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & SRV=$!
    kari_wait_log "$T/p.log" "\[DB\] initial load complete" 90
}
alive() { kill -0 "$SRV" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$T/p.log" || fail "the server died, or a sanitizer report"; }

perl "$T/sink.pl" $PORT2 > "$T/sink.out" 2>&1 & SINK=$!
kari_wait_log "$T/sink.out" "^ready" 20 || { fail "the responder did not start: $(cat "$T/sink.out")"; exit 1; }

i=0; while [ $i -lt $NZ ]; do echo "www.w$i.test A"; i=$((i + 1)); done > "$T/q0"
awk 'BEGIN { srand(7) } { l[NR] = $0 } END { for (i = 0; i < 50000; i++) print l[1 + int(rand() * NR)] }' "$T/q0" > "$T/q"

for mode in ${CHLOAD_MODES:-none map copy}; do
    echo "== store $mode ($BACKEND): $NZ zones of $((NBIG + 3)) records, memory-limit ${LIMIT_MB}m, $QPS queries a second"
    if [ $mode = none ]; then ST="store none;"; else rm -rf "$T/store"; ST="store \"$T/store\"; store-mode $mode; store-hot-list no;"; fi
    set_serial 1; conf "$ST" 5000
    start_server || { fail "the server did not start"; tail -20 "$T/p.log"; exit 1; }
    i=0; while kari_poll i 120 60 && ! perl "$T/sweep.pl" $PORT $NZ 1 5 | grep -q "^$NZ of"; do i=$((i + 1)); done
    # the share of the queries that this host answers without any change: what the changes cost is measured against it
    ./dnsqps -s 127.0.0.1 -p $PORT -d "$T/q" -Q $QPS -l 6 -t 1 -T 1 --json > "$T/base.json" 2>&1
    ./dnsqps -s 127.0.0.1 -p $PORT -d "$T/q" -Q $QPS -l 52 -t 1 -T 1 --json > "$T/load.json" 2>&1 & LOAD=$!
    sleep 4; touch "$T/sampling"; : > "$T/samples"
    ( while [ -f "$T/sampling" ]; do $KCTL dbstatus 2>/dev/null | sed -n 's/^cache:.* resident=\([0-9]*\).* retired=\([0-9]*\).*/\1 \2/p' >> "$T/samples"; sleep 0.3; done ) & SAMPLER=$!
    # each zone changes 12 times, a quarter of them at a time
    s=2; while [ $s -le 13 ]; do
        q=0; while [ $q -lt 4 ]; do
            sq "UPDATE records SET content = 'ns1.x.test host.x.test $s 3600 600 86400 300' WHERE type = 'SOA' AND name LIKE 'w%.test' AND domain_id % 4 = $q"
            q=$((q + 1)); sleep 0.2
        done; s=$((s + 1))
    done
    T_LAST=$(date +%s)
    # (30 s: with two busy loops on each CPU the last of 1200 zones came after 16 s; their number went down all the time)
    out=$(perl "$T/sweep.pl" $PORT $NZ 13 30)
    kill -0 $LOAD 2>/dev/null || fail "the load ended before the look at the serials: the test says nothing"
    [ "${out%% *}" = "$NZ" ] && pass "every zone is served in its last version while the queries go on: $out" || fail "zones are served in an old version while the queries go on: $out"
    # (the zones of the first quarters of the last round may have been notified a second before T_LAST)
    told() { awk -v t="$T_LAST" '$1 >= t - 2 && $2 ~ /^w/ { z[$2] = 1 } END { n = 0; for (k in z) n++; print n }' "$T/sink.out"; }
    i=0; while kari_poll i 40 12 && [ "$(told)" -lt $NZ ]; do sleep 0.5; i=$((i + 1)); done
    n=$(told); kill -0 $LOAD 2>/dev/null || fail "the load ended before the look at the NOTIFYs: the test says nothing"
    [ "$n" -eq $NZ ] && pass "every zone was notified after its last change while the queries go on" || fail "$n of $NZ zones were notified after their last change while the queries go on"
    rm -f "$T/sampling"; wait "$SAMPLER"; wait $LOAD
    # what left memory is freed when a quarter of the limit waits, 20 times a second at most, not in the second between two ticks (up to about 25 MB here).  The middle of the samples, not the peak: a host
    # that does not run the cache thread for half a second, or a long read section, lets one peak through
    if [ $mode != none ]; then
        MID=$(awk '{ print $1 + $2 }' "$T/samples" | sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] + 0 }')
        [ "$MID" -gt 0 ] && [ "$MID" -le $(((LIMIT_MB * 2 + 2) * 1048576)) ] && pass "with the zones that left memory and are not freed yet: $MID bytes in the middle of $(wc -l < "$T/samples" | tr -d ' ') samples" || fail "with the zones that left memory and are not freed yet: $MID bytes in the middle of $(wc -l < "$T/samples" | tr -d ' ') samples"
    fi
    # the middle here too: a stored zone is brought into memory for its query whatever the limit says, and zones that have just come are not taken out again, so a host that stands still lets a peak through
    # (3 MB once in 24 runs on a host with two busy loops on each CPU; eight times the limit is no peak any more)
    HALF=$(awk '{ print $1 }' "$T/samples" | sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] + 0, v[NR] + 0 }'); MAX=${HALF#* }; HALF=${HALF% *}
    t="the zones in memory hold $HALF bytes in the middle of the samples, $MAX at the most (memory-limit ${LIMIT_MB}m)"
    [ "$HALF" -gt 0 ] && [ "$HALF" -le $((LIMIT_MB * 3 * 524288)) ] && [ "$MAX" -le $((LIMIT_MB * 8 * 1048576)) ] && pass "$t" || fail "$t"
    counts() { perl -ne '$s = $1 if /"sent"\s*:\s*(\d+)/; $c = $1 if /"completed"\s*:\s*(\d+)/; END { printf "%d %d", $s, $c }' "$1"; }
    # with the store the old version answers until the new one is there: the changes cost nothing (90 %: a host that stands still).  With store none a changed zone has no data until it is read again, and the queries for it
    # that wait longer than park-timeout are lost: how many is the speed of the reads on this host (93 % answered on six idle CPUs, 79 % on one busy CPU, 65 % with a busy loop on each of six, 46 % of what it was before on an overloaded host with four); a quarter says that the server goes on answering
    want=90; [ $mode = none ] && want=25
    a=$(counts "$T/load.json"); sent=${a% *}; got=${a#* }; a=$(counts "$T/base.json"); sent0=${a% *}; got0=${a#* }
    [ "$sent0" -gt 1000 ] && [ "$sent" -gt 1000 ] && [ $((got * 1000 / sent)) -ge $((got0 * 1000 / sent0 * want / 100)) ] && pass "$got of $sent queries were answered ($got0 of $sent0 before the changes)" || fail "$got of $sent queries were answered ($got0 of $sent0 before the changes): $(head -c 300 "$T/load.json")"
    alive
done
echo "run_db_changes_load_test ($BACKEND): $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

#!/bin/sh
# run_db_slow_fill_test.sh - queries come first during a first fill from a slow database with one worker of the loader (0.8), real karidns and karidns-dbloader (the test build, which waits before each read).
#
# The loader gives the background reads (the first fill, the versions of changed zones) a share, so that queries that never stop do not hold them back for ever.  With reads that take longer than the pause between two
# such reads, the background took every turn of the one worker and 62 of 600 queries were answered.  Checked, loader-threads 1 (the default), an empty store, 40 queries a second for all zones, for reads of 50, 200 and 350 ms:
#   - the queries are answered (park-timeout 800, the default)
#   - 130 queries a second with reads of 100 ms: the one worker reads for 16 queries at a time (fetch-concurrency 16), 160 a second, and has not a quarter of its time to give away; the fill still goes on, slowly
#   - the fill goes on meanwhile: more zones are stored than the queries asked for (50 ms; with longer reads queries would be lost by it, and the fill has a turn every 20 to 35 s only: the number is told)
# DB_BACKEND=postgresql (run_db_slow_fill_pg_test.sh): the same with PostgreSQL.
# Needs root (the loader runs as another user) and karidns-dbloader-evict.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
# (the loader of `make coverage` has the test switches too)
has_ldr_knob() { [ -x "$1" ] && grep -q KARIDNS_TEST_FETCH_DELAY_MS "$1" 2>/dev/null; }
if [ -z "${LOADER:-}" ]; then
    if has_ldr_knob ./karidns-dbloader; then LOADER=./karidns-dbloader; else LOADER=./karidns-dbloader-evict; fi
fi
for b in "$KARIDNS" ./dag ./karictl "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
has_ldr_knob "$LOADER" || { echo "SKIP: $LOADER has no test switches (make karidns-dbloader-evict)"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
BACKEND=${DB_BACKEND:-sqlite3}
if [ "$BACKEND" = sqlite3 ]; then command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }; fi
"$LOADER" --drivers | grep -qx "$BACKEND" || { echo "SKIP: $LOADER has no $BACKEND driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_slowfill.XXXXXX") || exit 1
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
NZ=${SLOWFILL_ZONES:-6000}; NCOLD=1; NBIG=8; LIMIT_MB=64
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
    pg_setup slowfill || exit 0
    [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
    sq() { pq "$1"; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { fail "the schema"; exit 1; }
    pg_conninfo_file "$T/ci"
    DBCONF="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
fi
# w<i>.test
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NZ - 1))) INSERT INTO domains (name, type) SELECT 'w' || i || '.test', 'MASTER' FROM n"
sq "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < $((NCOLD - 1))) INSERT INTO domains (name, type) SELECT 'c' || i || '.test', 'NATIVE' FROM n"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, false FROM domains"
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, false FROM domains"
sq "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.1:$PORT2' FROM domains WHERE type = 'MASTER'"
more() {   # more LETTER: NBIG more records in each of these zones
    sq "WITH RECURSIVE k(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM k WHERE j < $((NBIG - 1))) INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT d.id, 'h' || k.j || '.' || d.name, 'A', '192.0.2.2', 300, 0, false FROM domains d, k WHERE d.name LIKE '$1%.test'"
}
more w
sq "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.x.test host.x.test 1 3600 600 86400 300', 300, 0, false FROM domains"
[ "$BACKEND" = sqlite3 ] && { chown -R nobody "$T/db"; chmod 600 "$DB"*; }
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader.real"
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
    database { $DBCONF loader-path "$T/karidns-dbloader"; auto-reload no; loader-threads ${THREADS:-1}; memory-limit ${LIMIT_MB}m; fetch-rate 5000; park-timeout 800; $1 };
};
control-channel { socket "$T/ctl.sock"; secret "$SECRET"; };
view "a" { match-clients { 127.0.0.1; }; };
view "b" { match-clients { any; }; $2 };
EOT
}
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
W=$(perl -e 'srand(5); print join(" ", map { "w" . int(rand($ARGV[0])) . ".test" } 1 .. 6000)' $NZ)
stat() { sed -n "s/.*$1=\([0-9]*\).*/\1/p" "$2"; }
start_server() {
    stop_pid "$SRV"; SRV=""; : > "$T/p.log"
    "$KARIDNS" -c "$T/p.conf" -f > "$T/p.log" 2>&1 & SRV=$!
    kari_wait_log "$T/p.log" "loader connected" 60
}
alive() { kill -0 "$SRV" 2>/dev/null && ! grep -qE "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$T/p.log" || fail "the server died, or a sanitizer report"; }


stored() { $KCTL store -k 2>/dev/null | sed -n 's/^store\.zones\.stored=//p'; }
SECS=${SLOWFILL_SECS:-15}
# DELAY:GAP: a read takes DELAY ms, a query every GAP ms
for dg in ${SLOWFILL_DELAYS:-50:25 200:25 350:25 100:7.7}; do
    delay=${dg%:*}; gap=${dg#*:}
    echo "== a read takes $delay ms, a query every $gap ms ($BACKEND), loader-threads ${THREADS:-1}"
    printf '#!/bin/sh\nKARIDNS_TEST_FETCH_DELAY_MS=%s; export KARIDNS_TEST_FETCH_DELAY_MS\nexec %s "$@"\n' "$delay" "$T/karidns-dbloader.real" > "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    stop_pid "$SRV"; SRV=""; rm -rf "$T/store"; conf "store \"$T/store\"; store-hot-list no;" "database none;" 5
    start_server || { fail "the server did not start"; tail -20 "$T/p.log"; exit 1; }
    i=0; while kari_poll i 200 40 && [ "$($KCTL store -k 2>/dev/null | sed -n 's/^store\.zones\.known=//p')" = "" ]; do sleep 0.1; i=$((i + 1)); done
    i=0; while kari_poll i 300 60 && ! $KCTL store -k 2>/dev/null | awk -F= -v n=$NZ '/^store\.zones\.(known|stored)=/ { t += $2 } END { exit !(t >= n) }'; do sleep 0.1; i=$((i + 1)); done
    s0=$(stored)
    perl "$T/ask.pl" 127.0.0.1 $PORT $SECS $gap $W > "$T/ask.out"
    s1=$(stored); N=$(stat sent "$T/ask.out"); OK=$(stat ok "$T/ask.out")
    [ "${s0:-$NZ}" -lt $((NZ / 2)) ] || fail "the fill was nearly over before the queries came ($s0 of $NZ stored): the test says nothing"
    # (350 ms: near park-timeout on an idle host already; on one busy CPU most are lost without a fill too, so the number is only told)
    [ "${N:-0}" -gt 300 ] && [ "$OK" -ge $((N * 90 / 100)) ] && pass "the queries are answered during the fill: $(cat "$T/ask.out")" || if [ $delay -gt 250 ]; then echo "  [note] reads of $delay ms: $(cat "$T/ask.out")"; else fail "the queries during the fill: $(cat "$T/ask.out")"; fi
    # what the queries alone can have stored: the different zones among those they asked for; more than that is the fill (it was compared with the number of queries and 30, although some ask for the same zone)
    D=$(printf "%s\n" $W | head -n "${N:-0}" | sort -u | wc -l | tr -d " ")
    if [ $gap != 25 ]; then [ $((s1 - s0)) -gt 0 ] && pass "the fill goes on: $((s1 - s0)) zones stored in the time of $N queries" || fail "the fill stands still"
    # (a read of the fill that lasts more than 250 ms, the time in the database included, is followed by a rest of a hundred times as long (FQ_BG_SLOW_MS of the loader): with 200 ms and more there may be one in the
    # 15 s, or none.  The rule itself is tested in test_db_sqlite3, fq_pick_share())
    elif [ $delay -gt 100 ]; then echo "  [note] reads of $delay ms: $((s1 - s0)) zones stored in the time of $N queries for $D zones"
    else
    [ $((s1 - s0)) -gt $((D + 10)) ] && pass "the fill goes on while they come: $((s1 - s0)) zones stored in the time of $N queries for $D zones" || fail "the fill stands still while queries come: $((s1 - s0)) zones stored in the time of $N queries for $D zones"
    fi
    alive
done
echo "run_db_slow_fill_test ($BACKEND): $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

#!/bin/sh
# run_db_slow_disk_test.sh - a disk whose fsync() takes seconds, with the zone store (0.8), real karidns and karidns-dbloader.
#
# The records of a batch of changes are made durable at its end, with up to three fsync()s, before the loader hears that the batch was taken.  The thread that brings the bodies of the zones did that itself: until it was
# over a changed zone was served in its old version, a new one was not answered, and no NOTIFY went out (0.7.0 to 0.7.2).  Every fsync() takes 8 s here (LD_PRELOAD, slow_fsync.c):
#   1  a zone in memory changes; a new zone comes; the NOTIFYs: within 6 s
#   1b the same on a file system that holds a write to a file while the file is being synced, as UFS does: a body may meet one fsync(): within 14 s
#   2  the loader is killed while the records are made durable: the next one goes on, the next change is served
#   3  the server is killed there: the next start serves what the database has
# Needs cc and sqlite3; no root (as root the server and the loader run as nobody).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$LOADER" ./dag; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
for c in cc sqlite3 perl; do command -v $c >/dev/null 2>&1 || { echo "SKIP: $c is not installed"; exit 0; }; done
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_slowdisk.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""; SINK=""; PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
cleanup() {
    slow 0
    [ $FAILS -ne 0 ] && { echo "--- the server"; tail -30 "$T/k.log" 2>/dev/null | cut -c1-240; }
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    [ -n "$SINK" ] && kill "$SINK" 2>/dev/null
    kari_kill_conf "$T/k.conf"
    rm -rf "$T"
}
slow() { perl -e 'open(F, "+<", $ARGV[0]) or exit 1; syswrite F, pack("i2", $ARGV[1], $ARGV[2])' "$T/ms" "$1" "${2:-0}"; }      # slow MS [1]: every fsync() from now on; 1: it holds the writes to its file
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
perl -e 'print pack("i2", 0, 0)' > "$T/ms"; chmod 644 "$T/ms"
cc -shared -fPIC -o "$T/slow_fsync.so" tests/slow_fsync.c > "$T/cc.out" 2>&1 || { echo "SKIP: cc makes no shared library: $(head -1 "$T/cc.out")"; exit 0; }
PORT=$(kari_port 0); PORT2=$((PORT + 1))
ME=$(id -un); [ "$(id -u)" = 0 ] && ME=nobody

mkdir "$T/db"; DB="$T/db/z.db"
sq() { sqlite3 -cmd ".timeout 5000" "$DB" "$1"; }
{ cat tests/db/pdns_schema.sqlite3.sql; echo "PRAGMA journal_mode=WAL;"; cat db/karidns_ext.sqlite3.sql; } | sqlite3 "$DB" > /dev/null || { fail "the database"; exit 1; }
new() {   # new ZONE: serial 1, address 192.0.2.1
    sq "BEGIN; INSERT INTO domains (name, type) VALUES ('$1.test', 'MASTER');
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'SOA', 'ns1.x.test host.x.test 1 3600 600 86400 300', 300, 0, 0 FROM domains WHERE name = '$1.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, name, 'NS', 'invalid', 300, 0, 0 FROM domains WHERE name = '$1.test';
        INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, 'www.' || name, 'A', '192.0.2.1', 300, 0, 0 FROM domains WHERE name = '$1.test';
        INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'ALSO-NOTIFY', '127.0.0.1:$PORT2' FROM domains WHERE name = '$1.test'; COMMIT"
}
version() { sq "BEGIN; UPDATE records SET content = 'ns1.x.test host.x.test $2 3600 600 86400 300' WHERE type = 'SOA' AND name = '$1.test'; UPDATE records SET content = '192.0.2.$2' WHERE name = 'www.$1.test'; COMMIT"; }
for z in a b c d; do new $z; done
[ "$(id -u)" = 0 ] && chown -R nobody "$T/db"
cp "$LOADER" "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
# the secondary: "ZONE" for each NOTIFY
cat > "$T/sink.pl" <<'EOT'
use strict; use IO::Socket::INET; $| = 1;
my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1', LocalPort => $ARGV[0]) or die "bind: $!";
print "ready\n";
while (defined(my $from = recv($s, my $m, 4096, 0))) {
    next if length($m) < 13 || ((unpack('n', substr($m, 2, 2)) >> 11) & 15) != 4;
    my ($p, @l) = (12);
    while ((my $n = ord(substr($m, $p, 1))) > 0) { push @l, substr($m, $p + 1, $n); $p += $n + 1; }
    print join('.', @l), "\n";
    send($s, substr($m, 0, 2) . pack('n5', 0xA400, 1, 0, 0, 0) . substr($m, 12, $p + 5 - 12), 0, $from);
}
EOT
perl "$T/sink.pl" "$PORT2" >> "$T/sink.out" 2>&1 & SINK=$!
kari_wait_log "$T/sink.out" "^ready" 20 || { fail "the responder did not start: $(cat "$T/sink.out")"; exit 1; }
cat > "$T/k.conf" <<EOT
options { user "$ME"; pid-file "none"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; port $PORT; notify explicit; notify-delay 0;
    database { driver sqlite3; database-file "$DB"; loader-user "$ME"; loader-path "$T/karidns-dbloader"; auto-reload yes; poll-interval 1; coalesce 0; store "$T/store"; store-hot-list no; }; };
EOT
start() {
    env SLOW_FSYNC="$T/ms" LD_PRELOAD="$T/slow_fsync.so" ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0" "$KARIDNS" -c "$T/k.conf" -f >> "$T/k.log" 2>&1 & SRV=$!
    kari_wait_log "$T/k.log" "initial load complete" 60 "$1" || { fail "the server did not start"; exit 1; }
}
q() { ./dag @127.0.0.1 -p "$PORT" "www.$1.test" A +short +nohexdump +time=1 +tries=1 2>/dev/null | head -1; }
# within SECONDS ZONE N: the zone answers 192.0.2.N; the time it took in W
within() {
    t0=$(date +%s); while :; do
        a=$(q "$2"); W=$(($(date +%s) - t0)); [ "$a" = "192.0.2.$3" ] && [ $W -le "$1" ] && return 0
        [ $W -gt "$1" ] && return 1; sleep 0.1
    done
}
# the batches that the loader of now has sent and the server has not made durable yet (a number for each; the loader that was killed left some for ever: only the lines of the last one count)
open_batches() { awk '/fetch stream on descriptor/ { split("", o) } / batch [0-9]+ \([a-z]+\) sent/ { for (i = 1; i < NF; i++) if ($i == "batch") o[$(i + 1)] = 1 } /Backend result for batch/ { for (i = 1; i < NF; i++) if ($i == "batch") delete o[$(i + 1) + 0] }
    END { n = 0; for (b in o) n++; print n }' "$T/k.log"; }
# nothing is being made durable any more: every fsync() that began slow has ended (9 s), and the loader has the answer to all that it sent, twice 3 s apart (it looks each second).  A disk that is slow by itself (an
# fsync() beside other jobs was seen to take 15 s) makes that longer: the next part would begin behind the batch before
settle() {
    slow 0; [ -n "${SLOW_SETTLE:-}" ] && slow "$SLOW_SETTLE"      # (SLOW_SETTLE: the disk is slow here, too, to see that the test waits for it)
    sleep 9; n=0; i=0
    while [ $n -lt 2 ] && [ $i -lt 60 ]; do if [ "$(open_batches)" = 0 ]; then n=$((n + 1)); else n=0; fi; sleep 3; i=$((i + 1)); done
    [ $n = 2 ] || fail "the batch before is still being made durable after 3 minutes"
}

start 1
for z in a b c d; do within 20 $z 1 || fail "$z.test is not served"; done

echo "== 1: every fsync() takes 8 s"
settle; slow 8000; version a 2
if within 6 a 2; then pass "a changed zone is served after $W s"; else fail "a changed zone is not served after $W s"; fi
i=0; while [ $i -lt 20 ] && ! grep -qx 'a.test' "$T/sink.out"; do sleep 0.1; i=$((i + 1)); done
grep -qx 'a.test' "$T/sink.out" && pass "its NOTIFY went out" || fail "its NOTIFY did not go out"
settle; slow 8000; new n1
if within 6 n1 1; then pass "a new zone is answered after $W s"; else fail "a new zone is not answered after $W s"; fi

settle; slow 8000 1; version a 4
if within 14 a 4; then pass "with writes that wait for the fsync() of their file, a changed zone is served after $W s"; else fail "with writes that wait for the fsync() of their file, a changed zone is not served after $W s"; fi
settle; slow 8000 1; new n3
if within 14 n3 1; then pass "... and a new zone is answered after $W s"; else fail "... and a new zone is not answered after $W s"; fi

echo "== 2: the loader is killed while the records are made durable"
settle; slow 8000 1; version b 2; sleep 3
LP=$(pgrep -P "$SRV" -f karidns-dbloader | head -1); [ -n "$LP" ] && kill -KILL "$LP" || fail "no loader to kill"
sleep 1; slow 500; version c 2
if within 60 b 2 && within 60 c 2; then pass "the next loader goes on: both changes are served"; else fail "after the loader was killed: b $(q b), c $(q c)"; fi

echo "== 3: the server is killed while the records are made durable"
settle; slow 8000 1; version d 2; new n2; sleep 3
LP=$(pgrep -P "$SRV" -f karidns-dbloader | head -1)
kill -KILL "$SRV" $LP $(pgrep -f -- "-c $T/k.conf") 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=""
slow 0; start 2
if within 30 d 2 && within 30 n2 1 && within 30 a 4 && within 30 n1 1; then pass "the next start serves what the database has"
else fail "after the server was killed: d $(q d), n2 $(q n2), a $(q a), n1 $(q n1)"; fi
version a 5; within 20 a 5 && pass "... and follows the changes" || fail "a change after the start: $(q a)"
grep -qE "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$T/k.log" && fail "a sanitizer report"
echo "run_db_slow_disk_test: $PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

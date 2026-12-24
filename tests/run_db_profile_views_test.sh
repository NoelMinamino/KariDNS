#!/bin/sh
# run_db_profile_views_test.sh - two views that read two databases, each with a profile of the same name and another text (X-KARIDNS-PROFILE p: allow-transfer of
# the view's own address), and cold queries in both views at once: every zone a fetch worker reads gets the profile text of its own view.
#
# The fetch stream is written by every worker of the loader's pool, and the Backend keeps the latest text of a profile name, whoever sent it.  A worker sent the
# PROFILE only in front of the first zone of a batch that used it (and held the stream's lock for one zone at a time), so another worker's PROFILE p of the other
# view could come between two zones of a batch, and the later zones took the other view's allow-transfer (the review of 0.7 saw 112 of 800 zones so).  Now the
# PROFILE goes with each zone, under the same lock.
#
# The first pass is held (tests/db/slow_manifest.c), so that the queries are answered by lookups and bodies of the fetch stream (batches of both views read by
# loader-threads 4 at the same time).  Checked: the queries are answered, and `karictl dbstatus ZONE VIEW` shows each zone's allow-transfer with its own view's address.
# Needs root (the loader runs as nobody; the loopback alias 127.0.0.2, added and removed here).  SKIP without karidns, karictl, karidns-dbloader (SQLite3), sqlite3,
# perl or cc.  PROFILE_VIEWS_ZONES (default 5000) zones in each database, PROFILE_VIEWS_QUERIES (default 400) queries in each view.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

if [ "$(id -u)" != "0" ]; then echo "SKIP: needs root (the loader runs as another user, a loopback alias)"; exit 0; fi
KARIDNS=${KARIDNS:-./karidns}
LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" ./karictl "$LOADER"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
command -v cc >/dev/null 2>&1 || { echo "SKIP: no C compiler for the proxy of the loader"; exit 0; }
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "SKIP: no user nobody"; exit 0; }

NZ=${PROFILE_VIEWS_ZONES:-5000}
NQ=${PROFILE_VIEWS_QUERIES:-400}
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_profviews.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
ALIASES=""
PASS=0; FAILS=0
cleanup() {
    set +e
    [ "$FAILS" -ne 0 ] && { echo "--- server log"; tail -30 "$T/srv.log" 2>/dev/null; }
    [ -n "$SRV" ] && kari_kill_tree "$SRV"
    kari_kill_conf "$T/a.conf"
    for ip in $ALIASES; do ifconfig lo0 inet "$ip" -alias 2>/dev/null || ifconfig lo inet "$ip" -alias 2>/dev/null || true; done
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PA=$(kari_port 0 $((21000 + $$ % 15000)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"

for ip in 127.0.0.2; do
    ifconfig lo0 2>/dev/null | grep -q "inet $ip " && continue
    if ifconfig lo0 inet "$ip/32" alias 2>/dev/null || ifconfig lo inet "$ip/32" alias 2>/dev/null; then
        ALIASES="$ALIASES $ip"
    else
        echo "SKIP: loopback alias $ip is not configured (ifconfig lo0 inet $ip/32 alias)"; exit 0
    fi
done

echo "== two databases of $NZ zones each, every zone with the profile p (allow-transfer: view a 127.0.0.1, view b 127.0.0.2)"
for v in a b; do
    mkdir "$T/db$v"
    sh tests/db/gen_sqlite3_zones.sh "$T/db$v/z.db" "$NZ" 7 > "$T/gen$v.log" 2>&1 || { echo "gen failed"; cat "$T/gen$v.log"; exit 1; }
    sqlite3 "$T/db$v/z.db" < db/karidns_ext.sqlite3.sql > /dev/null || { echo "ext failed"; exit 1; }
    ip=127.0.0.1; [ $v = b ] && ip=127.0.0.2
    sqlite3 "$T/db$v/z.db" "INSERT INTO karidns_profiles (name, settings) VALUES ('p', 'allow-transfer { $ip; };');
                            INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-PROFILE', 'p' FROM domains;" || { echo "profile failed"; exit 1; }
    chown -R nobody "$T/db$v"; chmod 600 "$T/db$v/z.db"*
done
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader.real" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader.real"; chown 0:0 "$T/karidns-dbloader.real"; chmod 755 "$T/karidns-dbloader.real"; }
cc -O1 -o "$T/karidns-dbloader" tests/db/slow_manifest.c -DREAL_LOADER="\"$T/karidns-dbloader.real\"" -DRELEASE_FILE="\"$T/release\"" > "$T/cc.log" 2>&1 || { echo "SKIP: the proxy does not build"; cat "$T/cc.log"; exit 0; }
chmod 755 "$T/karidns-dbloader"
cat > "$T/ctl.conf" <<EOF
socket "$T/a.sock";
key "karictl" { algorithm hmac-sha256; secret "$SECRET"; };
EOF
chmod 600 "$T/ctl.conf"
KA="./karictl -c $T/ctl.conf"
cat > "$T/a.conf" <<EOF
options {
    user "nobody"; pid-file "none"; listen-on { 127.0.0.1; 127.0.0.2; }; port $PA; notify no;
    database { driver sqlite3; database-file "$T/dba/z.db"; loader-user "nobody"; loader-path "$T/karidns-dbloader"; acl-ceiling { 127.0.0.1; 127.0.0.2; };
               store "$T/store"; loader-threads 4; park-timeout 8000; };
};
view "a" { match-clients { 127.0.0.1; }; };
view "b" { match-clients { 127.0.0.2; }; database-file "$T/dbb/z.db"; };
control-channel { socket "$T/a.sock"; secret "$SECRET"; };
EOF
"$KARIDNS" -c "$T/a.conf" -f > "$T/srv.log" 2>&1 &
SRV=$!
kari_wait_log "$T/srv.log" "a manifest pass starts" 60 || { fail "the first pass did not start"; exit 1; }
i=0; while kari_poll i 300; do $KA -t 5 dbstatus 2>/dev/null | grep -q '^lookup of names.*ready=yes' && break; sleep 0.1; i=$((i + 1)); done
[ $i -lt 300 ] || { fail "the lookup of names is not ready"; exit 1; }

# one A query for z<i>.test, i = 1..N, all sent at once from SRC, and the ones without an answer sent again (twice at most: a burst can lose a few in the loopback
# queue when other tests run beside this one); prints "got=N rcode0=N"
burst() {
    perl -e '
use strict; use warnings; use IO::Socket::INET; use IO::Select; use Time::HiRes qw(time);
my ($src, $port, $n) = @ARGV;
my $s = IO::Socket::INET->new(LocalAddr => $src, PeerAddr => $src, PeerPort => $port, Proto => "udp") or die "socket: $!\n";
my $sel = IO::Select->new($s); my %rc;
for my $try (1 .. 3) {
    my @ask = grep { !exists $rc{$_} } (1 .. $n);
    last unless @ask;
    for my $i (@ask) {
        my $q = join("", map { chr(length($_)) . $_ } ("z$i", "test")) . "\0";
        $s->send(pack("nnnnnn", $i, 0x0100, 1, 0, 0, 0) . $q . pack("nn", 1, 1));
    }
    my $end = time + ($try == 1 ? 15 : 8);
    while (keys(%rc) < $n && time < $end) {
        next unless $sel->can_read(0.2);
        my $b; $s->recv($b, 4096) or next;
        $rc{unpack("n", $b)} = ord(substr($b, 3, 1)) & 15;
    }
}
my $ok = grep { $_ == 0 } values %rc;
print "got=" . scalar(keys %rc) . " rcode0=$ok\n";' "$1" "$PA" "$NQ"
}
echo "== $NQ cold queries in each view at once (lookups and bodies of both views on the fetch stream)"
burst 127.0.0.1 > "$T/qa" & P1=$!
burst 127.0.0.2 > "$T/qb" & P2=$!
wait $P1 $P2
for v in a b; do
    if grep -q "^got=$NQ rcode0=$NQ\$" "$T/q$v"; then pass "view $v: the $NQ queries are answered NOERROR"; else fail "view $v: $(cat "$T/q$v")"; fi
done

bad=0; none=0; n=0
for v in a b; do
    want=127.0.0.1; [ $v = b ] && want=127.0.0.2
    k=1
    while [ $k -le "$NQ" ]; do
        line=$($KA -t 5 dbstatus "z$k.test" $v 2>&1 | grep "allow-transfer:")
        n=$((n + 1))
        case "$line" in
            *"addresses $want "*|*"addresses $want") ;;
            "") none=$((none + 1)); [ $none -le 3 ] && echo "    view $v z$k.test: no allow-transfer line";;
            *) bad=$((bad + 1)); [ $bad -le 5 ] && echo "    view $v z$k.test: $line (expected $want)";;
        esac
        k=$((k + 1))
    done
done
[ $bad -eq 0 ] && pass "every zone of the $n has its own view's profile text" || fail "$bad of $n zones have the other view's profile text"
[ $none -eq 0 ] && pass "every zone of the $n is known with its profile" || fail "$none of $n zones show no allow-transfer"

echo
echo "PASS=$PASS FAILS=$FAILS"
[ $FAILS -eq 0 ]

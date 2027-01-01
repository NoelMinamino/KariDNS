#!/bin/sh
# run_db_refused_zone_test.sh - a database zone that was refused for its data, with no version that can be served, is answered as a zone whose file could not be loaded (0.8, user decision).
#
# One server has a file zone and a database zone with the same defect (a CNAME beside an A), whose names have the same length: every answer to the one is, octet for octet, the answer to the other.  With
# not-ready-answer drop (the default), SQLite3 and PostgreSQL, store none and the zone store; the PowerDNS schema alone and with the KariDNS extension.
#   Q  questions over UDP and TCP (with and without EDNS, RD=0 and RD=1, SOA, ANY, a class without a zone), over TLS, NOTIFY, UPDATE, AXFR and IXFR; a CNAME, a DNAME and a wildcard CNAME into the zone
#   N  nothing of it is counted as not ready; the zone above it does not answer for its names; `karictl dbstatus` has the reason
#   S  not changed: a secondary of the database before its first transfer is not answered, and one whose settings were refused is no zone here (the zone above answers)
#   L  a zone over max-records, too; after a start with a higher limit it is served
#   R  repaired: served; refused again: the version before is served; deleted: the zone above answers; there again and refused: SERVFAIL; repaired: served
#   A  asked again: a zone refused for a record that ends (countdown) is good when that is over: the first question gets SERVFAIL and has it read, the next ones the data; with the store also over a restart, with no question
#   K  the settings of a primary name a key that is not defined: SERVFAIL; `karictl reconfig` with the key: served
#   M  memory-limit: with store none the zones come without their data, and the defect is found when a question has one read
#   D  DS at the apex of a good zone below the refused one: that zone answers, as below the zone file
#   B  after a restart: refused again; with the database away: with the store still SERVFAIL (the record knows it), without it no answer (nothing has been read)
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT" || exit 1
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (the loader runs as another user)"; exit 0; }
KARIDNS=${KARIDNS:-./karidns}; LOADER=${LOADER:-./karidns-dbloader}
for b in "$KARIDNS" "$LOADER" ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v perl > /dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_refused.XXXXXX") || exit 1
[ -n "$T" ] || exit 1
chmod 755 "$T"; mkdir "$T/z" "$T/st" "$T/db"
P=$(kari_port 0 $((21000 + $$ % 15000))); PT=$(kari_port 1 $((37000 + $$ % 8000))); DEAD=$(kari_port 2 $((46000 + $$ % 3000)))
SRV=""; PGON=""
stop() { [ -n "$SRV" ] && kill -TERM "$SRV" 2>/dev/null; i=0; while [ -n "$SRV" ] && [ $i -lt "$KARI_STOP_WAIT_TENTHS" ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; [ -n "$SRV" ] && kill -KILL "$SRV" 2>/dev/null; SRV=""; }
cleanup() { stop; [ -n "$PGON" ] && pg_cleanup; if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got '$2', want '$3'"; }
LOG="$T/s.log"
# ask NAME TYPE [SECONDS]: the rcode and the answer; nothing when there is no answer
ask() { ./dag @127.0.0.1 -p "$P" "$1" "$2" +noauthority +noadditional +nohexdump +time="${3:-2}" +tries=1 2>/dev/null | awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 } /^[^;].*[ \t]IN[ \t]/ { a = a " " $4 " " $5 } END { print s a }'; }
wait_ask() { i=0; while kari_poll i 300; do [ "$(ask "$1" "$2" 1)" = "$3" ] && return 0; sleep 0.1; i=$((i + 1)); done; echo "         (last: '$(ask "$1" "$2")')"; return 1; }
served() { wait_ask "$2" A "$3" && pass "$1" || fail "$1"; }
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s/ctl.sock";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T" "$SECRET" > "$T/karictl.conf"; chmod 600 "$T/karictl.conf"
KCTL="./karictl -c $T/karictl.conf"
dropped() { $KCTL -t 5 stats 2>/dev/null | sed -n 's/^karidns_not_ready_dropped_total //p' | head -1; }
start() { : > "$LOG"; "$KARIDNS" -c "$T/s.conf" -f > "$LOG" 2>&1 & SRV=$!; kari_wait_port "$P" 20 || { fail "the server does not answer"; tail -5 "$LOG"; exit 1; }; }
loaded() { kari_wait_log "$LOG" "\[DB\] initial load complete" 60 || { fail "no initial load"; tail -5 "$LOG"; }; }

TLS=""
if [ -x ./karidns-tls ] && command -v openssl > /dev/null 2>&1 &&
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/k.key" -out "$T/k.crt" -days 30 -subj /CN=dns.example.test -addext "subjectAltName=DNS:dns.example.test" > /dev/null 2>&1; then
    install -o root -g wheel -m 755 ./karidns-tls "$T/karidns-tls" 2>/dev/null && TLS=1
fi
install -o root -g wheel -m 755 "$LOADER" "$T/karidns-dbloader" 2>/dev/null || { cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"; }

soa() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h 1 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.1\n' "$1"; }
{ soa fbad.test; echo 'www A 192.0.2.80'; echo 'w A 192.0.2.2'; echo 'w CNAME ns1'; } > "$T/z/fbad"
{ soa test; } > "$T/z/test"; soa ch.fbad.test > "$T/z/ch"
{ soa into.test; for x in f d; do echo "c$x CNAME www.${x}bad.test."; echo "n$x DNAME ${x}bad.test."; echo "*.w$x CNAME www.${x}bad.test."; echo "m$x MX 10 www.${x}bad.test."; echo "s$x NS ns1.${x}bad.test."; done; } > "$T/z/into"

# the same request for fbad.test and dbad.test: every answer in hex, with the one name written as the other
cat > "$T/probe.pl" <<'EOP'
use strict; use IO::Socket::INET; use IO::Select;
my $port = shift;
sub name { join('', map { pack('C', length) . $_ } split /\./, $_[0]) . "\0" }
my @q;
for my $rd (0, 1) { for my $e (0, 1) { for my $x ('', 'www.', 'a.b.') { for my $t (1, 2, 6, 15, 255, 43, 65280) { push @q, ["QUERY rd=$rd edns=$e $x TYPE$t", 0, $rd, $e, $x, $t, 1, '', ''] } } } }
push @q, ["class CH", 0, 0, 1, 'www.', 16, 3, '', ''], ["class HS", 0, 0, 1, 'www.', 1, 4, '', ''], ["NOTIFY", 4, 0, 1, '', 6, 1, '', ''], ["NOTIFY below the apex", 4, 0, 1, 'www.', 6, 1, '', ''],
        ["UPDATE", 5, 0, 1, '', 6, 1, '', "\3new\xc0\x0c" . pack('nnNn', 1, 1, 60, 4) . "\xc0\0\2\x09"], ["UPDATE below the apex", 5, 0, 1, 'www.', 6, 1, '', ''],
        ["AXFR", 0, 0, 1, '', 252, 1, '', ''], ["IXFR", 0, 0, 1, '', 251, 1, "\xc0\x0c" . pack('nnNn', 6, 1, 0, 22) . "\0\0" . pack('N5', 1, 1, 1, 1, 1), ''];
for my $c ('c%s.into.test', 'x.n%s.into.test', 'y.w%s.into.test', 'm%s.into.test', 'z.s%s.into.test') { for my $rd (0, 1) { push @q, ["$c rd=$rd", 0, $rd, 1, $c, $c =~ /^m/ ? 15 : 1, 1, '', '', 1] } }
sub ask {
    my ($tcp, $q, $x) = @_;
    my (undef, $op, $rd, $e, $pre, $t, $cl, $ns, $up, $full) = @$q;
    my $n = $full ? sprintf($pre, $x) : $pre . $x . 'bad.test';
    my $auth = $ns ne '' || $up ne '';
    my $m = pack('nnnnnn', 0x1234, ($op << 11) | ($rd << 8), 1, 0, $auth ? 1 : 0, $e) . name($n) . pack('nn', $t, $cl) . $ns . $up . ($e ? "\0" . pack('nnNn', 41, 1232, 0, 0) : '');
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => $tcp ? 'tcp' : 'udp', Timeout => 5) or return 'no socket';
    syswrite($s, $tcp ? pack('n', length $m) . $m : $m);
    my ($r, $sel) = ('', IO::Select->new($s));
    while (1) {
        $sel->can_read(4) or return 'no answer';
        my $k = sysread($s, my $b, 65535);
        return 'closed' unless $k;
        $r .= $b;
        last if !$tcp;
        if (length($r) >= 2 && length($r) >= 2 + unpack('n', $r)) { $r = substr($r, 2); last }
    }
    my $rc = unpack('C', substr($r, 3, 1)) & 15;
    $r =~ s/\x04${x}bad/\x04?bad/g; $r =~ s/([cnwms])$x(?=\x04into)/$1?/g;
    return ($rc, unpack('H*', $r));
}
my ($bad, $n, %rc) = (0, 0);
for my $tcp (0, 1) {
    for my $q (@q) {
        my ($a, $ah) = ask($tcp, $q, 'f'); my ($b, $bh) = ask($tcp, $q, 'd');
        $ah = '' unless defined $ah; $bh = '' unless defined $bh;
        $n++; $rc{$a}++;
        if ("$a $ah" ne "$b $bh") { $bad++; printf "DIFF %s %s\n  file     %s %s\n  database %s %s\n", $tcp ? 'TCP' : 'UDP', $q->[0], $a, $ah, $b, $bh if $bad <= 8 }
    }
}
print "requests $n different $bad rcodes ", join(' ', map { "$_:$rc{$_}" } sort keys %rc), "\n";
EOP

part() { # part DRIVER on|none ext|pdns
    echo "== $1, store $2, $3"
    WHAT="$1 $2"; DB="$T/db/$1.$2.$3.db"
    if [ "$1" = postgresql ]; then
        pq "DROP SCHEMA public CASCADE; CREATE SCHEMA public" > /dev/null; pf tests/db/pdns_schema.pgsql.sql > /dev/null; [ "$3" = pdns ] || pf db/karidns_ext.pgsql.sql > /dev/null
        sq() { pq "$1" > /dev/null; }; F=false; pg_conninfo_file "$T/ci"; DS="driver postgresql; conninfo-file \"$T/ci\"; loader-user \"$PG_AS\";"
    else
        sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null; [ "$3" = pdns ] || sqlite3 "$DB" < db/karidns_ext.sqlite3.sql; chown nobody "$DB"*
        sq() { sqlite3 -cmd ".timeout 20000" "$DB" "BEGIN IMMEDIATE; $1; COMMIT" > /dev/null; chown nobody "$DB"* 2>/dev/null; }; F=0; DS="driver sqlite3; database-file \"$DB\"; loader-user \"nobody\";"
    fi
    rr() { echo "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) SELECT id, '$2', '$3', '$4', 300, 0, $F FROM domains WHERE name = '$1'"; }
    zone() { echo "INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE'); $(rr "$1" "$1" SOA "ns1.$1 h.$1 ${2:-1} 3600 600 86400 300"); $(rr "$1" "$1" NS "ns1.$1"); $(rr "$1" "ns1.$1" A 192.0.2.1); $(rr "$1" "www.$1" A 192.0.2.80)"; }
    bad() { echo "$(rr "$1" "w.$1" A 192.0.2.2); $(rr "$1" "w.$1" CNAME "ns1.$1")"; }
    serial() { echo "UPDATE records SET content = 'ns1.$1 h.$1 $2 3600 600 86400 300' WHERE name = '$1' AND type = 'SOA'"; }
    many=""; i=0; while [ $i -lt 30 ]; do many="$many; $(rr dbig.test "h$i.dbig.test" A 192.0.2.3)"; i=$((i + 1)); done
    # (xbad.alone: no zone above it)
    sq "$(zone ch.dbad.test); $(zone key.test); INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'TSIG-ALLOW-AXFR', 'ghost' FROM domains WHERE name = 'key.test'"
    sq "$(zone good.test); $(zone xbad.alone); $(bad xbad.alone); $(zone dbad.test); $(bad dbad.test); $(zone dbig.test)$many; INSERT INTO domains (name, type, master) VALUES ('snew.test', 'SLAVE', '127.0.0.1:$DEAD'); INSERT INTO domains (name, type) VALUES ('sbad.test', 'SLAVE')"
    rm -rf "$T/st/db"; chown nobody "$T/st" "$T/db"; [ "$2" = on ] && ST="store \"$T/st/db\";" || ST="store none;"
    # KEYS: the keys of karidns.conf; DBX: more statements of the database block
    KEYS=""; DBX=""
    ending() { # ending ZONE TIME: a zone with an A beside a CNAME that ends then
        echo "$(zone "$1"); $(bad "$1"); INSERT INTO karidns_record_tinydns (record_id, ttd, countdown) SELECT id, $2, $([ $F = 0 ] && echo 1 || echo true) FROM records WHERE name = 'w.$1' AND type = 'CNAME'; UPDATE records SET ttl = 0 WHERE name = 'w.$1' AND type = 'CNAME'"; }
    conf() { # conf MAX-RECORDS
        { [ -n "$TLS" ] && echo "tls own { cert-file \"$T/k.crt\"; key-file \"$T/k.key\"; };"
          echo "$KEYS"; echo "options { user \"nobody\"; group \"nobody\"; port $P; listen-on { 127.0.0.1; }; ${TLS:+listen-on port $PT tls own { 127.0.0.1; \}; tls-proxy-path \"$T/karidns-tls\";} pid-file \"none\"; notify no; max-records $1; minimal-any no;"
          echo "  allow-transfer { 127.0.0.1; }; allow-update { 127.0.0.1; };"
          echo "  database { $DS loader-path \"$T/karidns-dbloader\"; $ST auto-reload yes; poll-interval 1; coalesce 100; acl-ceiling { any; }; $DBX }; };"
          echo "control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
          for z in fbad test into ch; do n=$z.test; [ $z = test ] && n=test; [ $z = ch ] && n=ch.fbad.test; echo "zone \"$n\" { type primary; file \"$T/z/$z\"; };"; done; } > "$T/s.conf"
    }
    conf 20; start; loaded
    served "a good zone of the database" www.good.test "NOERROR A 192.0.2.80"
    served "the refused one" www.dbad.test SERVFAIL
    D0=$(dropped)
    perl "$T/probe.pl" "$P" > "$T/pr" 2>&1
    grep -q " different 0 " "$T/pr" && ! grep -q "no answer\|no socket\|closed" "$T/pr" && pass "Q: as the file zone, octet for octet: $(tail -1 "$T/pr")" || { fail "Q: other answers than the file zone gives"; cut -c1-300 "$T/pr" | sed 's/^/         /'; }
    if [ -n "$TLS" ]; then
        for x in "www.?bad.test A" "?bad.test SOA" "?bad.test AXFR" "c?.into.test A +rec" "c?.into.test A +norec"; do
            for z in f d; do ./dag @127.0.0.1 -p "$PT" $(echo "$x" | sed "s/?/$z/") +tls +tls-ca="$T/k.crt" +tls-hostname=dns.example.test +nohexdump +time=8 +tries=1 2>&1 | grep -E "status:|flags:|EDE|Transfer failed|[[:space:]]IN[[:space:]]" | sed "s/id: *[0-9]*//; s/${z}bad/?bad/g; s/c$z\.into/c?.into/g" > "$T/tls.$z"; done
            grep -q "status:\|Transfer failed" "$T/tls.d" && cmp -s "$T/tls.f" "$T/tls.d" && pass "Q: over TLS $x: $(sed -n 's/.*status: \([A-Z]*\).*/\1/p' "$T/tls.d" | head -1)" || { fail "Q: over TLS $x"; sed 's/^/         f /' "$T/tls.f"; sed 's/^/         d /' "$T/tls.d"; }
        done
    fi
    is "N: nothing is counted as not ready" "$(dropped)" "$D0"
    $KCTL dbstatus dbad.test > "$T/dbst" 2>&1; grep -q "CNAME and other data" "$T/dbst" && pass "N: dbstatus has the reason" || { fail "N: dbstatus dbad.test"; sed 's/^/         /' "$T/dbst" | cut -c1-250; }
    is "S: a secondary before its first transfer" "$(ask www.snew.test A 2)" ""
    is "S: a secondary whose settings were refused" "$(ask www.sbad.test A)" NXDOMAIN
    served "L: over max-records" www.dbig.test SERVFAIL
    for z in f d; do is "D: DS below ${z}bad.test" "$(./dag @127.0.0.1 -p "$P" ch.${z}bad.test DS +nohexdump +time=5 +tries=2 2>/dev/null | awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 } /^[^;].*SOA/ { a = $1 } END { print s, a }')" "NOERROR ch.${z}bad.test."; done
    served "K: a key that is not defined" www.key.test SERVFAIL
    KEYS="key \"ghost\" { algorithm hmac-sha256; secret \"$SECRET\"; };"; conf 20; $KCTL reconfig > "$T/rc" 2>&1; grep -q "applied, but 1 zone(s) failed to load: fbad.test" "$T/rc" || fail "reconfig: $(cat "$T/rc")"
    [ "$2" = on ] || $KCTL reload key.test > /dev/null 2>&1         # (store none has no list of what waits for another configuration)
    served "K: ... it is" www.key.test "NOERROR A 192.0.2.80"
    if [ "$3" = ext ]; then
        E=$(($(date +%s) + 6)); sq "$(ending cnt.test "$E")"; kari_wait_log "$LOG" "cnt.test.*CNAME and other data" 15 || fail "cnt.test is not refused"
        while [ "$(date +%s)" -le "$E" ]; do sleep 0.5; done
        is "A: the first question after the end" "$(ask w.cnt.test A 5)" SERVFAIL
        i=0; while [ $i -lt 100 ] && [ "$(ask w.cnt.test A 1)" != "NOERROR A 192.0.2.2" ]; do sleep 0.1; i=$((i + 1)); done
        is "A: ... has the zone read" "$(ask w.cnt.test A)" "NOERROR A 192.0.2.2"
    fi

    sq "DELETE FROM records WHERE name = 'w.dbad.test' AND type = 'CNAME'; $(serial dbad.test 2)"
    served "R: repaired" w.dbad.test "NOERROR A 192.0.2.2"
    served "R: ... and a chain into it" cd.into.test "NOERROR CNAME www.dbad.test. A 192.0.2.80"
    sq "$(rr dbad.test w.dbad.test CNAME ns1.dbad.test); $(serial dbad.test 3)"
    i=0; while kari_poll i 200 && [ "$(grep -c "dbad.test.*CNAME and other data" "$LOG")" -lt 2 ]; do sleep 0.1; i=$((i + 1)); done
    is "R: refused again: the version before" "$(ask w.dbad.test A)" "NOERROR A 192.0.2.2"
    sq "DELETE FROM records WHERE domain_id IN (SELECT id FROM domains WHERE name = 'dbad.test'); DELETE FROM domains WHERE name = 'dbad.test'"
    served "R: deleted: the zone above answers" www.dbad.test NXDOMAIN
    sq "$(zone dbad.test 4); $(bad dbad.test)"
    served "R: there again, and refused" www.dbad.test SERVFAIL
    sq "DELETE FROM records WHERE domain_id IN (SELECT id FROM domains WHERE name = 'dbad.test'); DELETE FROM domains WHERE name = 'dbad.test'"
    served "R: a refused zone that is deleted" www.dbad.test NXDOMAIN
    sq "$(zone dbad.test 5); $(bad dbad.test)"
    served "R: refused once more" www.dbad.test SERVFAIL
    # a zone that goes while no loader looks
    served "R: another refused zone" www.xbad.alone SERVFAIL
    LP=$(pgrep -P "$SRV" -f karidns-dbloader | head -1); [ -n "$LP" ] || LP=$(pgrep -f "$T/karidns-dbloader" | head -1)
    kill -STOP "$LP"; sq "DELETE FROM records WHERE domain_id IN (SELECT id FROM domains WHERE name = 'xbad.alone'); DELETE FROM domains WHERE name = 'xbad.alone'"; kill -KILL "$LP"
    served "R: ... which is deleted while the loader is away" www.xbad.alone REFUSED
    served "R: ... and the others are refused still" www.dbad.test SERVFAIL
    sq "$(zone xbad.alone); $(bad xbad.alone)"

    if [ "$3" = ext ]; then E=$(($(date +%s) + 8)); sq "$(ending cnu.test "$E")"; kari_wait_log "$LOG" "cnu.test.*CNAME and other data" 15 || fail "cnu.test is not refused"; fi
    stop; [ "$3" = ext ] && while [ "$(date +%s)" -le "$E" ]; do sleep 0.5; done
    start; loaded
    if [ "$3" = ext ]; then
        i=0; while [ $i -lt 150 ] && ! $KCTL dbstatus cnu.test 2>&1 | grep -q "status applied"; do sleep 0.1; i=$((i + 1)); done
        is "A: a restart after the end, the first question" "$(ask w.cnu.test A 5)" "NOERROR A 192.0.2.2"
    fi
    served "B: after a restart" www.dbad.test SERVFAIL
    if [ "$1" = sqlite3 ]; then
        stop; mv "$DB" "$DB.away"; start; sleep 2
        if [ "$2" = on ]; then is "B: with the database away" "$(ask www.dbad.test A 2)" SERVFAIL
        else is "B: with the database away" "$(ask www.xbad.alone A 2)" ""; fi
        stop; mv "$DB.away" "$DB"; start; loaded
        served "B: ... and back" www.dbad.test SERVFAIL
    fi
    if [ "$2" = none ]; then
        stop; DBX="memory-limit 64m;"; conf 20; start; loaded
        wait_ask www.dbad.test A SERVFAIL && pass "M: a zone that came without its data" || fail "M: a zone that came without its data"
        is "M: ... from then on at once" "$(ask good.dbad.test A 1)" SERVFAIL
        $KCTL dbstatus dbad.test > "$T/dbst" 2>&1; grep -q "status rejected.*CNAME and other data" "$T/dbst" && pass "M: dbstatus has the reason" || { fail "M: dbstatus dbad.test"; sed 's/^/         /' "$T/dbst" | cut -c1-250; }
        DBX=""
        sq "UPDATE domains SET type = 'SLAVE' WHERE name = 'dbad.test'"; [ "$3" = ext ] || $KCTL reload dbad.test > /dev/null 2>&1      # (without a change log only a serial says that a zone has changed)
        served "S: a refused zone that becomes a secondary without a master is none" www.dbad.test NXDOMAIN
        sq "UPDATE domains SET type = 'NATIVE' WHERE name = 'dbad.test'"; [ "$3" = ext ] || $KCTL reload dbad.test > /dev/null 2>&1
        served "S: ... and back" www.dbad.test SERVFAIL
    fi
    stop; conf 100; start; loaded
    served "L: with a higher limit after a start" www.dbig.test "NOERROR A 192.0.2.80"
    sq "DELETE FROM records WHERE name = 'w.dbad.test' AND type = 'CNAME'; $(serial dbad.test 6)"
    served "R: repaired after a restart" w.dbad.test "NOERROR A 192.0.2.2"
    stop
}
if "$LOADER" --drivers | grep -qx sqlite3 && command -v sqlite3 > /dev/null 2>&1; then part sqlite3 none ext; part sqlite3 on ext; part sqlite3 none pdns; part sqlite3 on pdns; else echo "SKIP: no SQLite3 driver or command (the SQLite3 part)"; fi
if "$LOADER" --drivers | grep -qx postgresql; then
    . "$ROOT/tests/db/pg_lib.sh"
    if pg_setup refused; then PGON=1; [ -n "$PG_AS" ] && { part postgresql none ext; part postgresql on ext; } || echo "SKIP: no unprivileged PostgreSQL user"; fi
else echo "SKIP: $LOADER has no PostgreSQL driver"; fi
[ $FAILS -eq 0 ] && echo "=== run_db_refused_zone_test: all $PASS checks passed ===" || echo "=== run_db_refused_zone_test: $FAILS check(s) FAILED ($PASS passed) ==="
[ $FAILS -eq 0 ]

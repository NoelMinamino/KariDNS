#!/bin/sh
# run_dag_system_resolver_test.sh - the names that dag looks up at the resolver of the system are asked in plain DNS, whatever +tls, +tls-ca or +https the command line has: as dig 9.20
#
# dag +trace at an @server without recursion finds the addresses of the name servers by itself.  It sent these queries with the options of the command line: with +tls the resolver of
# /etc/resolv.conf had to speak TLS on port 53, and the trace ended when it did not.  dig asks getaddrinfo().
#   1. the name server is "localhost" (/etc/hosts): the trace over TLS and over HTTPS goes on
#   2. (root on FreeBSD; SKIP otherwise) in a chroot with an /etc/resolv.conf of its own, a resolver on 127.0.0.53 port 53 that knows UDP and TCP only and says what it is asked:
#      +trace, +nssearch, a name after @, DoH to a name, --replay to a name; and dig 9.20 for the same, when it is there
# Bounded waits only.
#
# Usage: sh tests/run_dag_system_resolver_test.sh      (DAG=./dag-asan, DNS_TLS_MOCK=..., DIG=... for other programs)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"; MOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"; DIG="${DIG:-$(command -v dig 2>/dev/null)}"
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
[ -x "$MOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1 || { echo "FAIL: no $MOCK"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_sysres.XXXXXX") || exit 1
W=$(cd "$W" && pwd)
RES=127.0.0.53
XPIDS=""; ALIAS=""; MPID=""; HPID=""; RPID=""
cleanup() {
    set +e
    for p in $MPID $HPID $RPID; do kill -9 "$p" 2>/dev/null; done
    [ -z "$XPIDS" ] || kari_kill_tree $XPIDS
    [ -z "$ALIAS" ] || ifconfig lo0 inet "$ALIAS" -alias 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=$((FAILED + 1)); }
"$MOCK" --certs "$W" || { echo "FAIL: the certificates"; exit 1; }
PT=$(kari_port_outside 0); PD=$(kari_port_outside 1)   # (dig is a client of them)
# servers NAME: DNS over TLS on port $P, HTTPS on port $PH: without recursion, NAME is the name server of everything
servers() {
    for p in $MPID $HPID; do kill "$p"; wait "$p" 2>/dev/null; done
    rm -f "$W/tls.log" "$W/doh.log"
    "$MOCK" --serve "$W" --port "$PT" --trace "$1" > "$W/tls.log" 2>&1 & MPID=$!
    "$MOCK" --serve "$W" --port "$PD" --trace "$1" --doh > "$W/doh.log" 2>&1 & HPID=$!
    kari_wait_log "$W/tls.log" '^port ' 10 && kari_wait_log "$W/doh.log" '^port ' 10 || { echo "FAIL: dns_tls_mock did not start"; cat "$W/tls.log" "$W/doh.log"; exit 1; }
    P=$(sed -n 's/^port //p' "$W/tls.log"); PH=$(sed -n 's/^port //p' "$W/doh.log")
}
V="+tls-ca=$W/ca.pem +tls-hostname=dns.example.test"
O="+tries=1 +time=10 +nohexdump"

# ---------------------------------------------------------------- 1. /etc/hosts
servers localhost
# answered WHAT: the name server was asked, and answered
answered() { grep -q '^www\.example\.test\..*192\.0\.2\.10' "$W/out" && grep -q "Received .* from [0-9a-f.:]*#[0-9]*(localhost)" "$W/out" || fail "$1: $(tail -5 "$W/out")"; }
for o in "-p $P +tls" "-p $P $V" "-p $PH +https" "-p $PH +https $V"; do
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 $o +trace -4 $O www.example.test A > "$W/out" 2>&1; answered "+trace $o"
done
[ "$FAILED" -eq 0 ] && echo "ok: +trace over TLS and HTTPS finds the name server that the system knows"
# a name after @ that has no address (this one is no name: nothing is asked for it): status 1, and nothing is sent, also not to the server that is there
B=$FAILED
for o in "@a..b example.test A" "@a..b -x 192.0.2.1" "@a..b +trace example.test" "@127.0.0.1 @a..b example.test" "@a..b,a..b:53 example.test" "@127.0.0.1 example.test A @a..b www.example.test A"; do
    # shellcheck disable=SC2086
    "$DAG" -r -p "$P" +tls $O $o > "$W/out" 2> "$W/err"; rc=$?
    [ "$rc" -eq 1 ] && [ ! -s "$W/out" ] && grep -q "^dag: couldn't get address for 'a\.\.b': " "$W/err" || fail "$o: status $rc: $(tail -3 "$W/out" "$W/err")"
done
# a batch file: that line is passed over, the others are asked
printf 'www.example.test A\nwww.example.test A @a..b\nwww.example.test A\n' > "$W/batch"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 -p "$P" +tls $O +trace -4 -f "$W/batch" > "$W/out" 2> "$W/err"; rc=$?
[ "$rc" -eq 1 ] && [ "$(grep -c '192\.0\.2\.10' "$W/out")" -eq 2 ] && grep -q "^couldn't get address for 'a\.\.b': .*: skipping lookup" "$W/err" || fail "-f: status $rc: $(tail -3 "$W/out" "$W/err")"
# a list of servers (dag's own): the name without an address is a server that cannot be reached, the others are asked
# list WHAT PATTERN COUNT ARGS: status 0, the reason on stderr, COUNT lines with PATTERN on stdout
list() {
    what=$1; pat=$2; cnt=$3; shift 3
    "$DAG" "$@" -p "$P" +tls $O > "$W/out" 2> "$W/err"; rc=$?
    [ "$rc" -eq 0 ] && [ "$(grep -c "$pat" "$W/out")" -eq "$cnt" ] && [ "$(grep -c "Cannot resolve server 'a\.\.b'" "$W/err")" -eq 1 ] || fail "a list, $what: status $rc: $(cat "$W/out" "$W/err")"
}
L=@127.0.0.1,a..b:53,127.0.0.1
list "the answers" '^www.*192\.0\.2\.10' 2 -r $L www.example.test A
list "the rows" '^\(127\.0\.0\.1\|a\.\.b\)[#0-9]* *|' 3 -r $L www.example.test A
list "the name first" '^www.*192\.0\.2\.10' 1 -r @a..b,127.0.0.1 www.example.test A
list +nofail '^www.*192\.0\.2\.10' 1 -r @a..b,127.0.0.1 www.example.test A +nofail
list +short '^192\.0\.2\.10$' 2 -r $L www.example.test A +short
list +yaml '^- type: MESSAGE$' 2 -r $L www.example.test A +yaml
echo "www.example.test A $L" > "$W/batch"
list -f '^www.*192\.0\.2\.10' 2 -r -f "$W/batch"
mkdir -p "$W/home"; echo "$L" > "$W/home/.digrc"; H=${HOME:-/}; HOME=$W/home; export HOME
list .digrc '^www.*192\.0\.2\.10' 2 www.example.test A
HOME=$H
[ "$FAILED" -eq "$B" ] && echo "ok: @name without an address: status 1, and nothing is sent; in a list the other servers are asked"

# ---------------------------------------------------------------- 2. a resolver without TLS
why=""
[ "$(uname -s)" = FreeBSD ] || why="not FreeBSD"
[ -n "$why" ] || [ "$(id -u)" = 0 ] || why="not root"
[ -n "$why" ] || command -v perl >/dev/null 2>&1 || why="no perl"
[ -n "$why" ] || ! ifconfig lo0 | grep -q "inet $RES " || why="$RES is in use"
if [ -n "$why" ]; then
    echo "SKIP: the resolver in a chroot: $why"
else
    B=$FAILED
    ifconfig lo0 inet "$RES/32" alias || { echo "FAIL: the address $RES"; exit 1; }
    ALIAS=$RES
    cat > "$W/res.pl" <<'EOP'
use strict; use warnings; use IO::Socket::INET; use IO::Select;
$| = 1;
my ($a) = @ARGV;
my $u = IO::Socket::INET->new(LocalAddr => $a, LocalPort => 53, Proto => 'udp') or die "udp: $!";
my $t = IO::Socket::INET->new(LocalAddr => $a, LocalPort => 53, Proto => 'tcp', Listen => 16, ReuseAddr => 1) or die "tcp: $!";
print "ready\n";
my $s = IO::Select->new($u, $t);
while (1) {
    for my $f ($s->can_read) {
        if ($f == $t) {   # (a TLS handshake begins with 22)
            my $c = $t->accept or next;
            my $b = '';
            sysread($c, $b, 4096) if IO::Select->new($c)->can_read(2);
            print length $b && ord($b) == 22 ? "TLS\n" : "TCP\n";
            close $c;
            next;
        }
        my $from = $u->recv(my $q, 4096) or next;
        my ($p, @l) = (12);
        while (my $n = ord substr $q, $p, 1) { push @l, substr $q, $p + 1, $n; $p += 1 + $n; }
        my ($type) = unpack 'n', substr $q, $p + 1, 2;
        my $name = lc join '.', @l;
        my $edns = unpack('n', substr $q, 10, 2) ? ' EDNS' : '';
        print "UDP $name $type$edns\n";
        my $known = $name eq 'ns.example.net';
        my $an = $known && $type == 1 ? "\xC0\x0C" . pack('nnNnC4', 1, 1, 60, 4, 127, 0, 0, 1) : '';
        $u->send(substr($q, 0, 2) . pack('nnnnn', $known ? 0x8180 : 0x8183, 1, $an ? 1 : 0, 0, 0) . substr($q, 12, $p + 5 - 12) . $an, 0, $from);
    }
}
EOP
    perl "$W/res.pl" "$RES" > "$W/res.log" 2>&1 & RPID=$!
    kari_wait_log "$W/res.log" '^ready' 10 || { echo "FAIL: the resolver: $(cat "$W/res.log")"; exit 1; }
    R="$W/root"; mkdir -p "$R/etc" "$R/libexec" "$R/lib" "$R/w" "$R/tmp" "$R/dev"
    : > "$R/dev/null"      # (dig opens it; a plain file does)
    cp /libexec/ld-elf.so.1 "$R/libexec/"; cp "$W"/*.pem "$R/w/"
    echo "nameserver $RES" > "$R/etc/resolv.conf"; echo "hosts: files dns" > "$R/etc/nsswitch.conf"; printf '127.0.0.1 localhost\n127.0.0.1 two.test\n%s two.test\n' "$RES" > "$R/etc/hosts"
    echo "www.example.test A" > "$R/w/one"
    # into PROGRAM NAME: the program and its libraries (all in /lib)
    into() { cp "$1" "$R/$2"; ldd -f '%p\n' "$1" | sort -u | while read -r l; do [ -f "$l" ] && cp "$l" "$R/lib/"; done; }
    into "$DAG" dag
    PROGS=dag
    if [ -n "$DIG" ] && "$DIG" -v 2>&1 | grep -q 'DiG 9\.20\.'; then into "$DIG" dig; PROGS="dag dig"; else echo "SKIP: no dig 9.20: not compared"; fi
    servers ns.example.net
    V="+tls-ca=/w/ca.pem +tls-hostname=dns.example.test"
    # in PROGRAM ARGS: runs it in the chroot; $W/out, and $W/asked: what the resolver was asked meanwhile
    in_root() {
        n0=$(wc -l < "$W/res.log"); prog=$1; shift
        x="+tries=1 +time=10"; [ "$prog" = dag ] && x="$O"
        case "$1" in --replay) x="" ;; *) x="-r $x" ;; esac
        # shellcheck disable=SC2086
        for try in 1 2 3; do   # (dig can meet its own connection in TIME_WAIT: ask_dig() of run_dag_axfr_cut_test.sh)
            env LD_LIBRARY_PATH=/lib chroot "$R" "/$prog" $x "$@" > "$W/out" 2>&1 < /dev/null; rc=$?
            [ "$prog" = dig ] && grep -q '^;; Connection to .* failed: address in use\.$' "$W/out" || break
            n0=$(wc -l < "$W/res.log")
        done
        tail -n +$((n0 + 1)) "$W/res.log" | sort -u > "$W/asked"
        return $rc
    }
    # plain WHAT PATTERN: the answer is there, and the resolver was asked for the address of the name in plain DNS over UDP, and nothing else
    plain() {
        grep -q "$2" "$W/out" || fail "$1: no answer: $(tail -5 "$W/out")"
        grep -q '^UDP ns\.example\.net 1$' "$W/asked" && ! grep -v -q '^UDP ns\.example\.net \(1\|28\)$' "$W/asked" || fail "$1: the resolver was asked: $(tr '\n' ';' < "$W/asked")"
    }
    # the same record types as dig: AI_ADDRCONFIG (a host without an IPv6 address asks for no AAAA)
    if [ "$PROGS" = "dag dig" ]; then
        for o in +trace "+trace -4" +nssearch "+nssearch -4"; do
            # shellcheck disable=SC2086
            { in_root dig @127.0.0.1 -p "$P" +tls $o example.test; mv "$W/asked" "$W/asked.dig"; in_root dag @127.0.0.1 -p "$P" +tls $o example.test; }
            [ -s "$W/asked" ] && cmp -s "$W/asked" "$W/asked.dig" || fail "$o: dag asked the resolver $(tr '\n' ';' < "$W/asked") dig $(tr '\n' ';' < "$W/asked.dig")"
        done
    fi
    # a name after @: one look-up, with the hints of dig, whatever the query needs (the banner, every attempt); 60 s instead of 15 at a resolver that is silent before
    if [ "$PROGS" = "dag dig" ]; then
        for o in +tls "+tls -4" "+tls y.example.test A"; do
            # shellcheck disable=SC2086
            {
            in_root dig @ns.example.net -p "$P" www.example.test A $o; q1=$(tail -n +$((n0 + 1)) "$W/res.log")
            in_root dag @ns.example.net -p "$P" www.example.test A $o; q2=$(tail -n +$((n0 + 1)) "$W/res.log")
            }
            [ -n "$q2" ] && [ "$q1" = "$q2" ] || fail "@name $o: dag asked the resolver $(echo "$q2" | tr '\n' ';') dig $(echo "$q1" | tr '\n' ';')"
        done
    fi
    # a name with two addresses: the second one is asked when the first is not there, is silent or ends the connection
    if [ "$PROGS" = "dag dig" ]; then
        PX=$(kari_port_outside 2)
        MOCK_XFR_OK=1 perl tests/mock_xfr_cut.pl "$RES:$PX" > "$W/x2.log" 2>&1 & XPIDS=$!
        kari_wait_log "$W/x2.log" '^port ' 10 || { cat "$W/x2.log"; echo "FAIL: mock_xfr_cut.pl did not start"; exit 1; }
        # two WHAT ARGS: the same status and the same records
        two() {
            what=$1; shift
            in_root dig -p "$PX" @two.test "$@"; r1=$?; grep '^[a-z0-9.]*zone\.test\.' "$W/out" | tr -s '\t ' ' ' > "$W/out.dig"; e1=$(grep -c 'communications error\|Connection to' "$W/out")
            in_root dag -p "$PX" @two.test "$@"; r2=$?; grep '^[a-z0-9.]*zone\.test\.' "$W/out" | tr -s '\t ' ' ' > "$W/out.dag"; e2=$(grep -c 'communications error\|connect to .* failed' "$W/out")
            [ "$r1" -eq 0 ] && [ "$r2" -eq 0 ] && [ -s "$W/out.dig" ] && cmp -s "$W/out.dig" "$W/out.dag" && [ "$e1" -eq "$e2" ] || fail "two addresses, $what $*: dig status $r1, $e1 errors, dag $r2, $e2: $(cat "$W/out")"
        }
        two "the first is not there" ok.zone.test A +tcp; two "the first is not there" ok.zone.test AXFR; two "the first is not there" ok.zone.test AXFR +tries=2
        perl tests/mock_xfr_cut.pl "$PX" > "$W/x1.log" 2>&1 & XPIDS="$XPIDS $!"
        kari_wait_log "$W/x1.log" '^port ' 10 || { cat "$W/x1.log"; echo "FAIL: mock_xfr_cut.pl did not start"; exit 1; }
        for z in eof0 rst0 stall0; do
            t=+time=10; [ "$z" != stall0 ] || t=+time=1   # (short only where the server is silent)
            two "$z" "$z.zone.test" A +tcp $t; two "$z" "$z.zone.test" AXFR $t; two "$z" "$z.zone.test" AXFR $t +tries=2
        done
        # +nofail: SERVFAIL is no answer while there is another address
        for o in "A +tcp" "A +tcp +nofail" "A +tcp +nofail +tries=2" "AXFR" "AXFR +nofail" "AXFR +nofail +comments" "A +tcp +nofail +short" "A +tcp +nofail +noall +answer"; do
            for prog in dig dag; do
                # shellcheck disable=SC2086
                in_root $prog -p "$PX" +nocookie @two.test sf0.zone.test $o; echo "status $?" >> "$W/out"
                sed -e 's/, id: .*//' -e '/^$/d' -e '/<<>>/d' -e '/global options/d' -e '/^;; Query time/d' -e '/^;; WHEN/d' -e '/=== MULTI/d' -e '/^SERVER  /d' -e '/^---/d' -e '/^127.*|/d' "$W/out" > "$W/out.$prog"
            done
            cmp -s "$W/out.dig" "$W/out.dag" || fail "two addresses, SERVFAIL, $o: $(diff "$W/out.dig" "$W/out.dag")"
        done
        # cut after the first message: not from the second address, or the output is a mix of two zones (dig 9.20.31 asks it, and then does not end)
        # cut SOAS STATUS WORDS ARGS
        cut() {
            soas=$1; want=$2; words=$3; shift 3
            in_root dag "$@"; rc=$?
            [ "$rc" -eq "$want" ] && [ "$(grep -c 'zone\.test\. h\.' "$W/out")" -eq "$soas" ] && grep -q "$words" "$W/out" || fail "two addresses, $*: status $rc: $(cat "$W/out")"
        }
        echo "eof1.zone.test AXFR" > "$R/w/cut"
        E='no servers could be reached'
        cut 1 9 "$E" -p "$PX" @two.test eof1.zone.test AXFR
        cut 1 9 "$E" -p "$PX" @two.test rst1.zone.test AXFR
        cut 1 9 "$E" -p "$PX" @two.test half1.zone.test AXFR +short
        cut 1 9 'type: DIG_ERROR' -p "$PX" @two.test eof1.zone.test AXFR +yaml
        cut 1 9 "$E" -p "$PX" @two.test -f /w/cut
        cut 1 9 "$E" -p "$PX" @two.test eof1.zone.test IXFR=1
        cut 2 9 "$E" -p "$PX" @two.test eof1.zone.test AXFR +tries=2
        cut 1 0 'Got bad packet' -p "$PX" @two.test junk1.zone.test AXFR
        cut 2 0 'Some TSIG could not be validated' -p "$PX" @two.test badsig1.zone.test AXFR -y hmac-sha256:k.test:c2VjcmV0c2VjcmV0c2VjcmV0
        PH2=$(kari_port_outside 3); PS2=$(kari_port_outside 4)
        perl tests/mock_xfr_cut.pl "$PH2" http > "$W/x3.log" 2>&1 & XPIDS="$XPIDS $!"
        MOCK_XFR_OK=1 perl tests/mock_xfr_cut.pl "$RES:$PH2" http > "$W/x4.log" 2>&1 & XPIDS="$XPIDS $!"
        kari_wait_log "$W/x3.log" '^port ' 10 && kari_wait_log "$W/x4.log" '^port ' 10 || fail "mock_xfr_cut.pl http did not start"
        cut 1 9 "$E" -p "$PH2" @two.test +http-plain eof1.zone.test AXFR
        if perl -MIO::Socket::SSL -e 1 2>/dev/null; then
            perl tests/mock_xfr_cut.pl "$PS2" "$W/server.pem" "$W/server.key" > "$W/x5.log" 2>&1 & XPIDS="$XPIDS $!"
            MOCK_XFR_OK=1 perl tests/mock_xfr_cut.pl "$RES:$PS2" "$W/server.pem" "$W/server.key" > "$W/x6.log" 2>&1 & XPIDS="$XPIDS $!"
            kari_wait_log "$W/x5.log" '^port ' 10 && kari_wait_log "$W/x6.log" '^port ' 10 || fail "mock_xfr_cut.pl with TLS did not start"
            cut 1 9 "$E" -p "$PS2" @two.test +tls eof1.zone.test AXFR
            cut 2 0 SOA -p "$PS2" @two.test +tls eof0.zone.test AXFR
        fi
        # neither answers: the first address has all of +tries, the second one has one
        kari_kill_tree "${XPIDS%% *}"
        in_root dig -p "$PX" @two.test eof0.zone.test A +tcp +tries=3; r1=$?; e1=$(grep -c 'communications error\|Connection to' "$W/out")
        in_root dag -p "$PX" @two.test eof0.zone.test A +tcp +tries=3; r2=$?; e2=$(grep -c 'communications error\|connect to .* failed' "$W/out")
        [ "$r1" -eq 9 ] && [ "$r2" -eq 9 ] && [ "$e1" -eq 4 ] && [ "$e2" -eq 4 ] || fail "two addresses, neither answers: dig status $r1, $e1 errors, dag $r2, $e2: $(cat "$W/out")"
    fi
    # a name without an address: the same words and status, and the same questions
    if [ "$PROGS" = "dag dig" ]; then
        printf 'nosuch.example.net A @nosuch.example.net\n' > "$R/w/bad"
        for o in "@nosuch.example.net www.example.test" "@nosuch.example.net -x 192.0.2.1" "@nosuch.example.net +trace www.example.test" "@nosuch.example.net +nssearch example.test" "-6 @ns.example.net www.example.test" \
            "@nosuch.example.net @127.0.0.1 www.example.test" "@127.0.0.1 www.example.test A @nosuch.example.net x.test A" "@nosuch.example.net -f /w/one" "@127.0.0.1 -f /w/bad"; do
            # shellcheck disable=SC2086
            {
            in_root dig -p "$P" $o; r1=$?; q1=$(cat "$W/asked"); sed 's/^[^ ]*dig: //' "$W/out" > "$W/out.dig"
            in_root dag -p "$P" $o; r2=$?; q2=$(cat "$W/asked"); sed 's/^[^ ]*dag: //' "$W/out" > "$W/out.dag"
            }
            case "$o" in *bad) r1=$((r1 + 1)) ;; esac   # (dig ends with 0 after a line that it passed over)
            grep -q "^couldn't get address" "$W/out.dag" && cmp -s "$W/out.dag" "$W/out.dig" && [ "$r1" -eq "$r2" ] && [ "$q1" = "$q2" ] ||
                fail "$o: dag status $r2 $(cat "$W/out.dag") asked $q2; dig status $r1 $(cat "$W/out.dig") asked $q1"
        done
    fi
    for prog in $PROGS; do
        for o in "-p $P +tls" "-p $P $V" "-p $PH +https" "-p $PH +https $V"; do
            # (dig speaks HTTP/2, the server here does not)
            case "$prog:$o" in dig:*https*) continue ;; esac
            # shellcheck disable=SC2086
            {
            in_root "$prog" @127.0.0.1 $o +trace www.example.test A; plain "$prog +trace $o" '192\.0\.2\.10'
            # (dig 9.20.31 asks the name server for the SOA over TLS and then says "NS servers could not be reached", at a named as well: only its lookup is compared)
            in_root "$prog" @127.0.0.1 $o +nssearch example.test; plain "$prog +nssearch $o" "$([ "$prog" = dig ] && echo . || echo '^SOA ')"
            in_root "$prog" @ns.example.net $o www.example.test A; plain "$prog @name $o" '192\.0\.2\.10'
            }
        done
    done
    in_root dag --replay /w/one --server1 "ns.example.net:$P" --transport tls "+tls-ca=/w/ca.pem" "+tls-hostname=dns.example.test" --timeout-ms 10000; plain "dag --replay over TLS" 'Received: *1'
    in_root dag --replay /w/one --server1 "ns.example.net:$PH" --transport doh "+tls-ca=/w/ca.pem" "+tls-hostname=dns.example.test" --timeout-ms 10000; plain "dag --replay over HTTPS" 'Received: *1'
    [ "$FAILED" -eq "$B" ] && echo "ok: the resolver of the system is asked in plain DNS by $PROGS: +trace, +nssearch, @name, --replay"
fi
[ "$FAILED" -eq 0 ] || exit 1
echo "PASS: the names that dag looks up at the resolver of the system"

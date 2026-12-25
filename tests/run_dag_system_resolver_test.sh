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
ALIAS=""; MPID=""; HPID=""; RPID=""
cleanup() {
    set +e
    for p in $MPID $HPID $RPID; do kill -9 "$p" 2>/dev/null; done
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
    echo "nameserver $RES" > "$R/etc/resolv.conf"; echo "hosts: files dns" > "$R/etc/nsswitch.conf"; echo "127.0.0.1 localhost" > "$R/etc/hosts"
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
        env LD_LIBRARY_PATH=/lib chroot "$R" "/$prog" $x "$@" > "$W/out" 2>&1 < /dev/null
        tail -n +$((n0 + 1)) "$W/res.log" | sort -u > "$W/asked"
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

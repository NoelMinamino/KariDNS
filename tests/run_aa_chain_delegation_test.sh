#!/bin/sh
# run_aa_chain_delegation_test.sh - the AA bit of an answer whose CNAME / DNAME chain ends in a delegation (real karidns; compared with named 9.20 when it is installed).
#
# RFC 1035 4.1.1: with aliases the AA bit "corresponds to the name which matches the query name, or the first owner name in the answer section": the CNAME or DNAME is this server's own data, so
# AA=1 although the Authority section is a referral.  RFC 2181 6.1: the referral on its own has AA=0.
#   1  the bit for each kind of chain, asked three times (such an answer is never taken from the response cache), in the zone, with several links, and into another zone of this server that delegates
#   2  the same questions to named 9.20 with recursion no: the same RCODE, flags and RRs (RD, DO, unsigned and signed, a message that is cut)
# SKIP without karidns, dag or perl; part 2 without named 9.20 (KARIDNS_REQUIRE_BIND_ORACLE=1: FAIL).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
NAMED=""
for n in named /usr/local/sbin/named /usr/sbin/named; do
    if command -v "$n" > /dev/null 2>&1 && "$n" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then NAMED=$(command -v "$n"); break; fi
done
if [ "${KARIDNS_REQUIRE_BIND_ORACLE:-0}" = 1 ] && [ -z "$NAMED" ]; then echo "FAIL: KARIDNS_REQUIRE_BIND_ORACLE=1 and named 9.20 is not installed"; exit 1; fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_aa.XXXXXX") || exit 1
chmod 755 "$T"
PIDS=""
stop_all() { for p in $PIDS; do kari_kill_tree "$p"; done; PIDS=""; }
cleanup() { stop_all; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
BPORT=$(kari_port 1 $((PORT + 1)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T/ctl.sock" "$SECRET" > "$T/karictl.conf"
chmod 600 "$T/karictl.conf"
CTL="control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

soa='$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 60
@ IN NS ns1
ns1 IN A 192.0.2.1'
{ echo "$soa"; echo 'www A 192.0.2.20
del NS ns.del
ns.del A 192.0.2.24
on CNAME x.del'; } > "$T/b.zone"
{ echo "$soa"; echo 'host A 192.0.2.3
del NS ns.del
ns.del A 192.0.2.4
sdel NS ns.sdel
ns.sdel A 192.0.2.5
odel NS ns.absent.example.
x.del NS ns.x.del
ns.x.del A 192.0.2.6
y.x.del TXT "below two cuts"
todel CNAME x.del
todelapex CNAME del
tosdel CNAME x.sdel
toodel CNAME x.odel
twodel CNAME todel
threedel CNAME twodel
tobig CNAME x.big
out CNAME x.del.b.test.
outon CNAME on.b.test.
*.w CNAME x.del
*.ws CNAME x.sdel
*.ww CNAME y.w
dndel DNAME del
dnsdel DNAME sdel
dnin DNAME sub
c.sub CNAME x.del
dnout DNAME del.b.test.'
  j=10; while [ $j -lt 40 ]; do echo "big NS a-name-server-with-a-long-name-$j.big"; echo "a-name-server-with-a-long-name-$j.big A 192.0.2.$j"; j=$((j + 1)); done; } > "$T/a.zone"
chmod 644 "$T"/*.zone
start_srv() {     # start_srv VALUE
    cat > "$T/k.conf" <<EOF
options { pid-file "none"; $USER_OPT listen-on { 127.0.0.1; }; port $PORT; rfc10029-mqtype yes; minimal-any no; additional-from-auth $1; };
$CTL
zone "a.test" { type master; file "$T/a.zone"; };
zone "b.test" { type master; file "$T/b.zone"; };
EOF
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; while kari_poll i 100 && ! ./dag @127.0.0.1 -p "$PORT" +norec +short +time=1 +tries=1 host.a.test A 2>/dev/null | grep -q '^[0-9]'; do sleep 0.1; i=$((i + 1)); done
    ./dag @127.0.0.1 -p "$PORT" +norec +short +time=2 host.a.test A 2>/dev/null | grep -q '^[0-9]' || { fail "the server does not answer"; tail -20 "$T/srv.log"; }
}
# aa LABEL WANT NAME [DAG-ARGS]: WANT = "AA answers owner-of-the-NS", "1 1 del.a.test." for one CNAME and the referral to del.a.test; three times
aa() {
    _l=$1; _w=$2; shift 2
    for _r in 1 2 3; do
        _g=$(./dag @127.0.0.1 -p "$PORT" +norec +nohexdump +time=5 +tries=2 "$@" 2>/dev/null | awk '/^;; flags:/ { aa = / aa[ ;]/ ? 1 : 0 } /^;; [A-Z]+ SECTION/ { s = $2 } /^;;.*status:/ { ok = /NOERROR/ } !/^;/ && NF >= 5 { if (s == "ANSWER") an++; if (s == "AUTHORITY" && $4 == "NS") ns = $1 } END { print (ok ? "" : "not NOERROR ") aa, an + 0, ns }')
        [ "$_g" = "$_w" ] || { fail "$_l: $1: '$_g', not '$_w' (question $_r)"; return; }
    done
    pass "$_l"
}
hits() { ./karictl -c "$T/karictl.conf" observatory a.test 2>/dev/null | grep -i hits | grep -o '[0-9][0-9]*' | head -1; }

for v in yes in-domain no; do
    echo "== 1: additional-from-auth $v"
    start_srv $v
    h0=$(hits)
    aa "$v: the referral itself" "0 0 del.a.test." x.del.a.test A
    aa "$v: ... at the cut" "0 0 del.a.test." del.a.test A
    aa "$v: CNAME" "1 1 del.a.test." todel.a.test A
    aa "$v: CNAME to the cut" "1 1 del.a.test." todelapex.a.test A
    aa "$v: three links" "1 3 del.a.test." threedel.a.test A
    aa "$v: DNAME" "1 2 del.a.test." x.dndel.a.test A
    aa "$v: DNAME, then CNAME" "1 3 del.a.test." c.dnin.a.test A
    aa "$v: wildcard CNAME" "1 1 del.a.test." x.w.a.test A
    aa "$v: a name server outside" "1 1 odel.a.test." toodel.a.test A
    aa "$v: DO" "1 1 sdel.a.test." tosdel.a.test A +dnssec
    aa "$v: several types in one question (RFC 10029)" "1 1 del.a.test." todel.a.test A +mqtype=AAAA
    aa "$v: ANY" "0 0 del.a.test." x.del.a.test ANY +tcp
    aa "$v: ANY through a DNAME" "1 2 del.a.test." x.dndel.a.test ANY +tcp
    if [ $v = yes ]; then
        aa "yes: the delegation of another zone" "1 1 del.b.test." out.a.test A
        aa "yes: ... after a CNAME there" "1 2 del.b.test." outon.a.test A
        aa "yes: ... through a DNAME" "1 2 del.b.test." x.dnout.a.test A
    else
        aa "$v: the chain ends in front of another zone" "1 1 " out.a.test A
        h0=$((${h0:-0} + 2))                    # (that one is cached)
    fi
    h1=$(hits)
    [ -n "$h1" ] && [ "$h1" = "${h0:-0}" ] && pass "$v: no answer with a referral came from the response cache" || fail "$v: hits ${h0:-?} -> ${h1:-?}"
    stop_all
done

echo "== 2: named 9.20, recursion no"
if [ -z "$NAMED" ]; then
    echo "  (named 9.20 is not installed: not compared)"
else
    : > "$T/questions"
    # (not asked: CNAME of a name below a DNAME, and DS at a cut: see run_additional_auth_chain_test.sh for the first; for the second the two differ in the NS RRs of the Authority section)
    for n in y.x.del z.x.del ns.x.del todel todelapex tosdel toodel twodel threedel out outon x.w x.ws x.ww x.dndel ns.dndel x.dnsdel c.dnin x.dnout x.del del x.sdel sdel x.odel host; do
        for t in A AAAA MX NS TXT SOA DS CNAME ANY; do
            case $t:$n in CNAME:*.dn*|ANY:*.dn*|DS:del|DS:sdel|DS:todelapex) continue ;; esac
            echo "$n.a.test $t" >> "$T/questions"
        done
    done
    printf 'tobig.a.test A\nx.big.a.test A\nx.w.a.test A\n' > "$T/cut"
    compare() {         # compare LABEL
        { echo "options { directory \"$T\"; listen-on port $BPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; notify no; dnssec-validation no; minimal-responses no; };"
          echo "controls { };"; for z in a b; do echo "zone \"$z.test\" { type primary; file \"$T/$z.zone\"; };"; done; } > "$T/named.conf"
        : > "$T/named.log"
        "$NAMED" -g -n 1 -c "$T/named.conf" > "$T/named.log" 2>&1 &
        PIDS="$PIDS $!"
        kari_wait_log "$T/named.log" "all zones loaded" 15 || { fail "named did not start"; tail -5 "$T/named.log"; }
        start_srv in-domain
        rm -f "$T"/o.*
        for rd in 0 1; do for do in 0 1; do
            for s in "$BPORT named" "$PORT kari"; do
                perl tests/chain_probe.pl "${s% *}" "$T/questions" $rd $do >> "$T/o.${s#* }"
                perl tests/chain_probe.pl "${s% *}" "$T/cut" $rd $do 512 | sed 's/^== /== 512: /' >> "$T/o.${s#* }"
            done
        done; done
        # of an ANY answer and of a cut one only the RCODE and the flags: what else is in them is not the subject (the order and the choice of the RRs)
        perl -e 'use strict; my @h; for my $f (@ARGV) { my (%x, $k); open my $i, "<", $f or die; while (<$i>) { if (/^== (.*)/) { $k = $1; $x{$k} = ""; next } $x{$k} .= $_ unless $k =~ / ANY |^512: / && !/ rcode /; } push @h, \%x }
            my ($n, $c, $d) = (0, 0, 0);
            for my $k (sort keys %{$h[0]}) { $n++; $c++ if $h[0]{$k} =~ / aa 1 .*^  0 .*^  1 \S*del\.\S+ \d+ NS /ms; next if $h[0]{$k} eq $h[1]{$k}; print "$k\n named:\n$h[0]{$k} karidns:\n$h[1]{$k}" if ++$d <= 4 }
            print "$n questions, $c chains that end in a referral, $d not as named\n"; exit($c < 100 || $d ? 1 : 0)' "$T/o.named" "$T/o.kari" > "$T/cmp" 2>&1 &&
            pass "$1: $(tail -1 "$T/cmp")" || { fail "$1"; sed 's/^/    | /' "$T/cmp"; }
        grep -A1 '^== 512: tobig' "$T/o.named" | grep -q ' tc 1 ' || fail "$1: the answer of 512 octets is not cut"
        stop_all
    }
    compare unsigned
    echo 'sdel DS 1 13 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >> "$T/a.zone"
    if command -v dnssec-signzone > /dev/null 2>&1 && (cd "$T" && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK a.test > /dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 a.test > /dev/null 2>&1 &&
        cat Ka.test.*.key >> a.zone && dnssec-signzone -q -o a.test -f a.signed a.zone > sign.log 2>&1); then
        mv "$T/a.signed" "$T/a.zone"; chmod 644 "$T/a.zone"
        compare signed
    else echo "  (not compared signed: no dnssec-keygen / dnssec-signzone)"; fi
fi

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

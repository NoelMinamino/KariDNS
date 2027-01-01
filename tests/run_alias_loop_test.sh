#!/bin/sh
# run_alias_loop_test.sh - loops of CNAMEs and DNAMEs (real karidns; compared with named 9.20 when it is installed).
#
# RFC 1034 5.2.2: "Alias loops ... should be caught and an error condition passed back to the client": SERVFAIL with the RRs of the loop, each once (RFC 2181 5), as BIND 9.20.  A DNAME that is used
# several times in one answer is in it once, with its RRSIG, also where there is no loop.  "Multiple levels of aliases ... should not be signalled as an error": a chain that is only long is answered,
# and after 16 links ends with NOERROR, where BIND (max-query-restarts 11) answers SERVFAIL from 12 links on.  That difference is on purpose.
# SKIP without karidns, dag or perl; the comparison without named 9.20 (KARIDNS_REQUIRE_BIND_ORACLE=1: FAIL).
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
NAMED=""
for n in named /usr/local/sbin/named /usr/sbin/named; do
    if command -v "$n" > /dev/null 2>&1 && "$n" -v 2>/dev/null | grep -q '^BIND 9\.20\.'; then NAMED=$(command -v "$n"); break; fi
done
if [ "${KARIDNS_REQUIRE_BIND_ORACLE:-0}" = 1 ] && [ -z "$NAMED" ]; then echo "FAIL: KARIDNS_REQUIRE_BIND_ORACLE=1 and named 9.20 is not installed"; exit 1; fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_loop.XXXXXX") || exit 1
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
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

soa='$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 60
@ IN NS ns1
ns1 IN A 192.0.2.1'
long=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
{ echo "$soa"; echo "host A 192.0.2.3
self CNAME self
a CNAME b
b CNAME a
tail CNAME t2
t2 CNAME a
*.w CNAME y.w
*.wx CNAME x.wx
dself DNAME dself
dbelow DNAME sub.dbelow
tobelow CNAME x.dbelow
dlong DNAME $long.$long.dlong
d1 DNAME d2
d2 DNAME d1
e1 DNAME sub.e2
e2 DNAME sub.e1
m CNAME x.md
md DNAME mt
x.mt CNAME m
g DNAME f
x.f CNAME y.g
y.f A 192.0.2.4
z.f CNAME z2.g
z2.f CNAME z.g
other CNAME back.b.test.
h DNAME hw
*.hw CNAME s.h
s.hw CNAME q1
q9 CNAME y.g"
  i=1; while [ $i -lt 7 ]; do echo "v$i.f CNAME v$((i + 1)).g"; i=$((i + 1)); done; echo "v7.f A 192.0.2.7"
  i=1; while [ $i -lt 9 ]; do echo "q$i CNAME q$((i + 1))"; i=$((i + 1)); done
  for n in 3 10 12; do i=1; while [ $i -le $n ]; do j=$((i % n + 1)); echo "r$n-$i CNAME r$n-$j"; i=$((i + 1)); done; done            # loops of N names
  for n in 11 12 15 18; do i=1; while [ $i -lt $n ]; do echo "c$n-$i CNAME c$n-$((i + 1))"; i=$((i + 1)); done; echo "c$n-$n CNAME host"; done; } > "$T/a.zone"     # chains of N links, no loop
{ echo "$soa"; echo 'back CNAME other.a.test.'; } > "$T/b.zone"
chmod 644 "$T"/*.zone
start_srv() {
    cat > "$T/k.conf" <<EOF
options { pid-file "none"; $USER_OPT listen-on { 127.0.0.1; }; port $PORT; };
zone "a.test" { type master; file "$T/a.zone"; };
zone "b.test" { type master; file "$T/b.zone"; };
EOF
    "$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; while kari_poll i 100 && ! ./dag @127.0.0.1 -p "$PORT" +norec +short +time=1 +tries=1 host.a.test A 2>/dev/null | grep -q '^[0-9]'; do sleep 0.1; i=$((i + 1)); done
    ./dag @127.0.0.1 -p "$PORT" +norec +short +time=2 host.a.test A 2>/dev/null | grep -q '^[0-9]' || { fail "the server does not answer"; tail -20 "$T/srv.log"; }
}
# t LABEL WANT NAME: WANT = "status, CNAMEs, DNAMEs, A RRs of the Answer section"; three times (the later ones can come from the response cache); no RR may be there twice
t() {
    for _r in 1 2 3; do
        ./dag @127.0.0.1 -p "$PORT" +norec +nohexdump +tcp +time=5 "$3.a.test" A > "$T/ans" 2>/dev/null
        _g=$(awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 } /^;; [A-Z]+ SECTION/ { sec = $2 } !/^;/ && NF >= 5 && sec == "ANSWER" { n[$4]++ } END { print s, n["CNAME"] + 0, n["DNAME"] + 0, n["A"] + 0 }' "$T/ans")
        [ "$_g" = "$2" ] || { fail "$1: $3: '$_g', not '$2' (question $_r)"; return; }
        [ -z "$(grep -v '^;' "$T/ans" | grep . | sort | uniq -d)" ] || { fail "$1: an RR twice"; return; }
    done
    pass "$1"
}

echo "== 1: each kind of loop"
start_srv
t "a CNAME to itself" "SERVFAIL 1 0 0" self
t "two CNAMEs" "SERVFAIL 2 0 0" a
t "a chain into a loop" "SERVFAIL 4 0 0" tail
t "twelve CNAMEs" "SERVFAIL 12 0 0" r12-1
t "a wildcard CNAME to a name of its own" "SERVFAIL 2 0 0" x.w
t "a DNAME to itself" "SERVFAIL 1 1 0" x.dself
t "a DNAME below itself" "SERVFAIL 12 1 0" x.dbelow
t "a CNAME to a name under it" "SERVFAIL 12 1 0" tobelow
t "a DNAME below itself, until the name is too long" "YXDOMAIN 2 1 0" x.dlong
t "two DNAMEs" "SERVFAIL 2 2 0" x.d1
t "two DNAMEs, longer each time" "SERVFAIL 12 2 0" x.e1
t "a CNAME and a DNAME" "SERVFAIL 3 1 0" m
t "a DNAME used twice in a loop" "SERVFAIL 4 1 0" z.g
t "through another zone of this server" "SERVFAIL 2 0 0" other
echo "== 2: no loop"
t "a DNAME used twice" "NOERROR 3 1 1" x.g
t "a DNAME used seven times, with CNAMEs between" "NOERROR 13 1 1" v1.g
t "the same after a wildcard CNAME" "NOERROR 14 2 1" x.h
t "a chain of 11" "NOERROR 11 0 1" c11-1
t "a chain of 12" "NOERROR 12 0 1" c12-1
t "a chain of 15" "NOERROR 15 0 1" c15-1
t "a chain of 18 ends after 16" "NOERROR 16 0 0" c18-1
stop_all

echo "== 3: named 9.20, recursion no"
if [ -z "$NAMED" ]; then
    echo "  (named 9.20 is not installed: not compared)"
else
    : > "$T/questions"
    # (not asked: CNAME of a name below a DNAME, see run_additional_auth_chain_test.sh; `other`: named does not follow a CNAME into another zone)
    for n in self a tail x.w x.wx x.dself dself x.dbelow dbelow tobelow x.dlong x.d1 y.x.d2 x.e1 y.e2 m x.g z.g r3-1 r3-3 r10-1 r10-4 r12-1 c11-1; do
        for q in A AAAA MX TXT DS NS; do echo "$n.a.test $q" >> "$T/questions"; done
    done
    compare() {         # compare LABEL
        { echo "options { directory \"$T\"; listen-on port $BPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; notify no; dnssec-validation no; minimal-responses no; };"
          echo "controls { };"; echo "zone \"a.test\" { type primary; file \"$T/a.zone\"; };"; } > "$T/named.conf"
        : > "$T/named.log"
        "$NAMED" -g -n 1 -c "$T/named.conf" > "$T/named.log" 2>&1 &
        PIDS="$PIDS $!"
        kari_wait_log "$T/named.log" "all zones loaded" 15 || { fail "named did not start"; tail -5 "$T/named.log"; }
        start_srv
        rm -f "$T"/o.*
        for rd in 0 1; do for do in 0 1; do
            perl tests/chain_probe.pl "$BPORT" "$T/questions" $rd $do tcp >> "$T/o.named"; perl tests/chain_probe.pl "$PORT" "$T/questions" $rd $do tcp >> "$T/o.kari"
        done; done
        perl -e 'use strict; my @h; for my $f (@ARGV) { my (%x, $k); open my $i, "<", $f or die; while (<$i>) { if (/^== (.*)/) { $k = $1; $x{$k} = ""; next } $x{$k} .= $_; } push @h, \%x }
            my ($n, $c, $d) = (0, 0, 0);
            for my $k (sort keys %{$h[0]}) { $n++; $c++ if $h[0]{$k} =~ / rcode 2 .*^  0 /ms; next if $h[0]{$k} eq $h[1]{$k}; print "$k\n named:\n$h[0]{$k} karidns:\n$h[1]{$k}" if ++$d <= 3 }
            print "$n questions, $c loops, $d not as named\n"; exit($c < 300 || $d ? 1 : 0)' "$T/o.named" "$T/o.kari" > "$T/cmp" 2>&1 &&
            pass "$1: $(tail -1 "$T/cmp")" || { fail "$1"; sed 's/^/    | /' "$T/cmp"; }
        stop_all
    }
    compare unsigned
    if command -v dnssec-signzone > /dev/null 2>&1 && (cd "$T" && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK a.test > /dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 a.test > /dev/null 2>&1 &&
        cat Ka.test.*.key >> a.zone && dnssec-signzone -q -o a.test -f a.signed a.zone > sign.log 2>&1); then
        mv "$T/a.signed" "$T/a.zone"; chmod 644 "$T/a.zone"
        compare signed
    else echo "  (not compared signed: no dnssec-keygen / dnssec-signzone)"; fi
fi

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

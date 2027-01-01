#!/bin/sh
# run_additional_auth_chain_test.sh - additional-from-auth and the CNAME / DNAME chains (real karidns; compared with named 9.20 when it is installed).
#
# yes (the default): a chain goes on into every zone of this server.  no and in-domain: it ends where it leaves the zone of the question, as with BIND `recursion no;`, which looks only in the zone
# where the question was looked up (lib/ns/query.c, client->query.authdb): the CNAME, or the DNAME and the CNAME made from it, NOERROR, AA (RFC 1034 4.3.2 step 3a: the resolver goes on itself).
#   1  what each value answers, for a target in another zone, in a zone of its own below the apex, in the zone above, in a forward zone, in no zone; each question three times (the response cache)
#   2  the value of the zone of the QUESTION decides, not that of a zone on the way
#   3  the value changes with `karictl reconfig`
#   4  a secondary uses the value of its primary; its own statement and primary-settings no win
#   5  the same questions to named 9.20 with recursion no: the same RCODE, flags and RRs in each section
# SKIP without karidns, dag, karictl or perl; part 5 without named 9.20 (KARIDNS_REQUIRE_BIND_ORACLE=1: FAIL).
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

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_afa.XXXXXX") || exit 1
chmod 755 "$T"
PIDS=""
stop_all() { for p in $PIDS; do kari_kill_tree "$p"; done; PIDS=""; }
cleanup() { stop_all; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; }
PORT=$(kari_port 0 $((20000 + $$ % 20000)))
PORT2=$(kari_port 1 $((PORT + 1)))
BPORT=$(kari_port 2 $((PORT + 2)))
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T/ctl.sock" "$SECRET" > "$T/karictl.conf"
chmod 600 "$T/karictl.conf"
CTL="control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
OPT="pid-file \"none\"; $USER_OPT listen-on { 127.0.0.1; };"

soa='$TTL 300
@ IN SOA ns1 hostmaster 1 3600 600 86400 60
@ IN NS ns1
ns1 IN A 192.0.2.1'
{ echo "$soa"; echo 'www A 192.0.2.10
q NS ns1.q
ns1.q A 192.0.2.1'; } > "$T/top.zone"
{ echo "$soa"; echo 'www A 192.0.2.20
www AAAA 2001:db8::20
txt TXT "only"
back CNAME xloop.q.top.test.
on CNAME www
*.w A 192.0.2.22
e.ent A 192.0.2.23
del NS ns.del
ns.del A 192.0.2.24
mail A 192.0.2.25'; } > "$T/b.zone"
{ echo "$soa"; echo 'www A 192.0.2.30
c CNAME host.q.top.test.
mail A 192.0.2.31'; } > "$T/ch.zone"
{ echo "$soa"; echo '@ MX 10 mail
@ MX 20 mail.b.test.
mail A 192.0.2.2
host A 192.0.2.3
host AAAA 2001:db8::3
host MX 10 mail
host MX 20 mail.b.test.
host MX 30 mail.ch
txt TXT "in"
in CNAME host
intxt CNAME txt
innx CNAME nosuch
three CNAME two
two CNAME in
out CNAME www.b.test.
outtxt CNAME txt.b.test.
outnx CNAME nosuch.b.test.
outon CNAME on.b.test.
outapex CNAME b.test.
outw CNAME x.w.b.test.
outent CNAME ent.b.test.
outdel CNAME x.del.b.test.
twoout CNAME out
up CNAME www.top.test.
upapex CNAME top.test.
none CNAME www.absent.example.
root CNAME .
apex CNAME @
xloop CNAME back.b.test.
toch CNAME www.ch
tochnx CNAME nosuch.ch
tochapex CNAME ch
tochc CNAME c.ch
twoch CNAME toch
ch NS ns1.ch
ch DS 1 13 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
ns1.ch A 192.0.2.1
tofwd CNAME www.fwd.test.
*.w CNAME www.b.test.
*.wi CNAME host
*.wch CNAME www.ch
*.wl CNAME out
dn DNAME b.test.
dnin DNAME sub
host.sub A 192.0.2.5
c.sub CNAME www.b.test.
dnch DNAME ch
dnnone DNAME absent.example.
srv SRV 0 0 5060 mail.b.test.
srvc CNAME srv'; } > "$T/q.zone"
{ echo "$soa"; echo 'far CNAME via.r.test.'; } > "$T/p.zone"          # a zone with yes, a chain through r.test (no) into b.test
{ echo "$soa"; echo 'via CNAME www.b.test.'; } > "$T/r.zone"
chmod 644 "$T"/*.zone

zones() {         # zones MASTER_TYPE Q_OPTIONS
    for z in top:top.test b:b.test ch:ch.q.top.test; do echo "zone \"${z#*:}\" { type $1; file \"$T/${z%%:*}.zone\"; };"; done
    echo "zone \"q.top.test\" { type $1; file \"$T/q.zone\"; $2 };"
    echo 'zone "fwd.test" { type forward; forwarders { 192.0.2.53; }; };'
}
# ans NAME [DAG-ARGS]: the answer section on one line (type and data of every RR)
ans() { _n=$1; shift; ./dag @127.0.0.1 -p "$PORT" +norec +noall +answer +nohexdump +time=5 +tries=2 "$_n" "$@" 2>/dev/null | awk '!/^;/ && NF >= 5 { l = $4; for (i = 5; i <= NF; i++) l = l " " $i; printf "%s%s", s, l; s = " | " }'; }
start_srv() {     # start_srv CONF PORT NAME
    "$KARIDNS" -c "$1" -f > "$1.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; while kari_poll i 100 && ! ./dag @127.0.0.1 -p "$2" +norec +short +time=1 +tries=1 "$3" A 2>/dev/null | grep -q '^[0-9]'; do sleep 0.1; i=$((i + 1)); done
    ./dag @127.0.0.1 -p "$2" +norec +short +time=2 "$3" A 2>/dev/null | grep -q '^[0-9]' || { fail "the server does not answer $3"; tail -20 "$1.log"; }
}
check() {         # check LABEL WANT NAME [DAG-ARGS], three times: the later ones can come from the response cache
    _l=$1; _w=$2; shift 2
    for _r in 1 2 3; do _g=$(ans "$@"); [ "$_g" = "$_w" ] || { fail "$_l: $1: '$_g', not '$_w' (question $_r)"; return; }; done
    pass "$_l"
}

echo "== 1: what each value answers"
part1() {         # part1 VALUE
    { echo "options { $OPT port $PORT; rfc10029-mqtype yes; additional-from-auth $1; };"; zones master ""; } > "$T/k.conf"
    start_srv "$T/k.conf" "$PORT" host.q.top.test
    B=" | A 192.0.2.20"; BNX=""; C=" | A 192.0.2.30"; U=" | A 192.0.2.10"; [ "$1" = yes ] || { B=""; C=""; U=""; }
    check "$1: inside the zone the chain goes on" "CNAME two.q.top.test. | CNAME in.q.top.test. | CNAME host.q.top.test. | A 192.0.2.3" three.q.top.test
    check "$1: another zone" "CNAME www.b.test.$B" out.q.top.test
    check "$1: another zone, the second link" "CNAME out.q.top.test. | CNAME www.b.test.$B" twoout.q.top.test
    check "$1: a zone of its own below the apex" "CNAME www.ch.q.top.test.$C" toch.q.top.test
    check "$1: the zone above" "CNAME www.top.test.$U" up.q.top.test
    check "$1: a DNAME to another zone" "DNAME b.test. | CNAME www.b.test.$B" www.dn.q.top.test
    check "$1: a DNAME inside the zone" "DNAME sub.q.top.test. | CNAME host.sub.q.top.test. | A 192.0.2.5" host.dnin.q.top.test
    check "$1: a wildcard CNAME" "CNAME www.b.test.$B" x.w.q.top.test
    check "$1: a forward zone" "CNAME www.fwd.test." tofwd.q.top.test
    check "$1: no zone" "CNAME www.absent.example." none.q.top.test
    check "$1: a question for the CNAME" "CNAME www.b.test." out.q.top.test CNAME
    check "$1: DS of the zone below" "CNAME ch.q.top.test. | DS 1 13 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAAAAAA" tochapex.q.top.test DS
    if [ "$1" = yes ]; then check "yes: several types in one question (RFC 10029)" "CNAME www.b.test. | A 192.0.2.20 | AAAA 2001:db8::20" out.q.top.test A +mqtype=AAAA
    else check "$1: several types in one question (RFC 10029)" "CNAME www.b.test." out.q.top.test A +mqtype=AAAA; fi
    _st=$(./dag @127.0.0.1 -p "$PORT" +norec +nohexdump +time=5 outnx.q.top.test A 2>/dev/null)
    _want=NOERROR; [ "$1" = yes ] && _want=NXDOMAIN
    echo "$_st" | grep -q "status: $_want" && echo "$_st" | grep -Eq '^;; flags:.* aa' && pass "$1: the target does not exist in the other zone: $_want, AA" || fail "$1: outnx: $(echo "$_st" | head -8)"
    stop_all
}
part1 yes
part1 in-domain
part1 no

echo "== 2: the zone of the question decides"
zones2() { echo "options { $OPT port $PORT; $1 }; $CTL"; zones master "$2"; echo "zone \"p.test\" { type master; file \"$T/p.zone\"; $3 }; zone \"r.test\" { type master; file \"$T/r.zone\"; additional-from-auth no; };"; }
zones2 "" "additional-from-auth no;" "" > "$T/k.conf"
start_srv "$T/k.conf" "$PORT" host.q.top.test
check "options yes, the zone no" "CNAME www.b.test." out.q.top.test
check "a zone with yes, through a zone with no" "CNAME via.r.test. | CNAME www.b.test. | A 192.0.2.20" far.p.test
check "the zone with no itself" "CNAME www.b.test." via.r.test
hits() { ./karictl -c "$T/karictl.conf" observatory q.top.test 2>/dev/null | grep -i hits | grep -o "[0-9][0-9]*" | head -1; }
h0=$(hits); for _q in 1 2 3 4; do ans twoout.q.top.test > /dev/null; done; h1=$(hits)
[ -n "$h0" ] && [ $((h1 - h0)) -ge 3 ] && pass "the ended chain comes from the response cache ($h0 -> $h1)" || fail "hits ${h0:-?} -> ${h1:-?} for 4 questions"

echo "== 3: the value changes with karictl reconfig"
reconf() { zones2 "$1" "$2" "$3" > "$T/k.new"; cat "$T/k.new" > "$T/k.conf"; ./karictl -c "$T/karictl.conf" reconfig > "$T/reconfig.out" 2>&1 || fail "reconfig: $(cat "$T/reconfig.out")"; }
wait_is() { i=0; while kari_poll i 100 && [ "$(ans "$1")" != "$2" ]; do sleep 0.1; i=$((i + 1)); done; }
reconf "additional-from-auth no;" "additional-from-auth yes;" ""
wait_is far.p.test "CNAME via.r.test."
check "options no, the zone yes" "CNAME www.b.test. | A 192.0.2.20" out.q.top.test
check "options no" "CNAME via.r.test." far.p.test
reconf "" "additional-from-auth in-domain;" ""
wait_is far.p.test "CNAME via.r.test. | CNAME www.b.test. | A 192.0.2.20"
check "and back, the zone in-domain" "CNAME www.b.test." out.q.top.test
check "and back" "CNAME via.r.test. | CNAME www.b.test. | A 192.0.2.20" far.p.test
stop_all

echo "== 4: a secondary"
{ echo "options { $OPT port $PORT2; };"
  for z in s1 s2 s3; do cp "$T/r.zone" "$T/$z.zone"; echo "zone \"$z.test\" { type master; file \"$T/$z.zone\"; allow-transfer { 127.0.0.1; }; additional-from-auth no; };"; done; } > "$T/p.conf"
{ echo "options { $OPT port $PORT; };"; zones master ""
  echo "zone \"s1.test\" { type slave; masters { 127.0.0.1 port $PORT2; }; };"
  echo "zone \"s2.test\" { type slave; masters { 127.0.0.1 port $PORT2; }; primary-settings no; };"
  echo "zone \"s3.test\" { type slave; masters { 127.0.0.1 port $PORT2; }; additional-from-auth yes; };"; } > "$T/k.conf"
start_srv "$T/p.conf" "$PORT2" ns1.s1.test
start_srv "$T/k.conf" "$PORT" host.q.top.test
for z in s1 s2 s3; do i=0; while kari_poll i 200 && [ -z "$(ans ns1.$z.test)" ]; do sleep 0.1; i=$((i + 1)); done; done
check "the value the primary sent" "CNAME www.b.test." via.s1.test
check "primary-settings no" "CNAME www.b.test. | A 192.0.2.20" via.s2.test
check "the secondary's own statement" "CNAME www.b.test. | A 192.0.2.20" via.s3.test
stop_all

echo "== 5: named 9.20, recursion no"
if [ -z "$NAMED" ]; then
    echo "  (named 9.20 is not installed: not compared)"
else
    SIGNED=""
    if command -v dnssec-signzone > /dev/null 2>&1 && (cd "$T" && cp q.zone q.plain && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK q.top.test > /dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 q.top.test > /dev/null 2>&1 &&
        cat Kq.top.test.*.key >> q.zone && dnssec-signzone -q -o q.top.test -f q.signed q.zone > sign.log 2>&1); then SIGNED=1; mv "$T/q.signed" "$T/q.zone"; chmod 644 "$T/q.zone"
    else echo "  (the zone is not signed: no dnssec-keygen / dnssec-signzone)"; [ -f "$T/q.plain" ] && cp "$T/q.plain" "$T/q.zone"; fi
    # Not asked: a question for the CNAME of a name below a DNAME.  BIND takes the CNAME it made for the answer and ends there, with the NS RRs in the Authority section; KariDNS goes on with the new
    # name (RFC 6672 3.2), whatever the option says, and its answer that ends at that CNAME has no Authority section
    : > "$T/questions"
    for n in in intxt innx three two out outtxt outnx outon outapex outw outent outdel twoout up upapex none root apex xloop toch tochnx tochapex tochc twoch tofwd x.w x.wi x.wch x.wl srvc \
             www.dn on.dn nosuch.dn back.dn host.dnin c.dnin nosuch.dnin www.dnch nosuch.dnch c.dnch www.dnnone; do
        for t in A AAAA MX NS SOA TXT DS DNAME SRV CNAME; do
            case $t:$n in CNAME:*dn*|CNAME:*.dn*) continue ;; esac
            echo "$n.q.top.test $t" >> "$T/questions"
        done
    done
    MODES="no yes no-auth no-auth-recursive"
    for m in $MODES; do
        { echo "options { directory \"$T\"; listen-on port $BPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; notify no; dnssec-validation no; minimal-responses $m; };"
          echo "controls { };"; zones primary ""; } > "$T/named.conf"
        : > "$T/named.log"
        "$NAMED" -g -n 1 -c "$T/named.conf" > "$T/named.log" 2>&1 &
        PIDS="$PIDS $!"
        kari_wait_log "$T/named.log" "all zones loaded" 15 || { fail "named did not start"; tail -5 "$T/named.log"; }
        { echo "options { $OPT port $PORT; additional-from-auth in-domain; minimal-responses $m; };"; zones master ""; } > "$T/k.conf"
        { echo "options { $OPT port $PORT2; minimal-responses $m; };"; zones master ""; } > "$T/y.conf"
        start_srv "$T/k.conf" "$PORT" host.q.top.test
        start_srv "$T/y.conf" "$PORT2" host.q.top.test
        rm -f "$T"/o.*
        for rd in 0 1; do for do in 0 1; do
            perl tests/chain_probe.pl "$BPORT" "$T/questions" $rd $do >> "$T/o.named"; perl tests/chain_probe.pl "$PORT" "$T/questions" $rd $do >> "$T/o.in"; perl tests/chain_probe.pl "$PORT2" "$T/questions" $rd $do >> "$T/o.yes"
        done; done
        # the questions that the option changes: each must be answered as named does
        perl -e 'use strict; my @h; for my $f (@ARGV) { my (%x, $k); open my $i, "<", $f or die; while (<$i>) { if (/^== (.*)/) { $k = $1; $x{$k} = ""; next } $x{$k} .= $_ } push @h, \%x }
            my ($n, $c, $d) = (0, 0, 0);
            for my $k (sort keys %{$h[0]}) { $n++; next if $h[1]{$k} eq $h[2]{$k}; $c++; next if $h[0]{$k} eq $h[1]{$k}; print "$k\n named:\n$h[0]{$k} karidns:\n$h[1]{$k}" if ++$d <= 3 }
            print "$n questions, the option changes $c, $d of them are not as named\n"; exit($c < $n / 4 || $d ? 1 : 0)' "$T/o.named" "$T/o.in" "$T/o.yes" > "$T/cmp" 2>&1 &&
            pass "minimal-responses $m${SIGNED:+, signed}: $(tail -1 "$T/cmp")" || { fail "minimal-responses $m"; sed 's/^/    | /' "$T/cmp"; }
        stop_all
    done
fi

echo "== $PASS passed, $FAILS failed"
[ "$FAILS" -eq 0 ]

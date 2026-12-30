#!/bin/sh
# run_deleg_test.sh - extensible delegations: the answers of a real karidns (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14).
#   1  a zone with every kind of delegation (NS, DELEG, both, with DS, the three ranges of Delegation Types, one cut below another, glue below a cut of DELEG alone), unsigned and signed with
#      NSEC, NSEC3 and NSEC3 with opt-out: each name, QTYPE, DE and DO against a model of the rules (deleg_client.pl check); UDP and TCP
#   2  the zone files and the answers of Appendix A of draft-ietf-deleg-13 (a root zone), and its failure cases (A.7)
#   3  parent and child on one server
#   4  the response cache, MQTYPE (RFC 10029), ANY with minimal-any, a cut answer, the OPT of the error answers, send-extended-errors no, additional records of a name below a cut
#   5  the records come back from a transfer (AXFR), and a secondary answers the same
#   6  as root, with sqlite3: the zones imported into a database (karidns-zone), exported again, and served from it
# SKIP without karidns, karidns-signzone, dag or perl.
. "$(dirname "$0")/lib_proc.sh"
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-./karidns}
for b in "$KARIDNS" ./dag ./karictl ./karidns-signzone; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_deleg.XXXXXX") || exit 1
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
SECRET="dGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
printf 'socket "%s";\nkey "karictl" { algorithm hmac-sha256; secret "%s"; };\n' "$T/ctl.sock" "$SECRET" > "$T/karictl.conf"
chmod 600 "$T/karictl.conf"
CTL="control-channel { socket \"$T/ctl.sock\"; secret \"$SECRET\"; };"
USER_OPT=""
[ "$(id -u)" = 0 ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
C="perl tests/deleg_client.pl"
A=127.0.0.1:$PORT

# answers PORT NAME: the server gives the SOA of NAME (dag writes "timed out" and the like to its standard output too, in lines that begin with a semicolon)
answers() { ./dag @127.0.0.1 -p "$1" +norec +short +time=1 +tries=1 "$2" SOA 2>/dev/null | grep -v '^;' | grep -q '[0-9]'; }
# start_srv CONF PORT NAME: karidns with the configuration; NAME A answers when it runs
start_srv() {
    "$KARIDNS" -c "$1" -f > "$1.log" 2>&1 &
    PIDS="$PIDS $!"
    i=0; while kari_poll i 100 && ! answers "$2" "$3"; do sleep 0.1; i=$((i + 1)); done
    answers "$2" "$3" || { fail "the server does not answer"; tail -20 "$1.log"; }
}
# q ARGS: the answer to one question in one line, "status flags | sections": "NOERROR aa opt de | 1 only.u.test. DELEG x; 2 ..."; without TTL and RDATA
q() { $C ask "$A" "$@" | awk 'NR == 1 { $1 = $1; s = $0; next } { k = $2 " " $4; if ($4 == "RRSIG") k = k "(" $5 ")"; a[$1] = a[$1] " " k ";" } END { print s " |" a[0] " |" a[1] " |" a[2] }'; }
# want LABEL EXPECTED ARGS
want() { _l=$1; _e=$2; shift 2; _g=$(q "$@"); [ "$_g" = "$_e" ] && pass "$_l" || { fail "$_l"; echo "      wanted '$_e'"; echo "      got    '$_g'"; }; }

echo "== zones"
K="$T/keys"; mkdir "$K"
for z in n h o; do ./karidns-signzone keygen -a 13 -f KSK -K "$K" $z.test > /dev/null 2>&1 || fail "keygen"; done
for z in u n h o; do $C zone $z.test. > "$T/$z.zone"; done
sign() { z=$1; shift; ./karidns-signzone sign -S -z -K "$K" -d "$T" -o "$z" -f "$T/$z.signed" "$@" "$T/${z%.test}.zone" > "$T/sign.$z" 2>&1 && pass "signed: $z $*" || { fail "sign $z"; cat "$T/sign.$z"; }; }
sign n.test; sign h.test -3 -; sign o.test -3 - -A
for z in n h o; do ./karidns-signzone verify --strict -z -o $z.test "$T/$z.test.signed" > "$T/verify" 2>&1 && pass "verify: $z.test" || { fail "verify $z.test"; cat "$T/verify"; }; done
# (dnssec-verify of BIND does not know the types: a cut without NS is a name like any other to it)

# Appendix A.1: the root zone, with the delegations the draft leaves out for brevity
cat > "$T/root.zone" <<'EOZ'
$ORIGIN .
$TTL 300
. SOA ns1.example. hostmaster.example. 1 3600 600 86400 60
. NS ns1.example.
example.   DELEG server-ipv4=192.0.2.1 server-ipv6=2001:db8::1
example.   DELEG server-name=ns2.example.net.,ns3.example.org.
example.   NS    ns1.example.
example.   NS    ns2.example.net.
example.   NS    ns3.example.org.
example.   DS    44444 13 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
ns1.example. A     192.0.2.1
ns1.example. AAAA  2001:db8::1
net. NS ns1.net.
ns1.net. A 192.0.2.7
org. NS ns1.net.
test.      DELEG server-ipv6=3fff::33
test.      DELEG include-delegparam=Acfg.example.org.,cname.example.org.
test.      DELEG include-delegparam=config2.example.net.
a.test.    A     192.0.2.1
EOZ
./karidns-signzone keygen -a 13 -f KSK -K "$K" . > /dev/null 2>&1 || fail "keygen ."
./karidns-signzone sign -S -z -K "$K" -d "$T" -o . -f "$T/root.signed" "$T/root.zone" > "$T/sign.root" 2>&1 && pass "signed: the root zone of Appendix A.1" || { fail "sign ."; cat "$T/sign.root"; }
# A.7, and records with keys that nobody knows
cat > "$T/invalid.zone" <<'EOZ'
$ORIGIN invalid.
$TTL 300
@ SOA ns1 hostmaster 1 3600 600 86400 60
@ NS ns1
ns1 A 192.0.2.1
1p.invalid. DELEG include-delegparam=1p.invalid.,sub.params.1p.invalid.
2n.invalid. DELEG server-name=ns1.2n.invalid.,ns2.sub.2n.invalid.
c1.invalid. DELEG server-name=ns1.c2.invalid.
c2.invalid. DELEG include-delegparam=params.c1.invalid.,c3.invalid.
c3.invalid. CNAME c2.invalid.
01.invalid. DELEG key65280=\032\037\041\045
02.invalid. DELEG key65281="char-string with whitespace"
m1.invalid. DELEG mandatory=key65534 server-ipv4=192.0.2.1
none DELEG
* DELEG server-ipv4=192.0.2.9
* TXT "wild"
*.wd DELEG server-ipv4=192.0.2.9
@ DELEG server-ipv4=192.0.2.8
EOZ
chmod 644 "$T"/*.zone "$T"/*signed
conf() {      # conf FILE PORT OPTIONS: options and the control channel
    echo "options { pid-file \"none\"; $USER_OPT listen-on { 127.0.0.1; }; port $2; allow-transfer { any; }; minimal-responses yes; minimal-any no; notify no; $3 };"
    [ "$2" = "$PORT" ] && echo "$CTL"
}
conf x "$PORT" "rfc10029-mqtype yes; udp-bufsize 4096;" > "$T/k.conf"
echo "zone \"u.test\" { type master; file \"$T/u.zone\"; };" >> "$T/k.conf"
for z in n h o; do echo "zone \"$z.test\" { type master; file \"$T/$z.test.signed\"; };" >> "$T/k.conf"; done
echo "zone \"invalid\" { type master; file \"$T/invalid.zone\"; };" >> "$T/k.conf"
start_srv "$T/k.conf" "$PORT" u.test
conf x "$PORT2" "" > "$T/root.conf"
echo "zone \".\" { type master; file \"$T/root.signed\"; };" >> "$T/root.conf"
start_srv "$T/root.conf" "$PORT2" .

echo "== 1: every kind of delegation"
for z in "u unsigned" "n nsec" "h nsec3" "o optout"; do
    set -- $z
    r=$($C check "$A" "$1.test." "$2") && pass "$1.test ($2): $r" || { fail "$1.test ($2)"; echo "$r"; }
done
r=$($C check "$A" n.test. nsec tcp) && pass "n.test over TCP: $r" || { fail "n.test over TCP"; echo "$r"; }

echo "== 2: Appendix A of deleg-13"
A=127.0.0.1:$PORT2
want "A.4.1.1 foo.example" "NOERROR opt | | example. NS; example. NS; example. NS; | ns1.example. A; ns1.example. AAAA;" foo.example. MX 0 0
want "A.4.1.2 foo.test" "NXDOMAIN aa opt ede 34 | | . SOA; |" foo.test. MX 0 0
want "A.4.1.3 a.test, the forgotten glue" "NXDOMAIN aa opt ede 34 | | . SOA; |" a.test. A 0 0
want "A.4.2.1 foo.example" "NOERROR opt do | | example. DS; example. NS; example. NS; example. NS; example. RRSIG(DS); | ns1.example. A; ns1.example. AAAA;" foo.example. MX 0 1
want "A.4.2.2 foo.test" "NXDOMAIN aa opt do ede 34 | | . RRSIG(SOA); . SOA; test. NSEC; test. RRSIG(NSEC); |" foo.test. MX 0 1
want "A.4.2.3 a.test" "NXDOMAIN aa opt do ede 34 | | . RRSIG(SOA); . SOA; test. NSEC; test. RRSIG(NSEC); |" a.test. A 0 1
want "A.4.3.1 foo.example" "NOERROR opt de | | example. DELEG; example. DELEG; |" foo.example. MX 1 0
want "A.4.3.2 foo.test" "NOERROR opt de | | test. DELEG; test. DELEG; test. DELEG; |" foo.test. MX 1 0
want "A.4.4.1 foo.example" "NOERROR opt do de | | example. DELEG; example. DELEG; example. DS; example. RRSIG(DELEG); example. RRSIG(DS); example. NSEC; example. RRSIG(NSEC); |" foo.example. MX 1 1
want "A.4.4.2 foo.test" "NOERROR opt do de | | test. DELEG; test. DELEG; test. DELEG; test. RRSIG(DELEG); test. NSEC; test. RRSIG(NSEC); |" foo.test. MX 1 1
# the RDATA of the referral, as the draft writes it (dag knows the types)
PORTQ=$PORT2
dagq() { ./dag @127.0.0.1 -p "$PORTQ" +norec +nohexdump +noall "$@" 2>/dev/null; }
g=$(dagq foo.test MX +deflag +authority | awk '{ $2 = ""; $3 = ""; print }' | tr -s ' ' | sort)
w="test. DELEG include-delegparam=Acfg.example.org.,cname.example.org.
test. DELEG include-delegparam=config2.example.net.
test. DELEG server-ipv6=3fff::33"
[ "$g" = "$w" ] && pass "dag +deflag: the DELEG records of A.4.3.2 in the text of the draft" || { fail "dag +deflag"; echo "$g"; }
g=$(dagq foo.example MX +deflag +dnssec +authority | awk '$4 == "NSEC"' | tr -s ' \t' ' ')
[ "$g" = "example. 60 IN NSEC net. NS DS RRSIG NSEC DELEG" ] && pass "the NSEC of A.4.4.1" || { fail "the NSEC of A.4.4.1"; echo "$g"; }
g=$(./dag @127.0.0.1 -p "$PORT2" +norec +nohexdump foo.test MX +deflag 2>&1)
case $g in *"; EDNS: version: 0, flags: de;"*) pass "dag shows the DE flag of the answer" ;; *) fail "dag shows no DE flag"; echo "$g" ;; esac
g=$(./dag @127.0.0.1 -p "$PORT2" +norec +nohexdump foo.test MX 2>&1)
case $g in *"EDE: 34 (New Delegation Only)"*) pass "dag names EDE 34" ;; *) fail "dag does not name EDE 34"; echo "$g" ;; esac

echo "== 2b: the records of A.7, and places where a Delegation Type delegates nothing"
A=127.0.0.1:$PORT
PORTQ=$PORT
for n in 1p 2n c1 c2 01 02 m1 none; do
    want "$n.invalid: served in a referral" "NOERROR opt de | | $n.invalid. DELEG; |" x.$n.invalid. A 1 0
done
want "none.invalid: DELEG without RDATA" "NOERROR aa opt de | none.invalid. DELEG; | |" none.invalid. DELEG 1 0
[ "$(dagq none.invalid DELEG +deflag +short)" = '\# 0' ] && pass "... written as \\# 0" || fail "none.invalid in dag: $(dagq none.invalid DELEG +deflag +short)"
want "a DELEG at the apex makes no cut" "NOERROR aa opt de | ns1.invalid. A; | |" ns1.invalid. A 1 0
want "... and is data there" "NOERROR aa opt de | invalid. DELEG; | |" invalid. DELEG 1 0
want "a DELEG at a wildcard makes no delegation of the names below it" "NOERROR aa opt de | x.invalid. TXT; | |" x.invalid. TXT 1 0
want "... and no DELEG is made from it" "NOERROR aa opt de | | invalid. SOA; |" x.invalid. DELEG 1 0
want "... nor in ANY" "NOERROR aa opt de | x.invalid. TXT; | |" x.invalid. ANY 1 0 tcp
want "... nor where it is the only record" "NOERROR aa opt | | invalid. SOA; |" x.wd.invalid. DELEG 0 0

echo "== 2c: karicheck"
kc() { ./karicheck zone "$@" 2>&1; }
g=$(kc invalid "$T/invalid.zone"); rc=$?
say() { case $g in *"$2"*) pass "karicheck: $1" ;; *) fail "karicheck: $1"; echo "$g" ;; esac; }
[ $rc -ne 0 ] && pass "karicheck: errors, exit status $rc" || fail "karicheck: exit status 0"
say "a DELEG at the apex" "DELEG record at the apex of zone"
say "a DELEG at a wildcard" "DELEG record at the wildcard '*.invalid"
say "a name below the delegation (1p)" "DELEG record '1p.invalid.': a server-name or include-delegparam name is at or below"
say "a mandatory key that is missing (m1)" "DELEG record 'm1.invalid.': mandatory lists a key"
say "no server at all (01)" "DELEG record '01.invalid.' names no server"
g=$(kc n.test "$T/n.test.signed"); rc=$?
[ $rc -eq 0 ] && pass "karicheck: the signed test zone has no error" || { fail "karicheck of n.test: $rc"; echo "$g"; }
say "no DNSKEY with the ADT flag" "no DNSKEY with the ADT flag"
g=$(kc u.test "$T/u.zone")
case $g in *"glue"*only*|*ADT*) fail "karicheck of the unsigned zone"; echo "$g" ;; *) pass "karicheck: nothing about ADT in an unsigned zone" ;; esac
# a zone signed by a tool that does not know the types (dnssec-signzone): the RRSIG of the DELEG RRset missing
awk 'BEGIN { skip = 0 } /RRSIG[ \t]+DELEG 13/ { skip = 1 } { if (!skip) print; if (skip && /\)/) skip = 0 }' "$T/n.test.signed" > "$T/nosig.zone"
g=$(kc n.test "$T/nosig.zone")
say "a DELEG RRset without its RRSIG" "the zone is signed, and this RRset has no RRSIG"
sed "s/^[[:space:]]*DELEG )$/ )/" "$T/h.test.signed" > "$T/nobit.zone"
g=$(kc h.test "$T/nobit.zone")
say "a DELEG RRset that its NSEC3 record does not list" "is missing in the NSEC3 record of the name"
g=$(kc o.test "$T/o.test.signed")
case $g in *"or is missing in the NSEC3"*) fail "karicheck of o.test"; echo "$g" ;; *) pass "karicheck: nothing about them in the opt-out zone of karidns-signzone" ;; esac
# ADT
./karidns-signzone keygen -a 13 -f KSK -f ADT -K "$T" adt.test > /dev/null 2>&1; g=$(cat "$T"/Kadt.test.*.key 2>/dev/null)
say "keygen -f KSK -f ADT makes flags 259" "DNSKEY 259 3 13"
printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nd DELEG server-ipv4=192.0.2.2\n' > "$T/adt.zone"
./karidns-signzone sign -S -z -K "$T" -d "$T" -o adt.test -f "$T/adt.signed" "$T/adt.zone" > "$T/adt.log" 2>&1 && ./karidns-signzone verify --strict -z -o adt.test "$T/adt.signed" > "$T/adt.log" 2>&1 && pass "a zone signed with an ADT key" || { fail "sign with an ADT key"; cat "$T/adt.log"; }
g=$(kc adt.test "$T/adt.signed"); case $g in *ADT*) fail "karicheck says ADT of a zone with the flag" ;; *) pass "karicheck: nothing about ADT with the flag" ;; esac
# a child that is delegated by DELEG alone may have no NS at its apex: an error of karicheck as of named-checkzone, and served
printf '$TTL 300\n@ SOA ns1.example. h.example. 1 3600 600 86400 60\nwww A 192.0.2.1\n' > "$T/nons.zone"; chmod 644 "$T/nons.zone"
g=$(kc nons.test "$T/nons.zone"); rc=$?
[ $rc -ne 0 ] && say "a zone without NS at the apex" "NS" || fail "karicheck: a zone without NS at the apex: exit 0"

echo "== 2d: dag +trace follows DELEG only with +deflag"
# (deleg_client.pl mock: 127.0.0.1 is a resolver and the root server, ::1 the server of every delegated name; both on one port, as +trace asks)
stop_all
$C mock "$PORT" "$T/mock.ready" > "$T/mock.log" 2>&1 &
PIDS="$PIDS $!"
i=0; while kari_poll i 100 && [ ! -s "$T/mock.ready" ]; do sleep 0.1; i=$((i + 1)); done
if [ "$(cat "$T/mock.ready" 2>/dev/null)" != yes ]; then
    echo "  (::1 cannot be used here: not run)"
else
    trc() { ./dag @127.0.0.1 -p "$PORT" +trace +nodnssec +nohexdump +time=2 +tries=1 "$@" 2>&1; }
    reach() { _l=$1; shift; g=$(trc "$@"); case $g in *192.0.2.42*) pass "+trace: $_l" ;; *) fail "+trace: $_l"; echo "$g" ;; esac; }
    stops() { _l=$1; _w=$2; shift 2; g=$(trc "$@"); case $g in *192.0.2.42*) fail "+trace: $_l: it went on"; echo "$g" ;; *"$_w"*"No server addresses from the DELEG records"*) pass "+trace: $_l" ;; *) fail "+trace: $_l"; echo "$g" ;; esac; }
    reach "server-ipv6" www.v6. A +deflag
    case $g in *"from ::1#$PORT(v6) in"*) pass "+trace: the server is named by the delegation" ;; *) fail "+trace: Received line"; echo "$g" ;; esac
    reach "server-name" www.name. A +deflag
    reach "include-delegparam, a DELEGPARAM that includes itself, a CNAME" www.inc. A +deflag
    reach "without +deflag the NS records" www.v6. A
    case $g in *DELEG*) fail "+trace without +deflag shows DELEG" ;; esac
    stops "a server below the delegation" "it names a server below the delegation" www.below. A +deflag
    stops "a mandatory key that dag does not know" "a key that this client does not know is mandatory" www.unk. A +deflag
    stops "a mandatory key that is missing" "a mandatory key is missing" www.miss. A +deflag
    stops "keys that may not be together" "server keys that may not be together" www.comb. A +deflag
    stops "a DELEGPARAM name without records" "no DELEGPARAM records of 'nothing.par'" www.gone. A +deflag
    stops "a chain of DELEGPARAM names without end" "more than 12 DELEGPARAM names" www.deep. A +deflag
    stops "malformed DelegInfos of a DELEGPARAM" "" www.mal. A +deflag
    g=$(trc www.many. A +deflag); n=$(echo "$g" | grep -c "couldn't get address for 'h")
    case $g in *"more than 16 server-names, the others are not looked up"*) [ "$n" = 16 ] && pass "+trace: 16 of 60 server-names are looked up" || fail "+trace: $n server-names are looked up" ;; *) fail "+trace: many server-names"; echo "$g" ;; esac
fi
stop_all
A=127.0.0.1:$PORT

echo "== 2e: dag and dig print the same of types that dig does not know"
if command -v dig > /dev/null 2>&1; then
    cat > "$T/dig.zone" <<'EOZ'
$TTL 300
@ SOA ns1 hostmaster 1 3600 600 86400 60
@ NS ns1
ns1 A 192.0.2.1
s DELEG server-ipv4=192.0.2.1,192.0.2.2 server-ipv6=2001:db8::1
s DELEG server-name=ns1.example.,ns2.example.
k DELEG mandatory=key65281 key65281="char-string with whitespace"
e DELEG
p DELEGPARAM server-name=ns3.example.
q DELEGPARAM key65280=\032\037\041\045
x NSEC y A DELEG DELEGPARAM TYPE61450 TYPE61951
EOZ
    chmod 644 "$T/dig.zone"
    stop_all
    conf x "$PORT" "rrset-order { order fixed; };" > "$T/dig.conf"
    echo "zone \"dig.test\" { type master; file \"$T/dig.zone\"; };" >> "$T/dig.conf"
    start_srv "$T/dig.conf" "$PORT" dig.test
    # same LABEL DIGTYPE DAGTYPE ARGS: the two outputs are equal to the byte
    same() {
        _l=$1; _n=$2; _i=$3; _a=$4; shift 4
        dig @127.0.0.1 -p "$PORT" +norec "$@" "$_n.dig.test" "$_i" > "$T/dig.out" 2>&1
        ./dag @127.0.0.1 -p "$PORT" +norec "$@" "$_n.dig.test" "$_a" > "$T/dag.out" 2>&1
        [ -s "$T/dig.out" ] && cmp -s "$T/dig.out" "$T/dag.out" && pass "$_l" || { fail "$_l"; diff "$T/dig.out" "$T/dag.out"; }
    }
    for r in "s TYPE61440 DELEG" "k TYPE61440 DELEG" "e TYPE61440 DELEG" "p TYPE54 DELEGPARAM" "q TYPE54 DELEGPARAM" "x NSEC NSEC"; do
        set -- $r
        same "$1 $3: +unknownformat" "$1" "$2" "$3" +noall +answer +unknownformat
        same "$1 $3: +unknownformat, question and +multiline" "$1" "$2" "$3" +noall +question +answer +multiline +unknownformat
        same "$1 $3: +short +unknownformat" "$1" "$2" "$3" +short +unknownformat
    done
    # without +unknownformat dig writes the two names in the bitmap as numbers, and nothing else is different
    dig @127.0.0.1 -p "$PORT" +norec +noall +answer x.dig.test NSEC | sed 's/TYPE61440/DELEG/; s/TYPE54/DELEGPARAM/' > "$T/dig.out"
    ./dag @127.0.0.1 -p "$PORT" +norec +noall +answer x.dig.test NSEC > "$T/dag.out"
    [ -s "$T/dig.out" ] && cmp -s "$T/dig.out" "$T/dag.out" && pass "x NSEC: only the names of the two types differ" || { fail "x NSEC"; diff "$T/dig.out" "$T/dag.out"; }
else
    echo "  (dig is not installed: not run)"
fi
stop_all
A=127.0.0.1:$PORT

echo "== 3: parent and child on one server"
$C zone upd.test. > "$T/upd.zone"; chmod 644 "$T/upd.zone"
mk() { printf '$TTL 300\n@ SOA ns1.example. h.example. 7 3600 600 86400 60\n@ NS ns1.example.\n@ TXT "child"\nwww A 192.0.2.99\nself CNAME @\n' > "$T/child.zone"; chmod 644 "$T/child.zone"; }
mk
stop_all
conf x "$PORT" "rfc10029-mqtype yes; udp-bufsize 4096; additional-from-auth yes;" > "$T/pc.conf"
for z in n.test:n.test.signed both.n.test:child.zone only.n.test:child.zone ns.n.test:child.zone out.test:out.zone upd.test:upd.zone nons.test:nons.zone; do
    echo "zone \"${z%%:*}\" { type master; file \"$T/${z##*:}\"; $([ "${z%%:*}" = upd.test ] && echo 'allow-update { 127.0.0.1; };') };" >> "$T/pc.conf"
done
printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nc CNAME only.n.test.\nb CNAME both.n.test.\nd CNAME ns.n.test.\nw CNAME a.only.n.test.\n' > "$T/out.zone"; chmod 644 "$T/out.zone"
start_srv "$T/pc.conf" "$PORT" n.test
want "DE=0, QTYPE DELEG, NS and DELEG in the parent: the referral with NS" "NOERROR opt | | both.n.test. NS; | ns1.both.n.test. A;" both.n.test. DELEG 0 0
want "DE=0, QTYPE DELEG, DELEG alone in the parent: its DELEG" "NOERROR aa opt | only.n.test. DELEG; only.n.test. DELEG; | |" only.n.test. DELEG 0 0
want "DE=0, QTYPE DELEG, NS alone in the parent: the child, no data" "NOERROR aa opt | | ns.n.test. SOA; |" ns.n.test. DELEG 0 0
want "DE=0, another Delegation Type: the child" "NOERROR aa opt | | only.n.test. SOA; |" only.n.test. O2 0 0
want "DE=1, QTYPE DELEG: the parent" "NOERROR aa opt de | both.n.test. DELEG; both.n.test. DELEG; | |" both.n.test. DELEG 1 0
want "DE=1, QTYPE DELEG, NS alone in the parent: the parent, no data" "NOERROR aa opt de | | n.test. SOA; |" ns.n.test. DELEG 1 0
want "DE=1, another Delegation Type: the parent" "NOERROR aa opt de | | n.test. SOA; |" only.n.test. O2 1 0
want "a zone without NS at its apex is served" "NOERROR aa opt | www.nons.test. A; | |" www.nons.test. A 0 0
want "DE=1 over TCP: the parent" "NOERROR aa opt de | only.n.test. DELEG; only.n.test. DELEG; | |" only.n.test. DELEG 1 0 tcp
want "without EDNS: DELEG of the parent" "NOERROR aa | only.n.test. DELEG; only.n.test. DELEG; | |" only.n.test. DELEG 0 0 no-edns
want "DE=1, an ordinary type at the child's apex: the child" "NOERROR aa opt de | only.n.test. TXT; | |" only.n.test. TXT 1 0
want "DE=1, a name in the child" "NOERROR aa opt de | www.only.n.test. A; | |" www.only.n.test. A 1 0
want "DE=1, DS: the parent" "NOERROR aa opt de | | n.test. SOA; |" only.n.test. DS 1 0
want "a CNAME to the child's apex, DE=1, DELEG: the parent" "NOERROR aa opt de | c.out.test. CNAME; only.n.test. DELEG; only.n.test. DELEG; | |" c.out.test. DELEG 1 0
want "... DE=0: the parent's DELEG" "NOERROR aa opt | c.out.test. CNAME; only.n.test. DELEG; only.n.test. DELEG; | |" c.out.test. DELEG 0 0
want "... DE=0, NS and DELEG in the parent: a chain that ends in its referral" "NOERROR aa opt | b.out.test. CNAME; | both.n.test. NS; | ns1.both.n.test. A;" b.out.test. DELEG 0 0
want "... DE=0, NS alone in the parent: the child" "NOERROR aa opt | d.out.test. CNAME; | ns.n.test. SOA; |" d.out.test. DELEG 0 0
want "... an ordinary type: the child" "NOERROR aa opt de | c.out.test. CNAME; only.n.test. TXT; | |" c.out.test. TXT 1 0
want "a CNAME in the child to its own apex, DE=1, DELEG: the parent" "NOERROR aa opt de | only.n.test. DELEG; only.n.test. DELEG; self.only.n.test. CNAME; | |" self.only.n.test. DELEG 1 0
# (an answer for DE=0 is never given to a client with DE: these types are not in the response cache)
for r in 1 2 3; do want "... NS alone in the parent, DE=0, question $r: the child, no data" "NOERROR aa opt | self.ns.n.test. CNAME; | ns.n.test. SOA; |" self.ns.n.test. DELEG 0 0; done
want "... then DE=1: the parent, no data" "NOERROR aa opt de | self.ns.n.test. CNAME; | n.test. SOA; |" self.ns.n.test. DELEG 1 0
want "... DE=0 again" "NOERROR aa opt | self.ns.n.test. CNAME; | ns.n.test. SOA; |" self.ns.n.test. DELEG 0 0
for t in "1 0:opt de" "0 0:opt" "1 1:opt do de"; do
    g=$($C ask "$A" only.n.test. TYPE252 ${t%%:*} tcp | head -1); [ "$g" = "  NOERROR aa ${t##*:}" ] && pass "a transfer copies the flags of the OPT: ${t##*:}" || fail "the OPT of a transfer: '$g', not '${t##*:}'"
done

echo "== 3b: the parent comes later"
reconf() { g=$(./karictl -c "$T/karictl.conf" reconfig 2>&1); case $g in OK*) ;; *) fail "reconfig: $g" ;; esac; }
cp "$T/pc.conf" "$T/pc.all"
grep -v '^zone "n.test"' "$T/pc.all" > "$T/pc.conf"; reconf
for r in 1 2 3; do want "no parent here, question $r: the child, no data" "NOERROR aa opt de | self.only.n.test. CNAME; | only.n.test. SOA; |" self.only.n.test. DELEG 1 0; done
want "... DE=0" "NOERROR aa opt | self.only.n.test. CNAME; | only.n.test. SOA; |" self.only.n.test. DELEG 0 0
cp "$T/pc.all" "$T/pc.conf"; reconf
want "the parent is there: its DELEG" "NOERROR aa opt de | only.n.test. DELEG; only.n.test. DELEG; self.only.n.test. CNAME; | |" self.only.n.test. DELEG 1 0
want "... DE=0" "NOERROR aa opt | only.n.test. DELEG; only.n.test. DELEG; self.only.n.test. CNAME; | |" self.only.n.test. DELEG 0 0
# additional-from-auth no: a chain stays in its zone, also at the apex, as for DS
sed 's/additional-from-auth yes/additional-from-auth no/' "$T/pc.all" > "$T/pc.conf"; reconf
for t in "DS 1:opt de" "DELEG 1:opt de" "DELEG 0:opt"; do
    want "additional-from-auth no, ${t%%:*}: the child, no data" "NOERROR aa ${t##*:} | self.only.n.test. CNAME; | only.n.test. SOA; |" self.only.n.test. ${t%%:*} 0
done
cp "$T/pc.all" "$T/pc.conf"; reconf

echo "== 4: cache, MQTYPE, UPDATE, OPT, sizes"
for r in 1 2 3; do
    want "ANY at a cut of DELEG alone, DE=0, question $r" "NOERROR aa opt | two.upd.test. D; two.upd.test. O2; two.upd.test. P; | |" two.upd.test. ANY 0 0 tcp
    want "... DE=1, question $r" "NOERROR opt de | | two.upd.test. O2; two.upd.test. P; |" two.upd.test. ANY 1 0 tcp
    want "TXT, DE=1, question $r" "NOERROR aa opt de | host.upd.test. TXT; | |" host.upd.test. TXT 1 0
    want "TXT, DE=0, question $r" "NOERROR aa opt | host.upd.test. TXT; | |" host.upd.test. TXT 0 0
done
h=$(./karictl -c "$T/karictl.conf" observatory upd.test 2>/dev/null | grep -i hits | grep -o '[0-9][0-9]*' | head -1)
[ "${h:-0}" -ge 5 ] && pass "the repeated answers came from the response cache ($h hits)" || fail "hits: ${h:-?}"
want "MQTYPE beside DELEG at a cut: DS too, A not" "NOERROR aa opt de mqtype DS | bothds.upd.test. DELEG; bothds.upd.test. DS; | |" bothds.upd.test. DELEG 1 0 mqtype=DS,A
want "... DS beside DELEG, DE=0: DELEG is asked for by itself" "NOERROR aa opt mqtype | bothds.upd.test. DS; | |" bothds.upd.test. DS 0 0 mqtype=DELEG
want "... at a cut of DELEG alone, DE=0: TXT is no data" "NOERROR aa opt mqtype TXT | only.upd.test. DELEG; only.upd.test. DELEG; | |" only.upd.test. DELEG 0 0 mqtype=TXT
g=$(q foo.all.n.test. A 1 1 size=512); case $g in "NOERROR tc opt do de "*) pass "a referral that does not fit: TC" ;; *) fail "a referral that does not fit: $g" ;; esac
want "NOTIMP has the DE flag" "NOTIMP opt de ede 21 | | |" u.upd.test. A 1 0 opcode=6
want "BADVERS has the DE flag" "BADVERS opt de | | |" u.upd.test. A 1 0 version=1
want "REFUSED has the DE flag" "REFUSED opt de ede 20 | | |" nowhere.example. A 1 0
upd() { ./dag @127.0.0.1 -p "$PORT" upd.test SOA --update-add "$1" +nohexdump 2>/dev/null | grep -o 'status: [A-Z]*' | head -1; }
u() { _g=$(upd "$2"); [ "$_g" = "status: $3" ] && pass "UPDATE: $1: $3" || fail "UPDATE: $1: '$_g', not $3"; }
u "DELEG at a new name" "new.upd.test 300 DELEG server-ipv4=192.0.2.77" NOERROR
want "... the new delegation" "NOERROR opt de | | new.upd.test. DELEG; |" x.new.upd.test. A 1 0
want "... and for a client without DE" "NXDOMAIN aa opt ede 34 | | upd.test. SOA; |" x.new.upd.test. A 0 0
# RFC 2136 3.4.2.2: a CNAME is not added beside other data, nor other data beside a CNAME; the update is done without it
u "DELEG at the name of a CNAME" "cn.upd.test 300 DELEG server-ipv4=192.0.2.77" NOERROR
want "... is not added" "NOERROR aa opt | cn.upd.test. CNAME; | |" cn.upd.test. CNAME 0 0
u "a CNAME at the name of a DELEG" "new.upd.test 300 CNAME host.upd.test." NOERROR
want "... is not added" "NOERROR aa opt de | new.upd.test. DELEG; | |" new.upd.test. DELEG 1 0
want "... and the name is a delegation" "NOERROR opt de | | new.upd.test. DELEG; |" new.upd.test. CNAME 1 0
u "DELEG at the apex" "upd.test 300 DELEG server-ipv4=192.0.2.77" REFUSED
u "DELEG at a wildcard" "*.w.upd.test 300 DELEG server-ipv4=192.0.2.77" REFUSED
u "an NS-Preserving type at a name that is no cut" 'host.upd.test 300 TYPE61568 \# 1 00' REFUSED
u "an On-Demand type at a cut" 'ns.upd.test 300 TYPE61696 \# 1 00' NOERROR
want "... answered" "NOERROR aa opt de | ns.upd.test. D; | |" ns.upd.test. D 1 0
u "DELEG with two names in quotes" 'q.upd.test 300 DELEG server-name="ns1.example.net.,ns2.example.net."' NOERROR

echo "== 5: transfer, send-extended-errors no, additional records"
stop_all
start_srv "$T/k.conf" "$PORT" u.test
conf x "$PORT2" "send-extended-errors no; udp-bufsize 4096;" > "$T/sec.conf"
for z in u n h o; do echo "zone \"$z.test\" { type slave; masters { 127.0.0.1 port $PORT; }; };" >> "$T/sec.conf"; done
start_srv "$T/sec.conf" "$PORT2" u.test
for z in u n h o; do i=0; while kari_poll i 100 && ! answers "$PORT2" "$z.test"; do sleep 0.1; i=$((i + 1)); done; done
$C questions n.test. > "$T/q"; $C questions o.test. >> "$T/q"; $C questions u.test. >> "$T/q"
$C dump "127.0.0.1:$PORT" < "$T/q" | sed 's/ ede 34//' > "$T/d1"; $C dump "127.0.0.1:$PORT2" < "$T/q" > "$T/d2"
grep -q ' ede ' "$T/d2" && fail "send-extended-errors no: an EDE" || pass "send-extended-errors no: no EDE 34"
cmp -s "$T/d1" "$T/d2" && pass "a secondary answers the $(wc -l < "$T/q" | tr -d ' ') questions as its primary" || { fail "the secondary answers otherwise"; diff "$T/d1" "$T/d2" | head -20; }
./dag @127.0.0.1 -p "$PORT2" u.test AXFR +nohexdump +onesoa 2>/dev/null | awk '$4 == "DELEG" || $4 ~ /TYPE61/ { $2 = ""; $3 = ""; print tolower($0) }' | tr -s ' ' | sort > "$T/x"
[ "$(wc -l < "$T/x" | tr -d ' ')" = 17 ] && grep -q '^all.u.test. deleg \\# 0$' "$T/x" && grep -q '^only.u.test. deleg include-delegparam=cfg.example.org.$' "$T/x" && pass "AXFR carries the records" || { fail "AXFR"; cat "$T/x"; }

echo "== 6: a database (SQLite3)"
if [ "$(id -u)" != 0 ] || ! command -v sqlite3 > /dev/null 2>&1 || [ ! -x ./karidns-zone ] || ! ./karidns-dbloader --drivers 2>/dev/null | grep -qx sqlite3; then
    echo "  (not run: it needs root, sqlite3, karidns-zone, and karidns-dbloader with the SQLite3 driver)"
else
    stop_all
    mkdir "$T/db"; DB="$T/db/z.db"
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_ext.sqlite3.sql > /dev/null || fail "the schema"
    cp karidns-dbloader "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    kz() { _c=$1; shift; ./karidns-zone "$_c" --no-config --sqlite3 "$DB" "$@"; }
    for z in u.test:u.zone n.test:n.test.signed h.test:h.test.signed o.test:o.test.signed; do
        kz import "${z%%:*}" "$T/${z##*:}" > "$T/imp" 2>&1 && pass "import ${z%%:*}" || { fail "import ${z%%:*}"; cat "$T/imp"; }
    done
    g=$(sqlite3 "$DB" "SELECT name || ' ' || type || ' ' || content FROM records WHERE type LIKE 'DELEG%' AND name IN ('both.u.test', 'all.u.test', 'par.u.test') ORDER BY 1")
    w='all.u.test DELEG \# 0
both.u.test DELEG server-ipv4=192.0.2.14 server-ipv6=2001:db8::14
both.u.test DELEG server-name=ns2.example.net.,ns3.example.org.
par.u.test DELEGPARAM server-ipv4=192.0.2.22'
    [ "$g" = "$w" ] && pass "the rows hold the text form" || { fail "the rows"; echo "$g"; }
    sqlite3 "$DB" "UPDATE records SET content = '' WHERE name = 'all.u.test' AND type = 'DELEG'"      # (another tool may write no content for a DELEG without DelegInfos)
    chown -R nobody "$T/db"
    { conf x "$PORT" "udp-bufsize 4096; database { driver sqlite3; database-file \"$DB\"; loader-user \"nobody\"; loader-path \"$T/karidns-dbloader\"; store none; };"; } > "$T/db.conf"
    start_srv "$T/db.conf" "$PORT" u.test
    for z in "u unsigned" "n nsec" "h nsec3" "o optout"; do
        set -- $z
        i=0; while kari_poll i 100 && ! answers "$PORT" "$1.test"; do sleep 0.1; i=$((i + 1)); done
        r=$($C check "$A" "$1.test." "$2") && pass "from the database: $1.test ($2): $r" || { fail "from the database: $1.test ($2)"; echo "$r"; }
    done
    kz import nons.test "$T/nons.zone" > "$T/imp" 2>&1 && fail "a zone without NS at its apex was imported" || pass "import refuses a zone without NS at its apex, as karicheck and named-checkzone do"
    kz export n.test > "$T/exp.zone" 2> "$T/exp.err" && ./karidns-signzone verify --strict -z -o n.test "$T/exp.zone" > "$T/exp.ver" 2>&1 && pass "export: the signed zone verifies" || { fail "export"; cat "$T/exp.err" "$T/exp.ver"; }
fi

echo "$PASS passed, $FAILS failed"
[ "$FAILS" = 0 ]

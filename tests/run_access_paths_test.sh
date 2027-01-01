#!/bin/sh
# run_access_paths_test.sh - the same configuration gives the same decision on every way to the data: what a client is refused when it asks for it by name it does not get by another way either.
#   1  an empty address match list matches nobody, written as { } and by an acl that is empty: match-clients, allow-transfer (with a tsig-key), ecs-trusted-resolvers of a zone
#   2  a CNAME into another zone: whether the client's ECS counts is said by the zone that answers
#   3  an ALIAS, and an NS record with its glue, that the client does not see: neither the address nor the name server comes out
#   4  a name whose names below are all hidden from the client does not exist for it: NXDOMAIN, and a wildcard answers
#      In a signed zone (NSEC and NSEC3, dnssec-signzone) it is there, as the signatures say: NODATA that delv validates
#   5  options { blackhole } holds at the next request of a TCP connection that was there before
#   6  the built-in CHAOS zones: allow-query of options, not of the view
# With `named` of BIND 9.20 (NAMED: another binary) 1, 5 and 6 are asked there as well.  About 15 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl dag >/dev/null || exit 1
NAMED=${NAMED:-$(PATH=$PATH:/usr/local/sbin:/usr/sbin command -v named 2>/dev/null)}
[ -n "$NAMED" ] && "$NAMED" -v 2>/dev/null | grep -q '^BIND 9\.20\.' || { echo "  (named of BIND 9.20 is not installed: KariDNS is held against the table alone)"; NAMED=""; }
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-paths.XXXXXX")" || exit 1
chmod 755 "$W"; PIDS=""; FAILS=0
cleanup() { kari_kill_tree $PIDS; [ "$FAILS" -eq 0 ] || tail -8 "$W"/*.log; rm -rf "${W:?}"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
USER_OPT=""; [ "$(id -u)" -ne 0 ] || USER_OPT='user "nobody"; group "nobody";'
P=$(kari_port 0 $((31000 + $$ % 3000))); Q=$(kari_port 1 $((34100 + $$ % 3000)))
SECRET=$(perl -MMIME::Base64 -e 'print encode_base64("k" x 32, "")')
HEAD='$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n'
z() { printf "$HEAD$2" > "$W/$1.zone"; }
z one 'www IN TXT "the first view"\n'
z two 'www IN TXT "the second view"\n'
z ext 'target IN A 192.0.2.200\n'
z go '$ECS-SUBNET-TAG corp 10.99.0.0/16\ngo IN CNAME x.data.test.\npart IN CNAME www.part.test.\n'
printf '$TTL 300\n$ECS-SUBNET-TAG corp 10.99.0.0/16\n$ECS-SUBNET "corp"\n@ IN SOA ns1 h 1 3600 600 86400 60\n$ECS-SUBNET ""\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.60\n' > "$W/part.zone"
z data '$ECS-SUBNET-TAG corp 10.99.0.0/16\nx IN TXT "for all"\n$ECS-SUBNET "corp"\nx IN TXT "for corp"\n'
z see '$LOCATION-TAG in 10.0.0.0/8\napp IN TXT "for all"\nboth IN TYPE65401 \\# 17 0674617267657403657874047465737400\nsub IN NS ns-a.sub\nns-a.sub IN A 192.0.2.71\nns-b.sub IN A 192.0.2.72\n*.wild IN TXT "the wildcard"\n$LOCATION "in"\napp IN TYPE65401 \\# 17 0674617267657403657874047465737400\nsub IN NS ns-b.sub\na.dept IN A 192.0.2.73\na.b.wild IN A 192.0.2.74\n$LOCATION ""\nopen.half IN A 192.0.2.75\n$LOCATION "in"\naa.half IN A 192.0.2.76\n'
z key 'www IN A 192.0.2.80\n'
# nsec.test and nsec3.test: signed, and then every record of a.dept and a.b.wild for 10.0.0.0/8 only
SIGNED=""; ANCHORS=""
if command -v dnssec-signzone >/dev/null 2>&1 && command -v dnssec-keygen >/dev/null 2>&1; then
    for zn in nsec nsec3; do
        z $zn 'www IN A 192.0.2.90\na.dept IN A 192.0.2.91\n*.wild IN TXT "the wildcard"\na.b.wild IN A 192.0.2.92\n'
        ( cd "$W" && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK $zn.test > $zn.ksk 2>/dev/null && dnssec-keygen -q -a ECDSAP256SHA256 $zn.test > /dev/null 2>&1 &&
          dnssec-signzone -q -S -K . -O full $([ $zn = nsec ] || echo '-3 - -H 0') -o $zn.test -f $zn.signed $zn.zone > /dev/null 2>&1 ) || { SIGNED=""; break; }
        awk 'BEGIN { print "$LOCATION-TAG in 10.0.0.0/8" } { h = $1 ~ /^a\.(dept|b\.wild)\./; if (h) print "$LOCATION \"in\""; print; if (h) print "$LOCATION \"\"" }' "$W/$zn.signed" > "$W/$zn.zone"
        ANCHORS="$ANCHORS $zn.test. static-key $(awk '$1 !~ /^;/ { printf "%s %s %s \"", $4, $5, $6; for (i = 7; i <= NF; i++) printf "%s", $i; print "\"" }' "$W/$(cat "$W/$zn.ksk").key");"
        SIGNED="$SIGNED zone \"$zn.test\" { type primary; file \"$W/$zn.zone\"; };"
    done
fi
# $1: what is in options besides, $2: the views before the one for all
conf() {
    cat <<EOF
key "k" { algorithm hmac-sha256; secret "$SECRET"; };
acl "nobody" { };
options { port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; $USER_OPT tcp-connection-reuse yes; minimal-any no; ecs-enable yes; ecs-trusted-resolvers { 127.0.0.1; }; alias-resolver { 127.0.0.1 port $P; }; $1 };
control-channel { socket "$W/ctl.sock"; algorithm hmac-sha256; secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"; };
$2
view "all" { match-clients { any; }; allow-query { any; };
  zone "v.test" { type primary; file "$W/two.zone"; };
  zone "ext.test" { type primary; file "$W/ext.zone"; };
  zone "go.test" { type primary; file "$W/go.zone"; ecs-trusted-resolvers { 127.0.0.1; }; };
  zone "data.test" { type primary; file "$W/data.zone"; ecs-trusted-resolvers { 192.0.2.99; }; };
  zone "part.test" { type primary; file "$W/part.zone"; ecs-trusted-resolvers { 127.0.0.1; }; };
  zone "other.test" { type primary; file "$W/data.zone"; ecs-trusted-resolvers { }; };
  zone "opt.test" { type primary; file "$W/data.zone"; };
  zone "see.test" { type primary; file "$W/see.zone"; };
  zone "key.test" { type primary; file "$W/key.zone"; allow-transfer { }; tsig-key "k"; };
  zone "keyacl.test" { type primary; file "$W/key.zone"; allow-transfer { nobody; }; tsig-key "k"; };
  zone "keyonly.test" { type primary; file "$W/key.zone"; tsig-key "k"; };
  $SIGNED
};
EOF
}
conf "" "" > "$W/k.conf"
kari_ctl_conf "$DIR/karictl-test.conf" "$W/karictl.conf" "$W/ctl.sock"
chmod 644 "$W"/*; chmod 600 "$W/karictl.conf"
ctl() { "$KARICTL" -s "$W/ctl.sock" -f "$W/karictl.conf" "$@"; }
"$KARIDNS" -f "$W/k.conf" > "$W/karidns.log" 2>&1 & PIDS=$!
kari_wait_answer "$DAG" "$P" ext.test 30 || { fail "the server did not start"; exit 1; }
a() { "$DAG" @127.0.0.1 -p "$P" "$@" +nohexdump +time=5 +tries=1 2>&1; }
short() { a "$@" +short | sort | tr '\n' ' ' | sed 's/ $//'; }
status() { a "$@" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
is() { [ "$2" = "$3" ] && pass "$1: $3" || fail "$1: '$2', not '$3'"; }

echo "== 1. an empty list matches nobody"
for m in "" "nobody;" "none; key \"k\";" "none; 127.0.0.1;"; do
    conf "" "view \"first\" { match-clients { $m }; zone \"v.test\" { type primary; file \"$W/one.zone\"; }; };" > "$W/k.conf"; ctl reconfig | grep -q "^OK" || fail "reconfig with match-clients { $m }"
    is "match-clients { $m }: the next view answers" "$(short www.v.test TXT)" '"the second view"'
done
conf "" "" > "$W/k.conf"; ctl reconfig | grep -q "^OK" || fail "reconfig without the first view"
is "ecs-trusted-resolvers { } of a zone is not the list of options" "$(short x.other.test TXT +subnet=10.99.1.0/24)" '"for all"'
is "(a zone without the statement takes that list)" "$(short x.opt.test TXT +subnet=10.99.1.0/24)" '"for all" "for corp"'
for zn in key keyacl; do a "$zn.test" AXFR -y "hmac-sha256:k:$SECRET" | grep -q "192.0.2.80" && fail "$zn.test: allow-transfer matches nobody, and the tsig-key lets a client in" || pass "$zn.test: allow-transfer matches nobody: a signed AXFR is refused as with { none; }"; done
a keyonly.test AXFR -y "hmac-sha256:k:$SECRET" | grep -q "192.0.2.80" && pass "(a zone with a tsig-key alone gives it to the holder)" || fail "keyonly.test: the AXFR signed with its tsig-key"

echo "== 2. a CNAME into a zone that does not trust the client's ECS"
is "asked by name" "$(short x.data.test TXT +subnet=10.99.1.0/24)" '"for all"'
is "by the CNAME of a zone that does trust it" "$(short go.go.test TXT +subnet=10.99.1.0/24 | sed 's/x.data.test. //; s/ x.data.test.//')" '"for all"'
# part.test is served to 10.99.0.0/16 only (its SOA has the tag): the chain goes on for these subnets and ends in front of it for the others, and the SCOPE says so to both
for c in "10.99.1.0/24 192.0.2.60" "10.98.1.0/24 "; do
    o=$(a part.go.test A +subnet="${c%% *}"); s=$(printf '%s\n' "$o" | sed -n 's|.*CLIENT-SUBNET: [0-9.]*/24/\([0-9]*\).*|\1|p')
    is "a CNAME into a zone for some subnets, from ${c%% *}: the address" "$(printf '%s\n' "$o" | awk '$1 == "www.part.test." && $4 == "A" { print $5 }')" "${c#* }"
    is "... and the SCOPE" "$s" 16
done

echo "== 3. records that the client does not see"
i=0; while [ -z "$(short both.see.test A)" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
is "(an ALIAS that all see is expanded)" "$(short both.see.test A)" "192.0.2.200"
is "an ALIAS that is not for this client: its type" "$(short app.see.test TYPE65401)" ""
is "... and its address" "$(short app.see.test A)" ""
is "... no data, and not a failure" "$(status app.see.test A)" "NOERROR"
is "... and ANY gives what the name has for this client" "$(short app.see.test ANY +tcp)" '"for all"'
o=$(a www.sub.see.test A)
echo "$o" | grep -q "ns-a.sub.see.test.*192.0.2.71" && pass "the referral has the name server for all, with its glue" || fail "the referral: $o"
echo "$o" | grep -q "ns-b" && fail "the glue of a name server that is not for this client" || pass "... and nothing of the one that is not for this client"

echo "== 4. names whose names below are hidden"
is "the hidden name itself" "$(status a.dept.see.test A)" "NXDOMAIN"
is "the name above it" "$(status dept.see.test A)" "NXDOMAIN"
is "below a wildcard the wildcard answers" "$(short b.wild.see.test TXT)" '"the wildcard"'
is "a name with one below it that is seen exists" "$(status half.see.test A)" "NOERROR"
if [ -n "$SIGNED" ]; then
    echo "trust-anchors {$ANCHORS };" > "$W/anchors"
    for zn in nsec nsec3; do for q in "dept.$zn.test A" "b.wild.$zn.test TXT"; do
        is "a signed zone: $q: it exists, and has no data" "$(status $q) $(short $q)" "NOERROR "
        if command -v delv >/dev/null 2>&1; then
            o=$(delv @127.0.0.1 -p "$P" -a "$W/anchors" +root="$zn.test." $q 2>&1)
            echo "$o" | grep -q "negative response, fully validated" && pass "... validated by delv" || fail "... delv: $(echo "$o" | grep "^;" | tr "\n" " " | cut -c1-200)"
        else echo "  (delv is not installed: not validated)"; fi
    done; done
else echo "  (dnssec-signzone of BIND is not installed: no signed zone is asked)"; fi

echo "== 5. blackhole and a connection that is there"
cat > "$W/tcp.pl" <<'PERL'
use strict; use warnings; use Socket; use Time::HiRes qw(sleep);
my ($port, $go, $name) = @ARGV; $SIG{PIPE} = 'IGNORE';
socket(my $s, PF_INET, SOCK_STREAM, 0) or die; connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die;
sub ask { my $q = pack('nnnnnn', 7, 0, 1, 0, 0, 0) . join('', map { chr(length) . $_ } split /\./, $name) . "\0" . pack('nn', 6, 1); syswrite($s, pack('n', length $q) . $q) or return 'closed';
    my ($b, $m) = (''); my $r = ''; vec($r, fileno $s, 1) = 1; while (1) { my $x = $r; return 'silent' unless select($x, undef, undef, 5) > 0; return 'closed' unless sysread($s, $m, 4096); $b .= $m; return 'answered' if length $b > 2 && length $b >= 2 + unpack('n', $b) } }
$| = 1; print ask(), "\n"; open my $f, '>', "$go.there"; close $f; for (1 .. 300) { last if -e $go; sleep 0.1 } print ask(), "\n";
PERL
hold() { perl "$W/tcp.pl" "$1" "$W/$3" "$2" > "$W/$3.out" & H=$!; PIDS="$PIDS $H"; i=0; while [ ! -e "$W/$3.there" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done; }
hold "$P" ext.test bh
conf "blackhole { 127.0.0.1; };" "" > "$W/k.conf"
ctl reconfig | grep -q "^OK" || fail "reconfig with blackhole"
: > "$W/bh"; wait "$H"
is "the connection from before: a query, then one after blackhole was set" "$(tr '\n' ' ' < "$W/bh.out")" "answered closed "
is "(and over UDP)" "$(a ext.test SOA +time=1 | grep -c 'no servers could be reached')" 1

echo "== 6. the built-in CHAOS zones"
conf "allow-query { none; };" "" > "$W/k.conf"
ctl reconfig | grep -q "^OK" || fail "reconfig with allow-query { none; }"
is "(the view lets its clients ask)" "$(status ext.test SOA)" "NOERROR"
for n in version.bind id.server hostname.bind; do is "$n: options say none" "$(status "$n" TXT CH)" "REFUSED"; done
conf "allow-query { 127.0.0.1; };" "" > "$W/k.conf"; ctl reconfig > /dev/null
is "version.bind: options let the client ask" "$(status version.bind TXT CH)" "NOERROR"

if [ -n "$NAMED" ]; then
    echo "== the same of named"
    mkdir "$W/n"; cp "$W/one.zone" "$W/two.zone" "$W/n/"
    nconf() { cat <<EOF
acl "nobody" { };
options { directory "$W/n"; listen-on port $Q { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; session-keyfile none; recursion no; dnssec-validation no; notify no; $1 };
controls { }; statistics-channels { };
view "none" { match-clients { }; zone "v.test" { type primary; file "one.zone"; }; };
view "acl" { match-clients { nobody; }; zone "v.test" { type primary; file "one.zone"; }; };
view "all" { match-clients { any; }; allow-query { any; }; zone "v.test" { type primary; file "two.zone"; }; };
EOF
    }
    n() { "$DAG" @127.0.0.1 -p "$Q" "$@" +nohexdump +time=5 +tries=1 2>&1; }
    nconf "allow-query { none; };" > "$W/named.conf"
    "$NAMED" -g -c "$W/named.conf" > "$W/named.log" 2>&1 & N=$!; PIDS="$PIDS $N"
    if kari_wait_log "$W/named.log" "all zones loaded" 15 && kari_wait_answer "$DAG" "$Q" v.test 30; then
        is "named: match-clients" "$(n www.v.test TXT +short)" '"the second view"'
        is "named: version.bind" "$(n version.bind TXT CH | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)" "REFUSED"
        hold "$Q" v.test nb
        nconf "blackhole { 127.0.0.1; };" > "$W/named.conf"; kill -HUP "$N"; sleep 3
        : > "$W/nb"; wait "$H"
        is "named: blackhole and a connection that is there" "$(tr '\n' ' ' < "$W/nb.out")" "answered closed "
    else fail "named did not start"; fi
fi
[ "$FAILS" -eq 0 ] && { echo "run_access_paths_test: all passed"; exit 0; }
echo "run_access_paths_test: $FAILS failed"; exit 1

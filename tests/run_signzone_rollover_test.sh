#!/bin/sh
# karidns-signzone as karidns-signer calls it (sign -N increment -R -u --keys-fd, -x with an active ZSK, else -z), through whole key rollovers (RFC 6781 section 4.1).
#
# A step is the DNSKEY RRset (keys that are active or published only) and the active keys on the descriptor; in each step the zone is signed several times, on a clock that --now moves on, so that
# signatures become due and those of earlier steps expire (validity 10 days, -i 3 days).  The SOA changes in every run, and a record in every second one.  After each run:
#   - sign has accepted its own zone, and so does verify --strict at that time
#   - each RRset has, for each algorithm of the DNSKEY RRset, an RRSIG that is valid at that time and names a key of the DNSKEY RRset (RFC 4035 section 2.2; read from the text by perl, not by our code)
# BIND's dnssec-verify has no such clock: the same steps are made with a second zone on the real clock, signed twice in each (the second time all signatures are due), for it (where it is installed).
# The rollovers: ZSK pre-publish, KSK double signature, KSK + ZSK and CSK to KSK + ZSK of another algorithm, CSK to CSK (the same and another algorithm), CSK to KSK + ZSK and back;
# with keys that have key tags of their own, and with keys that have the same one (tests/signzone/eqtag).
#   KARIDNS_ROLLOVER_FULL=1: each rollover in both directions of the algorithms 13 and 15, every collision, runs every day and every 4 days, NSEC and NSEC3, with and without changed records

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
T=$(pwd)/tests
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kz_roll.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT
cd "$TMP" || exit 1
ZONE=example.com
FAILED=0; CASES=0; RUNS=0
BIND=; command -v dnssec-verify >/dev/null 2>&1 && BIND=1
[ -z "$BIND" ] && [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ] && { echo "[-] FAIL: dnssec-verify not installed (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; }
E=$T/signzone/eqtag
stem() { ls $1/*.key | sed 's/\.key$//'; }
# the keys with key tags of their own: kALG[abc] (257), zALG[abc] (256); 24635 to 49223 are the key tags of the vectors
mkdir g
for a in 13 15; do
    tries=0
    while :; do
        rm -f g/*+0$a+*; n=0
        for r in ka kb za zb; do
            f=; case $r in k?) f="-f KSK" ;; esac
            k=$("$SZ" keygen -q -a $a $f -K g $ZONE) || { echo "[-] FAIL: keygen -a $a"; exit 1; }
            eval "$r$a=$TMP/g/$k"; n=$((n + 1))
        done
        ls g | grep -qE '\+(24635|24636|47522|13836|19347|49223)\.' || break
        tries=$((tries + 1)); [ $tries -le 20 ] || { echo "[-] FAIL: keygen makes no keys with key tags of their own"; exit 1; }
    done
done
# the pairs with one key tag: kz (KSK and ZSK), zz (ZSKs), kk (KSKs)
for p in kz zz kk; do for w in a b; do eval "e${p}${w}13=$(stem $E/ecdsa/$p/$w) e${p}${w}15=$(stem $E/ed25519/$p/$w)"; done; done
flags() { awk '/DNSKEY/ && !/^;/ { print $4 }' $1.key; }
recs() { for f in "$@"; do printf '%s 1 1 %s\n' $(flags $f) "$(wc -c < $f.private | tr -d ' ')"; cat $f.private; echo; done; }
cat > check.pl <<'X'
# check.pl FLAT-ZONE NOW: each RRset has an RRSIG valid at NOW by a key of the DNSKEY RRset for each algorithm of that RRset
use strict; use warnings; use Time::Local; use MIME::Base64;
my ($now) = @ARGV; my (%set, %sig, %alg, %key); my $bad = 0;
while (my $l = <STDIN>) {
    my ($o, $ttl, $c, $t, @r) = split ' ', $l;
    if ($t eq 'RRSIG') { push @{ $sig{"$o $r[0]"} }, [@r[1, 4, 5, 6]]; next }
    $set{"$o $t"} = 1;
    next unless $t eq 'DNSKEY';
    my $rd = pack('nCC', @r[0 .. 2]) . decode_base64(join '', @r[3 .. $#r]);
    my $s = 0; my $i = 0; $s += $i++ & 1 ? ord : ord() << 8 for split //, $rd; $s += $s >> 16;
    $alg{ $r[2] } = 1; $key{ "$r[2] " . ($s & 0xffff) } = 1;
}
sub at { $_[0] =~ /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/ or die "time $_[0]"; timegm($6, $5, $4, $3, $2 - 1, $1) }
for my $s (sort keys %set) {
    for my $a (sort keys %alg) {
        next if grep { $_->[0] == $a && $key{"$a $_->[3]"} && at($_->[2]) <= $now && $now < at($_->[1]) } @{ $sig{$s} || [] };
        print "$s has no valid signature of algorithm $a\n"; $bad = 1;
    }
}
print "no RRsets\n" unless %set;
exit($bad || !%set);
X
NOW0=$(perl -e 'print time')
# one signing of the zone cur: NOW REFRESH -> 0, the zone out
sign1() {
    now=$1; iv=$2
    { grep -v ' DNSKEY	' cur | grep -v '^;'; for f in $DK; do sed 's/ IN DNSKEY/ 300 IN DNSKEY/' $f.key | grep -v '^;'; done; } > in
    recs $ACT > recs
    m=-z; for f in $ACT; do [ "$(flags $f)" = 256 ] && m=-x; done
    "$SZ" sign -q -o $ZONE -f out -O full -d . -e now+864000 -i $iv -j 0 -N increment -R -u $N3 $m --now $now --keys-fd 3 in 3<recs >log 2>&1 || { why="sign: $(grep -v '^Zone\|^DNSSEC' log | head -2 | tr '\n' ' ')"; return 1; }
    RUNS=$((RUNS + 1))
    perl "$T/signzone_flat.pl" out > flat
    why=$(perl check.pl $now < flat | head -2 | tr '\n' ' '); [ -z "$why" ] || return 1
    "$SZ" verify --strict $m --now $now -o $ZONE out >log 2>&1 || { why="verify: $(head -2 log | tr '\n' ' ')"; return 1; }
}
# roll NAME STEP...: a STEP is "ACTIVE KEYS | PUBLISHED ONLY"
roll() {
    name="$1${N3:+ NSEC3} every $DAYS d$([ $CHG = 0 ] && echo ', no records change')"; shift
    CASES=$((CASES + 1)); st=0; day=0; n=0; ok=1
    printf '%s\n' "$ZONE. 300 IN SOA ns1.$ZONE. hm.$ZONE. 1 7200 3600 1209600 300" "$ZONE. 300 IN NS ns1.$ZONE." "ns1.$ZONE. 300 IN A 192.0.2.1" "www.$ZONE. 300 IN A 192.0.2.2" "a.b.$ZONE. 300 IN TXT \"x\"" > cur
    cp cur real
    for step in "$@"; do
        st=$((st + 1)); ACT=${step%%|*}; DK="$ACT ${step#*|}"
        left=$SPAN
        while [ $left -gt 0 ]; do
            sign1 $((NOW0 + day * 86400)) 259200 || { fail "$name: step $st, day $day: $why"; return; }
            cp out cur; n=$((n + 1)); day=$((day + DAYS)); left=$((left - DAYS))
            [ $CHG = 1 ] && [ $((n % 2)) = 0 ] && sed "s/^\(www\..*[[:space:]]A[[:space:]].*192\.0\.2\.\)[0-9]*\$/\1$((n % 200 + 3))/" cur > cur2 && mv cur2 cur
        done
        if [ -n "$BIND" ]; then
            mv cur keep; cp real cur
            for iv in 259200 9000000; do
                sign1 $NOW0 $iv || { fail "$name: step $st, real clock, -i $iv: $why"; return; }
                dnssec-verify $m -o $ZONE out >log 2>&1 || { fail "$name: step $st: dnssec-verify: $(head -2 log | tr '\n' ' ')"; return; }
                cp out cur
            done
            mv cur real; mv keep cur
        fi
    done
    pass "$name: $st steps, $n runs"
}
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
v() { eval "echo \$$1"; }
# the rollovers with the algorithm A (and B)
own() {
    KA=$(v ka$A) KB=$(v kb$A) ZA=$(v za$A) ZB=$(v zb$A) K2=$(v ka$B) Z2=$(v za$B)
    roll "ZSK pre-publish ($A)" "$KA $ZA |" "$KA $ZA | $ZB" "$KA $ZB | $ZA" "$KA $ZB |"
    roll "KSK double signature ($A)" "$KA $ZA |" "$KA $KB $ZA |" "$KB $ZA |"
    roll "KSK + ZSK $A to $B" "$KA $ZA |" "$KA $ZA $K2 $Z2 |" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B" "$KA |" "$KA $K2 $Z2 |" "$K2 $Z2 |"
    roll "CSK to CSK ($A)" "$KA |" "$KA $KB |" "$KB |"
    roll "CSK $A to CSK $B" "$KA |" "$KA $K2 |" "$K2 |"
    roll "CSK to KSK + ZSK and back ($A)" "$KA |" "$KA $ZA |" "$KA |"
}
equal() {
    KA=$(v ka$A) ZA=$(v za$A) ZB=$(v zb$A) K2=$(v ka$B) Z2=$(v za$B)
    roll "ZSK pre-publish ($A), the ZSKs have one key tag" "$KA $(v ezza$A) |" "$KA $(v ezza$A) | $(v ezzb$A)" "$KA $(v ezzb$A) | $(v ezza$A)" "$KA $(v ezzb$A) |"
    roll "ZSK pre-publish ($A), the old ZSK has the KSK's key tag" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) $(v ekzb$A) | $ZA" "$(v ekza$A) $ZA | $(v ekzb$A)" "$(v ekza$A) $ZA |"
    roll "KSK double signature ($A), the KSKs have one key tag" "$(v ekka$A) $ZA |" "$(v ekka$A) $(v ekkb$A) $ZA |" "$(v ekkb$A) $ZA |"
    roll "KSK + ZSK $A to $B, both pairs with one key tag" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) $(v ekzb$A) $(v ekza$B) $(v ekzb$B) |" "$(v ekza$B) $(v ekzb$B) |"
    roll "CSK $A to KSK + ZSK $B, the new pair with one key tag" "$KA |" "$KA $(v ekza$B) $(v ekzb$B) |" "$(v ekza$B) $(v ekzb$B) |"
    roll "two CSKs $A of one key tag to KSK + ZSK $B" "$(v ekka$A) $(v ekkb$A) |" "$(v ekka$A) $(v ekkb$A) $K2 $Z2 |" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B, a ZSK published only with the CSK's key tag" "$(v ekza$A) | $(v ekzb$A)" "$(v ekza$A) $K2 $Z2 | $(v ekzb$A)" "$K2 $Z2 |"
    roll "CSK to CSK ($A) of one key tag" "$(v ekka$A) |" "$(v ekka$A) $(v ekkb$A) |" "$(v ekkb$A) |"
    roll "CSK to KSK + ZSK and back ($A), one key tag" "$(v ekza$A) |" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) |"
}
SPAN=12
if [ -n "${KARIDNS_ROLLOVER_FULL:-}" ]; then
    for A in 13 15; do B=$((28 - A)); for DAYS in 1 4; do for CHG in 0 1; do for N3 in "" "-3 -"; do own; equal; done; done; done; done
else
    A=13; B=15; DAYS=4; CHG=1; N3=; own; equal
    A=15; B=13; DAYS=1; N3="-3 -"; SPAN=6
    roll "CSK $A to KSK + ZSK $B" "$(v ka$A) |" "$(v ka$A) $(v ka$B) $(v za$B) |" "$(v ka$B) $(v za$B) |"
fi
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone through $CASES key rollovers ($RUNS signings${BIND:+, dnssec-verify})" || echo "[-] FAIL: karidns-signzone through $CASES key rollovers"
exit $FAILED

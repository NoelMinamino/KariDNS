#!/bin/sh
# karidns-signzone as karidns-signer calls it (sign -N increment -R -u --keys-fd), through whole key rollovers (RFC 6781 section 4.1).  The input, the keys that sign and the mode (-x, -z, --no-reuse)
# are made by the signer's own functions (signer/lib/pipeline.js, through signzone_rollover_keys.mjs).
#
# A step is the DNSKEY RRset: the active keys, and those that are published only; in each step the zone is signed several times, on a clock that --now moves on, so that signatures become due and
# those of earlier steps expire (validity 10 days, -i 3 days).  The SOA changes in every run; names are added in every run and taken out later, also names with empty non-terminals above them and
# insecure delegations, and a record changes in every second run.  After each run:
#   - sign has accepted its own zone, and so does verify --strict at that time (with a ZONEMD: its digest too)
#   - each RRset has, for each algorithm of the DNSKEY RRset, an RRSIG that is valid at that time and names a key of the DNSKEY RRset (RFC 4035 section 2.2; read from the text by perl, not by our code)
#   - each RRset has such an RRSIG of a key of the DNSKEY RRset of the run before: a cache may have that one for its TTL yet
#   - no RRSIG of a key that is published only has expired or is over the SOA RRset, which has changed: BIND 9.20 takes one failing signature for an answer and no more (max-validation-failures-per-fetch)
# and at the end of a rollover from one algorithm to another, and when a CSK has got a ZSK, each RRset has one RRSIG, and none has expired.
# BIND's dnssec-verify has no such clock: the same steps are made with a second zone on the real clock, signed twice in each (the second time all signatures are due), for it (where it is installed).
# The rollovers: ZSK pre-publish, KSK double signature, KSK + ZSK and CSK to KSK + ZSK of another algorithm (at once, key by key, with keys that are published only on the way), CSK to CSK (the same
# and another algorithm), CSK to KSK + ZSK and back; with keys that have key tags of their own, and with keys that have the same one (tests/signzone/eqtag); NSEC, NSEC3, opt-out, ZONEMD.
#   KARIDNS_ROLLOVER_FULL=1: each rollover in both directions of the algorithms 13 and 15, every collision, runs every day and every 4 days, each kind of chain, with and without changed names
#   SIGNER_PIPELINE: another pipeline.js (to see that the test fails with it)
# SKIP (exit 0) without node 22.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
NODE=${NODE:-node}; PIPE=${SIGNER_PIPELINE:-$(pwd)/signer/lib/pipeline.js}
command -v "$NODE" >/dev/null 2>&1 && "$NODE" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)' || { echo "SKIP: node 22 or newer is needed (the rollover rules are the signer's)"; exit 0; }
T=$(pwd)/tests
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kz_roll.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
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
recs() { for f in "$@"; do a=${f##*,}; f=${f%,*}; printf '%s %s 1 %s\n' $(flags $f) $a "$(wc -c < $f.private | tr -d ' ')"; cat $f.private; echo; done; }
cat > check.pl <<'X'
# check.pl NOW OLD-ZONE KEY,SIGNS... < FLAT-ZONE: each RRset has an RRSIG valid at NOW by a key of the DNSKEY RRset for each algorithm of that RRset, and one by a key of the DNSKEY RRset of OLD-ZONE
# (when it has one); a key that does not sign (SIGNS 0) has no RRSIG over the SOA RRset and none that has expired
use strict; use warnings; use Time::Local; use MIME::Base64;
my ($now, $old, @keys) = @ARGV; my (%set, %sig, %alg, %key, %was, %signs); my $bad = 0;
sub keyid { my @r = @_; my $rd = pack('nCC', @r[0 .. 2]) . decode_base64(join '', @r[3 .. $#r]); my ($s, $i) = (0, 0); $s += $i++ & 1 ? ord : ord() << 8 for split //, $rd; $s += $s >> 16; "$r[2] " . ($s & 0xffff) }
for (@keys) { /\+0*(\d+)\+0*(\d+),([01])$/ or die "key $_"; $signs{"$1 $2"} ||= $3 }
open my $f, '<', $old or die "$old: $!";
while (<$f>) { my ($o, $ttl, $c, $t, @r) = split ' '; $was{ keyid(@r) } = 1 if ($t // '') eq 'DNSKEY' }
while (my $l = <STDIN>) {
    my ($o, $ttl, $c, $t, @r) = split ' ', $l;
    if ($t eq 'RRSIG') { push @{ $sig{"$o $r[0]"} }, [@r[1, 4, 5, 6]]; next }
    next if $o =~ /^sub/ && $t eq 'NS';                               # (an insecure delegation: its NS RRset is not signed)
    $set{"$o $t"} = 1;
    next unless $t eq 'DNSKEY';
    $alg{ $r[2] } = 1; $key{ keyid(@r) } = 1;
}
sub at { $_[0] =~ /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/ or die "time $_[0]"; timegm($6, $5, $4, $3, $2 - 1, $1) }
for my $s (sort keys %set) {
    if (%was && !grep { $was{"$_->[0] $_->[3]"} && at($_->[2]) <= $now && $now < at($_->[1]) } @{ $sig{$s} || [] }) { print "$s has no valid signature by a key of the DNSKEY RRset of the run before\n"; $bad = 1 }
    for (grep { !($signs{"$_->[0] $_->[3]"} // 1) } @{ $sig{$s} || [] }) {
        next unless $s =~ / SOA$/ || at($_->[1]) <= $now;
        print "$s has a signature of the key $_->[3], which does not sign, that fails\n"; $bad = 1;
    }
    for my $a (sort keys %alg) {
        next if grep { $_->[0] == $a && $key{"$a $_->[3]"} && at($_->[2]) <= $now && $now < at($_->[1]) } @{ $sig{$s} || [] };
        print "$s has no valid signature of algorithm $a\n"; $bad = 1;
    }
}
print "no RRsets\n" unless %set;
exit($bad || !%set);
X
cat > export.pl <<'Y'
use strict; use warnings;
my (%ent, @l);
while (<STDIN>) {
    chomp; my ($o, $ttl, $c, $t, $rd) = split ' ', $_, 5;
    if ($t eq 'NSEC3') { $ent{ lc $o } = 1 if split(' ', $rd) == 5; next }           # (no types: an empty non-terminal)
    next if $t eq 'NSEC' || $t eq 'NSEC3PARAM';
    push @l, [$o, $ttl, $c, $t, $rd];
}
for (@l) {
    next if $_->[3] eq 'RRSIG' && $_->[4] =~ /^NSEC3 / && $ent{ lc $_->[0] };
    $_->[0] = '@' if lc $_->[0] eq 'example.com.';
    print join(' ', @$_), "\n";
}
Y
NOW0=$(perl -e 'print time')
word() { awk -v s="$1" -v a="$2" '/DNSKEY/ && !/^;/ { r = $4 " " $5 " " $6 " "; for (i = 7; i <= NF; i++) r = r $i; n = s; sub(/.*\+/, "", n); print s "," $4 "," $6 "," n + 0 "," a "," r }' "$1.key"; }
# the zone as karidns-zone export --signer writes it: the names of the apex as @, no chain and no NSEC3PARAM RRs, and no signature over the NSEC3 RR of an empty non-terminal
export_() { perl "$T/signzone_flat.pl" cur | perl "$TMP/export.pl"; }
# one signing of the zone cur: NOW REFRESH -> 0, the zone out
sign1() {
    now=$1; iv=$2
    { printf '$ORIGIN %s.\n$TTL 300\n' $ZONE; export_; } > exp
    set --; for f in $ACT; do set -- "$@" "$(word $f 1)"; done; for f in $PUB; do set -- "$@" "$(word $f 0)"; done
    rm -f in; "$NODE" "$T/signzone_rollover_keys.mjs" "$PIPE" exp in $now "$@" > how 2>log || { why="the signer refuses the keys: $(tail -5 log | tr '\n' ' ')"; return 1; }
    m=$(sed -n 1p how); recs $(sed -n 2p how) > recs
    "$SZ" sign -q -o $ZONE -f out -O full -d . -e now+864000 -i $iv -j 0 -N increment -R -u $OPT $m --now $now --keys-fd 3 in 3<recs >log 2>&1 || { why="sign $m: $(grep -v '^Zone\|^DNSSEC\|warning' log | head -2 | tr '\n' ' ')"; return 1; }
    RUNS=$((RUNS + 1)); m=${m%% *}
    perl "$T/signzone_flat.pl" out > flat
    perl "$T/signzone_flat.pl" cur > flat.old
    why=$(perl check.pl $now flat.old $(sed -n 2p how) < flat | head -2 | tr '\n' ' '); [ -z "$why" ] || return 1
    "$SZ" verify --strict $m --now $now -o $ZONE out >log 2>&1 || { why="verify: $(head -2 log | tr '\n' ' ')"; return 1; }
}
# roll NAME STEP...: a STEP is "ACTIVE KEYS | PUBLISHED ONLY"; END=1: at its end each RRset has one signature
roll() {
    name="$1${OPT:+ [$OPT]} every $DAYS d$([ $CHG = 0 ] && echo ', no names change')"; shift
    CASES=$((CASES + 1)); st=0; day=0; n=0
    printf '%s\n' "$ZONE. 300 IN SOA ns1.$ZONE. hm.$ZONE. 1 7200 3600 1209600 300" "$ZONE. 300 IN NS ns1.$ZONE." "ns1.$ZONE. 300 IN A 192.0.2.1" "www.$ZONE. 300 IN A 192.0.2.2" "a.b.c.$ZONE. 300 IN TXT \"x\"" > cur
    cp cur real
    for step in "$@"; do
        st=$((st + 1)); ACT=${step%%|*}; PUB=${step#*|}
        left=$SPAN
        while [ $left -gt 0 ]; do
            [ $CHG = 1 ] && change cur $n
            sign1 $((NOW0 + day * 86400)) 259200 || { fail "$name: step $st, day $day: $why"; return; }
            cp out cur; n=$((n + 1)); day=$((day + DAYS)); left=$((left - DAYS))
        done
        cp flat flat.end
        if [ -n "$BIND" ]; then
            mv cur keep; cp real cur; [ $CHG = 1 ] && change cur $n
            for iv in 259200 9000000; do
                sign1 $NOW0 $iv || { fail "$name: step $st, real clock, -i $iv: $why"; return; }
                dnssec-verify $m -o $ZONE out >log 2>&1 || { fail "$name: step $st: dnssec-verify: $(head -2 log | tr '\n' ' ')"; return; }
                cp out cur
            done
            mv cur real; mv keep cur
        fi
    done
    if [ "${END:-}" = 1 ]; then
        end=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime($ARGV[0]))' $((NOW0 + (day - DAYS) * 86400)))
        for f in flat.end; do                                 # (not the zone on the real clock: it is signed anew when the TTL of the DNSKEY RRset has passed)
            why=$(awk -v t=$end -v f=$f '$4 == "RRSIG" { c[$1 " " $5]++; if (f == "flat.end" && $9 < t) x++ } END { for (i in c) if (c[i] > 1) { print i " has " c[i] " signatures"; break } if (x) print x " expired signatures" }' $f | tr '\n' ' ')
            [ -z "$why" ] || { fail "$name: after the end of the rollover: $why"; return; }
        done
    fi
    pass "$name: $st steps, $n runs"
}
# change FILE N: names come and go: a new name in every run and the one of two runs ago is gone, one with empty non-terminals, an insecure delegation; the A RR of www in every second run
change() {
    grep -v "^\(n$(($2 - 2))\|d$(($2 - 3))\.e$(($2 - 3))\.f\|sub$(($2 - 2))\)\.$ZONE\.[[:space:]]" $1 > chg
    { printf 'n%s.%s. 300 IN A 192.0.2.9\n' $2 $ZONE; printf 'd%s.e%s.f.%s. 300 IN TXT "y"\n' $2 $2 $ZONE; printf 'sub%s.%s. 300 IN NS ns.other.example.\n' $2 $ZONE; } >> chg
    if [ $(($2 % 2)) = 1 ]; then sed "s/^\(www\..*[[:space:]]A[[:space:]].*192\.0\.2\.\)[0-9]*\$/\1$(($2 % 200 + 3))/" chg > $1; else cp chg $1; fi
}
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
v() { eval "echo \$$1"; }
# the rollovers with the algorithm A (and B)
own() {
    KA=$(v ka$A) KB=$(v kb$A) ZA=$(v za$A) ZB=$(v zb$A) K2=$(v ka$B) Z2=$(v za$B)
    roll "ZSK pre-publish ($A)" "$KA $ZA |" "$KA $ZA | $ZB" "$KA $ZB | $ZA" "$KA $ZB |"
    roll "KSK double signature ($A)" "$KA $ZA |" "$KA $KB $ZA |" "$KB $ZA | $KA" "$KB $ZA |"
    roll "CSK to CSK ($A)" "$KA |" "$KA $KB |" "$KB |"
    roll "CSK to KSK + ZSK and back ($A)" "$KA |" "$KA $ZA |" "$KA |"
    END=1
    roll "KSK + ZSK $A to $B" "$KA $ZA |" "$KA $ZA $K2 $Z2 |" "$K2 $Z2 |"
    roll "KSK + ZSK $A to $B, the old keys published only, the ZSK first" "$KA $ZA |" "$KA $ZA $K2 $Z2 |" "$KA $K2 $Z2 | $ZA" "$K2 $Z2 | $KA $ZA" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B" "$KA |" "$KA $K2 $Z2 |" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B, key by key, the CSK published only" "$KA |" "$KA $K2 |" "$KA $K2 | $Z2" "$KA $K2 $Z2 |" "$K2 $Z2 | $KA" "$K2 $Z2 |"
    roll "KSK + ZSK $A to $B, the old KSK published only, its ZSK active" "$KA $ZA |" "$KA $ZA $K2 $Z2 |" "$ZA $K2 $Z2 | $KA" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B, the ZSK published only until the CSK is deleted" "$KA |" "$KA $K2 | $Z2" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B, another ZSK when the CSK is deleted" "$KA |" "$KA $K2 $Z2 |" "$K2 $(v zb$B) |"
    roll "CSK to KSK + ZSK ($A)" "$KA |" "$KA $ZA |"
    roll "CSK $A to CSK $B" "$KA |" "$KA $K2 |" "$K2 |"
    roll "KSK + ZSK $A to CSK $B" "$KA $ZA |" "$KA $ZA $K2 |" "$K2 |"
    END=
}
equal() {
    KA=$(v ka$A) ZA=$(v za$A) ZB=$(v zb$A) K2=$(v ka$B) Z2=$(v za$B)
    roll "ZSK pre-publish ($A), the ZSKs have one key tag" "$KA $(v ezza$A) |" "$KA $(v ezza$A) | $(v ezzb$A)" "$KA $(v ezzb$A) | $(v ezza$A)" "$KA $(v ezzb$A) |"
    roll "ZSK pre-publish ($A), the old ZSK has the KSK's key tag" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) $(v ekzb$A) | $ZA" "$(v ekza$A) $ZA | $(v ekzb$A)" "$(v ekza$A) $ZA |"
    roll "KSK double signature ($A), the KSKs have one key tag" "$(v ekka$A) $ZA |" "$(v ekka$A) $(v ekkb$A) $ZA |" "$(v ekkb$A) $ZA |"
    roll "CSK to CSK ($A) of one key tag" "$(v ekka$A) |" "$(v ekka$A) $(v ekkb$A) |" "$(v ekkb$A) |"
    roll "CSK to KSK + ZSK and back ($A), one key tag" "$(v ekza$A) |" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) |"
    END=1
    roll "KSK + ZSK $A to $B, both pairs with one key tag" "$(v ekza$A) $(v ekzb$A) |" "$(v ekza$A) $(v ekzb$A) $(v ekza$B) $(v ekzb$B) |" "$(v ekza$B) $(v ekzb$B) |"
    roll "CSK $A to KSK + ZSK $B, the new pair with one key tag" "$KA |" "$KA $(v ekza$B) $(v ekzb$B) |" "$(v ekza$B) $(v ekzb$B) |"
    roll "two CSKs $A of one key tag to KSK + ZSK $B" "$(v ekka$A) $(v ekkb$A) |" "$(v ekka$A) $(v ekkb$A) $K2 $Z2 |" "$K2 $Z2 |"
    roll "CSK $A to KSK + ZSK $B, a ZSK published only with the CSK's key tag" "$(v ekza$A) | $(v ekzb$A)" "$(v ekza$A) $K2 $Z2 | $(v ekzb$A)" "$K2 $Z2 |"
    END=
}
SPAN=12
NSEC3="-3 - -H 0"
if [ -n "${KARIDNS_ROLLOVER_FULL:-}" ]; then
    for A in 13 15; do B=$((28 - A)); for DAYS in 1 4; do for CHG in 0 1; do for OPT in "" "$NSEC3" "$NSEC3 -A" "$NSEC3 --zonemd sha384" "--zonemd sha512"; do own; equal; done; done; done; done
else
    A=13; B=15; DAYS=4; CHG=1; OPT=$NSEC3; own; OPT=; equal
    A=15; B=13; DAYS=2; SPAN=6; END=1
    for OPT in "" "$NSEC3 -A" "--zonemd sha384" "$NSEC3 --zonemd sha384"; do
        roll "CSK $A to KSK + ZSK $B" "$(v ka$A) |" "$(v ka$A) $(v ka$B) $(v za$B) |" "$(v ka$B) $(v za$B) |"
    done
fi
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone through $CASES key rollovers ($RUNS signings${BIND:+, dnssec-verify})" || echo "[-] FAIL: karidns-signzone through $CASES key rollovers"
exit $FAILED

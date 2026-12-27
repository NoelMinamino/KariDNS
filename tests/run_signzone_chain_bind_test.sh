#!/bin/sh
# karidns-signzone against BIND 9.20 dnssec-signzone: what is done with the chain a signed zone already has (-3, -H, -A, -u), the chain of wildcard-like names.
#
# A zone is signed by BIND with NSEC, with NSEC3 (no salt, salt and iterations, opt-out, both) and with NSEC3 chains whose NSEC3 RRs were changed afterwards (the flags of the
# NSEC3 of the apex, of another NSEC3, an apex NSEC3 with other parameters or none, two NSEC3PARAMs).  Each of these is signed again by BIND and by karidns-signzone with
# the same chain options (none, -u, -3 -, -3 salt -H n, -A, -A -A, ...): the exit status, the first line of the message, the NSEC3PARAM and the flags of the NSEC3 RRs of the
# result must be BIND's.  The rule of BIND (set_nsec3params()): the parameters are those of the first NSEC3PARAM with SHA-1 and flags 0, in the order of the RRset; the opt-out
# state of the chain is the flags octet of the first NSEC3 RR at the hash of the apex, whatever else it says; without -A the chain is made again with those flags, with -A / -A -A
# the flags asked for must be the flags the chain has, or -u says to change them.  Also: a zone of names that look like wildcards (an apex wildcard, a wildcard under a
# delegation, a DNAME, an empty non-terminal, `*.*`, `*foo`, upper and lower case) has the chain BIND makes.
# SKIP (exit 0) without dnssec-signzone / dnssec-keygen; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen perl; do command -v $t >/dev/null 2>&1 || skip "$t not installed"; done
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d /tmp/kz_chain_bind.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
FAILED=0
NCASES=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
ZONE=example.com
K1=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ECDSAP256SHA256 key"
K2=$(dnssec-keygen -q -a ECDSAP256SHA256 -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ECDSAP256SHA256 key"
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
NOW=$(perl -e 'print time')
{ cat "$HERE/signzone/signzone_rich.zone"; for k in $K1 $K2; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $k.key | grep -v '^;'; done; } > in.zone
mk() { name=$1; shift; dnssec-signzone -q -o $ZONE -N keep -O full -f ex.$name -s $INC -e $EXP -j 0 "$@" in.zone $K1 $K2 >/dev/null 2>&1 || { echo "[-] FAIL: dnssec-signzone ($name)"; exit 1; }; }
mk nsec
mk n3a -3 -
mk n3b -3 AABB -H 2
mk n3o -3 - -A
mk n3bo -3 AABB -H 5 -A
# the NSEC3 RRs changed afterwards
perl -I"$HERE" -e '
use signzone_mutant qw(read_zone write_zone);
sub apex { my ($l) = @_; my ($n) = grep { $_->{t} eq "NSEC3" && $_->{d} =~ /NSEC3PARAM/ } @$l; return $n }
sub flags { my ($n, $v) = @_; my @f = split / /, $n->{d}; $f[1] = $v; $n->{d} = join " ", @f }
sub others { my ($l) = @_; return grep { $_->{t} eq "NSEC3" && $_->{d} !~ /NSEC3PARAM/ } @$l }
my %m = (
  "a-apex1"   => ["n3a", sub { flags(apex($_[0]), 1) }],
  "a-apex2"   => ["n3a", sub { flags(apex($_[0]), 2) }],
  "a-one1"    => ["n3a", sub { flags((others($_[0]))[0], 1) }],
  "o-apex0"   => ["n3o", sub { flags(apex($_[0]), 0) }],
  "o-one0"    => ["n3o", sub { flags((others($_[0]))[0], 0) }],
  "o-noapex"  => ["n3o", sub { my $a = apex($_[0]); @{$_[0]} = grep { $_ != $a } @{$_[0]} }],
  "a-apexsalt1" => ["n3a", sub { my @f = split / /, apex($_[0])->{d}; $f[3] = "AABB"; $f[1] = 1; apex($_[0])->{d} = join " ", @f }],
  "o-apexiter" => ["n3o", sub { my @f = split / /, apex($_[0])->{d}; $f[2] = 7; apex($_[0])->{d} = join " ", @f }],
  "a-apexdup1" => ["n3a", sub { my %c = %{ apex($_[0]) }; my @f = split / /, $c{d}; $f[2] = 1; $f[1] = 1; $c{d} = join " ", @f; push @{$_[0]}, \%c }],
  "a-params2" => ["n3a", sub { my ($p) = grep { $_->{t} eq "NSEC3PARAM" } @{$_[0]}; $p->{d} = "1 0 5 AABB"; push @{$_[0]}, { o => $p->{o}, ttl => 0, t => "NSEC3PARAM", d => "1 0 0 -" } }],
);
for my $k (sort keys %m) { my ($b, $c) = @{ $m{$k} }; my $l = read_zone("ex.$b"); $c->($l); write_zone("ex.m-$k", $l); }
' || { echo "[-] FAIL: the mutated chains"; exit 1; }
flagsof() { awk '$4=="NSEC3"{c[$6]++} END{for(k in c) printf "f%s:%d ",k,c[k]}' "$1" 2>/dev/null; }
paramof() { awk '$4=="NSEC3PARAM"{printf "%s/%s/%s ",$6,$7,$8}' "$1" 2>/dev/null; }
cmp_case() {            # EXISTING FLAGS...
    ex=$1; shift; fl="$*"
    rm -f b.out o.out
    dnssec-signzone -P -q -o $ZONE -N keep -O full -f b.out -s $INC -e $EXP -j 0 $fl ex.$ex $K1 $K2 >b.log 2>&1; br=$?
    "$SZ" sign -P -q -o $ZONE -N keep -O full -f o.out -s $INC -e $EXP --now $NOW $fl ex.$ex $K1 $K2 >o.log 2>&1; or=$?
    NCASES=$((NCASES + 1))
    if [ "$br" != "$or" ]; then fail "$ex [$fl]: BIND exits $br, we exit $or ($(grep -v warning b.log | head -1) / $(grep -v warning o.log | head -1))"; return; fi
    if [ "$br" != 0 ]; then
        bm=$(grep -v warning b.log | head -1 | sed 's/^dnssec-signzone: //'); om=$(grep -v warning o.log | head -1 | sed 's/^karidns-signzone: //')
        [ "$bm" = "$om" ] || fail "$ex [$fl]: BIND says \"$bm\", we say \"$om\""
        return
    fi
    bf="$(flagsof b.out)|$(paramof b.out)|$(awk '$4=="NSEC3"' b.out | wc -l)|$(awk '$4=="NSEC"' b.out | wc -l)"
    of="$(flagsof o.out)|$(paramof o.out)|$(awk '$4=="NSEC3"' o.out | wc -l)|$(awk '$4=="NSEC"' o.out | wc -l)"
    [ "$bf" = "$of" ] || fail "$ex [$fl]: the chain is BIND's \"$bf\", ours \"$of\""
}
for ex in nsec n3a n3b n3o n3bo m-a-apex1 m-a-apex2 m-a-one1 m-o-apex0 m-o-one0 m-o-noapex m-a-apexsalt1 m-o-apexiter m-a-apexdup1 m-a-params2; do
    for fl in "" "-u" "-3 -" "-3 AABB -H 2" "-3 - -A" "-3 - -A -A" "-3 AABB -H 5 -A" "-u -3 -" "-u -3 AABB -H 2" "-u -3 - -A" "-u -3 - -A -A" "-u -3 AABB -H 5 -A" "-3 - -A -A -u" "-u -3 - -H 1" "-3 ABC" "-3 XY"; do
        cmp_case $ex $fl
    done
done
[ $FAILED -eq 0 ] && pass "$NCASES re-signings of zones that have a chain: the exit status, the message, the parameters and the flags are BIND's"
# names that look like wildcards: the chain and the signatures (RFC 6605 ECDSA is random: the records and the signature headers are compared)
{ cat "$HERE/signzone/signzone_wild.zone"; for k in $K1 $K2; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $k.key | grep -v '^;'; done; } > wild.in
for fl in "" "-3 -" "-3 - -A" "-3 AABB -H 2" "-3 AABB -H 2 -A"; do
    dnssec-signzone -q -o $ZONE -N keep -O full -f wb.out -s $INC -e $EXP -j 0 $fl wild.in $K1 $K2 >wb.log 2>&1 || { fail "wild [$fl]: BIND failed: $(head -1 wb.log)"; continue; }
    "$SZ" sign -q -o $ZONE -N keep -O full -f wo.out -s $INC -e $EXP --now $NOW $fl wild.in $K1 $K2 >wo.log 2>&1 || { fail "wild [$fl]: we failed: $(head -1 wo.log)"; continue; }
    if out=$(perl "$HERE/signzone_compare.pl" wb.out wo.out 2>&1); then pass "wildcard names [$fl]: equal to BIND ($out)"; else fail "wildcard names [$fl]: differs from BIND"; echo "$out" | head -10; fi
done
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone chain rules are BIND's" || echo "[-] FAIL: karidns-signzone chain rules differ from BIND"
exit $FAILED

#!/bin/sh
# karidns-signzone verify against BIND 9.20 dnssec-verify on mutants of a signed zone (the default of the verifier is BIND's; --strict adds the checks of the RFCs).
#
# A zone is signed by dnssec-signzone three ways (NSEC, NSEC3, NSEC3 with opt-out) with Ed25519 keys.  tests/signzone_verify_mutants.pl changes records of it (a wrong
# bitmap, an RRSIG over glue, a revoked key that signs, a ZONEMD with a wrong digest, flags of the NSEC3 records, TTLs, wildcard expansions ...) and signs what it changed
# again with openssl (no BIND, no KariDNS), so the signatures are good.  Every mutant is given to `dnssec-verify` and to `karidns-signzone verify`: the verdicts must be the same.
# The mutants that BIND accepts and the RFCs do not must be refused by `verify --strict`.
# SKIP (exit 0) when BIND's tools or an openssl that signs Ed25519 (pkeyutl -rawin) are not installed; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-verify openssl perl; do
    command -v $t >/dev/null 2>&1 || skip "$t not installed"
done
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d /tmp/kz_verify_bind.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
openssl pkeyutl -help 2>&1 | grep -q rawin || skip "openssl pkeyutl has no -rawin"
ZONE=example.com
NOW=$(perl -e 'print time')
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
K1=$(dnssec-keygen -q -a ED25519 -f KSK -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
K2=$(dnssec-keygen -q -a ED25519 -K . $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
{ cat "$HERE/signzone/signzone_rich.zone"; for k in $K1 $K2; do sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' $k.key | grep -v '^;'; done; } > in.zone
for v in "nsec:" "nsec3:-3 -" "optout:-3 - -A"; do
    name=${v%%:*}; args=${v#*:}
    dnssec-signzone -q -o $ZONE -N keep -O full -f base.$name.out -s $INC -e $EXP -j 0 $args in.zone $K1 $K2 >/dev/null 2>&1 || { echo "[-] FAIL: dnssec-signzone ($name)"; exit 1; }
done
perl "$HERE/signzone_verify_mutants.pl" "$TMP" "$SZ" $INC $EXP $NOW
rc=$?
# Labels 0: a wildcard of the root ("*."; RFC 4034 section 3.1.3).  The RRSIG of "*. TXT" over the same TXT RRset of another name is the signature of its expansion (section 3.1.8.3): good
# at a name of one label and at a name of four long ones, and not good when the TXT is another one.
L=$(perl -e 'print "a" x 63')
RK=$(dnssec-keygen -q -a ED25519 -f KSK -K . . 2>/dev/null) || { echo "[-] FAIL: dnssec-keygen: no key for the root"; exit 1; }
{ printf '$TTL 300\n. IN SOA ns1. hm. 1 7200 3600 1209600 300\n. IN NS ns1.\nns1. IN A 192.0.2.1\n*. IN TXT "w"\nfoo. IN TXT "w"\n%s.%s.%s.com. IN TXT "w"\nother. IN TXT "o"\n' $L $L $L
  sed '/^;/d; s/ IN DNSKEY/ 300 IN DNSKEY/' $RK.key; } > root.in
dnssec-signzone -q -z -o . -N keep -O full -f root.s -s $INC -e $EXP -j 0 root.in $RK >/dev/null 2>&1 || { echo "[-] FAIL: dnssec-signzone (the root)"; exit 1; }
for c in "sanity 0 ^none" "expansion 0 ^(foo|a+[.]a+[.]a+[.]com)[.]" "wrong_txt 1 ^other[.]" "expansion_then_wrong 1 ^(a+[.]a+[.]a+[.]com|other)[.]"; do
    set -- $c
    perl -e 'my ($re, $f) = @ARGV; open my $h, "<", $f or die; my @l = <$h>; my ($w) = map { /RRSIG\s+(TXT .*)/ } grep { /^\*[.]\s/ } @l; $w =~ /^TXT \d+ 0 / or die "no RRSIG with Labels 0";
             for (@l) { s/RRSIG\s+TXT .*/RRSIG $w/ if /$re/; print }' "$3" root.s > root.$1 || { echo "[-] FAIL: root-$1"; rc=1; }
    dnssec-verify -z -o . root.$1 > root.b 2>&1; brc=$?
    "$SZ" verify -z -o . root.$1 > root.o 2>&1; orc=$?
    nb=$(grep -c "No correct ED25519 signature for" root.b); no=$(grep -c "No correct ED25519 signature for" root.o)
    if [ $brc = $2 ] && [ $orc = $2 ] && [ "$nb" = "$no" ]; then echo "  PASS: root-$1: exit $brc, $nb bad signature(s), as BIND"
    else echo "  FAIL: root-$1: BIND exits $brc ($nb bad signatures), we exit $orc ($no), $2 expected"; tail -3 root.o | cut -c1-200; rc=1; fi
done
[ $rc -eq 0 ] && echo "[+] PASS: karidns-signzone verify decides as BIND dnssec-verify does on the mutants" || echo "[-] FAIL: karidns-signzone verify differs from BIND on a mutant"
exit $rc

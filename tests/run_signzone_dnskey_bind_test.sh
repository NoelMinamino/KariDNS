#!/bin/sh
# karidns-signzone against BIND 9.20 on DNSKEYs of the zone that BIND cannot read, and on keys without a private key file.
#
# dnssec-signzone reads every DNSKEY of the zone of an algorithm it implements (5, 7, 8, 10, 13 to 16; dst_key_fromdns()) before it signs, in the canonical order of
# the RRset: one it cannot read stops it, whatever the mode is ("failed to load the zone keys: out of range" / "public key is invalid" / "crypto failure"); before that, with
# no key named or with -S, it says "dns_dnssec_keylistfromrdataset: error reading K....private: file not found" of each zone key whose private key is not in the key
# directory; a zone with keys of the RRset only (no private key) is signed with nothing and fails the check after the signing.  With an NSEC3 chain to make, a DNSKEY of
# RSAMD5, DSA or RSASHA1 stops it.  dnssec-verify skips a key it cannot read; a revoked KSK that is not self-signed is shown as dns_rdata_totext() writes it.
#
# The keys (tests/signzone_dnskey_cases.pl): RSA cut short, too long, of 511 / 512 / 4096 / 4097 bits, exponents 1, 2, 2^32 + 1, of 6 octets (RFC 3110 section 2); ECDSA
# of the wrong length or not on the curve (RFC 6605 section 4); EdDSA of the wrong length (RFC 8080 section 3); algorithms BIND does not read (18, 200, 1, 3); flags 0,
# protocol 2, SEP, REVOKE.  Each is put in a zone with two Ed25519 keys and signed by both tools in ten ways (key directory, key files, -x, -z, -S, -k, no private
# key, no private key with -P, -3, -P): the exit status, whether the zone is written, standard output and standard error (the program name taken away) must be BIND's,
# and a zone that is written must be BIND's byte for byte, with its dsset- file.  The signed zone with each key added (the DNSKEY RRset signed again with openssl,
# tests/signzone_mutant.pm) is given to dnssec-verify and to karidns-signzone verify, default, -x and -z: the same exit status and standard error.
# One difference is intended: BIND prints OpenSSL's errors with the place in its own source ("warning: EVP_PKEY_fromdata (opensslecdsa_link.c:238) failed (crypto
# failure)") before its message; those lines are not compared (docs/karidns-signzone.md).
# SKIP (exit 0) without dnssec-signzone / dnssec-keygen / dnssec-verify / openssl with pkeyutl -rawin; KARIDNS_REQUIRE_BIND_ORACLE=1 makes the SKIP a failure.

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
skip() {
    if [ -n "${KARIDNS_REQUIRE_BIND_ORACLE:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_BIND_ORACLE is set)"; exit 1; fi
    echo "SKIP: $1"; exit 0
}
for t in dnssec-signzone dnssec-keygen dnssec-verify openssl perl; do command -v $t >/dev/null 2>&1 || skip "$t not installed"; done
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d /tmp/kz_dnskey_bind.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
openssl pkeyutl -help 2>&1 | grep -q rawin || skip "openssl pkeyutl has no -rawin"
FAILED=0
NPASS=0
NLOAD=0
pass() { NPASS=$((NPASS + 1)); [ -n "${VERBOSE:-}" ] && echo "  PASS: $1"; return 0; }
fail() { echo "  FAIL: $1"; FAILED=1; }
ZONE=example.com
INC=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time - 86400))')
EXP=$(perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime(time + 30*86400))')
mkdir kd empty dsb dso v
KSK=$(dnssec-keygen -q -a ED25519 -f KSK -K kd $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
ZSK=$(dnssec-keygen -q -a ED25519 -K kd $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ED25519 key"
K13=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -K empty $ZONE 2>/dev/null) || skip "dnssec-keygen cannot make an ECDSAP256SHA256 key"
K13B64=$(grep -v '^;' empty/$K13.key | sed 's/.* DNSKEY [0-9]* 3 13 //; s/ //g')
rm -f empty/$K13.*
NOW=$(($(perl -e 'print time') + 2))          # (the keys are published and active from the second they were made)
perl "$HERE/signzone_dnskey_cases.pl" cases > cases || { echo "[-] FAIL: signzone_dnskey_cases.pl"; exit 1; }
HEAD='$ORIGIN example.com.
$TTL 300
@ IN SOA ns1 hm 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.2'

# what a tool printed, as compared: the program name and the output file name taken away; BIND's OpenSSL error lines (the place in its source) left out, and our line for an
# ML-DSA-44 key without its private key (BIND 9.20 does not read algorithm 18 and has no such line)
clean() { sed -e 's/^dnssec-signzone: //; s/^karidns-signzone: //; s/^dnssec-verify: //' -e "s|^$2\$|OUTPUT|" "$1" | grep -v -e '^warning: [A-Za-z_0-9]* ([a-z_0-9]*\.c:[0-9]*) failed (' -e '^warning: dns_dnssec_keylistfromrdataset: error reading K[^ ]*+018+' ; }

# NAME ZONE OPTIONS ARGS...: sign with both, compare
n=0
same() {
    tn=$1; z=$2; opts=$3; shift 3
    n=$((n + 1))
    rm -f b.out o.out dsb/* dso/*
    dnssec-signzone -q -o $ZONE -N keep -d dsb -f b.out -s $INC -e $EXP -j 0 $opts $z "$@" >b.so 2>b.se; brc=$?
    "$SZ" sign -q -o $ZONE -N keep -d dso -f o.out -s $INC -e $EXP --now $NOW $opts $z "$@" >o.so 2>o.se; orc=$?
    bw=no; [ -s b.out ] && bw=yes
    ow=no; [ -s o.out ] && ow=yes
    if [ $brc -ne $orc ] || [ $bw != $ow ]; then
        fail "$tn: BIND exits $brc (zone written: $bw), we exit $orc (zone written: $ow): $(head -c 300 b.se | tr '\n' '|') / $(head -c 300 o.se | tr '\n' '|')"; return
    fi
    clean b.se b.out > b.se.c; clean o.se o.out > o.se.c
    clean b.so b.out > b.so.c; clean o.so o.out > o.so.c
    if ! cmp -s b.se.c o.se.c || ! cmp -s b.so.c o.so.c; then
        fail "$tn: the messages differ (exit $brc)"; diff b.se.c o.se.c | head -6 | cut -c1-200; diff b.so.c o.so.c | head -4 | cut -c1-200; return
    fi
    if [ $bw = yes ]; then
        grep -v '^;' b.out > b.out.t; grep -v '^;' o.out > o.out.t
        cmp -s b.out.t o.out.t || { fail "$tn: the zone differs from BIND"; diff b.out.t o.out.t | head -6 | cut -c1-200; return; }
        if [ -f dsb/dsset-$ZONE. ] || [ -f dso/dsset-$ZONE. ]; then
            cmp -s dsb/dsset-$ZONE. dso/dsset-$ZONE. || { fail "$tn: the dsset- file differs from BIND"; diff dsb/dsset-$ZONE. dso/dsset-$ZONE. | head -4 | cut -c1-200; return; }
        fi
    fi
    case $tn in mldsa_10.nokeys) grep -q '+018+[0-9]*\.private: file not found' o.se || { fail "$tn: the ML-DSA-44 key without its private key is not named"; return; } ;; esac
    grep -q "failed to load the zone keys" b.se.c && NLOAD=$((NLOAD + 1))
    pass "$tn: exit $brc, as BIND ($(head -1 b.se.c))"
}

while read name rest; do
    {
        printf '%s\n' "$HEAD"; grep -v '^;' kd/$KSK.key; grep -v '^;' kd/$ZSK.key
        set -- $rest
        while [ $# -ge 4 ]; do echo "@ IN DNSKEY $1 $2 $3 $4"; shift 4; done
    } > z.$name
    same $name.dir z.$name "-K kd"
    same $name.files z.$name "" kd/$KSK kd/$ZSK
    same $name.x z.$name "-x -K kd"
    same $name.z z.$name "-z -K kd"
    same $name.S z.$name "-S -K kd"
    same $name.k z.$name "-k kd/$KSK" kd/$ZSK
    same $name.nokeys z.$name "-K empty"
    same $name.nokeys_P z.$name "-P -K empty"
    same $name.nsec3 z.$name "-3 - -K kd"
    same $name.P z.$name "-P" kd/$KSK kd/$ZSK
done < cases
# the zone with the two keys only: no private key, with and without -P
{ printf '%s\n' "$HEAD"; grep -v '^;' kd/$KSK.key; grep -v '^;' kd/$ZSK.key; } > z.plain
same plain.nokeys z.plain "-K empty"
same plain.nokeys_P z.plain "-P -K empty"

# dnssec-verify: the zone BIND signed, with the key added and the DNSKEY RRset signed again (openssl); a revoked KSK that does not sign the RRset: an ECDSA key (its text
# has a space after 56 characters), a key whose text is 1024 characters (it fits) and 1028 characters (BIND: "dns_rdata_totext: ran out of space")
cp kd/$KSK.* kd/$ZSK.* v/
dnssec-signzone -q -O full -o $ZONE -N keep -f v/base.out -s $INC -e $EXP -j 0 z.plain kd/$KSK kd/$ZSK >/dev/null 2>&1 || { echo "[-] FAIL: dnssec-signzone did not sign the base zone"; exit 1; }
cp cases vcases
echo "revoked_ecdsa 385 3 13 $K13B64" >> vcases
perl -MMIME::Base64 -e 'print "revoked_1024 33153 3 15 ", encode_base64("\0" x 747, ""), "\nrevoked_1028 33153 3 15 ", encode_base64("\0" x 748, ""), "\n"' >> vcases
perl "$HERE/signzone_dnskey_cases.pl" mutants v vcases || { echo "[-] FAIL: the mutants were not made"; exit 1; }
nv=0
while read name rest; do
    for m in "default:" "x:-x" "z:-z"; do
        id=${m%%:*}; o=${m#*:}
        nv=$((nv + 1))
        dnssec-verify -q $o -o $ZONE v/v.$name >/dev/null 2>vb.se; brc=$?
        "$SZ" verify -q $o -o $ZONE --now $NOW v/v.$name >/dev/null 2>vo.se; orc=$?
        clean vb.se - > vb.se.c; clean vo.se - > vo.se.c
        if [ $brc -ne $orc ]; then fail "verify $name $id: BIND exits $brc, we exit $orc: $(head -c 200 vb.se.c | tr '\n' '|') / $(head -c 200 vo.se.c | tr '\n' '|')"
        elif ! cmp -s vb.se.c vo.se.c; then fail "verify $name $id: the messages differ"; diff vb.se.c vo.se.c | head -6 | cut -c1-200
        else pass "verify $name $id: exit $brc, as BIND"; fi
        case $name.$id in
        revoked_ecdsa.default|revoked_1024.default) grep -q "^revoked KSK is not self signed:" vb.se.c || fail "verify $name: BIND did not say the revoked KSK is not self-signed";;
        revoked_1028.default) grep -qx "dns_rdata_totext: ran out of space" vb.se.c || fail "verify $name: BIND did not run out of space";;
        esac
    done
done < vcases
echo "  ($n signings and $nv verifications compared, $NPASS the same as BIND; $NLOAD signings stopped by a DNSKEY BIND cannot read)"
[ $NLOAD -ge 100 ] || fail "only $NLOAD signings were stopped by a DNSKEY: the keys of the test are not what BIND refuses"
[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone reads the DNSKEYs of the zone as BIND 9.20 does" || echo "[-] FAIL: karidns-signzone differs from BIND on a DNSKEY of the zone"
exit $FAILED

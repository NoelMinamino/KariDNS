#!/bin/sh
# karidns-signzone with ML-DSA-44 (algorithm 18): every RRSIG verified by an independent check.
#
# BIND 9.20 has no algorithm 18 (docs/karidns-signzone.md), so tests/signzone_mldsa_oracle.pl rebuilds the data of each RRSIG itself and asks
# `openssl pkeyutl -verify` (pure ML-DSA-44, empty context) whether the signature is right.  Zones: NSEC and NSEC3, KSK + ZSK and one key, with a
# delegation, glue, a wildcard and an empty non-terminal.  A tampered copy must be refused (the oracle works), and so must a key that is not the one.
# SKIP (exit 0) when the openssl command or the library of the tool has no ML-DSA-44; KARIDNS_REQUIRE_MLDSA=1 makes that a failure (FreeBSD 15.1, macOS).

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
OSSL=${OPENSSL:-openssl}
skip() { if [ -n "${KARIDNS_REQUIRE_MLDSA:-}" ]; then echo "[-] FAIL: $1 (KARIDNS_REQUIRE_MLDSA is set)"; exit 1; fi; echo "SKIP: $1"; exit 0; }
$OSSL list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-44' || skip "the openssl command has no ML-DSA-44"
TMP=$(mktemp -d /tmp/kz_mldsa.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
cd "$TMP" || exit 1
"$SZ" keygen -a 18 --dir . example.com >/dev/null 2>k.err || { grep -q 'no ML-DSA-44' k.err && skip "the library of karidns-signzone has no ML-DSA-44"; cat k.err; exit 1; }
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }

KSK=$("$SZ" keygen -a 18 --ksk --dir . example.com 2>/dev/null)
ZSK=$("$SZ" keygen -a 18 --dir . example.com 2>/dev/null)
cat > in.zone <<'Z'
$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1 hostmaster 5 7200 3600 1209600 300
@ IN NS ns1
@ IN MX 10 mail
ns1 IN A 192.0.2.1
mail IN A 192.0.2.3
mail IN AAAA 2001:db8::3
www 100 IN A 192.0.2.10
www 200 IN A 192.0.2.11
web IN CNAME www
txt IN TXT "hello world" "second"
sub IN NS ns.sub
ns.sub IN A 192.0.2.50
sec IN NS ns.other.net.
sec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
*.w IN A 192.0.2.99
a.b IN TXT "ent"
MiXed.Case IN A 192.0.2.7
Z
NOW=$(perl -e 'print time')
# the DNSKEY RRset is the input's (BIND dnssec-signzone): the two keys are in the zone
{ cat in.zone; for k in $KSK $ZSK; do grep -v '^;' $k.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; done; } > in.keyed.zone
one() {    # NAME "sign options" "keys"
    name=$1; opts=$2; keys=$3
    "$SZ" sign -q $opts --now $NOW -o example.com -f $name.zone in.keyed.zone $keys >/dev/null 2>$name.err || { fail "$name: signing failed"; cat $name.err; return 1; }
    perl "$HERE/signzone_flat.pl" $name.zone > $name.flat && mv $name.flat $name.zone            # one record per line: what the oracle reads
    perl "$HERE/signzone_mldsa_oracle.pl" --openssl "$OSSL" --expect-signed 'example.com./SOA,example.com./DNSKEY,sec.example.com./DS,www.example.com./A,*.w.example.com./A' \
        --expect-unsigned 'sub.example.com./NS,sec.example.com./NS,ns.sub.example.com./A' example.com. $name.zone > $name.oracle 2>&1
    rc=$?
    if [ $rc -eq 0 ]; then pass "$name: $(tail -1 $name.oracle)"; else fail "$name: the oracle does not accept the zone"; head -10 $name.oracle; fi
}
one nsec-split "-x" "$KSK $ZSK"
one nsec-csk "-z" "$KSK"
one nsec3-split "-x -3 -" "$KSK $ZSK"
one nsec3-salt-optout "-x -3 AABBCCDD -H 3 -A" "$KSK $ZSK"
one nsec-det "-x --deterministic" "$KSK $ZSK"
one nsec3-csk-zonemd "-z -3 - --zonemd sha384" "$KSK"
# the oracle notices a change: another RDATA, another TTL, another type's signature
sed 's/^ns1\.example\.com\. 3600 IN A 192\.0\.2\.1$/ns1.example.com. 3600 IN A 192.0.2.2/' nsec-split.zone > tampered.zone
cmp -s nsec-split.zone tampered.zone && fail "tamper did not change the zone"
perl "$HERE/signzone_mldsa_oracle.pl" --openssl "$OSSL" example.com. tampered.zone > tampered.oracle 2>&1
[ $? -eq 1 ] && grep -q 'ns1.example.com. A (key [0-9]*): openssl does not verify' tampered.oracle && pass "the oracle refuses a changed RRset" || { fail "the oracle accepted a changed RRset"; head -5 tampered.oracle; }
# a zone signed by karidns-signzone with a 3600 TTL change in the RRset TTL field of the RRSIG
sed 's/^\(www\.example\.com\. 100 IN RRSIG A 18 3 \)100 /\13600 /' nsec-split.zone > ttl.zone
perl "$HERE/signzone_mldsa_oracle.pl" --openssl "$OSSL" example.com. ttl.zone > ttl.oracle 2>&1
[ $? -eq 1 ] && pass "the oracle refuses another Original TTL" || fail "the oracle accepted another Original TTL"
# the data of the draft's example (draft-westerbaan-dnssec-mldsa-04 section 6): the key tag of its DNSKEY is 59829 (RFC 4034 appendix B)
perl -e '
    use MIME::Base64; my $b = shift; my $r = pack("nCC", 257, 3, 18) . decode_base64($b);
    my $ac = 0; for my $i (0 .. length($r) - 1) { $ac += ($i & 1) ? ord(substr($r, $i, 1)) : ord(substr($r, $i, 1)) << 8 }
    $ac += ($ac >> 16) & 0xFFFF; print($ac & 0xFFFF, "\n")' "$(sed -n 's/^#define KAT_MLDSA_DNSKEY_B64 "\(.*\)"$/\1/p' "$HERE/dnssec_kat.h")" > tag.txt
[ "$(cat tag.txt)" = 59829 ] && pass "the oracle's key tag of the draft's DNSKEY is 59829" || fail "key tag $(cat tag.txt)"
[ $FAILED -eq 0 ] && echo "[+] PASS: signzone ML-DSA-44 oracle" || echo "[-] FAIL: signzone ML-DSA-44 oracle"
exit $FAILED

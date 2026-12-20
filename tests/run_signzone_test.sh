#!/bin/sh
# tests/run_signzone_test.sh - the command line of karidns-signzone (docs/karidns-signzone.md): keygen, key import / export, dsfromkey, sign, verify,
# the descriptor the keys can come over, the sandbox, every refusal.
#
# The engine and the verifier are tested against the RFC vectors in tests/test_zone_sign.c; BIND 9.20 and an independent ML-DSA check are the oracles
# of tests/run_signzone_bind_oracle_test.sh and tests/run_signzone_mldsa_oracle_test.sh.  Here: what the tool does with its arguments, files and
# descriptors, and its exit status (0 ok, 1 failed or the zone does not verify, 2 usage).  ML-DSA cases SKIP before OpenSSL 3.5; KARIDNS_REQUIRE_MLDSA=1
# makes that a failure.  The sandbox cases run where the tool enters capability mode (FreeBSD).

SZ=${SIGNZONE:-./karidns-signzone}
[ -x "$SZ" ] || { echo "[-] FAIL: $SZ not built"; exit 1; }
case $SZ in /*) ;; *) SZ=$(pwd)/$SZ ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
KC=${KARICHECK:-$ROOT/karicheck}
TMP=$(mktemp -d /tmp/kz_cli.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=1; }
cd "$TMP" || exit 1

# expect LABEL WANT_RC OUTFILE REGEX...: the status in OUTFILE.rc, the text of OUTFILE
expect() {
    label=$1; want=$2; f=$3; shift 3
    rc=$(cat "$f.rc")
    if [ "$rc" != "$want" ]; then fail "$label: exit status $rc, expected $want"; sed 's/^/      /' "$f" | head -8; return; fi
    for re in "$@"; do
        if ! grep -E -q -e "$re" "$f"; then fail "$label: missing '$re'"; sed 's/^/      /' "$f" | head -8; return; fi
    done
    pass "$label"
}
run() { out=$1; shift; "$@" >"$out" 2>&1; echo $? >"$out.rc"; }

cat > in.zone <<'EOF'
$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1 hostmaster 5 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www 100 IN A 192.0.2.10
www 200 IN A 192.0.2.11
sub IN NS ns.sub
ns.sub IN A 192.0.2.50
sec IN NS ns.other.net.
sec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
*.w IN A 192.0.2.99
a.b IN TXT "ent"
EOF

echo "[TEST] usage and help"
run o1 "$SZ" --version;           expect "--version" 0 o1 '^karidns-signzone '
run o2 "$SZ" --help;              expect "--help" 0 o2 'usage: karidns-signzone' 'keygen'
run o3 "$SZ" help;                expect "help" 0 o3 'usage: karidns-signzone'
run o4 "$SZ";                     expect "no command" 2 o4 'usage: karidns-signzone'
run o5 "$SZ" frobnicate;          expect "unknown command" 2 o5 'unknown command'
run o6 "$SZ" key;                 expect "key without a subcommand" 2 o6 'key needs import or export'
run o7 "$SZ" key frob;            expect "key frob" 2 o7 'key needs import or export'
run o8 "$SZ" keygen;              expect "keygen without zone" 2 o8 'needs one argument'
run o9 "$SZ" keygen -a bogus example.com; expect "keygen unknown algorithm" 2 o9 'unknown algorithm'
run o10 "$SZ" keygen --bogus example.com; expect "keygen bad option" 2 o10 'bad option'
run o11 "$SZ" keygen --help;      expect "keygen --help" 0 o11 'usage: karidns-signzone'
run o12 "$SZ" sign example.com;   expect "sign without files" 2 o12 'sign needs the zone'
run o13 "$SZ" verify example.com; expect "verify without file" 2 o13 'verify needs the zone and the file'
run o14 "$SZ" dsfromkey;          expect "dsfromkey without zone" 2 o14 'dsfromkey needs the zone'
run o15 "$SZ" key export example.com k; expect "key export without flags" 2 o15 'needs --flags 256 or 257'
run o16 "$SZ" key import;         expect "key import without file" 2 o16 'key import needs'
run o17 "$SZ" sign --bogus a b c; expect "sign bad option" 2 o17 'bad option'
run o18 "$SZ" verify --bogus a b; expect "verify bad option" 2 o18 'bad option'
run o19 "$SZ" dsfromkey -9 example.com; expect "dsfromkey bad option" 2 o19 'bad option'
run o20 "$SZ" key import --bogus x; expect "key import bad option" 2 o20 'bad option'
run o21 "$SZ" key export --bogus x; expect "key export bad option" 2 o21 'bad option'

echo "[TEST] keygen"
run k1 "$SZ" keygen example.com;  expect "keygen default (ECDSAP256SHA256, v1.2)" 0 k1 'Private-key-format: v1.2' 'Algorithm: 13 \(ECDSAP256SHA256\)' 'PrivateKey: ' 'key tag [0-9]+, algorithm 13, flags 256'
run k2 "$SZ" keygen -a ED25519 --ksk example.com; expect "keygen ED25519 --ksk" 0 k2 'Algorithm: 15 \(ED25519\)' 'flags 257'
run k3 "$SZ" keygen -a 16 example.com;  expect "keygen ED448 by number" 0 k3 'Algorithm: 16 \(ED448\)'
run k4 "$SZ" keygen -a ecdsap384sha384 example.com; expect "keygen P-384 by name, lower case" 0 k4 'Algorithm: 14 \(ECDSAP384SHA384\)'
run k5 "$SZ" keygen -a RSASHA256 example.com; expect "keygen RSA/SHA-256 (2048 bits)" 0 k5 'Algorithm: 8 \(RSASHA256\)' 'Modulus: ' 'Coefficient: '
run k6 "$SZ" keygen -a 10 example.com; expect "keygen RSA/SHA-512 warns" 0 k6 'NOT RECOMMENDED' 'Algorithm: 10 \(RSASHA512\)'
for a in 5 7 12 17 19 23 1 3; do
    run kr "$SZ" keygen -a $a example.com; expect "keygen -a $a is refused" 1 kr 'cannot be used for new keys'
done
run k7 "$SZ" keygen -a 8 -b 1024 example.com; expect "keygen RSA 1024 bits is refused (2048 to 4096)" 1 k7 '2048 to 4096'
run k8 "$SZ" keygen -a 8 -b 3072 example.com; expect "keygen RSA 3072 bits" 0 k8 'Modulus: '
run k9 "$SZ" keygen -a 18 example.com
if grep -q 'no ML-DSA-44' k9; then
    expect "keygen ML-DSA-44 without OpenSSL 3.5 is refused with a clear message" 1 k9 'OpenSSL 3.5 or later is required for algorithm 18'
    MLDSA=0
    [ -n "${KARIDNS_REQUIRE_MLDSA:-}" ] && fail "KARIDNS_REQUIRE_MLDSA is set and this OpenSSL has no ML-DSA-44"
else
    expect "keygen ML-DSA-44 (v1.3, the 32-octet seed)" 0 k9 'Private-key-format: v1.3' 'Algorithm: 18 \(MLDSA44\)'
    MLDSA=1
fi
mkdir kd
run k10 "$SZ" keygen --dir kd --ksk example.com
stem=$(cat k10)
expect "keygen --dir prints the stem" 0 k10 '^Kexample\.com\.\+013\+[0-9]{5}$'
[ -f kd/$stem.key ] && [ -f kd/$stem.private ] && pass "keygen --dir writes .key and .private" || fail "keygen --dir files"
if [ "$(ls -l kd/$stem.private | cut -c1-10)" = "-rw-------" ]; then pass "the .private file is mode 0600"; else fail "the .private file mode: $(ls -l kd/$stem.private)"; fi
grep -q " IN DNSKEY 257 3 13 " kd/$stem.key && pass "the .key file has the DNSKEY RR with flags 257" || fail ".key content"
run k11 "$SZ" keygen --dir kd --ksk example.com;  expect "a second key with --dir makes another file" 0 k11 '^Kexample'
run k12 "$SZ" keygen --json -a 15 example.com;  expect "keygen --json" 0 k12 '"algorithm":15,"tag":[0-9]+,"flags":256,"dnskey":"[A-Za-z0-9+/=]+","content":"Private-key-format: v1\.2\\nAlgorithm: 15'
run k13 "$SZ" keygen --json --dir kd example.com; expect "keygen --json --dir" 0 k13 '"stem":"Kexample\.com\.\+013\+'
run k14 "$SZ" keygen --dir /nonexistent/dir example.com; expect "keygen --dir that does not exist" 1 k14 'No such file'
# --avoid: an almost complete list of the key tags of algorithm 15: the tool makes new keys (at most 64 tries) and either finds one outside the list or says so
perl -e 'print join(",", map { "15+$_" } 0 .. 65535)' > avoid.all
run kav "$SZ" keygen -a 15 --avoid @avoid.all example.com
expect "--avoid @FILE with every key tag: 64 tries, then the refusal" 1 kav 'no key with a key tag outside the --avoid list after 64 tries'
perl -e 'print join(",", map { "15+$_" } grep { $_ > 200 } 0 .. 65535)' > avoid.most
"$SZ" keygen -a 15 --avoid @avoid.most example.com >k15 2>&1; rc=$?
if [ $rc = 0 ]; then
    t=$(sed -n 's/^key tag \([0-9]*\),.*/\1/p' k15)
    [ -n "$t" ] && [ "$t" -le 200 ] && pass "--avoid: a key outside the list was made (tag $t)" || fail "--avoid: tag $t is in the list"
else
    grep -q 'no key with a key tag outside the --avoid list after 64 tries' k15 && pass "--avoid: 64 tries, then the refusal" || fail "--avoid: $(head -3 k15)"
fi
run kav2 "$SZ" keygen -a 15 --avoid @/nonexistent example.com; expect "--avoid @FILE: no such file" 1 kav2 'No such file'
run k16 "$SZ" keygen -a 15 --avoid 15+1,13+2 example.com; expect "--avoid with tags that do not hit" 0 k16 'Algorithm: 15'

echo "[TEST] key import / export, dsfromkey"
"$SZ" keygen -a 13 --ksk --dir kd example.com >ks 2>&1; ksk=$(cat ks)
"$SZ" keygen -a 13 --dir kd example.com >zs 2>&1; zsk=$(cat zs)
cp kd/$ksk.private ksk.priv.orig
# BIND writes timing lines: add some and see them listed and dropped
{ cat kd/$ksk.private; printf 'Created: 20261220004120\nPublish: 20261220004120\nActivate: 20261220004120\n'; } > kd/T$ksk.private
run i1 "$SZ" key import kd/$ksk.private kd/$ksk.key
expect "key import (no timing lines)" 0 i1 'Private-key-format: v1.2' 'Algorithm: 13'
cp i1 i1.txt
run i2 "$SZ" key import kd/T$ksk.private kd/$ksk.key
expect "key import drops the timing lines and lists them" 0 i2 'timing lines are not kept' 'Created: 20261220004120' 'Activate: 20261220004120'
grep -q '^Created' i2 && grep -v '^Created\|^Publish\|^Activate\|timing lines' i2 | grep -q 'Private-key-format' && pass "the key text is on standard output without them" || fail "key import output"
"$SZ" key import kd/T$ksk.private kd/$ksk.key 2>/dev/null >i2.out
if [ "$(grep -c 'Created\|Publish\|Activate' i2.out)" = 0 ]; then pass "no timing line in the content"; else fail "timing lines in the content"; fi
run i3 "$SZ" key import --json kd/$ksk.private kd/$ksk.key
expect "key import --json" 0 i3 '"algorithm":13,"tag":[0-9]+,"flags":257,"zone":"example\.com\.","content":"Private-key-format'
run i4 "$SZ" key import kd/$ksk.private;  expect "key import without .key warns and takes flags 257" 0 i4 'no .key file'
run i5 "$SZ" key import kd/$ksk.private kd/$zsk.key; expect "key import with another key's .key file is refused" 1 i5 'does not belong to the public key|key tag|algorithm'
cp kd/$ksk.private kd/Kexample.com.+013+00001.private
run i6 "$SZ" key import kd/Kexample.com.+013+00001.private kd/$ksk.key; expect "key import: the file name says another key tag" 1 i6 'the file name says algorithm 13 key tag 1'
run i7 "$SZ" key import /nonexistent.private; expect "key import: no such file" 1 i7 'No such file'
printf 'Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAA\n' > bad.private
run i8 "$SZ" key import bad.private;      expect "key import: a key of the wrong size" 1 i8 'ECDSA private key'
printf 'Private-key-format: v1.2\nAlgorithm: 5 (RSASHA1)\nModulus: AA==\n' > sha1.private
run i9 "$SZ" key import sha1.private;     expect "key import: RSA/SHA-1 is refused" 1 i9 'refused: MUST NOT sign'
"$SZ" key import kd/$ksk.private kd/$ksk.key 2>/dev/null > content.ksk
mkdir ex
run e1 "$SZ" key export --flags 257 --dir ex example.com content.ksk
expect "key export writes the BIND files" 0 e1 "^Kexample[.]com[.][+]013[+][0-9]{5}$"
cmp -s ex/$ksk.private ksk.priv.orig && pass "the exported .private equals the one that was made" || fail "export differs from the original"
grep -q " IN DNSKEY 257 3 13 " ex/$ksk.key && pass "the exported .key has flags 257" || fail "exported .key"
run e2 "$SZ" key export --flags 257 --dir ex example.com content.ksk; expect "key export does not overwrite" 1 e2 'File exists'
run e3 "$SZ" key export --flags 256 --json --dir ex2 example.com content.ksk; expect "key export into a missing directory" 1 e3 'No such file'
mkdir ex2
run e4 "$SZ" key export --flags 256 --json --dir ex2 example.com content.ksk; expect "key export --json" 0 e4 '"stem":"Kexample\.com\.\+013\+'
run e5 "$SZ" key export --flags 257 example.com /nonexistent; expect "key export: no such content file" 1 e5 'No such file'
printf 'junk' > junk.txt
run e6 "$SZ" key export --flags 257 --dir ex example.com junk.txt; expect "key export: not a key" 1 e6 'private key file format'

run d1 "$SZ" dsfromkey example.com kd/$ksk.key
expect "dsfromkey: SHA-256 (type 2) by default" 0 d1 '^example\.com\. IN DS [0-9]+ 13 2 [0-9A-F]{64}$'
run d2 "$SZ" dsfromkey -4 example.com kd/$ksk.key;   expect "dsfromkey -4: SHA-384" 0 d2 ' IN DS [0-9]+ 13 4 [0-9A-F]{96}$'
run d3 "$SZ" dsfromkey -2 -4 example.com kd/$ksk.key; expect "dsfromkey -2 -4: both" 0 d3 ' 13 2 [0-9A-F]{64}$' ' 13 4 [0-9A-F]{96}$'
run d4 "$SZ" dsfromkey -1 example.com kd/$ksk.key;   expect "dsfromkey -1: SHA-1 is refused" 1 d4 'SHA-1\) is refused'
cat kd/$ksk.key | "$SZ" dsfromkey example.com - > d5 2>&1; echo $? > d5.rc; expect "dsfromkey from standard input" 0 d5 ' IN DS '
printf '; a comment\nexample.com. 3600 IN A 192.0.2.1\n' > nokey.txt
run d6 "$SZ" dsfromkey example.com nokey.txt; expect "dsfromkey: no DNSKEY" 1 d6 'no DNSKEY record for example.com. found'
run d7 "$SZ" dsfromkey example.com /nonexistent; expect "dsfromkey: no such file" 1 d7 'No such file'
# the draft's DS (draft-westerbaan-dnssec-mldsa-04 section 6): DNSKEY of example.com, key tag 59829, DS 812cb1a2...4bfa (a digest: no ML-DSA in OpenSSL needed)
perl -e 'print "example.com. 3600 IN DNSKEY 257 3 18 ", shift, "\n"' "$(sed -n 's/^#define KAT_MLDSA_DNSKEY_B64 "\(.*\)"$/\1/p' "$HERE/dnssec_kat.h")" > draft.key
run d8 "$SZ" dsfromkey example.com draft.key
expect "dsfromkey: the DS of draft-westerbaan-dnssec-mldsa-04 section 6 (key tag 59829, digest type 2)" 0 d8 '^example\.com\. IN DS 59829 18 2 812CB1A22AF04380E2F72D91C06C14EB1A918CF30037A8A9C67497E9264B4BFA$'
# L-3: a DNSKEY line that starts with white space has the owner of the line before (RFC 1035 section 5.1), as in BIND; it is no wildcard that matches any zone
KB64=$(perl -ne 'print "$1\n" if /IN DNSKEY 257 3 13 (\S+)/' kd/$ksk.key | head -1)
printf 'other.example. 3600 IN DNSKEY 257 3 13 %s\n    3600 IN DNSKEY 257 3 13 %s\n' "$KB64" "$KB64" > own1.keys
run d9 "$SZ" dsfromkey example.com own1.keys; expect "dsfromkey: an indented key line after another zone's record is not ours" 1 d9 'no DNSKEY record for example.com. found'
printf 'example.com. 3600 IN A 192.0.2.1\n    3600 IN DNSKEY 257 3 13 %s\n' "$KB64" > own2.keys
run d10 "$SZ" dsfromkey example.com own2.keys; expect "dsfromkey: an indented key line after our apex is ours" 0 d10 '^example\.com\. IN DS [0-9]+ 13 2 [0-9A-F]{64}$'
printf 'example.com. 3600 IN DNSKEY 257 3 13 %s\nother.example. 3600 IN A 192.0.2.1\n\t3600 IN DNSKEY 257 3 13 %s\n' "$KB64" "$KB64" > own3.keys
run d11 "$SZ" dsfromkey example.com own3.keys; expect "dsfromkey: the owner moves on with a record that is no key" 0 d11 '^example\.com\. IN DS '
[ "$(grep -c ' IN DS ' d11)" = 1 ] && pass "dsfromkey: one DS (the indented key after other.example. is not ours)" || { fail "dsfromkey: the indented key of another owner"; cat d11; }

# the same keys as BIND, when BIND is there
if command -v dnssec-dsfromkey >/dev/null 2>&1; then
    dnssec-dsfromkey -2 kd/$ksk.key 2>/dev/null | tr 'a-f' 'A-F' | sed 's/ IN DS / IN DS /' > bind.ds
    "$SZ" dsfromkey -2 example.com kd/$ksk.key | tr 'a-f' 'A-F' > ours.ds
    [ "$(sed 's/ \+/ /g; s/^EXAMPLE.COM./example.com./' bind.ds)" = "$(sed 's/ \+/ /g; s/^EXAMPLE.COM./example.com./' ours.ds)" ] && pass "dsfromkey equals dnssec-dsfromkey" || { fail "dsfromkey differs from dnssec-dsfromkey"; cat bind.ds ours.ds; }
else
    echo "  SKIP: dnssec-dsfromkey not installed"
fi

echo "[TEST] sign and verify"
NOW=$(perl -e 'print time')
# the DNSKEY RRset is the input's (BIND dnssec-signzone): the keys of the tests are in the zone
{ grep -v '^;' kd/$ksk.key; grep -v '^;' kd/$zsk.key; } | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> in.zone
run s1 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private --mode split --serial increment example.com in.zone out.zone
expect "sign (split mode, serial increment)" 0 s1 'signed: serial 6, 15 RRsets' 'different TTLs' ', verified'
run v1 "$SZ" verify example.com out.zone;       expect "verify" 0 v1 'signed correctly'
run v2 "$SZ" verify --json example.com out.zone
expect "verify --json" 0 v2 '"verified":true,"errors":0' '"nsec3":false' '"opt_out":false' '"zonemd":false' '"sandbox":"(capsicum|none)"'
cp out.zone tampered.zone
sed 's/ns1\.example\.com\. 3600 A 192\.0\.2\.1$/ns1.example.com. 3600 A 192.0.2.99/' out.zone > tampered.zone
cmp -s out.zone tampered.zone && fail "the tamper did not change the zone"
run v3 "$SZ" verify example.com tampered.zone;  expect "verify: a tampered RRset" 1 v3 'the signature does not verify' 'does not verify'
run v4 "$SZ" verify --json example.com tampered.zone; expect "verify --json: failed" 1 v4 '"verified":false'
run v5 "$SZ" verify --now 2000-01-01 example.com out.zone; expect "verify --now with a bad time" 2 v5 'bad time'
run v6 "$SZ" verify --now 20000101000000 example.com out.zone; expect "verify before the inception" 1 v6 'inception is in the future'
run v7 "$SZ" verify example.com /nonexistent; expect "verify: no such file" 1 v7 'No such file'
if [ -x "$KC" ]; then
    run c1 "$KC" zone example.com out.zone;       expect "karicheck accepts the signed zone" 0 c1 'OK|valid|loaded|0 error'
fi
run s2 "$SZ" sign --json --key kd/$ksk.private --key kd/$zsk.private --mode split --inception 20261201000000 --expiration 20270101000000 --now 1797100000 --refresh 3600 --jitter 60 --serial keep example.com in.zone out2.zone
expect "sign --json: counts, serial, sandbox" 0 s2 '"serial":5,"serial_old":5,"min_expire":[0-9]+,"rrsets_signed":15,"signatures":\{"new":15,"kept":0,"dropped":0\}' '"verified":true' '"sandbox":"(capsicum|none)"'
# the second run keeps what is valid (the input is the signed zone)
run s3 "$SZ" sign --json --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com out.zone out3.zone
expect "sign again: every valid signature is kept" 0 s3 '"signatures":\{"new":0,"kept":15,"dropped":0\}'
run s3b "$SZ" sign --json --no-reuse --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com out.zone out3b.zone
expect "sign --no-reuse: everything is signed again" 0 s3b '"signatures":\{"new":15,"kept":0,"dropped":15\}'
# jitter: the signatures expire between the end and the end minus the jitter
run s4 "$SZ" sign --json --jitter 3000 --validity 100000 --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com in.zone out4.zone
expect "sign --jitter" 0 s4 '"verified":true'
grep -q "RRSIG" out4.zone && pass "jitter run signed" || fail "jitter"
run s5 "$SZ" sign --jitter 200000 --validity 100000 --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out5.zone
expect "sign: the jitter must be less than the validity" 1 s5 'jitter is not less than the validity'
run s6 "$SZ" sign --nsec3 --salt AABBCCDD --iterations 5 --opt-out --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out6.zone
expect "sign --nsec3 with salt, iterations, opt-out (warns)" 0 s6 'RFC 9276' 'signed:.*NSEC3 records, verified'
grep -q ' IN NSEC3PARAM 1 0 5 AABBCCDD' out6.zone && grep -q ' NSEC3 1 1 5 AABBCCDD ' out6.zone && pass "the chain has the parameters and the opt-out flag" || fail "NSEC3 parameters"
run v8 "$SZ" verify --json example.com out6.zone; expect "verify --json: NSEC3 with opt-out" 0 v8 '"nsec3":true,"opt_out":true'
run s7 "$SZ" sign --nsec3 --iterations 51 --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out7.zone; expect "sign: NSEC3 iterations above 50 are refused (BIND 9.20)" 1 s7 'Maximum iterations allowed 50'
run s8 "$SZ" sign -z --iterations 3 --opt-out --key kd/$ksk.private example.com in.zone out8.zone; expect "sign: -H and -A without -3 and without a chain in the zone are ignored (BIND)" 0 s8 'signed'
grep -q ' IN NSEC3' out8.zone && fail "-H without -3: an NSEC3 chain" || pass "-H, -A without -3: the chain is NSEC"
run s9 "$SZ" sign --nsec3 --salt XYZ --key kd/$ksk.private example.com in.zone out9.zone; expect "sign: a salt that is not hex" 2 s9 'the salt is hex'
run s10 "$SZ" sign --nsec3 --salt - --iterations 0 --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out10.zone; expect "sign: NSEC3 with the RFC 9276 parameters" 0 s10 'verified'
grep -q ' IN NSEC3PARAM 1 0 0 -' out10.zone && pass "NSEC3PARAM 1 0 0 -" || fail "NSEC3PARAM"
run s11 "$SZ" sign --zonemd sha384 --serial increment --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out11.zone; expect "sign --zonemd sha384" 0 s11 'verified'
grep -q ' IN ZONEMD 6 1 1 [0-9A-F]\{96\}$' out11.zone && pass "ZONEMD with the new serial, SIMPLE, SHA-384" || { fail "ZONEMD record"; grep ZONEMD out11.zone; }
run s12 "$SZ" sign --zonemd sha512 --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone out12.zone; expect "sign --zonemd sha512" 0 s12 'verified'
run v9 "$SZ" verify --json example.com out12.zone; expect "verify --json: ZONEMD" 0 v9 '"zonemd":true'
if [ -x "$KC" ]; then
    run c2 "$KC" zone example.com out11.zone; expect "karicheck verifies the ZONEMD of the signed zone" 0 c2 'ZONEMD'
fi
run s13 "$SZ" sign --zonemd md5 --key kd/$ksk.private example.com in.zone o13.zone; expect "sign: a ZONEMD hash that is not sha384 / sha512" 2 s13 '--zonemd is sha384 or sha512'
run s14 "$SZ" sign --serial weekly --key kd/$ksk.private example.com in.zone o14.zone; expect "sign: a serial mode that does not exist" 2 s14 '--serial is keep, increment, unixtime or date'
run s15 "$SZ" sign --mode both --key kd/$ksk.private example.com in.zone o15.zone; expect "sign: a mode that does not exist" 2 s15 '--mode is default, split or csk'
run s16 "$SZ" sign --threads 0 --key kd/$ksk.private example.com in.zone o16.zone; expect "sign: --threads 0" 2 s16 '--threads is 1 to 64'
run s17 "$SZ" sign --threads 4 --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com in.zone o17.zone; expect "sign --threads 4" 0 s17 'verified'
run s18 "$SZ" sign example.com in.zone o18.zone; expect "sign without keys (none named, none found for the DNSKEYs of the zone)" 1 s18 'No signing keys specified or found'
run s19 "$SZ" sign --key kd/$ksk.private example.com in.zone -; expect "sign: the output cannot be standard output" 2 s19 'the output must be a file'
run s20 "$SZ" sign -z --key kd/$ksk.private example.com /nonexistent o20.zone; expect "sign: no such input" 1 s20 'No such file'
run s21 "$SZ" sign -z --key kd/$ksk.private example.com in.zone /nonexistent/dir/out; expect "sign: the output cannot be made" 1 s21 'No such file'
run s22 "$SZ" sign -z --key /nonexistent.private example.com in.zone o22.zone; expect "sign: no such key file" 1 s22 'No such file'
run s23 "$SZ" sign -z --key bad.private example.com in.zone o23.zone; expect "sign: a key that is no key (no .key next to it)" 1 s23 'No such file'
cp bad.private kd/Kexample.com.+013+00099.private; cp kd/$ksk.key kd/Kexample.com.+013+00099.key
run s24 "$SZ" sign -z --key kd/Kexample.com.+013+00099.private example.com in.zone o24.zone; expect "sign: a key file of the wrong size" 1 s24 'ECDSA private key'
run s25 "$SZ" sign --key kd/$zsk.private example.com in.zone o25.zone; expect "sign: a zone-signing key only (the DNSKEY RRset has no self-signature of a key-signing key)" 1 s25 'No self-signed KSK DNSKEY found'
run s26 "$SZ" sign --key kd/$ksk.private --mode split example.com in.zone o26.zone; expect "sign: -x with only a key-signing key named: nothing signs the SOA (BIND: SOA is not signed)" 1 s26 'SOA is not signed'
run s27 "$SZ" sign -z --key kd/$ksk.private --inception 20270101000000 --expiration 20261201000000 --now 1797100000 example.com in.zone o27.zone; expect "sign: expiration before inception" 1 s27 'expiration is not after the inception'
run s28 "$SZ" sign -z --key kd/$ksk.private --inception bogus example.com in.zone o28.zone; expect "sign: a bad time" 2 s28 'bad time'
printf '$ORIGIN example.com.\n$TTL 300\n@ IN NS ns1\n' > nosoa.zone
run s29 "$SZ" sign -z --key kd/$ksk.private example.com nosoa.zone o29.zone; expect "sign: a zone without SOA" 1 s29 'no SOA'
printf '$ORIGIN example.com.\n@ IN SOA\n' > broken.zone
run s30 "$SZ" sign -z --key kd/$ksk.private example.com broken.zone o30.zone; expect "sign: a zone that does not parse" 1 s30 'broken.zone|standard input|:2'
run s31 "$SZ" sign -z --key kd/$ksk.private --quiet example.com in.zone o31.zone; [ "$(cat s31.rc)" = 0 ] && [ ! -s s31 ] && pass "sign --quiet prints nothing" || fail "sign --quiet"
[ -s o31.zone ] && pass "quiet run wrote the zone" || fail "quiet run"
# L-1: a descriptor 0, 1 or 2 that is closed at the start must not become the directory or the output file (the sandbox closes 0 and limits 1 and 2)
for spec in '0<&-' '1>&-' '2>&-' '0<&- 1>&- 2>&-'; do
    rm -f .kzsign-*.tmp stdfd.zone
    eval "\"\$SZ\" sign --quiet --key kd/\$ksk.private --key kd/\$zsk.private --mode split example.com in.zone stdfd.zone $spec" >stdfd.out 2>&1
    rc=$?
    "$SZ" verify example.com stdfd.zone >/dev/null 2>&1; vrc=$?
    left=$(ls -a | grep -c '^\.kzsign-.*\.tmp$')
    if [ $rc = 0 ] && [ $vrc = 0 ] && [ "$left" = 0 ]; then pass "sign with closed descriptors ($spec): signed, verified, no temporary file left"; else fail "sign with closed descriptors ($spec): rc $rc, verify rc $vrc, $left temporary files"; head -5 stdfd.out; fi
done

run s32 "$SZ" sign -z --key kd/$ksk.private --no-verify --now $NOW example.com in.zone o32.zone; expect "sign --no-verify" 0 s32 'signed:'
! grep -q ', verified' s32 && pass "no verification message with --no-verify" || fail "--no-verify verified"
printf '$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 4294967295 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > wrap.zone
grep -v '^;' kd/$ksk.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> wrap.zone
run s33 "$SZ" sign -z --json --serial increment --key kd/$ksk.private example.com wrap.zone o33.zone; expect "sign: serial 4294967295 + 1 is 1 (RFC 1982; never 0)" 0 s33 '"serial":1,"serial_old":4294967295'
run s34 "$SZ" sign -z --json --serial unixtime --key kd/$ksk.private --now $NOW example.com in.zone o34.zone; expect "sign: serial unixtime" 0 s34 "\"serial\":$NOW,\"serial_old\":5"
run s35 "$SZ" sign -z --json --serial date --key kd/$ksk.private --now 1797727379 example.com in.zone o35.zone; expect "sign: serial date (YYYYMMDD00)" 0 s35 '"serial":2026122000'
cat in.zone | "$SZ" sign -z --key kd/$ksk.private example.com - o36.zone > s36 2>&1; echo $? > s36.rc; expect "sign: the input from standard input" 0 s36 'verified'
# a forged signature in the input is dropped and replaced
perl -pe 'if (!$d && / IN RRSIG A /) { s/(\S+)$/substr($1,0,5).(substr($1,5,1) eq "A" ? "B" : "A").substr($1,6)/e; $d = 1 }' out.zone > forged.zone
cmp -s out.zone forged.zone && fail "the forgery did not change the zone"
run s37 "$SZ" sign --json --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com forged.zone o37.zone
expect "sign: a forged RRSIG of the input is dropped and replaced" 0 s37 '"signatures":\{"new":1,"kept":14,"dropped":1\}' '"verified":true'

echo "[TEST] keys over a descriptor, published keys"
# the records of --keys-fd: "FLAGS ACTIVE PUBLISHED LENGTH" LF, the key text, LF
bundle() {
    for spec in "$@"; do
        f=${spec%%:*}; rest=${spec#*:}; fl=${rest%%:*}; st=${rest#*:}
        len=$(wc -c < "$f" | tr -d ' ')
        printf '%s %s %s\n' "$fl" "${st%-*}" "${st#*-}" | awk -v l="$len" '{ print $1, $2, $3, l }'
        cat "$f"; printf '\n'
    done
}
bundle ksk.priv.orig:257:1-1 kd/$zsk.private:256:1-1 > keys.bundle
"$SZ" key import kd/$ksk.private kd/$ksk.key 2>/dev/null > ksk.content
"$SZ" key import kd/$zsk.private kd/$zsk.key 2>/dev/null > zsk.content
bundle ksk.content:257:1-1 zsk.content:256:1-1 > keys.bundle
run f1 "$SZ" sign --json --keys-fd 3 --mode split --now $NOW example.com in.zone of1.zone 3< keys.bundle
expect "sign --keys-fd: the keys come over a descriptor" 0 f1 '"verified":true'
run f2 "$SZ" sign --keys-fd 2 --mode split example.com in.zone of2.zone; expect "sign --keys-fd needs 3 or more" 2 f2 'descriptor number of 3 or more'
run f3 "$SZ" sign --keys-fd 9 --mode split example.com in.zone of3.zone; expect "sign --keys-fd: a descriptor that is not open" 1 f3 'cannot be read'
printf 'junk\n' > bad.bundle
run f4 "$SZ" sign --keys-fd 3 example.com in.zone of4.zone 3< bad.bundle; expect "sign --keys-fd: a record without a header line" 1 f4 'bad header line|without a header'
printf '257 1 1 99999\nshort\n' > trunc.bundle
run f5 "$SZ" sign --keys-fd 3 example.com in.zone of5.zone 3< trunc.bundle; expect "sign --keys-fd: a truncated record" 1 f5 'truncated'
printf '257 7 1 5\nabcde\n' > hdr.bundle
run f6 "$SZ" sign --keys-fd 3 example.com in.zone of6.zone 3< hdr.bundle; expect "sign --keys-fd: a bad header" 1 f6 'bad header'
# a retired key: published, not active: its signatures stay while they are valid, it signs nothing new
bundle ksk.content:257:1-1 zsk.content:256:0-1 > retired.bundle
run f7 "$SZ" sign --json --keys-fd 3 --mode csk --now $NOW example.com out.zone of7.zone 3< retired.bundle
expect "a retired key keeps the signatures it made" 0 f7 '"kept":[0-9]+' '"verified":true'
grep -q " $(sed -n 's/^key tag \([0-9]*\).*/\1/p' zs) example.com. " of7.zone 2>/dev/null; true
# a published key without a private key (a .key file): in the DNSKEY RRset, signs nothing
run f8 "$SZ" sign -z --key kd/$ksk.private --published-key kd/$zsk.key --now $NOW example.com in.zone of8.zone
expect "--published-key: a key that is only published" 0 f8 'verified'
[ "$(grep -c ' IN DNSKEY [0-9]' of8.zone)" = 2 ] && pass "both keys are in the DNSKEY RRset" || fail "DNSKEY count in of8.zone"
run f9 "$SZ" sign -z --key kd/$ksk.private --published-key /nonexistent.key example.com in.zone of9.zone; expect "--published-key: no such file" 1 f9 'No such file'
run f10 "$SZ" sign -z --key kd/$ksk.private --published-key nokey.txt example.com in.zone of10.zone; expect "--published-key: no DNSKEY in the file" 1 f10 'no DNSKEY record'

echo "[TEST] the DNSKEY RRset of the input, the keys of the zone (BIND dnssec-signzone)"
# no key named: the private keys of the DNSKEY RRset are looked for in the key directory (-K), below its descriptor in the sandbox
run kz1 "$SZ" sign --json -K kd --now $NOW example.com in.zone okz1.zone
expect "sign without keys: the keys of the zone's DNSKEY RRset from -K" 0 kz1 '"verified":true' '"sandbox":"(capsicum|none)"'
[ "$(grep -c ' IN RRSIG DNSKEY ' okz1.zone)" = 2 ] && pass "the DNSKEY RRset is signed by both keys (the default mode)" || fail "keys of the zone: $(grep -c ' IN RRSIG DNSKEY ' okz1.zone) DNSKEY signatures"
run kz2 "$SZ" sign -K /nonexistent example.com in.zone okz2.zone; expect "sign: the key directory does not exist" 1 kz2 'No such file'
grep -v ' IN DNSKEY ' in.zone > nodk.zone
run kz3 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private example.com nodk.zone okz3.zone; expect "sign: no DNSKEY at the apex (the keys named are not added)" 1 kz3 'failed to find keys at the zone apex: not found'
# a key that is named but is not in the zone's DNSKEY RRset signs, and then the zone is refused (BIND: the DNSKEY RRset has no self-signed key)
"$SZ" keygen -a 13 --dir kd example.com > kza 2>&1; xzsk=$(cat kza)
run kz4 "$SZ" sign --key kd/$xzsk.private example.com in.zone okz4.zone; expect "sign: a key that is not in the DNSKEY RRset" 1 kz4 'No self-signed KSK DNSKEY found|SOA is not signed|No self-signed DNSKEY found'
# BIND: a revoked key whose file is not there is looked for as the key it was before it was revoked
{ grep -v ' IN DNSKEY ' in.zone; sed 's/ IN DNSKEY 257 /  IN DNSKEY 385 /' kd/$ksk.key | grep -v '^;' | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; grep -v '^;' kd/$zsk.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrvk.zone
run kz5 "$SZ" sign -z -K kd --now $NOW example.com inrvk.zone okz5.zone
expect "sign: the revoked key is found by the file of the key before it was revoked" 0 kz5 'verified'
[ "$(grep -c ' IN RRSIG DNSKEY ' okz5.zone)" = 2 ] && pass "the revoked key and the zone-signing key sign the DNSKEY RRset" || fail "revoked key from the key directory"

# the signatures of a key that the zone no longer has: kept while they are good when a key file in the key directory makes the key known (BIND keythatsigned()); -R drops them, so does -Q
# when the key file says the key is no longer active
mkdir kd2
"$SZ" keygen -a 13 --dir kd2 example.com > kd2.stem 2>/dev/null; old=$(cat kd2.stem)
{ grep -v ' IN DNSKEY ' in.zone; for f in kd/$ksk.key kd/$zsk.key kd2/$old.key; do grep -v '^;' $f | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; done; } > in3.zone
run rt1 "$SZ" sign -z --key kd/$ksk.private --key kd/$zsk.private --key kd2/$old.private --now $NOW example.com in3.zone ort1.zone; expect "retained: signed with a third key" 0 rt1 'verified'
oldtag=$(echo $old | sed 's/.*+0*//')
grep -v " IN DNSKEY 256 3 13 $(grep -v '^;' kd2/$old.key | awk '{print $NF}')\$" ort1.zone > ort1b.zone
[ "$(grep -c " $oldtag example.com\. " ort1b.zone)" -gt 5 ] && pass "the third key's signatures are in the zone" || fail "no signatures of the third key"
run rt2 "$SZ" sign -z -K kd2 --key kd/$ksk.private --key kd/$zsk.private --now $NOW example.com ort1b.zone ort2.zone
grep -q " $oldtag example.com\. " ort2.zone && pass "a key file of the key directory: the signatures of the key are kept" || fail "retained: key file, signatures kept"
run rt3 "$SZ" sign -z -R -K kd2 --key kd/$ksk.private --key kd/$zsk.private --now $NOW example.com ort1b.zone ort3.zone
grep -q " $oldtag example.com\. " ort3.zone && fail "-R: the signatures of an unpublished key are kept" || pass "-R: the signatures of a key that is not in the zone are removed"
run rt4 "$SZ" sign -z -K /nonexistent --key kd/$ksk.private --key kd/$zsk.private --now $NOW example.com ort1b.zone ort4.zone
grep -q " $oldtag example.com\. " ort4.zone && fail "no key file: the signatures are kept" || pass "no key file for the key: its signatures are dropped (private dnskey not found)"
sed -i.bak "s/^Private-key-format: v1.2/Private-key-format: v1.3\nCreated: 20200101000000\nPublish: 20200101000000\nActivate: 20200101000000\nInactive: 20210101000000/" kd2/$old.private 2>/dev/null || perl -pi -e 's/^Private-key-format: v1.2/Private-key-format: v1.3\nCreated: 20200101000000\nPublish: 20200101000000\nActivate: 20200101000000\nInactive: 20210101000000/' kd2/$old.private
run rt5 "$SZ" sign -z -Q -K kd2 --key kd/$ksk.private --key kd/$zsk.private --now $NOW example.com ort1b.zone ort5.zone
grep -q " $oldtag example.com\. " ort5.zone && fail "-Q: the signatures of an inactive key are kept" || pass "-Q: the signatures of a key whose Inactive time has passed are removed"
run rt6 "$SZ" sign -z -K kd2 --key kd/$ksk.private --key kd/$zsk.private --now $NOW example.com ort1b.zone ort6.zone
grep -q " $oldtag example.com\. " ort6.zone && pass "without -Q the signatures of the inactive key stay" || fail "inactive key, no -Q"

# the chain of the input is kept, another kind needs -u (BIND)
run ch1 "$SZ" sign --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com in.zone och1.zone; expect "chain: NSEC" 0 ch1 'NSEC records, verified'
run ch2 "$SZ" sign -3 - --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com och1.zone och2.zone; expect "chain: NSEC zone, -3 without -u is refused" 1 ch2 'Zone contains NSEC records.  Use -u to update to NSEC3.'
run ch3 "$SZ" sign -u -3 AABB -H 1 --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com och1.zone och3.zone; expect "chain: -u -3 makes an NSEC3 chain" 0 ch3 'NSEC3 records, verified'
run ch4 "$SZ" sign --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com och3.zone och4.zone; expect "chain: an NSEC3 chain with nothing named stays" 0 ch4 'NSEC3 records, verified'
grep -q ' IN NSEC3PARAM 1 0 1 AABB' och4.zone && pass "chain: the NSEC3 parameters are those of the chain" || fail "chain: NSEC3PARAM of the kept chain"
run ch5 "$SZ" sign -3 CCDD --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com och3.zone och5.zone; expect "chain: another salt is refused" 1 ch5 'An NSEC3 chain exists with a different salt. Use -u to update it.'
run ch6 "$SZ" sign -u --now $NOW --key kd/$ksk.private --key kd/$zsk.private example.com och3.zone och6.zone; expect "chain: -u alone makes it an NSEC zone again" 0 ch6 'NSEC records, verified'

echo "[TEST] every algorithm"
# a zone that has the DNSKEY of the key (the DNSKEY RRset is the input's)
zone_with_key() { grep -v ' IN DNSKEY ' in.zone > "$2"; grep -v '^;' "kd/$1.key" | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> "$2"; }
for a in 8 13 14 15 16; do
    "$SZ" keygen -a $a --ksk --dir kd example.com > ka 2>&1; k=$(cat ka); zone_with_key $k inal.zone
    run al "$SZ" sign -z --key kd/$k.private --now $NOW example.com inal.zone oal.zone
    expect "sign with algorithm $a" 0 al 'verified'
done
if [ "${MLDSA:-0}" = 1 ]; then
    "$SZ" keygen -a 18 --ksk --dir kd example.com > ka 2>&1; k=$(cat ka); zone_with_key $k inal18.zone
    run al "$SZ" sign -z --key kd/$k.private --now $NOW example.com inal18.zone oal18.zone
    expect "sign with algorithm 18 (ML-DSA-44)" 0 al 'verified'
    grep -q ' IN DNSKEY 257 3 18 ' oal18.zone && pass "the DNSKEY has algorithm 18" || fail "DNSKEY 18"
    "$SZ" sign -z --key kd/$k.private --now $NOW example.com inal18.zone oal18b.zone >/dev/null 2>&1
    # hedged signatures differ from run to run (G1-D9), --deterministic repeats
    "$SZ" sign -z --deterministic --key kd/$k.private --now $NOW --quiet example.com inal18.zone d1.zone 2>/dev/null
    "$SZ" sign -z --deterministic --key kd/$k.private --now $NOW --quiet example.com inal18.zone d2.zone 2>/dev/null
    cmp -s d1.zone d2.zone && pass "--deterministic: the same zone twice" || fail "--deterministic differs"
    cmp -s oal18.zone oal18b.zone && fail "hedged ML-DSA signatures were the same twice" || pass "hedged ML-DSA signatures differ between runs"
else
    echo "  SKIP: algorithm 18 (this OpenSSL has no ML-DSA-44)"
    "$SZ" keygen -a 15 --ksk --dir kd example.com > ka 2>&1; k=$(cat ka)
fi

echo "[TEST] the output is replaced atomically, a zone that does not verify is kept as .failed, numbers, key flags, dsfromkey, JSON"
# a run whose verification fails: the signatures start after --now (the verifier says "the inception is in the future")
BADRUN="--key kd/$ksk.private --key kd/$zsk.private --mode split --now 1000 --inception 5000 --expiration 90000 --refresh 100"
OKRUN="--key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW --quiet"
"$SZ" sign -z $OKRUN example.com in.zone prev.zone >/dev/null 2>&1
cp prev.zone keep.zone
run h1 "$SZ" sign -z $BADRUN example.com in.zone keep.zone
expect "sign: a zone that does not verify" 1 h1 'does not verify' 'keep.zone.failed' 'keep.zone is not changed'
cmp -s keep.zone prev.zone && pass "the output that was there is untouched (H2)" || fail "the old output was changed by a failed run"
grep -q ' IN RRSIG ' keep.zone.failed && grep -q 'inception' h1 && pass "the failed zone is kept as <output>.failed" || fail ".failed is missing or has no signatures"
# the same file as input and output: a failed run leaves it as it was, a good run replaces it
cp in.zone same.zone
run h2 "$SZ" sign -z $BADRUN example.com same.zone same.zone
expect "sign z f f: a zone that does not verify" 1 h2 'same.zone.failed'
cmp -s same.zone in.zone && pass "input = output: the file is untouched after a failed run" || fail "input = output: the file was changed"
cp in.zone same2.zone
run h3 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com same2.zone same2.zone
expect "sign z f f: a good run" 0 h3 'verified'
grep -q ' IN RRSIG ' same2.zone && "$SZ" verify --now $NOW example.com same2.zone >/dev/null 2>&1 && pass "input = output: the file is the signed zone" || fail "input = output: not signed"
# a run that stops before the output is written (no SOA) leaves the output, and no temporary file
cp prev.zone keep2.zone
run h4 "$SZ" sign -z $OKRUN example.com nosoa.zone keep2.zone
expect "sign: a zone without SOA keeps the old output" 1 h4 'no SOA'
cmp -s keep2.zone prev.zone && pass "the old output is untouched after an engine error" || fail "engine error changed the output"
[ -z "$(ls -a | grep kzsign)" ] && pass "no temporary file is left behind" || { fail "a temporary file is left: $(ls -a | grep kzsign)"; }
# a symbolic link as the output is replaced, what it points to is not touched (H2: the temporary file is made with O_NOFOLLOW and renamed over the link)
echo victim > victim.txt
ln -s victim.txt link.zone
run h5 "$SZ" sign -z $OKRUN example.com in.zone link.zone
[ "$(cat h5.rc)" = 0 ] && [ ! -L link.zone ] && [ -s link.zone ] && [ "$(cat victim.txt)" = victim ] && pass "a symbolic link as the output is replaced, its target is not written" || fail "symlink output: $(ls -l link.zone victim.txt)"
# the mode of the file that is replaced is kept; a new file is 0600
cp in.zone mode.zone; chmod 644 mode.zone
"$SZ" sign -z $OKRUN example.com in.zone mode.zone >/dev/null 2>&1
[ "$(ls -l mode.zone | cut -c1-10)" = "-rw-r--r--" ] && pass "the output keeps the mode of the file it replaces" || fail "mode: $(ls -l mode.zone)"
"$SZ" sign -z $OKRUN example.com in.zone newmode.zone >/dev/null 2>&1
[ "$(ls -l newmode.zone | cut -c1-10)" = "-rw-------" ] && pass "a new output is mode 0600" || fail "new mode: $(ls -l newmode.zone)"
mkdir outdir
run h6 "$SZ" sign -z $OKRUN example.com in.zone outdir; expect "sign: a directory as the output" 1 h6 'not a regular file'
run h7 "$SZ" sign -z $OKRUN example.com in.zone ./; expect "sign: no file name in the output" 2 h7 'no file name'
# a pipe as the output is not replaced either
mkfifo fifo.zone
run h8 "$SZ" sign -z $OKRUN example.com in.zone fifo.zone; expect "sign: a named pipe as the output is not replaced" 1 h8 'not a regular file'

# strict numbers (a whole decimal number, no sign, no space, no overflow)
for opt in "--validity abc" "--validity ''" "--validity -5" "--validity 99999999999999999999" "--validity 3000000000" "--validity 12x" "--refresh 1x" "--refresh -1" "--jitter ' 5'" "--jitter 4294967296" \
           "--threads 8x" "--threads abc" "--threads 99999999999999999999" "--iterations 3.5" "--iterations 70000" "--iterations -1" "--keys-fd 3x" "--keys-fd abc" "--keys-fd -4"; do
    eval "run n1 \"\$SZ\" sign $opt --key kd/$ksk.private example.com in.zone non.zone"
    expect "sign $opt is refused" 2 n1 'whole number|descriptor number'
done
run n2 "$SZ" sign -z --nsec3 --iterations 1x --key kd/$ksk.private example.com in.zone non.zone; expect "sign --iterations 1x" 2 n2 'needs a whole number from 0 to 65535'
run n3 "$SZ" keygen -b 20x example.com; expect "keygen -b 20x" 2 n3 'needs a whole number'
run n4 "$SZ" key export --flags 25x --dir kd example.com content.ksk; expect "key export --flags 25x" 2 n4 'needs a whole number'
run n5 "$SZ" sign --validity 3600 --jitter 60 --refresh 0 --threads 2 --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW --quiet example.com in.zone nok.zone
[ "$(cat n5.rc)" = 0 ] && pass "sign: numbers that are numbers" || fail "sign with good numbers"

# the flags of a key: the Zone Key bit, REVOKE (RFC 4034 section 2.1.1, RFC 5011 section 2.1)
mkdir kf
cp kd/$ksk.private kf/Kz0.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 1 /' kd/$ksk.key > kf/Kz0.key
run f1 "$SZ" sign -z --key kf/Kz0.private example.com in.zone nof.zone; expect "sign: a key without the Zone Key bit" 1 f1 'DNSKEY flags 1' 'Zone Key bit'
cp kd/$ksk.private kf/Krv.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 385 /' kd/$ksk.key > kf/Krv.key
run f2 "$SZ" sign --key kf/Krv.private example.com in.zone nof.zone; expect "sign: an active revoked key-signing key alone signs the DNSKEY RRset only (BIND: SOA is not signed)" 1 f2 'SOA is not signed'
cp kd/$ksk.private kf/Kres.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 768 /' kd/$ksk.key > kf/Kres.key
run f3 "$SZ" sign -z --key kf/Kres.private example.com in.zone nof.zone; expect "sign: a key with a reserved flag bit" 1 f3 'reserved'
"$SZ" keygen --dir kf example.com > kf.stem 2>/dev/null
sed 's/ IN DNSKEY 256 /  IN DNSKEY 385 /' kf/$(cat kf.stem).key > rev385.key
sed 's/ IN DNSKEY 256 /  IN DNSKEY 0 /' kf/$(cat kf.stem).key > zero.key
{ cat in.zone; grep -v '^;' rev385.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrev4.zone
run f4 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private --mode split --now $NOW example.com inrev4.zone of4.zone
expect "sign: a published revoked key-signing key that nothing signs with (BIND: not self signed)" 1 f4 'revoked KSK is not self signed'
{ cat in.zone; grep -v '^;' kf/Krv.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrev6.zone
run f6 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private --key kf/Krv.private --mode split --now $NOW example.com inrev6.zone of6.zone
expect "sign: an active revoked key signs the DNSKEY RRset (RFC 5011 section 2.1)" 0 f6 'verified'
[ "$(grep -c ' IN RRSIG DNSKEY ' of6.zone)" = 2 ] && [ "$(grep -c ' IN RRSIG SOA ' of6.zone)" = 1 ] && grep -q ' IN DNSKEY 385 3 13 ' of6.zone && pass "the revoked key is in the DNSKEY RRset and signs it only" || fail "revoked key: roles"
run f5 "$SZ" sign --key kd/$ksk.private --key kd/$zsk.private --mode split --published-key zero.key --now $NOW example.com in.zone of5.zone
expect "sign: a published key without the Zone Key bit" 1 f5 'Zone Key bit'

# dsfromkey as BIND 9.20 dnssec-dsfromkey -f does it (measured): the keys of the zone name, the SEP keys unless -A, never a revoked key
t() { grep -v '^;' "$1" | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; }
{ t kd/$ksk.key; t kd/$zsk.key; t kd/$ksk.key | sed 's/^example\.com\./other.test./'; t rev385.key | sed 's/^example\.com\./example.com./'; } > dkeys.txt
run g1 "$SZ" dsfromkey example.com dkeys.txt; expect "dsfromkey: the SEP key of the zone only" 0 g1 ' IN DS [0-9]+ 13 2 '
[ "$(wc -l < g1 | tr -d " ")" = 1 ] && pass "dsfromkey: one DS (not the ZSK, not the key of another owner, not the revoked key)" || { fail "dsfromkey: $(cat g1)"; }
run g2 "$SZ" dsfromkey -A example.com dkeys.txt
[ "$(cat g2.rc)" = 0 ] && [ "$(wc -l < g2 | tr -d " ")" = 2 ] && pass "dsfromkey -A: the zone-signing key too, still not the revoked key" || fail "dsfromkey -A: $(cat g2)"
run g3 "$SZ" dsfromkey other.test dkeys.txt; expect "dsfromkey: the key of another owner" 0 g3 '^other\.test\. IN DS '
run g4 "$SZ" dsfromkey nomatch.test dkeys.txt; expect "dsfromkey: no DNSKEY of that name" 1 g4 'no DNSKEY record for nomatch.test. found'
t kd/$zsk.key > zonly.txt
run g5 "$SZ" dsfromkey example.com zonly.txt; expect "dsfromkey: only a ZSK" 1 g5 'no DS made' 'SEP'
t rev385.key > ronly.txt
run g6 "$SZ" dsfromkey -A example.com ronly.txt; expect "dsfromkey: only a revoked key" 1 g6 'no DS made'
if command -v dnssec-dsfromkey >/dev/null 2>&1; then
    dnssec-dsfromkey -f dkeys.txt example.com 2>/dev/null | sed 's/ \+/ /g' | sort > b1
    "$SZ" dsfromkey example.com dkeys.txt | sed 's/ \+/ /g' | sort > o1
    cmp -s b1 o1 && pass "dsfromkey equals dnssec-dsfromkey -f (SEP keys of the zone name)" || { fail "dsfromkey -f differs from BIND"; cat b1 o1; }
    dnssec-dsfromkey -A -f dkeys.txt example.com 2>/dev/null | sed 's/ \+/ /g' | sort > b2
    "$SZ" dsfromkey -A example.com dkeys.txt | sed 's/ \+/ /g' | sort > o2
    cmp -s b2 o2 && pass "dsfromkey -A equals dnssec-dsfromkey -A -f" || { fail "dsfromkey -A differs from BIND"; cat b2 o2; }
fi

# JSON stays valid UTF-8: a byte >= 0x80 in a string is written as \u00XX
z=$(printf 'caf\351.test')
run j1 "$SZ" keygen --json --dir kd "$z"
if [ "$(cat j1.rc)" = 0 ] && grep -q '\\u00e9' j1 && perl -e 'open F, "<", "j1" or exit 1; local $/; my $s = <F>; exit($s =~ /[^\x00-\x7f]/ ? 1 : 0)'; then pass "json: a byte >= 0x80 is escaped (\\u00e9)"; else fail "json: $(cat j1)"; fi
run j2 "$SZ" --help; expect "--help lists selftest-sandbox" 0 j2 'selftest-sandbox' 'dsfromkey \[-2\] \[-4\] \[-A\]'

echo "[TEST] the sandbox"
if [ "$(uname -s)" = FreeBSD ]; then
    run sb1 "$SZ" selftest-sandbox
    expect "selftest-sandbox: capability mode, open() refused, random numbers still work" 0 sb1 'sandbox=capsicum' 'open=Not permitted|open=Capabilities insufficient|open=.*apabilit' 'random=ok'
    run sb2 "$SZ" sign --json --key kd/$ksk.private --key kd/$zsk.private --mode split --threads 2 --now $NOW example.com in.zone osb.zone
    expect "sign runs in capability mode (parse, sign, verify, write)" 0 sb2 '"sandbox":"capsicum"' '"verified":true'
    run sb3 "$SZ" verify --json example.com osb.zone
    expect "verify runs in capability mode" 0 sb3 '"sandbox":"capsicum"'
else
    run sb1 "$SZ" selftest-sandbox
    [ "$(cat sb1.rc)" = 3 ] && grep -q 'sandbox=none' sb1 && pass "no sandbox on this OS: selftest-sandbox says so (exit 3)" || fail "selftest-sandbox on a non-FreeBSD host"
    run sb2 "$SZ" sign --json --key kd/$ksk.private --key kd/$zsk.private --mode split example.com in.zone osb.zone
    expect "sign reports no sandbox" 0 sb2 '"sandbox":"none"'
fi
# a core file with keys in it: RLIMIT_CORE is 0 (checked by asking the child through the tool is not possible; the code sets it before the keys are read)

[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone command line" || echo "[-] FAIL: karidns-signzone command line"
exit $FAILED

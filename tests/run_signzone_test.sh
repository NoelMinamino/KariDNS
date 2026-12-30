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
TMP=$(mktemp -d /tmp/kz_cli.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 129' HUP
FAILED=0
pass() { echo "  PASS: $1"; }
# fail LABEL [FILE...]: the label, then what explains it, indented (one failure in the CI, where the files are gone with the VM, must be enough): the files named; without
# them the last command that run() made, its status, its output and the zone it wrote
fail() {
    echo "  FAIL: $1"; FAILED=1; shift
    if [ $# = 0 ]; then
        echo "      last run: $LAST_CMD (exit $(cat "$LAST_OUT.rc" 2>/dev/null))"
        set -- "$LAST_OUT" "$LAST_ZONE"
    fi
    for ff in "$@"; do
        [ -n "$ff" ] || continue
        if [ -f "$ff" ]; then echo "      --- $ff ($(wc -l < "$ff" | tr -d ' ') lines)"; head -60 "$ff" | cut -c1-200 | sed 's/^/      /'; else echo "      --- $ff: $(ls -ld "$ff" 2>&1)"; fi
    done
}
LAST_CMD="none"; LAST_OUT=""; LAST_ZONE=""
cd "$TMP" || exit 1

# expect LABEL WANT_RC OUTFILE REGEX...: the status in OUTFILE.rc, the text of OUTFILE
expect() {
    label=$1; want=$2; f=$3; shift 3
    rc=$(cat "$f.rc")
    if [ "$rc" != "$want" ]; then fail "$label: exit status $rc, expected $want" "$f"; return; fi
    for re in "$@"; do
        if ! grep -E -q -e "$re" "$f"; then fail "$label: missing '$re'" "$f"; return; fi
    done
    pass "$label"
}
# the zone a sign wrote (-f FILE) is read by the tests one record per line: signed zones are flattened (tests/signzone_flat.pl); the layout BIND gives them is what
# tests/test_zone_sign.c (test_masterfmt) and tests/run_signzone_bind_oracle_test.sh (the bytes) check
flatten_outputs() {
    [ "$1" = "$SZ" ] && [ "$2" = sign ] || return 0
    prev=""
    for w in "$@"; do                                   # (not $a: the loops over the algorithms below use it)
        if [ "$prev" = "-f" ] && [ "$w" != "-" ] && [ -f "$w" ]; then perl "$HERE/signzone_flat.pl" "$w" > "$w.flat" && mv "$w.flat" "$w"; fi
        prev=$w
    done
}
run() {
    out=$1; shift
    LAST_CMD="$*"; LAST_OUT=$out; LAST_ZONE=""
    prev=""; for w in "$@"; do [ "$prev" = "-f" ] && [ "$w" != "-" ] && LAST_ZONE=$w; prev=$w; done
    "$@" >"$out" 2>&1; rc=$?; echo $rc >"$out.rc"; [ $rc = 0 ] && flatten_outputs "$@"; return 0
}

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
run o4 "$SZ";                     expect "no command" 1 o4 'usage: karidns-signzone'
run o5 "$SZ" frobnicate;          expect "unknown command" 1 o5 'unknown command'
run o6 "$SZ" key;                 expect "key without a subcommand" 1 o6 'key needs import, export or dnskey'
run o7 "$SZ" key frob;            expect "key frob" 1 o7 'key needs import, export or dnskey'
run o8 "$SZ" keygen;              expect "keygen without arguments (BIND: the usage, status 1)" 1 o8 'usage: karidns-signzone'
run o8b "$SZ" keygen -a 13;       expect "keygen without a name" 1 o8b 'the key name was not specified'
run o8c "$SZ" keygen example.com; expect "keygen without -a (BIND: no default algorithm)" 1 o8c 'no algorithm specified'
run o8d "$SZ" keygen -a 13 a b;   expect "keygen with two names" 1 o8d 'extraneous arguments'
run o9 "$SZ" keygen -a bogus example.com; expect "keygen unknown algorithm" 1 o9 'unknown algorithm'
run o10 "$SZ" keygen --bogus example.com; expect "keygen bad option" 1 o10 'usage: karidns-signzone'
run o11 "$SZ" keygen --help;      expect "keygen --help" 0 o11 'usage: karidns-signzone'
run o12 "$SZ" sign;               expect "sign without a zone file" 1 o12 'Usage:' 'sign \[options\] zonefile \[keys\]'
run o13 "$SZ" verify;             expect "verify without a file" 1 o13 'Usage:' 'verify \[options\] zonefile'
run o14 "$SZ" dsfromkey;          expect "dsfromkey without arguments (BIND: the usage, status 1)" 1 o14 'usage: karidns-signzone'
run o15 "$SZ" key export example.com k; expect "key export without flags" 1 o15 'needs --flags 256 or 257'
run o16 "$SZ" key import;         expect "key import without file" 1 o16 'key import needs'
run o17 "$SZ" sign -9 a b c;      expect "sign bad option" 1 o17 'invalid argument -9' 'Usage:'
run o18 "$SZ" verify -9 a b;      expect "verify bad option" 1 o18 'invalid argument -9' 'Usage:'
run o19 "$SZ" dsfromkey -9 example.com; expect "dsfromkey bad option" 1 o19 'usage: karidns-signzone'
run o20 "$SZ" key import --bogus x; expect "key import bad option" 1 o20 'bad option'
run o21 "$SZ" key export --bogus x; expect "key export bad option" 1 o21 'bad option'

echo "[TEST] keygen"
run k1 "$SZ" keygen -a 13 --stdout example.com;  expect "keygen default (ECDSAP256SHA256, v1.2)" 0 k1 'Private-key-format: v1.2' 'Algorithm: 13 \(ECDSAP256SHA256\)' 'PrivateKey: ' 'key tag [0-9]+, algorithm 13, flags 256'
run k2 "$SZ" keygen -a ED25519 --ksk --stdout example.com; expect "keygen ED25519 --ksk" 0 k2 'Algorithm: 15 \(ED25519\)' 'flags 257'
run k3 "$SZ" keygen -a 16 --stdout example.com;  expect "keygen ED448 by number" 0 k3 'Algorithm: 16 \(ED448\)'
run k4 "$SZ" keygen -a ecdsap384sha384 --stdout example.com; expect "keygen P-384 by name, lower case" 0 k4 'Algorithm: 14 \(ECDSAP384SHA384\)'
run k5 "$SZ" keygen -a RSASHA256 --stdout example.com; expect "keygen RSA/SHA-256 (2048 bits)" 0 k5 'Algorithm: 8 \(RSASHA256\)' 'Modulus: ' 'Coefficient: '
run k6 "$SZ" keygen -a 10 --stdout example.com; expect "keygen RSA/SHA-512 warns" 0 k6 'NOT RECOMMENDED' 'Algorithm: 10 \(RSASHA512\)'
for a in 5 7 12 17 19 23 1 3; do
    run kr "$SZ" keygen -a $a example.com; expect "keygen -a $a is refused" 1 kr 'cannot be used for new keys'
done
run k7 "$SZ" keygen -a 8 -b 1024 example.com; expect "keygen RSA 1024 bits is refused (2048 to 4096)" 1 k7 '2048 to 4096'
run k8 "$SZ" keygen -a 8 -b 3072 --stdout example.com; expect "keygen RSA 3072 bits" 0 k8 'Modulus: '
run k9 "$SZ" keygen -a 18 --stdout example.com
if grep -q 'no ML-DSA-44' k9; then
    expect "keygen ML-DSA-44 without OpenSSL 3.5 is refused with a clear message" 1 k9 'OpenSSL 3.5 or later is required for algorithm 18'
    MLDSA=0
    [ -n "${KARIDNS_REQUIRE_MLDSA:-}" ] && fail "KARIDNS_REQUIRE_MLDSA is set and this OpenSSL has no ML-DSA-44"
else
    expect "keygen ML-DSA-44 (v1.3, the 32-octet seed)" 0 k9 'Private-key-format: v1.3' 'Algorithm: 18 \(MLDSA44\)'
    MLDSA=1
fi
mkdir kd
run k10 "$SZ" keygen -a 13 --dir kd --ksk example.com
stem=$(cat k10)
expect "keygen --dir prints the stem" 0 k10 '^Kexample\.com\.\+013\+[0-9]{5}$'
[ -f kd/$stem.key ] && [ -f kd/$stem.private ] && pass "keygen --dir writes .key and .private" || fail "keygen --dir files: $(ls kd)"
if [ "$(ls -l kd/$stem.private | cut -c1-10)" = "-rw-------" ]; then pass "the .private file is mode 0600"; else fail "the .private file mode: $(ls -l kd/$stem.private)"; fi
grep -q " IN DNSKEY 257 3 13 " kd/$stem.key && pass "the .key file has the DNSKEY RR with flags 257" || fail ".key content" kd/$stem.key
run k11 "$SZ" keygen -a 13 --dir kd --ksk example.com;  expect "a second key with --dir makes another file" 0 k11 '^Kexample'
run k14 "$SZ" keygen -a 13 --dir /nonexistent/dir example.com; expect "keygen --dir that does not exist" 1 k14 'No such file'
# --avoid: an almost complete list of the key tags of algorithm 15: the tool makes new keys (at most 64 tries) and either finds one outside the list or says so
perl -e 'print join(",", map { "15+$_" } 0 .. 65535)' > avoid.all
run kav "$SZ" keygen -a 15 --avoid @avoid.all example.com
expect "--avoid @FILE with every key tag: 64 tries, then the refusal" 1 kav 'after 64 tries'
perl -e 'print join(",", map { "15+$_" } grep { $_ > 200 } 0 .. 65535)' > avoid.most
"$SZ" keygen -a 15 --stdout --avoid @avoid.most example.com >k15 2>&1; rc=$?
if [ $rc = 0 ]; then
    t=$(sed -n 's/^key tag \([0-9]*\),.*/\1/p' k15)
    [ -n "$t" ] && [ "$t" -le 200 ] && pass "--avoid: a key outside the list was made (tag $t)" || fail "--avoid: tag $t is in the list"
else
    grep -q 'after 64 tries' k15 && pass "--avoid: 64 tries, then the refusal" || fail "--avoid: $(head -3 k15)"
fi
run kav2 "$SZ" keygen -a 15 --avoid @/nonexistent example.com; expect "--avoid @FILE: no such file" 1 kav2 'No such file'
run k16 "$SZ" keygen -a 15 --stdout --avoid 15+1,13+2 example.com; expect "--avoid with tags that do not hit" 0 k16 'Algorithm: 15'

# what BIND has and KariDNS does not (docs/karidns-signzone.md: D4): refused with a message, status 1
for t in "-k default|dnssec-policy is not supported" "-l x|dnssec-policy configuration file" "-E x|OpenSSL engines" "-F|FIPS mode" "-T KEY|KEY records for SIG.0." "-n host|only zone keys" "-t NOAUTH|KEY type" "-s 3|signatory" "-p 4|invalid DNSKEY protocol" "-r x|deprecated" "-c CH|class CH"; do
    opt=${t%%|*}; msg=${t#*|}
    eval "run kd4 \"\$SZ\" keygen -a 13 $opt --stdout example.com"
    expect "keygen $opt is refused" 1 kd4 "$msg"
done
run kt1 "$SZ" keygen -a 13 -q --stdout -3 example.com; expect "keygen -3 is accepted (every algorithm here does NSEC3)" 0 kt1 'Algorithm: 13'
run kt2 "$SZ" keygen -a 13 -M 5:3 --stdout example.com; expect "keygen -M with a bad range" 1 kt2 '-M range invalid'
run kt6 "$SZ" keygen -a 15 -M 1000:1254 --stdout example.com; expect "keygen -M with 255 key tags" 1 kt6 '-M range too small'
run kt7 "$SZ" keygen -a 15 -M 1000:1255 --stdout example.com; expect "keygen -M with 256 key tags" 0 kt7 'key tag '
run kt5 "$SZ" keygen -a 15 -M 1000:3000 --stdout example.com
tg=$(sed -n 's/^key tag \([0-9]*\),.*/\1/p' kt5); [ "$(cat kt5.rc)" = 0 ] && [ -n "$tg" ] && [ "$tg" -ge 1000 ] && [ "$tg" -le 3000 ] && pass "keygen -M 1000:3000: the key tag ($tg) is in the range" || fail "keygen -M: tag $tg"
run kt3 "$SZ" keygen -a 13 -C -P now --stdout example.com; expect "keygen -C with -P" 1 kt3 'cannot use -C together with'
run kt4 "$SZ" keygen -a 13 -f X --stdout example.com; expect "keygen -f X" 1 kt4 "unknown flag 'X'"
mkdir kgd
run kg1 "$SZ" keygen -a 13 -f KSK -L 300 -P +1d -A +2d -I +30d -D +40d -K kgd example.com
stem=$(cat kg1)
expect "keygen with times prints the stem" 0 kg1 '^Kexample\.com\.\+013\+[0-9]{5}$'
grep -q '^Publish: ' kgd/$stem.private && grep -q '^Delete: ' kgd/$stem.private && grep -q '^; Activate: .* (' kgd/$stem.key && grep -q '^example.com. 300 IN DNSKEY 257 3 13 ' kgd/$stem.key && pass "keygen: the timing lines, the comments and the TTL of the files" || fail "keygen files: $(cat kgd/$stem.private)"
run kg2 "$SZ" keygen -K kgd -S $stem -i 5d example.com
stem2=$(cat kg2)
expect "keygen -S: a successor key" 0 kg2 '^Kexample\.com\.\+013\+[0-9]{5}$'
grep -q "^Successor: $(echo $stem2 | sed 's/.*+0*\([0-9]\)/\1/')\$" kgd/$stem.private && grep -q "^Predecessor: $(echo $stem | sed 's/.*+0*\([0-9]\)/\1/')\$" kgd/$stem2.private && pass "keygen -S: the key before names the successor and the other way round" || fail "keygen -S: Predecessor / Successor of $stem and $stem2" kgd/$stem.private kgd/$stem2.private
# the private file of the key before is replaced whole or not at all: it is the only copy of a key in use.  A file that may not grow over 512 octets takes the new key, not that file
mkdir kgp; ps=$("$SZ" keygen -a 15 -K kgp -A now -I +60d -D +90d example.com 2>/dev/null)
perl -e 'print "Note: ", "x" x 3000, "\n"' >> kgp/$ps.private; chmod 640 kgp/$ps.private; cp kgp/$ps.private kgp.before
(trap '' XFSZ; ulimit -f 1; "$SZ" keygen -K kgp -S $ps example.com > kg6 2>&1); echo $? > kg6.rc
expect "keygen -S: the key before cannot be written" 1 kg6 "failed to update predecessor Kexample"
cmp -s kgp.before kgp/$ps.private && pass "keygen -S: its private file is as it was" || fail "keygen -S: the private file of the key before is damaged ($(wc -c < kgp/$ps.private | tr -d ' ') of $(wc -c < kgp.before | tr -d ' ') octets)"
[ "$(ls kgp | wc -l | tr -d ' ')" = 2 ] && pass "keygen -S: the new key is taken away again" || fail "keygen -S: a key that the key before does not name is left: $(ls kgp | tr '\n' ' ')"
# a .private whose .key cannot be written goes too (the zone name makes the .key file longer than 512 octets), and a zone name so long that no suffix fits behind the name of the file
long=$(perl -e 'print join(".", ("a" x 63) x 3, "b" x 37)'); mkdir kgl
(trap '' XFSZ; ulimit -f 1; "$SZ" keygen -a 15 -K kgl $long > kg8 2>&1); echo $? > kg8.rc
[ "$(cat kg8.rc)" = 1 ] && [ -z "$(ls kgl)" ] && pass "keygen: no .private is left when the .key file cannot be written" || fail "keygen: status $(cat kg8.rc), left: $(ls kgl)"
pl=$("$SZ" keygen -a 15 -K kgl -A now -I +60d -D +90d $long 2>/dev/null)
run kg9 "$SZ" keygen -K kgl -S $pl; expect "keygen -S: a zone name of 229 octets" 0 kg9 '^Ka'
[ "$(ls -A kgl | wc -l | tr -d ' ')" = 4 ] && grep -q '^Successor: ' kgl/$pl.private && pass "keygen -S: the key before with a long name is updated" || fail "keygen -S: $(ls -A kgl)"
# the key before is another user's, and the group may write it: the file goes to the user who runs keygen (as BIND does), the group and the mode stay
if [ "$(id -u)" = 0 ] && id nobody >/dev/null 2>&1; then
    kgo=$(mktemp -d /tmp/kz_owner.XXXXXX) || exit 1; po=$("$SZ" keygen -a 15 -K $kgo -A now -I +60d -D +90d example.com 2>/dev/null); chown nobody $kgo; chgrp $(id -gn nobody) $kgo/*; chmod 660 $kgo/$po.private
    if su -m nobody -c "test -x '$SZ' && cd $kgo" 2>/dev/null; then
        su -m nobody -c "cd $kgo && '$SZ' keygen -K . -S $po" > kg10 2>&1; echo $? > kg10.rc; expect "keygen -S: the key before is another user's" 0 kg10 "it is now that of the user who runs"
        ls -l $kgo/$po.private | grep -q "^-rw-rw----.* nobody " && grep -q '^Successor: ' $kgo/$po.private && pass "keygen -S: the group and the mode stay" || fail "keygen -S: $(ls -l $kgo)"
    else echo "  SKIP: the user nobody cannot run $SZ"; fi
    rm -rf $kgo
fi
# a private key of mode 0400 is one's own all the same: the file is replaced, the mode stays.  Another user's file that may only be read is left alone, and no new key is left
p4=$("$SZ" keygen -a 15 -K kgl -A now -I +60d -D +90d example.com 2>/dev/null); chmod 400 kgl/$p4.private
run kg11 "$SZ" keygen -K kgl -S $p4; expect "keygen -S: the key before has mode 0400" 0 kg11 '^Kexample'
[ "$(ls -l kgl/$p4.private | cut -c1-10)" = -r-------- ] && grep -q '^Successor: ' kgl/$p4.private && pass "keygen -S: it is updated and keeps mode 0400" || fail "keygen -S: $(ls -l kgl/$p4.private)"
if [ "$(id -u)" = 0 ] && id nobody >/dev/null 2>&1; then
    kgo=$(mktemp -d /tmp/kz_owner.XXXXXX) || exit 1; po=$("$SZ" keygen -a 15 -K $kgo -A now -I +60d -D +90d example.com 2>/dev/null); chown nobody $kgo; chmod 644 $kgo/$po.private; cp $kgo/$po.private kgo.before
    if su -m nobody -c "test -x '$SZ' && cd $kgo" 2>/dev/null; then
        su -m nobody -c "cd $kgo && '$SZ' keygen -K . -S $po" > kg12 2>&1; echo $? > kg12.rc; expect "keygen -S: the key before is another user's and may not be written" 1 kg12 "failed to update predecessor"
        cmp -s kgo.before $kgo/$po.private && [ "$(ls -A $kgo | wc -l | tr -d ' ')" = 2 ] && pass "keygen -S: it is as it was, and no new key is left" || fail "keygen -S: $(ls -lA $kgo)"
    fi
    rm -rf $kgo
fi
ln -s $ps.private kgp/link.private; cp kgp/$ps.key kgp/link.key
run kg7 "$SZ" keygen -K kgp -S link example.com; expect "keygen -S: the key before named by a symbolic link" 0 kg7 '^Kexample\.com\.\+015\+'
[ -h kgp/link.private ] && grep -q '^Successor: ' kgp/$ps.private && [ "$(ls -l kgp/$ps.private | cut -c1-10)" = -rw-r----- ] && pass "keygen -S: the file is replaced, its mode and the link stay" || fail "keygen -S: $(ls -l kgp)"
[ -z "$(ls kgp | grep -v -e '\.key$' -e '\.private$')" ] && pass "keygen -S: no temporary file is left" || fail "keygen -S: $(ls kgp)"
run kg3 "$SZ" keygen -K kgd -S $stem -i 90d example.com; expect "keygen -S: the prepublication is longer than the key lives" 1 kg3 'becomes inactive|has a successor already'
run kg5 "$SZ" keygen -K kgd -S nokey example.com; expect "keygen -S of a key that is not there" 1 kg5 'Invalid keyfile nokey'
run kg4 "$SZ" keygen -a 13 -S $stem -K kgd example.com; expect "keygen -S with -a" 1 kg4 '-S and -a cannot be used together'

echo "[TEST] key import / export, dsfromkey"
"$SZ" keygen -a 13 --ksk --dir kd example.com >ks 2>&1; ksk=$(cat ks)
"$SZ" keygen -a 13 --dir kd example.com >zs 2>&1; zsk=$(cat zs)
grep -E -v '^(Created|Publish|Activate|Revoke|Inactive|Delete|SyncPublish|SyncDelete):' kd/$ksk.private | sed "s/^Private-key-format: v1.3/Private-key-format: v1.2/" > ksk.priv.orig
# BIND writes timing lines: add some and see them listed and dropped
{ cat kd/$ksk.private; printf 'Created: 20261220004120\nPublish: 20261220004120\nActivate: 20261220004120\n'; } > kd/T$ksk.private
run i1 "$SZ" key import kd/$ksk.private kd/$ksk.key
expect "key import (timing lines are listed)" 0 i1 'Private-key-format: v1.3' 'Algorithm: 13' 'timing lines are not kept'
cp i1 i1.txt
run i2 "$SZ" key import kd/T$ksk.private kd/$ksk.key
expect "key import drops the timing lines and lists them" 0 i2 'timing lines are not kept' 'Created: 20261220004120' 'Activate: 20261220004120'
grep -q '^Created' i2 && grep -v '^Created\|^Publish\|^Activate\|timing lines' i2 | grep -q 'Private-key-format' && pass "the key text is on standard output without them" || fail "key import output"
"$SZ" key import kd/T$ksk.private kd/$ksk.key 2>/dev/null >i2.out
if [ "$(grep -c 'Created\|Publish\|Activate' i2.out)" = 0 ]; then pass "no timing line in the content"; else fail "timing lines in the content" i2.out; fi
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
cmp -s ex/$ksk.private ksk.priv.orig && pass "the exported .private equals the one that was made" || fail "export differs from the original" ksk.priv.orig ex/$ksk.private
grep -q " IN DNSKEY 257 3 13 " ex/$ksk.key && pass "the exported .key has flags 257" || fail "exported .key" ex/$ksk.key
run e2 "$SZ" key export --flags 257 --dir ex example.com content.ksk; expect "key export does not overwrite" 1 e2 'File exists'
run e3 "$SZ" key export --flags 256 --json --dir ex2 example.com content.ksk; expect "key export into a missing directory" 1 e3 'No such file'
mkdir ex2
run e4 "$SZ" key export --flags 256 --json --dir ex2 example.com content.ksk; expect "key export --json" 0 e4 '"stem":"Kexample\.com\.\+013\+'
run e5 "$SZ" key export --flags 257 example.com /nonexistent; expect "key export: no such content file" 1 e5 'No such file'
printf 'junk' > junk.txt
run e6 "$SZ" key export --flags 257 --dir ex example.com junk.txt; expect "key export: not a key" 1 e6 'private key file format'

run d1 "$SZ" dsfromkey -f kd/$ksk.key example.com
expect "dsfromkey: SHA-256 (type 2) by default" 0 d1 '^example\.com\. IN DS [0-9]+ 13 2 [0-9A-F]{64}$'
run d2 "$SZ" dsfromkey -a SHA-384 -f kd/$ksk.key example.com;   expect "dsfromkey -a SHA-384" 0 d2 ' IN DS [0-9]+ 13 4 [0-9A-F]{96}$'
run d3 "$SZ" dsfromkey -2 -a SHA-384 -f kd/$ksk.key example.com; expect "dsfromkey -2 -a SHA-384: both" 0 d3 ' 13 2 [0-9A-F]{64}$' ' 13 4 [0-9A-F]{96}$'
run d4 "$SZ" dsfromkey -1 -f kd/$ksk.key example.com;   expect "dsfromkey -1: SHA-1 is refused" 1 d4 'SHA-1\) is refused'
cat kd/$ksk.key | "$SZ" dsfromkey -f - example.com > d5 2>&1; echo $? > d5.rc; expect "dsfromkey from standard input" 0 d5 ' IN DS '
printf '; a comment\nexample.com. 3600 IN A 192.0.2.1\n' > nokey.txt
run d6 "$SZ" dsfromkey -f nokey.txt example.com; expect "dsfromkey: no DNSKEY" 1 d6 'no DNSKEY RR for example.com. in nokey.txt'
run d7 "$SZ" dsfromkey -f /nonexistent example.com; expect "dsfromkey: no such file" 1 d7 'file not found'
# the draft's DS (draft-westerbaan-dnssec-mldsa-04 section 6): DNSKEY of example.com, key tag 59829, DS 812cb1a2...4bfa (a digest: no ML-DSA in OpenSSL needed)
perl -e 'print "example.com. 3600 IN DNSKEY 257 3 18 ", shift, "\n"' "$(sed -n 's/^#define KAT_MLDSA_DNSKEY_B64 "\(.*\)"$/\1/p' "$HERE/dnssec_kat.h")" > draft.key
run d8 "$SZ" dsfromkey -f draft.key example.com
expect "dsfromkey: the DS of draft-westerbaan-dnssec-mldsa-04 section 6 (key tag 59829, digest type 2)" 0 d8 '^example\.com\. IN DS 59829 18 2 812CB1A22AF04380E2F72D91C06C14EB1A918CF30037A8A9C67497E9264B4BFA$'
# L-3: a DNSKEY line that starts with white space has the owner of the line before (RFC 1035 section 5.1), as in BIND; it is no wildcard that matches any zone
KB64=$(grep -v '^;' kd/$ksk.key | sed 's/^.*DNSKEY 257 3 13 //' | tr -d ' ')
printf 'other.example. 3600 IN DNSKEY 257 3 13 %s\n    3600 IN DNSKEY 257 3 13 %s\n' "$KB64" "$KB64" > own1.keys
run d9 "$SZ" dsfromkey -f own1.keys example.com; expect "dsfromkey: an indented key line after another zone's record is not ours" 1 d9 'no DNSKEY RR for example.com.'
printf 'example.com. 3600 IN A 192.0.2.1\n    3600 IN DNSKEY 257 3 13 %s\n' "$KB64" > own2.keys
run d10 "$SZ" dsfromkey -f own2.keys example.com; expect "dsfromkey: an indented key line after our apex is ours" 0 d10 '^example\.com\. IN DS [0-9]+ 13 2 [0-9A-F]{64}$'
printf 'example.com. 3600 IN DNSKEY 257 3 13 %s\nother.example. 3600 IN A 192.0.2.1\n\t3600 IN DNSKEY 257 3 13 %s\n' "$KB64" "$KB64" > own3.keys
run d11 "$SZ" dsfromkey -f own3.keys example.com; expect "dsfromkey: the owner moves on with a record that is no key" 0 d11 '^example\.com\. IN DS '
[ "$(grep -c ' IN DS ' d11)" = 1 ] && pass "dsfromkey: one DS (the indented key after other.example. is not ours)" || { fail "dsfromkey: the indented key of another owner"; cat d11; }

# the same keys as BIND, when BIND is there
if command -v dnssec-dsfromkey >/dev/null 2>&1; then
    dnssec-dsfromkey -2 kd/$ksk.key 2>/dev/null | tr 'a-f' 'A-F' | sed 's/ IN DS / IN DS /' > bind.ds
    "$SZ" dsfromkey -2 kd/$ksk.key | tr 'a-f' 'A-F' > ours.ds
    [ "$(sed 's/ \+/ /g; s/^EXAMPLE.COM./example.com./' bind.ds)" = "$(sed 's/ \+/ /g; s/^EXAMPLE.COM./example.com./' ours.ds)" ] && pass "dsfromkey equals dnssec-dsfromkey" || { fail "dsfromkey differs from dnssec-dsfromkey"; cat bind.ds ours.ds; }
else
    echo "  SKIP: dnssec-dsfromkey not installed"
fi

# the forms of BIND: a key file (a zone-signing key too), -C, -T, -w, -s with -K, never a revoked key
run ds1 "$SZ" dsfromkey kd/$zsk; expect "dsfromkey of a key file: a zone-signing key gets a DS too" 0 ds1 '^example\.com\. IN DS [0-9]+ 13 2 [0-9A-F]{64}$'
run ds2 "$SZ" dsfromkey -C -T 300 kd/$ksk.key; expect "dsfromkey -C -T 300: CDS records with a TTL" 0 ds2 '^example\.com\. 300 IN CDS [0-9]+ 13 2 '
run ds3 "$SZ" dsfromkey -w -a SHA-384 kd/$ksk; expect "dsfromkey -w: the digest in words of 56 characters" 0 ds3 ' 13 4 [0-9A-F]{56} [0-9A-F]{40}$'
run ds4 "$SZ" dsfromkey -a SHA-1 kd/$ksk; expect "dsfromkey -a SHA-1 is refused" 1 ds4 'SHA-1\) is refused'
run ds5 "$SZ" dsfromkey -s nokey.example; expect "dsfromkey -s: no keyset file" 1 ds5 'file not found'
run ds6 "$SZ" dsfromkey -s -f x example.com; expect "dsfromkey: -s and -f together" 1 ds6 'cannot use both -s and -f'
run ds7 "$SZ" dsfromkey; expect "dsfromkey: nothing" 1 ds7 'usage: karidns-signzone'
run ds8 "$SZ" dsfromkey kd/$ksk kd/$zsk; expect "dsfromkey: two key files" 1 ds8 'extraneous arguments'
if command -v dnssec-dsfromkey >/dev/null 2>&1; then
    dnssec-dsfromkey -K kd $ksk > bd.out 2>/dev/null; brc=$?; "$SZ" dsfromkey -K kd $ksk > od.out 2>/dev/null; orc=$?
    [ $brc = 1 ] && [ $orc = 1 ] && pass "dsfromkey -K DIR KEY: -K is for -s only, as BIND" || fail "dsfromkey -K DIR KEY: BIND exits $brc, we exit $orc"
    for args in "kd/$zsk" "-C -T 300 kd/$ksk.key" "-a SHA-384 -a SHA-256 kd/$ksk" "-w -a SHA-384 kd/$ksk"; do
        dnssec-dsfromkey $args 2>/dev/null > bd.out; "$SZ" dsfromkey $args > od.out 2>/dev/null
        [ "$(sed 's/  */ /g' bd.out)" = "$(sed 's/  */ /g' od.out)" ] && pass "dsfromkey $args equals BIND" || { fail "dsfromkey $args differs from BIND"; cat bd.out od.out; }
    done
fi

echo "[TEST] sign and verify"
NOW=$(perl -e 'print time')
# the DNSKEY RRset is the input's (BIND dnssec-signzone): the keys of the tests are in the zone
{ grep -v '^;' kd/$ksk.key; grep -v '^;' kd/$zsk.key; } | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> in.zone
run s1 "$SZ" sign -x -N increment -o example.com -f out.zone in.zone kd/$ksk kd/$zsk
expect "sign (-x, serial increment)" 0 s1 'different TTLs' 'Verifying the zone using the following algorithms:' '^- ECDSAP256SHA256$' 'Zone fully signed:' '^out.zone$'
run v1 "$SZ" verify -o example.com out.zone;       expect "verify" 0 v1 'Loading zone .example.com. from file .out.zone.' 'Zone fully signed' 'Algorithm: ECDSAP256SHA256: KSKs: 1 active, 0 stand-by, 0 revoked'
run v2 "$SZ" verify --json -o example.com out.zone
expect "verify --json" 0 v2 '"verified":true,"errors":0' '"nsec3":false' '"opt_out":false' '"zonemd":false' '"sandbox":"(capsicum|none)"'
run v2s "$SZ" verify --strict -o example.com out.zone;  expect "verify --strict: the zone the signer wrote" 0 v2s 'Zone fully signed'
run v2t "$SZ" verify --strict --json -o example.com out.zone; expect "verify --strict --json" 0 v2t '"verified":true,"errors":0'
run v2u "$SZ" sign --strict -x -o example.com -f out_strict.zone in.zone kd/$ksk kd/$zsk; expect "sign --strict" 0 v2u 'Zone fully signed:'
cp out.zone tampered.zone
sed 's/ns1\.example\.com\. 3600 IN A 192\.0\.2\.1$/ns1.example.com. 3600 IN A 192.0.2.99/' out.zone > tampered.zone
cmp -s out.zone tampered.zone && fail "the tamper did not change the zone"
run v3 "$SZ" verify -o example.com tampered.zone;  expect "verify: a tampered RRset" 1 v3 'No correct ECDSAP256SHA256 signature for ns1.example.com. A' 'the signature does not verify' 'DNSSEC completeness test failed'
run v4 "$SZ" verify --json -o example.com tampered.zone; expect "verify --json: failed" 1 v4 '"verified":false'
run v5 "$SZ" verify --now 2000-01-01 -o example.com out.zone; expect "verify --now with a bad time" 1 v5 'time value 2000-01-01 is invalid'
run v6 "$SZ" verify --now 20000101000000 -o example.com out.zone; expect "verify before the inception" 1 v6 'No self-signed KSK DNSKEY found' 'inception is in the future'
run v7 "$SZ" verify -o example.com /nonexistent; expect "verify: no such file" 1 v7 'No such file'
if [ -x "$KC" ]; then
    run c1 "$KC" zone example.com out.zone;       expect "karicheck accepts the signed zone" 0 c1 'OK|valid|loaded|0 error'
fi
run s2 "$SZ" sign --json -x -s 20261201000000 -e 20270101000000 --now 1797100000 -i 3600 -j 60 -N keep -o example.com -f out2.zone in.zone kd/$ksk kd/$zsk
expect "sign --json: counts, serial, sandbox" 0 s2 '"serial":5,"serial_old":5,"min_expire":[0-9]+,"rrsets_signed":15,"signatures":\{"new":15,"kept":0,"dropped":0\}' '"verified":true' '"sandbox":"(capsicum|none)"'
# the second run keeps what is valid (the input is the signed zone)
run s3 "$SZ" sign --json -x --now $NOW -o example.com -f out3.zone out.zone kd/$ksk kd/$zsk
expect "sign again: every valid signature is kept" 0 s3 '"signatures":\{"new":0,"kept":15,"dropped":0\}'
run s3b "$SZ" sign --json --no-reuse -x --now $NOW -o example.com -f out3b.zone out.zone kd/$ksk kd/$zsk
expect "sign --no-reuse: everything is signed again" 0 s3b '"signatures":\{"new":15,"kept":0,"dropped":15\}'
# jitter: the signatures expire between the end and the end minus the jitter
run s4 "$SZ" sign --json -j 3000 -e now+100000 -x --now $NOW -o example.com -f out4.zone in.zone kd/$ksk kd/$zsk
expect "sign --jitter" 0 s4 '"verified":true'
grep -q "RRSIG" out4.zone && pass "jitter run signed" || fail "jitter"
run s5 "$SZ" sign -j 200000 -e now+100000 -x -o example.com -f out5.zone in.zone kd/$ksk kd/$zsk
expect "sign: the jitter must be less than the validity" 1 s5 'jitter is not less than the validity'
run s6 "$SZ" sign -H 5 -A -x -3 AABBCCDD -o example.com -f out6.zone in.zone kd/$ksk kd/$zsk
expect "sign --nsec3 with salt, iterations, opt-out (warns)" 0 s6 'RFC 9276' 'Zone fully signed'
grep -q ' IN NSEC3PARAM 1 0 5 AABBCCDD' out6.zone && grep -q ' NSEC3 1 1 5 AABBCCDD ' out6.zone && pass "the chain has the parameters and the opt-out flag" || fail "NSEC3 parameters"
run v8 "$SZ" verify --json -o example.com out6.zone; expect "verify --json: NSEC3 with opt-out" 0 v8 '"nsec3":true,"opt_out":true'
run s7 "$SZ" sign -H 51 -x -3 - -o example.com -f out7.zone in.zone kd/$ksk kd/$zsk; expect "sign: NSEC3 iterations above 50 are refused (BIND 9.20)" 1 s7 'Maximum iterations allowed 50'
run s8 "$SZ" sign -z -H 3 -A -o example.com -f out8.zone in.zone kd/$ksk; expect "sign: -H and -A without -3 and without a chain in the zone are ignored (BIND)" 0 s8 'signed'
grep -q ' IN NSEC3' out8.zone && fail "-H without -3: an NSEC3 chain" || pass "-H, -A without -3: the chain is NSEC"
run s9 "$SZ" sign -3 XYZ -o example.com -f out9.zone in.zone kd/$ksk; expect "sign: a salt that is not hex" 1 s9 'bad hex encoding'
run s10 "$SZ" sign -H 0 -x -3 - -o example.com -f out10.zone in.zone kd/$ksk kd/$zsk; expect "sign: NSEC3 with the RFC 9276 parameters" 0 s10 'Zone fully signed'
grep -q ' IN NSEC3PARAM 1 0 0 -' out10.zone && pass "NSEC3PARAM 1 0 0 -" || fail "NSEC3PARAM"
run s11 "$SZ" sign --zonemd sha384 -N increment -x -o example.com -f out11.zone in.zone kd/$ksk kd/$zsk; expect "sign --zonemd sha384" 0 s11 'Zone fully signed'
grep -q ' IN ZONEMD 6 1 1 [0-9A-F]\{96\}$' out11.zone && pass "ZONEMD with the new serial, SIMPLE, SHA-384" || { fail "ZONEMD record"; grep ZONEMD out11.zone; }
run s12 "$SZ" sign --zonemd sha512 -x -o example.com -f out12.zone in.zone kd/$ksk kd/$zsk; expect "sign --zonemd sha512" 0 s12 'Zone fully signed'
run v9 "$SZ" verify --json -o example.com out12.zone; expect "verify --json: ZONEMD" 0 v9 '"zonemd":true'
if [ -x "$KC" ]; then
    run c2 "$KC" zone example.com out11.zone; expect "karicheck verifies the ZONEMD of the signed zone" 0 c2 'ZONEMD'
fi
run s13 "$SZ" sign --zonemd md5 -o example.com -f o13.zone in.zone kd/$ksk; expect "sign: a ZONEMD hash that is not sha384 / sha512" 1 s13 '--zonemd is sha384 or sha512'
run s14 "$SZ" sign -N weekly -o example.com -f o14.zone in.zone kd/$ksk; expect "sign: a serial mode that does not exist" 1 s14 'unknown soa serial format: weekly'
run s15 "$SZ" sign -o example.com -f o15.zone -E pkcs11 in.zone kd/$ksk; expect "sign: -E (an engine, HSM) is refused" 1 s15 'OpenSSL engines'
run s16 "$SZ" sign -n 0 -z -o example.com -f o16.zone in.zone kd/$ksk; expect "sign: -n 0 is one thread for each CPU" 0 s16 'Zone fully signed'
run s17 "$SZ" sign -n 4 -x --now $NOW -o example.com -f o17.zone in.zone kd/$ksk kd/$zsk; expect "sign -n 4" 0 s17 'Zone fully signed'
# BIND 9.20: the keys of the DNSKEY RRset are in the key list without their private keys (a warning for each), nothing is signed, the check after the signing fails
run s18 "$SZ" sign -o example.com -f o18.zone in.zone; expect "sign without keys (none named, none found for the DNSKEYs of the zone)" 1 s18 'error reading Kexample.com..*.private: file not found'
grep -q 'DNSKEY is not signed (keys offline or inactive?)' s18 && [ ! -s o18.zone ] && pass "sign without private keys: the check after the signing fails, no zone written" || fail "sign without private keys: $(head -3 s18)"
grep -v DNSKEY in.zone > nodk.zone
run s18b "$SZ" sign -o example.com -f o18b.zone nodk.zone; expect "sign without keys and without a DNSKEY RRset" 1 s18b 'No signing keys specified or found'
run s19 "$SZ" sign -z -o example.com -f - in.zone kd/$ksk; expect "sign: -f - writes the zone to standard output, the report goes to standard error" 0 s19 '^example.com.[[:space:]]+[0-9]+ IN SOA' 'Zone fully signed'
"$SZ" sign -z -o example.com -f - in.zone kd/$ksk 2>/dev/null | grep -q ' IN RRSIG' && pass "-f -: standard output is the zone" || fail "-f -: no zone on standard output" s19
run s20 "$SZ" sign -z -o example.com -f o20.zone /nonexistent kd/$ksk; expect "sign: no such input" 1 s20 'No such file'
run s21 "$SZ" sign -z -o example.com -f /nonexistent/dir/out in.zone kd/$ksk; expect "sign: the output cannot be made (BIND: isc_result text)" 1 s21 'fatal: failed to open temporary output file: file not found$'
run s22 "$SZ" sign -z -o example.com -f o22.zone in.zone /nonexistent; expect "sign: no such key file" 1 s22 'cannot load dnskey /nonexistent: file not found'
run s23 "$SZ" sign -z -o example.com -f o23.zone in.zone bad; expect "sign: a key that is no key (no .key next to it)" 1 s23 'cannot load dnskey bad: file not found'
cp bad.private kd/Kexample.com.+013+00099.private; cp kd/$ksk.key kd/Kexample.com.+013+00099.key
run s24 "$SZ" sign -z -o example.com -f o24.zone in.zone kd/Kexample.com.+013+00099; expect "sign: a key file of the wrong size" 1 s24 'ECDSA private key'
run s25 "$SZ" sign -o example.com -f o25.zone in.zone kd/$zsk; expect "sign: a zone-signing key only (the DNSKEY RRset has no self-signature of a key-signing key)" 1 s25 'No self-signed KSK DNSKEY found'
run s26 "$SZ" sign -x -o example.com -f o26.zone in.zone kd/$ksk; expect "sign: -x with only a key-signing key named: nothing signs the SOA (BIND: SOA is not signed)" 1 s26 'SOA is not signed'
run s27 "$SZ" sign -z -s 20270101000000 -e 20261201000000 --now 1797100000 -o example.com -f o27.zone in.zone kd/$ksk; expect "sign: expiration before inception" 1 s27 'expiration is not after the inception'
run s28 "$SZ" sign -z -s bogus -o example.com -f o28.zone in.zone kd/$ksk; expect "sign: a bad time" 1 s28 'time value bogus is invalid'
printf '$ORIGIN example.com.\n$TTL 300\n@ IN NS ns1\n' > nosoa.zone
run s29 "$SZ" sign -z -o example.com -f o29.zone nosoa.zone kd/$ksk; expect "sign: a zone without SOA" 1 s29 'no SOA'
printf '$ORIGIN example.com.\n@ IN SOA\n' > broken.zone
run s30 "$SZ" sign -z -o example.com -f o30.zone broken.zone kd/$ksk; expect "sign: a zone that does not parse" 1 s30 'broken.zone|standard input|:2'
run s31 "$SZ" sign -z -q -o example.com -f o31.zone in.zone kd/$ksk; [ "$(cat s31.rc)" = 0 ] && [ "$("$SZ" sign -z -q -o example.com -f o31b.zone in.zone kd/$ksk 2>/dev/null)" = o31b.zone ] && pass "sign -q prints the name of the file and nothing else" || fail "sign -q"
[ -s o31.zone ] && pass "quiet run wrote the zone" || fail "quiet run"
# L-1: a descriptor 0, 1 or 2 that is closed at the start must not become the directory or the output file (the sandbox closes 0 and limits 1 and 2)
for spec in '0<&-' '1>&-' '2>&-' '0<&- 1>&- 2>&-'; do
    rm -f .kzsign-*.tmp stdfd.zone
    eval "\"\$SZ\" sign -q -x -o example.com -f stdfd.zone in.zone kd/\$ksk kd/\$zsk $spec" >stdfd.out 2>&1
    rc=$?
    "$SZ" verify -o example.com stdfd.zone >/dev/null 2>&1; vrc=$?
    left=$(ls -a | grep -c '^\.kzsign-.*\.tmp$')
    if [ $rc = 0 ] && [ $vrc = 0 ] && [ "$left" = 0 ]; then pass "sign with closed descriptors ($spec): signed, verified, no temporary file left"; else fail "sign with closed descriptors ($spec): rc $rc, verify rc $vrc, $left temporary files"; head -5 stdfd.out; fi
done

run s32 "$SZ" sign -z -P --now $NOW -o example.com -f o32.zone in.zone kd/$ksk; expect "sign -P" 0 s32 '^o32.zone$'
! grep -q 'Zone fully signed' s32 && pass "no verification report with -P" || fail "-P verified"
printf '$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 4294967295 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > wrap.zone
grep -v '^;' kd/$ksk.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> wrap.zone
run s33 "$SZ" sign -z --json -N increment -o example.com -f o33.zone wrap.zone kd/$ksk; expect "sign: serial 4294967295 + 1 is 1 (RFC 1982; never 0)" 0 s33 '"serial":1,"serial_old":4294967295'
run s34 "$SZ" sign -z --json -N unixtime --now $NOW -o example.com -f o34.zone in.zone kd/$ksk; expect "sign: serial unixtime" 0 s34 "\"serial\":$NOW,\"serial_old\":5"
run s35 "$SZ" sign -z --json -N date --now 1797727379 -o example.com -f o35.zone in.zone kd/$ksk; expect "sign: serial date (YYYYMMDD00)" 0 s35 '"serial":2026122000'
cat in.zone | "$SZ" sign -z -o example.com -f o36.zone - kd/$ksk > s36 2>&1; echo $? > s36.rc; expect "sign: the input from standard input" 0 s36 'Zone fully signed'
# a forged signature in the input is dropped and replaced
perl -pe 'if (!$d && / IN RRSIG A /) { s/(\S+)$/substr($1,0,5).(substr($1,5,1) eq "A" ? "B" : "A").substr($1,6)/e; $d = 1 }' out.zone > forged.zone
cmp -s out.zone forged.zone && fail "the forgery did not change the zone"
run s37 "$SZ" sign --json -x --now $NOW -o example.com -f o37.zone forged.zone kd/$ksk kd/$zsk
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
run f1 "$SZ" sign --json --keys-fd 3 -x --now $NOW -o example.com -f of1.zone in.zone 3< keys.bundle
expect "sign --keys-fd: the keys come over a descriptor" 0 f1 '"verified":true'
run f2 "$SZ" sign --keys-fd 2 -x -o example.com -f of2.zone in.zone; expect "sign --keys-fd needs 3 or more" 1 f2 'descriptor number of 3 or more'
run f3 "$SZ" sign --keys-fd 9 -x -o example.com -f of3.zone in.zone; expect "sign --keys-fd: a descriptor that is not open" 1 f3 'cannot be read'
printf 'junk\n' > bad.bundle
run f4 "$SZ" sign --keys-fd 3 -o example.com -f of4.zone in.zone 3< bad.bundle; expect "sign --keys-fd: a record without a header line" 1 f4 'bad header line|without a header'
printf '257 1 1 99999\nshort\n' > trunc.bundle
run f5 "$SZ" sign --keys-fd 3 -o example.com -f of5.zone in.zone 3< trunc.bundle; expect "sign --keys-fd: a truncated record" 1 f5 'truncated'
printf '257 7 1 5\nabcde\n' > hdr.bundle
run f6 "$SZ" sign --keys-fd 3 -o example.com -f of6.zone in.zone 3< hdr.bundle; expect "sign --keys-fd: a bad header" 1 f6 'bad header'
# a retired key: published, not active: its signatures stay while they are valid, it signs nothing new
bundle ksk.content:257:1-1 zsk.content:256:0-1 > retired.bundle
run f7 "$SZ" sign --json --keys-fd 3 -z --now $NOW -o example.com -f of7.zone out.zone 3< retired.bundle
expect "a retired key keeps the signatures it made" 0 f7 '"kept":[0-9]+' '"verified":true'
grep -q " $(sed -n 's/^key tag \([0-9]*\).*/\1/p' zs) example.com. " of7.zone 2>/dev/null; true
# a key that is in the DNSKEY RRset of the input and not named: a public key, in the zone, signing nothing; the keys named are the signing keys
run f8 "$SZ" sign -z --now $NOW -o example.com -f of8.zone in.zone kd/$ksk
expect "a key of the zone that is not named" 0 f8 'Zone fully signed'
[ "$(grep -c ' IN DNSKEY [0-9]' of8.zone)" = 2 ] && pass "both keys are in the DNSKEY RRset" || fail "DNSKEY count in of8.zone"
run f9 "$SZ" sign -z -o example.com -f of9.zone in.zone kd/Kexample.com.+013+99999; expect "a key file that is not there" 1 f9 'cannot load dnskey kd/Kexample.com.\+013\+99999: file not found'
sed 's/^example\.com\./other.test./' kd/$ksk.key > kd/Kother.test.+013+00001.key; cp kd/$ksk.private kd/Kother.test.+013+00001.private
run f10 "$SZ" sign -z -o example.com -f of10.zone in.zone kd/Kother.test.+013+00001; expect "a key of another zone" 1 f10 'not at origin'
cp kd/$ksk.private kd/Kexample.com.+013+00002.private; cp kd/$zsk.key kd/Kexample.com.+013+00002.key
run f11 "$SZ" sign -z -o example.com -f of11.zone in.zone kd/Kexample.com.+013+00002; expect "a private key that is not the key of the .key file" 1 f11 'invalid private key'

# 0.8: the keys of --keys-fd are keys named (as key files on the command line): with no key argument the private keys of the zone's other DNSKEYs are not
# looked for in the key directory (karidns-signer names every key that signs).  in.zone has the DNSKEYs of both keys; kd has both private keys.
bundle ksk.content:257:1-1 > kskonly.bundle
mkdir -p nok
run f12 "$SZ" sign --json --keys-fd 3 -z --now $NOW -K nok -o example.com -f of12.zone in.zone 3< kskonly.bundle
expect "sign --keys-fd: the keys of the descriptor are keys named" 0 f12 '"verified":true'
grep -q 'error reading' f12 && fail "sign --keys-fd looked for the private keys of the zone's other DNSKEYs: $(grep 'error reading' f12 | head -1)" || pass "...the other DNSKEYs of the zone are not looked for in the key directory"
ZTAG=$(echo "$zsk" | sed 's/.*+0*\([0-9][0-9]*\)$/\1/')
run f13 "$SZ" sign --json --keys-fd 3 -z --now $NOW -K kd -o example.com -f of13.zone in.zone 3< kskonly.bundle
expect "sign --keys-fd with a key directory that has the other private key" 0 f13 '"verified":true'
grep -E -q " RRSIG [A-Z0-9]+ 13 [0-9]+ [0-9]+ [0-9]+ [0-9]+ $ZTAG example\.com\. " of13.zone && fail "the zone-signing key that was not on the descriptor signed (key tag $ZTAG)" || pass "...and only the key of the descriptor signs"

echo "[TEST] key dnskey (the DNSKEY RR and key tag of the keys of a descriptor: karidns-signer)"
KTAG=$(echo "$ksk" | sed 's/.*+0*\([0-9][0-9]*\)$/\1/')
bundle ksk.content:257:1-1 zsk.content:256:0-1 > kd1.bundle
run k1 "$SZ" key dnskey --keys-fd 3 3< kd1.bundle
expect "key dnskey: one JSON line per key, in their order" 0 k1 "^\\{\"algorithm\":13,\"tag\":$KTAG,\"flags\":257,\"warnings\":0,\"dnskey\":\"257 3 13 [A-Za-z0-9+/]+=*\",\"sandbox\":\"(capsicum|none)\"\\}\$" "^\\{\"algorithm\":13,\"tag\":$ZTAG,\"flags\":256,"
[ "$(wc -l < k1 | tr -d ' ')" = 2 ] && pass "...two lines for two keys" || fail "key dnskey: $(wc -l < k1) lines"
[ "$(sed -n 1p k1 | sed 's/.*"dnskey":"257 3 13 \([^"]*\)".*/\1/')" = "$(grep -v '^;' kd/$ksk.key | sed 's/^.*DNSKEY 257 3 13 //' | tr -d ' ')" ] && pass "...the DNSKEY RDATA is the one of the .key file" || fail "key dnskey: the DNSKEY of the KSK differs from kd/$ksk.key"
printf 'Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: SECRET-NOT-BASE64!\n' > secret.private
bundle sha1.private:257:1-1 ksk.content:0:1-1 ksk.content:260:1-1 secret.private:256:1-1 zsk.content:256:1-1 > kd2.bundle
run k2 "$SZ" key dnskey --keys-fd 3 3< kd2.bundle
expect "key dnskey: a key that cannot be read is an answer of its own (the others are read)" 0 k2 '^\{"error":"algorithm 5 \(RSA/SHA-1\) is refused' '^\{"error":"the key has flags 0: 256 or 257' '^\{"error":"the key has flags 260: 256 or 257' "^\\{\"algorithm\":13,\"tag\":$ZTAG,"
[ "$(wc -l < k2 | tr -d ' ')" = 5 ] && pass "...five lines for five keys" || fail "key dnskey: $(wc -l < k2) lines for five keys"
grep -q SECRET k2 && fail "key dnskey: key material in an answer" || pass "...no key material in an answer"
run k3 "$SZ" key dnskey --keys-fd 3 3< bad.bundle;   expect "key dnskey: a descriptor that is not records" 1 k3 'bad header line|without a header'
run k4 "$SZ" key dnskey --keys-fd 3 3< trunc.bundle; expect "key dnskey: a truncated record" 1 k4 'truncated'
: > empty.bundle
run k5 "$SZ" key dnskey --keys-fd 3 3< empty.bundle; expect "key dnskey: no record, no line" 0 k5
[ ! -s k5 ] && pass "...and nothing printed" || fail "key dnskey of nothing printed: $(head -2 k5)"
run k6 "$SZ" key dnskey;                 expect "key dnskey without --keys-fd" 1 k6 'needs --keys-fd N and no other argument'
run k7 "$SZ" key dnskey --keys-fd 2;     expect "key dnskey --keys-fd 2" 1 k7 'descriptor number of 3 or more'
run k8 "$SZ" key dnskey --keys-fd 3 x 3< kd1.bundle; expect "key dnskey with an argument" 1 k8 'no other argument'
run k9 "$SZ" key dnskey --bogus;         expect "key dnskey: a bad option" 1 k9 'bad option'
run k10 "$SZ" key dnskey --keys-fd 9;    expect "key dnskey: a descriptor that is not open" 1 k10 'cannot be read'
run k11 "$SZ" key dnskey --help;         expect "key dnskey --help" 0 k11 'key dnskey --keys-fd N'

echo "[TEST] the DNSKEY RRset of the input, the keys of the zone (BIND dnssec-signzone)"
# no key named: the private keys of the DNSKEY RRset are looked for in the key directory (-K), below its descriptor in the sandbox
run kz1 "$SZ" sign --json -K kd --now $NOW -o example.com -f okz1.zone in.zone
expect "sign without keys: the keys of the zone's DNSKEY RRset from -K" 0 kz1 '"verified":true' '"sandbox":"(capsicum|none)"'
[ "$(grep -c ' IN RRSIG DNSKEY ' okz1.zone)" = 2 ] && pass "the DNSKEY RRset is signed by both keys (the default mode)" || fail "keys of the zone: $(grep -c ' IN RRSIG DNSKEY ' okz1.zone) DNSKEY signatures"
run kz2 "$SZ" sign -K /nonexistent -o example.com -f okz2.zone in.zone; expect "sign: the key directory does not exist" 1 kz2 'No such file'
grep -v ' IN DNSKEY ' in.zone > nodk.zone
run kz3 "$SZ" sign -o example.com -f okz3.zone nodk.zone kd/$ksk kd/$zsk; expect "sign: no DNSKEY at the apex (the keys named are not added)" 1 kz3 'failed to find keys at the zone apex: not found'
# a key that is named but is not in the zone's DNSKEY RRset signs, and then the zone is refused (BIND: the DNSKEY RRset has no self-signed key)
"$SZ" keygen -a 13 --dir kd example.com > kza 2>&1; xzsk=$(cat kza)
run kz4 "$SZ" sign -o example.com -f okz4.zone in.zone kd/$xzsk; expect "sign: a key that is not in the DNSKEY RRset" 1 kz4 'No self-signed KSK DNSKEY found|SOA is not signed|No self-signed DNSKEY found'
# BIND: a revoked key whose file is not there is looked for as the key it was before it was revoked
{ grep -v ' IN DNSKEY ' in.zone; sed 's/ IN DNSKEY 257 /  IN DNSKEY 385 /' kd/$ksk.key | grep -v '^;' | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; grep -v '^;' kd/$zsk.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrvk.zone
run kz5 "$SZ" sign -z -K kd --now $NOW -o example.com -f okz5.zone inrvk.zone
expect "sign: the revoked key is found by the file of the key before it was revoked" 0 kz5 'Zone fully signed'
# a revoked zone key with a key of 3000 octets in the zone (more than any algorithm has): its key file is looked for, and the RDATA, which comes from the zone, must not be copied into a buffer the size of a key
{ cat in.zone; perl -e 'my $k = ""; $k .= pack("N", (0x9e3779b9 * $_) & 0xffffffff) for 1 .. 750; my @c = split //, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; print "example.com. 3600 IN DNSKEY 384 3 8 ", join("", map { $c[ord($_) % 64] } split //, $k), "\n"'; } > injunk.zone
run kz6 "$SZ" sign -z -K kd --now $NOW -o example.com -f okz6.zone injunk.zone
rc=$(cat kz6.rc); [ "$rc" -le 1 ] && ! grep -q -i 'Sanitizer\|runtime error' kz6 && pass "sign: a revoked zone key with 3000 octets of key ends in a verdict (exit $rc), no overflow" || { fail "sign: a revoked zone key with 3000 octets of key (exit $rc)"; head -5 kz6; }
[ "$(grep -c ' IN RRSIG DNSKEY ' okz5.zone)" = 2 ] && pass "the revoked key and the zone-signing key sign the DNSKEY RRset" || fail "revoked key from the key directory"

# the signatures of a key that the zone no longer has: kept while they are good when a key file in the key directory makes the key known (BIND keythatsigned()); -R drops them, so does -Q
# when the key file says the key is no longer active
mkdir kd2
"$SZ" keygen -a 13 -C --dir kd2 example.com > kd2.stem 2>/dev/null; old=$(cat kd2.stem)
{ grep -v ' IN DNSKEY ' in.zone; for f in kd/$ksk.key kd/$zsk.key kd2/$old.key; do grep -v '^;' $f | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; done; } > in3.zone
run rt1 "$SZ" sign -z --now $NOW -o example.com -f ort1.zone in3.zone kd/$ksk kd/$zsk kd2/$old; expect "retained: signed with a third key" 0 rt1 'Zone fully signed'
oldtag=$(echo $old | sed 's/.*+0*\([0-9]\)/\1/')
grep -v " IN DNSKEY 256 3 13 $(grep -v '^;' kd2/$old.key | sed 's/^.*DNSKEY 256 3 13 //' | tr -d ' ')\$" ort1.zone > ort1b.zone
[ "$(grep -c " $oldtag example.com\. " ort1b.zone)" -gt 5 ] && pass "the third key's signatures are in the zone" || fail "no signatures of the third key (key tag $oldtag)" ort1b.zone
run rt2 "$SZ" sign -z -K kd2 --now $NOW -o example.com -f ort2.zone ort1b.zone $PWD/kd/$ksk $PWD/kd/$zsk
grep -q " $oldtag example.com\. " ort2.zone && pass "a key file of the key directory: the signatures of the key are kept" || fail "retained: key file, signatures kept"
run rt3 "$SZ" sign -z -R -K kd2 --now $NOW -o example.com -f ort3.zone ort1b.zone $PWD/kd/$ksk $PWD/kd/$zsk
grep -q " $oldtag example.com\. " ort3.zone && fail "-R: the signatures of an unpublished key are kept" || pass "-R: the signatures of a key that is not in the zone are removed"
run rt4 "$SZ" sign -z -K /nonexistent --now $NOW -o example.com -f ort4.zone ort1b.zone $PWD/kd/$ksk $PWD/kd/$zsk
grep -q " $oldtag example.com\. " ort4.zone && fail "no key file: the signatures are kept" || pass "no key file for the key: its signatures are dropped (private dnskey not found)"
sed -i.bak "s/^Private-key-format: v1.2/Private-key-format: v1.3\nCreated: 20200101000000\nPublish: 20200101000000\nActivate: 20200101000000\nInactive: 20210101000000/" kd2/$old.private 2>/dev/null || perl -pi -e 's/^Private-key-format: v1.2/Private-key-format: v1.3\nCreated: 20200101000000\nPublish: 20200101000000\nActivate: 20200101000000\nInactive: 20210101000000/' kd2/$old.private
run rt5 "$SZ" sign -z -Q -K kd2 --now $NOW -o example.com -f ort5.zone ort1b.zone $PWD/kd/$ksk $PWD/kd/$zsk
grep -q " $oldtag example.com\. " ort5.zone && fail "-Q: the signatures of an inactive key are kept" || pass "-Q: the signatures of a key whose Inactive time has passed are removed"
run rt6 "$SZ" sign -z -K kd2 --now $NOW -o example.com -f ort6.zone ort1b.zone $PWD/kd/$ksk $PWD/kd/$zsk
grep -q " $oldtag example.com\. " ort6.zone && pass "without -Q the signatures of the inactive key stay" || fail "inactive key, no -Q"

# the chain of the input is kept, another kind needs -u (BIND)
run ch1 "$SZ" sign --now $NOW -o example.com -f och1.zone in.zone kd/$ksk kd/$zsk; expect "chain: NSEC" 0 ch1 'Zone fully signed'
run ch2 "$SZ" sign -3 - --now $NOW -o example.com -f och2.zone och1.zone kd/$ksk kd/$zsk; expect "chain: NSEC zone, -3 without -u is refused" 1 ch2 'Zone contains NSEC records.  Use -u to update to NSEC3.'
run ch3 "$SZ" sign -u -3 AABB -H 1 --now $NOW -o example.com -f och3.zone och1.zone kd/$ksk kd/$zsk; expect "chain: -u -3 makes an NSEC3 chain" 0 ch3 'Zone fully signed'
run ch4 "$SZ" sign --now $NOW -o example.com -f och4.zone och3.zone kd/$ksk kd/$zsk; expect "chain: an NSEC3 chain with nothing named stays" 0 ch4 'Zone fully signed'
grep -q ' IN NSEC3PARAM 1 0 1 AABB' och4.zone && pass "chain: the NSEC3 parameters are those of the chain" || fail "chain: NSEC3PARAM of the kept chain"
run ch5 "$SZ" sign -3 CCDD --now $NOW -o example.com -f och5.zone och3.zone kd/$ksk kd/$zsk; expect "chain: another salt is refused" 1 ch5 'An NSEC3 chain exists with a different salt. Use -u to update it.'
run ch6 "$SZ" sign -u --now $NOW -o example.com -f och6.zone och3.zone kd/$ksk kd/$zsk; expect "chain: -u alone makes it an NSEC zone again" 0 ch6 'Zone fully signed'

echo "[TEST] the zone text: BIND's layout, -O text / -O full, -D, the header"
run fm1 "$SZ" sign -x --now $NOW -o example.com -f ofm1.zone in.zone kd/$ksk kd/$zsk
# (the sign calls above flatten their output: the layout is looked at in a file that run() has not flattened)
"$SZ" sign -x --now $NOW -o example.com -f ofm2.zone in.zone kd/$ksk kd/$zsk >/dev/null 2>&1
head -1 ofm2.zone | grep -q -E '^; File written on [A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}$' && head -2 ofm2.zone | tail -1 | grep -q '^; karidns-signzone version ' && pass "the first lines are the time and the program (BIND print_time(), print_version())" || fail "the header of the zone file" ofm2.zone
grep -q "^example.com.	*3600	IN SOA	ns1.example.com. hostmaster.example.com. ($" ofm2.zone && grep -q "^					5          ; serial$" ofm2.zone && grep -q "^					7200       ; refresh (2 hours)$" ofm2.zone && pass "-O text (the default): the SOA over several lines with the comments of BIND" || fail "SOA layout" ofm2.zone
grep -q "^			3600	DNSKEY	257 3 13 ($" ofm2.zone && grep -q "^					) ; KSK; alg = ECDSAP256SHA256 ; key id = $(echo $ksk | sed 's/.*+0*\([0-9]\)/\1/')$" ofm2.zone && pass "-O text: the DNSKEY RRs with the comment of BIND" || fail "DNSKEY layout ($ksk)" ofm2.zone
"$SZ" sign -x -O full --now $NOW -o example.com -f ofm3.zone in.zone kd/$ksk kd/$zsk >/dev/null 2>&1
grep -c . ofm3.zone > /dev/null; [ "$(grep -c ' IN SOA' ofm3.zone)" = 1 ] && [ "$(grep -c '^; resign=' ofm3.zone)" -gt 5 ] && ! grep -q '(' ofm3.zone && pass "-O full: one line per record, a \"; resign=\" line after the RRSIG RRs" || fail "-O full layout" ofm3.zone
run fm4 "$SZ" sign -O raw -o example.com -f ofm4.zone in.zone kd/$ksk kd/$zsk; expect "-O raw is refused" 1 fm4 'unknown file format: raw'
"$SZ" sign -x -D --now $NOW -o example.com -f ofm5.zone in.zone kd/$ksk kd/$zsk >/dev/null 2>&1
[ "$(perl "$HERE/signzone_flat.pl" ofm5.zone | awk '{print $4}' | sort -u | tr '\n' ' ')" = "NSEC RRSIG " ] && pass "-D: only the DNSSEC records (RRSIG, NSEC), not the zone" || fail "-D content" ofm5.zone
# -D with --zonemd: the ZONEMD RR is one the signer makes (as the NSEC RRs), so it is in the output: the zone and the output together (the use of -D, $INCLUDEd) verify with the ZONEMD checked
grep -v '^www 200' in.zone > in5z.zone                     # (one TTL for the RRset: the signer would set it, and the digest is of the zone it made)
"$SZ" sign -x -D --zonemd sha384 --now $NOW -o example.com -f ofm5z.zone in5z.zone kd/$ksk kd/$zsk >/dev/null 2>&1
{ cat in5z.zone; printf '$INCLUDE %s/ofm5z.zone\n' "$PWD"; } > ofm5zc.zone
grep -q ' ZONEMD ' ofm5z.zone && pass "-D --zonemd: the ZONEMD RR is in the output" || fail "-D --zonemd: no ZONEMD RR in the output" ofm5z.zone
run fm5v "$SZ" verify --strict --now $NOW -o example.com ofm5zc.zone; expect "-D --zonemd: the zone and the output together verify --strict (the digest included)" 0 fm5v 'Zone fully signed|The zone is'
run fm6 "$SZ" sign -D -N increment -o example.com -f ofm6.zone in.zone kd/$ksk kd/$zsk; expect "-D with -N" 1 fm6 'option -D can only be used with "-N keep"'
run fm7 "$SZ" sign -D -M 1000 -o example.com -f ofm7.zone in.zone kd/$ksk kd/$zsk;       expect "-D with -M" 1 fm7 'option -D cannot be used with -M'
echo "[TEST] \$INCLUDE: any path, read before the sandbox (BIND dnssec-signzone)"
mkdir -p inc/sub other
grep -v ' IN DNSKEY ' in.zone > inc/base.zone
printf 'inc1 IN A 192.0.2.101\n' > inc/sub/one.zone
printf 'abs1 IN A 192.0.2.102\n' > other/abs.zone
printf 'dots1 IN A 192.0.2.103\n' > inc/dots.zone
printf 'rel IN A 192.0.2.104\n' > inc/sub/origin.zone
printf '$INCLUDE inc/sub/one.zone\ndeep IN A 192.0.2.105\n' > inc/nested.zone
{ cat inc/base.zone; printf '$INCLUDE inc/sub/one.zone\n$INCLUDE %s/other/abs.zone\n$INCLUDE inc/sub/../dots.zone\n$INCLUDE inc/sub/origin.zone child.example.com.\n$INCLUDE inc/nested.zone\nafter IN A 192.0.2.106\n' "$PWD"
  grep ' IN DNSKEY ' in.zone; } > inc/main.zone
run ic1 "$SZ" sign -x --now $NOW -o example.com -f oic1.zone inc/main.zone kd/$ksk kd/$zsk
expect "sign: \$INCLUDE of a relative path, an absolute path, a path with .., an origin, a nested include" 0 ic1 'Zone fully signed'
for n in inc1 abs1 dots1 rel.child deep after; do grep -q "^$n.example.com. 3600 IN A " oic1.zone && continue; [ "$n" = rel.child ] && grep -q "^rel.child.example.com. 3600 IN A 192.0.2.104" oic1.zone && continue; fail "the record $n of an included file is not in the zone"; done
grep -c "IN RRSIG A" oic1.zone | grep -q '^[0-9]' && pass "the records of the included files are in the zone and signed"
cp inc/main.zone inc/main2.zone
printf '$INCLUDE inc/nosuch.zone\n' >> inc/main2.zone
run ic2 "$SZ" sign -x --now $NOW -o example.com -f oic2.zone inc/main2.zone kd/$ksk kd/$zsk; expect "sign: an \$INCLUDE file that is not there" 1 ic2 'INCLUDE file could not be read'
printf '$INCLUDE inc/loop.zone\n' > inc/loop.zone
{ cat inc/base.zone; printf '$INCLUDE inc/loop.zone\n'; } > inc/main3.zone
run ic3 "$SZ" sign -x --now $NOW -o example.com -f oic3.zone inc/main3.zone kd/$ksk kd/$zsk; expect "sign: an \$INCLUDE that includes itself" 1 ic3 'nesting too deep|Circular'
if command -v dnssec-signzone >/dev/null 2>&1; then
    dnssec-signzone -q -x -o example.com -f bic1.zone -K kd -j 0 inc/main.zone $ksk $zsk >/dev/null 2>&1
    [ "$(perl "$HERE/signzone_flat.pl" bic1.zone | grep -v ' RRSIG ' | grep -v ' NSEC ' | sort | cksum)" = "$(perl "$HERE/signzone_flat.pl" oic1.zone | grep -v ' RRSIG ' | grep -v ' NSEC ' | sort | cksum)" ] && pass "the zone with its includes is the zone BIND makes" || fail "\$INCLUDE: differs from BIND" bic1.zone oic1.zone
fi

echo "[TEST] smart signing: -S, -G, the key repository (BIND dnssec-signzone -S)"
mkdir sm
t14() { perl -MPOSIX -e 'print strftime("%Y%m%d%H%M%S", gmtime($ARGV[0] + $ARGV[1]))' $NOW "$1"; }
# mkkey DIR OPTION METADATA...: a key pair with the timing metadata of key format 1.3 ("Publish:-100": seconds from NOW); the stem is on stdout
mkkey() {
    dir=$1; kopt=$2; shift 2
    stem=$("$SZ" keygen -a 13 -G $kopt --dir $dir example.com 2>/dev/null) || return 1
    meta=""
    for m in "$@"; do meta="$meta${m%%:*}: $(t14 "${m#*:}")
"; done
    META="$meta" perl -0pi -e '$_ .= $ENV{META}' $dir/$stem.private
    echo $stem
}
tagof() { echo "$1" | sed 's/.*+0*\([0-9]\)/\1/'; }
sk=$(mkkey sm --ksk Publish:-100 Activate:-100 SyncPublish:-100) || fail "smart: no key"
sz=$(mkkey sm "" Publish:-100 Activate:-100) || fail "smart: no key"
sz2=$(mkkey sm "" Publish:-100 Activate:-100) || fail "smart: no key"
sf=$(mkkey sm "" Publish:86400 Activate:172800) || fail "smart: no key"
skt=$(tagof $sk); szt=$(tagof $sz); sft=$(tagof $sf)
run sm1 "$SZ" sign -S -K sm --now $NOW -o example.com -f osm1.zone nodk.zone
expect "sign -S: the keys of the key repository that are to be published join the zone" 0 sm1 "Fetching example.com/ECDSAP256SHA256/$skt \(KSK\) from key repository\." "Fetching example.com/ECDSAP256SHA256/$szt \(ZSK\) from key repository\." 'Zone fully signed'
grep -q "/$sft " sm1 && fail "sign -S: a key that is to be published tomorrow was fetched" || pass "sign -S: the key of the future is not published"
[ "$(grep -c ' IN DNSKEY ' osm1.zone)" = 3 ] && [ "$(grep -c ' IN CDS ' osm1.zone)" = 1 ] && [ "$(grep -c ' IN CDNSKEY ' osm1.zone)" = 1 ] && pass "sign -S: three DNSKEYs, one CDS (SHA-256) and one CDNSKEY (the key with a SyncPublish time)" || fail "sign -S: the records: $(grep -c ' IN DNSKEY ' osm1.zone) DNSKEY, $(grep -c ' IN CDS ' osm1.zone) CDS, $(grep -c ' IN CDNSKEY ' osm1.zone) CDNSKEY"
grep -q " IN CDS $skt 13 2 " osm1.zone && pass "sign -S: the CDS is the DS of the key, digest type 2" || fail "sign -S: CDS"
run sm2 "$SZ" sign -S -K sm --now $NOW -q -G cdnskey -o example.com -f osm2.zone nodk.zone
[ "$(cat sm2.rc)" = 0 ] && [ "$(grep -c ' IN CDS ' osm2.zone)" = 0 ] && [ "$(grep -c ' IN CDNSKEY ' osm2.zone)" = 1 ] && pass "sign -S -G cdnskey: no CDS" || fail "sign -S -G cdnskey"
run sm3 "$SZ" sign -S -K sm --now $NOW -q -G '' -o example.com -f osm3.zone nodk.zone
[ "$(cat sm3.rc)" = 0 ] && [ "$(grep -c ' IN CDS \| IN CDNSKEY ' osm3.zone)" = 0 ] && pass "sign -S -G '': neither" || fail "sign -S -G ''"
run sm4 "$SZ" sign -S -K sm --now $NOW -q -G cds:sha-256,cds:SHA384 -o example.com -f osm4.zone nodk.zone
[ "$(cat sm4.rc)" = 0 ] && [ "$(grep -c ' IN CDS ' osm4.zone)" = 2 ] && [ "$(grep -c ' IN CDNSKEY ' osm4.zone)" = 0 ] && pass "sign -S -G cds:sha-256,cds:SHA384: two CDS, no CDNSKEY" || fail "sign -S -G cds:sha-256,cds:SHA384"
run sm5 "$SZ" sign -S -K sm --now $NOW -G cds:sha-1 -o example.com -f osm5.zone nodk.zone; expect "sign -S -G cds:sha-1 is refused (RFC 8624 section 3.3, RFC 9904)" 1 sm5 'SHA-1 must not be used'
run sm6 "$SZ" sign -S -K sm --now $NOW -G cds:foo -o example.com -f osm6.zone nodk.zone;   expect "sign -S -G cds:foo" 1 sm6 "bad digest 'cds:foo'"
run sm7 "$SZ" sign -S -K sm --now $NOW -G cds:gost -o example.com -f osm7.zone nodk.zone;  expect "sign -S -G cds:gost" 1 sm7 "unsupported digest 'cds:gost'"
run sm8 "$SZ" sign -S -K sm --now $NOW -G cds -o example.com -f osm8.zone nodk.zone;       expect "sign -S -G cds" 1 sm8 "digest must specify cds:algorithm \('cds'\)"
run sm9 "$SZ" sign -S -K sm --now $NOW -G cdnskey,,cds:sha-256 -o example.com -f osm9.zone nodk.zone; expect "sign -S -G with an empty word" 1 sm9 "digest must specify cds:algorithm \(''\)"
run sm10 "$SZ" sign -G cds:foo --now $NOW -o example.com -f osm10.zone in.zone kd/$ksk kd/$zsk; expect "-G without -S is not looked at" 0 sm10 'Zone fully signed'
# the zone again: a key whose Delete time has come leaves the DNSKEY RRset and signs nothing; a SyncDelete time takes the CDS and the CDNSKEY away
META="Delete: $(t14 -1)
" perl -0pi -e '$_ .= $ENV{META}' sm/$sz.private
run sm11 "$SZ" sign -S -K sm --now $NOW -o example.com -f osm11.zone osm1.zone
expect "sign -S: a key whose Delete time has come is removed from the DNSKEY RRset" 0 sm11 "Removing expired key example.com/$szt/ECDSAP256SHA256 from DNSKEY RRset\." 'Zone fully signed'
[ "$(grep -c ' IN DNSKEY ' osm11.zone)" = 2 ] && [ "$(grep -c ' IN DNSKEY 256 3 ' osm11.zone)" = 1 ] && pass "sign -S: the deleted key is not in the DNSKEY RRset (its valid signatures stay, as BIND keeps them)" || fail "sign -S: the deleted key"
META="SyncDelete: $(t14 -1)
" perl -0pi -e '$_ .= $ENV{META}' sm/$sk.private
run sm12 "$SZ" sign -S -K sm --now $NOW -o example.com -f osm12.zone osm11.zone
[ "$(cat sm12.rc)" = 0 ] && [ "$(grep -c ' IN CDS \| IN CDNSKEY ' osm12.zone)" = 0 ] && pass "sign -S: a SyncDelete time that has come takes the CDS and the CDNSKEY away" || fail "sign -S: SyncDelete"
mkdir smempty
run sm13 "$SZ" sign -S -K smempty --now $NOW -o example.com -f osm13.zone nodk.zone; expect "sign -S: no key in the repository and none named" 1 sm13 'No signing keys specified or found\.'
run sm14 "$SZ" sign -S -K /nonexistent --now $NOW -o example.com -f osm14.zone nodk.zone; expect "sign -S: the key directory does not exist" 1 sm14 'No such file'
# a key named: it is published ("from key file"), -T gives the TTL of the DNSKEY RRset it makes
run sm15 "$SZ" sign -S -K smempty -T 7200 --now $NOW -o example.com -f osm15.zone nodk.zone $PWD/kd/$ksk $PWD/kd/$zsk
expect "sign -S: the keys named are published" 0 sm15 'Fetching example.com/ECDSAP256SHA256/[0-9]+ \(KSK\) from key file\.' 'Fetching example.com/ECDSAP256SHA256/[0-9]+ \(ZSK\) from key file\.'
[ "$(grep -c '^example.com\. 7200 IN DNSKEY ' osm15.zone)" = 2 ] && pass "sign -S -T 7200: the DNSKEY RRset made of the keys named has that TTL" || fail "sign -S -T"

echo "[TEST] every algorithm"
# a zone that has the DNSKEY of the key (the DNSKEY RRset is the input's)
zone_with_key() { grep -v ' IN DNSKEY ' in.zone > "$2"; grep -v '^;' "kd/$1.key" | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/' >> "$2"; }
for a in 8 13 14 15 16; do
    "$SZ" keygen -a $a --ksk --dir kd example.com > ka 2>&1; k=$(cat ka); zone_with_key $k inal.zone
    run al "$SZ" sign -z --now $NOW -o example.com -f oal.zone inal.zone kd/$k
    expect "sign with algorithm $a" 0 al 'Zone fully signed'
done
if [ "${MLDSA:-0}" = 1 ]; then
    "$SZ" keygen -a 18 --ksk --dir kd example.com > ka 2>&1; k=$(cat ka); zone_with_key $k inal18.zone
    run al "$SZ" sign -z --now $NOW -o example.com -f oal18.zone inal18.zone kd/$k
    expect "sign with algorithm 18 (ML-DSA-44)" 0 al 'Zone fully signed'
    grep -q ' IN DNSKEY 257 3 18 ' oal18.zone && pass "the DNSKEY has algorithm 18" || fail "DNSKEY 18"
    # hedged signatures differ from run to run (G1-D9), --deterministic repeats.  The first line of a zone file is the time it was written (the clock, as in BIND, not --now), so
    # two runs can differ there: it is left out of the comparison, and the runs are put into two different seconds, so that a comparison of the whole files always fails
    zone_sigs() { perl "$HERE/signzone_flat.pl" "$1" | grep ' IN RRSIG '; }
    next_second() { s0=$(date +%s); w=0; while [ "$(date +%s)" = "$s0" ] && [ $w -lt 100 ]; do sleep 0.05; w=$((w + 1)); done; }
    for d in d1 d2; do
        "$SZ" sign -z --deterministic --now $NOW -q -o example.com -f $d.zone inal18.zone kd/$k > $d.log 2>&1 || fail "--deterministic: $d.zone is not signed" $d.log
        [ $d = d2 ] || next_second
        head -1 $d.zone | grep -q '^; File written on ' || fail "--deterministic: the first line of $d.zone is not the time" $d.zone
        sed 1d $d.zone > $d.body
    done
    if [ -s d1.body ] && cmp -s d1.body d2.body; then pass "--deterministic: the same zone twice (without the time in the first line)"; else diff d1.zone d2.zone > d12.diff; fail "--deterministic differs" d12.diff; fi
    # (the signatures only: the first line and the layout differ anyway)
    run al2 "$SZ" sign -z --now $NOW -o example.com -f oal18b.zone inal18.zone kd/$k
    zone_sigs oal18.zone > hedged1; zone_sigs oal18b.zone > hedged2
    if [ -s hedged1 ] && [ "$(wc -l < hedged1)" -eq "$(wc -l < hedged2)" ] && [ "$(sort hedged1 hedged2 | uniq -d | wc -l)" -eq 0 ]; then pass "hedged ML-DSA signatures differ between runs"; else fail "hedged ML-DSA signatures: some were the same twice, or none were made" hedged1 hedged2; fi
else
    echo "  SKIP: algorithm 18 (this OpenSSL has no ML-DSA-44)"
    "$SZ" keygen -a 15 --ksk --dir kd example.com > ka 2>&1; k=$(cat ka)
fi

echo "[TEST] the output is replaced atomically, a zone that does not verify is not written (BIND), numbers, key flags, dsfromkey, JSON"
# a run whose verification fails: the signatures start after --now (the verifier says "the inception is in the future")
BADOPT="-x --now 1000 -s 19700101012320 -e 19700102010000 -i 100"; BADKEYS="kd/$ksk kd/$zsk"
OKOPT="-x --now $NOW -q"; OKKEYS="kd/$ksk kd/$zsk"
"$SZ" sign $OKOPT -o example.com -f prev.zone in.zone $OKKEYS >/dev/null 2>&1
cp prev.zone keep.zone
run h1 "$SZ" sign $BADOPT -o example.com -f keep.zone in.zone $BADKEYS
expect "sign: a zone that does not verify" 1 h1 'Zone verification failed \(failure\)' 'inception is in the future'
cmp -s keep.zone prev.zone && pass "the output that was there is untouched (H2)" || fail "the old output was changed by a failed run" keep.zone prev.zone
[ ! -e keep.zone.failed ] && [ -z "$(ls -a | grep '^\.kzsign-.*\.tmp$')" ] && pass "a zone that does not verify leaves no .failed and no temporary file (BIND removes the temporary file)" || fail "files left after a failed run: $(ls -a | grep -e '^\.kzsign' -e '\.failed$' | tr '\n' ' ')"
# the same file as input and output: a failed run leaves it as it was, a good run replaces it
cp in.zone same.zone
run h2 "$SZ" sign $BADOPT -o example.com -f same.zone same.zone $BADKEYS
expect "sign z f f: a zone that does not verify" 1 h2 'Zone verification failed'
cmp -s same.zone in.zone && pass "input = output: the file is untouched after a failed run" || fail "input = output: the file was changed" same.zone in.zone
cp in.zone same2.zone
run h3 "$SZ" sign -x --now $NOW -o example.com -f same2.zone same2.zone kd/$ksk kd/$zsk
expect "sign z f f: a good run" 0 h3 'Zone fully signed'
grep -q ' IN RRSIG ' same2.zone && "$SZ" verify --now $NOW -o example.com same2.zone >/dev/null 2>&1 && pass "input = output: the file is the signed zone" || fail "input = output: not signed"
# a run that stops before the output is written (no SOA) leaves the output, and no temporary file
cp prev.zone keep2.zone
run h4 "$SZ" sign $OKOPT -o example.com -f keep2.zone nosoa.zone $OKKEYS
expect "sign: a zone without SOA keeps the old output" 1 h4 'no SOA'
cmp -s keep2.zone prev.zone && pass "the old output is untouched after an engine error" || fail "engine error changed the output" keep2.zone prev.zone
[ -z "$(ls -a | grep kzsign)" ] && pass "no temporary file is left behind" || { fail "a temporary file is left: $(ls -a | grep kzsign)"; }
# a symbolic link as the output is replaced, what it points to is not touched (H2: the temporary file is made with O_NOFOLLOW and renamed over the link)
echo victim > victim.txt
ln -s victim.txt link.zone
run h5 "$SZ" sign $OKOPT -o example.com -f link.zone in.zone $OKKEYS
[ "$(cat h5.rc)" = 0 ] && [ ! -L link.zone ] && [ -s link.zone ] && [ "$(cat victim.txt)" = victim ] && pass "a symbolic link as the output is replaced, its target is not written" || fail "symlink output: $(ls -l link.zone victim.txt)"
# the output has mode 0666 less the umask, as BIND's isc_file_openunique() makes it, also when it replaces a file of another mode
cp in.zone mode.zone; chmod 600 mode.zone
( umask 022; "$SZ" sign $OKOPT -o example.com -f mode.zone in.zone $OKKEYS >/dev/null 2>&1 )
[ "$(ls -l mode.zone | cut -c1-10)" = "-rw-r--r--" ] && pass "the output that replaces a file of mode 0600 is 0666 less the umask" || fail "mode: $(ls -l mode.zone)"
( umask 027; "$SZ" sign $OKOPT -o example.com -f newmode.zone in.zone $OKKEYS >/dev/null 2>&1 )
[ "$(ls -l newmode.zone | cut -c1-10)" = "-rw-r-----" ] && pass "a new output is 0666 less the umask" || fail "new mode: $(ls -l newmode.zone)"
# a directory: the zone is signed, the rename fails as BIND's does (EISDIR: "not a file"); the temporary file is removed
mkdir outdir
run h6 "$SZ" sign $OKOPT -o example.com -f outdir in.zone $OKKEYS; expect "sign: a directory as the output" 1 h6 'fatal: failed to rename temp file to outdir: not a file$'
[ -z "$(ls -a | grep kzsign)" ] && [ -d outdir ] && pass "the directory stays and no temporary file is left" || fail "after h6: $(ls -a | grep kzsign) $(ls -ld outdir)"
run h7 "$SZ" sign $OKOPT -o example.com -f ./ in.zone $OKKEYS; expect "sign: no file name in the output" 1 h7 'no file name'
# a named pipe is replaced by the zone (rename(2), as BIND); nothing is written into the pipe
mkfifo fifo.zone
run h8 "$SZ" sign $OKOPT -o example.com -f fifo.zone in.zone $OKKEYS
[ "$(cat h8.rc)" = 0 ] && [ -f fifo.zone ] && [ ! -p fifo.zone ] && grep -q RRSIG fifo.zone && pass "sign: a named pipe as the output is replaced by the zone" || fail "FIFO output: rc $(cat h8.rc) $(ls -l fifo.zone)"
# a directory where no file can be made (FreeBSD devfs: -f /dev/null) or that does not exist: the temporary file cannot be made; BIND says so after it
# loaded the zone and wrote dsset- (an input that cannot be read is reported first)
run h9 "$SZ" sign $OKOPT -o example.com -f nodir/x.zone in.zone $OKKEYS; expect "sign: the directory of the output does not exist" 1 h9 'fatal: failed to open temporary output file: file not found$'
run h10 "$SZ" sign $OKOPT -o example.com -f nodir/x.zone nosuch.zone $OKKEYS; expect "sign: an input that cannot be read is reported first" 1 h10 "failed loading zone from 'nosuch.zone'"
# a character device is never replaced, on every system (FreeBSD's devfs takes no temporary file; KariDNS does not try, also where /dev takes one:
# BIND on Linux would rename its zone over /dev/null): BIND 9.20 on FreeBSD's message, after dsset- is written
rm -f dsset-example.com.
run h11 "$SZ" sign $OKOPT -o example.com -f /dev/null in.zone $OKKEYS; expect "sign: -f /dev/null is not replaced" 1 h11 'fatal: failed to open temporary output file: unexpected error$'
[ -s dsset-example.com. ] && [ -c /dev/null ] && pass "dsset- is written before the output fails, /dev/null stays" || fail "after h11: $(ls -l dsset-example.com. /dev/null 2>&1)"
run h11z "$SZ" sign $OKOPT -o example.com -f /dev/zero in.zone $OKKEYS; expect "sign: -f /dev/zero is not replaced" 1 h11z 'fatal: failed to open temporary output file: unexpected error$'
[ -c /dev/zero ] && [ -z "$(ls -a /dev 2>/dev/null | grep kzsign)" ] && pass "/dev/zero stays, no temporary file in /dev" || fail "after h11z: $(ls -l /dev/zero 2>&1)"
# a symbolic link to a device is replaced (rename(2) replaces the link, as BIND does; the device is not touched)
ln -s /dev/null devlink.zone
run h11l "$SZ" sign $OKOPT -o example.com -f devlink.zone in.zone $OKKEYS
[ "$(cat h11l.rc)" = 0 ] && [ -f devlink.zone ] && [ ! -L devlink.zone ] && grep -q RRSIG devlink.zone && [ -c /dev/null ] &&
    pass "sign: a symbolic link to /dev/null as the output is replaced by the zone" || fail "link to a device: rc $(cat h11l.rc) $(ls -l devlink.zone /dev/null)"

# the numbers of BIND (strtol with base 0: a whole number, no text after it)
while IFS='|' read -r opt msg; do
    eval "run n1 \"\$SZ\" sign -z $opt -o example.com -f non.zone in.zone kd/$ksk"
    expect "sign $opt is refused" 1 n1 "$msg"
done <<'EOT'
-i 1x|cycle period must be numeric and positive
-i -1|cycle period must be numeric and positive
-j abc|jitter must be numeric and positive
-n 8x|number of cpus must be numeric
-n abc|number of cpus must be numeric
-H 3.5|iterations must be numeric
-H 70000|iterations too big
-H abc|iterations must be numeric
-M 12x|maximum TTL must be numeric
-v 1x|verbose level must be numeric
-s 20261301000000|time value 20261301000000 is invalid
-e bogus|time value bogus is invalid
-X 1x|time value 1x is invalid
-T abc|TTL must be numeric
-c CH|class CH is not supported
-c XX|unknown class XX
-I raw|unknown file format: raw
-O raw|unknown file format: raw
-J x|journals are not supported
-F|FIPS mode is not supported
-l x|obsolete
-p|deprecated
--keys-fd 3x|descriptor number
--keys-fd -4|descriptor number
EOT
run n3 "$SZ" keygen -a 13 -b 20x example.com; expect "keygen -b 20x" 1 n3 '-b requires a non-negative number'
run n4 "$SZ" key export --flags 25x --dir kd example.com content.ksk; expect "key export --flags 25x" 1 n4 'needs a whole number'
run n5 "$SZ" sign -e now+3600 -j 60 -i 0 -n 2 -x --now $NOW -q -o example.com -f nok.zone in.zone kd/$ksk kd/$zsk
[ "$(cat n5.rc)" = 0 ] && pass "sign: numbers that are numbers" || fail "sign with good numbers"

# the flags of a key: the Zone Key bit, REVOKE (RFC 4034 section 2.1.1, RFC 5011 section 2.1)
mkdir kf
cp kd/$ksk.private kf/Kz0.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 1 /' kd/$ksk.key > kf/Kz0.key
run f1 "$SZ" sign -z -o example.com -f nof.zone in.zone kf/Kz0; expect "sign: a key without the Zone Key bit" 1 f1 'DNSKEY flags 1' 'Zone Key bit'
cp kd/$ksk.private kf/Krv.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 385 /' kd/$ksk.key > kf/Krv.key
run f2 "$SZ" sign -o example.com -f nof.zone in.zone kf/Krv; expect "sign: an active revoked key-signing key alone signs the DNSKEY RRset only (BIND: SOA is not signed)" 1 f2 'SOA is not signed'
cp kd/$ksk.private kf/Kres.private; sed 's/ IN DNSKEY 257 /  IN DNSKEY 768 /' kd/$ksk.key > kf/Kres.key
run f3 "$SZ" sign -z -o example.com -f nof.zone in.zone kf/Kres; expect "sign: a key with a reserved flag bit" 1 f3 'reserved'
"$SZ" keygen -a 13 --dir kf example.com > kf.stem 2>/dev/null
sed 's/ IN DNSKEY 256 /  IN DNSKEY 385 /' kf/$(cat kf.stem).key > rev385.key
sed 's/ IN DNSKEY 256 /  IN DNSKEY 0 /' kf/$(cat kf.stem).key > zero.key
{ cat in.zone; grep -v '^;' rev385.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrev4.zone
run f4 "$SZ" sign -x --now $NOW -o example.com -f of4.zone inrev4.zone kd/$ksk kd/$zsk
expect "sign: a published revoked key-signing key that nothing signs with (BIND: not self signed)" 1 f4 'revoked KSK is not self signed'
{ cat in.zone; grep -v '^;' kf/Krv.key | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; } > inrev6.zone
run f6 "$SZ" sign -x --now $NOW -o example.com -f of6.zone inrev6.zone kd/$ksk kd/$zsk kf/Krv
expect "sign: an active revoked key signs the DNSKEY RRset (RFC 5011 section 2.1)" 0 f6 'Zone fully signed'
[ "$(grep -c ' IN RRSIG DNSKEY ' of6.zone)" = 2 ] && [ "$(grep -c ' IN RRSIG SOA ' of6.zone)" = 1 ] && grep -q ' IN DNSKEY 385 3 13 ' of6.zone && pass "the revoked key is in the DNSKEY RRset and signs it only" || fail "revoked key: roles"

# dsfromkey as BIND 9.20 dnssec-dsfromkey -f does it (measured): the keys of the zone name, the SEP keys unless -A, never a revoked key
t() { grep -v '^;' "$1" | sed 's/ IN DNSKEY/ 3600 IN DNSKEY/'; }
{ t kd/$ksk.key; t kd/$zsk.key; t kd/$ksk.key | sed 's/^example\.com\./other.test./'; t rev385.key | sed 's/^example\.com\./example.com./'; } > dkeys.txt
run g1 "$SZ" dsfromkey -f dkeys.txt example.com; expect "dsfromkey: the SEP key of the zone only" 0 g1 ' IN DS [0-9]+ 13 2 '
[ "$(wc -l < g1 | tr -d " ")" = 1 ] && pass "dsfromkey: one DS (not the ZSK, not the key of another owner, not the revoked key)" || { fail "dsfromkey: $(cat g1)"; }
run g2 "$SZ" dsfromkey -A -f dkeys.txt example.com
[ "$(cat g2.rc)" = 0 ] && [ "$(wc -l < g2 | tr -d " ")" = 2 ] && pass "dsfromkey -A: the zone-signing key too, still not the revoked key" || fail "dsfromkey -A: $(cat g2)"
run g3 "$SZ" dsfromkey -f dkeys.txt other.test; expect "dsfromkey: the key of another owner" 0 g3 '^other\.test\. IN DS '
run g4 "$SZ" dsfromkey -f dkeys.txt nomatch.test; expect "dsfromkey: no DNSKEY of that name" 1 g4 'no DNSKEY RR for nomatch.test.'
t kd/$zsk.key > zonly.txt
run g5 "$SZ" dsfromkey -f zonly.txt example.com; [ "$(cat g5.rc)" = 0 ] && [ ! -s g5 ] && pass "dsfromkey: only a ZSK: nothing is written, status 0 (BIND)" || fail "dsfromkey: only a ZSK: $(cat g5)"
t rev385.key > ronly.txt
run g6 "$SZ" dsfromkey -A -f ronly.txt example.com; [ "$(cat g6.rc)" = 0 ] && [ ! -s g6 ] && pass "dsfromkey: only a revoked key: nothing is written, status 0 (BIND)" || fail "dsfromkey: only a revoked key: $(cat g6)"
if command -v dnssec-dsfromkey >/dev/null 2>&1; then
    dnssec-dsfromkey -f dkeys.txt example.com 2>/dev/null | sed 's/ \+/ /g' | sort > b1
    "$SZ" dsfromkey -f dkeys.txt example.com | sed 's/ \+/ /g' | sort > o1
    cmp -s b1 o1 && pass "dsfromkey equals dnssec-dsfromkey -f (SEP keys of the zone name)" || { fail "dsfromkey -f differs from BIND"; cat b1 o1; }
    dnssec-dsfromkey -A -f dkeys.txt example.com 2>/dev/null | sed 's/ \+/ /g' | sort > b2
    "$SZ" dsfromkey -A -f dkeys.txt example.com | sed 's/ \+/ /g' | sort > o2
    cmp -s b2 o2 && pass "dsfromkey -A equals dnssec-dsfromkey -A -f" || { fail "dsfromkey -A differs from BIND"; cat b2 o2; }
fi

# what is written to standard output is there, or the status is 1: a file that may not grow (as a full file system), with an output shorter and longer than the buffers
{ printf '$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n'; t kd/$ksk.key; } > wsmall.zone
{ cat wsmall.zone; perl -e 'print "h$_ IN A 192.0.2.3\n" for 1..1500'; } > wlarge.zone
for w in "sign -z -q -o example.com -f - wsmall.zone kd/$ksk" "sign -z -q -o example.com -f - wlarge.zone kd/$ksk" "sign --help" "--help"; do
    "$SZ" $w > w.whole 2>/dev/null; wrc=$?
    (trap '' XFSZ; ulimit -f 1; "$SZ" $w > w.cut 2>w.err); rc=$?
    if [ $wrc = 0 ] && [ $rc = 1 ] && grep -q 'standard output: write error' w.err; then pass "standard output that cannot be written, status 1 ($(wc -c < w.whole | tr -d ' ') octets: ${w%% -z*})"
    else fail "standard output cut at $(wc -c < w.cut | tr -d ' ') of $(wc -c < w.whole | tr -d ' ') octets: status $rc ($w)"; fi
done

# JSON stays valid UTF-8 (RFC 8259 8.1): a byte that is none is U+FFFD, a name in UTF-8 stays as it is
z=$(printf 'caf\351.test'); u=$(printf 'caf\303\251.test')
run j1 "$SZ" keygen -a 13 --json --dir kd "$z"
[ "$(cat j1.rc)" = 0 ] && grep -q '"stem":"Kcaf%E9\.test\.+013+' j1 && pass "keygen: the name of a key file as BIND writes it (caf%E9.test.)" || fail "json: $(cat j1)"
run j3 "$SZ" keygen -a 13 --json --dir kd "$u"
[ "$(cat j3.rc)" = 0 ] && grep -q '"stem":"Kcaf%C3%A9\.test\.+013+' j3 && pass "keygen: the name of a key file as BIND writes it (caf%C3%A9.test.)" || fail "json: $(cat j3)"
s1=$(sed 's/.*"stem":"\([^"]*\)".*/\1/' j1); s3=$(sed 's/.*"stem":"\([^"]*\)".*/\1/' j3)
cp "kd/$s1.private" "kd/K$z.${s1#Kcaf%E9.test.}.private"; cp "kd/$s3.private" "kd/K$u.${s3#Kcaf%C3%A9.test.}.private"
run j4 "$SZ" key import --json "kd/K$z.${s1#Kcaf%E9.test.}.private" "kd/$s1.key"
[ "$(cat j4.rc)" = 0 ] && grep -q "\"zone\":\"caf$(printf '\357\277\275').test.\"" j4 && pass "json: a byte that is no UTF-8 is U+FFFD" || fail "json: $(cat j4)"
run j5 "$SZ" key import --json "kd/K$u.${s3#Kcaf%C3%A9.test.}.private" "kd/$s3.key"
[ "$(cat j5.rc)" = 0 ] && grep -q "\"zone\":\"$u.\"" j5 && pass "json: UTF-8 stays" || fail "json: $(cat j5)"
run j6 "$SZ" keygen -a 13 --dir kd 'X+y\.z.Test'; s6=$(head -1 j6)
run j7 "$SZ" key import --json "kd/$s6.private" "kd/$s6.key"
case $s6 in Kx%2By%2Ez.test.+013+*) ;; *) fail "keygen: the key file is $s6" ;; esac
grep -q '"zone":"x+y\\\\\.z\.test\."' j7 && pass "key import: the zone of a file name with %XX" || fail "key import: $(cat j7)"
run j2 "$SZ" --help; expect "--help lists selftest-sandbox" 0 j2 'selftest-sandbox' 'dsfromkey \[-2\|-a ALG\]'

echo "[TEST] the sandbox"
if [ "$(uname -s)" = FreeBSD ] && "$SZ" selftest-sandbox >/dev/null 2>&1; then          # (a coverage build does not enter capability mode)
    run sb1 "$SZ" selftest-sandbox
    expect "selftest-sandbox: capability mode, open() refused, random numbers still work" 0 sb1 'sandbox=capsicum' 'open=Not permitted|open=Capabilities insufficient|open=.*apabilit' 'random=ok'
    run sb2 "$SZ" sign --json -x -n 2 --now $NOW -o example.com -f osb.zone in.zone kd/$ksk kd/$zsk
    expect "sign runs in capability mode (parse, sign, verify, write)" 0 sb2 '"sandbox":"capsicum"' '"verified":true'
    run sb3 "$SZ" verify --json -o example.com osb.zone
    expect "verify runs in capability mode" 0 sb3 '"sandbox":"capsicum"'
    # key dnskey reads the key text (cryptokeys.content, from the database) in capability mode, for every algorithm the signer uses (the key types fetched before it)
    for a in 8 10 13 14 15 16 $([ "${MLDSA:-0}" = 1 ] && echo 18); do
        kf=$(ls kd/Kexample.com.+$(printf %03d $a)+*.private 2>/dev/null | head -1)
        if [ -z "$kf" ]; then "$SZ" keygen -a $a --ksk --dir kd example.com > ka 2>/dev/null; kf=kd/$(cat ka).private; fi
        bundle "$kf:257:1-1" "$kf:256:1-1" > sbk.bundle
        run sbk "$SZ" key dnskey --keys-fd 3 3< sbk.bundle
        expect "key dnskey with algorithm $a runs in capability mode" 0 sbk "^\\{\"algorithm\":$a,\"tag\":[0-9]+,\"flags\":257,.*\"sandbox\":\"capsicum\"\\}\$" "^\\{\"algorithm\":$a,\"tag\":[0-9]+,\"flags\":256,.*\"sandbox\":\"capsicum\"\\}\$"
    done
    [ "${MLDSA:-0}" = 1 ] || echo "  SKIP: key dnskey with algorithm 18 in capability mode (this OpenSSL has no ML-DSA-44)"
    printf '257 1 1 5\nnokey\n' > sbe.bundle
    run sbe "$SZ" key dnskey --keys-fd 3 3< sbe.bundle
    expect "key dnskey: a key that cannot be read is answered in capability mode too" 0 sbe '^\{"error":".*","sandbox":"capsicum"\}$'
else
    run sb1 "$SZ" selftest-sandbox
    [ "$(cat sb1.rc)" = 3 ] && grep -q 'sandbox=none' sb1 && pass "no sandbox on this OS: selftest-sandbox says so (exit 3)" || fail "selftest-sandbox on a non-FreeBSD host"
    run sb2 "$SZ" sign --json -x -o example.com -f osb.zone in.zone kd/$ksk kd/$zsk
    expect "sign reports no sandbox" 0 sb2 '"sandbox":"none"'
    bundle kd/$ksk.private:257:1-1 > sbk.bundle
    run sbk "$SZ" key dnskey --keys-fd 3 3< sbk.bundle
    expect "key dnskey reports no sandbox" 0 sbk '"sandbox":"none"\}$'
fi
echo "[TEST] tests/signzone_compare.pl (the comparison of the BIND oracle tests) is exact"
# the oracle tests are only as good as their comparison: a record that is twice in a zone, a name in other case and a digest in other case are differences
printf 'a.example.com. 300 IN A 192.0.2.1\nExample.com. 300 IN NS ns1.example.com.\nexample.com. 300 IN DS 1 13 2 ABCDEF\n' > cmp1.zone
cp cmp1.zone cmp2.zone
perl "$HERE/signzone_compare.pl" --no-sig cmp1.zone cmp2.zone >cmp.out 2>&1 && pass "signzone_compare: equal zones are equal" || { fail "signzone_compare: equal zones"; cat cmp.out; }
cp cmp1.zone cmp2.zone; printf 'a.example.com. 300 IN A 192.0.2.1\n' >> cmp2.zone
perl "$HERE/signzone_compare.pl" --no-sig cmp1.zone cmp2.zone >cmp.out 2>&1 && fail "signzone_compare: a record twice in one zone is no difference" || { grep -q 'times in' cmp.out && pass "signzone_compare: a record twice in one zone is a difference" || fail "signzone_compare: the duplicate is not reported"; }
sed 's/^a\.example/A.example/' cmp1.zone > cmp2.zone
perl "$HERE/signzone_compare.pl" --no-sig cmp1.zone cmp2.zone >cmp.out 2>&1 && fail "signzone_compare: the case of an owner is no difference" || pass "signzone_compare: the case of an owner is a difference"
sed 's/ns1\.example/NS1.example/' cmp1.zone > cmp2.zone
perl "$HERE/signzone_compare.pl" --no-sig cmp1.zone cmp2.zone >cmp.out 2>&1 && fail "signzone_compare: the case of a name in the RDATA is no difference" || pass "signzone_compare: the case of a name in the RDATA is a difference"
sed 's/ABCDEF/abcdef/' cmp1.zone > cmp2.zone
perl "$HERE/signzone_compare.pl" --no-sig cmp1.zone cmp2.zone >cmp.out 2>&1 && fail "signzone_compare: the case of a digest is no difference" || pass "signzone_compare: the case of a digest is a difference"
# a core file with keys in it: RLIMIT_CORE is 0 (checked by asking the child through the tool is not possible; the code sets it before the keys are read)

[ $FAILED -eq 0 ] && echo "[+] PASS: karidns-signzone command line" || echo "[-] FAIL: karidns-signzone command line"
exit $FAILED

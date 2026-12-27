#!/bin/sh
# run_karicheck_content_id_test.sh - `karicheck zone --content-id` (docs/krs1-spec.md, docs/karicheck.md "Content id").
#
#   - the vectors: tests/krs1_vectors_check.pl computes tests/vectors/krs1.txt again, and karicheck gives the id of the file for the zone `plain`
#   - what is no content (order of the lines, spelling, tinydns or BIND format, a tag nobody uses, a key secret) and what is (a TTL, letter case,
#     an ACL and the order of its addresses, a tag definition that takes clients away)
#   - the id of a zone file is of its data, the id of a zone of a configuration of data and settings; the output and the JSON document say which
#   - a zone the server does not load, and settings above 32 KiB, have no id (zone.content-id, exit status 1); usage errors
#   - two servers: the zones that a primary and its secondary give out (dag axfr) have one id; a change under the same serial is seen
set -u
. "$(dirname "$0")/lib_proc.sh"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
BIN_DIR="${BIN_DIR:-$ROOT}"
KC=${KC:-$BIN_DIR/karicheck}
KARIDNS=${KARIDNS:-$BIN_DIR/karidns}
DAG=${DAG:-$BIN_DIR/dag}
[ -x "$KC" ] || { echo "SKIP: karicheck is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karicheck_cid.XXXXXX") || exit 1
chmod 755 "$T"
P=""; S=""
trap 'kari_kill_tree ${P:-} ${S:-}; rm -rf "$T"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

SOA='$TTL 300
@ 3600 IN SOA ns1 host 1 7200 3600 1209600 300'
BASE="$SOA
@ IN NS ns1
ns1 IN A 192.0.2.1"
z() { printf '%s\n' "$2" > "$T/$1.zone"; }                      # z NAME TEXT
fid() { "$KC" zone --content-id example.test "$T/$1.zone" 2>/dev/null | sed -n 's/^\[CONTENT-ID\] \([0-9a-f]\{96\}\) example\.test\. (zone data)$/\1/p'; }
conf() {                                                        # conf NAME OPTIONS ZONE-STATEMENTS [OTHER]: a configuration for $T/cfg.zone
    printf 'options { %s };\n%s\nzone "example.test" { type master; %s };\n' "$2" "${4:-}" "$3" > "$T/$1.conf"
}
cid() { "$KC" zone --content-id example.test "$T/$1.conf" 2>/dev/null | sed -n 's/^\[CONTENT-ID\] \([0-9a-f]\{96\}\) example\.test\. (zone data and settings)$/\1/p'; }
same() { if [ -n "$2" ] && [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "'$2' and '$3'"; fi; }
differ() { if [ -n "$2" ] && [ -n "$3" ] && [ "$2" != "$3" ]; then ok "$1"; else bad "$1" "'$2' and '$3'"; fi; }

echo "=== vectors ==="
if perl -MDigest::SHA -e 1 2>/dev/null; then
    OUT=$(perl tests/krs1_vectors_check.pl 2>&1) && ok "$OUT" || bad "tests/krs1_vectors_check.pl" "$OUT"
    sed 's/^\(id = \)\(.\)\(.\)/\1\3\2/' tests/vectors/krs1.txt > "$T/changed.txt"
    if perl tests/krs1_vectors_check.pl "$T/changed.txt" > /dev/null 2>&1; then bad "a changed vector is refused"; else ok "a changed vector is refused"; fi
else
    echo "  [SKIP] perl lacks Digest::SHA"
fi
z plain "$BASE
www IN A 192.0.2.10
www IN A 192.0.2.9
www IN AAAA 2001:db8::9"
ID=$(fid plain)
same "karicheck gives the id of the zone 'plain' of the vectors" "$ID" "$(tr -d '\r' < tests/vectors/krs1.txt | sed -n '/^\[zone plain\]/,/^id/s/^id = //p')"

echo "=== zone files ==="
z order "$SOA
www.example.test. 5m IN AAAA 2001:0db8:0:0::9
www IN A \\# 4 c0000209
www IN A 192.0.2.10
www IN A 192.0.2.9
ns1 IN A 192.0.2.1
@ IN NS ns1.example.test."
same "order, spelling and a repeated record do not change it" "$ID" "$(fid order)"
sed 's/^www IN A 192.0.2.9/www 299 IN A 192.0.2.9/' "$T/plain.zone" > "$T/ttl.zone"
differ "a TTL does" "$ID" "$(fid ttl)"
sed 's/^www IN A 192.0.2.9/Www IN A 192.0.2.9/' "$T/plain.zone" > "$T/case.zone"
differ "the letter case of a name does" "$ID" "$(fid case)"
same "a zone from standard input" "$ID" "$("$KC" zone --content-id example.test - < "$T/plain.zone" 2>/dev/null | awk '/^\[CONTENT-ID\]/ { print $2 }')"

echo "=== zones of a configuration ==="
cp "$T/plain.zone" "$T/cfg.zone"
conf a '' "file \"$T/cfg.zone\"; allow-transfer { 192.0.2.7; 198.51.100.0/24; key \"k1\"; key \"k2\"; };" 'key "k1" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; }; key "k2" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };'
CID=$(cid a)
differ "the settings are a part of it" "$ID" "$CID"
conf b 'additional-from-auth yes;' "allow-transfer { 192.0.2.7/32; key K2.; 198.51.100.9/24; 192.0.2.7; key k1; }; file \"$T/cfg.zone\";" 'key "k1" { algorithm hmac-sha256; secret "YW5vdGhlcm9uZQ=="; }; key "k2" { algorithm hmac-sha256; secret "YW5vdGhlcm9uZQ=="; };'
same "the spelling of the settings, the order of the keys and a secret are not" "$CID" "$(cid b)"
sed 's/192.0.2.7; 198.51.100.0\/24;/198.51.100.0\/24; 192.0.2.7;/' "$T/a.conf" > "$T/c.conf"
differ "the order of the addresses of an ACL is" "$CID" "$(cid c)"
# nothing written, the default written in the zone or in options: one id, which is not that of the zone file by itself
conf d0 '' "file \"$T/cfg.zone\";"
conf d1 '' "file \"$T/cfg.zone\"; additional-from-auth yes;"
conf d2 'additional-from-auth yes;' "file \"$T/cfg.zone\";"
conf d3 '' "file \"$T/cfg.zone\"; additional-from-auth no;"
differ "a zone of a configuration without settings and its zone file by itself" "$ID" "$(cid d0)"
same "the default of a setting written in the zone" "$(cid d0)" "$(cid d1)"
same "... and in options" "$(cid d0)" "$(cid d2)"
differ "... and another value" "$(cid d0)" "$(cid d3)"
# the settings that a secondary receives, not the text of the configuration
KEYS='key "k1" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; }; key "k2" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };'
conf i0 '' "file \"$T/cfg.zone\"; allow-transfer { none; };"
conf i1 '' "file \"$T/cfg.zone\"; allow-transfer { !key k1; 192.0.2.7; };" "$KEYS"
conf i2 '' "file \"$T/cfg.zone\"; allow-transfer { !key k2; 192.0.2.7; };" "$KEYS"
same "lists that the settings cannot say are none" "$(cid i0) $(cid i0)" "$(cid i1) $(cid i2)"
OUT=$("$KC" zone --content-id example.test "$T/i1.conf" 2>&1); RC=$?
if [ $RC -eq 0 ] && printf '%s\n' "$OUT" | grep -q "cannot say its allow-transfer"; then ok "... with a warning"; else bad "... with a warning (exit status $RC)" "$OUT"; fi
warned() {        # warned DESC yes|no CONF
    if "$KC" zone --content-id example.test "$T/$3.conf" 2>&1 | grep -q "cannot say its allow-transfer"; then _w=yes; else _w=no; fi
    if [ $_w = "$2" ]; then ok "$1"; else bad "$1 (warning: $_w)"; fi
}
warned "no warning for none" no i0
conf j1 '' "file \"$T/cfg.zone\"; allow-transfer { !192.0.2.7; key k1; };" "$KEYS"
conf j2 '' "file \"$T/cfg.zone\"; allow-transfer { !192.0.2.7; key k2; };" "$KEYS"
same "an address that is refused beside a key, without transfer-acl-match: none" "$(cid i0) $(cid i0)" "$(cid j1) $(cid j2)"
warned "... with a warning" yes j1
conf j3 '' "file \"$T/cfg.zone\"; allow-transfer { !192.0.2.7; 192.0.2.0/24; key k1; };" "$KEYS"
warned "... and one that lets fewer clients in" yes j3
conf j4 '' "file \"$T/cfg.zone\"; allow-transfer { 192.0.2.0/24; key k1; };" "$KEYS"
warned "... but not where the settings say it all" no j4
conf j5 '' "file \"$T/cfg.zone\"; allow-transfer { 192.0.2.0/24; key k1; }; tsig-key k2;" "$KEYS"
warned "addresses and a key beside the tsig-key of the zone" yes j5
conf i3 '' "file \"$T/cfg.zone\"; allow-transfer { key k1; !192.0.2.7; 192.0.2.0/24; }; transfer-acl-match any;" "$KEYS"
conf i4 '' "file \"$T/cfg.zone\"; allow-transfer { !192.0.2.7; 192.0.2.0/24; key k1; }; transfer-acl-match any;" "$KEYS"
same "keys stand behind the addresses" "$(cid i3)" "$(cid i4)"
differ "... which is another list than none" "$(cid i0)" "$(cid i3)"
warned "... and the settings say it" no i3
conf i5 '' "file \"$T/cfg.zone\";"
conf i6 'allow-transfer { any; };' "file \"$T/cfg.zone\";"
same "an allow-transfer of options does not travel" "$(cid i5)" "$(cid i6)"
conf i7 'allow-transfer { 192.0.2.7; };' "file \"$T/cfg.zone\"; tsig-key k1;" "$KEYS"
conf i8 '' "file \"$T/cfg.zone\"; tsig-key k1; allow-transfer { 192.0.2.7; };" "$KEYS"
same "... but with the tsig-key of the zone it does" "$(cid i7)" "$(cid i8)"
conf i9 '' "file \"$T/cfg.zone\"; allow-transfer { key k1; };" "$KEYS"
conf ia '' "file \"$T/cfg.zone\"; allow-transfer transport tls { key k1; };" "$KEYS"
conf ib '' "file \"$T/cfg.zone\"; allow-transfer port 853 transport tls { key k1; };" "$KEYS"
differ "a list for TLS only" "$(cid i9)" "$(cid ia)"
differ "... and for one port only" "$(cid ia)" "$(cid ib)"
conf ic '' "file \"$T/cfg.zone\"; allow-transfer { 192.0.2.7; none; 192.0.2.8; };"
conf id '' "file \"$T/cfg.zone\"; allow-transfer { 192.0.2.7; };"
same "none ends a list" "$(cid ic)" "$(cid id)"
printf 'view "in" { match-clients { 10.0.0.0/8; }; zone "example.test" { type master; file "%s/cfg.zone"; }; };\nview "out" { match-clients { any; }; zone "example.test" { type master; file "%s/ttl.zone"; }; };\n' "$T" "$T" > "$T/views.conf"
OUT=$("$KC" zone --content-id example.test "$T/views.conf" 2>/dev/null | sed -n 's/^\[CONTENT-ID\] [0-9a-f]* //p')
same "a zone of two views: a line for each, with its name" "$OUT" "example.test. (zone data and settings, view 'in')
example.test. (zone data and settings, view 'out')"
cat > "$T/data" <<'EOD'
Zexample.test:ns1.example.test:host.example.test:1:7200:3600:1209600:300:3600
&example.test::ns1.example.test:300
+ns1.example.test:192.0.2.1:300
+www.example.test:192.0.2.9:300
+www.example.test:192.0.2.10:300
3www.example.test:20010db8000000000000000000000009:300
EOD
conf t '' "file \"$T/data\"; file-format tinydns;"
conf n '' "file \"$T/cfg.zone\";"
same "a tinydns file and a zone file with the same records" "$(cid n)" "$(cid t)"
printf '%s\n$LOCATION inside\nwww IN A 10.0.0.1\n' "$(cat "$T/plain.zone")" > "$T/tag.zone"
conf t1 'location-tags { tag "inside" { 10.0.0.0/8; }; };' "file \"$T/tag.zone\";"
conf t2 'location-tags { tag "other" { 192.0.2.0/24; }; tag "INSIDE" { 10.1.1.1/8; }; tag "late" { 10.0.0.0/8; }; };' "file \"$T/tag.zone\";"
conf t3 'location-tags { tag "other" { 10.9.0.0/16; }; tag "inside" { 10.0.0.0/8; }; };' "file \"$T/tag.zone\";"
same "location tags that decide nothing for the zone do not change it" "$(cid t1)" "$(cid t2)"
differ "one that takes clients away does" "$(cid t1)" "$(cid t3)"
conf t4 'location-tags { tag "x" { 10.0.0.0/8; }; };' "file \"$T/cfg.zone\";"
same "nor do tags in a zone that has none" "$(cid n)" "$(cid t4)"

echo "=== JSON, errors ==="
if perl -MJSON::PP -e 1 >/dev/null 2>&1; then
    JC="perl $ROOT/tests/lib/json_check.pl"
    "$KC" --json zone --content-id example.test "$T/a.conf" > "$T/o.json" 2>/dev/null
    $JC "$T/o.json" valid > "$T/o.txt" 2>&1 && ok "the document is valid" || bad "the document is not valid" "$(cat "$T/o.txt")"
    same "content_id" "$CID" "$($JC "$T/o.json" get zones.0.content_id 2>&1)"
    "$KC" --json zone example.test "$T/a.conf" > "$T/o.json" 2>/dev/null
    if grep -q content_ "$T/o.json"; then bad "no content id without the option"; else ok "no content id without the option"; fi
else
    echo "  [SKIP] perl lacks JSON::PP"
fi
refused() {        # refused DESC FILE WANT-TEXT
    OUT=$("$KC" zone --content-id example.test "$2" 2>&1); RC=$?
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q "has no content id: .*$3" && ! printf '%s\n' "$OUT" | grep -q '^\[CONTENT-ID\]'; then ok "$1"; else bad "$1 (exit status $RC)" "$OUT"; fi
}
z nosoa '$TTL 300
@ IN NS ns1
ns1 IN A 192.0.2.1'
printf 'zone "example.test" { type slave; masters { 192.0.2.1; }; };\n' > "$T/nofile.conf"
refused "a secondary without a zone file has none" "$T/nofile.conf" "it has no zone file here"
refused "a zone without an SOA has none" "$T/nosoa.zone" "it has no SOA record"
z serials "$BASE
\$LOCATION-TAG in 10.0.0.0/8
\$LOCATION in
@ 3600 IN SOA ns1 host 2 7200 3600 1209600 300"
refused "a zone with two serials has none" "$T/serials.zone" "different serials"
conf long '' "file \"$T/cfg.zone\"; allow-transfer { $(awk 'BEGIN { for (i = 0; i < 3000; i++) printf "10.0.%d.%d; ", int(i / 250), i % 250 }') };"
refused "settings above 32 KiB: none, they are not left out" "$T/long.conf" "32768"
usage() { OUT=$("$KC" "$@" 2>&1); RC=$?; if [ $RC -eq 2 ]; then ok "usage error: $*"; else bad "exit status $RC, not 2: $*" "$OUT"; fi; }
usage zones --content-id "$T/a.conf"
usage zone -q --content-id example.test "$T/plain.zone"
usage zone example.test --content-id "$T/plain.zone"

echo "=== two servers ==="
if [ -x "$KARIDNS" ] && [ -x "$DAG" ]; then
    PORT1=$(kari_port 0 $((33000 + $$ % 2000))); PORT2=$((PORT1 + 1))
    USER_OPT=""
    [ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"
    cat "$T/plain.zone" - > "$T/p.zone" <<'EOD'
*.Wild IN TXT "a;b" "\"quoted\"" ""
a\.b IN MX 10 Mail.Example.net.
svc IN HTTPS 1 . alpn=h2 port=8443
x IN TYPE65280 \# 3 abcdef
EOD
    chmod 644 "$T/p.zone"
    printf 'options { port %s; bind-address { 127.0.0.1; }; pid-file "none"; %s };\nzone "example.test" { type master; file "%s/p.zone"; allow-transfer { 127.0.0.1; }; };\n' "$PORT1" "$USER_OPT" "$T" > "$T/p.conf"
    printf 'options { port %s; bind-address { 127.0.0.1; }; pid-file "none"; zone-store none; %s };\nzone "example.test" { type slave; masters { 127.0.0.1 port %s; }; allow-transfer { 127.0.0.1; }; };\n' "$PORT2" "$USER_OPT" "$PORT1" > "$T/s.conf"
    "$KARIDNS" -f "$T/p.conf" > "$T/p.log" 2>&1 & P=$!
    kari_wait_tcp_port "$PORT1" 15 || bad "the primary does not start" "$(tail -5 "$T/p.log")"
    "$KARIDNS" -f "$T/s.conf" > "$T/s.log" 2>&1 & S=$!
    # the command of docs/karicheck.md: the zone as a server gives it out, without the SOA that ends the transfer
    axfr() { "$DAG" "@127.0.0.1" -p "$1" example.test axfr +noall +answer +nohexdump 2>/dev/null | sed '$d' > "$T/$2.zone"; [ -s "$T/$2.zone" ]; }
    i=0
    while kari_poll i 100; do axfr "$PORT2" from_s && break; sleep 0.2; i=$((i + 1)); done
    axfr "$PORT1" from_p
    same "the zone of the primary and the zone of the secondary" "$(fid from_p)" "$(fid from_s)"
    same "... which is the zone file" "$(fid p)" "$(fid from_p)"
    # another address under the same serial: a secondary never asks for it, the ids show it
    kari_kill_tree "$P"; P=""
    sed 's/192.0.2.10$/192.0.2.11/' "$T/p.zone" > "$T/p2.zone" && mv "$T/p2.zone" "$T/p.zone"; chmod 644 "$T/p.zone"
    "$KARIDNS" -f "$T/p.conf" > "$T/p.log" 2>&1 & P=$!
    kari_wait_tcp_port "$PORT1" 15 || bad "the primary does not start again" "$(tail -5 "$T/p.log")"
    axfr "$PORT1" from_p
    axfr "$PORT2" from_s
    differ "a change under the same serial" "$(fid from_p)" "$(fid from_s)"
else
    echo "  [SKIP] karidns or dag is not built"
fi

echo
echo "$PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

#!/bin/sh
# ==============================================================================
# run_repeated_rr_test.sh
#
# RFC 2181 section 5: an RRset holds one RR once.  A zone may bring the same RR twice (also in another spelling, or with another letter case of a name in
# its RDATA); it is answered, transferred and counted once, as by BIND 9.20.
#  1. a zone file: the answers, the first spelling and the lowest TTL; two RRs of two tinydns locations stay two; no line of an AXFR comes twice.
#  2. the same SOA twice: karicheck takes the zone; a second, different SOA is an error.
#  3. a secondary (tests/mock_xfr_notify.pl, mode repeat): the AXFR, an IXFR that adds an RR that is there and a new one twice, an IXFR that deletes an RR twice;
#     max-records 5, as many RRs as the zone has with each once.
#  4. a catalog zone with the PTR of a member twice: the member is taken (two different PTRs: run_catalog_zone_test.sh).
# Needs perl.
# ==============================================================================
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICHECK" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karicheck dag >/dev/null || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-repeated.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
M="perl $DIR/mock_xfr_notify.pl"
PS=$(kari_port 0 $((32000 + $$ % 3000)))
PM=$(kari_port 1 $((35500 + $$ % 3000)))
PIDS=""
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    kari_kill_tree $PIDS
    kari_kill_conf "$W/s.conf"
    if [ "$FAILS" -ne 0 ]; then echo "--- primary"; cat "$W/m.log" 2>/dev/null; echo "--- s.log (tail)"; tail -25 "$W/s.log" 2>/dev/null; fi
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

HEAD='$TTL 300
@ IN SOA ns1 h 1 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1'
cat > "$W/f.zone" <<EOF
$HEAD
@ NS NS1
same A 192.0.2.5
same A 192.0.2.6
other A 192.0.2.5
SAME A 192.0.2.5
ttl 300 A 192.0.2.5
ttl 100 A 192.0.2.5
v6 AAAA 2001:db8::1
v6 AAAA 2001:0DB8:0::1
mx MX 10 Mail
mx MX 10 mail
cn CNAME Www
cn CNAME www
txt TXT a
txt TXT A
\$GENERATE 1-3 gen A 192.0.2.9
EOF
cat > "$W/t.data" <<EOF
%lo:127
%ex:192.0.2
.t.test:192.0.2.1:a:300
+x.t.test:192.0.2.5:300
+x.t.test:192.0.2.5:300
+l.t.test:192.0.2.5:300::ex
+l.t.test:192.0.2.5:300::lo
+l.t.test:192.0.2.5:300::lo
+l.t.test:192.0.2.6:300
EOF
cat > "$W/cat.zone" <<EOF
\$TTL 300
@ IN SOA invalid. invalid. 1 7200 3600 1209600 300
@ IN NS invalid.
version TXT "2"
m1.zones PTR member.test.
m1.zones PTR Member.test.
EOF
cat > "$W/s.conf" <<EOF
options { port $PS; bind-address { 127.0.0.1; }; pid-file "none"; zone-store none; allow-transfer { 127.0.0.1; }; $USER_OPT };
zone "f.test" { type master; file "$W/f.zone"; };
zone "t.test" { type master; file "$W/t.data"; file-format tinydns; };
zone "cat.test" { type master; file "$W/cat.zone"; catalog-zone yes; };
zone "s.test" { type slave; masters { 127.0.0.1 port $PM; }; primary-settings no; max-records 5; };
EOF

q() { "$DAG" @127.0.0.1 -p "$PS" "$1" "$2" +noall +answer +nohexdump +time=${3:-10} +tries=2 2>/dev/null | grep -v '^;' | awk 'NF { $1 = ""; $3 = ""; print }' | tr -s ' ' | sed 's/^ //' | sort | tr '\n' '|'; }
# want LABEL NAME TYPE EXPECTED
want() { got=$(q "$2" "$3"); [ "$got" = "$4" ] && pass "$1" || fail "$1: '$got', expected '$4'"; }
wait_serial() {
    _i=0
    while kari_poll _i 150; do q s.test SOA 1 | grep -q " hostmaster.s.test. $1 " && return 0; sleep 0.2; _i=$((_i + 1)); done
    return 1
}

echo 1 > "$W/serial"
$M xfr-primary --port "$PM" --mode repeat --state "$W" --log "$W/m.log" & PIDS="$PIDS $!"
kari_wait_log "$W/m.log" "READY port=" 15 || { fail "the mock primary did not start"; exit 1; }
"$KARIDNS" -f "$W/s.conf" > "$W/s.log" 2>&1 & PIDS="$PIDS $!"
wait_serial 1 && pass "the secondary has serial 1" || { fail "the secondary did not get serial 1"; exit 1; }

# --- 1. a zone file
want "the same line twice, also with the owner in capitals" same.f.test A "300 A 192.0.2.5|300 A 192.0.2.6|"
want "another TTL: the lowest" ttl.f.test A "100 A 192.0.2.5|"
want "another spelling of an address" v6.f.test AAAA "300 AAAA 2001:db8::1|"
want "another letter case of a name: the first stays" mx.f.test MX "300 MX 10 Mail.f.test.|"
want "a CNAME twice" cn.f.test CNAME "300 CNAME Www.f.test.|"
want "the NS RRset" f.test NS "300 NS ns1.f.test.|"
want "text with another letter case is another RR" txt.f.test TXT '300 TXT "A"|300 TXT "a"|'
want "\$GENERATE of one line" gen.f.test A "300 A 192.0.2.9|"
want "tinydns: the same line twice" x.t.test A "300 A 192.0.2.5|"
want "tinydns: two locations are two RRs, the client sees its own" l.t.test A "300 A 192.0.2.5|300 A 192.0.2.6|"
"$DAG" @127.0.0.1 -p "$PS" f.test AXFR +noall +answer +nohexdump 2>/dev/null | grep -v '^;' | awk 'NF && $4 != "SOA"' > "$W/axfr"
[ "$(wc -l < "$W/axfr")" -eq 12 ] && [ -z "$(tr 'A-Z' 'a-z' < "$W/axfr" | grep -v '^txt' | sort | uniq -d)" ] && pass "AXFR out: 12 RRs, none twice" || { fail "AXFR out:"; cat "$W/axfr"; }

# --- 2. the SOA twice
{ echo "$HEAD"; echo '@ IN SOA NS1 h 1 7200 3600 1209600 300'; } > "$W/soa.zone"
"$KARICHECK" zone soa.test "$W/soa.zone" > "$W/kc" 2>&1 && pass "karicheck takes a zone with the same SOA twice" || { fail "karicheck refuses the same SOA twice:"; cat "$W/kc"; }
{ echo "$HEAD"; echo '@ IN SOA ns2 h 1 7200 3600 1209600 300'; } > "$W/soa.zone"
if "$KARICHECK" zone soa.test "$W/soa.zone" > "$W/kc" 2>&1; then fail "karicheck takes two SOA records"
else grep -q "has 2 SOA records at the apex" "$W/kc" && pass "karicheck refuses two different SOA records" || { fail "karicheck, two SOA records:"; cat "$W/kc"; }; fi

# --- 3. a secondary
want "AXFR in: an A twice" www.s.test A "300 A 192.0.2.80|"
want "AXFR in: an MX twice" s.test MX "300 MX 10 Mail.s.test.|"
echo 2 > "$W/serial.new"; mv "$W/serial.new" "$W/serial"
$M notify --port "$PS" --name s.test | grep -q 'rcode=0' || fail "NOTIFY 2"
wait_serial 2 && pass "IXFR to serial 2" || fail "serial 2 did not come"
want "IXFR in: an RR that is there is added again" www.s.test A "300 A 192.0.2.80|"
want "IXFR in: a new RR twice" new.s.test A "300 A 192.0.2.81|"
echo 3 > "$W/serial.new"; mv "$W/serial.new" "$W/serial"
$M notify --port "$PS" --name s.test | grep -q 'rcode=0' || fail "NOTIFY 3"
wait_serial 3 && pass "IXFR to serial 3" || fail "serial 3 did not come"
want "IXFR in: a deletion that comes twice" www.s.test A ""
want "IXFR in: the rest of the zone" other.s.test A "300 A 192.0.2.9|"
grep -q "^SENT zone=s.test qtype=251 serial=3" "$W/m.log" && ! grep -q "^SENT zone=s.test qtype=252 serial=[23]" "$W/m.log" && pass "both came by IXFR" || fail "an AXFR was needed"

# --- 4. a catalog zone
kari_wait_log "$W/s.log" "Added new member 'member.test.'" 20 && pass "catalog zone: the member with its PTR twice is taken" || { fail "catalog zone:"; grep Catalog "$W/s.log"; }

echo "=== run_repeated_rr_test: $FAILS check(s) failed ==="
[ "$FAILS" -eq 0 ]

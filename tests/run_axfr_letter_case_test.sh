#!/bin/sh
# run_axfr_letter_case_test.sh - a zone transfer keeps the letters of every name as they are in the zone (RFC 5936 §3.4), owner names and names in RDATA:
# AXFR to a client, to a KariDNS secondary (also tinydns data and a zone with an SOA for each location, whose records travel in a wrapper), and the differences
# of an IXFR.  Answers to queries are compressed as before.
set -u
. "$(dirname "$0")/lib_proc.sh"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
KARIDNS=${KARIDNS:-$ROOT/karidns}
for b in "$KARIDNS" ./dag ./karictl; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_case.XXXXXX") || exit 1
chmod 755 "$T"
cleanup() { kari_kill_conf "$T/p.conf" "$T/s.conf"; rm -rf "$T"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -30 | sed 's/^/         /'; }
PP=$(kari_port 0 $((33000 + $$ % 2000))); PS=$((PP + 1))
SECRET=$(openssl rand -base64 32)
U=""; [ "$(id -u)" = "0" ] && U="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

# the owner names and RDATA of the zone, as dag writes them; a name before another one that differs only in letters
SOA="case.test. SOA Ns1.CASE.test. Host.Master.case.test."
RRS="case.test. NS Ns1.CASE.test.
case.test. NS ns2.Other.test.
Ns1.CASE.test. A 192.0.2.1
www.case.test. A 192.0.2.10
WWW2.case.test. CNAME WwW.case.test.
wWw3.case.test. CNAME www.case.test.
mail.case.test. MX 10 MX.case.test.
Mail.sub.case.test. MX 10 mx.Case.test.
mX.case.test. A 192.0.2.11
_Sip._tcp.case.test. SRV 1 2 5060 Sip.Case.test.
ptr.case.test. PTR HOST.Case.test."
MORE="new.case.test. CNAME NeW2.CASE.Test."
zone() {      # zone SERIAL RECORDS
    { printf '$TTL 300\ncase.test. IN SOA Ns1.CASE.test. Host.Master.case.test. %s 3600 900 604800 300\n' "$1"; printf '%s\n' "$2" | sed 's/^\([^ ]*\) /\1 IN /'; } > "$T/z.new"
    chmod 644 "$T/z.new"; mv "$T/z.new" "$T/z.zone"
}
want() { printf '%s\n%s\n' "$SOA" "$1" | LC_ALL=C sort -u; }
xfr() {       # xfr PORT ZONE [TYPE]: what a transfer brings, one line for each record
    ./dag @127.0.0.1 -p "$1" "$2" "${3:-AXFR}" +nohexdump +noall +answer +tries=1 +time=5 2>&1 | grep -v '^;' | awk 'NF > 4 {
        o = $1 " " $4; n = ($4 == "SOA") ? 6 : NF; for (i = 5; i <= n; i++) o = o " " $i; print o }'
}
same() {      # same DESC WANT GOT
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "$(printf '%s\n' "$2" > "$T/w"; printf '%s\n' "$3" > "$T/g"; diff "$T/w" "$T/g")"; fi
}
serial() { ./dag @127.0.0.1 -p "$1" "$2" SOA +short +nohexdump +tries=1 +time=2 2>/dev/null | awk '{ print $3 }'; }
wait_serial() { i=0; while kari_poll i 200; do [ "$(serial "$PS" case.test)" = "$1" ] && return 0; sleep 0.1; i=$((i + 1)); done; return 1; }

zone 1 "$RRS"
head_of() { printf 'options { port %s; bind-address { 127.0.0.1; }; pid-file "none"; zone-store none; %s };\ncontrol-channel { socket "%s"; algorithm hmac-sha256; secret "%s"; };\n' "$1" "$U" "$2" "$SECRET"; }
{ head_of "$PP" "$T/p.sock"
  echo 'logging { channel c { stderr; severity info; }; category xfer-out { c; }; };'
  printf 'zone "case.test" { type master; file "%s/z.zone"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port %s; }; };\n' "$T" "$PS"
  printf 'zone "td.test" { type master; file "%s/td.data"; file-format tinydns; allow-transfer { 127.0.0.1; }; };\n' "$T"
  printf 'zone "soa.test" { type master; file "%s/soa.zone"; allow-transfer { 127.0.0.1; }; };\n' "$T"; } > "$T/p.conf"
# the RDATA of these records has the name of their owner in other letters
cat > "$T/td.data" <<'EOD'
Ztd.test:Ns1.TD.test:Host.Td.test:1:3600:900:604800:300:300
&td.test::Ns1.TD.test:300
+Ns1.TD.test:192.0.2.1:300
@td.test::TD.Test:10:300
Cgo.td.test:GO.Td.test.example:300
EOD
TD="td.test. SOA Ns1.TD.test. Host.Td.test.
td.test. NS Ns1.TD.test.
Ns1.TD.test. A 192.0.2.1
td.test. MX 10 TD.Test.
go.td.test. CNAME GO.Td.test.example."
printf '$TTL 300\n$LOCATION-TAG here 127.0.0.0/8\n$LOCATION-TAG away 10.0.0.0/8\n$LOCATION here\nsoa.test. IN SOA SOA.Test. Host.SOA.test. 1 3600 900 604800 300\n$LOCATION away\nsoa.test. IN SOA soa.test. host.soa.test. 1 3600 900 604800 300\n$LOCATION none\nsoa.test. IN NS SOA.Test.\nsoa.test. IN A 192.0.2.1\nsoa.test. IN MX 5 Soa.TEST.\n' > "$T/soa.zone"
SS="soa.test. SOA SOA.Test. Host.SOA.test.
soa.test. NS SOA.Test.
soa.test. A 192.0.2.1
soa.test. MX 5 Soa.TEST."
{ head_of "$PS" "$T/s.sock"; for z in td soa; do printf 'zone "%s.test" { type slave; masters { 127.0.0.1 port %s; }; allow-transfer { 127.0.0.1; }; };\n' "$z" "$PP"; done; printf 'zone "case.test" { type slave; masters { 127.0.0.1 port %s; }; allow-transfer { 127.0.0.1; }; };\n' "$PP"; } > "$T/s.conf"
chmod 644 "$T"/*.conf "$T/td.data" "$T/soa.zone"
"$KARIDNS" -f "$T/p.conf" > "$T/p.log" 2>&1 &
kari_wait_tcp_port "$PP" 15 || { bad "the primary does not start" "$(tail -5 "$T/p.log")"; exit 1; }
same "AXFR" "$(want "$RRS")" "$(xfr "$PP" case.test | LC_ALL=C sort -u)"
same "AXFR asked for with other letters" "$(want "$RRS")" "$(xfr "$PP" CASE.TEST | LC_ALL=C sort -u)"
"$KARIDNS" -f "$T/s.conf" > "$T/s.log" 2>&1 &
wait_serial 1 || bad "the secondary has no zone" "$(tail -5 "$T/s.log")"
same "the zone of a secondary" "$(want "$RRS")" "$(xfr "$PS" case.test | LC_ALL=C sort -u)"
for z in td soa; do i=0; while kari_poll i 100; do [ -n "$(serial "$PS" "$z.test")" ] && break; sleep 0.1; i=$((i + 1)); done; done
for p in "$PP" "$PS"; do
    w="the primary"; [ "$p" = "$PS" ] && w="a secondary"
    same "tinydns data at $w" "$(printf '%s\n' "$TD" | LC_ALL=C sort -u)" "$(xfr "$p" td.test | LC_ALL=C sort -u)"
    same "a zone with an SOA for each location at $w" "$(printf '%s\n' "$SS" | LC_ALL=C sort -u)" "$(xfr "$p" soa.test | LC_ALL=C sort -u)"
done
cp "$T/p.conf" "$T/ctl.conf"; chmod 600 "$T/ctl.conf"
zone 2 "$RRS
$MORE"
./karictl -f "$T/ctl.conf" reload case.test > /dev/null 2>&1
wait_serial 2 || bad "the secondary does not get serial 2" "$(tail -5 "$T/s.log")"
grep -q "case.test/IN': IXFR started" "$T/p.log" && ok "the change went by IXFR" || bad "no IXFR" "$(tail -5 "$T/p.log")"
same "a record of an IXFR" "$(want "$RRS
$MORE")" "$(xfr "$PS" case.test | LC_ALL=C sort -u)"
zone 3 "$(printf '%s\n' "$RRS" | grep -v '^mail\.')"
./karictl -f "$T/ctl.conf" reload case.test > /dev/null 2>&1
wait_serial 3 || bad "the secondary does not get serial 3" "$(tail -5 "$T/s.log")"
same "the records an IXFR deletes" "$(want "$(printf '%s\n' "$RRS" | grep -v '^mail\.')")" "$(xfr "$PS" case.test | LC_ALL=C sort -u)"
A=$(./dag @127.0.0.1 -p "$PP" wWw.cAsE.test A +nohexdump +noall +answer +tries=2 +time=2 2>&1 | grep -v '^;')
case "$A" in "wWw.cAsE.test."*192.0.2.10*) ok "an answer has the letters of the question, as before" ;; *) bad "an answer has the letters of the question" "$A" ;; esac

echo
echo "$PASS passed, $FAILS failed"
[ $FAILS -eq 0 ]

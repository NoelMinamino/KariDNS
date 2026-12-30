#!/bin/sh
# ==============================================================================
# run_reload_transfer_rules_test.sh
#
# 0.8: a reload that changes who may transfer a zone, and what a client gets then.  P is a primary, S a secondary that takes the settings of its zones from P (Extended AXFR), both on this host.
#   1. The differences that P keeps for IXFR have the records that were deleted.  When somebody new may transfer the zone (allow-transfer, an acl or the secret of a key that it names, match-clients of
#      the view) the next IXFR is answered with the whole zone, without them; also when the rules and the data change in one reload.  A change that has nothing to do with it keeps the differences.
#   2. S takes out what its own zone { } allowed: from the "OK" of the reload on nobody gets the zone, although its settings are a mixture of its own and those of P (they were made anew within a second).
#      And a client that was let in before is let in all the time.
#      The settings can come with other data in one transfer: who may transfer the zone at S by the new ones gets the whole zone from S too, and not what was deleted; also when S has just started, from
#      its stored copy, and has no differences yet.  Another setting keeps the differences.
#   3. (a server with the test hooks: 1.5 s between the check of a transfer and its beginning) a reload comes in between that takes the zone out, or shuts it: SERVFAIL, nothing of the zone.
# SKIP without dag, karictl or perl; part 3 needs `make evict`, or the build of `make coverage`.
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR" || exit 1

command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }
for b in ./karidns ./karictl ./dag; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/reload_xfr_rules.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    for p in $SRV; do kari_kill_tree "$p"; done
    rm -rf "$T" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=0:detect_leaks=0}" KARIDNS_NOSYSLOG=1
P=$(kari_port 0 $((27000 + $$ % 2000)))
S=$(kari_port 1 $((29000 + $$ % 2000)))
SECRET="cmVsb2FkLXhmci1ydWxlcy10ZXN0LWtleS0wMDAwMDA="
OTHER="YW5vdGhlci1zZWNyZXQtb2YtdGhlLXNhbWUta2V5LTA="
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$T/ctl.conf"
chmod 600 "$T/ctl.conf"
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"$(id -gn nobody 2>/dev/null || echo nobody)\";"

# zone NAME SERIAL [with]: "with" has the record that is deleted later
zone() {
    { printf '$TTL 300\n@ IN SOA ns1 h %d 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nr%d IN A 192.0.2.%d\n' "$2" "$2" "$2"; [ -n "${3:-}" ] && printf 'gone IN TXT "deleted"\n'; } > "$T/$1.new"
    chmod 644 "$T/$1.new"
    mv "$T/$1.new" "$T/$1.zone"
}
ZONES="own acl key view both keep"
# rules OWN ACL SECRET CLIENTS BOTH EXTRA: the configuration of P
rules() {
    cat > "$T/P.conf" <<E
options { port $P; directory "$T"; pid-file "none"; $USER_OPT worker-threads 1; zone-store none; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; allow-transfer { none; }; };
control-channel { socket "$T/P.sock"; secret "$SECRET"; };
key "k" { algorithm hmac-sha256; secret "$3"; };
key "v" { algorithm hmac-sha256; secret "$SECRET"; };
key "w" { algorithm hmac-sha256; secret "$OTHER"; };
acl "who" { $2; };
view "one" {
    match-clients { $4; };
    zone "view.test" { type master; file "$T/view.zone"; allow-transfer { any; }; };
};
view "two" {
    match-clients { any; };
    zone "own.test" { type master; file "$T/own.zone"; allow-transfer { $1; }; };
    zone "acl.test" { type master; file "$T/acl.zone"; allow-transfer { who; }; };
    zone "key.test" { type master; file "$T/key.zone"; allow-transfer { key k; }; };
    zone "both.test" { type master; file "$T/both.zone"; allow-transfer { $5; }; };
    zone "keep.test" { type master; file "$T/keep.zone"; allow-transfer { any; }; };
    zone "set.test" { type master; file "$T/set.zone"; allow-transfer { any; }; ecs-trusted-resolvers { 192.0.2.77; }; };
$6
};
E
}
ctl() { c=$1; shift; ./karictl -t 60 -s "$T/$c.sock" -f "$T/ctl.conf" "$@" 2>&1; }
start() { # start NAME BINARY
    "$2" -f -c "$T/$1.conf" > "$T/$1.log" 2>&1 &
    pid=$!
    SRV="$SRV $pid"
    i=0
    until ctl "$1" status > /dev/null 2>&1; do
        sleep 0.2; i=$((i + 1))
        kill -0 "$pid" 2>/dev/null && [ $i -lt 100 ] || { echo "  FAIL: $1 does not start"; tail -5 "$T/$1.log"; exit 1; }
    done
}
reload() { r=$(ctl "$1" reload | head -1); case $r in OK*) ;; *) fail "$1: $r" ;; esac; }
# ixfr ZONE [KEY]: what an IXFR from serial 1 is answered with
ixfr() { ./dag @127.0.0.1 -p "$P" "$1.test" IXFR=1 +tcp +nohexdump +time=5 +tries=1 ${2:+-y "$2"} 2>&1; }

echo "=== the rules for transfers and a reload ==="
for z in $ZONES; do zone $z 1 with; done
zone set 1
rules none none "$SECRET" "key v" none ""
start P ./karidns

echo "== 1. the differences for IXFR"
for z in own acl key view keep; do zone $z 2; done
reload P
# (they are there for who may have them)
n=$(ixfr view "hmac-sha256:v:$SECRET" | grep -c "deleted")
[ "$n" -ge 1 ] && pass "a client that may transfer the zone gets the difference" || fail "no difference for a client that may have it: $(ixfr view "hmac-sha256:v:$SECRET" | tail -5)"
[ "$(ixfr keep | grep -c deleted)" -ge 1 ] || fail "keep.test: no difference before the change"
rules none none "$SECRET" "key v" none "    zone \"more.test\" { type master; file \"$T/set.zone\"; allow-transfer { any; }; };"
reload P
[ "$(ixfr keep | grep -c deleted)" -ge 1 ] && [ "$(ixfr view "hmac-sha256:v:$SECRET" | grep -c deleted)" -ge 1 ] && pass "a zone more in the configuration: the differences of the others stay" || fail "a difference is lost though the rules of its zone did not change"
zone both 2
rules any any "$OTHER" "key v; key w" any ""
reload P
for z in own acl key view both; do
    k=""
    case $z in key) k="hmac-sha256:k:$OTHER" ;; view) k="hmac-sha256:w:$OTHER" ;; esac
    out=$(ixfr $z "$k")
    if echo "$out" | grep -q "deleted"; then fail "$z.test: who is let in now gets a record that was deleted before"
    elif echo "$out" | grep -q "^r2\.$z\.test"; then pass "$z.test: the whole zone, nothing of before"
    else fail "$z.test: no transfer: $(echo "$out" | tail -4)"; fi
done
zone own 3
reload P
out=$(./dag @127.0.0.1 -p "$P" own.test IXFR=2 +tcp +nohexdump +time=5 +tries=1 2>&1)
echo "$out" | grep -q "^r2\.own\.test" && echo "$out" | grep -q "^r3\.own\.test" && pass "own.test: a change after that is a difference again" || fail "own.test: no difference under the new rules: $(echo "$out" | tail -4)"

echo "== 2. a secondary with settings of its primary"
sconf() {
    cat > "$T/S.conf" <<E
options { port $S; directory "$T"; pid-file "none"; $USER_OPT worker-threads 1; zone-store none; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; allow-transfer { none; }; };
control-channel { socket "$T/S.sock"; secret "$SECRET"; };
zone "set.test" { type slave; masters { 127.0.0.1 port $P; }; allow-transfer { $1; }; };
E
}
sconf any
start S ./karidns
# xfr.pl PORT SECONDS: transfers of set.test one after the other: how many had the zone, how many had not
cat > "$T/xfr.pl" <<'E'
use strict; use IO::Socket::INET; use Time::HiRes qw(time);
my ($port, $secs) = @ARGV; my ($yes, $no, $end) = (0, 0, time + $secs);
while (time < $end) {
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 2) or next;
    $s->syswrite(pack('n/a', pack('n6', 7, 0, 1, 0, 0, 0) . "\3set\4test\0" . pack('n2', 252, 1)));
    my ($b, $r) = ('', ''); vec($r, fileno($s), 1) = 1;
    while (length($b) < 14 && select(my $x = $r, undef, undef, 2) > 0) { $s->sysread($b, 65535, length $b) or last }
    length($b) >= 14 && (unpack('n', substr $b, 4, 2) & 15) == 0 && unpack('n', substr $b, 8, 2) > 0 ? $yes++ : $no++;
}
print "$yes $no\n";
E
i=0
while [ "$(perl "$T/xfr.pl" "$S" 0.05 | cut -d' ' -f1)" = 0 ] && [ $i -lt 100 ]; do sleep 0.2; i=$((i + 1)); done
ctl S zonestatus set.test | grep -qi "settings" && echo "  ($(ctl S zonestatus set.test | grep -i settings | head -1))"
sconf "192.0.2.9"
reload S
set -- $(perl "$T/xfr.pl" "$S" 1.5)
[ "$1" = 0 ] && [ "$2" -gt 0 ] && pass "from the end of the reload on nobody gets the zone ($2 were refused)" || fail "$1 of $(($1 + $2)) transfers after the reload were judged by the rules of before"
sconf any
reload S
set -- $(perl "$T/xfr.pl" "$S" 1.5)
[ "$2" = 0 ] && [ "$1" -gt 0 ] && pass "and when it is opened again everybody does ($1)" || fail "$2 of $(($1 + $2)) transfers after the zone was opened were refused"

echo "== 2b. rules and data come to a secondary in one transfer"
# one configuration of P: RULE EXTRA of the zones that S takes; S signs with the key k
pair() {
    rules none none "$SECRET" "key v" none "    zone \"sec.test\" { type master; file \"$T/sec.zone\"; allow-transfer { $1; }; $2 };
    zone \"fst.test\" { type master; file \"$T/fst.zone\"; allow-transfer { $1; }; $2 };
    zone \"big.test\" { type master; file \"$T/big.zone\"; allow-transfer { $1; }; $2 };"
}
s_ixfr() { ./dag @127.0.0.1 -p "$S" "$1.test" "IXFR=$2" +tcp +nohexdump +time=5 +tries=1 ${3:+-y "$3"} 2>&1; }
# ... with a REFRESH of 2 s: S asks P for the difference
szone() { zone "$@"; sed 's/ 3600 600 / 2 1 /' "$T/$1.zone" > "$T/$1.new" && chmod 644 "$T/$1.new" && mv "$T/$1.new" "$T/$1.zone"; }
s_has() { # ZONE SERIAL: until S has it
    i=0
    until ./dag @127.0.0.1 -p "$S" "$1.test" SOA +short +time=1 +tries=1 2>/dev/null | grep -q " $2 2 1 "; do
        sleep 0.3; i=$((i + 1))
        [ $i -lt 100 ] || { fail "S does not get $1.test with serial $2: $(tail -3 "$T/S.log")"; return 1; }
    done
}
# old.pl PORT SECONDS SERIAL: transfers of big.test without a key, one after the other: how many had the version with this serial, how many another one
cat > "$T/old.pl" <<'E'
use strict; use IO::Socket::INET; use Time::HiRes qw(time);
my ($port, $secs, $serial) = @ARGV; my ($old, $new, $end) = (0, 0, time + $secs);
while (time < $end) {
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 2) or next;
    $s->syswrite(pack('n/a', pack('n6', 7, 0, 1, 0, 0, 0) . "\3big\4test\0" . pack('n2', 252, 1)));
    my ($b, $r) = ('', ''); vec($r, fileno($s), 1) = 1;
    while (length($b) < 200 && select(my $x = $r, undef, undef, 2) > 0) { $s->sysread($b, 65535, length $b) or last }
    next if length($b) < 200 || (unpack('n', substr $b, 4, 2) & 15) != 0;
    index(substr($b, 0, 200), pack('N2', $serial, 2)) >= 0 ? $old++ : $new++;
}
print "$old $new\n";
E
KEY="hmac-sha256:k:$SECRET"
for p in $SRV; do kari_kill_tree "$p"; done
SRV=""; rm -f "$T/P.sock" "$T/S.sock"
mkdir "$T/store"; [ "$(id -u)" = "0" ] && chown nobody "$T/store"
for z in sec fst; do szone $z 1 with; done
bzone() { szone big "$@"; awk 'BEGIN { for (i = 0; i < 150000; i++) printf "n%d TXT \"%d\"\n", i, i }' >> "$T/big.zone"; }
bzone 1 with
pair "key k" ""
cat > "$T/S.conf" <<E
options { port $S; directory "$T"; pid-file "none"; $USER_OPT worker-threads 1; min-refresh-time 1; min-retry-time 1; zone-store "$T/store"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; };
control-channel { socket "$T/S.sock"; secret "$SECRET"; };
key "k" { algorithm hmac-sha256; secret "$SECRET"; };
zone "sec.test" { type slave; masters { 127.0.0.1 port $P key k; }; };
zone "fst.test" { type slave; masters { 127.0.0.1 port $P key k; }; };
zone "big.test" { type slave; masters { 127.0.0.1 port $P key k; }; };
E
start P ./karidns
start S ./karidns
s_has sec 1 && s_has fst 1 && s_has big 1
s_ixfr sec 1 | grep -q "deleted" && fail "sec.test: S gives the zone to everybody at the start"
# another setting and other data: a difference, for who may have it
szone sec 2
pair "key k" "ecs-trusted-resolvers { 192.0.2.77; };"
reload P; s_has sec 2
s_ixfr sec 1 "$KEY" | grep -q "deleted" && pass "another setting came with the data: S gives the difference" || fail "sec.test: no difference: $(s_ixfr sec 1 "$KEY" | tail -4)"
# the rules and the data.  S has just started: fst.test is as it was in the store
sleep 2
kari_kill_tree "$pid"; rm -f "$T/S.sock"
start S ./karidns
s_has sec 2; s_has fst 1; s_has big 1
szone sec 3; szone fst 2; bzone 2
perl "$T/old.pl" "$S" 12 1 > "$T/old.out" & OLD=$!
pair any "ecs-trusted-resolvers { 192.0.2.77; };"
reload P; s_has sec 3; s_has fst 2; s_has big 2
wait $OLD
set -- $(cat "$T/old.out")
[ "$1" = 0 ] && [ "$2" -gt 0 ] && pass "big.test, asked all the time: nobody who is let in now gets the version before ($2 transfers of the new one)" || fail "big.test: $1 transfers of the version before for who is let in only now ($2 of the new one)"
i=0; until s_ixfr fst 2 | grep -q "SOA" || [ $i -ge 50 ]; do sleep 0.2; i=$((i + 1)); done      # (the transfers of big.test that were broken off end: transfers-out)
for q in "sec 1" "sec 2" "fst 1"; do
    out=$(s_ixfr $q); z=${q% *}
    if echo "$out" | grep -q "deleted\|^r1\.\|^r2\.sec"; then fail "$z.test from serial ${q#* }: S gives a record that was deleted before to who is let in now"
    elif echo "$out" | grep -q "^ns1\.$z\.test"; then pass "$z.test from serial ${q#* }: the whole zone, nothing of before"
    else fail "$z.test from serial ${q#* }: no transfer: $(echo "$out" | tail -4)"; fi
done
szone sec 4
reload P; s_has sec 4
out=$(s_ixfr sec 3)
echo "$out" | grep -q "^r3\.sec\.test" && echo "$out" | grep -q "^r4\.sec\.test" && ! echo "$out" | grep -q "^ns1\." && pass "sec.test: a change after that is a difference again" || fail "sec.test: no difference under the new rules: $(echo "$out" | tail -4)"

echo "== 3. a reload between the check of a transfer and its beginning"
# (./karidns of `make coverage` has the hook itself)
HOOKED=""
for b in ./karidns ./karidns-evict; do [ -z "$HOOKED" ] && [ -x "$b" ] && grep -q KARIDNS_TEST_XFR_START_MS "$b" 2>/dev/null && HOOKED=$b; done
if [ -n "$HOOKED" ]; then
    for how in gone shut; do
        for p in $SRV; do kari_kill_tree "$p"; done
        SRV=""
        rm -f "$T/P.sock"
        zone late 1 with
        rules none none "$SECRET" "key v" none "    zone \"late.test\" { type master; file \"$T/late.zone\"; allow-transfer { any; }; };"
        export KARIDNS_TEST_XFR_START_MS=1500
        start P "$HOOKED"
        unset KARIDNS_TEST_XFR_START_MS
        ./dag @127.0.0.1 -p "$P" late.test AXFR +nohexdump +time=10 +tries=1 > "$T/late.out" 2>&1 &
        D=$!
        sleep 0.4
        [ $how = gone ] && rules none none "$SECRET" "key v" none "" || rules none none "$SECRET" "key v" none "    zone \"late.test\" { type master; file \"$T/late.zone\"; allow-transfer { none; }; };"
        reload P
        wait $D
        if grep -q "deleted" "$T/late.out"; then fail "$how: the zone was sent though the rules are others"
        elif grep -q "Transfer failed" "$T/late.out" && grep -q "the configuration changed meanwhile (SERVFAIL)" "$T/P.log"; then pass "$how: SERVFAIL"
        else fail "$how: $(tail -4 "$T/late.out")"; fi
    done
else
    echo "  SKIP: part 3: no server with the test hooks (make evict, or the build of make coverage)"
fi

for l in P S; do if grep -q "ERROR: AddressSanitizer\|runtime error:\|ERROR: ThreadSanitizer" "$T/$l.log"; then fail "$l: a sanitizer report: $(grep -m1 'Sanitizer\|runtime error:' "$T/$l.log")"; fi; done
[ $FAILED -eq 0 ] && { echo "ALL PASSED"; exit 0; }
echo "$FAILED FAILED"
exit 1

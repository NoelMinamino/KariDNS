#!/bin/sh
# Zone transfer, NOTIFY and secondary behaviour (phase 10: R-15, R-16, R-17, D-09, R-19, R-21, R-28, O-06,
# X-19, X-24). Runs as a normal user on 127.0.0.1; tests/mock_xfr_notify.pl plays NOTIFY receivers and
# broken primaries.
#
#   R-17 / RFC 1996 §3.6   NOTIFY is retransmitted until an answer with the same ID/QNAME/address/port,
#                          on the notify-retries / notify-retry-interval / notify-retry-backoff schedule
#   D-09 / RFC 8945 §5.4   NOTIFY of a zone with tsig-key is signed; only a verified answer stops it
#   R-21 / RFC 1996 §4.5   a reload that changes the serial sends NOTIFY, one that does not stays quiet
#   R-19 / RFC 5936 §2.2.1 the transfer client rejects wrong ID / question, stops at an error RCODE,
#          RFC 1995 §4     and falls back to AXFR when IXFR gets NOTIMP
#   R-15 / RFC 1995 §2, §3 equal or newer serial -> current SOA only (TCP and UDP); no SOA -> FORMERR
#   R-16 / RFC 5936 §2.2.5 OPT in the first AXFR message when the query had one
#   X-19                   AXFR of a zone without data -> SERVFAIL + EDE 14
#   O-06                   karictl retransfer only for secondaries
#   R-28 / RFC 9432 §5.4   a catalog group change does not reset the member zone
#   X-24                   a KariDNS secondary gets IXFR (not a full Extended AXFR) from a KariDNS primary
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns karictl dag >/dev/null || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xfrnotify.XXXXXX")"
chmod 755 "$W" # readable after the privilege drop when run as root
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
M="perl $DIR/mock_xfr_notify.pl"
PP=15471   # primary
PS=15472   # secondary (TSIG key nk)
PW=15473   # secondary with a wrong secret for nk
PK=15474   # secondary for the catalog and X-24
SINK1=15481 SINK2=15482 SINK3=15483 SINK4=15484
MX1=15491 MX2=15492 MX3=15493 MX4=15494 MX5=15495 MX6=15496 MX7=15497
SECRET="cDEwLXhmci1ub3RpZnktdGVzdC1jb250cm9sLWtleQ=="
NK="bmstdGVzdC1zZWNyZXQtZm9yLXRoZS1ub3RpZnkta2V5IQ=="
NK_WRONG="d3Jvbmctc2VjcmV0LWZvci10aGUtbm90aWZ5LWtleSEh"
PIDS=""
FAILS=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    kari_kill_tree $PIDS
    kari_kill_conf "$W/p.conf" "$W/s.conf" "$W/w.conf" "$W/k.conf"
    if [ "$FAILS" -ne 0 ]; then
        for f in p s w k; do echo "--- $f.log (tail)"; tail -25 "$W/$f.log" 2>/dev/null; done
    fi
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

for p in $PP $PS $PW $PK $SINK1 $SINK2 $SINK3 $SINK4 $MX1 $MX2 $MX3 $MX4 $MX5 $MX6 $MX7; do
    if sockstat -4 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

# wait_grep PATTERN FILE [SECONDS]
wait_grep() {
    _i=0
    while [ $_i -lt "${3:-10}" ]; do grep -q -- "$1" "$2" 2>/dev/null && return 0; sleep 1; _i=$((_i + 1)); done
    return 1
}
count() { grep -c -- "$1" "$2" 2>/dev/null || true; }
zone() { # zone FILE ORIGIN SERIAL [extra lines]
    printf '$TTL 300\n$ORIGIN %s.\n@ IN SOA ns1 hostmaster %s 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n%s' \
        "$2" "$3" "${4:-}" > "$1"
}

for z in n1 n2 n3 s; do zone "$W/$z.test.zone" "$z.test" 1; done
zone "$W/k.test.zone" k.test 1
zone "$W/m1.test.zone" m1.test 1
zone "$W/d.test.zone" d.test 1 'empty IN TYPE65534 \# 0
nulltxt IN TXT \# 4 03610062
'   # D15-1: an RR of an unknown type with zero-length RDATA (RFC 3597 5)
printf '$TTL 300\n@ IN SOA ns1.cat.test. hostmaster.cat.test. 1 3600 600 86400 60\n@ IN NS invalid.\nversion IN TXT "2"\nabc.zones IN PTR m1.test.\n' > "$W/cat.test.zone"
zone "$W/x2.test.zone" x2.test 5   # the secondary's initial copy, so its first refresh asks IXFR
zone "$W/x5.test.zone" x5.test 5   # the copy that stays when the transfer of x5 is refused

KEYS="key \"nk\" { algorithm hmac-sha256; secret \"$NK\"; };"
cat > "$W/p.conf" <<EOF
options { port $PP; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$W/p.sock"; algorithm hmac-sha256; secret "$SECRET"; };
$KEYS
zone "n1.test" { type master; file "$W/n1.test.zone"; also-notify { 127.0.0.1 port $SINK1; };
                 notify-retries 4; notify-retry-interval 1; notify-retry-backoff exponential; };
zone "n2.test" { type master; file "$W/n2.test.zone"; also-notify { 127.0.0.1 port $SINK2; };
                 notify-retries 2; notify-retry-interval 1; };
zone "n3.test" { type master; file "$W/n3.test.zone"; also-notify { 127.0.0.1 port $SINK3; };
                 allow-transfer { 127.0.0.1; }; notify-retries 0; };
zone "s.test" { type master; file "$W/s.test.zone"; tsig-key "nk"; allow-transfer { key "nk"; };
                also-notify { 127.0.0.1 port $PS; 127.0.0.1 port $PW; 127.0.0.1 port $SINK4; };
                notify-retries 3; notify-retry-interval 1; };
zone "k.test" { type master; file "$W/k.test.zone"; allow-transfer { 127.0.0.1; }; allow-update { 127.0.0.1; };
                also-notify { 127.0.0.1 port $PK; }; notify-retry-interval 1; };
zone "cat.test" { type master; file "$W/cat.test.zone"; allow-transfer { 127.0.0.1; }; };
zone "m1.test" { type master; file "$W/m1.test.zone"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port $PK; };
                 notify-retry-interval 1; };
zone "d.test" { type master; file "$W/d.test.zone"; allow-transfer { 127.0.0.1; }; also-notify { 127.0.0.1 port $PK; };
                notify-retry-interval 1; };
EOF
cat > "$W/s.conf" <<EOF
options { port $PS; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$W/s.sock"; algorithm hmac-sha256; secret "$SECRET"; };
$KEYS
zone "s.test" { type slave; masters { 127.0.0.1 port $PP; }; tsig-key "nk"; };
zone "x1.test" { type slave; masters { 127.0.0.1 port $MX1; }; allow-transfer { 127.0.0.1; }; };
zone "x2.test" { type slave; file "$W/x2.test.zone"; masters { 127.0.0.1 port $MX2; }; };
zone "x3.test" { type slave; masters { 127.0.0.1 port $MX3; }; };
zone "x4.test" { type slave; masters { 127.0.0.1 port $MX4; }; };
zone "x5.test" { type slave; file "$W/x5.test.zone"; masters { 127.0.0.1 port $MX5; }; };
zone "x6.test" { type slave; masters { 127.0.0.1 port $MX6; }; };
zone "x7.test" { type slave; masters { 127.0.0.1 port $MX7; }; };
EOF
cat > "$W/w.conf" <<EOF
options { port $PW; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
key "nk" { algorithm hmac-sha256; secret "$NK_WRONG"; };
zone "s.test" { type slave; masters { 127.0.0.1 port $PP; }; tsig-key "nk"; };
EOF
cat > "$W/k.conf" <<EOF
options { port $PK; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT };
control-channel { socket "$W/k.sock"; algorithm hmac-sha256; secret "$SECRET"; };
zone "k.test" { type slave; masters { 127.0.0.1 port $PP; }; };
zone "cat.test" { type slave; masters { 127.0.0.1 port $PP; }; catalog-zone yes; };
zone "d.test" { type slave; masters { 127.0.0.1 port $PP; }; };
EOF
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"
CP="$KARICTL -s $W/p.sock -f $W/ctl.conf"
CS="$KARICTL -s $W/s.sock -f $W/ctl.conf"
CK="$KARICTL -s $W/k.sock -f $W/ctl.conf"

$M notify-sink --port $SINK1 --log "$W/sink1.log" --answer-after 2 & PIDS="$PIDS $!"
$M notify-sink --port $SINK2 --log "$W/sink2.log" & PIDS="$PIDS $!"
$M notify-sink --port $SINK3 --log "$W/sink3.log" & PIDS="$PIDS $!"
$M notify-sink --port $SINK4 --log "$W/sink4.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX1 --zone x1.test --mode refused --log "$W/mx1.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX2 --zone x2.test --mode notimp-ixfr --log "$W/mx2.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX3 --zone x3.test --mode badid --log "$W/mx3.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX4 --zone x4.test --mode badq --log "$W/mx4.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX5 --zone x5.test --mode badnid --log "$W/mx5.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX6 --zone x6.test --mode nid --log "$W/mx6.log" & PIDS="$PIDS $!"
$M xfr-primary --port $MX7 --zone x7.test --mode ptrnames --log "$W/mx7.log" & PIDS="$PIDS $!"
# Every step waits for its condition with a bound (no fixed sleep): on a loaded host (the Xeon test server with -j 8, flake row 62) a fixed 2 + 3 s
# start and a 9 s window from the karictl calls lost NOTIFYs that came later.
for f in sink1 sink2 sink3 sink4 mx1 mx2 mx3 mx4 mx5 mx6 mx7; do
    kari_wait_log "$W/$f.log" "READY port=" 15 || { fail "the mock of $f.log did not start"; exit 1; }
done
"$KARIDNS" -f "$W/p.conf" > "$W/p.log" 2>&1 & PIDS="$PIDS $!"
kari_wait_answer "$DAG" $PP n1.test. 30 || { fail "the primary did not answer within 30 s"; exit 1; }
"$KARIDNS" -f "$W/s.conf" > "$W/s.log" 2>&1 & PIDS="$PIDS $!"
"$KARIDNS" -f "$W/w.conf" > "$W/w.log" 2>&1 & PIDS="$PIDS $!"
"$KARIDNS" -f "$W/k.conf" > "$W/k.log" 2>&1 & PIDS="$PIDS $!"
# (a name outside its zones: REFUSED at once; a secondary stays silent for a zone it has not transferred yet)
for p in $PS $PW $PK; do kari_wait_answer "$DAG" $p invalid. 30 || { fail "the secondary on port $p did not answer within 30 s"; exit 1; }; done
for f in sink1 sink2 sink3 sink4; do : > "$W/$f.log"; done
: > "$W/p.log.mark"

# ---------------------------------------------------------------- R-17, D-09: NOTIFY retransmission
for z in n1 n2 n3 s; do $CP notify $z.test > "$W/ctl.out" 2>&1 || { fail "karictl notify $z.test: $(cat "$W/ctl.out")"; exit 1; }; done
# the end of each schedule: n1 answered at its 3rd NOTIFY (1 s + 2 s), n2 given up after 3, n3's single NOTIFY, s.test's silent receiver given up
wait_count() { # wait_count PATTERN FILE N SECONDS
    _wc_i=0
    while kari_poll _wc_i $(($4 * 10)) $(($4 + 60)); do [ "$(count "$1" "$2")" -ge "$3" ] && return 0; sleep 0.1; _wc_i=$((_wc_i + 1)); done
    return 1
}
wait_count NOTIFY "$W/sink1.log" 3 30
kari_wait_log "$W/p.log" "zone 'n2.test.': no answer from 127.0.0.1 port $SINK2 after 3 NOTIFY message(s)" 30
wait_count NOTIFY "$W/sink3.log" 1 30
kari_wait_log "$W/p.log" "zone 's.test.': no answer from 127.0.0.1 port $SINK4" 30
# what must NOT come keeps its window: n1's 4th NOTIFY would come 4 s after the 3rd, n3 (retries 0) would retransmit 5 s after its
# first, the KariDNS secondary's answered NOTIFY would have timed out with the silent receiver's
sleep 5
n=$(count NOTIFY "$W/sink1.log")
ids=$(sed -n 's/.* id=\([0-9]*\) .*/\1/p' "$W/sink1.log" | sort -u | wc -l | tr -d ' ')
if [ "$n" -eq 3 ] && [ "$ids" -eq 1 ]; then
    pass "R-17: NOTIFY retransmitted after 1 s and 2 s (exponential), same ID, stopped by the answer to the 3rd"
else fail "R-17: receiver answering the 3rd NOTIFY got $n NOTIFY(s) with $ids ID(s), expected 3 with 1"; cat "$W/sink1.log"; fi
n=$(count NOTIFY "$W/sink2.log")
if [ "$n" -eq 3 ] && grep -q "zone 'n2.test.': no answer from 127.0.0.1 port $SINK2 after 3 NOTIFY message(s)" "$W/p.log"; then
    pass "R-17: notify-retries 2 -> 3 NOTIFYs to a silent receiver, then logged as unanswered"
else fail "R-17: silent receiver got $n NOTIFY(s) (expected 3) or no 'no answer' log line"; fi
n=$(count NOTIFY "$W/sink3.log")
if [ "$n" -eq 1 ]; then pass "R-17: notify-retries 0 sends no retransmission (the default schedule, 2 retransmissions 5 s apart, is run_server_stmt_test.sh C15)"
else fail "R-17: notify-retries 0: $n NOTIFYs within 9 s (expected 1)"; fi

if grep -q "tsig=1" "$W/sink4.log" && ! grep -q "tsig=0" "$W/sink4.log"; then pass "D-09: NOTIFY of a zone with tsig-key is signed"
else fail "D-09: NOTIFY to the receiver is not signed"; cat "$W/sink4.log"; fi
if grep -q "zone 's.test.': no answer from 127.0.0.1 port $SINK4" "$W/p.log" &&
   ! grep -q "zone 's.test.': no answer from 127.0.0.1 port $PS " "$W/p.log"; then
    pass "D-09: the secondary's signed answer stops the retransmission (silent receiver still times out)"
else fail "D-09: retransmission to the KariDNS secondary with the right key was not stopped"; fi
if kari_wait_log "$W/p.log" "zone 's.test.': ignoring NOTIFY answer from 127.0.0.1 port $PW that fails TSIG verification" 15 &&
   kari_wait_log "$W/p.log" "zone 's.test.': the answer from 127.0.0.1 port $PW was no good; retrying over TCP" 15; then
    pass "D-09: an answer that fails TSIG verification (wrong secret) is logged and not accepted (RFC 8945 §5.4); the NOTIFY is made over TCP (BIND notify_done())"
else fail "D-09: answer of the secondary with the wrong secret not logged/ignored"; fi

# ---------------------------------------------------------------- R-21: NOTIFY after a reload
: > "$W/sink3.log"
$CP reload n3.test >/dev/null
sleep 2
n=$(count NOTIFY "$W/sink3.log")
if [ "$n" -eq 0 ]; then pass "R-21: reload without a serial change sends no NOTIFY"; else fail "R-21: unchanged reload sent $n NOTIFY(s)"; fi
zone "$W/n3.test.zone" n3.test 2
$CP reload n3.test >/dev/null
if wait_grep NOTIFY "$W/sink3.log" 15; then pass "R-21: reload with a new serial sends NOTIFY"; else fail "R-21: no NOTIFY after the serial changed"; fi

# ---------------------------------------------------------------- R-19: transfer client
if kari_wait_log "$W/s.log" "zone 'x1.test.': primary answered the AXFR request with REFUSED (5)" 15; then
    pass "R-19: REFUSED ends the transfer at once and is logged with the RCODE"
else fail "R-19: REFUSED answer not recognised"; grep "x1.test" "$W/s.log" | head -3; fi
if wait_grep "zone x2.test.: 127.0.0.1 does not support IXFR, retrying with AXFR" "$W/s.log" 15 &&
   [ "$(sed -n -E 's/REQ qtype=([0-9]*).*/\1/p' "$W/mx2.log" | head -2 | tr '\n' ' ')" = "251 252 " ] &&
   "$DAG" @127.0.0.1 -p $PS www.x2.test A +short +nohexdump | grep -qx 192.0.2.80; then
    pass "R-19: NOTIMP to IXFR -> one AXFR retry, zone served (RFC 1995 §4)"
else fail "R-19: IXFR -> AXFR fallback"; cat "$W/mx2.log"; grep "x2.test" "$W/s.log" | head -5; fi
if kari_wait_log "$W/s.log" "zone 'x3.test.': rejecting AXFR response: ID" 15; then pass "R-19: answer with another message ID rejected"
else fail "R-19: wrong-ID answer not rejected"; fi
if kari_wait_log "$W/s.log" "zone 'x4.test.': rejecting AXFR response: question 'other.x4.test.'" 15; then
    pass "R-19: answer with another question rejected"
else fail "R-19: wrong-question answer not rejected"; fi
# a fixed-size type of another length (RFC 6742 2.1.1: an NID is 10 octets): the transfer is refused, the copy the secondary has keeps serving;
# the same zone with the NID at its size is taken
if kari_wait_log "$W/s.log" "zone 'x5.test.': rejecting transfer message: malformed answer RR 3 of 4" 15 &&
   "$DAG" @127.0.0.1 -p $PS www.x5.test A +short +nohexdump | grep -qx 192.0.2.10 &&
   "$DAG" @127.0.0.1 -p $PS x5.test SOA +short +nohexdump | grep -q ' 5 3600 '; then
    pass "R-19: an NID of 9 octets refuses the transfer; the old zone (serial 5) keeps serving"
else fail "R-19: wrong-length NID not refused, or the old zone of x5.test is gone"; grep "x5.test" "$W/s.log" | head -5; fi
_i=0
while kari_poll _i 30 && ! "$DAG" @127.0.0.1 -p $PS h.x6.test NID +short +nohexdump | grep -q '^[^;]'; do sleep 1; _i=$((_i + 1)); done
if "$DAG" @127.0.0.1 -p $PS h.x6.test NID +short +nohexdump | grep -qix '10 14:4fff:ff20:ee64'; then
    pass "R-19: an NID of 10 octets is transferred and served"
else fail "R-19: the NID of x6.test was not transferred"; "$DAG" @127.0.0.1 -p $PS h.x6.test NID +nohexdump | head -20; fi

# compressed names in the RDATA of a transfer (RFC 4034 3.1.7 / 4.1.1, RFC 3597 4: the sender MUST NOT, the receiver decompresses; BIND 9.20
# reads them, dns_message_parse() DNS_DECOMPRESS_ALWAYS): x7.test is transferred and every record is served with the name written out
_i=0
while kari_poll _i 30 && ! "$DAG" @127.0.0.1 -p $PS svc.x7.test SVCB +short +nohexdump | grep -q '^[^;]'; do sleep 1; _i=$((_i + 1)); done
x7ok=1
for spec in "www A| 4660 x7.test. AQI=" "www NSEC|x7.test. A" "svc SVCB|1 x7.test. port=53" "web HTTPS|0 x7.test." "h HIP|2 AA uw== x7.test." \
            "ip IPSECKEY|10 3 2 x7.test. AQID" "tl TALINK|x7.test. x7.test." "d DSYNC|CDS NOTIFY 5359 x7.test." "am AMTRELAY|10 0 3 x7.test." \
            "a6 A6|64 ::1 x7.test." "n NAPTR| x7.test."; do
    q=${spec%%|*}; want=${spec#*|}
    got=$("$DAG" @127.0.0.1 -p $PS ${q%% *}.x7.test ${q#* } +dnssec +short +nohexdump 2>&1)   # (the RRSIG comes with the A RRset: QTYPE RRSIG is refused, EDE 30)
    case "$got" in *"$want"*) ;; *) x7ok=0; echo "  ${q}: got '$got', want '...$want...'";; esac
done
if [ $x7ok = 1 ]; then pass "compressed RDATA names of RRSIG NSEC SVCB HTTPS HIP IPSECKEY TALINK DSYNC AMTRELAY A6 NAPTR are read from a transfer and served"
else fail "x7.test: a record with compressed RDATA names was not transferred as BIND reads it"; grep "x7.test" "$W/s.log" | head -5; fi


# ---------------------------------------------------------------- R-15, R-16, X-19: transfer responses
out=$($M probe --port $PP --name n3.test --qtype IXFR --serial 100)
case "$out" in *"rcode=0 qd=1 an=1 "*"soa=2"*) pass "R-15: IXFR with a newer serial -> current SOA only (TCP)";;
    *) fail "R-15: IXFR newer serial over TCP: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype IXFR --serial 2 --udp)
case "$out" in *"tc=0 rcode=0 qd=1 an=1 "*) pass "R-15: IXFR with the current serial over UDP -> SOA, no TC";;
    *) fail "R-15: IXFR current serial over UDP: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype IXFR --serial 100 --udp)
case "$out" in *"tc=0 rcode=0 qd=1 an=1 "*) pass "R-15: IXFR with a newer serial over UDP -> SOA, no TC";;
    *) fail "R-15: IXFR newer serial over UDP: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype IXFR --serial 1)
case "$out" in *"rcode=0 "*"soa=2,1,"*) pass "R-15: IXFR with an older serial -> the differences 1 -> 2";;
    *) fail "R-15: older serial: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype IXFR --nosoa --edns)
case "$out" in *"aa=0 tc=0 rcode=1 qd=1 an=0 "*"opt=1"*) pass "R-15: IXFR without SOA -> FORMERR with OPT (RFC 1995 §3)";;
    *) fail "R-15: IXFR without SOA: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype IXFR --nosoa --udp)
case "$out" in *"rcode=1 qd=1 an=0 "*) pass "R-15: IXFR without SOA over UDP -> FORMERR";; *) fail "R-15: UDP IXFR without SOA: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype AXFR --edns | head -1)
case "$out" in *"rcode=0 "*"opt=1 "*) pass "R-16: AXFR with EDNS -> OPT in the first message";; *) fail "R-16: $out";; esac
out=$($M probe --port $PP --name n3.test --qtype AXFR | head -1)
case "$out" in *"ar=0 opt=0 "*) pass "R-16: AXFR without EDNS -> no OPT";; *) fail "R-16 (no EDNS): $out";; esac
out=$($M probe --port $PS --name x1.test --qtype AXFR --edns)
case "$out" in *"rcode=2 qd=1 an=0 "*"opt=1"*) pass "X-19: AXFR of a zone without data -> SERVFAIL at once";;
    *) fail "X-19: AXFR of an empty secondary zone: $out";; esac

# ---------------------------------------------------------------- O-06: retransfer
$CP retransfer n3.test > "$W/o6.out" 2>&1; rc=$?
if [ $rc -eq 3 ] && grep -q "ERROR zone is not a secondary" "$W/o6.out" && $CP zonestatus n3.test | grep -q "serial=2 "; then
    pass "O-06: retransfer of a primary zone is refused, serial unchanged"
else fail "O-06: retransfer on a primary: rc=$rc $(cat "$W/o6.out")"; fi
if $CS retransfer s.test | grep -q "^OK"; then pass "O-06: retransfer of a secondary zone still works"
else fail "O-06: retransfer of a secondary zone failed"; fi

# ---------------------------------------------------------------- R-28: catalog group change
if wait_grep "Added new member 'm1.test.'" "$W/k.log" 5 &&
   "$DAG" @127.0.0.1 -p $PK www.m1.test A +short +nohexdump | grep -qx 192.0.2.10; then
    printf 'group.abc.zones IN TXT "g1"\n' >> "$W/cat.test.zone"
    sed -i.bak 's/ 1 3600 600/ 2 3600 600/' "$W/cat.test.zone"
    $CP reload cat.test >/dev/null
    sleep 1
    $CK retransfer cat.test >/dev/null
    if wait_grep "Updated group property of member 'm1.test.'" "$W/k.log" 5 &&
       [ "$(count "Added new member 'm1.test.'" "$W/k.log")" -eq 1 ] &&
       "$DAG" @127.0.0.1 -p $PK www.m1.test A +short +nohexdump | grep -qx 192.0.2.10; then
        pass "R-28: group change updates the member in place (not re-added, still answering)"
    else fail "R-28: group change re-added the member or broke it"; grep -E "Catalog|m1.test" "$W/k.log" | tail -6; fi
else fail "R-28: the catalog member was not created on the secondary"; fi

# ---------------------------------------------------------------- NOTIFY for a catalog member (RFC 1996; BIND dns_zone_notifyreceive())
# The member m1.test has no zone { } on the secondary; its primary is the one of the catalog zone.  The member's refresh time is 3600 s, so the
# new record can only arrive through the NOTIFY the primary sends for m1.test: a member that REFUSED it would not have it within the wait.
if "$DAG" @127.0.0.1 -p $PK www.m1.test A +short +nohexdump | grep -qx 192.0.2.10; then
    zone "$W/m1.test.zone" m1.test 2 'late IN A 192.0.2.77
'
    $CP reload m1.test >/dev/null
    i=0; while kari_poll i 12; do
        "$DAG" @127.0.0.1 -p $PK late.m1.test A +short +nohexdump | grep -qx 192.0.2.77 && break; sleep 1; i=$((i + 1)); done
    if "$DAG" @127.0.0.1 -p $PK late.m1.test A +short +nohexdump | grep -qx 192.0.2.77; then
        pass "NOTIFY: the catalog member m1.test was refreshed at the NOTIFY of its primary (the primary of the catalog zone)"
    else fail "NOTIFY: the catalog member m1.test did not follow the primary's NOTIFY (refused?)"; grep -E "m1.test|Notify|NOTIFY" "$W/k.log" | tail -6; fi
else fail "NOTIFY: the catalog member m1.test is not served by the secondary"; fi

# ---------------------------------------------------------------- X-24: KariDNS primary -> secondary IXFR
transfers() { $CK observatory k.test 2>/dev/null | sed -n 's/.*Transfers (In): *\(AXFR=[0-9]* IXFR=[0-9]*\).*/\1/p'; }
before=$(transfers)
"$DAG" k.test A @127.0.0.1 -p $PP --update-add "new.k.test 300 A 192.0.2.99" +nohexdump >/dev/null 2>&1
i=0; while kari_poll i 10; do
    "$DAG" @127.0.0.1 -p $PK new.k.test A +short +nohexdump | grep -qx 192.0.2.99 && break; sleep 1; i=$((i + 1)); done
after=$(transfers)
if [ "$before" = "AXFR=1 IXFR=0" ] && [ "$after" = "AXFR=1 IXFR=1" ]; then
    pass "X-24: the KariDNS secondary received the UPDATE as IXFR ($before -> $after)"
else fail "X-24: transfers $before -> $after (expected AXFR=1 IXFR=0 -> AXFR=1 IXFR=1)"; fi

# ---------------------------------------------------------------- D15-1: zero-length RDATA of an unknown type (RFC 3597 5)
# "empty.d.test TYPE65534 \# 0" is in the primary's zone file.  parse_resource_record() used to leave generic_data NULL for
# it, so the secondary dropped it as unencodable and answered NXDOMAIN; the same for a record that arrives by IXFR.
dtype() { "$DAG" @127.0.0.1 -p "$1" "$2" TYPE65534 +short +nohexdump 2>&1; }
d_transfers() { $CK observatory d.test 2>/dev/null | sed -n 's/.*Transfers (In): *\(AXFR=[0-9]* IXFR=[0-9]*\).*/\1/p'; }
i=0; while kari_poll i 30 && [ -z "$(dtype $PK empty.d.test)" ]; do sleep 1; i=$((i + 1)); done
p_empty=$(dtype $PP empty.d.test)
s_empty=$(dtype $PK empty.d.test)
if [ -n "$p_empty" ] && [ "$p_empty" = "$s_empty" ]; then
    pass "D15-1: AXFR carries a zero-length RDATA record to the secondary (both answer '$s_empty')"
else fail "D15-1: empty.d.test TYPE65534: primary '$p_empty', secondary '$s_empty'"; fi
# D16-1: a TXT string with a NUL octet (RFC 1035 3.3.14) crosses AXFR/IXFR unchanged
p_nul=$("$DAG" @127.0.0.1 -p $PP nulltxt.d.test TXT +short +nohexdump 2>&1)
s_nul=$("$DAG" @127.0.0.1 -p $PK nulltxt.d.test TXT +short +nohexdump 2>&1)
if [ -n "$p_nul" ] && [ "$p_nul" = "$s_nul" ] && [ "$s_nul" = '"a\000b"' ]; then
    pass "D16-1: AXFR carries TXT with a NUL octet (both answer $s_nul)"
else fail "D16-1: nulltxt.d.test TXT: primary '$p_nul', secondary '$s_nul'"; fi
case $("$DAG" @127.0.0.1 -p $PK empty.d.test TYPE65534 +nohexdump 2>&1) in
    *"status: NOERROR"*) pass "D15-1: the secondary answers NOERROR, not NXDOMAIN";;
    *) fail "D15-1: the secondary does not answer NOERROR for the empty record";; esac
# a new empty record by reload (serial 2): NOTIFY -> IXFR
zone "$W/d.test.zone" d.test 2 'empty IN TYPE65534 \# 0
nulltxt IN TXT \# 4 03610062
new0 IN TYPE65534 \# 0
new1 IN A 192.0.2.99
'
$CP reload d.test >/dev/null
i=0; while kari_poll i 10; do
    "$DAG" @127.0.0.1 -p $PK new1.d.test A +short +nohexdump | grep -qx 192.0.2.99 && break; sleep 1; i=$((i + 1)); done
p_new0=$(dtype $PP new0.d.test)
s_new0=$(dtype $PK new0.d.test)
if [ -n "$p_new0" ] && [ "$p_new0" = "$s_new0" ] && [ "$(d_transfers)" = "AXFR=1 IXFR=1" ]; then
    pass "D15-1: IXFR adds a zero-length RDATA record on the secondary ($(d_transfers))"
else fail "D15-1: new0.d.test after IXFR: primary '$p_new0', secondary '$s_new0' ($(d_transfers))"; fi
# serial 3 removes it again: the deleted RR in the IXFR is an empty blob
zone "$W/d.test.zone" d.test 3 'empty IN TYPE65534 \# 0
nulltxt IN TXT \# 4 03610062
new1 IN A 192.0.2.99
'
$CP reload d.test >/dev/null
i=0; while kari_poll i 30 && [ -n "$(dtype $PK new0.d.test)" ]; do sleep 1; i=$((i + 1)); done
if [ -z "$(dtype $PK new0.d.test)" ] && [ -n "$(dtype $PK empty.d.test)" ] && [ "$(d_transfers)" = "AXFR=1 IXFR=2" ]; then
    pass "D15-1: IXFR deletes a zero-length RDATA record; the one that stays is kept ($(d_transfers))"
else fail "D15-1: after the IXFR that deletes new0.d.test: secondary '$(dtype $PK new0.d.test)' / '$(dtype $PK empty.d.test)' ($(d_transfers))"; fi

for f in p s w k; do
    if grep -qE "AddressSanitizer|UndefinedBehaviorSanitizer|runtime error" "$W/$f.log"; then fail "sanitizer report in $f.log"; fi
done
if [ "$FAILS" -eq 0 ]; then echo "=== run_xfr_notify_test: all checks passed ==="; exit 0; fi
echo "=== run_xfr_notify_test: $FAILS check(s) failed ==="
exit 1

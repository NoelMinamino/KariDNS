#!/bin/sh
# run_view_match_destinations_test.sh - view { match-destinations { ... }; } (BIND 9.20 bin/named/server.c get_matching_view_sync()): the view of a
# request is chosen by the address it came to, together with match-clients and the TSIG key of the request, in the order of the views.
#
#   For each of: sockets bound to 127.0.0.1 and ::1 / wildcard sockets, and udp-receive backend / frontend (the routers pass the destination on):
#   D1     UDP and TCP: 127.0.0.1 -> view v4 (through an acl), ::1 -> view v6 (a negated element, then any)
#   D2     a view that matches the client but not the destination, written first, is passed over
#   D3     a key element of match-destinations: a request signed with kb gets view vk at either address; a wrong MAC does not
#   D4     AXFR, NOTIFY and UPDATE reach the view of the destination
#   D5     a forward zone (answered by another thread, which chooses the view again), UDP and TCP
#   D6     wildcard only, when the host has another IPv4 address: the two addresses of one host as client and destination (both lists must match)
#   D7     karictl reconfig with the lists exchanged, and with the statement taken away (the first view then answers everywhere)
#   D8     karicheck: accepted without a warning; an unknown acl, an undefined key and a second statement are errors; the hidden view warning
#
# No address is added to the host: 127.0.0.1 and ::1 only (SKIP without ::1).  KARIDNS=./karidns-tsan runs the server under ThreadSanitizer.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
DAG="${DAG:-$ROOT/dag}"
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] && [ -x "$KARICHECK" ] || kari_make -C "$ROOT" karidns karictl dag karicheck >/dev/null || exit 1
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl not found"; exit 0; }
ifconfig lo0 2>/dev/null | grep -q 'inet6 ::1 ' || { echo "SKIP: no ::1 on lo0"; exit 0; }

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-viewdst.XXXXXX")"
chmod 755 "$W"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && USER_OPT='user "nobody"; group "nobody";'
b64() { perl -MMIME::Base64 -e 'print encode_base64($ARGV[0], "")' "$1"; }
KB=$(b64 "viewdst-b-secret-0123456789abcd")
KX=$(b64 "viewdst-x-secret-0123456789abcd")
CS=$(b64 "viewdst-control-0123456789abcdefg")
SIGB="hmac-sha256:kb:$KB"
P=$(kari_port 0 15711)
HA=$(ifconfig -a inet 2>/dev/null | awk '$1 == "inet" && $2 !~ /^127\./ { print $2; exit }')    # another address of the host, if it has one

PID=""
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
stop() { [ -n "$PID" ] && kari_kill_tree $PID; PID=""; kari_kill_conf "$W/p.conf"; }
cleanup() {
    set +e
    stop
    [ "$FAILS" -ne 0 ] && for l in "$W"/*.log; do echo "--- $l (tail)"; tail -25 "$l" 2>/dev/null; done
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
if sockstat -l -p "$P" 2>/dev/null | grep -q ":$P "; then echo "SKIP: port $P is in use"; exit 0; fi

for v in no v4 v6 vk vh; do
    printf '$TTL 300\n$ORIGIN x.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwho IN TXT "%s"\n' "$v" > "$W/$v.zone"
done
printf '$TTL 300\n$ORIGIN fw.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwho IN TXT "forwarded"\n' > "$W/fw.zone"
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$CS\"; };" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"
CT="$KARICTL -s $W/ctl.sock -f $W/ctl.conf"
X='zone "x.test" { type master; allow-transfer { any; }; allow-update { any; }; file'

conf() { # conf ADDRESSES RECEIVE V4LIST V6LIST : the lists of the views v4 and v6 ("" = no statement)
    cat > "$W/p.new" <<EOT
options { port $P; bind-address { $1 }; udp-receive $2; pid-file "none"; $USER_OPT notify no; };
control-channel { socket "$W/ctl.sock"; algorithm hmac-sha256; secret "$CS"; };
key "kb" { algorithm hmac-sha256; secret "$KB"; };
acl "four" { 127.0.0.1; };
view "vk" { match-destinations { key kb; }; $X "$W/vk.zone"; }; };
view "no" { match-clients { 127.0.0.1; }; match-destinations { ::1; }; $X "$W/no.zone"; }; };
view "v4" { $3
  $X "$W/v4.zone"; };
  zone "n.test" { type slave; primaries { 127.0.0.1 port 1; }; };
  zone "fw.test" { type forward; forwarders { ::1 port $P; }; forward-timeout 3000; }; };
view "v6" { $4
  $X "$W/v6.zone"; };
  zone "fw.test" { type master; file "$W/fw.zone"; }; };
view "vh" { match-clients { 127.0.0.1; }; match-destinations { !127.0.0.1; !::1; any; }; $X "$W/vh.zone"; }; };
EOT
    mv "$W/p.new" "$W/p.conf"
}
L4='match-destinations { four; };'
L6='match-destinations { !127.0.0.0/8; ::/0; };'

who() { # who SERVER [dag args] : the TXT of who.x.test as the server answers it at that address
    _s=$1; shift
    "$DAG" "@$_s" -p "$P" who.x.test TXT +short +nohexdump +time=3 +tries=2 "$@" 2>/dev/null | tr -d '"'
}
check_who() { # check_who LABEL EXPECT SERVER [dag args]
    _l=$1; _e=$2; shift 2
    _g=$(who "$@")
    if [ "$_g" = "$_e" ]; then pass "$_l"; else fail "$_l: got '$_g', expected '$_e'"; fi
}
has() { # has LABEL TEXT OUTPUT
    case "$3" in *"$2"*) pass "$1" ;; *) fail "$1: no '$2' in: $3" ;; esac
}
wait_who() { # wait_who SERVER EXPECT : until the reconfigured server answers so, at most 15 s
    _n=0
    while [ "$(who "$1" +time=1 +tries=1)" != "$2" ]; do _n=$((_n + 1)); kari_poll _n 75 || return 1; sleep 0.2; done
}

run_mode() { # run_mode NAME ADDRESSES RECEIVE
    M=$1; RECV=$3
    conf "$2" "$RECV" "$L4" "$L6"
    "$KARIDNS" -f "$W/p.conf" > "$W/$M.log" 2>&1 &
    PID=$!
    kari_wait_tcp_port "$P" 20 || fail "$M: the server does not listen"
    kari_wait_answer "$DAG" "$P" x.test. || fail "$M: no answer"

    for t in +notcp +tcp; do
        check_who "$M D1 $t 127.0.0.1: view v4 (and D2: view 'no', for this client at ::1, is passed over)" v4 127.0.0.1 $t
        check_who "$M D1 $t ::1: view v6" v6 ::1 $t
        check_who "$M D3 $t 127.0.0.1 signed with kb: view vk" vk 127.0.0.1 $t -y "$SIGB"
        check_who "$M D3 $t ::1 signed with kb: view vk" vk ::1 $t -y "$SIGB"
    done
    out=$("$DAG" @127.0.0.1 -p "$P" who.x.test TXT +nohexdump -y "hmac-sha256:kb:$KX" 2>&1)
    has "$M D3 a wrong MAC is no key: the view of the address answers NOTAUTH" "status: NOTAUTH" "$out"

    for s in "127.0.0.1 v4" "::1 v6"; do
        set -- $s
        out=$("$DAG" x.test AXFR "@$1" -p "$P" +tcp +nohexdump 2>&1)
        has "$M D4 AXFR from $1: the zone of $2" "\"$2\"" "$out"
    done
    notify() { "$DAG" n.test SOA "@$1" -p "$P" +opcode=NOTIFY +aaflag +norec +nohexdump +time=3 +tries=2 $2 2>&1; }
    for t in +notcp +tcp; do
        has "$M D4 $t NOTIFY to 127.0.0.1: the secondary of view v4 takes it" "status: NOERROR" "$(notify 127.0.0.1 $t)"
        has "$M D4 $t NOTIFY to ::1: view v6 has no such zone" "status: NOTAUTH" "$(notify ::1 $t)"
    done
    out=$("$DAG" x.test a @::1 -p "$P" --update-add "upd.x.test 300 A 192.0.2.99" +nohexdump 2>&1)
    has "$M D4 UPDATE to ::1 is accepted" "status: NOERROR" "$out"
    a6=$("$DAG" @::1 -p "$P" upd.x.test A +short +nohexdump 2>/dev/null); a4=$("$DAG" @127.0.0.1 -p "$P" upd.x.test A +short +nohexdump 2>/dev/null)
    if [ "$a6" = 192.0.2.99 ] && [ -z "$a4" ]; then pass "$M D4 ... and is in view v6 only"; else fail "$M D4: upd v6='$a6' v4='$a4'"; fi

    for t in +notcp +tcp; do
        g=$("$DAG" @127.0.0.1 -p "$P" who.fw.test TXT +short +nohexdump +time=5 $t 2>/dev/null | tr -d '"')
        [ "$g" = forwarded ] && pass "$M D5 $t the forward zone of view v4 (forwarder: view v6 of this server)" || fail "$M D5 $t: '$g'"
    done

    case $M in wild*)
        if [ -n "$HA" ]; then
            for t in +notcp +tcp; do
                check_who "$M D6 $t client 127.0.0.1, another address of the host: view vh" vh "$HA" $t -b 127.0.0.1
                check_who "$M D6 $t the other address as client and destination: no view" "" "$HA" $t -b "$HA"
            done
        else echo "SKIP: $M D6: the host has no IPv4 address but 127.0.0.1"; fi ;;
    esac

    conf "$BIND" "$RECV" "$L6" "$L4"
    $CT reconfig > /dev/null 2>&1
    wait_who ::1 v4 && wait_who 127.0.0.1 v6 && pass "$M D7 reconfig with the two lists exchanged: the views follow" || fail "$M D7: 127.0.0.1 '$(who 127.0.0.1)' ::1 '$(who ::1)'"
    check_who "$M D7 ... over TCP too" v6 127.0.0.1 +tcp
    conf "$BIND" "$RECV" "" "$L6"
    $CT reconfig > /dev/null 2>&1
    wait_who 127.0.0.1 v4 && check_who "$M D7 the statement taken away: view v4 answers at ::1 too" v4 ::1 || fail "$M D7: 127.0.0.1 '$(who 127.0.0.1)'"
    stop
    if grep -q "match-destinations" "$W/$M.log"; then fail "$M: the log has a message about match-destinations"; grep "match-destinations" "$W/$M.log"; fi
    if grep -q "ThreadSanitizer\|AddressSanitizer\|UndefinedBehaviorSanitizer\|runtime error:" "$W/$M.log"; then fail "$M: a sanitizer reported an error in the server log"; else pass "$M no sanitizer report"; fi
}
BIND='127.0.0.1; ::1;'
run_mode bound "$BIND" backend
run_mode bound-frontend "$BIND" frontend
BIND='0.0.0.0; ::;'
run_mode wild "$BIND" backend
run_mode wild-frontend "$BIND" frontend

# D8: karicheck
kc() { # kc LABEL WANTED-RC TEXT(or "") VIEWS
    printf 'key "kb" { algorithm hmac-sha256; secret "%s"; };\nacl "four" { 127.0.0.1; };\n%s\n' "$KB" "$4" > "$W/kc.conf"
    out=$("$KARICHECK" conf "$W/kc.conf" 2>&1); rc=$?
    if [ "$rc" -eq 0 ]; then _r=0; else _r=1; fi
    if [ "$_r" -ne "$2" ]; then fail "$1: rc=$rc"; printf '%s\n' "$out"; return; fi
    if [ -z "$3" ]; then case "$out" in *match-destinations*|*"can never be chosen"*) fail "$1: $out" ;; *) pass "$1" ;; esac
    else has "$1" "$3" "$out"; fi
}
Z="zone \"x.test\" { type master; file \"$W/v4.zone\"; };"
kc "D8a accepted, no message" 0 "" "view \"a\" { match-destinations { !{ four; }; localhost; localnets; 192.0.2.0/24; key kb; any; }; $Z };"
kc "D8b an unknown acl: an error with file:line" 1 "kc.conf:3: view 'a' match-destinations: entry 'five'" "view \"a\" { match-destinations { five; }; $Z };"
kc "D8c an undefined key" 1 "key 'kz' is not defined" "view \"a\" { match-destinations { key kz; }; $Z };"
kc "D8d written twice" 1 "is written twice" "view \"a\" { match-destinations { any; }; match-destinations { any; }; $Z };"
kc "D8e a keyed view after one that is restricted by its destinations: not hidden" 0 "" "view \"a\" { match-destinations { four; }; $Z };
view \"b\" { match-clients { key kb; }; $Z };"
kc "D8f after one that matches every client and destination: the warning" 0 "kc.conf:4: view 'b' match-destinations: KariDNS warning" "view \"a\" { match-destinations { any; }; $Z };
view \"b\" { match-destinations { key kb; }; $Z };"

echo "---"
if [ "$FAILS" -eq 0 ]; then echo "ALL PASSED"; exit 0; fi
echo "$FAILS FAILED"
exit 1

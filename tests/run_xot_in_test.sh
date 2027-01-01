#!/bin/sh
# run_xot_in_test.sh - zone transfers in over TLS (RFC 9103, 0.8 A3): a karidns with `primaries { ... tls x; }` and the real karidns-tls, a karidns as its primary (its ports for TLS speak nothing else, so
# a zone that comes from one came over TLS), and the primaries of tests/xot_primary.pl.
#   A  every way to write it (the element, a list with tls, a list named with tls, a list in a list, no port and tls-port, a member of a catalog zone), each against a good primary, against one with the
#      certificate of a foreign CA (no request may reach it), and against a listener that speaks no TLS (it may see a ClientHello and nothing else, and no datagram)
#   B  what a tls statement checks: nothing (none written, ephemeral), ca-file, remote-hostname, both, an address in it, a wildcard, a CN alone, expired, not valid yet, TLS 1.2 only, a client certificate that
#      is there, missing, or of another CA; a TSIG inside; two primaries of which the first is refused; settings that the primary sends
#   C  the next version comes as an IXFR over TLS for each of them, and what was refused is still refused
#      NOTIFY over TLS (`also-notify { ... tls x; }`) is what brings it for some: verified, by a list, ephemeral; a target that is refused, and one that speaks no TLS, get none, and nothing in clear text
#   D  primaries that hang, drip, cut, lie or are slow
#   E  reloads: verified to not verified and back, another CA, a ca-file that cannot be read (never unverified); karidns-tls killed; a ca-file that is missing at the start; the first tls of a primary (restart)
#   F  a stored copy, and `tls` written while the server is down: the zone is refreshed at once
# SKIP (exit 0, with the reason) without FreeBSD or the openssl command; without IO::Socket::SSL part D says SKIP.  About two minutes.  As root the servers run as nobody.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] && [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns karidns-tls karictl dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xin.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/p" "$W/s" "$W/store"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/p" "$W/s" "$W/store"; }
S=$(kari_port 1 15961)      # the secondary
Q=$(kari_port 2 15962)      # the primary: plain DNS
# ... and its listeners for TLS, by the certificate they show
LISTENERS="good foreign mutual cn name wild expired future tls12"
port_of() { case $1 in good) kari_port 3 15963 ;; foreign) kari_port 4 15964 ;; mutual) kari_port 5 15965 ;; cn) kari_port 6 15966 ;; name) kari_port 7 15967 ;; wild) kari_port 8 15968 ;;
    expired) kari_port 9 15969 ;; future) kari_port 10 15970 ;; tls12) kari_port 11 15971 ;; spy) kari_port 12 15972 ;;
    silent) kari_port 13 15973 ;; drip) kari_port 14 15974 ;; noalpn) kari_port 15 15975 ;; old) kari_port 16 15976 ;; mute) kari_port 17 15977 ;; cut) kari_port 18 15978 ;; alert) kari_port 19 15979 ;;
    short) kari_port 20 15980 ;; empty) kari_port 21 15981 ;; slow) kari_port 22 15982 ;; noixfr) kari_port 23 15983 ;; late) kari_port 24 15984 ;;
    notify) kari_port 25 15985 ;; esac; }      # (the listener of the secondary: NOTIFY over TLS)
D_MODES="silent drip noalpn mute cut alert short empty slow noixfr late"
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
TSECRET="ZG90LXRlc3QtdHNpZy1zZWNyZXQtMzItb2N0ZXRzISE="
SPID=""; QPID=""; BG=""; FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
skip() { echo "SKIP: $*"; }
cleanup() {
    set +e
    [ -z "$BG" ] || kill -9 $BG 2>/dev/null
    kari_kill_tree $SPID $QPID
    kari_kill_conf "$W/s.conf"; kari_kill_conf "$W/q.conf"
    pkill -9 -f "xot_primary.pl [a-z0-9]* [0-9]* $W/" 2>/dev/null
    [ "$FAILS" -eq 0 ] || for _l in "$W/s.log" "$W/s/xi.log" "$W/q.log" "$W/p/xo.log"; do echo "--- $_l (tail)"; tail -40 "$_l" 2>/dev/null; done
    rm -rf "${W:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $S $Q $(for l in $LISTENERS spy notify $D_MODES; do port_of $l; done); do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done
HAVE_SSL=0
perl -MIO::Socket::SSL -e 1 2>/dev/null && HAVE_SSL=1

# ---------------------------------------------------------------- the certificates
cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"
self() { # NAME CN [SUBJECTALTNAME]
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$2" ${3:+-addext "subjectAltName=$3"} -keyout "$W/$1.key" -out "$W/$1.crt" >/dev/null 2>&1
}
self good primary.example.test DNS:primary.example.test,IP:127.0.0.1 && self foreign primary.example.test DNS:primary.example.test,IP:127.0.0.1 && self cn primary.example.test &&
    self name primary.example.test DNS:primary.example.test && self wild w.example.test 'DNS:*.example.test' && self ca1 ca1.example.test && self ca2 ca2.example.test ||
    { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\nserial = %s\nnew_certs_dir = %s\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n[x]\nsubjectAltName = DNS:primary.example.test\n' \
    "$W/ca.db" "$W/ca.sn" "$W" > "$W/ca.cnf"
: > "$W/ca.db"; echo 1000 > "$W/ca.sn"
cert() { # NAME CA FROM UNTIL
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1.example.test" -keyout "$W/$1.key" -out "$W/$1.csr" >/dev/null 2>&1 &&
        openssl ca -batch -config "$W/ca.cnf" -extensions x -cert "$W/ca$2.crt" -keyfile "$W/ca$2.key" -startdate "$3" -enddate "$4" -notext -in "$W/$1.csr" -out "$W/$1.crt" >/dev/null 2>&1
}
cert expired 1 20200101000000Z 20210101000000Z && cert future 1 20480101000000Z 20491231235959Z && cert client 1 20200101000000Z 20491231235959Z && cert stranger 2 20200101000000Z 20491231235959Z ||
    { fail "openssl ca cannot make the certificates"; exit 1; }
cat "$W/good.crt" "$W/cn.crt" "$W/name.crt" "$W/wild.crt" "$W/ca1.crt" > "$W/trust.crt"      # (all but the foreign one)
[ "$(id -u)" -ne 0 ] || chmod 600 "$W"/*.key
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"

# ---------------------------------------------------------------- the zones: NAME WAY LISTENER TLS
WAYS="el list inh nest"
ZONES=""          # NAME:LISTENER:VERDICT  (yes, or a number of reason())
zone() { ZONES="$ZONES $1:$2:$3"; }
reason() {
    case $1 in
    chain) echo "its certificate does not come from a CA of ca-file" ;; name) echo "its certificate is for another name or address" ;; expired) echo "its certificate has expired" ;; future) echo "its certificate is not valid yet" ;;
    tls12) echo "the peer does not speak TLS 1.3" ;; plain) echo "the peer does not speak TLS" ;; mine) echo "the peer refuses our certificate, or wants one" ;; key) echo "REFUSED" ;;
    silent|drip) echo "no TLS handshake in time" ;; noalpn) echo 'the peer did not choose the protocol "dot"' ;;
    files) echo "the files of the tls statement cannot be used" ;;
    esac
}
{
    for w in $WAYS; do for l in good foreign spy; do
        n=$w-$l; p=$(port_of $l)
        case $w in
        el) m="127.0.0.1 port $p tls full;" ;;
        list) echo "remote-servers l-$l { 127.0.0.1 port $p tls full; };"; m="l-$l;" ;;
        inh) echo "remote-servers i-$l { 127.0.0.1 port $p; };"; m="i-$l tls full;" ;;
        nest) echo "remote-servers n-$l { i-$l; };"; m="n-$l tls full;" ;;
        esac
        echo "$n $m" >> "$W/zones"
    done; done
} > "$W/lists"
for w in $WAYS; do zone $w-good good yes; zone $w-foreign foreign chain; zone $w-spy spy plain; done
z() { echo "$1 $2" >> "$W/zones"; zone "$1" "$3" "$4"; }
z noport "127.0.0.1 tls full;" good yes
z none "127.0.0.1 port $(port_of foreign) tls empty;" foreign yes
z eph "127.0.0.1 port $(port_of foreign) tls ephemeral;" foreign yes
z eph-exp "127.0.0.1 port $(port_of expired) tls ephemeral;" expired yes
z ca-addr "127.0.0.1 port $(port_of good) tls ca;" good yes
z ca-noaddr "127.0.0.1 port $(port_of name) tls ca;" name name
z ca-foreign "127.0.0.1 port $(port_of foreign) tls ca;" foreign chain
z host "127.0.0.1 port $(port_of good) tls host;" good chain
z other "127.0.0.1 port $(port_of good) tls other;" good name
z address "127.0.0.1 port $(port_of good) tls address;" good yes
z address2 "127.0.0.1 port $(port_of good) tls address2;" good name
z wild "127.0.0.1 port $(port_of wild) tls full;" wild yes
z cn "127.0.0.1 port $(port_of cn) tls full;" cn name
z expired "127.0.0.1 port $(port_of expired) tls full;" expired expired
z future "127.0.0.1 port $(port_of future) tls full;" future future
z tls12 "127.0.0.1 port $(port_of tls12) tls full;" tls12 tls12
z mutual "127.0.0.1 port $(port_of mutual) tls client;" mutual yes
z nocert "127.0.0.1 port $(port_of mutual) tls full;" mutual mine
z stranger "127.0.0.1 port $(port_of mutual) tls stranger;" mutual mine
z tsig "127.0.0.1 port $(port_of good) key k1 tls full;" good yes
z nokey "127.0.0.1 port $(port_of good) tls full;" good key
z two "127.0.0.1 port $(port_of foreign) tls full; 127.0.0.1 port $(port_of good) tls full;" good yes
z settings "127.0.0.1 port $(port_of good) tls full;" good yes
z v-good "127.0.0.1 port $(port_of good) tls v;" good yes
z v-foreign "127.0.0.1 port $(port_of foreign) tls v;" foreign yes
z cat "127.0.0.1 port $(port_of good) tls full;" good yes
# ... and those whose primary sends its NOTIFY over TLS.  "once": it is refused or does not get there, so the first version stays
for n in ntf:yes ntf-list:yes ntf-eph:yes ntf-refused:once ntf-spy:once; do z ${n%:*} "127.0.0.1 port $(port_of good) tls full;" good ${n#*:}; done
NTF="127.0.0.1 port $(port_of notify)"
N_ALL=$(echo $ZONES | wc -w | tr -d ' ')

zone_file() { # SERIAL [MORE]
    {
        printf '$TTL 300\n@ IN SOA ns1 hostmaster %s 3600 2 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' "$1"
        awk 'BEGIN { for (i = 0; i < 1500; i++) printf "t%d IN TXT \"%0200d\"\n", i, i }'
        [ -z "${2:-}" ] || printf '%s\n' "$2"
    } > "$W/zone.new" && mv "$W/zone.new" "$W/zone"
    printf '$TTL 300\n@ IN SOA invalid. invalid. %s 3600 2 86400 60\n@ IN NS invalid.\nversion IN TXT "2"\nm1.zones IN PTR member.test.\n' "$1" > "$W/cat.new" && mv "$W/cat.new" "$W/cat"
}
zone_file 1
{
    cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls nfull { ca-file "$W/trust.crt"; remote-hostname "primary.example.test"; };
tls nother { ca-file "$W/foreign.crt"; remote-hostname "primary.example.test"; };
remote-servers ntfs { $NTF; };
EOF2
    for l in $LISTENERS; do
        c=$l; x=""; case $l in mutual) c=good; x="ca-file \"$W/ca1.crt\";" ;; tls12) c=good; x="protocols { TLSv1.2; };" ;; esac
        echo "tls $l { cert-file \"$W/$c.crt\"; key-file \"$W/$c.key\"; $x };"
    done
    echo "options { directory \"$W/p\"; pid-file \"none\"; $USER_OPT port $Q; tls-proxy-path \"$W/karidns-tls\"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; transfers-out 32; tls-handshake-share unlimited; notify explicit;"
    for l in $LISTENERS; do echo "  listen-on port $(port_of $l) tls $l { 127.0.0.1; };"; done
    cat <<EOF2
};
logging { channel xo { file "$W/p/xo.log"; severity info; }; category xfer-out { xo; }; category security { xo; }; };
control-channel { socket "$W/q.sock"; secret "$SECRET"; algorithm hmac-sha256; };
EOF2
    for e in $ZONES member:good:yes; do
        n=${e%%:*}; a="127.0.0.1;"; f="$W/zone"; x=""; k=""
        case $n in tsig) a='key "k1";'; k='key "k1"' ;; nokey) a='key "k1";' ;; cat) f="$W/cat" ;; settings) x="ecs-trusted-resolvers { 192.0.2.53; };" ;; esac
        t="127.0.0.1 port $S $k"
        case $n in ntf) t="$NTF tls nfull" ;; ntf-list) t="ntfs tls nfull" ;; ntf-eph) t="$NTF tls ephemeral" ;; ntf-refused) t="$NTF tls nother" ;; ntf-spy) t="127.0.0.1 port $(port_of spy) tls nfull" ;; esac
        echo "zone \"$n.test\" { type primary; file \"$f\"; allow-transfer { $a }; also-notify { $t; }; $x };"
    done
} > "$W/q.conf"
V="tls v { };"; CA="$W/trust.crt"; EXTRA=""
sconf() {
    {
        cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls full { ca-file "$W/trust.crt"; remote-hostname "primary.example.test"; };
tls own { cert-file "$W/good.crt"; key-file "$W/good.key"; };
tls empty { };
tls ca { ca-file "$W/trust.crt"; };
tls host { remote-hostname "primary.example.test"; };
tls other { ca-file "$W/trust.crt"; remote-hostname "another.example.test"; };
tls address { ca-file "$W/trust.crt"; remote-hostname "127.0.0.1"; };
tls address2 { ca-file "$W/trust.crt"; remote-hostname "127.0.0.2"; };
tls client { ca-file "$W/trust.crt"; remote-hostname "primary.example.test"; cert-file "$W/client.crt"; key-file "$W/client.key"; };
tls stranger { ca-file "$W/trust.crt"; remote-hostname "primary.example.test"; cert-file "$W/stranger.crt"; key-file "$W/stranger.key"; };
$V
options { directory "$W/s"; pid-file "none"; $USER_OPT port $S; tls-port $(port_of good); tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };
  listen-on port $(port_of notify) tls own { 127.0.0.1; };
  transfers-in 32; transfers-per-ns 32; serial-query-rate 200; min-retry-time 2; max-transfer-idle-in 1; allow-transfer { 127.0.0.1; }; catalog-zones { zone "cat.test"; }; };
logging { channel xi { file "$W/s/xi.log"; severity info; }; category xfer-in { xi; }; category notify { xi; }; };
control-channel { socket "$W/s.sock"; secret "$SECRET"; algorithm hmac-sha256; };
EOF2
        cat "$W/lists"
        while read -r n m; do echo "zone \"$n.test\" { type secondary; primaries { $m }; };"; done < "$W/zones"
        [ -z "$EXTRA" ] || printf '%s\n' "$EXTRA"
    } > "$W/s.conf"
}

sctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/s.sock" "$@"; }
qctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/q.sock" "$@"; }
wait_for() { # SECONDS COMMAND...: until it succeeds
    _end=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_end" ] || return 1; sleep 0.1; done
}
serial_at() { "$DAG" @127.0.0.1 -p "$1" "$2.test" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk '$3 ~ /^[0-9]+$/ { print $3 }'; }
has() { [ "$(serial_at "$S" "$1")" = "$2" ]; }
records() { "$DAG" @127.0.0.1 -p "$1" "$2.test" AXFR $([ "$2" = tsig ] && echo "-y hmac-sha256:k1:$TSECRET") +nohexdump +noall +answer +time=10 +tries=1 2>/dev/null | grep -E '^[^;].*[[:space:]]IN[[:space:]]' | sort; }
lines() { cat "$W/s.log" "$W/s/xi.log" 2>/dev/null | wc -l; }
# what is wrong with TLS is in the log once a minute for all zones of a primary, and in zonestatus for each
why() { grep -h "$1.test[^a-z]" "$W/s.log" "$W/s/xi.log" 2>/dev/null | tail -"${2:-2}"; sctl zonestatus "$1.test" 2>/dev/null | grep "^TLS"; }
said() { sctl zonestatus "$1.test" 2>/dev/null | grep -qF "TLS keeps a primary from being used: $2" || grep -h "$1.test[^a-z]" "$W/s.log" "$W/s/xi.log" 2>/dev/null | grep -qF "$2"; }
failed() { said "$1" "ailed" || sctl zonestatus "$1.test" 2>/dev/null | grep -q '^TLS keeps'; }
sstart() {
    "$KARIDNS" -f -c "$W/s.conf" >> "$W/s.log" 2>&1 &
    SPID=$!
    wait_for 90 "$DAG" @127.0.0.1 -p "$S" any.test SOA +short +nohexdump +time=1 +tries=1 || { fail "the secondary did not start: $(tail -5 "$W/s.log")"; exit 1; }
}
sstop() { kill "$SPID"; wait "$SPID" 2>/dev/null; SPID=""; }
tls_pid() { pgrep -P "$SPID" karidns-tls 2>/dev/null; }

"$KARIDNS" -f -c "$W/q.conf" > "$W/q.log" 2>&1 &
QPID=$!
q_up() { [ "$(serial_at "$Q" member)" = 1 ]; }
wait_for 20 q_up || { fail "the primary did not start: $(tail -5 "$W/q.log")"; exit 1; }
for l in $LISTENERS; do kari_wait_port "$(port_of $l)" 20 tcp || { fail "the primary has no listener '$l'"; exit 1; }; done
perl "$DIR/xot_primary.pl" spy "$(port_of spy)" "$W/spy.log" & BG="$BG $!"
wait_for 10 grep -q ready "$W/spy.log" || { fail "the spy does not run"; exit 1; }
sconf
sstart

# ---------------------------------------------------------------- A, B
arrive() { # SERIAL
    for e in $ZONES; do
        n=${e%%:*}; v=${e##*:}
        [ "$v" = yes ] || continue
        if wait_for 40 has $n $1; then
            [ $n = cat ] && continue
            records "$Q" $n > "$W/p.out"; records "$S" $n > "$W/q.out"
            if [ -s "$W/q.out" ] && cmp -s "$W/p.out" "$W/q.out" && [ "$(wc -l < "$W/q.out")" -gt 1500 ]; then pass "$n: version $1, $(wc -l < "$W/q.out" | tr -d ' ') records"
            else fail "$n: version $1, $(wc -l < "$W/p.out") records there, $(wc -l < "$W/q.out") here"; fi
        else fail "$n: serial '$(serial_at "$S" $n)', not $1: $(why $n)"; fi
    done
    wait_for 40 has member $1 && pass "a member of a catalog zone: version $1" || fail "member: serial '$(serial_at "$S" member)', not $1: $(why member)"
}
refused() {
    for e in $ZONES; do
        n=${e%%:*}; r=${e##*:}
        case $r in yes|once) continue ;; esac
        wait_for 30 said $n "$(reason $r)" && [ -z "$(serial_at "$S" $n)" ] && pass "$n: no zone, and the log says: $(reason $r)" || fail "$n: serial '$(serial_at "$S" $n)', no '$(reason $r)' in the log: $(why $n)"
    done
    # not one request: the primary's log has a line for each transfer that it gave or refused ("nokey" is one that it refuses itself, and "two" and "v-foreign" get theirs elsewhere)
    _seen=""
    for e in $ZONES; do case ${e##*:} in yes|once|key) ;; *) grep -q "'${e%%:*}\.test/" "$W/p/xo.log" && _seen="$_seen ${e%%:*}" ;; esac; done
    [ -z "$_seen" ] && pass "no request came to a primary that was refused" || fail "requests for:$_seen: $(grep "'${_seen##* }\.test/" "$W/p/xo.log" | head -2)"
    clear=$(grep -c 'CLEAR' "$W/spy.log"); hello=$(grep -c 'tcp ClientHello' "$W/spy.log")
    [ "$clear" = 0 ] && [ "$hello" -ge 4 ] && pass "the listener without TLS has seen $hello ClientHellos and nothing in clear text" || fail "the listener without TLS: $hello ClientHellos, $clear in clear: $(grep CLEAR "$W/spy.log" | head -2 | cut -c1-200)"
}
arrive 1
refused
# what the log and zonestatus say about the check, and about the four zones (and more) that one certificate keeps out
for c in "el-good:full:verified: primary.example.test:verified by ca-file and name" "ca-addr:ca:verified: 127.0.0.1:verified by ca-file and address" "eph:ephemeral:not verified:not verified" "none:empty:not verified:not verified"; do
    n=${c%%:*}; r=${c#*:}; t=${r%%:*}; r=${r#*:}; z=${r##*:}; r=${r%:*}
    why $n 50 | grep -q "Successfully transferred zone $n.test. from 127.0.0.1 over TLS (tls '$t', $r)" && sctl zonestatus $n.test | grep -q "^Last answer of a primary: over TLS, $z\$" && sctl zonestatus $n.test | grep -q "^Primaries: 127.0.0.1 port [0-9]* tls $t\$" &&
        pass "$n: the log and zonestatus say '$r'" || fail "$n: '$r': $(why $n 50 | grep transferred), $(sctl zonestatus $n.test)"
done
n=$(grep -h '(xfr.tls)' "$W/s.log" "$W/s/xi.log" | sort -u | grep -c "port $(port_of foreign) (tls 'full').*$(reason chain)")
m=$(sctl tlsstats | sed -n 's/^tls.peers.handshake_errors=//p')
[ "$n" -ge 1 ] && [ "$n" -le 4 ] && [ "${m:-0}" -ge 10 ] && pass "a foreign certificate: $n line(s) for all zones, a line a minute; $m failed handshakes are counted" || fail "a foreign certificate: $n lines, $m failed handshakes"
"$KARICTL" -f "$W/ctl.conf" -s "$W/s.sock" status | grep -q '^TLS to primaries and NOTIFY targets: running' && pass "karictl status says that karidns-tls runs for them" || fail "karictl status: $(sctl status | grep TLS)"

# ---------------------------------------------------------------- C
zone_file 2 "new IN A 192.0.2.9"
qctl reload >/dev/null 2>&1
arrive 2
refused
n=0; for e in $ZONES; do [ "${e##*:}" = yes ] && grep -q "'${e%%:*}\.test/IN'.*IXFR ended" "$W/p/xo.log" && n=$((n + 1)); done
y=$(for e in $ZONES; do echo "${e##*:}"; done | grep -c yes)
[ "$n" -ge "$((y - 1))" ] && pass "version 2 came as an IXFR ($n of $y)" || fail "version 2: $n of $y as an IXFR: $(grep 'ended' "$W/p/xo.log" | tail -3)"

q_said() { grep "zone '*$1\.test\.*[':]" "$W/q.log" | grep -qF "$2"; }
for n in ntf ntf-list ntf-eph; do wait_for 5 q_said $n "NOTIFY acknowledged by 127.0.0.1 port $(port_of notify) over TLS (tls '" && pass "$n: the NOTIFY went over TLS" || fail "$n: $(grep "'$n.test" "$W/q.log" | tail -2)"; done
for e in "ntf-refused:$(reason chain)" "ntf-spy:$(reason plain)"; do
    n=${e%%:*}
    wait_for 20 q_said $n "gets no NOTIFY: ${e#*:}" && [ "$(serial_at "$S" $n)" = 1 ] && pass "$n: no NOTIFY: ${e#*:}" || fail "$n: serial '$(serial_at "$S" $n)': $(grep "'$n.test" "$W/q.log" | tail -2)"
done
[ "$(grep -c CLEAR "$W/spy.log")" = 0 ] && pass "... and no NOTIFY in clear text" || fail "in clear: $(grep CLEAR "$W/spy.log" | head -2 | cut -c1-200)"

# ---------------------------------------------------------------- E (the zones v-good and v-foreign, whose tls statement changes)
SER=2
bump() { SER=$((SER + 1)); zone_file $SER; qctl reload >/dev/null 2>&1; _i=0; while [ "$(serial_at "$Q" v-good)" != $SER ] && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done; }
sreload() { sconf; sctl reconfig > "$W/ctl.out" 2>&1 || sctl reload > "$W/ctl.out" 2>&1 || fail "the secondary did not reload: $(cat "$W/ctl.out")"; }
only_good() { # LABEL: the good primary gives version SER, the foreign one is refused with a new line
    _was=$(serial_at "$S" v-foreign)
    wait_for 40 has v-good $SER || { fail "$1: the good primary: serial '$(serial_at "$S" v-good)', not $SER: $(why v-good)"; return; }
    _g=$(grep -c "'v-foreign\.test/" "$W/p/xo.log")
    sctl retransfer v-foreign.test >/dev/null 2>&1; sleep 3
    [ "$(serial_at "$S" v-foreign)" = "$_was" ] && [ "$(grep -c "'v-foreign\.test/" "$W/p/xo.log")" = "$_g" ] && [ "$_was" != $SER ] && pass "$1: only the verified primary is asked" ||
        fail "$1: the foreign primary: serial '$(serial_at "$S" v-foreign)' (before: $_was), requests $_g and $(grep -c "'v-foreign\.test/" "$W/p/xo.log")"
}
V="tls v { ca-file \"$W/v.crt\"; remote-hostname \"primary.example.test\"; };"; cp "$W/good.crt" "$W/v.crt"
sreload; bump
only_good "ca-file added by a reload"
said v-foreign "$(reason chain)" && pass "... and the log says why" || fail "no reason for v-foreign: $(why v-foreign)"
V="tls v { };"; sreload; bump
wait_for 40 has v-foreign $SER && wait_for 40 has v-good $SER && pass "ca-file taken away by a reload: both are asked" || fail "ca-file taken away: $(why v-foreign)"
V="tls v { ca-file \"$W/v.crt\"; remote-hostname \"primary.example.test\"; };"; sreload; bump
only_good "ca-file added again"
cp "$W/foreign.crt" "$W/v.crt"; sreload; bump
wait_for 40 has v-foreign $SER && ! has v-good $SER && pass "another CA in the same file: the other primary is asked" || fail "another CA: v-foreign '$(serial_at "$S" v-foreign)', v-good '$(serial_at "$S" v-good)', the version is $SER: $(why v-foreign)"
cp "$W/good.crt" "$W/v.crt"; sreload; bump
only_good "the first CA again"
echo nonsense > "$W/v.crt"
sctl reload > "$W/ctl.out" 2>&1 && fail "a reload with a ca-file that is none says that all is well" || pass "a ca-file that is none: karictl reload says it"
bump
only_good "... and the one before stays in use"
grep -q 'tls.cert.refused' "$W/s.log" && pass "... with an error in the log" || fail "no tls.cert.refused: $(tail -5 "$W/s.log")"
cp "$W/good.crt" "$W/v.crt"; sreload

old=$(tls_pid)
kill -9 $old
new_one() { _n=$(tls_pid); [ -n "$_n" ] && [ "$_n" != "$old" ]; }
wait_for 20 new_one && pass "karidns-tls was killed and runs again" || fail "karidns-tls: '$(tls_pid)' after '$old'"
bump
only_good "after karidns-tls was killed"
arrived_all() { for e in $ZONES; do case $e in v-*) ;; *:yes) has "${e%%:*}" $SER || return 1 ;; esac; done; }
wait_for 60 arrived_all && pass "all others have version $SER" || fail "not all have version $SER: $(for e in $ZONES; do case $e in *:yes) echo "${e%%:*}=$(serial_at "$S" "${e%%:*}")" ;; esac; done | tr '\n' ' ')"
refused

rm -f "$W/v.crt"
sstop; : > "$W/s.log"; : > "$W/s/xi.log"; : > "$W/p/xo.log"
sstart
wait_for 40 has el-good $SER && pass "a ca-file is missing at the start: the server runs, and the others arrive" || fail "start without a ca-file: $(why el-good)"
wait_for 20 said v-good "$(reason files)" && [ -z "$(serial_at "$S" v-good)$(serial_at "$S" v-foreign)" ] && ! grep -q "'v-.*\.test/" "$W/p/xo.log" && pass "... and nothing comes for that statement, never unverified" ||
    fail "start without a ca-file: v-good '$(serial_at "$S" v-good)', v-foreign '$(serial_at "$S" v-foreign)': $(why v-good)"
cp "$W/good.crt" "$W/v.crt"; sctl reload >/dev/null 2>&1; sctl retransfer v-good.test >/dev/null 2>&1
wait_for 30 has v-good $SER && [ -z "$(serial_at "$S" v-foreign)" ] && pass "... and after a reload with the file the verified one arrives" || fail "after the reload: v-good '$(serial_at "$S" v-good)', v-foreign '$(serial_at "$S" v-foreign)': $(why v-good)"
sstop

# ---------------------------------------------------------------- D
if [ $HAVE_SSL = 1 ]; then
    for m in $D_MODES; do perl "$DIR/xot_primary.pl" $m "$(port_of $m)" "$W/d-$m.log" "$W/good.crt" "$W/good.key" 2>"$W/d-$m.err" & BG="$BG $!"; done
    for m in $D_MODES; do wait_for 10 grep -q ready "$W/d-$m.log" || fail "the primary '$m' does not run: $(head -2 "$W/d-$m.err")"; done
    cp "$W/zones" "$W/zones.all"; : > "$W/s.log"; : > "$W/s/xi.log"
    for m in $D_MODES; do echo "d-$m 127.0.0.1 port $(port_of $m) tls full;"; done > "$W/zones"
    sconf; sstart
    for m in silent drip noalpn; do
        wait_for 30 said d-$m "$(reason $m)" && [ -z "$(serial_at "$S" d-$m)" ] && ! grep -q asked "$W/d-$m.log" && pass "a primary that is '$m': $(reason $m)" || fail "$m: $(why d-$m), $(cat "$W/d-$m.log")"
    done
    for m in empty noixfr late slow; do
        wait_for 90 has d-$m 1 && [ "$(records "$S" d-$m | wc -l)" -eq 205 ] && pass "a primary that is '$m': the zone arrives" || fail "$m: serial '$(serial_at "$S" d-$m)', $(records "$S" d-$m | wc -l) records: $(why d-$m), $(cat "$W/d-$m.log")"
    done
    for m in cut alert short mute; do
        wait_for 90 failed d-$m && [ -z "$(serial_at "$S" d-$m)" ] && grep -q asked "$W/d-$m.log" && pass "a primary that is '$m': no part of the zone: $(why d-$m 1 | sed 's/.*\] //' | cut -c1-140)" || fail "$m: serial '$(serial_at "$S" d-$m)': $(why d-$m), $(cat "$W/d-$m.log")"
    done
    ! grep -q 'broke the rules' "$W/s.log" && pass "karidns-tls was not blamed for any of them" || fail "$(grep 'broke the rules' "$W/s.log" | head -2)"
    sstop
    cp "$W/zones.all" "$W/zones"
else skip "no IO::Socket::SSL: the primaries that hang, cut and lie are not checked"; fi

# ---------------------------------------------------------------- F, and the first tls of a server that had none
simple() { # PRIMARIES [ZONE-STORE]
    cat > "$W/s.conf" <<EOF2
tls full { ca-file "$W/trust.crt"; remote-hostname "primary.example.test"; };
options { directory "$W/s"; pid-file "none"; $USER_OPT port $S; tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; zone-store "$W/store"; };
control-channel { socket "$W/s.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "el-good.test" { type secondary; primaries { 127.0.0.1 port $1; }; };
EOF2
}
: > "$W/s.log"
simple "$Q"; sstart
wait_for 30 has el-good $SER || fail "over TCP: $(why el-good)"
[ -z "$(tls_pid)" ] && pass "no primary has a tls: karidns-tls does not run" || fail "karidns-tls runs without a use"
simple "$(port_of good) tls full"
sctl reconfig > "$W/ctl.out" 2>&1 || sctl reload > "$W/ctl.out" 2>&1
OLD=$SER; bump
needs() { grep -q "restart" "$W/s.log" "$W/ctl.out" && grep -qi "first tls of primaries" "$W/s.log" "$W/ctl.out"; }
wait_for 10 needs && [ "$(serial_at "$S" el-good)" = "$OLD" ] && pass "the first tls of a primary: said to need a restart, and nothing goes out in clear text" ||
    fail "the first tls: serial '$(serial_at "$S" el-good)', $(cat "$W/ctl.out"); $(tail -3 "$W/s.log")"
stored() { sctl zonestatus el-good.test 2>/dev/null | grep -q "^Store: copy serial $OLD,"; }
wait_for 60 stored || fail "the copy of el-good.test, serial $OLD, is not stored: $(sctl zonestatus el-good.test 2>&1 | grep '^Store')"      # (it is after the checkpoint of the start, seconds on a slow disk)
sstop; : > "$W/p/xo.log"
sstart
wait_for 15 has el-good $SER && grep -q "'el-good.test/IN'.*IXFR ended" "$W/p/xo.log" && pass "restarted: the stored copy is refreshed at once, as an IXFR over TLS" || fail "after the restart: serial '$(serial_at "$S" el-good)', not $SER: $(why el-good); $(tail -2 "$W/p/xo.log")"
sstop
kari_wait_no_proc "$W/karidns-tls -r cl" 10
kill $QPID; wait $QPID 2>/dev/null; QPID=""
kari_wait_no_proc "$W/karidns-tls" 10 && pass "no karidns-tls is left" || fail "left: $(pgrep -fl "$W/karidns-tls")"
grep -h "AddressSanitizer\|runtime error" "$W/s.log" "$W/q.log" && fail "a sanitizer has something to say"
[ "$FAILS" -eq 0 ] && echo "run_xot_in_test: OK ($N_ALL zones)" || { echo "run_xot_in_test: $FAILS failed"; exit 1; }

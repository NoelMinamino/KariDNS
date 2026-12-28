#!/bin/sh
# run_xot_in_interop_test.sh - zone transfers in over TLS (RFC 9103, 0.8 A3) from the primaries of others: karidns takes zones from BIND 9.20 (named) and from NSD, with a TSIG, with a client certificate, with both, with `tls ephemeral`.
#   1  each zone arrives, record for record; after a change and a NOTIFY the differences come as an IXFR, over TLS as well (the ports of the primaries that give zones speak TLS only)
#   2  what must not arrive, each with its reason in the log: the certificate of the primary has another name, comes from another CA or has expired; our client certificate is missing where one is wanted; the TSIG is missing;
#      the primary speaks TLS 1.2 only; its port speaks no TLS.  named has no transfer in its log for them, but for the one that it refuses itself.
#   3  the other way: named and NSD are secondaries of karidns and hear of a change by a NOTIFY over TLS (their refresh is an hour): verified, with a client certificate; one that is refused hears nothing
# NAMED and NSD name the programs (default: named and nsd of the PATH or /usr/local/sbin); each one that is not there: SKIP.  SKIP (exit 0, with the reason) without FreeBSD or the openssl command.
# Some seconds.  Not as root: named and nsd keep the user of the test.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
DAG="${DAG:-$ROOT/dag}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
PATH="$PATH:/usr/local/sbin"
NAMED="${NAMED:-named}"
NSD="${NSD:-nsd}"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
WHO=""
if command -v "$NAMED" >/dev/null 2>&1; then WHO="named"; echo "INFO: $("$NAMED" -v 2>&1 | head -1)"; else echo "SKIP: no named: BIND as a primary is not checked"; fi
if command -v "$NSD" >/dev/null 2>&1; then WHO="$WHO nsd"; echo "INFO: $("$NSD" -v 2>&1 | head -1)"; else echo "SKIP: no nsd: NSD as a primary is not checked"; fi
[ -n "$WHO" ] || exit 0
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] && [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns karidns-tls karictl dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xotp.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/logs" "$W/named" "$W/nsd"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/logs"; }
P=$(kari_port 1 15951)      # karidns: plain DNS
# The listeners of the primaries: plain, TLS, TLS with a ca-file, and those with a wrong certificate or version (named alone)
port_of() { # WHO LISTENER
    case $1/$2 in
    named/plain) kari_port 2 15952 ;; named/tls) kari_port 3 15953 ;; named/mutual) kari_port 4 15954 ;; named/expired) kari_port 5 15955 ;; named/old) kari_port 6 15956 ;;
    nsd/plain) kari_port 7 15957 ;; nsd/tls) kari_port 8 15958 ;; nsd/mutual) kari_port 9 15959 ;;
    esac
}
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
TSECRET="ZG90LXRlc3QtdHNpZy1zZWNyZXQtMzItb2N0ZXRzISE="
PID=""; PIDS=""; FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
cleanup() {
    set +e
    [ -z "$PIDS" ] || kill $PIDS 2>/dev/null
    kari_kill_tree $PID
    kari_kill_conf "$W/s.conf"
    [ -z "$PIDS" ] || wait $PIDS 2>/dev/null
    [ "$FAILS" -eq 0 ] || for _l in "$W/s.log" "$W/logs/xi.log" "$W/named/log" "$W/nsd/log"; do echo "--- $_l (tail)"; tail -40 "$_l" 2>/dev/null; done
    rm -rf "${W:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $P $(port_of named plain) $(port_of named tls) $(port_of named mutual) $(port_of named expired) $(port_of named old) $(port_of nsd plain) $(port_of nsd tls) $(port_of nsd mutual); do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"
self() { # NAME CN SUBJECTALTNAME
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$2" -addext "subjectAltName=$3" -keyout "$W/$1.key" -out "$W/$1.crt" >/dev/null 2>&1
}
self a primary.example.test DNS:primary.example.test,IP:127.0.0.1 && self ca1 ca1.example.test DNS:ca1.example.test && self ca2 ca2.example.test DNS:ca2.example.test ||
    { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\nserial = %s\nnew_certs_dir = %s\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n[x]\nsubjectAltName = $ENV::SAN\n' \
    "$W/ca.db" "$W/ca.sn" "$W" > "$W/ca.cnf"
: > "$W/ca.db"; echo 1000 > "$W/ca.sn"
cert() { # NAME UNTIL: a certificate of ca1 for NAME.example.test
    SAN="DNS:$1.example.test"; export SAN
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1.example.test" -keyout "$W/$1.key" -out "$W/$1.csr" >/dev/null 2>&1 &&
        openssl ca -batch -config "$W/ca.cnf" -extensions x -cert "$W/ca1.crt" -keyfile "$W/ca1.key" -startdate 20200101000000Z -enddate "$2" -notext -in "$W/$1.csr" -out "$W/$1.crt" >/dev/null 2>&1
}
cert client 20491231235959Z && cert expired 20210101000000Z || { fail "openssl ca cannot make the certificates"; exit 1; }

# The zones: the listener of the primary, the tls statement here, and "key" or "-".  G_: it arrives; N_: it does not
G_ZONES="tsig cert both addr blind"
n_zones() { [ "$1" = nsd ] && echo "name ca nocert nokey plain" || echo "name ca expired nocert nokey tls12 plain"; }
at_of() { case $1 in cert|both|nocert) echo mutual ;; expired) echo expired ;; tls12) echo old ;; plain) echo plain ;; *) echo tls ;; esac; }
tls_of() { case $1 in cert|both) echo client ;; addr) echo addr ;; blind) echo ephemeral ;; name) echo name ;; ca) echo ca ;; expired) echo expired ;; *) echo good ;; esac; }
key_of() { case $1 in tsig|both) echo 'key "k1"' ;; *) echo "" ;; esac; }
# The zones that karidns gives them (part 3): NAME LISTENER TLS
O_ZONES="heard mutual deaf"
o_at() { [ "$1" = mutual ] && echo mutual || echo tls; }
o_tls() { case $1 in heard) echo good ;; mutual) echo client ;; deaf) echo ca ;; esac; }
out_file() { printf '$TTL 300\n@ IN SOA ns1 hostmaster %s 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' "$1" > "$W/out.new" && mv "$W/out.new" "$W/out.zone"; }
out_file 1
zone_files() { # SERIAL [MORE]
    for _w in $WHO; do for _z in $G_ZONES $(n_zones $_w); do
        {
            printf '$TTL 300\n$ORIGIN %s.%s.test.\n@ IN SOA ns1 hostmaster %s 3600 2 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' "$_z" "$_w" "$1"
            awk 'BEGIN { for (i = 0; i < 2000; i++) printf "t%d IN TXT \"%0200d\"\n", i, i }'
            [ -z "${2:-}" ] || printf '%s\n' "$2"
        } > "$W/$_w/$_z.new" && mv "$W/$_w/$_z.new" "$W/$_w/$_z.zone"
    done; done
}
zone_files 1
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
{
    cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls good { ca-file "$W/a.crt"; remote-hostname "primary.example.test"; };
tls client { ca-file "$W/a.crt"; remote-hostname "primary.example.test"; cert-file "$W/client.crt"; key-file "$W/client.key"; };
tls addr { ca-file "$W/a.crt"; };
tls name { ca-file "$W/a.crt"; remote-hostname "another.example.test"; };
tls ca { ca-file "$W/ca2.crt"; remote-hostname "primary.example.test"; };
tls expired { ca-file "$W/ca1.crt"; remote-hostname "expired.example.test"; };
options { directory "$W/logs"; pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; allow-transfer { 127.0.0.1; }; };
logging { channel xi { file "$W/logs/xi.log"; severity info; }; category xfer-in { xi; }; category notify { xi; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
EOF2
    for w in $WHO; do for z in $G_ZONES $(n_zones $w); do
        echo "zone \"$z.$w.test\" { type secondary; file \"$z.$w\"; primaries { 127.0.0.1 port $(port_of $w $(at_of $z)) $(key_of $z) tls $(tls_of $z); }; };"
    done; for z in $O_ZONES; do
        echo "zone \"$z.for-$w.test\" { type primary; file \"$W/out.zone\"; notify explicit; also-notify { 127.0.0.1 port $(port_of $w $(o_at $z)) tls $(o_tls $z); }; };"
    done; done
} > "$W/s.conf"
{
    cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$W/a.crt"; key-file "$W/a.key"; };
tls mutual { cert-file "$W/a.crt"; key-file "$W/a.key"; ca-file "$W/ca1.crt"; };
tls expired { cert-file "$W/expired.crt"; key-file "$W/expired.key"; };
tls old { cert-file "$W/a.crt"; key-file "$W/a.key"; protocols { TLSv1.2; }; };
options { directory "$W/named"; pid-file "$W/named/pid"; session-keyfile "$W/named/session.key"; listen-on-v6 { none; }; recursion no; ixfr-from-differences yes; notify explicit;
  listen-on port $(port_of named plain) { 127.0.0.1; }; listen-on port $(port_of named tls) tls main { 127.0.0.1; }; listen-on port $(port_of named mutual) tls mutual { 127.0.0.1; };
  listen-on port $(port_of named expired) tls expired { 127.0.0.1; }; listen-on port $(port_of named old) tls old { 127.0.0.1; }; };
controls { };
EOF2
    for z in $G_ZONES $(n_zones named); do
        k="any;"; case $z in tsig|both|nokey) k='key "k1";' ;; esac
        t="transport tls"; [ "$z" = plain ] && t="transport tcp"
        echo "zone \"$z.named.test\" { type primary; file \"$z.zone\"; also-notify { 127.0.0.1 port $P $(key_of $z); }; allow-transfer port $(port_of named $(at_of $z)) $t { $k }; };"
    done
    for z in $O_ZONES; do echo "zone \"$z.for-named.test\" { type secondary; file \"$z.back\"; primaries { 127.0.0.1 port $P; }; notify no; };"; done
} > "$W/named/named.conf"
{
    cat <<EOF2
server:
  ip-address: 127.0.0.1@$(port_of nsd plain)
  ip-address: 127.0.0.1@$(port_of nsd tls)
  ip-address: 127.0.0.1@$(port_of nsd mutual)
  tls-port: $(port_of nsd tls)
  tls-auth-port: $(port_of nsd mutual)
  tls-service-key: "$W/a.key"
  tls-service-pem: "$W/a.crt"
  tls-cert-bundle: "$W/ca1.crt"
  username: ""
  zonesdir: "$W/nsd"
  pidfile: "$W/nsd/pid"
  zonelistfile: "$W/nsd/zone.list"
  xfrdfile: "$W/nsd/xfrd.state"
  xfrdir: "$W/nsd"
  xfrd-reload-timeout: 0
  server-count: 1
  verbosity: 3
remote-control:
  control-enable: no
key:
  name: "k1"
  algorithm: hmac-sha256
  secret: "$TSECRET"
tls-auth:
  name: "clients"
  auth-domain-name: "client.example.test"
EOF2
    for z in $G_ZONES $(n_zones nsd); do
        k=NOKEY; case $z in tsig|both|nokey) k=k1 ;; esac
        a=""; [ "$(at_of $z)" = mutual ] && a="clients"
        printf 'zone:\n  name: "%s.nsd.test"\n  zonefile: "%s.zone"\n  store-ixfr: yes\n  create-ixfr: yes\n  notify: 127.0.0.1@%s %s\n  provide-xfr: 127.0.0.1 %s %s\n' "$z" "$z" "$P" "$([ -n "$(key_of $z)" ] && echo k1 || echo NOKEY)" "$k" "$a"
    done
    for z in $O_ZONES; do printf 'zone:\n  name: "%s.for-nsd.test"\n  zonefile: "%s.back"\n  request-xfr: AXFR 127.0.0.1@%s NOKEY\n  allow-notify: 127.0.0.1 NOKEY\n  provide-xfr: 127.0.0.1 NOKEY\n' "$z" "$z" "$P"; done
} > "$W/nsd/nsd.conf"

ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/ctl.sock" "$@"; }
wait_for() { # SECONDS COMMAND...: until it succeeds
    _end=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_end" ] || return 1; sleep 0.1; done
}
serial() { "$DAG" @127.0.0.1 -p "$P" "$1.test" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk '$3 ~ /^[0-9]+$/ { print $3 }'; }
has() { [ "$(serial "$1")" = "$2" ]; }
records() { "$DAG" @127.0.0.1 -p "$P" "$1.test" AXFR +nohexdump +noall +answer +time=10 +tries=1 2>/dev/null | sed -E 's/[[:space:]]+/ /g' | grep -E ' IN ' | grep -v '^;' | sort; }
expected() { # ZONE WHO SERIAL: what the file says, in the form of records()
    {
        echo "$1.$2.test. 300 IN SOA ns1.$1.$2.test. hostmaster.$1.$2.test. $3 3600 2 86400 60"; echo "$1.$2.test. 300 IN SOA ns1.$1.$2.test. hostmaster.$1.$2.test. $3 3600 2 86400 60"
        echo "$1.$2.test. 300 IN NS ns1.$1.$2.test."; echo "ns1.$1.$2.test. 300 IN A 192.0.2.1"; echo "www.$1.$2.test. 300 IN A 192.0.2.80"
        [ "$3" = 1 ] || echo "new.$1.$2.test. 300 IN A 192.0.2.9"
        awk -v z="$1.$2.test." 'BEGIN { for (i = 0; i < 2000; i++) printf "t%d.%s 300 IN TXT \"%0200d\"\n", i, z, i }'
    } | sort
}
said() { ctl zonestatus "$1.test" 2>/dev/null | grep -qE "^TLS keeps a primary from being used: ($2)" || grep -h "$1\.test" "$W/logs/xi.log" "$W/s.log" | grep -qE "$2"; }      # (in the log once a minute for all zones of a primary)

for who in $WHO; do
    case $who in
    named) "$NAMED" -f -c "$W/named/named.conf" -L "$W/named/log" -n 2 > "$W/named/out" 2>&1 & ;;
    nsd) "$NSD" -d -c "$W/nsd/nsd.conf" > "$W/nsd/log" 2>&1 & ;;
    esac
    eval "PID_$who=$!"; PIDS="$PIDS $!"
done
for who in $WHO; do for l in plain tls mutual; do kari_wait_port "$(port_of $who $l)" 20 tcp || { fail "$who does not listen on its port '$l'"; exit 1; }; done; done
"$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 &
PID=$!

# ---------------------------------------------------------------- 1
what() { case $1 in tsig) echo "with a TSIG" ;; cert) echo "with a client certificate" ;; both) echo "with both" ;; addr) echo "verified by its address" ;; blind) echo "with 'tls ephemeral'" ;; esac; }
for serial in 1 2; do
    if [ $serial = 2 ]; then
        zone_files 2 "new IN A 192.0.2.9"
        for who in $WHO; do eval "kill -HUP \$PID_$who"; done
    fi
    for who in $WHO; do for z in $G_ZONES; do
        wait_for 60 has "$z.$who" $serial || { fail "$who, $z: serial '$(serial "$z.$who")', not $serial: $(grep "$z.$who.test" "$W/logs/xi.log" "$W/s.log" | tail -2)"; continue; }
        expected $z $who $serial > "$W/p.out"; records "$z.$who" > "$W/q.out"
        cmp -s "$W/p.out" "$W/q.out" && pass "$who, a zone $(what $z): version $serial, all $(wc -l < "$W/q.out" | tr -d ' ') records" ||
            fail "$who, $z, version $serial: $(wc -l < "$W/p.out") records in the file, $(wc -l < "$W/q.out") here: $(diff "$W/p.out" "$W/q.out" | head -3)"
    done; done
done
for who in $WHO; do for z in $G_ZONES; do
    grep -qiE "$z\.$who\.test.*IXFR (started|ended)|ixfr for $z\.$who\.test" "$W/$who/log" && pass "$who, $z: the change came as an IXFR" || fail "$who, $z: no IXFR: $(grep "$z.$who.test" "$W/$who/log" | tail -3)"
done; done

# ---------------------------------------------------------------- 2
why() { # ZONE: the reason in the log
    case $1 in
    name) echo "its certificate is for another name or address" ;; ca) echo "its certificate does not come from a CA of ca-file" ;; expired) echo "its certificate has expired" ;;
    nocert) echo "the peer refuses our certificate, or wants one|REFUSED|rcode 5" ;; nokey) echo "REFUSED|NOTAUTH|rcode [59]" ;; tls12) echo "the peer does not speak TLS 1\\.3" ;;
    plain) echo "the peer does not speak TLS([^ ]|$)|no TLS handshake in time" ;;      # (a server for DNS over TCP reads the first octets as a length and waits for the rest)
    esac
}
for who in $WHO; do for z in $(n_zones $who); do
    wait_for 30 said "$z.$who" "$(why $z)" && [ -z "$(serial "$z.$who")" ] && pass "$who, $z: no zone, and the log says why" ||
        fail "$who, $z: serial '$(serial "$z.$who")', the log: $(grep -h "$z.$who.test" "$W/logs/xi.log" "$W/s.log" | tail -2)"
done; done
case " $WHO " in *" named "*)
    n=$(grep -cE "(name|ca|expired|nocert|tls12|plain)\.named\.test.*(transfer|XFR)" "$W/named/log")
    [ "$n" = 0 ] && pass "named has seen no request for the zones whose TLS was refused" || fail "named: $(grep -E "(name|ca|expired|nocert|tls12|plain)\.named\.test.*(transfer|XFR)" "$W/named/log" | head -3)" ;;
esac

# ---------------------------------------------------------------- 3
there() { "$DAG" @127.0.0.1 -p "$(port_of $1 plain)" "$2.for-$1.test" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk '$3 ~ /^[0-9]+$/ { print $3 }'; }
there_is() { [ "$(there "$1" "$2")" = "$3" ]; }
n_said() { cat "$W/s.log" "$W/logs/xi.log" | grep "zone '*$1\.test\.*[':]" | grep -qF "$2"; }
for who in $WHO; do for z in $O_ZONES; do wait_for 60 there_is $who $z 1 || fail "$who has not fetched $z.for-$who.test from karidns: serial '$(there $who $z)'"; done; done
out_file 2
ctl reload > "$W/ctl.out" 2>&1 || fail "karictl reload: $(cat "$W/ctl.out")"
for who in $WHO; do
    for z in heard mutual; do
        wait_for 20 n_said $z.for-$who "NOTIFY acknowledged by 127.0.0.1 port $(port_of $who $(o_at $z)) over TLS (tls '$(o_tls $z)', verified: primary.example.test)" && wait_for 30 there_is $who $z 2 &&
            pass "$who, a zone of ours ($z): the NOTIFY over TLS is answered, and the new version is there" || fail "$who, $z: serial '$(there $who $z)' there: $(cat "$W/s.log" "$W/logs/xi.log" | grep "$z.for-$who" | tail -3)"
    done
    n_said deaf.for-$who "gets no NOTIFY: its certificate does not come from a CA of ca-file" && [ "$(there $who deaf)" = 1 ] && pass "$who, a zone of ours whose NOTIFY is refused: it keeps the old version" ||
        fail "$who, deaf: serial '$(there $who deaf)' there: $(cat "$W/s.log" "$W/logs/xi.log" | grep "deaf.for-$who" | tail -2)"
done

# ---------------------------------------------------------------- the end
kill $PID; wait $PID 2>/dev/null
kari_wait_no_proc "$W/karidns-tls" 10 && pass "karidns-tls is gone with the server" || fail "left: $(pgrep -fl "$W/karidns-tls")"
[ "$FAILS" -eq 0 ] && echo "run_xot_in_interop_test: OK" || { echo "run_xot_in_interop_test: $FAILS failed"; exit 1; }

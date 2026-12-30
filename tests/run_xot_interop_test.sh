#!/bin/sh
# run_xot_interop_test.sh - zone transfers over TLS (RFC 9103, 0.8 A3) to the secondaries of others: BIND 9.20 (named) and NSD take zones from karidns, with a TSIG, with a client certificate, with both.
#   1  each zone arrives, record for record; after a change and a NOTIFY the differences come as an IXFR, over TLS as well
#   2  what must not arrive: a zone for clients with a certificate, asked without one, with an expired one and with one of another CA; a zone for a key and a certificate, asked with the certificate only
#   3  karidns has counted them as transfers over TLS, has blamed nobody, and none runs any more
# NAMED and NSD name the programs (default: named and nsd of the PATH or /usr/local/sbin); each one that is not there: SKIP.  SKIP (exit 0, with the reason) without FreeBSD or the openssl command.
# One or two seconds.  Not as root: named and nsd keep the user of the test.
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
if command -v "$NAMED" >/dev/null 2>&1; then WHO="named"; echo "INFO: $("$NAMED" -v 2>&1 | head -1)"; else echo "SKIP: no named: BIND as a secondary is not checked"; fi
if command -v "$NSD" >/dev/null 2>&1; then WHO="$WHO nsd"; echo "INFO: $("$NSD" -v 2>&1 | head -1)"; else echo "SKIP: no nsd: NSD as a secondary is not checked"; fi
[ -n "$WHO" ] || exit 0
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$DAG" ] && [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns karidns-tls karictl dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-xoti.XXXXXX")" || exit 1
chmod 755 "$W"; mkdir "$W/logs" "$W/named" "$W/nsd"
USER_OPT=""
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; chown nobody "$W/logs"; }
P=$(kari_port 1 15941)      # karidns: plain DNS
T=$(kari_port 2 15942)      # ... DNS over TLS
C=$(kari_port 3 15943)      # ... with a ca-file
B=$(kari_port 4 15944)      # named
N=$(kari_port 5 15945)      # nsd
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
    [ "$FAILS" -eq 0 ] || for _l in "$W/s.log" "$W/logs/xo.log" "$W/named/log" "$W/nsd/log"; do echo "--- $_l (tail)"; tail -40 "$_l" 2>/dev/null; done
    rm -rf "${W:?}"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
for p in $P $T $C $B $N; do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done

cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"
self() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -keyout "$W/$1.key" -out "$W/$1.crt" >/dev/null 2>&1; }
self a primary.example.test && self ca1 ca1.example.test && self ca2 ca2.example.test || { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\nserial = %s\nnew_certs_dir = %s\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n[cl]\nextendedKeyUsage = clientAuth\n' \
    "$W/ca.db" "$W/ca.sn" "$W" > "$W/ca.cnf"
: > "$W/ca.db"; echo 1000 > "$W/ca.sn"
cert() { # NAME CA UNTIL
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1.example.test" -keyout "$W/$1.key" -out "$W/$1.csr" >/dev/null 2>&1 &&
        openssl ca -batch -config "$W/ca.cnf" -extensions cl -cert "$W/ca$2.crt" -keyfile "$W/ca$2.key" -startdate 20200101000000Z -enddate "$3" -notext -in "$W/$1.csr" -out "$W/$1.crt" >/dev/null 2>&1
}
cert good 1 20491231235959Z && cert old 1 20210101000000Z && cert other 2 20491231235959Z || { fail "openssl ca cannot make the certificates of the secondaries"; exit 1; }

# The zones: the listener, and what the secondary shows: "key" or "-", and its certificate or "-".  G_: it arrives; N_: it does not
G_ZONES="tsig cert both"
N_ZONES="none old other nokey"
port_of() { case $1 in tsig) echo "$T" ;; *) echo "$C" ;; esac; }
key_of() { case $1 in tsig|both) echo key ;; *) echo - ;; esac; }
cert_of() { case $1 in tsig|none) echo - ;; old|other) echo "$1" ;; *) echo good ;; esac; }
# (NSD 4.15 shows the certificate of another tls-auth for a zone whose tls-auth has none, so it has no zone without a certificate here)
n_zones() { [ "$1" = nsd ] && echo "${N_ZONES#none }" || echo "$N_ZONES"; }
acl_of() { case $1 in tsig|both|nokey) echo 'key "k1";' ;; *) echo 'any;' ;; esac; }
zone_files() { # SERIAL [MORE]
    for _z in $G_ZONES $N_ZONES; do
        {
            printf '$TTL 300\n$ORIGIN %s.test.\n@ IN SOA ns1 hostmaster %s 2 2 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' "$_z" "$1"
            awk 'BEGIN { for (i = 0; i < 2000; i++) printf "t%d IN TXT \"%0200d\"\n", i, i }'
            [ -z "${2:-}" ] || printf '%s\n' "$2"
        } > "$W/$_z.new" && mv "$W/$_z.new" "$W/$_z.zone"
    done
}
zone_files 1
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
{
    cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$W/a.crt"; key-file "$W/a.key"; };
tls mutual { cert-file "$W/a.crt"; key-file "$W/a.key"; ca-file "$W/ca1.crt"; };
options { directory "$W/logs"; pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };
  listen-on port $T tls main { 127.0.0.1; }; listen-on port $C tls mutual { 127.0.0.1; }; };
logging { channel xo { file "$W/logs/xo.log"; severity info; }; category xfer-out { xo; }; category security { xo; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
EOF2
    for z in $G_ZONES $N_ZONES; do
        echo "zone \"$z.test\" { type master; file \"$W/$z.zone\"; also-notify { 127.0.0.1 port $B; 127.0.0.1 port $N; }; allow-transfer port $(port_of $z) transport tls { $(acl_of $z) }; };"
    done
} > "$W/s.conf"
{
    cat <<EOF2
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
options { directory "$W/named"; pid-file "$W/named/pid"; session-keyfile "$W/named/session.key"; listen-on port $B { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; notify no; allow-transfer { 127.0.0.1; };
  allow-notify { 127.0.0.1; }; };
controls { };
EOF2
    for z in $G_ZONES $N_ZONES; do
        c=$(cert_of $z); k=""; [ "$(key_of $z)" = - ] || k="key k1"
        echo "tls t$z { ca-file \"$W/a.crt\"; remote-hostname \"primary.example.test\"; $( [ "$c" = - ] || echo "cert-file \"$W/$c.crt\"; key-file \"$W/$c.key\";" ) };"
        echo "zone \"$z.test\" { type secondary; primaries { 127.0.0.1 port $(port_of $z) $k tls t$z; }; file \"$z.db\"; };"
    done
} > "$W/named/named.conf"
{
    cat <<EOF2
server:
  ip-address: 127.0.0.1@$N
  username: ""
  zonesdir: "$W/nsd"
  pidfile: "$W/nsd/pid"
  zonelistfile: "$W/nsd/zone.list"
  xfrdfile: "$W/nsd/xfrd.state"
  xfrdir: "$W/nsd"
  xfrd-reload-timeout: 0
  server-count: 1
  verbosity: 3
  tls-cert-bundle: "$W/a.crt"
remote-control:
  control-enable: no
key:
  name: "k1"
  algorithm: hmac-sha256
  secret: "$TSECRET"
EOF2
    for z in $G_ZONES $(n_zones nsd); do
        c=$(cert_of $z); k=NOKEY; [ "$(key_of $z)" = - ] || k=k1
        printf 'tls-auth:\n  name: "t%s"\n  auth-domain-name: "primary.example.test"\n' "$z"
        [ "$c" = - ] || printf '  client-cert: "%s"\n  client-key: "%s"\n' "$W/$c.crt" "$W/$c.key"
        printf 'zone:\n  name: "%s.test"\n  zonefile: "%s.db"\n  allow-notify: 127.0.0.1 NOKEY\n  request-xfr: 127.0.0.1@%s %s t%s\n  provide-xfr: 127.0.0.1 NOKEY\n' "$z" "$z" "$(port_of $z)" "$k" "$z"
    done
} > "$W/nsd/nsd.conf"

ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/ctl.sock" "$@"; }
stat_of() { ctl tlsstats 2>/dev/null | sed -n "s/^tls\.$1=//p"; }
total() { ctl stats 2>/dev/null | sed -n "s/^karidns_transfers_out_total{proto=\"tls\",result=\"$1\"} //p"; }
wait_for() { # SECONDS COMMAND...: until it succeeds
    _end=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_end" ] || return 1; sleep 0.1; done
}
serial_at() { "$DAG" @127.0.0.1 -p "$1" "$2.test" SOA +short +nohexdump +time=2 +tries=1 2>/dev/null | awk '{ print $3 }'; }
has() { [ "$(serial_at "$1" "$2")" = "$3" ]; }
# a NOTIFY again every 10 s: named gives a transfer up when connect() says "address in use" for the port it was given, and asks again only at the RETRY of the SOA
arrives() { for _t in 1 2 3 4 5 6; do wait_for 10 has "$1" "$2" "$3" && return 0; ctl notify "$2.test" >/dev/null 2>&1; done; return 1; }
records() { sed -E 's/[[:space:]]+/ /g; s/(tsig|cert|both)\.test\./Z./g' | grep -E ' IN ' | grep -v '^;' | sort; }
of_primary() { # ZONE: the records that karidns gives over TLS
    _o=""; [ "$(key_of $1)" = - ] || _o="-y hmac-sha256:k1:$TSECRET"
    [ "$(cert_of $1)" = - ] || _o="$_o +tls-ca=$W/a.crt +tls-hostname=primary.example.test +tls-certfile=$W/$(cert_of $1).crt +tls-keyfile=$W/$(cert_of $1).key"
    "$DAG" @127.0.0.1 -p "$(port_of $1)" "$1.test" AXFR +tls $_o +nohexdump +noall +answer +time=10 +tries=1 2>/dev/null | records
}
of_secondary() { "$DAG" @127.0.0.1 -p "$1" "$2.test" AXFR +nohexdump +noall +answer +time=10 +tries=1 2>/dev/null | records; }
said() { grep -q "$1" "$W/logs/xo.log"; }

"$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 &
PID=$!
up() { has "$P" tsig 1 && [ "$(of_primary cert | wc -l)" -gt 2000 ]; }
wait_for 20 up || { fail "karidns did not start"; exit 1; }
for who in $WHO; do
    case $who in
    named) "$NAMED" -f -c "$W/named/named.conf" -L "$W/named/log" -n 2 > "$W/named/out" 2>&1 & ;;
    nsd) "$NSD" -d -c "$W/nsd/nsd.conf" > "$W/nsd/log" 2>&1 & ;;
    esac
    PIDS="$PIDS $!"
done

# ---------------------------------------------------------------- 1
what() { case $1 in tsig) echo "with a TSIG" ;; cert) echo "with a client certificate" ;; both) echo "with both" ;; esac; }
for serial in 1 2; do
    if [ $serial = 2 ]; then
        zone_files 2 "new IN A 192.0.2.9"; ctl reload >/dev/null 2>&1
        wait_for 10 has "$P" both 2 || fail "karidns did not take the change"
    fi
    for who in $WHO; do
        case $who in named) q=$B ;; nsd) q=$N ;; esac
        for z in $G_ZONES; do
            arrives "$q" $z $serial || { fail "$who, $z.test: serial '$(serial_at "$q" $z)', not $serial"; continue; }
            of_primary $z > "$W/p.out"; of_secondary "$q" $z > "$W/q.out"
            [ "$(wc -l < "$W/p.out")" -gt 2000 ] && cmp -s "$W/p.out" "$W/q.out" && pass "$who, a zone $(what $z): version $serial, all $(wc -l < "$W/q.out" | tr -d ' ') records" \
                || fail "$who, $z.test, version $serial: $(wc -l < "$W/p.out") records here, $(wc -l < "$W/q.out") there: $(diff "$W/p.out" "$W/q.out" | head -3)"
        done
    done
done
for z in $G_ZONES; do
    n=$(grep -c "transfer of '$z.test/IN'.*IXFR ended" "$W/logs/xo.log")
    [ "$n" -ge "$(echo $WHO | wc -w)" ] && pass "$z.test: the change went out as an IXFR ($n)" || fail "$z.test: $n IXFR for $WHO: $(grep "$z.test" "$W/logs/xo.log" | tail -3)"
done

# ---------------------------------------------------------------- 2  (asked for since the start, and again and again)
nothing() { [ -z "$(serial_at "$1" "$2")" ]; }
tried() { # it has asked, and has heard why it gets nothing (NSD says it for a REFUSED only)
    case $1/$2 in
    named/nokey) grep -q 'nokey.test/IN.*Transfer status: REFUSED' "$W/named/log" ;;
    named/*) grep -q "$2.test/IN.*Transfer status: TLS error" "$W/named/log" ;;
    nsd/nokey) grep -q 'nokey.test received error code REFUSED' "$W/nsd/log" ;;
    *) grep -q "request full zone transfer (AXFR) for $2.test" "$W/nsd/log" ;;
    esac
}
for who in $WHO; do
    case $who in named) q=$B ;; nsd) q=$N ;; esac
    for z in $(n_zones $who); do
        case $z in none) w="without a certificate" ;; old) w="with one that has expired" ;; other) w="with one of another CA" ;; nokey) w="with a certificate and without the key" ;; esac
        wait_for 20 tried $who $z && nothing "$q" $z && pass "$who, $w: no zone" || fail "$who, $w: serial '$(serial_at "$q" $z)'; $(grep "$z.test" "$W/$who/log" | tail -2)"
    done
done
wait_for 10 said "zone transfer 'nokey.test/[AI]XFR/IN' denied" && pass "... the one without the key was refused" || fail "no refusal of nokey.test in the log"
# (counted and not looked for in the log, which takes five lines a second about failed handshakes)
bad=$(for who in $WHO; do n_zones $who; done | tr ' ' '\n' | grep -vc nokey)
turned_away() { [ "$(stat_of handshake_errors)" -ge "$bad" ]; }
wait_for 10 turned_away && pass "... the others did not get through the handshake ($(stat_of handshake_errors) times)" || fail "handshakes that failed: $(stat_of handshake_errors); $(grep 'handshake with' "$W/s.log" | sort | uniq -c | head -5)"
for z in none old other; do said "transfer of '$z.test" && fail "a transfer of $z.test began: $(grep "$z.test" "$W/logs/xo.log" | head -2)"; done

# ---------------------------------------------------------------- 3
none_run() { [ "$(stat_of transfers)" = 0 ]; }
wait_for 10 none_run && [ "$(stat_of link_broken)" = 0 ] && [ "$(stat_of starts)" = 1 ] && [ "$(total done)" -gt 0 ] && pass "karictl: $(total done) transfers over TLS, none runs any more, karidns-tls was started once" \
    || fail "running $(stat_of transfers), broken $(stat_of link_broken), starts $(stat_of starts), done $(total done)"
! said 'aborted' && pass "no transfer was cut" || fail "cut: $(grep aborted "$W/logs/xo.log" | head -3)"
grep -q 'Capsicum\|SIGTRAP\|signal 6\|AddressSanitizer\|runtime error' "$W/s.log" && fail "$(grep 'Capsicum\|SIGTRAP\|signal 6\|AddressSanitizer\|runtime error' "$W/s.log" | head -2)"
echo ""
[ "$FAILS" -eq 0 ] && echo "run_xot_interop_test: all checks passed" || { echo "run_xot_interop_test: $FAILS check(s) FAILED"; exit 1; }

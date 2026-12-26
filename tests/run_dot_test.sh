#!/bin/sh
# run_dot_test.sh - DNS over TLS (0.8 A3): karidns with `listen-on ... tls` and the real karidns-tls, asked with dag +tls and openssl s_client.
#   A  karicheck conf and the start refuse: port 53 with tls (RFC 7858 3.1), tls ephemeral, an undefined name, a missing certificate or key, a key of another
#      certificate, an encrypted key, damaged certificates, ciphers that OpenSSL does not know; a configuration without a TLS listener starts no karidns-tls
#   B  queries over TLS 1.3 and TLS 1.2, IPv4 and IPv6; `protocols` is obeyed; ALPN: "dot" is taken, none is served, another one is refused (RFC 7301 3.2);
#      several queries on one connection, pipelined, and a client that closes its sending side at once; an answer of about 60 KB; an AXFR
#   C  RFC 8467 4.1: an answer to a query with the Padding option has a multiple of 468 octets, signed with TSIG too; without the option, and over UDP / TCP, none
#   D  karidns-tls is in capability mode with PROC_TRAPCAP, runs as options { user }, and its memory holds no TSIG secret (as root: a memory image)
#   E  certificates: a reload (karictl reload, SIGHUP) serves the new one at once and leaves open connections alone; a damaged, foreign, encrypted or missing one is
#      refused with a line in the log and in the answer of karictl reload, and the old one stays
#   F  kill -9 karidns-tls: UDP and TCP never miss an answer, it is started again (the wait doubles), DNS over TLS works again; with files that are no good then, a CRIT line
#      says that the listener is down, and it comes back; SIGTERM leaves no process
#   G  karictl status (why karidns-tls ended last), stats (queries over TLS beside those over TCP) and tlsstats show it; tls-clients is the limit, and the log says so once; a reload that adds or
#      removes a listener says that it needs a restart, as for plain ones; tcp-initial-timeout and tcp-idle-timeout hold over TLS; a server that restart-on-crash starts again comes up with a
#      certificate that is no good
#   H  ca-file on a listener: only a client with a certificate of that CA is served
#   I  dynamic updates: 21 of them over TLS and over TCP, to two zones that begin alike: the same answers and the same zone at the end (allow-update, update-policy, prerequisites, a key that is wrong or
#      missing, names outside the zone); each is logged once; several on one connection are done in their order
#   J  TLS listeners only: no plain DNS at all, as in BIND; NOTIFY still leaves, and no socket it leaves from answers a query, a notify-source neither, next to a plain listener
#      neither (udp-receive backend and frontend)
#   K  views, allow-query and allow-query-on, a forward zone that answers, a program zone, over TLS
# SKIP (exit 0, with the reason) without FreeBSD or the openssl command; a part that cannot run here says SKIP too.  About 80 s.  As root the server runs as nobody.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"
KARICTL="${KARICTL:-$ROOT/karictl}"
KARICHECK="${KARICHECK:-$ROOT/karicheck}"
DAG="${DAG:-$ROOT/dag}"
TLSBIN="${TLSBIN:-$ROOT/karidns-tls}"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-tls is for FreeBSD"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: no openssl command"; exit 0; }
[ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$KARICHECK" ] && [ -x "$DAG" ] && [ -x "$TLSBIN" ] || kari_make -C "$ROOT" karidns karidns-tls karictl karicheck dag >/dev/null || exit 1

W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-dot.XXXXXX")"
chmod 755 "$W"; mkdir "$W/logs"
USER_OPT=""
RUNAS=$(id -un)
[ "$(id -u)" -eq 0 ] && { USER_OPT='user "nobody"; group "nobody";'; RUNAS=nobody; }
P=$(kari_port 1 15911)     # plain DNS
T=$(kari_port 2 15912)     # DNS over TLS
T2=$(kari_port 3 15913)    # ... another listener: TLS 1.3 only, a certificate of its own
T3=$(kari_port 4 15914)    # ... with ca-file
SECRET="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
TSECRET="ZG90LXRlc3QtdHNpZy1zZWNyZXQtMzItb2N0ZXRzISE="
U=$(kari_port 6 15916)     # a server of its own: the forwarder of fwd.test
N=$(kari_port 7 15917)     # where NOTIFYs are caught
PID=""; UPID=""
FAILS=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
skip() { echo "SKIP: $*"; }      # (a line that tests/ci_skip_allow.txt does not name fails the test in CI: the coverage job runs every part)
cleanup() {
    set +e
    kari_kill_tree $PID $UPID
    kari_kill_conf "$W/s.conf" "$W/u.conf"
    [ "$FAILS" -eq 0 ] || { echo "--- s.log (tail)"; tail -60 "$W/s.log" 2>/dev/null; }
    rm -rf "$W"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

for p in $P $T $T2 $T3 $U; do
    if sockstat -46 -l -p "$p" 2>/dev/null | grep -q ":$p "; then echo "SKIP: port $p is in use"; exit 0; fi
done
HAVE_V6=0
ifconfig lo0 2>/dev/null | grep -q "inet6 ::1 " && HAVE_V6=1

# the program is checked before it runs (owner, mode): a copy that the user of this test owns
cp "$TLSBIN" "$W/karidns-tls" && chmod 755 "$W/karidns-tls"

# cert NAME CN: a self-signed EC certificate; its files are readable for this user only
cert() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -keyout "$W/$1.key" -out "$W/$1.crt" >/dev/null 2>&1
    chmod 600 "$W/$1.key"
}
cert one one.example.test && cert two two.example.test && cert three three.example.test && cert ca ca.example.test || { echo "SKIP: openssl req cannot make an EC certificate"; exit 0; }
openssl ec -in "$W/one.key" -aes256 -passout pass:x -out "$W/enc.key" >/dev/null 2>&1
echo "this is no PEM file" > "$W/junk.pem"
cp "$W/one.crt" "$W/a.crt"; cp "$W/one.key" "$W/a.key"

{
    printf '$TTL 300\n$ORIGIN ex.test.\n@ IN SOA ns1 hostmaster 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n'
    i=0
    while [ $i -lt 240 ]; do printf 'big IN TXT "%04d%0236d"\n' $i 0; i=$((i + 1)); done
} > "$W/ex.test.zone"
echo "key \"karictl\" { algorithm hmac-sha256; secret \"$SECRET\"; };" > "$W/ctl.conf"
chmod 600 "$W/ctl.conf"

# conf CERT KEY [more options]: $W/s.conf; LISTEN / STATEMENTS may be set by the caller
conf() {
    cat > "$W/s.conf" <<EOF
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$1"; key-file "$2"; };
tls only13 { cert-file "$W/three.crt"; key-file "$W/three.key"; protocols { TLSv1.3; }; session-tickets no; };
tls mutual { cert-file "$W/three.crt"; key-file "$W/three.key"; ca-file "$W/ca.crt"; };
options { pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; allow-transfer { any; };
  listen-on { 127.0.0.1; }; listen-on-v6 { $( [ $HAVE_V6 = 1 ] && echo ::1 || echo none); };
  listen-on port $T tls main { 127.0.0.1; };
  $( [ $HAVE_V6 = 1 ] && echo "listen-on-v6 port $T tls main { ::1; };")
  listen-on port $T2 tls only13 { 127.0.0.1; };
  listen-on port $T3 tls mutual { 127.0.0.1; };
  ${3:-}
};
logging { channel xo { file "$W/logs/xo.log"; severity info; }; category xfer-out { xo; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.test.zone"; };
zone "fwd.test" { type forward; forward only; forwarders { 127.0.0.1 port $U; }; forward-timeout 500; };
EOF
}
ctl() { "$KARICTL" -f "$W/ctl.conf" -s "$W/ctl.sock" "$@"; }
tls_pid() { pgrep -P "$PID" karidns-tls 2>/dev/null | head -1; }
# the Backend: the child with the thread kd-tls.  Not "a child named karidns in capability mode": karidns-tls is one too, and pgrep lists the processes by the PID hash, not by age
backend_pid() { for _p in $(pgrep -P "$PID" karidns); do procstat -t "$_p" 2>/dev/null | grep -q kd-tls && { echo "$_p"; return; }; done; }
stat_of() { ctl tlsstats 2>/dev/null | sed -n "s/^tls\.$1=//p"; }
# wait_for SECONDS COMMAND...: until it succeeds
wait_for() {
    _n=$(($(date +%s) + $1)); shift
    while :; do "$@" >/dev/null 2>&1 && return 0; [ "$(date +%s)" -le "$_n" ] || return 1; sleep 0.1; done
}
ask() { _s=$1; _p=$2; shift 2; "$DAG" "@$_s" -p "$_p" www.ex.test A +short +nohexdump +time=3 +tries=1 "$@" 2>/dev/null; }
dot_ok() { [ "$(ask 127.0.0.1 "$T" +tls)" = 192.0.2.80 ]; }
udp_ok() { [ "$(ask 127.0.0.1 "$P")" = 192.0.2.80 ]; }
status_at() { "$DAG" @127.0.0.1 -p "$P" "$1" A +nohexdump +time=3 +tries=1 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
# served PORT: the CN of the certificate a client gets
served() { openssl s_client -connect "127.0.0.1:$1" </dev/null 2>/dev/null | sed -n 's/^subject=.*CN *= *//p' | head -1; }
serves() { [ "$(served "$1")" = "$2" ]; }
logged() { grep -q "$1" "$W/s.log"; }

# ---------------------------------------------------------------- A
bad_conf() { # LABEL TEXT WHO(both|check) TLS-STATEMENT LISTEN
    printf '%s\noptions { pid-file "none"; %s port %s; tls-proxy-path "%s"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };\n%s\n};\n' "$4" "$USER_OPT" "$P" "$W/karidns-tls" "$5" > "$W/bad.conf"
    _o=$("$KARICHECK" conf "$W/bad.conf" 2>&1); _rc=$?
    if [ $_rc -ne 0 ] && echo "$_o" | grep -q "$2"; then pass "karicheck conf: $1"; else fail "karicheck conf: $1 (rc=$_rc): $_o"; fi
    [ "$3" = both ] || return 0
    _o=$(timeout 10 "$KARIDNS" -f -c "$W/bad.conf" 2>&1); _rc=$?
    if [ $_rc -ne 0 ] && [ $_rc -ne 124 ] && echo "$_o" | grep -q "$2"; then pass "karidns refuses to start: $1"; else fail "karidns: $1 (rc=$_rc): $_o"; fi
}
GOOD="tls t { cert-file \"$W/one.crt\"; key-file \"$W/one.key\"; };"
bad_conf "port 53 with tls" "port 53 cannot be used with tls" both "$GOOD" " listen-on port 53 tls t { 127.0.0.1; };"
bad_conf "tls ephemeral" "'tls ephemeral' is not supported" both "$GOOD" " listen-on port $T tls ephemeral { 127.0.0.1; };"
bad_conf "an undefined tls name" "tls 'nosuch' is not defined" both "$GOOD" " listen-on port $T tls nosuch { 127.0.0.1; };"
bad_conf "a tls statement without a certificate" "has no cert-file" both "tls t { protocols { TLSv1.3; }; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "one port for plain DNS and tls" "is used for plain DNS" both "$GOOD" " listen-on port $P tls t { 127.0.0.1; };"
bad_conf "a missing certificate" "cert-file '$W/none.crt': No such file" both "tls t { cert-file \"$W/none.crt\"; key-file \"$W/one.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "a missing key" "key-file '$W/none.key': No such file" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/none.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "a key of another certificate" "does not belong to the certificate" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/two.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "an encrypted key" "is encrypted" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/enc.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"
cat "$W/one.crt" > "$W/chain.pem"; printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' >> "$W/chain.pem"
bad_conf "a damaged certificate behind the first" "cert-file.*damaged certificate behind the first" both "tls t { cert-file \"$W/chain.pem\"; key-file \"$W/one.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "a damaged certificate in ca-file" "ca-file" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/one.key\"; ca-file \"$W/chain.pem\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "ciphers that OpenSSL does not know" "'ciphers' is not a valid cipher list string" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/one.key\"; ciphers \"NOSUCH\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "cipher-suites that OpenSSL does not know" "'cipher-suites' is not a valid cipher suites string" both "tls t { cert-file \"$W/one.crt\"; key-file \"$W/one.key\"; cipher-suites \"NOSUCH\"; };" " listen-on port $T tls t { 127.0.0.1; };"
bad_conf "ciphers of a tls statement that no listener uses" "'ciphers' is not a valid cipher list string" both "tls t { ciphers \"NOSUCH\"; };" ""
bad_conf "a protocol twice" "is specified more than once" both "tls t { protocols { TLSv1.3; TLSv1.3; }; };" ""
bad_conf "a certificate that is no PEM" "no usable certificate" both "tls t { cert-file \"$W/junk.pem\"; key-file \"$W/one.key\"; };" " listen-on port $T tls t { 127.0.0.1; };"

PRE=""                      # a library for the server only
start() {
    ${PRE:+env LD_PRELOAD="$PRE" KARI_NO_SHM="$W/noshm"} "$KARIDNS" -f -c "$W/s.conf" >> "$W/s.log" 2>&1 &
    PID=$!
    wait_for 15 udp_ok || { fail "the server did not start"; exit 1; }
}
stop() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }

conf "$W/a.crt" "$W/a.key"
sed '/ tls main {/d; / tls only13 {/d; / tls mutual {/d' "$W/s.conf" > "$W/n.conf"
grep -q '^tls main' "$W/n.conf" || sed -n '/^tls /p' "$W/s.conf" >> "$W/n.conf"
mv "$W/s.conf" "$W/full.conf"; mv "$W/n.conf" "$W/s.conf"
start
[ -z "$(tls_pid)" ] && pass "without a TLS listener no karidns-tls is started" || fail "karidns-tls runs without a TLS listener"
[ "$(ctl tlsstats 2>/dev/null)" = "tls.enabled=0" ] && pass "karictl tlsstats without a TLS listener" || fail "karictl tlsstats: $(ctl tlsstats 2>&1)"
stop
mv "$W/full.conf" "$W/s.conf"
if "$KARICHECK" conf "$W/s.conf" > "$W/kc.out" 2>&1 && grep -q "Listening (DNS over TLS) on: .*127.0.0.1:$T (tls 'main')" "$W/kc.out"; then pass "karicheck conf takes the configuration of this test"; else fail "karicheck conf: $(cat "$W/kc.out")"; fi
# karidns-tls started by hand, by a server with another layout, and with the right arguments but without the descriptors of a manager
o=$("$W/karidns-tls" 2>&1 </dev/null); [ $? = 2 ] && echo "$o" | grep -q 'not by hand' && pass "karidns-tls by hand: says who starts it" || fail "karidns-tls by hand: $o"
"$W/karidns-tls" --link 4000000 --role server >/dev/null 2>&1 </dev/null; [ $? = 3 ] && pass "karidns-tls for a server of another version ends at once (exit status 3)" || fail "karidns-tls with another layout"
L=$(sed -n 's/^#define TLS_LAYOUT \([0-9]*\)u.*/\1/p' "$ROOT/src/tls/tls_msg.h")
o=$("$W/karidns-tls" --link "$L" --role server --listeners 1 --max-clients 1 --channels 1 --manager-pid $$ 2>&1 </dev/null 3>&- 4>&- 5>&-); [ $? = 1 ] && echo "$o" | grep -q '^<3>\[TLS\] cannot map the memory' && pass "karidns-tls without its descriptors ends with a line for the log" || fail "karidns-tls without descriptors: $o"
start
wait_for 10 dot_ok || { fail "no answer over TLS"; exit 1; }

# ---------------------------------------------------------------- B
s_client() { _p=$1; shift; openssl s_client -connect "127.0.0.1:$_p" "$@" </dev/null 2>&1; }
pass "dag +tls gets the answer"
if [ $HAVE_V6 = 1 ]; then [ "$(ask ::1 "$T" +tls)" = 192.0.2.80 ] && pass "over IPv6" || fail "no answer over TLS on ::1"; else skip "no ::1: IPv6 is not checked"; fi
s_client "$T" -tls1_3 | grep -q 'TLSv1.3' && pass "TLS 1.3" || fail "no TLS 1.3 handshake"
s_client "$T" -tls1_2 | grep -q 'Protocol *: TLSv1.2\|New, TLSv1.2' && pass "TLS 1.2" || fail "no TLS 1.2 handshake: $(s_client "$T" -tls1_2 | tail -5)"
s_client "$T2" -tls1_3 | grep -q 'TLSv1.3' && pass "protocols { TLSv1.3; }: TLS 1.3 is taken" || fail "TLS 1.3 on the TLS 1.3 listener"
s_client "$T2" -tls1_2 | grep -qi 'alert protocol version' && pass "protocols { TLSv1.3; }: TLS 1.2 is refused" || fail "TLS 1.2 on the TLS 1.3 listener: $(s_client "$T2" -tls1_2 | tail -5)"
serves "$T2" three.example.test && serves "$T" one.example.test && pass "each listener has the certificate of its tls statement" || fail "certificates: $(served "$T") $(served "$T2")"
s_client "$T" -alpn dot | grep -q 'ALPN protocol: dot' && pass "ALPN dot is selected" || fail "ALPN dot: $(s_client "$T" -alpn dot | grep -i alpn)"
s_client "$T" -alpn h2,dot | grep -q 'ALPN protocol: dot' && pass "ALPN dot is selected from a list" || fail "ALPN h2,dot"
s_client "$T" | grep -q 'No ALPN negotiated' && pass "a client without ALPN is served" || fail "no ALPN"
s_client "$T" -alpn h2 | grep -qi 'no application protocol' && pass "ALPN h2 is refused with no_application_protocol" || fail "ALPN h2: $(s_client "$T" -alpn h2 | tail -5)"
if s_client "$T" -tls1_3 -groups X25519MLKEM768 > "$W/pq.out" && grep -q 'X25519MLKEM768' "$W/pq.out"; then pass "the hybrid group X25519MLKEM768 is taken"
else skip "X25519MLKEM768 is not checked (this OpenSSL has no such group, or does not name it)"; fi

# two queries (www.ex.test A, ids 1 and 2) in one write, then the end of the client's sending side: both are answered (RFC 7766 6.2.1.1)
q() { printf "\\000\\035\\000\\00$1\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000\\003www\\002ex\\004test\\000\\000\\001\\000\\001"; }
n=$({ q 1; q 2; sleep 1; } | openssl s_client -connect "127.0.0.1:$T" -quiet -no_ign_eof 2>/dev/null | od -An -tx1 -v | tr -d ' \n' | grep -o 'c0000250' | wc -l | tr -d ' ')
[ "$n" = 2 ] && pass "two pipelined queries on one connection get two answers" || fail "pipelined queries: $n answer(s)"
n=$("$DAG" @127.0.0.1 -p "$T" big.ex.test TXT +tls +short +nohexdump +time=5 +tries=1 2>/dev/null | wc -l | tr -d ' ')
[ "$n" = 240 ] && pass "an answer of about 60 KB arrives whole" || fail "the large answer has $n of 240 records"
i=0; rm -f "$W"/par.*
while [ $i -lt 40 ]; do ask 127.0.0.1 "$T" +tls > "$W/par.$i" & eval "J$i=\$!"; i=$((i + 1)); done
i=0; while [ $i -lt 40 ]; do eval "wait \$J$i"; i=$((i + 1)); done
n=$(cat "$W"/par.* | grep -c '^192.0.2.80$')
[ "$n" = 40 ] && pass "40 clients at once" || fail "40 clients at once: $n answers"
o=$("$DAG" @127.0.0.1 -p "$T" ex.test AXFR +tls +nohexdump +noall +answer +time=3 +tries=1 2>&1 | grep -c '[[:space:]]IN[[:space:]]')
[ "$o" = 245 ] && wait_for 5 grep -q "transfer of 'ex.test/IN'.*AXFR ended" "$W/logs/xo.log" && pass "AXFR over TLS (the rest is in run_xot_test.sh)" || fail "AXFR over TLS: $o of 245 records"

# ---------------------------------------------------------------- C
size() { "$DAG" "@127.0.0.1" -p "$1" "$2" "$3" +nohexdump +time=3 +tries=1 +edns=0 $4 2>/dev/null | sed -n 's/^;; MSG SIZE  *rcvd: *\([0-9]*\).*/\1/p' | head -1; }
padded() { # LABEL SIZE
    if [ -n "$2" ] && [ "$2" -gt 0 ] && [ $(($2 % 468)) -eq 0 ]; then pass "$1: $2 octets, a multiple of 468"; else fail "$1: '$2' octets, not a multiple of 468"; fi
}
padded "padded answer" "$(size "$T" www.ex.test A '+tls +padding=128')"
padded "padded NXDOMAIN" "$(size "$T" no.ex.test A '+tls +padding=128')"
padded "padded REFUSED" "$(size "$T" www.other.test A '+tls +padding=128')"
padded "padded answer of about 60 KB" "$(size "$T" big.ex.test TXT '+tls +padding=128')"
padded "padded and signed with TSIG" "$(size "$T" www.ex.test A "+tls +padding=128 -y hmac-sha256:k1:$TSECRET")"
# a forward zone (nobody answers there: SERVFAIL) is answered by a thread of the asynchronous pool, not by the worker
padded "padded SERVFAIL of a forward zone" "$(size "$T" www.fwd.test A '+tls +padding=128')"
idle() { [ "$(stat_of active)" = 0 ]; }
wait_for 10 idle && pass "every connection has ended" || fail "$(stat_of active) connection(s) are still open"
"$DAG" @127.0.0.1 -p "$T" www.ex.test A +tls +padding=128 -y "hmac-sha256:k1:$TSECRET" +nohexdump +time=3 +tries=1 > "$W/ts.out" 2>&1
grep -qi 'could not be validated\|verif.*fail\|TSIG error' "$W/ts.out" && fail "the TSIG of a padded answer: $(grep -i tsig "$W/ts.out")" || { grep -q '192.0.2.80' "$W/ts.out" && pass "the TSIG of a padded answer verifies"; }
s=$(size "$T" www.ex.test A '+tls'); [ -n "$s" ] && [ "$s" -lt 468 ] && pass "a query without the option gets no padding ($s octets)" || fail "without the option: '$s' octets"
s=$(size "$P" www.ex.test A '+padding=128'); [ -n "$s" ] && [ "$s" -lt 468 ] && pass "no padding over UDP ($s octets)" || fail "over UDP: '$s' octets"
s=$(size "$P" www.ex.test A '+tcp +padding=128'); [ -n "$s" ] && [ "$s" -lt 468 ] && pass "no padding over plain TCP ($s octets)" || fail "over TCP: '$s' octets"

# ---------------------------------------------------------------- D
TP=$(tls_pid)
[ "$(ps -o user= -p "$TP" | tr -d ' ')" = "$RUNAS" ] && pass "karidns-tls runs as $RUNAS" || fail "karidns-tls runs as $(ps -o user= -p "$TP")"
[ "$(ps -o nice= -p "$TP" | tr -d ' ')" -ge 10 ] && pass "... and runs with nice 10 or more (nice $(ps -o nice= -p "$TP" | tr -d ' '))" || fail "nice: $(ps -o nice= -p "$TP")"
# The secrets of the configuration, as text and decoded, in a memory image of the process.  The Backend's image must show them: a search that finds nothing anywhere proves nothing
holds() { # CORE: how many of the four are in it
    _h=0
    for _s in "$TSECRET" "$SECRET" "$(printf %s "$TSECRET" | openssl base64 -d -A)" "$(printf %s "$SECRET" | openssl base64 -d -A)"; do grep -aqF -- "$_s" "$1" && _h=$((_h + 1)); done
    echo $_h
}
if [ "$(id -u)" -eq 0 ] && command -v gcore >/dev/null 2>&1; then
    BE=$(backend_pid)
    if gcore -c "$W/tls.core" "$TP" >/dev/null 2>&1 && [ -s "$W/tls.core" ] && gcore -c "$W/be.core" "${BE:-$PID}" >/dev/null 2>&1 && [ -s "$W/be.core" ]; then
        grep -aq 'BEGIN\|karidns-dot' "$W/tls.core" && [ "$(holds "$W/be.core")" -ge 2 ] && [ "$(holds "$W/tls.core")" = 0 ] && pass "no TSIG secret in the memory of karidns-tls (the Backend's has $(holds "$W/be.core") of 4)" \
            || fail "TSIG secrets: $(holds "$W/tls.core") of 4 in the memory of karidns-tls, $(holds "$W/be.core") in the Backend's (PID and name: $(ps -o pid=,comm= -p "$TP,${BE:-$PID}" | tr '\n' ';') karidns-tls $TP, Backend ${BE:-not found})"
    else
        skip "gcore gives no memory image here: the TSIG secrets are not looked for"
    fi
    rm -f "$W/tls.core" "$W/be.core"
else
    skip "not root, or no gcore: the memory of karidns-tls (it cannot be traced) is not searched for TSIG secrets"
fi
case "$TLSBIN" in
*-asan | *-tsan) skip "a sanitizer build has no sandbox: not checked" ;;
*)
    if procstat -s "$TP" 2>/dev/null | awk -v p="$TP" '$1 == p && $10 ~ /C/ { ok = 1 } END { exit !ok }'; then pass "karidns-tls is in capability mode"; else fail "karidns-tls is not in capability mode: $(procstat -s "$TP" 2>&1)"; fi
    if command -v proccontrol >/dev/null 2>&1; then
        o=$(proccontrol -m trapcap -q -p "$TP" 2>&1)
        case "$o" in *enabled*) pass "PROC_TRAPCAP is on: every violation would have ended the process" ;; *) fail "PROC_TRAPCAP: $o" ;; esac
    fi ;;
esac

# ---------------------------------------------------------------- E
new_cert() { cp "$W/$1" "$W/a.crt.new" && cp "$W/$2" "$W/a.key.new" && mv "$W/a.crt.new" "$W/a.crt" && mv "$W/a.key.new" "$W/a.key"; }
# a connection that is open across the reloads: asks before and after
{ q 1; wait_for 60 test -e "$W/go"; q 2; wait_for 10 test -e "$W/end"; } | openssl s_client -connect "127.0.0.1:$T" -quiet > "$W/held.out" 2>/dev/null &
HELD=$!
wait_for 5 test -s "$W/held.out" || fail "the long connection got no first answer"
new_cert two.crt two.key
o=$(ctl reload 2>&1) && [ "$o" = "OK reloaded" ] || fail "karictl reload: $o"
serves "$T" two.example.test && pass "karictl reload: the new certificate is served when it returns" || fail "after the reload: $(served "$T")"
[ "$(tls_pid)" = "$TP" ] && pass "by the same process" || fail "karidns-tls was restarted by a reload"
refused() { # LABEL CRT KEY LOGTEXT
    new_cert "$2" "$3"
    _e=$(stat_of reload_errors)
    _r=$(ctl reload 2>&1); _rc=$?
    [ $_rc -ne 0 ] && echo "$_r" | grep -q '^ERROR configuration applied, but the certificate, key or settings of 1 tls statement(s) were refused' && pass "$1: karictl reload says it (exit status $_rc)" || fail "$1: karictl reload (rc=$_rc): $_r"
    _want=$((_e + 1))
    more() { [ "$(stat_of reload_errors)" -ge "$_want" ]; }
    wait_for 5 more || fail "$1: no refused certificate counted"
    wait_for 5 logged "$4" && pass "$1: refused, with a line in the log" || fail "$1: no line '$4' in the log"
    serves "$T" two.example.test && dot_ok && pass "$1: the certificate before is still served" || fail "$1: now served: $(served "$T")"
}
refused "a key of another certificate" one.crt three.key "the private key does not belong to the certificate"
refused "an encrypted key" one.crt enc.key "key-file is encrypted"
refused "a damaged certificate" junk.pem one.key "cert-file has no usable certificate"
rm -f "$W/a.key"
e=$(stat_of reload_errors); ctl reload >/dev/null 2>&1; more() { [ "$(stat_of reload_errors)" -gt "$e" ]; }
wait_for 5 more && serves "$T" two.example.test && pass "a missing key file: the certificate before is still served" || fail "a missing key file: $(served "$T")"
new_cert one.crt one.key
kill -HUP "$PID"
wait_for 5 serves "$T" one.example.test && pass "SIGHUP: the new certificate is served" || fail "after SIGHUP: $(served "$T")"
[ "$(tls_pid)" = "$TP" ] && pass "still the same process after all reloads" || fail "karidns-tls is another process"
: > "$W/go"
two() { [ "$(od -An -tx1 -v "$W/held.out" | tr -d ' \n' | grep -o c0000250 | wc -l | tr -d ' ')" = 2 ]; }
wait_for 5 two && pass "a connection opened before the reloads goes on" || fail "the connection opened before the reloads was lost"
: > "$W/end"; wait "$HELD" 2>/dev/null

# ---------------------------------------------------------------- F
( n=0; bad=0; while [ ! -e "$W/stop" ]; do n=$((n + 1)); udp_ok || bad=$((bad + 1)); [ "$(ask 127.0.0.1 "$P" +tcp)" = 192.0.2.80 ] || bad=$((bad + 1)); done; echo "$n $bad" > "$W/plain" ) &
LOOP=$!
kill -9 "$TP"
gone() { _tp=$(tls_pid); [ -n "$_tp" ] && [ "$_tp" != "$TP" ]; }
wait_for 10 gone && pass "karidns-tls is started again after kill -9" || fail "karidns-tls was not started again"
wait_for 10 dot_ok && pass "DNS over TLS works again" || fail "no answer over TLS after the restart"
kill -9 "$(tls_pid)"
wait_for 5 logged "Starting karidns-tls again in 2 s" && pass "the second wait is longer (2 s)" || fail "no backoff in the log"
wait_for 10 dot_ok && pass "... and it is back" || fail "no answer over TLS after the second restart"
new_cert one.crt two.key
kill -9 "$(tls_pid)"
wait_for 15 logged "CRITICAL.*listener 127.0.0.1#$T has no usable certificate\|listener 127.0.0.1#$T has no usable certificate" && pass "started again with a key that does not fit: the log says that the listener is down" || fail "no word about the listener without a certificate"
down() { [ "$(stat_of listeners_down)" -ge 1 ]; }
down && ctl status | grep -q 'WITHOUT A CERTIFICATE' && pass "... and so do karictl tlsstats and status" || fail "listeners_down=$(stat_of listeners_down)"
[ "$(served "$T2")" = three.example.test ] && pass "... the listener with a good certificate works" || fail "the other listener: $(served "$T2")"
new_cert one.crt one.key
ctl reload >/dev/null 2>&1
dot_ok && wait_for 5 logged "listener 127.0.0.1#$T has a certificate again" && pass "... and it is back with a good key" || fail "no answer over TLS after the key was repaired"
: > "$W/stop"; wait "$LOOP"
read -r n bad < "$W/plain"
[ "$bad" = 0 ] && [ "$n" -gt 5 ] && pass "UDP and TCP answered all $n rounds meanwhile" || fail "UDP / TCP: $bad of $n rounds without an answer"

# ---------------------------------------------------------------- G
[ "$(stat_of starts)" = 4 ] && [ "$(stat_of running)" = 1 ] && [ "$(stat_of handshakes)" -gt 40 ] && [ "$(stat_of handshake_errors)" -ge 2 ] && pass "karictl tlsstats counts" || fail "karictl tlsstats: $(ctl tlsstats)"
ctl status 2>/dev/null | grep -q '^DNS over TLS: running, ' && pass "karictl status shows it" || fail "karictl status: $(ctl status | grep -i tls)"
ctl status 2>/dev/null | grep -q 'starts of karidns-tls: 4 (before the last one: it was killed by signal 9)' && pass "... and why karidns-tls ended last" || fail "karictl status: $(ctl status | grep -i tls)"
proto() { ctl stats 2>/dev/null | sed -n "s/^karidns_queries_total{proto=\"$1\"} //p"; }
d0=$(proto dot); t0=$(proto tcp)
dot_ok; dot_ok; dot_ok; ask 127.0.0.1 "$P" +tcp >/dev/null
[ "$(($(proto dot) - d0))" = 3 ] && [ "$(($(proto tcp) - t0))" = 1 ] && [ "$(stat_of queries)" = "$(proto dot)" ] && pass "karictl stats: queries over TLS and over TCP are told apart" \
    || fail "karictl stats: dot $d0 -> $(proto dot), tcp $t0 -> $(proto tcp)"
ctl stats -f json 2>/dev/null | grep -q "\"queries\":{\"udp\":[0-9]*,\"tcp\":[0-9]*,\"dot\":$(proto dot)}" && pass "... in the JSON form too" || fail "karictl stats -f json: $(ctl stats -f json | grep -o '"queries":{[^}]*}' | head -1)"
[ "$(ctl stats 2>/dev/null | sed -n 's/^karidns_transfers_out_total{proto="tls",result="done"} //p')" -ge 1 ] 2>/dev/null && pass "karictl stats counts the transfer over TLS" || fail "karidns_transfers_out_total: $(ctl stats | grep '^karidns_transfers_out_total')"
ctl stats 2>/dev/null | grep -q '^karidns_tls_handshakes_total [1-9]' && pass "karictl stats has it" || fail "karictl stats"
ctl stats -f json 2>/dev/null | grep -q '"tls":{"enabled":1,' && pass "karictl stats -f json has it" || fail "karictl stats -f json"

# ---------------------------------------------------------------- H
s_client "$T3" -tls1_2 | grep -qi 'alert handshake failure\|certificate required\|alert' && pass "ca-file: a client without a certificate is refused" || fail "ca-file: a client without a certificate"
"$DAG" @127.0.0.1 -p "$T3" www.ex.test A +tls "+tls-certfile=$W/ca.crt" "+tls-keyfile=$W/ca.key" "+tls-ca=$W/three.crt" +tls-hostname=three.example.test +short +nohexdump +time=3 +tries=1 2>/dev/null | grep -q 192.0.2.80 \
    && pass "ca-file: a client with a certificate of the CA is served" || fail "ca-file: a client with a certificate"

# TLS 1.3: the client's handshake ends before the server has seen that there is no certificate, so an answer is what counts
m13() { { q 1; sleep 2; } | openssl s_client -connect "127.0.0.1:$T3" -tls1_3 -quiet -no_ign_eof "$@" 2>"$W/m13.err" | od -An -tx1 -v | tr -d ' \n' | grep -c c0000250; }
[ "$(m13)" = 0 ] && grep -qi 'certificate required' "$W/m13.err" && pass "ca-file, TLS 1.3: a client without a certificate gets certificate_required and no answer" || fail "ca-file, TLS 1.3, no certificate: $(tail -3 "$W/m13.err")"
[ "$(m13 -cert "$W/two.crt" -key "$W/two.key")" = 0 ] && grep -qi 'alert' "$W/m13.err" && pass "ca-file, TLS 1.3: a certificate of nobody gets no answer" || fail "ca-file, TLS 1.3, a foreign certificate: $(tail -3 "$W/m13.err")"
[ "$(m13 -cert "$W/ca.crt" -key "$W/ca.key")" = 1 ] && pass "ca-file, TLS 1.3: a certificate of the CA is served" || fail "ca-file, TLS 1.3: $(tail -3 "$W/m13.err")"

conf "$W/a.crt" "$W/a.key" "listen-on port $((T3 + 1)) tls main { 127.0.0.1; }; tls-clients 3;"
ctl reload 2>&1 | grep -q 'listen-on tls.*tls-clients\|restart' && wait_for 5 logged "take effect only after a restart:.*listen-on tls.*tls-clients" && pass "a changed listener and tls-clients need a restart, and the reload says so" || fail "no word about a restart"
# a listener that is taken out: the same word as for a plain one, and both go on until the restart
cp "$W/s.conf" "$W/more.conf"
sed -i '' "/listen-on port $T2 tls/d; /listen-on port $((T3 + 1)) tls/d; s/listen-on { 127.0.0.1; };/listen-on port $((T3 + 2)) { 127.0.0.1; };/" "$W/s.conf"
[ "$(grep -c "listen-on" "$W/more.conf")" -gt "$(grep -c "listen-on" "$W/s.conf")" ] || fail "the listener is still in the configuration"
_l=$(wc -l < "$W/s.log")
ctl reload >/dev/null 2>&1
out_said() { tail -n "+$((_l + 1))" "$W/s.log" | grep "conf.reload.restart-needed" | grep "listen-on tls" | grep -q "listen-on[^ ]*[, ]"; }
wait_for 5 out_said && serves "$T2" three.example.test && udp_ok && pass "a listener that a reload takes out goes on until the restart, over TLS as over UDP, and the log says so" \
    || fail "a listener that is taken out: '$(served "$T2")', $(grep restart-needed "$W/s.log" | tail -2)"
mv "$W/more.conf" "$W/s.conf"
TP=$(tls_pid)
stop
no_tls() { ! kari_alive "$TP"; }
no_tls && pass "SIGTERM to the server leaves no karidns-tls behind" || fail "karidns-tls ($TP) is still there after the server ended"
logged "Capsicum\|SIGTRAP\|signal 5" && fail "a capability violation: $(grep 'Capsicum\|SIGTRAP\|signal 5' "$W/s.log")" || pass "no capability violation in the log"

sed -i '' "/listen-on port $((T3 + 1)) tls/s/listen-on port $((T3 + 1)) tls main { 127.0.0.1; };//" "$W/s.conf"
start
wait_for 10 dot_ok
i=0; HP=""
while [ $i -lt 3 ]; do sleep 20 | openssl s_client -connect "127.0.0.1:$T" -quiet >/dev/null 2>&1 & HP="$HP $!"; i=$((i + 1)); done
full() { [ "$(stat_of active)" = 3 ]; }
wait_for 5 full || fail "three connections are not open: $(stat_of active)"
! dot_ok && [ "$(stat_of refused)" -ge 1 ] && pass "tls-clients 3: a fourth connection is refused" || fail "tls-clients: refused=$(stat_of refused)"
dot_ok; dot_ok
[ "$(grep -c '3 clients are connected, as many as tls-clients allows' "$W/s.log")" = 1 ] && pass "... and the log says so, once for three of them" || fail "the line about tls-clients: $(grep -c 'as many as tls-clients' "$W/s.log")"
udp_ok && pass "... and UDP goes on" || fail "UDP with the TLS connections used up"
kill $HP 2>/dev/null
free_again() { [ "$(stat_of active)" -lt 3 ]; }
wait_for 30 free_again && wait_for 5 dot_ok && pass "a connection that ends makes room" || fail "no room after the connections ended"
stop

# the time limits of TCP, when they are written: 2.5 s for the handshake and until the first query, 4 s between queries, and edns-tcp-keepalive tells that
mkdir -p "$W/run"
# shm_open() fails while the file exists (only the counters of karidns-tls are made with it)
printf '#include <errno.h>\n#include <stdlib.h>\n#include <unistd.h>\n#include <sys/mman.h>\n#include <sys/syscall.h>\nint shm_open(const char *p, int f, mode_t m) { const char *no = getenv("KARI_NO_SHM"); if (no && access(no, F_OK) == 0) { errno = EMFILE; return -1; } return (int)syscall(SYS_shm_open2, p, f, m, 0, NULL); }\n' > "$W/noshm.c"
${CC:-cc} -shared -fPIC -o "$W/noshm.so" "$W/noshm.c" 2> "$W/noshm.log" && PRE="$W/noshm.so"
conf "$W/a.crt" "$W/a.key" "tcp-initial-timeout 25; tcp-idle-timeout 40; restart-on-crash yes;"
sed -i '' "s|pid-file \"none\"|pid-file \"$W/run/k.pid\"|" "$W/s.conf"
start
wait_for 10 dot_ok
lasts() { # FROM TO LABEL COMMAND...: the command ends after that many milliseconds
    _lo=$1; _hi=$2; _w=$3; shift 3
    _ms=$(perl -MTime::HiRes=time -e '$t = time; system @ARGV; printf "%d", 1000 * (time - $t)' "$@" 2>/dev/null)
    [ "$_ms" -ge "$_lo" ] && [ "$_ms" -le "$_hi" ] && pass "$_w: closed after $_ms ms" || fail "$_w: closed after $_ms ms, not $_lo to $_hi"
}
cat > "$W/hold.pl" <<'EOP'
# hold.pl PORT [HEX]: a connection until the server ends it (20 s at most): of TCP only, or with TLS, sending HEX ("-": nothing)
use strict; use IO::Socket::INET;
my ($port, $hex) = @ARGV; $SIG{ALRM} = sub { exit 1 }; alarm 20;
if (!defined $hex) { my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port) or die; sysread $s, my $b, 1; exit 0 }
pipe my $r, my $w or die;
my $p = fork // die;
if (!$p) { close $w; open STDIN, '<&', $r; open STDOUT, '>', '/dev/null'; exec 'openssl', 's_client', '-connect', "127.0.0.1:$port", '-quiet' }
close $r; syswrite $w, pack 'H*', $hex if $hex ne '-';
waitpid $p, 0;
EOP
lasts 2300 3900 "tcp-initial-timeout, a client without a handshake" perl "$W/hold.pl" "$T"
lasts 2300 3900 "tcp-initial-timeout, a client without a query" perl "$W/hold.pl" "$T" -
lasts 3800 5600 "tcp-idle-timeout, a client after its query" perl "$W/hold.pl" "$T" "$(q 1 | od -An -tx1 -v | tr -d ' \n')"
o=$("$DAG" @127.0.0.1 -p "$T" www.ex.test A +tls +keepalive +nohexdump +time=3 +tries=1 2>/dev/null | grep -i keepalive)
echo "$o" | grep -q ' 4\.0 secs' && pass "edns-tcp-keepalive tells 4.0 s" || fail "edns-tcp-keepalive: $o"
# a crash, with a certificate that is no good by then: the server comes up all the same, and only that listener is down
new_cert one.crt two.key
OLD=$(tls_pid)
_l=$(wc -l < "$W/s.log")
B=$(backend_pid)
[ -n "$B" ] && kill -SEGV "$B" || fail "no Backend to crash"
other() { _tp=$(tls_pid); [ -n "$_tp" ] && [ "$_tp" != "$OLD" ]; }
now_down() { tail -n "+$((_l + 1))" "$W/s.log" | grep -q "listener 127.0.0.1#$T has no usable certificate"; }
wait_for 30 other && wait_for 10 udp_ok && wait_for 10 now_down && serves "$T2" three.example.test \
    && pass "restart-on-crash with a certificate that is no good: UDP and the other listeners are there, and the log says which one is down" || fail "after a crash with a bad certificate: $(tail -n "+$((_l + 1))" "$W/s.log" | tail -8)"
new_cert one.crt one.key
crash() {
    OLD=$(tls_pid); _l=$(wc -l < "$W/s.log")
    B=$(backend_pid)
    [ -n "$B" ] && kill -SEGV "$B" || fail "no Backend to crash"
}
since() { tail -n "+$((_l + 1))" "$W/s.log" | grep -q "$1"; }
# ... and another program has the port of a listener by then: it is there again when that has ended
crash
perl -MIO::Socket::INET -e 'my $s; for (1 .. 6000) { $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ARGV[0], Listen => 1, ReuseAddr => 1) and last; select undef, undef, undef, 0.005 } $s or exit 1; open my $f, ">", $ARGV[1]; close $f; sleep 300' "$T" "$W/taken" &
THIEF=$!
wait_for 30 other && wait_for 10 udp_ok && [ -f "$W/taken" ] && since "(tls.listener.closed) .*listener 127.0.0.1#$T for DNS over TLS cannot be opened: Address already in use" && wait_for 10 serves "$T2" three.example.test \
    && ctl status | grep -q '1 listener(s) NOT OPEN' && pass "restart-on-crash while another program has the port of a listener: UDP and the other listeners are there, and the log and the status say it" \
    || fail "after a crash with a port that is taken: $(tail -n "+$((_l + 1))" "$W/s.log" | tail -8)"
kill "$THIEF" 2>/dev/null; wait "$THIEF" 2>/dev/null
wait_for 20 dot_ok && serves "$T" one.example.test && since "the listener 127.0.0.1#$T is open again" && ! ctl status | grep -q 'NOT OPEN' && pass "... and the listener is there again when the port is free" \
    || fail "the listener did not come back: $(tail -n "+$((_l + 1))" "$W/s.log" | tail -4)"
# ... and no memory for the counters it shares with karidns-tls (the preload): a first start is refused, this one is not
if [ -n "$PRE" ]; then
    : > "$W/noshm"
    crash
    off() { ctl status 2>/dev/null | grep -q 'DNS over TLS: OFF since'; }
    wait_for 30 off && udp_ok && since "(tls.off) the server runs without DNS over TLS after the crash: cannot make the counters of karidns-tls: Too many open files" && ! dot_ok && [ -z "$(tls_pid)" ] \
        && ctl reload >/dev/null && udp_ok && pass "restart-on-crash without the memory for DNS over TLS: UDP is there, and the log and the status say that DNS over TLS is off" \
        || fail "after a crash without DNS over TLS: $(tail -n "+$((_l + 1))" "$W/s.log" | tail -8)"
    stop
    env LD_PRELOAD="$PRE" KARI_NO_SHM="$W/noshm" timeout 20 "$KARIDNS" -f -c "$W/s.conf" > "$W/refused.log" 2>&1
    [ $? = 1 ] && grep -q "(start.bind) cannot make the counters of karidns-tls" "$W/refused.log" && pass "... a first start is refused then" || fail "a first start without this memory: $(tail -3 "$W/refused.log")"
    rm -f "$W/noshm"; PRE=""
else
    echo "SKIP: a start after a crash without the memory for DNS over TLS (the preload does not compile)"
    stop
fi

# ---------------------------------------------------------------- I
cat > "$W/s.conf" <<EOF
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$W/one.crt"; key-file "$W/one.key"; };
options { pid-file "none"; $USER_OPT allow-transfer { any; }; port $P; tls-proxy-path "$W/karidns-tls"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; listen-on port $T tls main { 127.0.0.1; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.test.zone"; };
zone "a1.test" { type master; file "$W/one.zone"; allow-update { key k1; }; };
zone "a2.test" { type master; file "$W/one.zone"; allow-update { key k1; }; };
zone "p1.test" { type master; file "$W/one.zone"; update-policy { grant k1 subdomain ok.p1.test. A; }; };
zone "p2.test" { type master; file "$W/one.zone"; update-policy { grant k1 subdomain ok.p2.test. A; }; };
EOF
printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > "$W/one.zone"
start
wait_for 10 dot_ok
KEY="hmac-sha256:k1:$TSECRET"
serial() { "$DAG" @127.0.0.1 -p "$P" "$1" SOA +short +nohexdump +time=3 2>/dev/null | awk '{ print $3 }'; }
# upd ZONE N [dag options]: the status of an update of ZONE, which is a1/p1 (TCP) or a2/p2 (TLS); Z in the options is the zone
upd() {
    _z=$1; shift
    case $_z in *1.test) _t="-p $P +tcp" ;; *) _t="-p $T +tls" ;; esac
    "$DAG" @127.0.0.1 "$_z" +nohexdump +time=5 +tries=1 $_t "$@" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1
}
all_of() { # ZONE ZONE-WITH-POLICY: the statuses, in a line
    z=$1; p=$2
    for k in key none wrong; do
        case $k in key) set -- -y "$KEY" ;; none) set -- ;; wrong) set -- -y "hmac-sha256:k1:c29tZXRoaW5nLWVsc2UtMTIzNDU2Nzg5MDEyMzQ1Ng==" ;; esac
        upd $z --update-add "new.$z 300 IN A 192.0.2.99" "$@"
    done
    set -- -y "$KEY"
    upd $z --update-add "new.$z 300 IN A 192.0.2.99" "$@"                 # (there already)
    upd $z --update-add "new.$z 300 IN A 192.0.2.100" --update-add "new.$z 300 IN TXT \"two\"" "$@"
    upd $z --update-del-exact "new.$z 0 IN A 192.0.2.99" "$@"
    upd $z --update-add "al.$z 300 IN CNAME new.$z" "$@"
    upd $z --update-add "al.$z 300 IN A 192.0.2.1" "$@"                    # (beside a CNAME: ignored, RFC 2136 3.4.2.2)
    upd $z --update-del "$z NS" "$@"                                       # (the last NS: ignored)
    upd $z --update-add "out.example.org 300 IN A 192.0.2.1" "$@"
    upd $z --prereq-nxdomain "new.$z" --update-add "x1.$z 300 IN A 192.0.2.1" "$@"
    upd $z --prereq-yxdomain "no.$z" --update-add "x2.$z 300 IN A 192.0.2.1" "$@"
    upd $z --prereq-nxrrset "new.$z A" --update-add "x3.$z 300 IN A 192.0.2.1" "$@"
    upd $z --prereq-yxrrset "new.$z MX" --update-add "x4.$z 300 IN A 192.0.2.1" "$@"
    upd $z --prereq-yxdomain "new.$z" --prereq-nxdomain "ok.$z" --update-add "ok.$z 300 IN A 192.0.2.7" "$@"
    upd $z --update-del "al.$z" "$@"
    upd $z --update-add "$z 300 IN SOA ns1.$z h.$z 50 3600 600 86400 60" "$@"
    upd $p --update-add "a.ok.$p 300 IN A 192.0.2.99" "$@"
    upd $p --update-add "a.no.$p 300 IN A 192.0.2.99" "$@"
    upd $p --update-add "a.ok.$p 300 IN TXT \"x\"" "$@"
    upd $p --update-add "a.ok.$p 300 IN A 192.0.2.99"
}
zone_of() { "$DAG" @127.0.0.1 -p "$P" "$1" AXFR +nohexdump +noall +answer 2>/dev/null | sed "s/$1/ZONE/g" | awk 'NF > 3 && $1 !~ /^;/' | sort; }
a=$(all_of a1.test p1.test | tr '\n' ' '); b=$(all_of a2.test p2.test | tr '\n' ' ')
[ "$a" = "$b" ] && [ "$(echo "$a" | wc -w | tr -d ' ')" = 21 ] && pass "21 updates have the same results over TLS as over TCP: $b" || fail "updates: TCP $a, TLS $b"
echo "$b" | grep -q '^NOERROR REFUSED NOTAUTH ' && echo "$b" | grep -q NOTZONE && echo "$b" | grep -q YXDOMAIN && echo "$b" | grep -q YXRRSET && pass "... each kind of result is there" || fail "results that were expected are not there: $b"
for z in a p; do
    zone_of "${z}1.test" > "$W/z1"; zone_of "${z}2.test" > "$W/z2"
    [ -s "$W/z1" ] && cmp -s "$W/z1" "$W/z2" && pass "... and the zone ${z}*.test is the same ($(wc -l < "$W/z1" | tr -d ' ') records)" || fail "the zones differ: $(diff "$W/z1" "$W/z2" | head -5)"
done
[ "$(serial a1.test)" = "$(serial a2.test)" ] && [ "$(serial a2.test)" != 1 ] || fail "serials: $(serial a1.test) $(serial a2.test)"
[ "$(grep -c "\[Update\] client=.*zone='a1.test" "$W/s.log")" = "$(grep -c "\[Update\] client=.*zone='a2.test" "$W/s.log")" ] && pass "... each was done and logged once" || fail "log lines: $(grep -c "\[Update\] client=.*zone='a1.test" "$W/s.log") and $(grep -c "\[Update\] client=.*zone='a2.test" "$W/s.log")"
[ "$(stat_of updates_refused)" = 0 ] || fail "tls.updates_refused: $(stat_of updates_refused)"
stop

# ---------------------------------------------------------------- J
if command -v nc >/dev/null 2>&1; then
    for how in "backend" "frontend" "backend notify-source" "frontend notify-source" "backend notify-source plain" "frontend notify-source plain"; do
        mode=${how%% *}; NS=""; PL=""
        case "$how" in *notify-source*) NS="notify-source 127.0.0.1;" ;; esac
        case "$how" in *plain) PL="listen-on-v6 { ::1; };"; [ $HAVE_V6 = 1 ] || { skip "no ::1: notify-source next to a plain listener"; continue; } ;; *) PL="listen-on-v6 { none; };" ;; esac
        cat > "$W/s.conf" <<EOF
tls main { cert-file "$W/one.crt"; key-file "$W/one.key"; };
options { pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; udp-receive $mode; listen-on port $T tls main { 127.0.0.1; }; $PL $NS
  notify explicit; also-notify { 127.0.0.1 port $N; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.test.zone"; };
EOF
        mode=$how
        case "$how" in *plain) no='would listen nowhere' ;; *) no='would listen nowhere\|Listening (UDP and TCP)' ;; esac
        o=$("$KARICHECK" conf "$W/s.conf" 2>&1) && ! echo "$o" | grep -q "$no" && pass "TLS only ($mode): karicheck conf takes it" || fail "TLS only ($mode): karicheck conf: $o"
        : > "$W/s.log"; : > "$W/notify"
        nc -u -l 127.0.0.1 "$N" > "$W/notify" 2>/dev/null </dev/null &
        NCP=$!
        "$KARIDNS" -f -c "$W/s.conf" >> "$W/s.log" 2>&1 &
        PID=$!
        wait_for 15 dot_ok && pass "TLS only ($mode): the server starts and answers" || fail "TLS only ($mode): no answer: $(tail -5 "$W/s.log")"
        [ -z "$(sockstat -4 -6 -l -p "$P,53" 2>/dev/null | awk -v p="$PID" 'NR > 1' | grep karidns | grep -v '::1' | grep ":$P ")" ] && ! udp_ok && pass "TLS only ($mode): no plain DNS" || fail "TLS only ($mode): something listens on port $P"
        ctl notify ex.test >/dev/null 2>&1
        wait_for 10 test -s "$W/notify" && pass "TLS only ($mode): a NOTIFY leaves" || fail "TLS only ($mode): no NOTIFY came"
        # the sockets of the routers: no query is answered there
        n=0
        for r in $(pgrep -P "$PID" karidns); do for e in $(procstat -f "$r" 2>/dev/null | awk '$0 ~ / UDP / { n = split($(NF - 1), a, ":"); print a[n] }' | sort -u); do
            [ -n "$e" ] && [ "$e" -gt 0 ] 2>/dev/null && [ "$e" != "$P" ] || continue
            n=$((n + 1)); ask 127.0.0.1 "$e" +time=1 | grep -q "^192" && fail "TLS only ($mode): UDP port $e answers a query"
        done; done
        case "$how" in *plain) [ "$(ask ::1 "$P")" = 192.0.2.80 ] && pass "($mode): the plain listener answers" || fail "($mode): the plain listener does not answer" ;; esac
        [ $n -ge 1 ] && pass "TLS only ($mode): the NOTIFY socket(s) ($n) answer no query" || fail "TLS only ($mode): no NOTIFY socket was found"
        kill $NCP 2>/dev/null; wait $NCP 2>/dev/null
        stop
    done
else
    skip "no nc: a server with TLS listeners only is not checked"
fi

# ---------------------------------------------------------------- K
PROG=""; PCONF=""
if [ -x /usr/bin/perl ] || [ -x /usr/local/bin/perl ]; then
    # (its answers get an OPT record here: padding is an option in it, and the server adds no OPT to what a program says)
    sed -e 's/pack("nnnn", 1, 1, 0, 0)/pack("nnnn", 1, 1, 0, 1)/' -e 's/ inet_aton($ADDR);/ inet_aton($ADDR) . pack("CnnNn", 0, 41, 1232, 0, 0);/' "$DIR/plugins/supervised_plugin.pl" > "$W/plugin.pl" && chmod 755 "$W/plugin.pl" && PROG="$W/plugin.pl"
    PCONF="zone \"prog.test\" { type program; program \"$PROG\"; program-user \"$RUNAS\"; program-args { \"192.0.2.83\"; \"$W/events\"; }; program-timeout 3000; };"
fi
printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.81\n' > "$W/fwd.zone"
printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.82\n' > "$W/in.zone"
cat > "$W/u.conf" <<EOF
options { pid-file "none"; $USER_OPT port $U; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; };
zone "fwd.test" { type master; file "$W/fwd.zone"; };
EOF
cat > "$W/s.conf" <<EOF
key "k1" { algorithm hmac-sha256; secret "$TSECRET"; };
tls main { cert-file "$W/one.crt"; key-file "$W/one.key"; };
options { pid-file "none"; $USER_OPT port $P; tls-proxy-path "$W/karidns-tls"; allow-program-zones yes; program-zone-mode free;
  listen-on { 127.0.0.1; }; listen-on-v6 { none; }; listen-on port $T tls main { 127.0.0.1; }; };
control-channel { socket "$W/ctl.sock"; secret "$SECRET"; algorithm hmac-sha256; };
view "keyed" { match-clients { key k1; }; zone "ex.test" { type master; file "$W/in.zone"; }; };
view "local" { match-clients { 127.0.0.1; };
  zone "ex.test" { type master; file "$W/ex.test.zone"; };
  zone "on.test" { type master; file "$W/in.zone"; allow-query-on { 127.0.0.1; }; };
  zone "off.test" { type master; file "$W/in.zone"; allow-query-on { 192.0.2.1; }; };
  zone "me.test" { type master; file "$W/in.zone"; allow-query { 127.0.0.1; }; };
  zone "not.test" { type master; file "$W/in.zone"; allow-query { 192.0.2.7; }; };
  zone "fwd.test" { type forward; forward only; forwarders { 127.0.0.1 port $U; }; forward-timeout 2000; };
  $PCONF
};
view "rest" { match-clients { any; }; zone "ex.test" { type master; file "$W/fwd.zone"; }; };
EOF
"$KARIDNS" -f -c "$W/u.conf" > "$W/u.log" 2>&1 &
UPID=$!
: > "$W/s.log"
start
wait_for 10 dot_ok && pass "views: the client's address over TLS chooses the view" || fail "views: $(ask 127.0.0.1 "$T" +tls)"
o=$(ask 127.0.0.1 "$T" +tls -y "hmac-sha256:k1:$TSECRET"); [ "$o" = 192.0.2.82 ] && pass "views: the key of a signed query over TLS chooses the view" || fail "views with a key: $o"
status_of() { "$DAG" @127.0.0.1 -p "$T" "$1" A +tls +nohexdump +time=4 +tries=1 2>/dev/null | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
[ "$(status_of www.on.test)" = NOERROR ] && [ "$(status_of www.off.test)" = REFUSED ] && pass "allow-query-on looks at the address of the TLS listener" || fail "allow-query-on: $(status_of www.on.test) $(status_of www.off.test)"
[ "$(status_of www.me.test)" = NOERROR ] && [ "$(status_of www.not.test)" = REFUSED ] && pass "allow-query looks at the address of the client" || fail "allow-query: $(status_of www.me.test) $(status_of www.not.test)"
fwd_ok() { [ "$("$DAG" @127.0.0.1 -p "$T" www.fwd.test A +tls +short +nohexdump +time=4 +tries=1 2>/dev/null)" = 192.0.2.81 ]; }
wait_for 10 fwd_ok && pass "a forward zone answers over TLS" || fail "the forward zone over TLS: $(status_of www.fwd.test)"
padded "padded answer of a forward zone" "$(size "$T" www.fwd.test A '+tls +padding=128')"
if [ -n "$PROG" ]; then
    prog() { "$DAG" @127.0.0.1 -p "$1" www.prog.test A $2 +nohexdump +time=4 +tries=1 2>/dev/null | awk '$4 == "A" { print $5 }'; }
    prog_ok() { [ -n "$(prog "$P" +tcp)" ]; }
    wait_for 15 prog_ok || fail "the program zone does not answer over TCP either"
    [ "$(prog "$T" +tls)" = 192.0.2.83 ] && pass "a program zone answers over TLS as over TCP" || fail "the program zone over TLS: $(status_of www.prog.test)"
    padded "padded answer of a program zone" "$(size "$T" www.prog.test A '+tls +padding=128')"
else
    skip "no perl: a program zone over TLS is not checked"
fi
# blackhole that comes when a connection is open: closed at its next query (the answers of ex.test in the view "local" have 192.0.2.80)
{ q 1; wait_for 60 test -e "$W/bh.go"; q 2; sleep 2; } | openssl s_client -connect "127.0.0.1:$T" -quiet > "$W/bh.out" 2>/dev/null &
BHP=$!
n80() { od -An -tx1 -v "$W/bh.out" | tr -d ' \n' | grep -o c0000250 | wc -l | tr -d ' '; }
one() { [ "$(n80)" = 1 ]; }
wait_for 10 one || fail "blackhole: the connection got no answer before it"
sed "s/listen-on { 127.0.0.1; };/blackhole { 127.0.0.1; }; &/" "$W/s.conf" > "$W/bh.conf"; cp "$W/bh.conf" "$W/s.conf"
ctl reload > /dev/null 2>&1; : > "$W/bh.go"; wait $BHP
one && pass "blackhole that comes when a connection is open: no answer to its next query" || fail "blackhole on an open connection: $(n80) answers"
stop
kari_kill_tree $UPID; UPID=""

echo
if [ "$FAILS" -eq 0 ]; then echo "run_dot_test: all checks passed"; exit 0; fi
echo "run_dot_test: $FAILS check(s) FAILED"
exit 1

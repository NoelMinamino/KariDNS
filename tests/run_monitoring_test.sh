#!/bin/sh
# run_monitoring_test.sh - docs/monitoring.md and the scripts of contrib/monitoring/ (0.8 B6).
#
# 1. The code tables, karidns-alert.sh, the syslogd and Fluent Bit expressions and the metric names agree with the sources
#    (tests/check_monitoring.pl), and the check finds differences in a copy.
# 2. karidns-alert.sh: the code is taken only after the prefix, a `repeat' code waits for its count, one message per code and window.
# 3. karidns-textfile.sh with a stand-in karictl: the counters and karidns_up 1, or karidns_up 0 alone.
# 4. FreeBSD: karidns-probe.sh against two running servers (answer, serial, rrsig, cert) and karidns-textfile.sh with the real karictl.
# Parts 1 to 3 run everywhere.  syslogd, Prometheus and Fluent Bit themselves are not started here.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
. "$DIR/lib_proc.sh"
MON="$ROOT/contrib/monitoring"
CHECK="$DIR/check_monitoring.pl"
[ -f "$ROOT/src/lib/dns_error_codes.h" ] || { echo "SKIP: the sources are not here"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_mon.XXXXXX") || exit 1
T=$(cd "$T" && pwd -P)
chmod 755 "$T"
SILENT=""
cleanup() {
    kari_kill_conf "$T/a.conf" "$T/b.conf" 2>/dev/null
    [ -n "$SILENT" ] && kill "$SILENT" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
trap "exit 130" INT TERM
ulimit -c 0
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | tail -20 | cut -c1-300 | sed 's/^/         /'; }
finish() { echo; echo "monitoring: $PASS passed, $FAILS failed"; [ "$FAILS" = 0 ]; exit $?; }

echo "=== 1. the documentation, the scripts and the sources ==="
out=$(perl "$CHECK" 2>&1) && ok "$out" || bad "they differ" "$out"
mkdir -p "$T/m/tools/admin"
cp -R "$ROOT/src" "$ROOT/docs" "$ROOT/contrib" "$T/m/" && cp "$ROOT"/tools/admin/karictl*.c "$T/m/tools/admin/"
perl "$CHECK" --root "$T/m" > /dev/null 2>&1 && ok "(control: the copy is good)" || bad "the check fails on a copy" "$(perl "$CHECK" --root "$T/m" 2>&1)"
# mutant NAME FILE PERL-CODE EXPECTED
mutant() {
    cp "$T/m/$2" "$T/keep"
    perl -pi -e "$3" "$T/m/$2"
    if cmp -s "$T/keep" "$T/m/$2"; then bad "$1: the change did nothing"; return; fi
    out=$(perl "$CHECK" --root "$T/m" 2>&1); _st=$?
    cp "$T/keep" "$T/m/$2"
    [ $_st = 1 ] && printf '%s\n' "$out" | grep -qF -- "$4" && ok "found: $1" || bad "$1: exit $_st, wanted '$4'" "$out"
}
D=docs/monitoring.md
S=contrib/monitoring
mutant "a code without a row" $D '$_ = "" if /^\| `store\.full`/' "no row for store.full"
mutant "another severity" $D 's/\| E W \|/| E |/ if /^\| `xfr\.tsig`/' "xfr.tsig: severity"
mutant "another class in the script" $S/karidns-alert.sh 's/zone\.expired\|//' "zone.expired: class 'now'"
mutant "Fluent Bit keeps a code that needs nothing" $S/fluent-bit.conf 's/\|db\\\.starting//' "fluent-bit.conf leaves out"
mutant "a syslogd expression that is not anchored" $S/karidns-syslog.conf 's/"\^/"/' "takes a code that stands later"
mutant "a metric that does not exist" $S/karidns-rules.yml 's/karidns_tls_up/karidns_tls_alive/' "karidns_tls_alive is not a metric"

echo "=== 2. karidns-alert.sh ==="
cat > "$T/hook.sh" <<EOH
#!/bin/sh
read -r l
printf '%s %s\n' "\$1" "\$2" >> "$T/sent"
EOH
chmod 755 "$T/hook.sh"
L='Jan  1 00:00:00 ns1 KariDNS[100]:'
# alerts EXPECTED WHAT OPTION...: the standard input gives these messages
alerts() {
    _want=$1 _what=$2; shift 2
    : > "$T/sent"
    sh "$MON/karidns-alert.sh" -x "$T/hook.sh" "$@"
    _got=$(tr '\n' ',' < "$T/sent")
    [ "$_got" = "$_want" ] && ok "$_what" || bad "$_what: got '$_got', wanted '$_want'"
}
printf '%s\n' "$L [Zone] zone 'a] (zone.expired) b' not found" "$L [Zone] x[1]: [Zone] (proc.died) y" "no code at all" |
    alerts "" "a code that stands later in a line is not taken"
printf '%s\n' "$L [Frontend 0] (start.bind) x" "Jan  1 00:00:00 ns1 karidns-dbloader[7]: [DB] (db.signer.stuck) x" |
    alerts "now start.bind,now db.signer.stuck," "a router's prefix and the loader's lines"
printf '%s\n' "$L [AXFR] (xfr.failed) 1" "$L [AXFR] (xfr.failed) 2" | alerts "" "a repeat code twice: nothing yet"
printf '%s\n' "$L [AXFR] (xfr.failed) 1" "$L [AXFR] (xfr.failed) 2" "$L [AXFR] (xfr.failed) 3" "$L [AXFR] (xfr.failed) 4" |
    alerts "repeat xfr.failed," "the third time: one message, and no other in the window"
printf '%s\n' "$L [Zone] (zone.load.read) 1" "$L [Zone] (zone.load.read) 2" | alerts "today zone.load.read," "one message per code and window"
printf '%s\n' "$L [Zone] (zone.load.read) 1" "$L [Zone] (zone.load.read) 2" |
    alerts "today zone.load.read,today zone.load.read," "-w 0: every line" -w 0
for o in "-w 1h" "-n x"; do
    out=$(printf '%s\n' "$L [Zone] (zone.load.read) 1" | sh "$MON/karidns-alert.sh" -x "$T/hook.sh" $o 2>&1); _st=$?
    [ $_st = 64 ] && ok "$o: refused" || bad "$o: exit $_st, wanted 64" "$out"
done

echo "=== 3. karidns-textfile.sh ==="
printf '#!/bin/sh\necho "karidns_zones 2"\nexit ${STUB_EXIT:-0}\n' > "$T/stub"; chmod 755 "$T/stub"
KARICTL="$T/stub" sh "$MON/karidns-textfile.sh" "$T/k.prom" && grep -qx 'karidns_up 1' "$T/k.prom" && grep -qx 'karidns_zones 2' "$T/k.prom" &&
    ok "the counters and karidns_up 1" || bad "no counters" "$(cat "$T/k.prom")"
STUB_EXIT=1 KARICTL="$T/stub" sh "$MON/karidns-textfile.sh" "$T/k.prom" && grep -qx 'karidns_up 0' "$T/k.prom" && ! grep -q karidns_zones "$T/k.prom" &&
    ok "a failed karictl: karidns_up 0, nothing of a partial answer" || bad "wrong file after a failure" "$(cat "$T/k.prom")"
[ "$(ls "$T"/k.prom* | wc -l | tr -d ' ')" = 1 ] && ok "no temporary file is left" || bad "temporary files" "$(ls "$T")"

[ "$(uname -s)" = FreeBSD ] || { echo "(the server runs on FreeBSD only: part 4 is not run)"; finish; }
KARIDNS=${KARIDNS:-$ROOT/karidns}
case "$KARIDNS" in /*) ;; *) KARIDNS=$PWD/$KARIDNS ;; esac
[ -x "$KARIDNS" ] && [ -x "$ROOT/dag" ] && [ -x "$ROOT/karictl" ] || { echo "SKIP: $KARIDNS, dag or karictl is not built: part 4 is not run"; finish; }

echo "=== 4. two running servers ==="
PA=$(kari_port 0); PB=$(kari_port 1); PT=$(kari_port 2); DEAD=$(kari_port 3)
DAG="$ROOT/dag"; export DAG
U=""; [ "$(id -u)" = 0 ] && U='user "nobody"; group "nobody";'
SEC="bW9uaXRvcmluZy10ZXN0LWtleS0wMDAwMDAwMDAwMDA="
printf 'key "ctl" { algorithm hmac-sha256; secret "%s"; };\n' "$SEC" > "$T/ctl.key"; chmod 600 "$T/ctl.key"
zone() { printf '$TTL 300\n@ IN SOA ns1 hostmaster %s 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\nq IN TXT "say \\"hi\\" \\\\"\n' "$1"; }
zone 1 > "$T/a.zone"; zone 2 > "$T/b.zone"; zone 5 > "$T/s.zone"
SIGNED=""
if [ -x "$ROOT/karidns-signzone" ]; then
    mkdir "$T/keys"
    zsk=$("$ROOT/karidns-signzone" keygen -a ED25519 -K "$T/keys" signed.test)
    ksk=$("$ROOT/karidns-signzone" keygen -a ED25519 -f KSK -K "$T/keys" signed.test)
    cat "$T/keys/$zsk.key" "$T/keys/$ksk.key" >> "$T/s.zone"
    # signatures that end in 10 days
    (cd "$T" && "$ROOT/karidns-signzone" sign -o signed.test -K keys -d keys -e +864000 -f signed.zone s.zone "$zsk" "$ksk" > sign.log 2>&1) &&
        SIGNED="zone \"signed.test\" { type primary; file \"$T/signed.zone\"; };" || bad "signing failed" "$(cat "$T/sign.log")"
    # signatures that have ended
    (cd "$T" && "$ROOT/karidns-signzone" sign -P -o signed.test -K keys -d keys -s 20250101000000 -e 20250201000000 -f ended.zone s.zone "$zsk" "$ksk" > sign.log 2>&1) ||
        bad "signing with old dates failed" "$(cat "$T/sign.log")"
    # signatures that begin next year
    y=$(date -u +%Y)
    (cd "$T" && "$ROOT/karidns-signzone" sign -P -o signed.test -K keys -d keys -s $((y + 1))1231000000 -e $((y + 2))1231000000 -f early.zone s.zone "$zsk" "$ksk" > sign.log 2>&1) ||
        bad "signing with future dates failed" "$(cat "$T/sign.log")"
fi
TLS=""
if [ -x "$ROOT/karidns-tls" ] && command -v openssl > /dev/null 2>&1; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 15 \
        -subj /CN=ns.example.test -addext subjectAltName=DNS:ns.example.test,IP:127.0.0.1 > /dev/null 2>&1
    chmod 644 "$T/cert.pem" "$T/key.pem"
    cp "$ROOT/karidns-tls" "$T/karidns-tls" && chmod 755 "$T/karidns-tls"      # (a server started by root wants it to belong to root)
    TLS="listen-on port $PT tls \"t\" { 127.0.0.1; }; tls-proxy-path \"$T/karidns-tls\";"
fi
for s in a b; do
    [ $s = a ] && port=$PA extra=$TLS zfile=a.zone more=$SIGNED
    [ $s = b ] && port=$PB extra="" zfile=b.zone more=$(printf '%s' "$SIGNED" | sed 's/signed\.zone/ended.zone/')
    cat > "$T/$s.conf" <<EOC
options { $U listen-on port $port { 127.0.0.1; }; listen-on-v6 { none; }; $extra pid-file "$T/$s.pid"; };
control-channel { socket "$T/$s.sock"; algorithm hmac-sha256; secret "$SEC"; };
zone "example.test" { type primary; file "$T/$zfile"; };
$more
EOC
    [ $s = a ] && [ -n "$TLS" ] && printf 'tls "t" { cert-file "%s"; key-file "%s"; };\n' "$T/cert.pem" "$T/key.pem" >> "$T/$s.conf"
    chmod 644 "$T/$s.conf" "$T"/*.zone
    "$KARIDNS" -f -c "$T/$s.conf" > "$T/$s.log" 2>&1 &
done
answers() { [ "$("$ROOT/dag" "@127.0.0.1" -p "$1" www.example.test A +short +nohexdump +time=1 +tries=1 2>/dev/null)" = 192.0.2.10 ]; }
for port in $PA $PB; do
    _wa=0; while kari_poll _wa 150; do answers "$port" && break; sleep 0.1; _wa=$((_wa + 1)); done
    answers "$port" || bad "the server on port $port does not answer" "$(cat "$T/a.log" "$T/b.log")"
done

# probe EXPECTED-STATUS WHAT PATTERN ARGUMENTS...
probe() {
    _ps=$1 _pw=$2 _pp=$3; shift 3
    out=$(timeout 60 sh "$MON/karidns-probe.sh" "$@" 2>&1); _st=$?
    [ $_st = "$_ps" ] && printf '%s\n' "$out" | grep -q -- "$_pp" && ok "$_pw: $out" || bad "$_pw: exit $_st, wanted $_ps and '$_pp'" "$out"
}
A="127.0.0.1#$PA"; B="127.0.0.1#$PB"
probe 0 "answer" "^OK " answer -e 192.0.2.10 www.example.test A "$A" "$B"
probe 2 "another value" "not the expected value" answer -e 192.0.2.99 www.example.test A "$A"
probe 2 "a name of no zone" "REFUSED" answer www.nosuch.invalid A "$A"
probe 2 "no server" "no answer" answer www.example.test A "127.0.0.1#$DEAD"
probe 0 "a value with quotes and a backslash" "^OK " answer -e '"say \"hi\" \\"' q.example.test TXT "$A"
probe 2 "serials that differ" "the serials differ" serial example.test "$A" "$B"
probe 2 "one of two servers is down" "serial 1; .*no answer" serial example.test "$A" "127.0.0.1#$DEAD"
zone 1 > "$T/b.zone"; "$ROOT/karictl" -t 10 -s "$T/b.sock" -f "$T/ctl.key" reload > /dev/null 2>&1
probe 0 "equal serials" "serial 1" serial -w 5 example.test "$A" "$B"
probe 3 "usage" "usage" serial example.test
probe 3 "days that are no number" "usage" rrsig -W 7d example.test SOA "$A"
probe 2 "no signature" "no RRSIG" rrsig example.test SOA "$A"
if [ -n "$SIGNED" ]; then
    probe 0 "a signature with 10 days left" "^OK " rrsig -W 7 -C 3 signed.test SOA "$A"
    probe 1 "within the warning days" "^WARNING .*within 20 days" rrsig -W 20 -C 3 signed.test SOA "$A"
    probe 2 "within the critical days" "^CRITICAL .*within 20 days" rrsig -W 30 -C 20 signed.test SOA "$A"
    probe 2 "a signature that has ended" "^CRITICAL .*EXPIRED 20250201000000" rrsig signed.test SOA "$B"
    cp "$T/early.zone" "$T/ended.zone"; "$ROOT/karictl" -t 10 -s "$T/b.sock" -f "$T/ctl.key" reload > /dev/null 2>&1
    probe 2 "a signature that is not valid yet" "^CRITICAL .*NOT YET VALID" rrsig signed.test SOA "$B"
    mkdir "$T/bin"; printf '#!/bin/sh\n[ "$1" = +%%s ] && exec /bin/date "$@"\nexit 1\n' > "$T/bin/date"; chmod 755 "$T/bin/date"
    OLDPATH=$PATH; PATH=$T/bin:$PATH; probe 3 "a date(1) that fails" "^UNKNOWN date" rrsig signed.test SOA "$B"; PATH=$OLDPATH
else
    echo "  (rrsig with a signed zone is not run: no karidns-signzone)"
fi
if [ -n "$TLS" ]; then
    T8="127.0.0.1#$PT"
    probe 0 "a certificate with 15 days left" "^OK " cert -W 7 -C 3 -a "$T/cert.pem" -n ns.example.test -z example.test "$T8"
    probe 1 "within the warning days" "^WARNING .*within 21 days" cert -a "$T/cert.pem" -n ns.example.test -z example.test "$T8"
    probe 2 "within the critical days" "^CRITICAL .*within 20 days" cert -W 30 -C 20 -a "$T/cert.pem" -n ns.example.test -z example.test "$T8"
    probe 2 "another name" "checked certificate failed" cert -a "$T/cert.pem" -n other.example.test -z example.test "$T8"
    probe 2 "no TLS there" "no certificate" cert -n ns.example.test -z example.test "127.0.0.1#$DEAD"
    # a server that takes the connection and says nothing: the probe ends by itself
    perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 0, Listen => 5) or die; open(P, ">", "$ARGV[0].n"); print P $s->sockport; close P; rename "$ARGV[0].n", $ARGV[0]; push @k, $c while $c = $s->accept' "$T/silent" & SILENT=$!
    _wa=0; while kari_poll _wa 100; do [ -s "$T/silent" ] && break; sleep 0.1; _wa=$((_wa + 1)); done
    probe 2 "a silent server" "no certificate" cert -n ns.example.test -z example.test "127.0.0.1#$(cat "$T/silent")"
    kill "$SILENT" 2>/dev/null
else
    echo "  (cert is not run: no karidns-tls or openssl)"
fi
KARICTL="$ROOT/karictl" sh "$MON/karidns-textfile.sh" "$T/r.prom" -s "$T/a.sock" -c "$T/ctl.key" &&
    grep -qx 'karidns_up 1' "$T/r.prom" && grep -q '^karidns_zone_serial{zone="example.test."' "$T/r.prom" &&
    ok "karidns-textfile.sh with karictl: $(grep -c . "$T/r.prom") lines" || bad "no counters from the server" "$(head "$T/r.prom")"
finish

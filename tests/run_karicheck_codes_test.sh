#!/bin/sh
# run_karicheck_codes_test.sh - the message codes of karicheck (dns_diag_codes.h): the table, the docs list, and that every code is printed.
#
#   1. The table follows its rules and the list in docs/karicheck.md is the one generated from it (tests/check_diag_codes.pl).
#   2. Every code that is not retired is printed by some test: karicheck appends the code of every message to the file named by
#      KARICHECK_CODE_LOG, and this test collects them from (the log exists only in the test builds karicheck-codelog and
#      test_coverage_sweep_tools-codelog, made with -DKARIDNS_DIAG_CODELOG; the shipped karicheck has no such code)
#        - the karicheck tests that exist (run_karicheck_*.sh, which print the findings they look for in text mode),
#        - the fixtures below, one per code that those tests do not reach (each is also checked in the JSON document), and
#        - test_coverage_sweep_tools-codelog when it is built (the zone checks fed with hand-made zones: the records no zone file can hold).
#      A code that is in none of them and not in the lists of exceptions fails the test.
#
# The exceptions are the codes no run can print: out of memory, a failing system call, a setting of the machine karicheck runs on, the
# check that only a reconfig of a running karidns makes, and the defensive checks the configuration parser makes unreachable.  Codes
# that only a run by root prints are required when this test runs as root.
#
# SKIP (exit 0, with the reason) without karicheck or perl.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1

KC=${KC:-$ROOT/karicheck-codelog}
LOADER=${LOADER:-$ROOT/karidns-dbloader}
JC="perl $ROOT/tests/lib/json_check.pl"
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karicheck_codes.XXXXXX") || exit 1
chmod 755 "$T"
trap 'if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"; fi' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
trap 'exit 129' HUP
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -${BADLINES:-12} | sed 's/^/         /'; }
IS_ROOT=0; [ "$(id -u)" = "0" ] && IS_ROOT=1
LOG=$T/codes.log
: > "$LOG"
export KARICHECK_CODE_LOG=$LOG

# ---------------------------------------------------------------- 1. the table and the docs
echo "== the table and the documentation"
if perl tests/check_diag_codes.pl --check-table; then ok "dns_diag_codes.h follows its rules"; else bad "dns_diag_codes.h breaks a rule"; fi
if perl tests/check_diag_codes.pl --check-docs; then ok "docs/karicheck.md lists the codes of the table"; else bad "docs/karicheck.md is not the list generated from the table"; fi

if [ ! -x "$KC" ]; then
    echo "SKIP: $KC is not built (make karicheck-codelog): the codes the tests print are not collected"
    [ "$FAILS" -eq 0 ] && exit 0 || exit 1
fi

# ---------------------------------------------------------------- 2. the fixtures
echo "== fixtures for the codes the other tests do not print"
OUT=$T/o.json
# fx CODE DESC ARGS...: karicheck --json ARGS must have a message with CODE
JSONOK=1; perl -MJSON::PP -e 1 2>/dev/null || JSONOK=0
fx() {
    code=$1; shift
    if [ $JSONOK = 0 ]; then "$KC" "$@" > /dev/null 2>&1 < /dev/null; return; fi
    "$KC" --json "$@" > "$OUT" 2> /dev/null < /dev/null
    if $JC "$OUT" has "$code"; then ok "$code"; else bad "$code: not in the document of: karicheck --json $*" "$($JC "$OUT" get 'messages.*.code' | tr '\n' ' ')"; fi
    # 0.7: each message once, and no syslog line of the parsers (tools/admin/karicheck.c drops them; tests/check_log_twins.pl)
    if ! perl -MJSON::PP -e 'local $/; my $d = JSON::PP->new->decode(<STDIN>); my %s;
            for my $m (@{$d->{messages}}) { my $t = $m->{text} // ""; exit 1 if $t =~ /^\[[A-Za-z0-9]+\] / || $s{$t}++ } exit 0' < "$OUT"; then
        bad "$code: a message is in the document twice, or a syslog line is: karicheck --json $*" "$($JC "$OUT" get 'messages.*.text')"
    fi
}
cfix() {            # cfix CODE 'configuration text' [command]
    printf '%s\n' "$2" > "$T/f.conf"
    fx "$1" "${3:-conf}" "$T/f.conf"
}
zfix() {            # zfix CODE ORIGIN 'options' 'zone lines'
    printf '$ORIGIN %s.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n%s\n' "$2" "$4" > "$T/$2.zone"
    printf 'options { %s };\nzone "%s" { type master; file "%s/%s.zone"; };\n' "$3" "$2" "$T" "$2" > "$T/$2.conf"
    fx "$1" zone "$2" "$T/$2.conf"
}
SEC=c2VjcmV0c2VjcmV0
LONGSEC=$(printf 'QUJD%.0s' $(seq 1 700))

# configuration parser
cfix conf.acl.duplicate 'acl "a" { 192.0.2.1; }; acl "a" { 192.0.2.2; };'
cfix conf.acl.entry 'options { ecs-trusted-resolvers { localnets-x; }; };'
cfix conf.acl.list 'options { allow-transfer { nosuchacl; }; };'
cfix conf.alias-resolver 'options { alias-resolver { 999.1.1.1; }; };'
cfix conf.alias-max-refresh-time 'options { alias-max-refresh-time 2d; };'
cfix conf.option.bind-unimplemented 'options { rfc2308-type1 yes; };'
cfix conf.cookie.secret 'options { cookie-secret "xyz"; };'
cfix conf.cookie.secret-count 'options { cookie-secret "00112233445566778899aabbccddee00"; cookie-secret "00112233445566778899aabbccddee01"; cookie-secret "00112233445566778899aabbccddee02"; cookie-secret "00112233445566778899aabbccddee03"; cookie-secret "00112233445566778899aabbccddee04"; };'
cfix conf.cookie.algorithm 'options { cookie-algorithm aes; };'
cfix conf.query-log.max-qps 'options { query-log-max-qps abc; };'
cfix conf.query-log.buffer-size 'options { query-log-buffer-size 1000; };'
cfix conf.minimal-any-ttl 'options { minimal-any-ttl abc; };'
cfix conf.alerts.option 'options { alerts { qps-over 5; }; };'
cfix conf.alerts.range 'options { alerts { interval 5; }; };'
cfix conf.alerts.empty 'options { alerts { }; };'
cfix conf.wire-cache.max-records 'options { wire-cache-max-records abc; };'
cfix conf.acl.transfer-tls-open 'zone "a.test" { type master; file "/x"; allow-transfer transport tls { any; }; };'
cfix conf.acl.transfer-tls-members 'options { allow-transfer transport tls { any; }; catalog-zones { zone "c.test"; }; }; zone "c.test" { type slave; masters { 192.0.2.1; }; file "/x"; allow-transfer { none; }; };'
cfix conf.acl.transfer-tls-unsigned "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; zone \"a.test\" { type master; file \"/x\"; allow-transfer transport tls { 192.0.2.1; key \"k\"; }; };"
cfix conf.acl.transfer-tls-anywhere "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; options { allow-transfer transport tls { key \"k\"; }; };"
cfix conf.acl.transfer-listener 'options { port 53; }; view "v" { match-clients { any; }; allow-transfer port 5300 { any; }; };'
cfix conf.acl.transfer-order "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; zone \"a.test\" { type master; file \"/x\"; allow-transfer { 192.0.2.1; key \"k\"; }; };"
cfix conf.acl.update-order "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; zone \"a.test\" { type master; file \"/x\"; allow-update { !192.0.2.9; key \"k\"; }; };"
cfix conf.transfers-per-ns-zero 'options { transfers-per-ns 0; };'
cfix conf.tsig.algorithm "key \"k\" { algorithm hmac-foo; secret \"$SEC\"; };"
cfix conf.tsig.algorithm-deprecated "key \"k\" { algorithm hmac-sha1; secret \"$SEC\"; };"
cfix io.read "include \"$T/no-such-include.conf\";"
cfix conf.tsig.secret-length "key \"k\" { algorithm hmac-sha256; secret \"$LONGSEC\"; };"
cfix conf.key.duplicate "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; };"
cfix conf.key.view-clash "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; view \"v\" { key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; };"
cfix conf.view.duplicate 'view "v" { match-clients { any; }; }; view "v" { match-clients { any; }; };'
cfix conf.view.key-duplicate "view \"v\" { key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; };"
cfix conf.view.name-length "view \"$(printf 'a%.0s' $(seq 1 250))\" { match-clients { any; }; };"
cfix conf.view.name-reserved 'view "_karidns-xfr" { match-clients { any; }; };'
cfix conf.server.key-unknown 'server 192.0.2.1 { keys "nosuchkey"; };'
cfix conf.zone.file-format 'zone "a.test" { type master; file "/x"; file-format foo; };'
# DNS over TLS (0.8 A3): the files of a tls statement; the expired certificate is a fixed one (2020), its key is not here
cat > "$T/expired.crt" <<'PEM'
-----BEGIN CERTIFICATE-----
MIIBkzCCATmgAwIBAgIUEX1/tKnZyeO49ER4UuJA7aoCkBwwCgYIKoZIzj0EAwIw
HzEdMBsGA1UEAwwUZXhwaXJlZC5leGFtcGxlLnRlc3QwHhcNMjAwMTAxMDAwMDAw
WhcNMjAwMTAyMDAwMDAwWjAfMR0wGwYDVQQDDBRleHBpcmVkLmV4YW1wbGUudGVz
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFrG1r9hOsLH2e3j+p/A9yUhwRLv
B0QpUSLy/axyrtO6cE15FRMWygUVuONDu/hGpifDFlAwOdabICFHFrGMiDCjUzBR
MB0GA1UdDgQWBBRwZFa4CqbXgh0pjn+EvRbPnGkVfTAfBgNVHSMEGDAWgBRwZFa4
CqbXgh0pjn+EvRbPnGkVfTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gA
MEUCIFCtR/ii6NCSeS0QR9mZApPXYsUi4IcKKmSIEYjpK1F+AiEAtq5AzNUUpSxk
RN8Dmuguowx3ZPY0M1c4Ed65Mk1RU24=
-----END CERTIFICATE-----
PEM
openssl ecparam -name prime256v1 -genkey -noout -out "$T/other.key" 2>/dev/null
chmod 600 "$T/other.key"
cfix conf.tls.file "tls t { cert-file \"$T/no-such.crt\"; key-file \"$T/other.key\"; };"
cfix conf.tls.key-mismatch "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; };"
cfix conf.tls.ciphers 'tls t { ciphers "NOSUCH"; };'
cfix conf.tls.expired "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; };"
cfix conf.tls.program "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; }; options { bind-address { 127.0.0.1; }; listen-on tls t { any; }; tls-proxy-path \"$T/no-such-program\"; };"
(ulimit -n 300; cfix conf.tls.clients "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; }; options { bind-address { 127.0.0.1; }; listen-on tls t { any; }; tls-clients 1000; tls-proxy-path \"$T/no-such-program\"; };")
# the files of a statement that no listener uses: a warning, as named-checkconf says nothing of them; its ciphers: an error, as there
tlsx() {            # tlsx RC LEVEL CODE DESC 'configuration'
    printf '%s\n' "$5" > "$T/f.conf"
    _o=$("$KC" conf "$T/f.conf" 2>&1 < /dev/null); _rc=$?
    [ $JSONOK = 0 ] || "$KC" --json conf "$T/f.conf" > "$OUT" 2> /dev/null < /dev/null
    if [ $_rc -eq "$1" ] && { [ $JSONOK = 0 ] || perl -MJSON::PP -e 'local $/; my $d = JSON::PP->new->decode(<STDIN>); my @m = grep { ($_->{code} // "") eq $ARGV[0] } @{$d->{messages}};
            exit(@m && !(grep { $_->{severity} ne $ARGV[1] } @m) ? 0 : 1)' "$3" "$2" < "$OUT"; }; then ok "$4"; else bad "$4 (exit status $_rc)" "$_o"; fi
}
LSN='options { listen-on port 8853 tls t { 127.0.0.1; }; tls-proxy-path "/usr/bin/true"; };'
tlsx 0 warning conf.tls.file "a missing certificate of a tls statement that is not used" "tls t { cert-file \"$T/no-such.crt\"; key-file \"$T/other.key\"; };"
tlsx 0 warning conf.tls.file "a missing key of a tls statement that is not used" "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/no-such.key\"; };"
tlsx 0 warning conf.tls.key-mismatch "the wrong key of a tls statement that is not used" "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; };"
tlsx 1 error conf.tls.ciphers "the ciphers of a tls statement that is not used" 'tls t { ciphers "NOSUCH"; };'
tlsx 1 error conf.tls.file "a missing certificate of a listener" "tls t { cert-file \"$T/no-such.crt\"; key-file \"$T/other.key\"; }; $LSN"
tlsx 1 error conf.tls.key-mismatch "the wrong key of a listener" "tls t { cert-file \"$T/expired.crt\"; key-file \"$T/other.key\"; }; $LSN"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=ns1.example.test -keyout "$T/good.key" -out "$T/good.crt" 2>/dev/null
cfix conf.transfers-out-tls "tls t { cert-file \"$T/good.crt\"; key-file \"$T/good.key\"; }; options { transfers-out 33; listen-on port 8853 tls t { 127.0.0.1; }; tls-proxy-path \"/usr/bin/true\"; };"
MTLS="key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; tls t { cert-file \"$T/good.crt\"; key-file \"$T/good.key\"; ca-file \"$T/good.crt\";"
cfix conf.tls.tickets "$MTLS session-tickets yes; }; $LSN"
cfix conf.acl.transfer-tls-cert "$MTLS }; $LSN zone \"a.test\" { type master; file \"/x\"; allow-transfer transport tls { any; }; };"
# neither is said when it does not hold
printf '%s\n' "$MTLS }; $LSN zone \"a.test\" { type master; file \"/x\"; allow-transfer transport tls { key \"k\"; }; };" > "$T/f.conf"
"$KC" conf "$T/f.conf" 2>&1 < /dev/null | grep -q 'session-tickets\|client certificate is enough' && bad "a note about tickets or certificates that does not hold" || ok "no note about tickets that nobody asked for, nor about a list with a key"
cfix conf.acl.transfer-tls12 "key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; tls t { cert-file \"$T/good.crt\"; key-file \"$T/good.key\"; protocols { TLSv1.2; }; }; $LSN zone \"a.test\" { type master; file \"/x\"; allow-transfer port 8853 transport tls { key \"k\"; }; };"
# primaries and NOTIFY targets with a tls (0.8 A3): RFC 9103 section 11 wants one policy for all primaries; NOTIFY to the NS hosts goes out in clear text beside `also-notify ... tls`
SK="key \"k\" { algorithm hmac-sha256; secret \"$SEC\"; }; options { tls-proxy-path \"/usr/bin/true\"; };"
cfix conf.tls.peers-mixed "$SK zone \"a.test\" { type secondary; primaries { 192.0.2.1 key k tls ephemeral; 192.0.2.2; }; };"
cfix conf.tls.peers-unsigned "$SK zone \"a.test\" { type secondary; primaries { 192.0.2.1 tls ephemeral; }; };"
cfix conf.tls.notify-clear "$SK zone \"a.test\" { type primary; file \"/x\"; also-notify { 192.0.2.1 key k tls ephemeral; }; };"
cfix conf.transfers-in-tls "$SK options { transfers-in 33; }; zone \"a.test\" { type secondary; primaries { 192.0.2.1 key k tls ephemeral; }; };"
tlsx 0 warning conf.tls.file "a ca-file that is missing, of a statement that primaries name (the server runs without them)" "$SK tls t { ca-file \"$T/no-such.crt\"; }; zone \"a.test\" { type secondary; primaries { 192.0.2.1 key k tls t; }; };"
tlsx 0 warning conf.tls.file "a ca-file that is missing, of a statement that nobody names" "tls t { ca-file \"$T/no-such.crt\"; };"
# a tls that verifies nothing is no finding (as in BIND 9.20); one with a key, one policy and notify explicit has none at all
printf '%s\n' "$SK tls t { }; zone \"a.test\" { type secondary; primaries { 192.0.2.1 key k tls t; 192.0.2.2 key k tls ephemeral; }; }; zone \"b.test\" { type primary; file \"$T/good.zone\"; notify explicit; also-notify { 192.0.2.1 key k tls t; }; };" > "$T/f.conf"
printf '$TTL 300\n@ IN SOA ns1 h 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' > "$T/good.zone"
_o=$("$KC" conf "$T/f.conf" 2>&1 < /dev/null); printf '%s\n' "$_o" | grep -qi "tls\|verif" && bad "a finding about a tls that verifies nothing" "$_o" || ok "no finding about a tls that verifies nothing"
cfix conf.zone.name 'zone "a..b" { type master; file "/x"; };'
cfix conf.zone.type-resolver 'zone "a.test" { type stub; file "/x"; };'
cfix conf.zone.type-unknown 'zone "a.test" { type bogus; file "/x"; };'
cfix conf.zone.update-on-secondary 'zone "a.test" { type slave; masters { 192.0.2.1; }; allow-update { 192.0.2.5; }; };'
cfix conf.zone.refresh-range 'zone "a.test" { type slave; masters { 192.0.2.1; }; min-refresh-time 500; max-refresh-time 100; min-retry-time 500; max-retry-time 100; };'
cfix conf.zone.retry-range 'zone "a.test" { type slave; masters { 192.0.2.1; }; min-refresh-time 500; max-refresh-time 100; min-retry-time 500; max-retry-time 100; };'
cfix conf.zone.secondary-options-on-primary 'zone "a.test" { type master; file "/x"; min-refresh-time 100; };'
cfix conf.zone.multi-master 'zone "a.test" { type slave; masters { 192.0.2.1; }; multi-master yes; };'
cfix conf.zone.tsig-key-undefined 'zone "a.test" { type master; file "/x"; tsig-key "nokey"; };'
cfix conf.zone.forward-loop 'zone "f.test" { type forward; forwarders { 0.0.0.0; }; };'
cfix conf.warning 'view "v1" { match-clients { any; }; server 192.0.2.1 { padding 600; }; zone "a.test" { type master; file "/x"; }; }; server 192.0.2.2 { };'
cfix conf.view.servers-override 'view "v1" { match-clients { any; }; server 192.0.2.1 { bogus no; }; zone "a.test" { type master; file "/x"; }; }; server 192.0.2.2 { };'
cfix conf.notify 'options { also-notify { 999.1.1.1; }; };'
cfix conf.directory.access 'options { directory "/nonexistent-dir-xyz"; };'
cfix conf.directory.not-dir 'options { directory "/dev/null"; };'
mkdir "$T/cwd"
( cd "$T/cwd" && mkdir sub && printf 'options { directory "sub"; };\n' > f.conf && "$KC" --json conf f.conf > "$OUT" 2>/dev/null </dev/null; $JC "$OUT" has conf.directory.relative ) && ok conf.directory.relative || bad "conf.directory.relative"
cfix conf.identity.root 'options { user "toor"; };'
cfix conf.control-key.tsig "key \"tk\" { algorithm hmac-sha256; secret \"$SEC\"; };
control-channel { socket \"$T/x.sock\"; secret \"ZGlmZmVyZW50c2VjcmV0MTIz\"; keys { \"tk\"; }; };
zone \"a.test\" { type master; file \"/x\"; allow-transfer { key \"tk\"; }; };"
# more than KARIDNS_XFR_SOURCES_MAX (128) distinct source addresses
i=1; : > "$T/xfr.conf"
while [ $i -le 130 ]; do
    printf 'zone "z%d.test" { type slave; masters { 192.0.2.1; }; transfer-source 10.0.%d.%d; };\n' $i $((i / 250)) $((i % 250 + 1)) >> "$T/xfr.conf"
    i=$((i + 1))
done
fx conf.xfr-source.limit conf "$T/xfr.conf"
# more than 256 program zones (0.6.2: the plugin supervisor has room for 256)
i=1; printf 'options { allow-program-zones yes; program-zone-mode free; };\n' > "$T/prog.conf"
while [ $i -le 257 ]; do
    printf 'zone "p%d.test" { type program; program "/bin/sh"; };\n' $i >> "$T/prog.conf"
    i=$((i + 1))
done
fx conf.zone.program-count conf "$T/prog.conf"
# 0.8 A2: program-zone-mode guarded (the default) needs a user of its own for each plugin: not written, the user of options, an account this host does not have
cfix conf.zone.program-user-unset 'options { allow-program-zones yes; }; zone "p.test" { type program; program "/bin/sh"; };'
cfix conf.zone.program-user-same 'options { user "nobody"; allow-program-zones yes; }; zone "p.test" { type program; program "/bin/sh"; program-user "nobody"; };'
cfix conf.zone.program-user-unknown 'options { allow-program-zones yes; }; zone "p.test" { type program; program "/bin/sh"; program-user "no-such-user-karidns-test"; };'
# a system account that other programs run as (the check is by name: the account need not exist on this host)
cfix conf.zone.program-user-shared 'options { allow-program-zones yes; }; zone "p.test" { type program; program "/bin/sh"; program-user "www"; };'
# 0.8 B1: the remote control channel.  /usr/bin/true passes every check that needs no OpenSSL, /usr/bin/false fails its "self-test"
RCF="ctrl-path \"/usr/bin/true\"; tx-path \"/usr/bin/true\"; state-dir \"$T/rc-no-such\"; admin-socket \"$T/rc-no-such/a.sock\";"
RCU='listen-on { 127.0.0.1; }; user "nobody"; tx-user "daemon";'
cfix conf.remote-control.placement "remote-control { $RCU };"
cfix conf.remote-control.user "options { remote-control { listen-on { 127.0.0.1; }; user \"no-such-user-karidns-test\"; tx-user \"daemon\"; $RCF }; };"
cfix conf.remote-control.program "options { remote-control { $RCU ctrl-path \"$T/no-such-program\"; }; };"
cfix conf.remote-control.self-test "options { remote-control { $RCU ctrl-path \"/usr/bin/false\"; tx-path \"/usr/bin/true\"; }; };"
cfix conf.remote-control.directory "options { remote-control { $RCU $RCF }; };"
cfix conf.remote-control.ceiling "options { remote-control { $RCU $RCF permissions-ceiling { read; reload; }; }; };"
cfix conf.remote-control.allow-from "options { remote-control { $RCU $RCF }; };"
cfix conf.remote-control.rate "options { remote-control { $RCU $RCF bulk-rate-limit 2G; }; };"
if [ $IS_ROOT = 1 ]; then      # nobody to run the self-test as
    cfix conf.remote-control.not-run "options { remote-control { listen-on { 127.0.0.1; }; user \"no-such-user-karidns-test\"; tx-user \"daemon\"; $RCF }; };"
else                           # a directory that this user cannot look into
    mkdir -p "$T/rc-closed/state"; chmod 000 "$T/rc-closed"
    cfix conf.remote-control.not-run "options { remote-control { $RCU ctrl-path \"/usr/bin/true\"; tx-path \"/usr/bin/true\"; state-dir \"$T/rc-closed/state\"; }; };"
    chmod 755 "$T/rc-closed"
fi
# the list of source addresses (karidns.conf.sample used to print it with its notify-source; the sample no longer sets one, review karidns.conf.sample [6])
cfix conf.xfr-source.list 'options { notify-source 192.0.2.1; transfer-source 192.0.2.2; };'

# the database block of the configuration
ME=$(id -un)
DBD=$T/dbd; mkdir "$DBD"; chmod 755 "$DBD"
printf '#!/bin/sh\nexit 1\n' > "$DBD/noanswer"; chmod 755 "$DBD/noanswer"
[ $IS_ROOT = 1 ] && chown 0:0 "$DBD/noanswer"
LU=$ME; [ $IS_ROOT = 1 ] && LU=${KARIDNS_TEST_LOADER_USER:-${SUDO_USER:-nobody}}
dbconf() {          # dbconf EXTRA [LOADER-PATH [LOADER-USER]]
    printf 'options {\n  user "%s";\n  database { driver sqlite3; database-file "%s/x.db"; loader-user "%s"; loader-path "%s"; %s };\n};\n' "$LU" "$DBD" "${3:-$LU}" "${2:-$DBD/noanswer}" "$1" > "$T/f.conf"
}
dbconf 'acl-ceiling { 192.0.2.0/24; }; acl-ceiling-match all;'; fx conf.database.acl-ceiling-match conf "$T/f.conf"
dbconf 'loader-state-file "'"$DBD"'/state"; warm-before-serve 5; memory-limit unlimited;'; fx conf.database.state-file conf "$T/f.conf"; fx conf.database.warm conf "$T/f.conf"
dbconf ''; fx conf.database.loader-answer conf "$T/f.conf"
# 0.7.x: memory-limit 5% of 1 GB (KARIDNS_TEST_PHYSMEM stands in for the RAM of this host) is 51M, below the 64M the server uses at the least
dbconf 'memory-limit 5%;'; export KARIDNS_TEST_PHYSMEM=1073741824; fx conf.database.memory-pct conf "$T/f.conf"; unset KARIDNS_TEST_PHYSMEM
dbconf '' "$DBD/noanswer" root; fx conf.database.identity-root conf "$T/f.conf"

# zone checks
printf '$ORIGIN nottl.test.\nns1 IN A 192.0.2.1\n@ 300 IN SOA ns1 h 1 7200 3600 1209600 300\n@ 300 IN NS ns1\n' > "$T/nottl.zone"
fx zone.ttl.missing zone nottl.test "$T/nottl.zone"
: > "$T/zero.zone"
fx zone.empty zone zero.test "$T/zero.zone"
zfix zone.limits lim.test 'max-records 2;' ''
# settings above 32 KiB: the zone has no content id
printf 'options { };\nzone "lim.test" { type master; file "%s/lim.test.zone"; allow-transfer { %s }; };\n' "$T" "$(awk 'BEGIN { for (i = 0; i < 3000; i++) printf "10.0.%d.%d; ", int(i / 250), i % 250 }')" > "$T/cid.conf"
fx zone.content-id zone --content-id lim.test "$T/cid.conf"
printf 'key "k" { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0"; };\nzone "lim.test" { type master; file "%s/lim.test.zone"; allow-transfer { !key "k"; any; }; };\n' "$T" > "$T/cidacl.conf"
fx zone.content-id-acl zone --content-id lim.test "$T/cidacl.conf"
zfix zone.pdns-types pd.test '' 'www ALIAS target.test.
www A 192.0.2.5'
zfix zone.svcb.alias-params sva.test '' 'x SVCB 0 h.example. alpn=h2'
# the rules of the RFCs that BIND 9.20 does not apply (the zone loads): warnings
zfix zone.svcb.param-value svv.test '' 'x HTTPS 1 . key8=1'
zfix zone.caa.tag-length cal.test '' 'x CAA 0 abcdefghijklmnop "v"'
# an NSEC3 whose owner is no base32hex hash (BIND 9.20 checkowner_nsec3(): bad owner name)
zfix zone.nsec3.owner n3o.test '' 'zzzz NSEC3 1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A'
zfix zone.svcb.dns-params svd.test '' '_dns SVCB 1 h.example. alpn=h2'
zfix zone.deleg.rdata dgr.test '' 'x DELEG server-ipv4=192.0.2'
zfix zone.deleg.keys dgk.test '' 'x DELEG mandatory=server-ipv6 server-ipv4=192.0.2.1'
zfix zone.deleg.no-server dgn.test '' 'x DELEG key65280=a'
zfix zone.deleg.place dgp.test '' '@ DELEG server-ipv4=192.0.2.1'
DGK="@ DNSKEY 256 3 13 $(printf 'A%.0s' $(seq 1 86))=="      # (no key of anybody: the zone counts as signed)
zfix zone.deleg.unsigned dgu.test '' "$DGK
x DELEG server-ipv4=192.0.2.1"
zfix zone.deleg.adt dga.test '' "$DGK
x DELEG server-ipv4=192.0.2.1"
ZM='AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899'
zfix zone.zonemd.mismatch zm.test '' "@ ZONEMD 1 1 1 $ZM"
zfix zone.zonemd.duplicate zmd.test '' "@ ZONEMD 1 1 1 $ZM
@ ZONEMD 1 1 1 $ZM"
# (zone.zonemd.hash-invalid, zone.zonemd.scheme-invalid and zone.csync.type-unknown: a text line with such a value is a parse error since 0.7, zone.rdata.unencodable; the sweep test makes the records)
zfix zone.wildcard.non-terminal ck.test 'check-dup-records warn; check-wildcard yes; check-mx warn; check-names primary warn;' 'dup A 192.0.2.9
dup A 192.0.2.9
a.*.w A 192.0.2.8
@ MX 10 192.0.2.9.
@ MX 20 bad_name.ck.test.'
fx zone.dup-records zone ck.test "$T/ck.test.conf"
fx zone.mx.address zone ck.test "$T/ck.test.conf"
fx zone.names.target zone ck.test "$T/ck.test.conf"
zfix zone.mx.address chk.test 'check-mx warn;' '@ MX 10 192.0.2.9.
sub NS 192.0.2.9
spf SPF "v=spf1 -all"'
fx zone.ns.address zone -n warn chk.test "$T/chk.test.conf"
fx zone.spf.no-txt zone -T warn chk.test "$T/chk.test.conf"
# a tinydns file with a record that no zone of the view owns
printf '=host.other.test:192.0.2.9:300\n' > "$T/tiny.data"
printf 'zone "tiny.test" { type master; file "%s/tiny.data"; file-format tinydns; };\n' "$T" > "$T/tiny.conf"
fx zone.tinydns.out-of-zone zones "$T/tiny.conf"
# tfix CODE 'data line' 'reason': a tinydns data file whose line 2 the parser refuses for a cause a zone check has a code for.  The error
# carries that code, not zone.syntax; the file is still refused (exit status 1, the reason and line 2 in the text).
tfix() {
    printf 'Ztd.test:ns1.td.test.:h.td.test.:1\n%s\n' "$2" > "$T/td.data"
    printf 'zone "td.test" { type master; file "%s/td.data"; file-format tinydns; };\n' "$T" > "$T/td.conf"
    fx "$1" zone td.test "$T/td.conf"
    [ $JSONOK = 0 ] || [ "$1" = zone.syntax ] || ! $JC "$OUT" has zone.syntax || bad "$1: the error is also zone.syntax" "$($JC "$OUT" get 'messages.*.code' | tr '\n' ' ')"
    [ $JSONOK = 0 ] || perl -MJSON::PP -e 'local $/; my $d = JSON::PP->new->decode(<STDIN>);
            exit !grep { $_->{code} eq $ARGV[0] && ($_->{line} // 0) == 2 } @{$d->{messages}}' "$1" < "$OUT" ||
        bad "$1: no $1 message about line 2" "$($JC "$OUT" get 'messages.*.line' | tr '\n' ' ')"
    "$KC" zone td.test "$T/td.conf" > "$T/td.out" 2>&1 < /dev/null
    rc=$?
    if [ $rc = 1 ] && grep -q "Syntax error in $T/td.data at line 2" "$T/td.out" && grep -qF "Reason: $3" "$T/td.out"; then ok "$1: the line is refused (exit status 1, the reason)"
    else bad "$1: exit status $rc, or no line 2 / reason '$3' in" "$(cat "$T/td.out")"; fi
}
tfix zone.tinydns.ipv6-hex '3h.td.test:20010db80000000000000000000000zz:300' 'Invalid IPv6 address in tinydns record (expected 32 hexadecimal digits without colons)'
tfix zone.tinydns.ipv6-hex '6h.td.test:20010db801:300' 'Invalid IPv6 address in tinydns record (expected 32 hexadecimal digits without colons)'
tfix zone.location.prefix '%ab:192.0.2/33' 'Invalid location prefix length (expected /0 to /32)'
tfix zone.srv.port-range 'S_sip._udp.td.test::sip.td.test:70000:0:0:300' 'Invalid SRV port in tinydns record (expected 0-65535)'
tfix zone.srv.weight-range 'S_sip._udp.td.test::sip.td.test:5060:70000:0:300' 'Invalid SRV weight in tinydns record (expected 0-65535)'
tfix zone.srv.priority-range 'S_sip._udp.td.test::sip.td.test:5060:0:x:300' 'Invalid SRV priority in tinydns record (expected 0-65535)'
tfix zone.naptr.order-range 'Ntd.test:70000:10:u:E2U+sip:!x!y!:.:300' 'Invalid NAPTR order in tinydns record (expected 0-65535)'
tfix zone.naptr.preference-range 'Ntd.test:10:70000:u:E2U+sip:!x!y!:.:300' 'Invalid NAPTR preference in tinydns record (expected 0-65535)'
tfix zone.sshfp.algorithm-range '_h.td.test:256:2:0123:300' 'Invalid SSHFP algorithm in tinydns record (expected 0-255)'
tfix zone.sshfp.fptype-range '_h.td.test:4:256:0123:300' 'Invalid SSHFP fingerprint type in tinydns record (expected 0-255)'
tfix zone.sshfp.fingerprint-hex '_h.td.test:4:2:012:300' 'Invalid SSHFP fingerprint in tinydns record (expected an even number of hexadecimal digits)'
# ... and a cause no zone check has a code for stays zone.syntax
tfix zone.syntax '+h.td.test:999.1.1.1:300' 'Invalid IPv4 address in tinydns record (expected four decimal octets 0-255, e.g. 192.0.2.1)'
# a tinydns SOA whose countdown time stamp is over (TTL 0, TAI64 4000000000000001 = 1970-01-01 00:00:01 UTC): tinydns serves it to no client
# and karicheck warns.  A real data file reaches this zone check; it was listed as sweep-only because no fixture had made one.
printf 'Ztd.test:ns1.td.test.:h.td.test.:1:16384:2048:1048576:2560:0:4000000000000001\n&td.test::ns1.td.test.:300\n+ns1.td.test:192.0.2.1:300\n' > "$T/td.data"
fx zone.soa.expired zone td.test "$T/td.conf"
# a zone file with a NUL byte (review Z-2: the rest of the file went unchecked); zone.tinydns.skipped is retired (such a line is an error)
printf '$ORIGIN nul.test.\n$TTL 300\n@ IN SOA ns1 h 1 7200 3600 1209600 300\n\000www IN A 192.0.2.1\n' > "$T/nul.zone"
fx io.nul-byte zone nul.test "$T/nul.zone"
# CDS / CDNSKEY delete signals, a DNSKEY with protocol 2, data at a cut, a catalog zone that is broken (RFC 8078 4, RFC 4034 2.1.2, RFC 9432 5.1)
zfix zone.dnskey.protocol dkp.test '' '@ DNSKEY 257 2 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=='
zfix zone.cds.delete-content cdsd.test '' '@ CDS 0 0 0 01'
zfix zone.cds.inconsistent cdsi.test '' '@ CDS 1234 8 2 CFAD3B8EE0C895A2A06BCC9D4336CE9D3B61FCA9B3470E365EC85C9A1CA94C97'
zfix zone.cut.data cut.test '' 'sub NS ns1
sub TXT "x"'
printf '$ORIGIN cmp.test.\n$TTL 300\n@ IN SOA ns1 h 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nversion IN TXT "2"\nm1.zones IN PTR a.test.\nm1.zones IN PTR b.test.\nm2.zones IN PTR c.test.\nm3.zones IN PTR c.test.\n' > "$T/cmp.zone"
printf 'zone "cmp.test" { type master; file "%s/cmp.zone"; catalog-zone yes; };\n' "$T" > "$T/cmp.conf"
fx zone.catalog.member-ptrs zone cmp.test "$T/cmp.conf"
fx zone.catalog.member-duplicate zone cmp.test "$T/cmp.conf"
# zone text from standard input: a zone with $INCLUDE, and one too big
printf '$ORIGIN inc.test.\n$TTL 300\n@ IN SOA ns1 h 1 7200 3600 1209600 300\n$INCLUDE other.zone\n' | "$KC" zone inc.test - > /dev/null 2>&1
yes ';cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' | head -c 67108865 | "$KC" zone x.test - > /dev/null 2>&1
fx zone.not-found zone nothing.test "$T/tiny.conf"
fx io.open zone x.test "$T/nothing.zone"
mkdir "$T/adir"; fx io.not-regular conf "$T/adir"
fx usage.command.missing
fx usage.command.unknown frobnicate
fx usage.args zone
fx usage.option zone -k bogus x.test
fx usage.args db a b c

# the check protocol: lines of a loader that has things to say about the settings
cat > "$DBD/fake" <<'EOFAKE'
#!/bin/sh
case "$1" in --drivers) echo sqlite3; exit 0;; esac
printf 'Z\tok.test.\t1\tprimary\t*\n'
printf 'S\tok.test.\t1\tbogus-statement;\t\t\n'
printf 'S\tok.test.\t1\tallow-transfer { 192.0.2.1; };\tp1\tallow-transfer { 192.0.2.2; };\n'
printf 'S\tok.test.\t1\talso-notify { 192.0.2.1 tls nosuch; };\t\t\n'
printf 'S\tok.test.\t1\tbroken \\9 escape\t\t\n'
printf 'R\t1\t0\t0\n'
EOFAKE
chmod 755 "$DBD/fake"; [ $IS_ROOT = 1 ] && chown 0:0 "$DBD/fake"
dbconf 'acl-ceiling { 192.0.2.0/24; };' "$DBD/fake"
fx db.settings.zone db "$T/f.conf"
fx db.settings.tls-undefined db "$T/f.conf"
fx db.protocol.settings db "$T/f.conf"
printf 'options {\n  user "%s";\n  database { driver sqlite3; database-file "%s/x.db"; loader-user "%s"; loader-path "%s/fake"; };\n};\nview "a" { database none; match-clients { any; }; };\n' "$LU" "$DBD" "$LU" "$DBD" > "$T/none.conf"
fx db.nothing db "$T/none.conf"
# 0.7 P-F: the loader's M line (1000 zones, 1,000,000 records: about 104 MB of zone data) against memory-limit: all fit, 58%, 29%, less than the reads in flight
# (`store none`: the figures of the heap; with the store in map mode a zone counts about half, and whether the default directory exists depends on the host)
cat > "$DBD/fakem" <<'EOFAKE'
#!/bin/sh
case "$1" in --drivers) echo sqlite3; exit 0;; esac
printf 'Z\tok.test.\t1\tprimary\t*\n'
printf 'M\t1000\t1000000\n'
printf 'R\t1\t0\t0\n'
EOFAKE
chmod 755 "$DBD/fakem"; [ $IS_ROOT = 1 ] && chown 0:0 "$DBD/fakem"
dbconf 'memory-limit 64m; store none;' "$DBD/fakem"; fx db.memory.estimate db "$T/f.conf"; fx db.memory.limit-below-all db "$T/f.conf"
dbconf 'memory-limit 32m; store none;' "$DBD/fakem"; fx db.memory.limit-low db "$T/f.conf"
dbconf 'memory-limit 1m; store none;' "$DBD/fakem"; fx db.memory.limit-tiny db "$T/f.conf"
# 0.7.x (audit L18): the store in map mode on a host of 100 MB of RAM (KARIDNS_TEST_PHYSMEM): the store's pages of the 1000 zones (about 50 MB) and the system do not fit
dbconf 'memory-limit 64m; store "'"$DBD"'/st"; store-mode map;' "$DBD/fakem"; export KARIDNS_TEST_PHYSMEM=104857600; fx db.memory.ram-small db "$T/f.conf"; unset KARIDNS_TEST_PHYSMEM

# only a run by root prints these (the loader is never run as root; the user is looked up first)
if [ $IS_ROOT = 1 ]; then
    cp "$DBD/fake" "$DBD/fake2"; chown 0:0 "$DBD/fake2"
    dbconf '' "$DBD/fake2"
    sed 's/ loader-user "[^"]*";//' "$T/f.conf" > "$T/nouser.conf"
    fx db.identity.no-loader-user db "$T/nouser.conf"
    fx conf.database.drivers-not-run conf "$T/nouser.conf"
    dbconf '' "$DBD/fake2" toor; fx db.identity.root db "$T/f.conf"
    dbconf '' "$DBD/fake2" nosuchuser; fx db.identity.user db "$T/f.conf"
    dbconf '' "$DBD/fake2" "$LU"; sed 's/loader-user "\([^"]*\)";/loader-user "\1"; loader-group "nosuchgroup";/' "$T/f.conf" > "$T/grp.conf"; fx db.identity.group db "$T/grp.conf"
    printf 'host=/tmp dbname=pdns\n' > "$T/ci"; chmod 600 "$T/ci"; chown 12345 "$T/ci"
    printf 'options {\n  user "%s";\n  database { driver postgresql; conninfo-file "%s/ci"; loader-user "%s"; loader-path "%s/fake2"; };\n};\n' "$LU" "$T" "$LU" "$DBD" > "$T/pg.conf"
    fx conf.database.conninfo-owner conf "$T/pg.conf"
fi

# ---------------------------------------------------------------- 3. the tests that exist
echo "== the karicheck tests"
# the tests run karicheck as $ROOT/karicheck or ./karicheck: give them a root whose karicheck is the test build
SH=$T/root; mkdir "$SH"
for e in $(ls -A "$ROOT"); do [ "$e" = karicheck ] || ln -s "$ROOT/$e" "$SH/$e"; done
ln -s "$KC" "$SH/karicheck"
for t in tests/run_karicheck_*.sh tests/run_karicheck_json_test.sh; do
    case "$t" in */run_karicheck_codes_test.sh) continue;; esac
    sh "$SH/$t" > "$T/sub.log" 2>&1 < /dev/null; rc=$?
    if [ $rc -ne 0 ]; then echo "  (note) $t exited with $rc; its own run reports why"; fi
done
if [ -x "$ROOT/test_coverage_sweep_tools-codelog" ]; then
    echo "== the zone checks with hand-made zones (test_coverage_sweep_tools-codelog)"
    "$ROOT/test_coverage_sweep_tools-codelog" > "$T/sweep.log" 2>&1 < /dev/null || echo "  (note) test_coverage_sweep_tools-codelog exited with $?"
    SWEEP=1
else
    echo "  (the sweep test is not built: the codes only it prints are not required; make test_coverage_sweep_tools-codelog)"
    SWEEP=0
fi

# ---------------------------------------------------------------- 4. every code
echo "== every code is printed by some test"
sort -u "$LOG" > "$T/seen.txt"
perl tests/check_diag_codes.pl --list | sort -u > "$T/all.txt"
# no run prints these: out of memory, failing system calls, the machine's host name, a reconfig of a running karidns, and checks that the
# configuration parser makes unreachable; conf.zone.program-user-gid needs two accounts of different uids with one primary group, which a host does not
# have to offer (program_zone_guard_check() is run against a table of accounts by test_config_directives)
cat > "$T/exc.txt" <<'EOF'
conf.database.no-driver
conf.database.server-id-host
conf.zone.program-user-gid
conf.directory.changed
conf.zone.transfer-key-undefined
db.settings.combined
zone.catalog.name-too-long
zone.zonemd.canonical
io.fork
io.privilege-drop
io.pipe
io.stat
io.stdin.read
zone.zonemd.compute-failed
EOF
# printed only when the zone checks get records no zone file can hold (tests/test_coverage_sweep_tools.c, built as test_coverage_sweep_tools-codelog);
# internal.oom: its allocation failures of the zone checks (zone_lint_test_nomem); zone.glue.mismatch, zone.lookup.failed: its resolver for -i full
cat > "$T/sweep.txt" <<'EOF'
internal.oom
zone.glue.mismatch
zone.lookup.failed
zone.zonemd.hash-invalid
zone.zonemd.scheme-invalid
zone.csync.type-unknown
conf.zone.program-args
conf.zone.program-user-root
zone.a.address
zone.a.fields
zone.aaaa.address
zone.aaaa.fields
zone.catalog.orphan-group
zone.dnssec.key-base64
zone.ds.digest-null
zone.ds.digest-unknown
zone.ecs.tag-undefined
zone.gpos.fields
zone.hip.fields
zone.isdn.fields
zone.location.tag-undefined
zone.meta-type
zone.nsec3.flags-reserved
zone.nsec3.hash-algorithm
zone.soa.mname-cname
zone.svcb.target-dot
zone.x25.fields
zone.zonemd.digest-length
zone.zonemd.fields
zone.zonemd.unsupported
EOF
# printed only by a run by root
cat > "$T/root.txt" <<'EOF'
conf.database.conninfo-owner
conf.database.drivers-not-run
db.identity.group
db.identity.no-loader-user
db.identity.root
db.identity.user
EOF
# printed only by a run by another user than root (root can read every file)
printf 'conf.database.file-unreadable\nconf.program-zones.not-root\n' > "$T/nonroot.txt"
cp "$T/exc.txt" "$T/skip.txt"
[ $IS_ROOT = 0 ] || cat "$T/nonroot.txt" >> "$T/skip.txt"
[ $IS_ROOT = 1 ] || cat "$T/root.txt" >> "$T/skip.txt"
[ $SWEEP = 1 ] || cat "$T/sweep.txt" >> "$T/skip.txt"
# printed by the ZoneImporter / ZoneExporter (dns_zone_import.c, dns_zone_export.c) and by tools/admin/karidns_zone.c, never by karicheck: tests/test_zone_import.c
# checks that it printed each db.import.* and db.export.* of the library (all but db.import.rows, the rows of a parsed zone that cannot be written as
# PowerDNS rows, and the three the tool prints), tests/run_karidns_zone_test.sh the codes of the tool; db.apply.* are printed by karidns-zone apply (tests/test_zone_import.c, tests/run_karidns_zone_apply_test.sh)
cat > "$T/zonetool.txt" <<'EOF'
db.apply.changes
db.apply.zone
db.export.not-found
db.export.open
db.export.read
db.export.warning
db.export.write
db.export.zone
db.export.zone-type
db.import.busy
db.import.checks
db.import.done
db.import.dry-run
db.import.file-zone
db.import.keys
db.import.no-reload
db.import.open
db.import.option
db.import.rows
db.import.schema
db.import.serial
db.import.strict
db.import.write
db.import.zone-name
db.import.verify
db.import.not-primary
db.import.summary
db.import.change
db.import.changed
db.render.input
db.idn.input
db.idn.unavailable
db.import.signer
db.import.signer-zone
db.import.analyze
db.import.analyze-skipped
db.import.analyze-denied
db.import.analyze-failed
db.export.done
db.zone.driver
db.zone.no-source
db.zone.output
db.zone.output-exists
EOF
cat "$T/zonetool.txt" >> "$T/skip.txt"
sort -u "$T/skip.txt" -o "$T/skip.txt"
comm -23 "$T/all.txt" "$T/seen.txt" > "$T/missing.txt"
comm -23 "$T/missing.txt" "$T/skip.txt" > "$T/need.txt"
n_all=$(wc -l < "$T/all.txt" | tr -d ' ')
n_seen=$(comm -12 "$T/all.txt" "$T/seen.txt" | wc -l | tr -d ' ')
BADLINES=100
if [ -s "$T/need.txt" ]; then bad "codes that no test printed ($(wc -l < "$T/need.txt" | tr -d ' ') of $n_all)" "$(cat "$T/need.txt")"; else ok "$n_seen of $n_all codes were printed; the others are exceptions: $(wc -l < "$T/missing.txt" | tr -d ' ') ($(tr '\n' ' ' < "$T/missing.txt"))"; fi
# an exception that is printed after all is a stale entry
comm -12 "$T/skip.txt" "$T/seen.txt" > "$T/stale.txt"
if [ -s "$T/stale.txt" ]; then bad "exceptions that are printed after all (remove them from the lists)" "$(cat "$T/stale.txt")"; fi

echo
if [ "$FAILS" -eq 0 ]; then echo "=== run_karicheck_codes_test: $PASS check(s) passed ==="; exit 0; fi
echo "=== run_karicheck_codes_test: $FAILS check(s) FAILED, $PASS passed ==="
exit 1

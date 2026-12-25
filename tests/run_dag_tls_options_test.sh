#!/bin/sh
# run_dag_tls_options_test.sh - which transport dag takes for +tls, +tls-ca, +tls-hostname, +tls-certfile, +tls-keyfile, +https and +[no]tcp, in every order: as dig 9.20
#
# "+tls-ca=FILE" without +tls was a plain UDP query, without a word: the user believed that the answer came from a verified server.  In dig any +tls-* option is DNS over TLS with a
# verified certificate.
#   1. a table of the option lists that matter, against a server that says what came (tests/dag_tls_options_compare.pl): needs no dig
#   2. the same lists and every pair of options against dig 9.20 (SKIP without it; DAG_TLS_FULL=1: every list of three)
#   3. the certificate is verified (tests/dns_tls_mock.c), on the command line, in dag -f, in ~/.digrc and with --replay; a certificate that cannot be used is no query at all
# Bounded waits only.  SKIP without perl.
#
# Usage: sh tests/run_dag_tls_options_test.sh      (DAG=./dag-asan, DIG=..., DNS_TLS_MOCK=... for other builds)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"; DIG="${DIG:-dig}"; MOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
[ -x "$MOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1 || { echo "FAIL: no $MOCK"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_tlsopt.XXXXXX") || exit 1
MPID=""
cleanup() { [ -n "$MPID" ] && kill -9 "$MPID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=1; }
"$MOCK" --certs "$W" || { echo "FAIL: the certificates"; exit 1; }
CA="+tls-ca=$W/ca.pem"; H="+tls-hostname=dns.example.test"

# (a port that the kernel gives to no client, or dig may get it and talk to itself: tests/dag_tls_options_compare.pl)
DAG_TLS_PORT=$(kari_port 0); export DAG_TLS_PORT

# ---------------------------------------------------------------- 1. the table: OPTIONS: TRANSPORT: PORT (without -p; "-": not asked)
perl tests/dag_tls_options_compare.pl "$DAG" - "$W/server.pem" "$W/server.key" > "$W/table" 2>&1 || { cat "$W/table"; fail "the comparison script"; }
while IFS='|' read -r o t p; do
    grep -q -F -x -- "$o: transport: $t" "$W/table" || fail "$o: $t expected: $(grep -F -- "$o: transport: " "$W/table" | head -3)"
    [ "$p" = - ] || grep -q -F -x -- "$o: port: $p" "$W/table" || fail "$o: port $p expected: $(grep -F -- "$o: port: " "$W/table" | head -3)"
done <<'EOT'
(no option)|UDP|53
+tls|DoT sni=-|853
+tls-ca|DoT sni=-|853
+tls-ca=...server.pem|DoT sni=-|853
+tls-hostname=h.test|DoT sni=h.test|853
+tls-certfile=...server.pem|nothing|none
+tls-keyfile=...server.key|nothing|none
+tls-certfile=...server.pem +tls-keyfile=...server.key|DoT sni=-|853
+tls-ca=...server.pem +notls|UDP|-
+notls +tls-ca=...server.pem|DoT sni=-|853
+tls +notls-ca|UDP|-
+notls-ca +tls|DoT sni=-|853
+tls-ca=...server.pem +https|DoH sni=-|443
+https +tls-ca=...server.pem|DoH sni=-|443
+https +tls|DoT sni=-|853
+tls-ca +nohttps|DoT sni=-|853
+tls-ca +http-plain|HTTP|80
+https +nohttps|TCP|53
+tls-ca +tcp|DoT sni=-|853
+tcp +tls-ca|DoT sni=-|853
+tls-ca +notcp|UDP|-
+notcp +tls-ca|UDP|-
+notcp +tls-ca +tls-hostname=h.test|UDP|-
+tls-hostname=h.test +notls-ca +https|DoH sni=h.test|443
+tls-ca +notcp AXFR|DoT sni=-|-
+notcp +tls-ca +tls-hostname=h.test AXFR|DoT sni=h.test|-
+tls +notcp AXFR|DoT sni=-|-
+https +notcp AXFR|DoH sni=-|-
+tls-ca +notcp IXFR=1|UDP|-
+tls +notls-ca IXFR=1|DoT sni=-|-
+notcp AXFR|UDP|-
+tls +notls-ca ANY|DoT sni=-|-
+tls-ca +notcp ANY|UDP|-
(no option) ANY|TCP|-
EOT
"$DAG" -r @127.0.0.1 -p 53 +tls +tries=1 +time=1 +nohexdump x.test A 2>&1 | grep -q '127\.0\.0\.1#53' || fail "-p 53 +tls: the port that was given"
[ "$FAILED" -eq 0 ] && echo "ok: the transport and the port of the options, in either order"

# the comparison itself, with programs that are dag behind a script: a dag that sends nothing is found; a dig that sends nothing and says nothing is asked once more, 3 times in a run
cat > "$W/fake" <<'EOF'
#!/bin/sh
# silent at the calls whose numbers are in $0.silent
[ "$1" = -v ] && { echo "DiG 9.20.0"; exit 0; }
n=$(($(cat "$0.n" 2>/dev/null || echo 0) + 1)); echo "$n" > "$0.n"
grep -q -x "$n" "$0.silent" && exit 0
exec "$DAG_REAL" "$@"
EOF
case "$DAG" in /*) DAG_REAL=$DAG ;; *) DAG_REAL=$PWD/$DAG ;; esac
export DAG_REAL
cp "$W/fake" "$W/fdag"; cp "$W/fake" "$W/fdig"; chmod +x "$W/fdag" "$W/fdig"
# few DAG-SILENT DIG-SILENT STATUS AGAIN DIFFS WHAT
few() {
    rm -f "$W/fdag.n" "$W/fdig.n"
    # shellcheck disable=SC2086
    { printf '%s\n' $1 > "$W/fdag.silent"; printf '%s\n' $2 > "$W/fdig.silent"; }
    perl tests/dag_tls_options_compare.pl "$W/fdag" "$W/fdig" "$W/server.pem" "$W/server.key" FEW > "$W/few" 2>&1; rc=$?
    [ "$rc" -eq "$3" ] && [ "$(grep -c '^AGAIN ' "$W/few")" -eq "$4" ] && [ "$(grep -c '^DIFF transport' "$W/few")" -eq "$5" ] || fail "$6: status $rc: $(cat "$W/few")"
}
B=$FAILED
few "" "" 0 0 0 "the same program twice"
few "1" "" 1 0 1 "a dag that sends nothing once"
few "" "1" 0 1 0 "a dig that is silent once"
few "" "1 2" 1 1 1 "a dig that is silent when it is asked again"
few "1" "1" 1 1 1 "both silent once"
few "" "1 4 7" 0 3 0 "a dig that is silent 3 times"
few "" "1 4 7 10" 1 4 0 "a dig that is silent 4 times"
[ "$FAILED" -eq "$B" ] && echo "ok: the comparison finds a dag that sends nothing, and asks a silent dig once more, 3 times at most"

# ---------------------------------------------------------------- 2. dig
if "$DIG" -v 2>&1 | grep -q 'DiG 9\.20\.' && "$DIG" -r @127.0.0.1 -p 1 +https +tries=1 +time=1 x.test 2>&1 | grep -qv 'DoH support not enabled'; then
    if perl tests/dag_tls_options_compare.pl "$DAG" "$DIG" "$W/server.pem" "$W/server.key" > "$W/cmp" 2>&1; then echo "ok: as $("$DIG" -v 2>&1): $(tail -1 "$W/cmp")"; grep '^NOTE\|^AGAIN' "$W/cmp"
    else fail "differences from dig: $(head -20 "$W/cmp")"; fi
else
    echo "SKIP: no dig 9.20 with DNS over HTTPS: the options are not compared"
fi

# ---------------------------------------------------------------- 3. verified, wherever the options are written
"$MOCK" --serve "$W" > "$W/mock.log" 2>&1 & MPID=$!
kari_wait_log "$W/mock.log" '^port ' 10 || { cat "$W/mock.log"; echo "FAIL: dns_tls_mock did not start"; exit 1; }
P=$(sed -n 's/^port //p' "$W/mock.log")
Q="-p $P +time=10 +tries=1 +nohexdump"
good() { grep -q 'status: NOERROR' "$W/out" && grep -q '^;; SERVER: .*(TLS)' "$W/out" && ! grep -q -i 'verification' "$W/err" || fail "$1: $(tail -4 "$W/out") $(cat "$W/err")"; }
bad() { grep -q 'certificate verification for .* failed' "$W/err" && ! grep -q 'status: NOERROR' "$W/out" || fail "$1: $(tail -4 "$W/out") $(cat "$W/err")"; }
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q "$CA" $H www.example.test > "$W/out" 2> "$W/err"; good "$CA $H"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q "+tls-ca=$W/other-ca.pem" $H www.example.test > "$W/out" 2> "$W/err"; bad "another CA"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q $H www.example.test > "$W/out" 2> "$W/err"; bad "$H alone: the anchors of the system"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q "$CA" +tls-hostname=other.example.test www.example.test > "$W/out" 2> "$W/err"; bad "another name"
echo "@127.0.0.1 $CA $H www.example.test" > "$W/batch"
# shellcheck disable=SC2086
"$DAG" -r $Q -f "$W/batch" > "$W/out" 2> "$W/err"; good "dag -f"
mkdir "$W/home"; echo "$CA $H" > "$W/home/.digrc"
# shellcheck disable=SC2086
HOME="$W/home" "$DAG" @127.0.0.1 $Q www.example.test > "$W/out" 2> "$W/err"; good "~/.digrc"
# shellcheck disable=SC2086
HOME="$W/home" "$DAG" @127.0.0.1 $Q +notls www.example.test +time=1 > "$W/out" 2> "$W/err"; grep -q 'TLS' "$W/out" && fail "+notls after the options of ~/.digrc: $(tail -4 "$W/out")"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q "+tls-certfile=$W/server.pem" www.example.test > "$W/out" 2> "$W/err" && fail "a client certificate without its key: exit 0"
grep -q 'both TLS client certificate and key file must be specified' "$W/err" || fail "a client certificate without its key: $(cat "$W/err")"
# shellcheck disable=SC2086
"$DAG" -r @127.0.0.1 $Q "+tls-certfile=$W/server.pem" "+tls-keyfile=$W/none.key" www.example.test > "$W/out" 2> "$W/err" && fail "a client key that is not there: exit 0"
grep -q 'TLS context cannot be created' "$W/err" || fail "a client key that is not there: $(cat "$W/err")"
echo "www.example.test A" > "$W/one"
"$DAG" --replay "$W/one" --server1 "127.0.0.1:$P" "$CA" $H --timeout-ms 10000 > "$W/out" 2> "$W/err"
grep -q 'Received: *1' "$W/out" && grep -q 'Transport: *tls' "$W/out" && [ ! -s "$W/err" ] || fail "--replay $CA: $(cat "$W/out" "$W/err")"
"$DAG" --replay "$W/one" --server1 "127.0.0.1:$P" "+tls-ca=$W/other-ca.pem" $H --timeout-ms 10000 > "$W/out" 2> "$W/err"
grep -q 'Received: *0' "$W/out" && grep -q 'verification for .* failed' "$W/err" || fail "--replay with another CA: $(cat "$W/out" "$W/err")"
"$DAG" --replay "$W/one" --server1 "127.0.0.1:$P" --transport udp "$CA" --timeout-ms 200 > "$W/out" 2> "$W/err"
grep -q '\[WARNING\] The queries to server 1 go over udp: +tls-ca' "$W/err" || fail "--replay --transport udp $CA: $(cat "$W/err")"
kill "$MPID"; wait "$MPID" 2>/dev/null; MPID=""
# (RFC 7858 3.1, IANA: ALPN "dot"; dag named none that OpenSSL took)
sed -n 's/.*alpn_dot=\([0-9]*\) alpn_none=\([0-9]*\).*/\1 \2/p' "$W/mock.log" | awk '{ exit !($1 >= 4 && $2 == 0) }' || fail "the ALPN of +tls: $(tail -1 "$W/mock.log")"
[ "$FAILED" -eq 0 ] && echo "ok: +tls-ca alone is a verified query over TLS, also in dag -f, ~/.digrc and --replay"

# ---------------------------------------------------------------- 4. an option without its value: the message of dig, exit status 1, nothing sent
# The certificate of these servers has no name that dag looks at: with an empty name OpenSSL compared nothing, and any certificate of a trusted CA was good.
B=$FAILED
for h in "" --doh; do
    # shellcheck disable=SC2086
    "$MOCK" --serve "$W" --cert cn-only $h > "$W/mock.log" 2>&1 & MPID=$!
    kari_wait_log "$W/mock.log" '^port ' 10 || { cat "$W/mock.log"; echo "FAIL: dns_tls_mock did not start"; exit 1; }
    P=$(sed -n 's/^port //p' "$W/mock.log"); Q="-p $P +time=10 +tries=1 +nohexdump"; t="+tls"; r=tls
    [ -z "$h" ] || { t=+https; r=doh; }
    # refused MESSAGE WHAT: the last command (its status in $rc)
    refused() { [ "$rc" -eq 1 ] && grep -q "^;; TLS $1 is not specified" "$W/err" && ! grep -q NOERROR "$W/out" || fail "$t $2: exit $rc: $(tail -2 "$W/out") $(head -3 "$W/err")"; }
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 $Q $t "$CA" www.example.test > "$W/out" 2> "$W/err"; bad "$t, a certificate without the address"
    for v in "" =; do
        for o in "+tls-hostname|hostname" "+tls-certfile|certificate file" "+tls-keyfile|private key file"; do
            # shellcheck disable=SC2086
            "$DAG" -r @127.0.0.1 $Q $t "$CA" "${o%|*}$v" www.example.test > "$W/out" 2> "$W/err"; rc=$?; refused "${o#*|}" "${o%|*}$v"
        done
        # shellcheck disable=SC2086
        "$DAG" -r @127.0.0.1 $Q $t "$CA" "+tls-hostname$v" $H +notls-hostname www.example.test > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v and a name after it"
        # (a query before the option: it was sent)
        # shellcheck disable=SC2086
        "$DAG" -r @127.0.0.1 $Q $t www.example.test www2.example.test "+tls-hostname$v" > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v after another query"
        echo "@127.0.0.1 $t www.example.test www2.example.test +tls-hostname$v" > "$W/batch"
        # shellcheck disable=SC2086
        "$DAG" -r $Q -f "$W/batch" > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v after another query in dag -f"
        echo "@127.0.0.1 $t $CA +tls-hostname$v www.example.test" > "$W/batch"
        # shellcheck disable=SC2086
        "$DAG" -r $Q -f "$W/batch" > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v in dag -f"
        echo "$t $CA +tls-hostname$v" > "$W/home/.digrc"
        # shellcheck disable=SC2086
        HOME="$W/home" "$DAG" @127.0.0.1 $Q www.example.test > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v in ~/.digrc"
        "$DAG" --replay "$W/one" --server1 "127.0.0.1:$P" --transport $r "$CA" "+tls-hostname$v" --timeout-ms 10000 > "$W/out" 2> "$W/err"; rc=$?; refused hostname "+tls-hostname$v with --replay"
    done
    kill "$MPID"; wait "$MPID" 2>/dev/null; MPID=""
    grep -q '^conns=1 .* queries=0 ' "$W/mock.log" || fail "$t: more than the one connection that was refused: $(tail -1 "$W/mock.log")"
done
[ "$FAILED" -eq "$B" ] && echo "ok: +tls-hostname, +tls-certfile and +tls-keyfile without a value send nothing"

[ "$FAILED" -eq 0 ] && echo "PASS: the TLS options of dag"
exit "$FAILED"

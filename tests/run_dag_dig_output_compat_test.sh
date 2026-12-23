#!/bin/sh
# ==============================================================================
# run_dag_dig_output_compat_test.sh
#
# Phase 15 (T-01, T-03, T-07, T-08, T-09, T-13, D-14, D-15, X-14, X-36): dag prints
# answers from KariDNS the way dig 9.20 does. Every expected string below was taken
# from dig 9.20.29 against the same zones. When dig 9.20 is installed, the case list
# at the end is also compared with dig directly (whitespace normalised).
# ==============================================================================

. "$(dirname "$0")/lib_proc.sh"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$BASE_DIR/karidns}"
DAG="${DAG:-$BASE_DIR/dag}"
[ -x "$KARIDNS" ] || kari_make -C "$BASE_DIR" karidns >/dev/null 2>&1
[ -x "$DAG" ] || kari_make -C "$BASE_DIR" dag >/dev/null 2>&1

TMP_DIR="$(mktemp -d /tmp/dag_output_compat.XXXXXX)"
PORT=$(kari_port 0 $((38000 + $$ % 5000)))
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
chmod 755 "$TMP_DIR"

cat > "$TMP_DIR/esc.zone" <<'EOF'
$TTL 300
@ SOA ns1 h 1 2 3 90061 5
@ NS ns1
ns1 A 192.0.2.1
c\(p A 192.0.2.4
q\"x A 192.0.2.5
dl\$r A 192.0.2.8
EOF
cat > "$TMP_DIR/ax.zone" <<'EOF'
$TTL 300
@ SOA ns1 h 5 3600 600 86400 60
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.10
EOF
cat > "$TMP_DIR/rr9.zone" <<'EOF'
$TTL 300
@ SOA ns1 h 1 2 3 4 5
@ NS ns1
ns1 A 192.0.2.1
ri RESINFO "qnamemin" "exterr=15-17"
wa WALLET "btc" "bc1qexample"
e1 EID 0102 0304
nl NIMLOC 0a0b0c
ui UINFO \# 5 616c696365
u2 UID \# 4 000003e8
g2 GID \# 4 000003e9
un UNSPEC \# 2 0102
nu NULL \# 2 dead
nk KEY NOKEY|HOST DNSSEC DSA
sv SVCB 1 . alpn=h2 key8 key9="\000\029\000\023"
EOF
# the comments of the key types (BIND 9.20 generic_totext_key()): BIND's algorithm names, the name / OID of the private algorithms
# (RFC 4034 appendix A.1.1), the key id of dst_region_computeid() (appendix B for algorithm 1 too), "revoked KSK"
cat > "$TMP_DIR/dk.zone" <<'EOF'
$TTL 300
@ SOA ns1 h 1 2 3 4 5
@ NS ns1
ns1 A 192.0.2.1
@ DNSKEY 256 3 1 AwEAAQswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASY=
@ DNSKEY 257 3 1 AQMLMFV6n8TpDjNYfaLH7BE2W4Clyu8UOV6DqM3yFzxhhqvQ9Ro/ZImu0/gdQmeMsdb7IEVqj7TZ/iNIbZK33AEm
@ DNSKEY 256 3 6 AQIDBAUGBwhg
@ DNSKEY 256 3 7 AQIDBAUGBwhw
@ DNSKEY 256 3 12 AQIDBAUGBwgS
@ DNSKEY 256 3 18 AQIDBAUGBwgY
@ DNSKEY 256 3 200 AQIDBAUGBwggAA==
@ DNSKEY 256 3 252 AQIDBAUGBwglIA==
@ DNSKEY 256 3 253 B2V4YW1wbGUAAQI=
@ DNSKEY 256 3 253 AAEC
@ DNSKEY 256 3 253 A2EuYgIB/wABAg==
@ DNSKEY 256 3 254 CwYJKoZIhvcNAQELAQI=
@ DNSKEY 256 3 254 CwYJKwYBBAGGjR8BAQI=
@ DNSKEY 256 3 254 BSYDKoZIAQI=
@ DNSKEY 385 3 13 AQIDBAUGBwgN
k1 KEY 256 3 1 AwEAAQswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9kia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASY=
k2 KEY 256 3 253 B2V4YW1wbGUAAQI=
k3 KEY 256 3 254 CwYJKoZIhvcNAQELAQI=
@ CDNSKEY 256 3 253 B2V4YW1wbGUAAQI=
EOF
cp "$SCRIPT_DIR/zones/example.com.zone" "$SCRIPT_DIR/zones/example.com.dnskey" "$SCRIPT_DIR/zones/example.com.hosts" "$TMP_DIR/"
SECRET="cGhhc2UxNS14MzYtdGVzdC1rZXktMDEyMzQ1Njc4OQ=="
USER_OPT=""
[ "$(id -u)" = "0" ] && USER_OPT="user \"nobody\"; group \"nobody\";"
chmod 644 "$TMP_DIR"/*.zone
cat > "$TMP_DIR/k.conf" <<EOF
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; $USER_OPT
          tcp-connection-reuse yes; nsid "kari-ns1"; };
key "k1" { algorithm hmac-sha256; secret "$SECRET"; };
zone "esc.test" { type master; file "$TMP_DIR/esc.zone"; };
zone "ax.test" { type master; file "$TMP_DIR/ax.zone"; allow-transfer { key "k1"; }; };
zone "rr9.test" { type master; file "$TMP_DIR/rr9.zone"; };
zone "dk.test" { type master; file "$TMP_DIR/dk.zone"; };
zone "example.com" { type master; file "$TMP_DIR/example.com.zone"; };
EOF
"$KARIDNS" -f "$TMP_DIR/k.conf" > "$TMP_DIR/karidns.log" 2>&1 &
SERVER_PID=$!
kari_wait_tcp_port "$PORT" || true
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "FAIL: karidns did not start"; cat "$TMP_DIR/karidns.log"; exit 1
fi

S="@127.0.0.1 -p $PORT +time=10"
K="-y hmac-sha256:k1:$SECRET"
OUT="$TMP_DIR/out.txt"
FAILED=0
PASSED=0
run() { CUR="$*"; eval "\"$DAG\" $S $* +nohexdump" 2>&1 | sed -E 's/[[:space:]]+/ /g; s/ $//' > "$OUT"; }
has() {
    if grep -qF -- "$1" "$OUT"; then return 0; fi
    echo "FAIL [$CUR]: expected '$1'"; sed 's/^/    | /' "$OUT" | head -60; FAILED=$((FAILED + 1)); return 1
}
hasnt() {
    if ! grep -qF -- "$1" "$OUT"; then return 0; fi
    echo "FAIL [$CUR]: unexpected '$1'"; sed 's/^/    | /' "$OUT" | head -60; FAILED=$((FAILED + 1)); return 1
}
lines() { # exact number of output lines
    if [ "$(wc -l < "$OUT" | tr -d ' ')" -eq "$1" ]; then return 0; fi
    echo "FAIL [$CUR]: expected $1 line(s)"; sed 's/^/    | /' "$OUT"; FAILED=$((FAILED + 1)); return 1
}
ok() { PASSED=$((PASSED + 1)); echo "PASS [$CUR]"; }
has_joined() { # the output on one line (a +multiline record)
    if tr '\n' ' ' < "$OUT" | sed -E 's/[[:space:]]+/ /g' | grep -qF -- "$1"; then return 0; fi
    echo "FAIL [$CUR]: expected '$1'"; sed 's/^/    | /' "$OUT" | head -60; FAILED=$((FAILED + 1)); return 1
}

echo "=== EDNS options (T-01, T-03, D-15, RFC 7314, RFC 7828, RFC 7830) ==="
run esc.test SOA +expire +norec;           has "; EXPIRE: 90061 (1 day 1 hour 1 minute 1 second)" && ok
run example.com SOA +expire +norec;        has "; EXPIRE: 1209600 (2 weeks)" && ok
run esc.test SOA +expire +qr +norec;       has "; EXPIRE:" && hasnt "; EXPIRE (" && ok
run esc.test SOA +expire +yaml +norec;     has "EXPIRE: 90061 # 1 day 1 hour 1 minute 1 second" && ok
run esc.test SOA +keepalive +qr;           has "; TCP-KEEPALIVE:" && has "(UDP)" && ok
run esc.test SOA +keepalive +tcp;          has "; TCP-KEEPALIVE: " && has " secs" && ok
run esc.test SOA +padding=128 +qr;         has "; PADDING:" && hasnt "octets" && has ";; QUERY SIZE: 128" && ok
run esc.test SOA +nsid;                    has '; NSID: 6b 61 72 69 2d 6e 73 31 ("kari-ns1")' && ok
run esc.test SOA +ednsopt=65001:41420043 +qr; has '; OPT=65001: 41 42 00 43 ("AB.C")' && ok
run esc.test SOA +nsid +subnet=192.0.2.0/24 +qr +noall +comments
awk '/^; (NSID|CLIENT-SUBNET|COOKIE)/{print $2}' "$OUT" | head -3 | tr '\n' ' ' > "$TMP_DIR/order"
if [ "$(cat "$TMP_DIR/order")" = "NSID: CLIENT-SUBNET: COOKIE: " ]; then ok; else echo "FAIL [$CUR]: option order $(cat "$TMP_DIR/order")"; FAILED=$((FAILED + 1)); fi

echo "=== BADVERS and signed retries (X-36) ==="
run esc.test SOA +edns=1 +noednsnegotiation; has "status: BADVERS," && hasnt "EXT RCODE" && hasnt "BADSIG" && has "(good)" && ok
run ax.test SOA +edns=1 $K;                has ";; BADVERS, retrying with EDNS version 0." && has "status: NOERROR" && hasnt "Couldn't verify" && ok
run ax.test SOA $K;                        has ";; TSIG PSEUDOSECTION:" && has "NOERROR 0" && ok
run ax.test SOA -y hmac-sha256:k1:AAAA;    has ";; Couldn't verify signature: tsig indicates error" && has " BADSIG 0" && ok
run ax.test AXFR $K +edns=1;               has "www.ax.test. 300 IN A 192.0.2.10" && hasnt "BADVERS" && hasnt "Couldn't verify" && ok
run ax.test AXFR;                          has "; Transfer failed." && hasnt "XFR size" && ok
run ax.test AXFR $K +yaml;                 has "flags: qr aa" && hasnt "QUESTION_SECTION" && has "TSIG_PSEUDOSECTION:" && ok

echo "=== display flags, hex dumps and YAML (T-07, T-09, T-13) ==="
CUR="ns1.esc.test A +noall +answer"
"$DAG" $S ns1.esc.test A +noall +answer > "$OUT" 2>&1
lines 1 && has "ns1.esc.test." && ok
CUR="+noall +answer +hexdump"
"$DAG" $S ns1.esc.test A +noall +answer +hexdump > "$OUT" 2>&1
has "Query (" && ok
run ns1.esc.test A +yaml +noall;           hasnt "OPT_PSEUDOSECTION" && hasnt "QUESTION_SECTION" && hasnt "ANSWER_SECTION" && has "status: NOERROR" && ok
run ns1.esc.test A +yaml +nocomments;      hasnt "OPT_PSEUDOSECTION" && has "QUESTION_SECTION" && ok
run ns1.esc.test A +yaml +qr;              has "type: RECURSIVE_QUERY" && has "query_message_data:" && hasnt "Sending query in YAML" && ok
run ns1.esc.test A +yaml +qr +norec;       has "type: AUTH_QUERY" && ok
ms_ok=0
for i in 1 2 3 4 5; do
    "$DAG" $S ns1.esc.test A +yaml > "$OUT" 2>&1
    grep -qE "query_time: !!timestamp [0-9-]+T[0-9:]+\.[0-9]{3}Z" "$OUT" || { ms_ok=-99; break; }
    grep -qE "query_time: !!timestamp .*\.000Z" "$OUT" || ms_ok=1
done
CUR="+yaml millisecond timestamps"
if [ "$ms_ok" -eq 1 ]; then ok; else echo "FAIL [$CUR]"; sed 's/^/    | /' "$OUT" | head -8; FAILED=$((FAILED + 1)); fi

echo "=== names (X-14) ==="
run 'c\(p.esc.test' A;                       has ";c\(p.esc.test. IN A" && has "c\(p.esc.test. 300 IN A 192.0.2.4" && ok
run 'q\"x.esc.test' A +noall +answer;        has 'q\"x.esc.test. 300 IN A 192.0.2.5' && ok
run 'dl\$r.esc.test' A +yaml;                has "- 'dl\\\$r.esc.test. IN A'" && ok

echo "=== zone file RR types, batch 9 (BIND 9.20 generic_totext_txt, eid_31.c, unknown_totext) ==="
run ri.rr9.test RESINFO +noall +answer;    has "ri.rr9.test. 300 IN RESINFO \"qnamemin\" \"exterr=15-17\"" && ok
run ri.rr9.test RESINFO +short;            has "\"qnamemin\" \"exterr=15-17\"" && hasnt "RESINFO" && ok
run wa.rr9.test WALLET +noall +answer;     has "wa.rr9.test. 300 IN WALLET \"btc\" \"bc1qexample\"" && ok
run e1.rr9.test EID +noall +answer;        has "e1.rr9.test. 300 IN EID 01020304" && ok
run nl.rr9.test NIMLOC +multiline +noall +answer; has "NIMLOC ( 0A0B0C )" && ok
run ui.rr9.test UINFO +noall +answer;      has "ui.rr9.test. 300 IN UINFO \# 5 616C696365" && ok
run u2.rr9.test UID +noall +answer;        has "u2.rr9.test. 300 IN UID \# 4 000003E8" && ok
run g2.rr9.test GID +noall +answer;        has "g2.rr9.test. 300 IN GID \# 4 000003E9" && ok
run un.rr9.test UNSPEC +noall +answer;     has "un.rr9.test. 300 IN UNSPEC \# 2 0102" && ok
run nu.rr9.test NULL +noall +answer;       has "nu.rr9.test. 300 IN NULL \# 2 DEAD" && ok
run ri.rr9.test TYPE261 +noall +answer;    has "IN RESINFO \"qnamemin\"" && ok
# KEY of the key type "no key" (RFC 2535 3.1.2): dig 9.20 writes flags, protocol and algorithm only, in every style (BIND generic_key_nokey())
run nk.rr9.test KEY +noall +answer;        has "nk.rr9.test. 300 IN KEY 49664 3 3" && ok
run nk.rr9.test KEY +multiline +noall +answer; has "nk.rr9.test. 300 IN KEY 49664 3 3" && hasnt "(" && hasnt "key id" && ok
run nk.rr9.test KEY +short;                lines 1 && has "49664 3 3" && ok
run nk.rr9.test KEY +nocrypto +noall +answer; has "IN KEY 49664 3 3" && hasnt "key id" && ok
# ohttp (RFC 9540) and tls-supported-groups (key 9): dig 9.20 has no names for them (a zone file writes them key8 / key9, as BIND needs)
run sv.rr9.test SVCB +noall +answer;       has 'sv.rr9.test. 300 IN SVCB 1 . alpn="h2" key8 key9="\000\029\000\023"' && ok

echo "=== search list (D-14) ==="
run nx A +search +domain=esc.test;         has "status: REFUSED" && hasnt "status: NXDOMAIN" && hasnt "MULTI-SERVER" && ok
run nx A +showsearch +domain=esc.test;     has "status: NXDOMAIN" && has "status: REFUSED" && hasnt "MULTI-SERVER" && ok
run ns1 A +search +domain=esc.test;        has "ns1.esc.test. 300 IN A 192.0.2.1" && ok

echo "=== multiline (T-08) ==="
run example.com DNSKEY +multiline +noall +answer; has ") ; KSK; alg = ECDSAP256SHA256 ; key id = 23534" && has ") ; ZSK; alg = ECDSAP256SHA256 ; key id = 33640" && ok
run example.com DNSKEY +multiline +norrcomments +noall +answer; hasnt "key id" && ok
run host-key.example.com KEY +multiline +noall +answer; has "); alg = ECDSAP256SHA256 ; key id = 23533" && ok
run eid-node.example.com EID +multiline +noall +answer; has "EID ( 01020304 )" && ok
run generic-rr.example.com TYPE65280 +multiline +noall +answer; has '\# 4 ( C0000201 )' && ok
run sig-node.example.com SIG +multiline +noall +answer; has "SIG A 13 4 86400 20300101000000 (" && ok
run sink-node.example.com SINK +multiline +noall +answer; has "SINK 1 2 3 (" && ok
run example.com SOA +multiline +norrcomments +noall +answer; has "86400)" && hasnt "; serial" && ok
# the key comments as dig 9.20.30 writes them (BIND generic_totext_key(), dst_region_computeid(): RFC 4034 appendix B, also for algorithm 1)
run dk.test DNSKEY +multiline +noall +answer
has ") ; ZSK; alg = RSAMD5 ; key id = 55154" && has ") ; KSK; alg = RSAMD5 ; key id = 54644" && has "alg = NSEC3DSA ; key id = 29722" &&
    has "alg = NSEC3RSASHA1 ;" && has "alg = ECCGOST ;" && has "alg = 18 ; key id = 11302" && has "alg = 200 ;" && has "alg = INDIRECT ;" &&
    has "alg = example ; key id = 24730" && has "alg = . ; key id = 1790" && has 'alg = a\.b.\001\255 ; key id = 14532' &&
    has "alg = sha256WithRSAEncryption ; key id = 13692" && has "alg = 1.3.6.1.4.1.99999.1 ; key id = 51649" && has "; revoked KSK; alg = ECDSAP256SHA256 ;" && ok
run dk.test DNSKEY +rrcomments +noall +answer;  has "AwEAAQswVXqfxOkOM1h9osfsETZbgKXK7xQ5XoOozfIXPGGGq9D1Gj9k ia7T+B1CZ4yx1vsgRWqPtNn+I0htkrfcASY= ; ZSK; alg = RSAMD5 ; key id = 55154" && ok
run dk.test DNSKEY +nocrypto +noall +answer;   has "DNSKEY 256 3 1 [key id = 55154]" && hasnt "alg =" && ok
run dk.test DNSKEY +nocrypto +multiline +noall +answer; has_joined "DNSKEY 256 3 1 ( [key id = 55154] ) ; ZSK; alg = RSAMD5 ; key id = 55154" && ok
run k2.dk.test KEY +multiline +noall +answer;  has "); alg = example ; key id = 24730" && ok
run k1.dk.test KEY +nocrypto +noall +answer;   has "KEY 256 3 1 [key id = 55154]" && ok

echo "=== batch file and several queries (X-46) ==="
# dig applies the options given on the command line to every -f line (it clones its default lookup), prints the
# full banner for the first query only, then "; <<>> DiG ... <<>> <line>" for each later batch line and no banner
# for later command-line queries.
# (comment lines are skipped by dig only before the first query, so the comment is on the first line here)
printf '; comment\nesc.test SOA\nns1.esc.test A\nax.test SOA +notcp\n' > "$TMP_DIR/batch.txt"
count() { # label regex expected
    n=$(grep -c -E -- "$2" "$OUT" || true)
    if [ "$n" -eq "$3" ]; then return 0; fi
    echo "FAIL [$CUR]: $1: $n lines match '$2', expected $3"; sed 's/^/    | /' "$OUT" | head -60; FAILED=$((FAILED + 1)); return 1
}
run +tcp -f "$TMP_DIR/batch.txt"
count "banner lines" "^; <<>> dag <<>> " 3 && count "server found" "^; \(1 server found\)$" 1 &&
    count "global options" "^;; global options: \+cmd$" 1 &&
    count "over TCP (+notcp on a line is ignored, as by dig)" "^;; SERVER: .*\(TCP\)$" 3 &&
    has "ns1.esc.test. 300 IN A 192.0.2.1" && ok
run +short -f "$TMP_DIR/batch.txt";       lines 3 && has "192.0.2.1" && ok
printf 'esc.test SOA +tcp\nns1.esc.test A +bufsize=1000 +qr\n' > "$TMP_DIR/batch_lineopts.txt"
run -f "$TMP_DIR/batch_lineopts.txt"
count "+tcp on a line is ignored (dig 9.20)" "^;; SERVER: .*\(UDP\)$" 2 && has "udp: 1000" && ok
run esc.test SOA ns1.esc.test A ax.test SOA +tcp
count "banner lines" "^; <<>> dag <<>> " 1 && count "global options" "^;; global options: \+cmd$" 1 &&
    count "answers" "status: NOERROR" 3 && count "over TCP (last query only)" "^;; SERVER: .*\(TCP\)$" 1 && ok
# dig skips '#' / ';' / empty lines only before the first query; later ones are queries ("; note" -> ";." and
# "note.", an empty line -> ". NS"), and a line may hold several queries
printf '# leading comment\n;\n\nesc.test SOA\n; note\n\n#x ns1.esc.test A\n' > "$TMP_DIR/batch_comments.txt"
run +noall +question -f "$TMP_DIR/batch_comments.txt"
lines 6 && has ";esc.test. IN SOA" && has ';\;. IN A' && has ";note. IN A" && has ";. IN NS" && has ";#x. IN A" &&
    has ";ns1.esc.test. IN A" && ok
# X-49: TYPE<n> / CLASS<n> above 65535 are domain names, as in dig
run +noall +question x.test TYPE65536 CLASS70000 TYPE65535
lines 3 && has ";x.test. IN A" && has ";TYPE65536. IN A" && has ";CLASS70000. IN TYPE65535" && ok
printf 'esc.test SOA\nesc.test SOA @127.0.0.1 -p 1 +time=1 +tries=1\n' > "$TMP_DIR/batch_unreach.txt"
CUR="-f with an unreachable line: exit status 9"
"$DAG" $S -f "$TMP_DIR/batch_unreach.txt" > "$OUT" 2>&1
rc=$?
if [ "$rc" -eq 9 ]; then has "status: NOERROR" && ok; else echo "FAIL [$CUR]: exit status $rc"; FAILED=$((FAILED + 1)); fi

if command -v dig >/dev/null 2>&1 && dig -v 2>&1 | grep -q "DiG 9\.20\."; then
    echo "=== comparison with $(dig -v 2>&1) ==="
    norm() {
        sed -E -e '/^; <<>> /d' -e '/^;; global options/d' -e '/^;; WHEN:/d' -e '/^;; Query time:/d' \
            -e 's/id: [0-9]+/id: X/' -e 's/(COOKIE: )[0-9a-f]+/\1C/' -e 's/(CLIENT|SERVER): [0-9a-f]+/\1: C/' \
            -e 's/(query_time|response_time): !!timestamp .*/\1: T/' \
            -e 's/(TSIG[[:space:]]+hmac-[a-z0-9]+\. )[0-9]+ ([0-9]+) ([0-9]+)( [A-Za-z0-9+\/=]+)? [0-9]+ /\1T \2 \3 MAC ID /' \
            -e 's/[[:space:]]+/ /g' -e 's/ $//'
    }
    while IFS= read -r c; do
        eval "dig $S $c" 2>/dev/null | norm > "$TMP_DIR/dig.txt"
        eval "\"$DAG\" $S $c +nohexdump" 2>/dev/null | norm > "$TMP_DIR/dag.txt"
        CUR="$c (vs dig)"
        if cmp -s "$TMP_DIR/dig.txt" "$TMP_DIR/dag.txt"; then
            PASSED=$((PASSED + 1))
        else
            echo "FAIL [$CUR]"; diff "$TMP_DIR/dig.txt" "$TMP_DIR/dag.txt" | head -20 | sed 's/^/    /'; FAILED=$((FAILED + 1))
        fi
    done <<EOF
esc.test SOA
esc.test SOA +norec +expire
esc.test SOA +keepalive +qr
esc.test SOA +keepalive +tcp
esc.test SOA +padding=512 +qr
esc.test SOA +nsid +subnet=192.0.2.0/24 +ednsopt=65001:01 +qr
esc.test SOA +edns=1
esc.test SOA +edns=1 +noednsnegotiation
esc.test SOA +edns=1 +showbadvers
esc.test SOA +yaml
esc.test SOA +yaml +qr
esc.test SOA +yaml +noall +answer
esc.test SOA +noall +answer +comments
'c\(p.esc.test' A
'c\(p.esc.test' A +yaml
nx A +search +domain=esc.test
nx A +showsearch +domain=esc.test
nx A +search +domain=esc.test +qr
ax.test SOA $K
ax.test SOA $K +qr
ax.test SOA $K +yaml
ax.test AXFR $K
ax.test AXFR $K +qr
ax.test AXFR
ax.test SOA -y hmac-sha256:k1:AAAA
example.com DNSKEY +multiline
example.com SOA +multiline +norrcomments
+tcp -f $TMP_DIR/batch.txt
+short -f $TMP_DIR/batch.txt
-f $TMP_DIR/batch_lineopts.txt
-f $TMP_DIR/batch_comments.txt
+noall +question x.test TYPE65536 CLASS70000 TYPE65535
ri.rr9.test RESINFO
ri.rr9.test RESINFO +short
ri.rr9.test TYPE261
wa.rr9.test WALLET
e1.rr9.test EID
e1.rr9.test EID +multiline
nl.rr9.test NIMLOC +multiline
ui.rr9.test UINFO
u2.rr9.test UID
g2.rr9.test GID
un.rr9.test UNSPEC
nu.rr9.test NULL
ri.rr9.test RESINFO +yaml
nk.rr9.test KEY
nk.rr9.test KEY +multiline
nk.rr9.test KEY +short
nk.rr9.test KEY +yaml
nk.rr9.test KEY +nocrypto
sv.rr9.test SVCB
sv.rr9.test SVCB +multiline
dk.test DNSKEY
dk.test DNSKEY +multiline
dk.test DNSKEY +rrcomments
dk.test DNSKEY +short
dk.test DNSKEY +short +rrcomments
dk.test DNSKEY +yaml
dk.test DNSKEY +nocrypto
dk.test DNSKEY +nocrypto +rrcomments
dk.test DNSKEY +multiline +nocrypto
dk.test DNSKEY +multiline +nocrypto +norrcomments
dk.test DNSKEY +multiline +norrcomments
k1.dk.test KEY +multiline
k2.dk.test KEY +multiline
k3.dk.test KEY +rrcomments
k1.dk.test KEY +nocrypto
dk.test CDNSKEY +multiline
EOF
    # several queries on the command line: +nohexdump must precede the first query to be global for dag
    c="esc.test SOA ns1.esc.test A ax.test SOA +tcp"
    eval "dig $S $c" 2>/dev/null | norm > "$TMP_DIR/dig.txt"
    eval "\"$DAG\" $S +nohexdump $c" 2>/dev/null | norm > "$TMP_DIR/dag.txt"
    CUR="$c (vs dig)"
    if cmp -s "$TMP_DIR/dig.txt" "$TMP_DIR/dag.txt"; then
        PASSED=$((PASSED + 1))
    else
        echo "FAIL [$CUR]"; diff "$TMP_DIR/dig.txt" "$TMP_DIR/dag.txt" | head -20 | sed 's/^/    /'; FAILED=$((FAILED + 1))
    fi
else
    echo "SKIP: dig 9.20 not installed; direct comparison not run"
fi

echo "========================================================="
echo "passed=$PASSED failed=$FAILED"
[ "$FAILED" -eq 0 ] || exit 1
echo "PASS: dag output matches dig 9.20"

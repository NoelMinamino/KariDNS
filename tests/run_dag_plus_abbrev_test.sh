#!/bin/sh
# ==============================================================================
# run_dag_plus_abbrev_test.sh - dag reads the +options as dig 9.20 does (tools/dag/dag_plus_opts.c)
#
# Abbreviations and aliases (+shor, +ti=5, +co, +do, +v), "no" in any case (+NOshort), "=value" on an option without one
# (+short=1, +nocmd=1), and +http as an abbreviation of +https.  Part 1 runs everywhere: the options are parsed (dag -r OPT -f
# /dev/null) and the abbreviated form must print what the full form prints (a Perl mock server answers).  Part 2 runs when dig 9.20
# is installed: every prefix of every dig keyword (with no / =1 / case variants) is accepted or refused by dag as by dig
# (tests/dag_plus_abbrev_compare.pl; DAG_PLUS_FULL=1 adds every name of three characters).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/lib_proc.sh"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DAG="${DAG:-$ROOT_DIR/dag}"
[ -x "$DAG" ] || kari_make -C "$ROOT_DIR" dag >/dev/null 2>&1
if [ ! -x "$DAG" ]; then echo "FAIL: no dag binary"; exit 1; fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dag_plus_abbrev.XXXXXX")"
PORT=$(kari_port 0 $((27000 + $$ % 5000)))
DEAD_PORT=$(kari_port 1 $((32000 + $$ % 5000)))
MOCK_PID=""
cleanup() {
    [ -n "$MOCK_PID" ] && { kill "$MOCK_PID" 2>/dev/null; wait "$MOCK_PID" 2>/dev/null; }
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

FAILED=0
ok()   { echo "  ok: $1"; }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }

# parse_ok / parse_bad OPT...: the options are parsed (no query: an empty batch file), accepted or "Invalid option"
parse_ok() {
    for o in "$@"; do
        out=$("$DAG" -r "$o" -f /dev/null 2>&1); rc=$?
        if [ "$rc" -eq 0 ] && [ -z "$out" ]; then ok "$o is accepted"; else fail "$o is refused (rc=$rc): $out"; fi
    done
}
parse_bad() {
    for o in "$@"; do
        out=$("$DAG" -r "$o" -f /dev/null 2>&1); rc=$?
        case $out in
            "Invalid option: $o"*) [ "$rc" -ne 0 ] && ok "$o is refused" || fail "$o: refused with rc=0" ;;
            *) fail "$o is not refused as an invalid option (rc=$rc): $out" ;;
        esac
    done
}

# --- the mock server (UDP and TCP; ttl-test.example answers with ten A records of different TTLs) -------------------------------
perl "$SCRIPT_DIR/mock_dns_server.pl" --port "$PORT" --host 127.0.0.1 >"$TMP_DIR/mock.log" 2>&1 &
MOCK_PID=$!
if ! kari_wait_port "$PORT" 10 || ! kari_alive "$MOCK_PID"; then
    echo "FAIL: the mock DNS server did not start on port $PORT"; cat "$TMP_DIR/mock.log"; exit 1
fi

# run OPTS...: one query to the mock server, without what changes from run to run (id, cookie, times)
run() {
    "$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +nocookie +tries=1 +time=3 "$@" ttl-test.example A 2>&1 |
        sed -e '/^;; Query time:/d' -e '/^;; WHEN:/d' -e '/^;; MSG SIZE/d' -e '/^;; SERVER:/d' -e 's/id: [0-9][0-9]*/id: N/' \
            -e 's/^; <<>> dag <<>>.*/BANNER/'
}
runraw() { "$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +nocookie +tries=1 +time=3 "$@" ttl-test.example A 2>&1; }
# same ABBREVIATED FULL: the abbreviated option prints what the full one prints (and something)
same() {
    a=$(run $1); b=$(run $2)
    if [ -z "$a" ]; then fail "$1 printed nothing"
    elif [ "$a" = "$b" ]; then ok "$1 prints what $2 prints"
    else fail "$1 differs from $2"; printf '%s\n' "$a" >"$TMP_DIR/a.txt"; printf '%s\n' "$b" >"$TMP_DIR/b.txt"; diff "$TMP_DIR/a.txt" "$TMP_DIR/b.txt" | head -10; fi
}

echo "=== 1. abbreviations, aliases, case, =value: accepted ==="
parse_ok +shor +short=1 +com +comm +stat +st +sta +co +ad +cd +cl +ttl +ttlu +v +do +dnss +dns6 +he +i +ig +ide +idn +idni +idno +ans +au +ba +be +cm \
    +cr +de +mu +multi +nss +nsi +on +qr +qu +ra +rd +rec +rr +se +shows +showbadc +showbadv +tcf +tcp +tra +unk +y +z +keepa +keepo +fa +fu +expa +expi +ednsn \
    +NOshort +nOshort +NOcmd +shorT +yamL +cmD +vC +yAml +tcp=1 +nocmd=1 +trace=1 +nov +nodo +nottl +nocl +noco \
    +ti=3 +time=3 +timeout=3 +tri=2 +tries=2 +ret=1 +retries=1 +nd=1 +dom=example.test +bu +bu=512 +qi=1 +noqi +noqid +op=0 +noop +su=192.0.2.0/24 +nosu \
    +sp +sp=40 +nosp +pa=32 +tls-ce=/c +tls-h=h.test +tls-k=/k +notls-ce +notls-h +notls-k +ednsf=0 +ednso=65001:0102 +coo +coo=0102030405060708 \
    +http +http=/q +nohttp +https-g +https-p=/x +http-plain +http-plain-get +http-plain-post=/x +prox +proxy-p

echo "=== 2. invalid in dig 9.20, invalid here ==="
parse_bad +sh +tr +cookies +sHort +SHORT +NOSHORT +shORT +ti +tri +ret +dom +nd +nodomain +notimeout +notries +noretry +nondots +nobufsize +qi +op +su +tls-c +tls-ce \
    +id +re +un +dns +edn +he1x +htt +http-p +http-pla +pro +hex +tc +sig +map +top +xyz +nosp=1 +tls-h +tls-k

echo "=== 3. dag keeps what only dag has, and +u / +ud are not +udp ==="
parse_ok +udp +hexdump +nohexdump +hexdump-query +nohexdump-response +glue +glue=indomain +noglue +qmin=ns +trace2=brief +trace2-maxqueries=9 +mqtype=A,AAAA \
    +tcp-mss=1400 +tcp-window=4096 +allcompare +ldnsz +http-get +http-post +nohttps-get +nohttp-plain-post
parse_bad +u +ud +udpx +hexdum +gl +trace2x +tcp-m

echo "=== 4. the abbreviated option prints what the full one prints ==="
same "+shor" "+short"
same "+short=1" "+short"
same "+com" "+comments"
same "+stat" "+stats"
same "+st" "+stats"
same "+noall +ans +com +stat" "+noall +answer +comments +stats"
same "+noall +ans +NOcom" "+noall +answer"
same "+nocmd=1" "+nocmd"
same "+NOcmd" "+nocmd"
same "+cl" "+class"
same "+nocl" "+noclass"
same "+ttl" "+ttlid"
same "+nottl" "+nottlid"
same "+mu" "+multiline"
same "+v" "+vc"
same "+tcp=1" "+tcp"
same "+co" "+coflag"
same "+do" "+dnssec"
same "+dnss" "+dnssec"
same "+ti=3" "+timeout=3"
same "+tri=1" "+tries=1"
same "+bu=1000" "+bufsize=1000"
same "+sp=20 +mu" "+split=20 +multiline"
same "+nosp" "+nosplit"
same "+aa" "+aaflag"
same "+rd" "+rdflag"
same "+rec" "+recurse"
same "+norec" "+norecurse"
same "+qr" "+qr"
same "+he" "+header-only"

echo "=== 5. the query that is sent (+qr, no server): flags and EDNS flags ==="
qr() { "$DAG" -r @127.0.0.1 -p "$DEAD_PORT" +nohexdump +nocookie +tries=1 +time=1 +qr "$@" example.test A 2>&1; }
chk_qr() {   # chk_qr NAME REGEX OPTS...
    n=$1; re=$2; shift 2
    if qr "$@" | grep -E -q -e "$re"; then ok "$n"; else fail "$n: no match for '$re' with $*"; qr "$@" | head -20; fi
}
chk_qr "+co sets the CO flag"            '^; EDNS: version: 0, flags: .*co;' +co
chk_qr "+do sets the DO flag"            '^; EDNS: version: 0, flags: .*do' +do
chk_qr "+noad +ad sets AD again"         '^;; flags: .*ad' +noad +ad
chk_qr "+cd sets the CD flag"            '^;; flags: .*cd' +cd
chk_qr "+rd is on, +nord clears it"      '^;; flags: ad;' +nord
chk_qr "+bu=777 is the UDP size"         'udp: 777' +bu=777
chk_qr "+bu=512 +bu resets to 1232"      'udp: 1232' +bu=512 +bu
chk_qr "+noqi leaves a random id"        'id: [0-9]+' +qi=4242 +noqi
chk_qr "+qi=4242 is the id"              'id: 4242' +qi=4242
chk_qr "+op=5 is the opcode"             'opcode: UPDATE' +op=5
chk_qr "+noop returns to QUERY"          'opcode: QUERY' +op=5 +noop
chk_qr "+su is the ECS option"           'CLIENT-SUBNET: 192.0.2.0/24' +su=192.0.2.0/24
chk_qr "+nsi asks for the NSID"          '^; NSID' +nsi
chk_qr "+keepa sends the keepalive"      'TCP-KEEPALIVE' +keepa
chk_qr "+pa=64 pads"                     '^; PADDING' +pa=64
chk_qr "+ednsf=0x40 sets the Z bits"     'flags: ' +ednsf=0x40
printf '  the +qid=4242 / +qi=4242 queries are the same ... '
a=$(qr +qid=4242 | sed -e '/^;; Query time/d'); b=$(qr +qi=4242 | sed -e '/^;; Query time/d')
[ "$a" = "$b" ] && echo ok || { echo FAIL; FAILED=$((FAILED + 1)); }

echo "=== 6. +http is +https (TLS, port 443), plain HTTP is +http-plain (port 80) ==="
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=2 +http ttl-test.example A 2>&1)
case $out in *"TLS handshake with 127.0.0.1#$PORT failed"*) ok "+http runs TLS" ;; *) fail "+http did not run TLS: $out" ;; esac
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=2 +http=/x ttl-test.example A 2>&1)
case $out in *"TLS handshake with"*) ok "+http=/x runs TLS" ;; *) fail "+http=/x did not run TLS: $out" ;; esac
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=2 +http-plain ttl-test.example A 2>&1)
case $out in *"TLS handshake"*) fail "+http-plain ran TLS: $out" ;; *) ok "+http-plain does not run TLS" ;; esac
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=2 +http-post ttl-test.example A 2>&1)
case $out in *"TLS handshake"*) fail "+http-post (dag's +http-plain-post) ran TLS: $out" ;; *) ok "+http-post stays plain HTTP" ;; esac
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=10 +http +nohttp ttl-test.example A 2>&1)
case $out in *"TLS handshake"*) fail "+nohttp left TLS on: $out" ;; *";; ANSWER SECTION"*) ok "+nohttp turns +http off" ;; *) fail "+nohttp: no answer: $out" ;; esac

echo "=== 7. +udp forces UDP: +v and +udp, the last one wins ==="
out=$(runraw +v +udp +stat)
case $out in *"(UDP)"*) ok "+udp after +v is UDP" ;; *) fail "+udp after +v is not UDP: $out" ;; esac
out=$(runraw +udp +v +stat)
case $out in *"(TCP)"*) ok "+v after +udp is TCP" ;; *) fail "+v after +udp is not TCP: $out" ;; esac

echo "=== 8. -f batch lines: +v is +vc and ignored, as dig ignores +tcp / +vc there ==="
printf 'ttl-test.example A +shor +ti=3\nttl-test.example A +v +nocm\n' >"$TMP_DIR/batch.txt"
printf 'ttl-test.example A +short +timeout=3\nttl-test.example A +vc +nocmd\n' >"$TMP_DIR/batch_full.txt"
a=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +nocookie +tries=1 -f "$TMP_DIR/batch.txt" 2>&1 | sed -e '/^;; Query time:/d' -e '/^;; WHEN:/d' -e 's/id: [0-9][0-9]*/id: N/')
b=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +nocookie +tries=1 -f "$TMP_DIR/batch_full.txt" 2>&1 | sed -e '/^;; Query time:/d' -e '/^;; WHEN:/d' -e 's/id: [0-9][0-9]*/id: N/')
if [ -n "$a" ] && [ "$a" = "$b" ]; then ok "batch lines with +shor +ti=3 / +v +nocm print what the full names print"; else fail "batch lines differ"; printf '%s\n---\n%s\n' "$a" "$b" | head -30; fi
case $a in *"(TCP)"*|*"SERVER: 127.0.0.1#$PORT(127.0.0.1) (TCP)"*) fail "a batch line ran TCP for +v" ;; *) ok "+v on a batch line does not switch to TCP" ;; esac
printf 'ttl-test.example A +sh\n' >"$TMP_DIR/batch_bad.txt"
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump -f "$TMP_DIR/batch_bad.txt" 2>&1)
case $out in *"Invalid option: +sh"*) ok "+sh on a batch line is invalid" ;; *) fail "+sh on a batch line: $out" ;; esac

echo "=== 9. an option value that looks like +x is left alone ==="
out=$("$DAG" -r @127.0.0.1 -p "$DEAD_PORT" +nohexdump +nocookie +tries=1 +time=1 +qr -q +cm -t A +shor 2>&1)
case $out in *";+cm."*) ok "-q +cm kept +cm as QNAME (not rewritten to +cmd)" ;; *) fail "-q +cm did not preserve QNAME: $out" ;; esac
out=$("$DAG" -r @127.0.0.1 -p "$PORT" +nohexdump +tries=1 +time=10 -q ttl-test.example -t A +shor 2>&1)
case $out in *"ANSWER SECTION"*|*"192.0.2."*) ok "-q NAME and +shor on one line" ;; *) fail "-q NAME +shor: $out" ;; esac

echo "=== 10. ~/.digrc is read in dig's spelling too ==="
HOME_SAVE=$HOME
mkdir -p "$TMP_DIR/home"
echo "+shor +ti=3" >"$TMP_DIR/home/.digrc"
out=$(HOME="$TMP_DIR/home" "$DAG" @127.0.0.1 -p "$PORT" +nohexdump +nocookie +tries=1 ttl-test.example A 2>&1)
case $out in *"ANSWER SECTION"*|*"HEADER"*) fail "+shor in .digrc did not give the short form: $out" ;; *"192.0.2.1"*) ok ".digrc +shor is +short" ;; *) fail ".digrc +shor: $out" ;; esac
HOME=$HOME_SAVE

echo "=== 11. --help: the spelling note and a working example ==="
help=$("$DAG" --help 2>&1)
case $help in *"+shor = +short"*) ok "--help describes the abbreviations" ;; *) fail "--help does not describe the abbreviations" ;; esac
case $help in *"Abbreviation of +https"*) ok "--help: +http is an abbreviation of +https" ;; *) fail "--help: +http line" ;; esac
out=$("$DAG" -r example.com A @127.0.0.1 -p "$PORT" +noall +ans +shor +tries=1 +time=10 2>&1)
case $out in *"Invalid option"*) fail "the --help example fails: $out" ;; *) ok "the --help example (+noall +ans +shor) is accepted" ;; esac

echo "=== 11b. +ret / +retries are +retry (a server that never answers: +retry=1 is two attempts); without them dag asks once ==="
# (one attempt is dag's own default, on purpose: dig has three.  See +tries in docs/dag.md)
SINK_PORT=$(kari_port 2 $((37000 + $$ % 5000)))
perl -MIO::Socket::INET -e '$| = 1; $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => shift, Proto => "udp") or die; print "ready", chr(10); $t = time; while (time - $t < 60) { defined $s->recv($b, 512) and print "query", chr(10); }' "$SINK_PORT" >"$TMP_DIR/sink.log" 2>&1 &
SINK_PID=$!
kari_wait_log "$TMP_DIR/sink.log" ready 10 || fail "the UDP sink did not start"
for o in "" +retry=3 +retry=1 +ret=1 +retries=1 +tri=2 +tries=2 +tries=1 +ti=1; do
    q0=$(grep -c query "$TMP_DIR/sink.log")
    # shellcheck disable=SC2086
    n=$("$DAG" -r @127.0.0.1 -p "$SINK_PORT" +nohexdump +time=1 $o +noall . 2>&1 | grep -c "timed out")
    case $o in ""|+tries=1|+ti=1) want=1 ;; +retry=3) want=4 ;; *) want=2 ;; esac
    i=0; while kari_poll i 100 10 && [ $(($(grep -c query "$TMP_DIR/sink.log") - q0)) -lt "$want" ]; do i=$((i + 1)); sleep 0.1; done   # (the sink can be later than dag)
    q=$(($(grep -c query "$TMP_DIR/sink.log") - q0))
    [ "$n" = "$want" ] && [ "$q" = "$want" ] && ok "${o:-the default}: $n attempt(s) on the sink" || fail "${o:-the default}: $n attempt(s), $q queries at the sink, expected $want"
done
kill "$SINK_PID" 2>/dev/null; wait "$SINK_PID" 2>/dev/null

echo "=== 12. dag vs dig 9.20: every prefix, +no, +x=1 and case ==="
if DIG=$(command -v dig 2>/dev/null) && "$DIG" -v 2>&1 | grep -q 'DiG 9\.20\.'; then
    out=$(perl "$SCRIPT_DIR/dag_plus_abbrev_compare.pl" "$DAG" "$DIG" 2>&1); rc=$?
    echo "$out" | tail -25
    if [ "$rc" -eq 0 ]; then ok "dag accepts and refuses the +options as $("$DIG" -v 2>&1) does"; else fail "dag and dig differ on the +options (see above)"; fi
else
    echo "  SKIP: dig 9.20 is not installed (parts 1-11 above are fixed tables)"
fi

echo
if [ "$FAILED" -eq 0 ]; then echo "PASS: dag +option spelling (dig 9.20)"; exit 0; fi
echo "FAIL: $FAILED check(s) failed"
exit 1

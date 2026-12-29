#!/bin/sh
# run_dag_axfr_cut_test.sh - a zone transfer that is cut before its last SOA is no success: dag says so and ends with status 9, as dig 9.20
#
# dag printed the records that had come, its statistics, and ended with status 0: a script took a part of a zone for the zone.
#   1. the servers of tests/mock_xfr_cut.pl (a transfer that goes wrong in one way each): the exit status and the last words of dag, over TCP; needs no dig
#   2. the same, and what is printed, against dig 9.20 for TCP and TLS, AXFR and IXFR, +short, +yaml, +onesoa, +tries=2, a TSIG key (SKIP without dig 9.20; TLS without IO::Socket::SSL)
#   3. dag -f, two queries on a line (the exit status of several, as dig 9.20), --replay
#   4. how long dag waits, as dig 9.20: +time for each message as a whole (10 s without it), 30 s for a TLS handshake, however the octets of a TLS record come (tests/mock_tls_pieces.pl);
#      a kept connection (+keepopen) that says nothing in time is not opened again
# Bounded waits only.  SKIP without perl.
#
# Usage: sh tests/run_dag_axfr_cut_test.sh      (DAG=./dag-asan, DIG=..., DNS_TLS_MOCK=... for other builds)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"; DIG="${DIG:-dig}"; MOCK="${DNS_TLS_MOCK:-./dns_tls_mock}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_xfrcut.XXXXXX") || exit 1
PIDS=""
cleanup() { for p in $PIDS; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=$((FAILED + 1)); }
perl tests/mock_xfr_cut.pl "$(kari_port_outside 0)" > "$W/tcp" 2>&1 & PIDS="$!"
kari_wait_log "$W/tcp" '^port ' 10 || { cat "$W/tcp"; echo "FAIL: mock_xfr_cut.pl did not start"; exit 1; }
P=$(sed -n 's/^port //p' "$W/tcp"); PT=""
if perl -MIO::Socket::SSL -e 1 2>/dev/null; then
    [ -x "$MOCK" ] || kari_make dns_tls_mock >/dev/null 2>&1
    "$MOCK" --certs "$W" && { perl tests/mock_xfr_cut.pl "$(kari_port_outside 1)" "$W/server.pem" "$W/server.key" > "$W/tls" 2>&1 & PIDS="$PIDS $!"; }
    kari_wait_log "$W/tls" '^port ' 10 && PT=$(sed -n 's/^port //p' "$W/tls") || fail "mock_xfr_cut.pl with TLS: $(cat "$W/tls")"
else
    echo "SKIP: no IO::Socket::SSL: nothing over TLS"
fi
perl tests/mock_xfr_cut.pl "$(kari_port_outside 2)" http > "$W/http" 2>&1 & PIDS="$PIDS $!"
kari_wait_log "$W/http" '^port ' 10 || { cat "$W/http"; echo "FAIL: mock_xfr_cut.pl http did not start"; exit 1; }
PH=$(sed -n 's/^port //p' "$W/http")
O="+nocookie +tries=1 +noall +answer +time=10"
# time_of ZONE: a short limit only where the server is silent: a host that is busy is late, too
time_of() { case $1 in stall*|hstall*|slow*) echo +time=1 ;; *) echo +time=10 ;; esac; }

# ---------------------------------------------------------------- 1. ZONE|TYPE|STATUS|the last line|why it was cut, in dig's words
while IFS='|' read -r z t want last why; do
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$P" +nohexdump $O "$(time_of "$z")" "$z.zone.test" "$t" > "$W/out" 2> "$W/err" < /dev/null; rc=$?
    l=$(grep -v '^$' "$W/out" | tail -1)
    [ "$rc" -eq "$want" ] && case "$l" in *"$last") true ;; *) false ;; esac || fail "$z $t: status $rc, $want expected; the end: '$l', '$last' expected"
    [ -z "$why" ] || grep -q "^;; communications error to 127\.0\.0\.1#$P: $why\$" "$W/out" || fail "$z $t: '$why' expected: $(grep 'communications' "$W/out")"
done <<'EOT'
ok|AXFR|0|3 1 2 3 4
one|AXFR|0|3 1 2 3 4
eof0|AXFR|9|;; no servers could be reached|end of file
eof1|AXFR|9|;; no servers could be reached|end of file
eof2|AXFR|9|;; no servers could be reached|end of file
rst1|AXFR|9|;; no servers could be reached|connection reset
hrst1|AXFR|9|;; no servers could be reached|connection reset
len1|AXFR|9|;; no servers could be reached|end of file
half1|AXFR|9|;; no servers could be reached|end of file
stall1|AXFR|9|;; no servers could be reached|timed out
hstall1|AXFR|9|;; no servers could be reached|timed out
ref0|AXFR|0|; Transfer failed.
ref1|AXFR|0|; Transfer failed.
none1|AXFR|0|; Transfer failed.
nosoa|AXFR|0|; Transfer failed.  Didn't start with SOA answer.
incr|IXFR=1|0|3 1 2 3 4
incrcut|IXFR=1|9|;; no servers could be reached
uptodate|IXFR=3|0|3 1 2 3 4
eof1|IXFR=1|9|;; no servers could be reached
EOT
# over HTTPS the one message has to be the whole zone
for z in "one 0 2" "eof1 9 1" "ref0 0 0"; do
    # shellcheck disable=SC2086
    set -- $z
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$PH" +http-plain +nohexdump $O "$1.zone.test" AXFR > "$W/out" 2>&1 < /dev/null; rc=$?
    [ "$rc" -eq "$2" ] && [ "$(grep -c SOA "$W/out")" -eq "$3" ] || fail "$1 over HTTP: status $rc, $2 expected: $(cat "$W/out")"
done
[ "$FAILED" -eq 0 ] && echo "ok: a transfer that is cut ends with status 9"

# ---------------------------------------------------------------- 2. dig
# plain FILE: without what differs from run to run
plain() { sed -e 's/, id: [0-9]*$//' -e '/^$/d' -e '/^; <<>>/d' -e '/^; (1 server/d' -e '/^;; global options/d' \
    -e '/^;; Query time/d' -e '/^;; SERVER/d' -e '/^;; WHEN/d' -e '/_time: /d' -e '/ id: /d' -e '/message_size: /d' -e '/_port: /d' -e 's/ID [0-9]*, got [0-9]*/ID N, got M/' \
    -e 's/hmac-sha256\. .*/hmac-sha256. MAC/' -e 's/#[0-9][0-9]*: /#P: /' -e 's/^.. .. \(8[0-9a-f] .. .*  \).*/\1/' "$1"; }
N=0; AGAIN=0
# ask_dig FILE ARGS: dig, its output in FILE.  dig binds its source port with SO_REUSEADDR before it connects, so FreeBSD can give it one whose last connection to this server is
# still in TIME_WAIT: connect() then fails with "address in use" (1 of some 10,000 here).  Only then it is asked again, 3 times at most.
# (+yaml has no reason: there it is a dig that failed while the server saw no connection)
seen() { cat "$W/tcp" "$W/tls" 2>/dev/null | grep -c '^connection'; }
ask_dig() {
    f=$1; shift
    for try in 1 2 3; do
        c0=$(seen); "$DIG" "$@" > "$f" 2>&1 < /dev/null; r1=$?
        grep -q '^;; Connection to .* failed: address in use\.$' "$f" || { [ "$r1" -eq 9 ] && grep -q '^- type: DIG_ERROR' "$f" && [ "$(seen)" -eq "$c0" ]; } || return "$r1"
        AGAIN=$((AGAIN + 1))
    done
    return "$r1"
}
# same OPTIONS -- ZONES: both programs on every zone (NAME or NAME,TYPE); $AFTER: options behind the type
AFTER=""
same() {
    o=""; while [ "$1" != -- ]; do o="$o $1"; shift; done; shift
    for zt in "$@"; do
        z=${zt%%,*}; t=AXFR; [ "$z" = "$zt" ] || t=${zt#*,}
        # shellcheck disable=SC2086
        { ask_dig "$W/o1" -r @127.0.0.1 $o "$(time_of "$z")" "$z.zone.test" "$t" $AFTER; r1=$?; "$DAG" -r @127.0.0.1 $o "$(time_of "$z")" "$z.zone.test" "$t" $AFTER +nohexdump > "$W/o2" 2> "$W/err" < /dev/null; r2=$?; }
        plain "$W/o1" > "$W/p1"; plain "$W/o2" > "$W/p2"; N=$((N + 1))
        [ "$r1" -eq "$r2" ] && cmp -s "$W/p1" "$W/p2" || fail "$o $z $t $AFTER: dig status $r1, dag status $r2: $(diff "$W/p1" "$W/p2" | head -12)"
    done
}
if "$DIG" -v 2>&1 | grep -q 'DiG 9\.20\.'; then
    B=$FAILED
    Z="ok one eof0 eof1 eof2 rst1 len1 half1 hrst1 ref0 ref1 sfd1 nosoa none0 none1 id1 bad1 junk1 short1 opcode1 quest1 incr,IXFR=1 incrcut,IXFR=1 uptodate,IXFR=3 eof1,IXFR=1 eof0,IXFR=1 one,IXFR=1"
    X="+nocookie +tries=1"
    # shellcheck disable=SC2086
    {
    same -p "$P" $X -- $Z stall0 stall1 hstall1
    same -p "$P" $X +tcp -- eof0,A rst0,A half0,A stall0,A ok,A
    same -p "$P" $X +short -- $Z hstall1
    same -p "$P" $X +yaml -- $Z stall1
    same -p "$P" $X -- slow0 slow1
    same -p "$P" $X +tcp -- slow0,A
    [ -z "$PT" ] || same -p "$PT" $X +tls -- slow0 slow1
    same -p "$P" $X +onesoa -- ok one eof2 eof1 behind incr,IXFR=1 one,IXFR=1
    same -p "$P" $X +onesoa +short -- ok one behind incr,IXFR=1
    same -p "$P" $X +onesoa +yaml -- ok one incr,IXFR=1
    same -p "$P" $X -- behind behind,IXFR=1 many
    for o in "+noall" "+noall +answer" "+noanswer" "+noall +stats" "+noall +additional" "+noadditional" "+noall +short" "+short +noall" "+noall +yaml" "+noall +comments" "+noall +question" "+noall +answer +comments +question" "+comments +noall" "+comments" \
        "+question +comments +nocomments" "+all" "+yaml +question" "+yaml +comments" "+onesoa +comments"; do
        same -p "$P" $X $o -- ok eof1 ref0 ref1 nosoa none1 incr,IXFR=1
        same -p "$P" $X +tcp $o -- ok,A
        same -p "$P" $X $o -y hmac-sha256:k.test:c2VjcmV0c2VjcmV0c2VjcmV0 -- ok
    done
    same -p "$P" +nocookie +tries=2 -- ok eof0 eof1 rst1 ref1 nosoa incrcut,IXFR=1
    same -p "$P" +nocookie +tries=2 +tcp -- eof0,A stall0,A
    same -p "$P" $X -y hmac-sha256:k.test:c2VjcmV0c2VjcmV0c2VjcmV0 -- ok nosig0 nosig1 badsig1 badsig2 eof1 eof2 ref0 ref1
    [ -z "$PT" ] || same -p "$PT" $X +tls -- eof0,A stall0,A ok eof0 eof1 eof2 rst1 len1 half1 hrst1 stall1 hstall1 ref1 none1 incrcut,IXFR=1
    }
    for AFTER in +all +comments +question "+comments +noall" "+noall +comments" "+all +nocomments"; do
        same -p "$P" $X -- ok ref0 eof1 incr,IXFR=1
    done
    AFTER=""
    for o in +qr "+qr +comments" "+qr +question" "+qr +noall +comments"; do same -p "$P" $X $o -- ok eof1; done
    # the empty lines too
    for o in +comments +question "+comments +question" "+noall +comments" "+noall +question"; do for q in "one AXFR" "one A" "ok AXFR"; do
        # shellcheck disable=SC2086
        {
        ask_dig "$W/o1" -r @127.0.0.1 -p "$P" $X +time=10 +tcp $o +nocmd +nostats ${q% *}.zone.test ${q#* }; sed 's/, id: .*//' "$W/o1" > "$W/p1"
        "$DAG" -r @127.0.0.1 -p "$P" $X +time=10 +tcp $o +nocmd +nostats +nohexdump ${q% *}.zone.test ${q#* } 2>&1 < /dev/null | sed 's/, id: .*//' > "$W/p2"
        }
        cmp -s "$W/p1" "$W/p2" || fail "$q $o, with the empty lines: $(diff "$W/p1" "$W/p2" | head -12)"
    done; done
    [ "$FAILED" -eq "$B" ] && echo "ok: as $("$DIG" -v 2>&1): $N transfers, the same output and status"
    [ "$AGAIN" -eq 0 ] || echo "NOTE: dig could not connect from its source port (address in use) $AGAIN times and was asked again"
else
    echo "SKIP: no dig 9.20: not compared"
fi

# ---------------------------------------------------------------- 3. several queries, --replay
B=$FAILED
# the status of several queries is as in dig: 9 if the last one could not be had, 0 after a later one that was (docs/dag.md)
HAVE_DIG=""
"$DIG" -v 2>&1 | grep -q 'DiG 9\.20\.' && HAVE_DIG=1
# several WANT SOAS ARGS: dag ends with status WANT after SOAS lines with a SOA, and so does dig 9.20 if it is here
several() {
    want=$1; soas=$2; shift 2
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$P" +nohexdump $O "$@" > "$W/out" 2>&1 < /dev/null; rc=$?
    [ "$rc" -eq "$want" ] && [ "$(grep -c SOA "$W/out")" -eq "$soas" ] || fail "dag $*: status $rc, not $want: $(cat "$W/out")"
    [ -n "$HAVE_DIG" ] || return 0
    # shellcheck disable=SC2086
    "$DIG" -r @127.0.0.1 -p "$P" $O "$@" > "$W/out" 2>&1 < /dev/null; rc=$?
    [ "$rc" -eq "$want" ] || fail "dig $*: status $rc, not $want: $(cat "$W/out")"
}
several 0 3 eof1.zone.test AXFR ok.zone.test AXFR
several 9 3 ok.zone.test AXFR eof1.zone.test AXFR
printf 'ok.zone.test AXFR\neof1.zone.test AXFR\nok.zone.test AXFR\n' > "$W/batch"
several 0 5 -f "$W/batch"
printf 'ok.zone.test AXFR\neof1.zone.test AXFR\n' > "$W/batch"
several 9 3 -f "$W/batch"
printf 'eof1.zone.test AXFR\nok.zone.test AXFR\n' > "$W/batch"
several 0 3 +keepopen -f "$W/batch"
# a value dig cannot read: nothing of the command line runs; in a batch file the lines before it have run
several 10 0 ok.zone.test AXFR ok.zone.test AXFR +time=x
printf 'ok.zone.test AXFR\nok.zone.test AXFR +time=x\nok.zone.test AXFR\n' > "$W/bad"
several 10 2 -f "$W/bad"
# one server: +short prints data only; +yaml documents only, for a list of servers too
for a in "ok.zone.test AXFR" "ok.zone.test A +tcp @127.0.0.1,127.0.0.1" "ok.zone.test AXFR one.zone.test AXFR" "-f $W/batch"; do
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$P" +nocookie +time=10 +short $a 2>/dev/null < /dev/null | grep -v '^[0-9.]*$\|^ns\.[a-z0-9]*\.zone\.test\. h\.' | grep -v 'communications error\|no servers' > "$W/out"
    [ ! -s "$W/out" ] || [ "$a" != "${a#*127.0.0.1,}" ] || fail "+short $a prints more than data: $(cat "$W/out")"
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$P" +nocookie +time=10 +yaml $a 2>/dev/null < /dev/null | grep '^;\|^SERVER\|^--' > "$W/out"
    [ ! -s "$W/out" ] || fail "+yaml $a prints more than documents: $(cat "$W/out")"
done
# +yaml: what ends or spoils a transfer without a word in the documents (as dig) is said on stderr, once, and nothing of it on stdout
# said ZONE WORDS ARGS
said() {
    z=$1; words=$2; shift 2
    "$DAG" -r @127.0.0.1 -p "$P" +nocookie +time=10 +yaml "$z.zone.test" AXFR "$@" > "$W/out" 2> "$W/err" < /dev/null; rc=$?
    [ "$rc" -eq 0 ] && [ "$(grep -c "$words" "$W/err")" -eq 1 ] && [ "$(wc -l < "$W/err")" -eq 1 ] && ! grep -q '^;;' "$W/out" || fail "+yaml $z $*: status $rc: $(cat "$W/err"; grep '^;;' "$W/out")"
}
K=hmac-sha256:k.test:c2VjcmV0c2VjcmV0c2VjcmV0
said junk1 'Got bad packet: .*: the zone transfer has ended before its last SOA'
said short1 'too short or has another question: the zone transfer has ended'
said quest1 'too short or has another question: the zone transfer has ended'
said badsig2 "^;; Couldn't verify signature: tsig verify failure" -y "$K"
said nosig2 'MUST contain TSIG but none was found' -y "$K"
# replay TRANSPORT PORT ZONE RECEIVED [why the warning says the transfer ended]
replay() {
    echo "$3.zone.test AXFR" > "$W/one"
    "$DAG" --replay "$W/one" --server1 "127.0.0.1:$2" --transport "$1" --timeout-ms 2000 > "$W/out" 2> "$W/err" < /dev/null
    grep -q "Received: *$4" "$W/out" || fail "--replay $1 $3: $(cat "$W/out" "$W/err")"
    [ "$4" -eq 1 ] || grep -q "ended before its last SOA (${5:-})" "$W/err" || fail "--replay $1 $3: '${5:-}' not said: $(cat "$W/err")"
}
T='timed out: nothing for 2000 ms, --timeout-ms'
while IFS='|' read -r z n why; do
    replay tcp "$P" "$z" "$n" "$why"
    [ -z "$PT" ] || replay tls "$PT" "$z" "$n" "$why"
done <<EOT
ok|1
one|1
ref0|1
eof1|0|end of file
eof2|0|end of file
half1|0|end of file
rst1|0|connection reset
hrst1|0|connection reset
none1|0|a message without records
stall1|0|$T
hstall1|0|$T
EOT
# a transfer that never ends: 60 times --timeout-ms for all of it.  --timeout-ms holds for each read as well: a mock that a busy host holds up for that long ends the transfer
# "before its last SOA", which is not what is tested here.  Then it is asked again, 3 times in all
for z in endless drip; do
    echo "$z.zone.test AXFR" > "$W/one"
    for try in 1 2 3; do
        t0=$(date +%s)
        timeout 60 "$DAG" --replay "$W/one" --server1 "127.0.0.1:$P" --transport tcp --timeout-ms 100 > "$W/out" 2> "$W/err" < /dev/null; rc=$?; t1=$(date +%s)
        grep -q 'ended before its last SOA (timed out' "$W/err" || break
        echo "NOTE: --replay $z, try $try: a read waited 100 ms, after $((t1 - t0)) s"
    done
    [ "$rc" -ne 124 ] && [ $((t1 - t0)) -ge 5 ] && grep -q "Received: *0" "$W/out" && grep -q 'was given up: no last SOA within 6000 ms' "$W/err" || fail "--replay $z: status $rc after $((t1 - t0)) s: $(cat "$W/out" "$W/err")"
done
# the comparison summary is for responses to compare: the three messages of a transfer from one server are one (none, as dig), those of two servers are two
for a in "ok.zone.test AXFR" "incr.zone.test IXFR=1"; do
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1 -p "$P" +nocookie +time=10 +nohexdump $a > "$W/out" 2>&1 < /dev/null; rc=$?
    [ "$rc" -eq 0 ] && ! grep -q 'MULTI-SERVER' "$W/out" || fail "$a from one server: status $rc, or a comparison summary: $(cat "$W/out")"
    # shellcheck disable=SC2086
    "$DAG" -r @127.0.0.1,127.0.0.1 -p "$P" +nocookie +time=10 +nohexdump $a > "$W/out" 2>&1 < /dev/null; rc=$?
    [ "$rc" -eq 0 ] && grep -q 'MULTI-SERVER' "$W/out" || fail "$a from a list of two servers: status $rc, or no comparison summary: $(cat "$W/out")"
done
[ "$FAILED" -eq "$B" ] && echo "ok: several queries, dag -f and --replay"

# ---------------------------------------------------------------- 4. how long dag waits
# The values are those of dig 9.20.31, measured with +time=1 and 3.  The limits here leave room for a busy host.
B=$FAILED
# took LOW HIGH PORT ARGS: dag ends with status 9 after LOW to HIGH seconds (whole seconds of date: one more or less)
took() {
    lo=$1; hi=$2; port=$3; shift 3; t0=$(date +%s)
    timeout 60 "$DAG" -r @127.0.0.1 -p "$port" +nocookie +tries=1 +nohexdump "$@" > "$W/out" 2>&1 < /dev/null; rc=$?; t=$(($(date +%s) - t0))
    [ "$rc" -eq 9 ] && [ "$t" -ge "$lo" ] && [ "$t" -le "$hi" ] && grep -q "^;; communications error to 127\.0\.0\.1#$port: timed out\$\|^;; no servers could be reached\$" "$W/out" ||
        fail "dag -p $port $*: status $rc after $t s, status 9 after $lo to $hi s expected: $(cat "$W/out")"
}
# a TLS handshake has 30 s whatever +time says; it runs beside the rest
if [ -n "$PT" ]; then
    { t0=$(date +%s); timeout 90 "$DAG" -r @127.0.0.1 -p "$P" +nocookie +tries=1 +time=1 +tls ok.zone.test A > "$W/hs" 2>&1 < /dev/null; echo "$? $(($(date +%s) - t0))" > "$W/hsrc"; } &
    HS=$!
else
    HS=""
fi
# a message that comes octet by octet has the limit for all of it (dag started it again with each octet and took the answer)
took 0 9 "$P" +time=1 slow0.zone.test AXFR
took 0 9 "$P" +time=1 slow1.zone.test AXFR
took 0 9 "$P" +time=1 +tcp slow0.zone.test A
took 0 9 "$P" +time=0 +tcp slow0.zone.test A
took 0 9 "$PH" +time=1 +http-plain slow0.zone.test A
[ -z "$PT" ] || { took 0 9 "$PT" +time=1 +tls slow0.zone.test AXFR; took 0 9 "$PT" +time=1 +tls slow1.zone.test AXFR; }
took 0 9 "$PH" +time=1 +http-plain stall0.zone.test A
grep -q "^;; communications error to 127\.0\.0\.1#$PH: timed out\$" "$W/out" || fail "+http-plain with a silent server: not said: $(cat "$W/out")"
# a later message of a transfer has no more time than the first (dag gave it 4 times +time)
took 2 8 "$P" +time=3 stall1.zone.test AXFR
took 2 8 "$P" +time=3 hstall1.zone.test AXFR
[ -z "$PT" ] || took 2 8 "$PT" +time=3 +tls stall1.zone.test AXFR
# without +time a message over TCP has 10 s (dag waited 5 s, and 20 s for a later message of a transfer)
took 9 16 "$P" stall1.zone.test AXFR
# each message has the limit for itself: a transfer may take longer
"$DAG" -r @127.0.0.1 -p "$P" +nocookie +tries=1 +time=6 +nohexdump +short pace.zone.test AXFR > "$W/out" 2>&1 < /dev/null; rc=$?
[ "$rc" -eq 0 ] && [ "$(grep -c . "$W/out")" -eq 5 ] || fail "a transfer of 8 s with 4 s between two messages and +time=6: status $rc: $(cat "$W/out")"
# +keepopen: the second question of a kept connection is not answered in time.  The server has not closed it: dag opened it again, said "end of file" and waited once more
kept() {
    port=$1; shift; t0=$(date +%s)
    timeout 60 "$DAG" -r @127.0.0.1 -p "$port" +nocookie +tries=1 +time=5 +nohexdump +keepopen "$@" open.zone.test A stall0.zone.test A > "$W/out" 2>&1 < /dev/null; rc=$?; t=$(($(date +%s) - t0))
    [ "$rc" -eq 9 ] && [ "$t" -le 8 ] && [ "$(grep -c 'status: NOERROR' "$W/out")" -eq 1 ] && [ "$(grep -c 'communications error' "$W/out")" -eq 1 ] && grep -q "^;; communications error to 127\.0\.0\.1#$port: timed out\$" "$W/out" ||
        fail "dag -p $port +keepopen $*, the second question not answered: status $rc after $t s (one wait of 5 s expected): $(cat "$W/out")"
}
kept "$P" +tcp
kept "$PH" +http-plain
[ -z "$PT" ] || kept "$PT" +tls
# one TLS record that comes octet by octet: dag read it with a blocking SSL_read(), and each octet started the limit again
HP=""
if [ -n "$PT" ]; then
    # start NAME COMMAND...: a server that says "port N"; the number is in $port
    start() {
        n=$1; shift
        "$@" > "$W/$n" 2>&1 & PIDS="$PIDS $!"
        kari_wait_log "$W/$n" '^port ' 10 && port=$(sed -n 's/^port //p' "$W/$n") || { port=1; fail "$n did not start: $(cat "$W/$n")"; }
    }
    start tls12 env MOCK_XFR_TLS12=1 perl tests/mock_xfr_cut.pl "$(kari_port_outside 3)" "$W/server.pem" "$W/server.key"; U=$port
    start https env MOCK_XFR_TLS12=1 MOCK_XFR_HTTP=1 perl tests/mock_xfr_cut.pl "$(kari_port_outside 4)" "$W/server.pem" "$W/server.key"; UH=$port
    start answer perl tests/mock_tls_pieces.pl "$U" answer; RA=$port
    start hanswer perl tests/mock_tls_pieces.pl "$UH" answer; RH=$port
    start quick perl tests/mock_tls_pieces.pl "$U" answer 0.002; RQ=$port
    start hello perl tests/mock_tls_pieces.pl "$U" handshake 0.5; RS=$port
    kept "$UH" +https
    # (the relay itself takes nothing away: cut quickly, the answer arrives)
    "$DAG" -r @127.0.0.1 -p "$RQ" +nocookie +tries=1 +time=10 +nohexdump +short +tls ok.zone.test AXFR > "$W/out" 2> "$W/err" < /dev/null; rc=$?
    [ "$rc" -eq 0 ] && [ "$(grep -c . "$W/out")" -eq 5 ] || fail "a TLS record cut into octets that come quickly: status $rc: $(cat "$W/out" "$W/err")"
    took 1 9 "$RA" +time=2 +tls ok.zone.test A
    took 1 9 "$RA" +time=2 +tls ok.zone.test AXFR
    took 1 9 "$RH" +time=2 +https ok.zone.test A
    # the handshake: 30 s in all
    { t0=$(date +%s); timeout 90 "$DAG" -r @127.0.0.1 -p "$RS" +nocookie +tries=1 +time=1 +tls ok.zone.test A > "$W/hp" 2>&1 < /dev/null; echo "$? $(($(date +%s) - t0))" > "$W/hprc"; } &
    HP=$!
fi
if [ -n "$HP" ]; then
    wait "$HP"
    read -r rc t < "$W/hprc"
    [ "$rc" -eq 9 ] && [ "$t" -ge 29 ] && [ "$t" -le 45 ] || fail "+tls +time=1 with a handshake that comes octet by octet: status $rc after $t s, status 9 after 30 s expected: $(cat "$W/hp")"
fi
if [ -n "$HS" ]; then
    wait "$HS"
    read -r rc t < "$W/hsrc"
    [ "$rc" -eq 9 ] && [ "$t" -ge 29 ] && [ "$t" -le 45 ] || fail "+tls +time=1 with a server that says nothing: status $rc after $t s, status 9 after 30 s expected: $(cat "$W/hs")"
fi
[ "$FAILED" -eq "$B" ] && echo "ok: dag waits as long as dig"
[ "$FAILED" -eq 0 ] && echo "PASS: a zone transfer that is cut"
[ "$FAILED" -eq 0 ]

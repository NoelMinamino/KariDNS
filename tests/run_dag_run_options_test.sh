#!/bin/sh
# run_dag_run_options_test.sh - the options that hold for every query, and the end of a huge +tries, as dig 9.20
#
# dag took -p, -4, -6, -b, -y and -k as options of one query, a type or class after -t / -c or before the first name in its own way, and dropped the names of the
# command line with -f; with +tries=4294967295 at a port nobody listens on it did not end.  Nor did it take the +search options as the run's, ask nothing for a first
# line of options only, or refuse what dig refuses (a -y without a secret went out unsigned), and a second @ took the place of the first.
#   1. which queries reach the server (tests/mock_dns_log.pl), with what name, port, type, class, key, address and source port, and the exit status
#   2. the same command lines with dig 9.20 (SKIP without it)
#   3. "too many lookups" after 64 repeats, its status, and what is not counted
# Bounded waits only.  SKIP without perl.
#
# Usage: sh tests/run_dag_run_options_test.sh      (DAG=./dag-asan, DIG=... for other builds)
set -u
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
DAG="${DAG:-./dag}"; DIG="${DIG:-dig}"
command -v perl >/dev/null 2>&1 || { echo "SKIP: no perl"; exit 0; }
[ -x "$DAG" ] || kari_make dag >/dev/null 2>&1 || { echo "FAIL: no $DAG"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/dag_runopt.XXXXXX") || exit 1
PIDS=""
cleanup() { for p in $PIDS; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILED=0
CHECKS=0
fail() { printf 'FAIL: %s\n' "$*"; FAILED=$((FAILED + 1)); }
P1=$(kari_port 1); P2=$(kari_port 2); BP=$(kari_port_outside 3); NOBODY=$(kari_port 4)
perl tests/mock_dns_log.pl "$P1" "$P2" "$BP" >> "$W/log" 2>&1 & PIDS="$!"
kari_wait_log "$W/log" '^ready' 10 || { cat "$W/log"; echo "FAIL: mock_dns_log.pl did not start"; exit 1; }
V6=""; grep -q '^ready 6' "$W/log" && V6=1 || echo "SKIP: no ::1: the lists of two servers are not asked"
for k in 1 2; do eval "K$k=hmac-sha256:k$k:c2VjcmV0c2VjcmV0c2VjcmV0"; done
printf 'key k3 { algorithm hmac-sha256; secret "c2VjcmV0c2VjcmV0c2VjcmV0"; };\n' > "$W/k3"
SERVER=@127.0.0.1
DIGRC=""

# one CASE: WHO LABEL STATUS "what reaches the server" "lines of the batch file, ; between them" arguments...   (the word FILE: that file)
# DIGRC, when set: the lines of ~/.digrc (; between them), read; else -r
one() {
    who=$1; label=$2; want=$3; got=$4; batch=$5; shift 5
    [ -z "$batch" ] || printf '%s\n' "$batch" | tr ';' '\n' > "$W/batch"
    n=$#
    while [ "$n" -gt 0 ]; do
        a=$1; shift; [ "$a" = FILE ] && a="$W/batch"
        set -- "$@" "$a"; n=$((n - 1))
    done
    : > "$W/log"
    r=-r; home=$HOME
    if [ -n "$DIGRC" ]; then
        r=""; home=$W/home; mkdir -p "$home"; printf '%s\n' "$DIGRC" | tr ';' '\n' > "$home/.digrc"
    fi
    if [ "$who" = dig ]; then
        HOME=$home timeout 60 "$DIG" $r "$SERVER" +tries=1 +time=2 +nocookie +noedns "$@" > "$W/out" 2>&1 < /dev/null; rc=$?
    else
        HOME=$home timeout 60 "$DAG" $r "$SERVER" +tries=1 +time=2 +nocookie +noedns +nohexdump "$@" > "$W/out" 2>&1 < /dev/null; rc=$?
    fi
    seen=$(tr '\n' ' ' < "$W/log"); seen=${seen% }
    CHECKS=$((CHECKS + 1))
    [ "$rc" -eq "$want" ] && [ "$seen" = "$got" ] || fail "$who, $label: status $rc ($want), '$seen' ('$got' expected): $(grep -v '^;\|^$' "$W/out" | head -3)"
}

# said WHO LABEL COUNT "a line, or a part of one": how often the output of the last case has it
said() {
    n=$(grep -cF -- "$4" "$W/out")
    CHECKS=$((CHECKS + 1))
    [ "$n" -eq "$3" ] || fail "$1, $2: '$4' $n times ($3 expected): $(grep -v '^$' "$W/out" | head -5)"
}
SKIPPED=";; Skipping mapped address '::ffff:127.0.0.1'"
NONE_LEFT=";; No acceptable nameservers"

# cases WHO: the command lines that dag and dig run alike
cases() {
    w=$1
    one "$w" "-p holds for the query before it" 0 "a.test:p1:t1 b.test:p1:t1" "" -p "$P2" a.test -p "$P1" b.test
    one "$w" "-k after a query" 0 "a.test:p1:t1:key=k3 b.test:p1:t1:key=k3" "" -p "$P1" a.test -k "$W/k3" b.test
    one "$w" "-k beats -y" 0 "a.test:p1:t1:key=k3" "" -p "$P1" -k "$W/k3" -y "$K1" a.test
    one "$w" "the last -y" 0 "a.test:p1:t1:key=k2 b.test:p1:t1:key=k2" "" -p "$P1" -y "$K1" a.test -y "$K2" b.test
    one "$w" "-c, -t before -q" 0 "a.test:p1:t15:c3 b.test:p1:t15:c3" "" -p "$P1" -c CH -t MX -q a.test -q b.test
    one "$w" "a type before, one after a name" 0 "a.test:p1:t2 b.test:p1:t15 c.test:p1:t15" "" -p "$P1" MX a.test NS b.test c.test
    one "$w" "type and class after a name" 0 "a.test:p1:t15:c3 b.test:p1:t1" "" -p "$P1" a.test MX CH b.test
    one "$w" "a word after -t is a name" 0 "a.test:p1:t15 NS:p1:t1" "" -p "$P1" a.test -t MX NS
    one "$w" "-x keeps -c and -t" 0 "1.2.0.192.in-addr.arpa:p1:t16:c3" "" -p "$P1" -c CH -t TXT -x 192.0.2.1
    one "$w" "no name: . NS" 0 ".:p1:t2" "" -p "$P1" MX
    one "$w" "-4 holds for the query before it" 0 "a.test:p1:t1 b.test:p1:t1" "" -p "$P1" a.test -4 b.test
    one "$w" "-4 with -6" 1 "" "" -p "$P1" a.test -4 -6
    one "$w" "a name and -f" 0 "z.test:p1:t1 a.test:p1:t1" "a.test" -p "$P1" -f FILE z.test
    one "$w" "a global type and -f" 0 "a.test:p1:t15 b.test:p1:t16 c.test:p1:t15" "a.test;b.test TXT;c.test" -p "$P1" -t MX -f FILE
    one "$w" "-p of the first line: all" 0 "z.test:p2:t1 a.test:p2:t1 b.test:p2:t1" "-p $P2 a.test;b.test" -p "$P1" z.test -f FILE
    one "$w" "-p of a later line stays" 0 "z.test:p1:t1 a.test:p1:t1 b.test:p2:t1 c.test:p2:t1" "a.test;-p $P2 b.test;c.test" -p "$P1" z.test -f FILE
    one "$w" "-k on a later line: nothing" 0 "a.test:p1:t1 b.test:p1:t1" "a.test;-k $W/k3 b.test" -p "$P1" -f FILE
    one "$w" "-y of the command line stays" 0 "a.test:p1:t1:key=k2 b.test:p1:t1:key=k2" "-y $K2 a.test;b.test" -p "$P1" -y "$K1" -f FILE
    one "$w" "a type before the first name of a line" 0 "a.test:p1:t15 b.test:p1:t1" "MX a.test b.test" -p "$P1" -f FILE
    one "$w" "-t closes its line only" 0 "a.test:p1:t15 NS:p1:t1 b.test:p1:t2" "-t MX a.test NS;b.test NS" -p "$P1" -f FILE
    one "$w" "the other family on a later line" 1 "a.test:p1:t1 b.test:p1:t1" "a.test;-4 b.test;-6 c.test;d.test" -p "$P1" -f FILE
    one "$w" "a bad value on the first line" 1 "" "-p x a.test;b.test" -p "$P1" z.test -f FILE
    one "$w" "no such file" 8 "" "" -p "$P1" z.test -f "$W/none"
    one "$w" "the last -f" 0 "a.test:p1:t1" "a.test" -p "$P1" -f "$W/none" -f FILE

    # a first line without a name, beside a query of the command line: its run options, and nothing is asked for it
    one "$w" "a first line of options only" 0 "a.test:p2:t1" "-c IN -p $P2" -p "$P1" a.test -f FILE
    one "$w" "options only, then a name" 0 "a.test:p2:t1 b.test:p2:t1" "-p $P2;b.test" -p "$P1" a.test -f FILE
    one "$w" "options only and no query: . NS" 0 ".:p2:t2" "-p $P2" -p "$P1" -f FILE
    one "$w" "+bogus on such a line" 1 "" "+bogus" -p "$P1" a.test -f FILE

    # +search, +ndots, +domain: of the whole run
    one "$w" "+domain after a name" 0 "one.d.test:p1:t1 two.d.test:p1:t1" "" -p "$P1" one +domain=d.test two
    one "$w" "the last +ndots, for all" 0 "a.b.d.test:p1:t1 c.d.d.test:p1:t1" "" -p "$P1" +domain=d.test +ndots=1 a.b +ndots=3 c.d
    one "$w" "+domain beats +nosearch" 0 "one.d.test:p1:t1" "" -p "$P1" +domain=d.test one +nosearch
    one "$w" "the last +[no]search" 0 "one:p1:t1 two:p1:t1" "" -p "$P1" +search one +nosearch two
    one "$w" "+domain of the first line" 0 "one.d.test:p1:t1 two.d.test:p1:t1" "+ndots=1 +domain=d.test one;two" -p "$P1" -f FILE
    one "$w" "+domain of a later line: none" 0 "one:p1:t1 two:p1:t1" "one;+domain=d.test two" -p "$P1" +ndots=1 -f FILE
    one "$w" "+nosearch of a later line stays" 0 "one.d.test:p1:t1 two:p1:t1 three:p1:t1" "one;+nosearch two;three" -p "$P1" +ndots=1 +domain=d.test -f FILE
    one "$w" "a -x name is not searched" 0 "2.1.in-addr.arpa:p1:t12 one.d.test:p1:t1" "" -p "$P1" +domain=d.test -x 1.2 one
    # a name with ndots dots is asked as it is given, whether that is NXDOMAIN (the mock: "nx...") or an answer; an escaped dot ends no label
    one "$w" "ndots dots, NXDOMAIN: no search" 0 "nx.b:p1:t1" "" -p "$P1" +domain=d.test +ndots=1 nx.b
    one "$w" "ndots dots, an answer" 0 "a.b:p1:t1" "" -p "$P1" +domain=d.test +ndots=1 a.b
    one "$w" "fewer dots: the list, then as given" 0 "nxone.d.test:p1:t1 nxone:p1:t1" "" -p "$P1" +domain=d.test +ndots=1 nxone
    one "$w" "an escaped dot ends no label" 0 "nx.b:p1:t1 nx.b.d.test:p1:t1" "" -p "$P1" +domain=d.test +ndots=1 'nx\.b'

    # what cannot be read: nothing is asked
    one "$w" "-y without a secret" 1 "" "" -p "$P1" -y bad a.test
    one "$w" "-y with an empty secret" 1 "" "" -p "$P1" a.test -y name:
    one "$w" "-y bad on a later line" 1 "a.test:p1:t1" "a.test;-y bad b.test;c.test" -p "$P1" -f FILE
    one "$w" "+bogus after a name" 1 "" "" -p "$P1" a.test +bogus b.test
    one "$w" "+bogus on the first line" 1 "" "+bogus b.test" -p "$P1" a.test -f FILE
    one "$w" "-b that is no address" 1 "" "" -p "$P1" -b bogus a.test
    one "$w" "-4 with an IPv6 -b" 1 "" "" -p "$P1" -4 -b ::1 a.test

    # -t, -c, -x
    one "$w" "-t that is no type" 0 "a.test:p1:t1 b.test:p1:t15" "" -p "$P1" -t bogus a.test b.test -t MX -t TYPE70000
    one "$w" "-t bogus keeps the type" 0 "a.test:p1:t15" "" -p "$P1" -t MX -t bogus a.test
    one "$w" "-c any, -c none" 0 "a.test:p1:t1:c255 b.test:p1:t1:c254" "" -p "$P1" a.test -c any b.test -c none
    one "$w" "none is a class" 0 "a.test:p1:t1:c254" "" -p "$P1" a.test none
    one "$w" "-c that is no class" 0 "a.test:p1:t1" "" -p "$P1" -c bogus a.test
    one "$w" "-x that is no address" 0 "x.in-addr.arpa:p1:t12 c.b.a.in-addr.arpa:p1:t12" "" -p "$P1" -x x -x a.b.c
    # IXFR without a serial is no type
    one "$w" "ixfr without a serial" 0 "a.test:p1:t1" "" -p "$P1" a.test ixfr
    said "$w" "ixfr without a serial" 1 ";; Warning, ixfr requires a serial number"
    one "$w" "TYPE251, then a type" 0 "a.test:p1:t15" "" -p "$P1" a.test TYPE251 MX
    said "$w" "TYPE251, then a type" 0 "extra type option"
    one "$w" "-t ixfr keeps the type" 0 "a.test:p1:t15" "" -p "$P1" -t MX -t ixfr a.test
    said "$w" "-t ixfr keeps the type" 1 ";; Warning, ignoring invalid type ixfr"
    one "$w" "ixfr= with no number" 1 "" "" -p "$P1" a.test ixfr=

    # ixfr=N and any ask for a stream where they are read, whatever type comes after them; +notcp leaves it a datagram
    one "$w" "ANY without a name: . NS over TCP" 0 ".:p1:t2:tcp" "" -p "$P1" ANY
    one "$w" "IXFR=5 without a name" 0 ".:p1:t2:tcp" "" -p "$P1" IXFR=5
    one "$w" "IXFR=5, then MX" 0 "c.test:p1:t15:tcp" "" -p "$P1" IXFR=5 MX c.test
    one "$w" "-t any without a name" 0 ".:p1:t2:tcp" "" -p "$P1" -t any
    one "$w" "ANY of one name only" 0 "a.test:p1:t255:tcp b.test:p1:t1" "" -p "$P1" a.test ANY b.test
    one "$w" "ANY +notcp" 0 ".:p1:t2" "" -p "$P1" ANY +notcp
    # on the command line that TCP, and +tcp, hold for every name; on a batch line a type before the first name is that name's only, with its TCP
    one "$w" "ANY before two names" 0 "a.test:p1:t255:tcp b.test:p1:t255:tcp" "" -p "$P1" ANY a.test b.test
    one "$w" "+tcp before two names" 0 "a.test:p1:t1:tcp b.test:p1:t1:tcp" "" -p "$P1" +tcp a.test b.test
    one "$w" "+notcp, then ANY before two names" 0 "a.test:p1:t255 b.test:p1:t255" "" -p "$P1" +notcp ANY a.test b.test
    for o in "ANY" "-t ANY" "+notls ANY" "+notcp ANY" "ANY +tcp"; do
        one "$w" "batch: $o before two names" 0 "a.test:p1:t255:tcp b.test:p1:t1" "$o a.test b.test" -p "$P1" -f FILE
    done
    one "$w" "batch: IXFR=5 before two names" 0 "a.test:p1:t251:tcp b.test:p1:t1" "IXFR=5 a.test b.test" -p "$P1" -f FILE
    one "$w" "batch: +tcp before two names does nothing" 0 "a.test:p1:t1 b.test:p1:t1" "+tcp a.test b.test" -p "$P1" -f FILE
    one "$w" "a global ANY and -f: every name over TCP" 0 "a.test:p1:t15:tcp b.test:p1:t255:tcp" "MX a.test b.test" -p "$P1" ANY -f FILE
    # -c before the name: a word behind the name is a name; a type that is meant stands before -c
    one "$w" "-c ANY before a name, a word behind it" 0 "a.test:p1:t1:c255 RRSIG:p1:t1:c255" "" -p "$P1" -c ANY a.test RRSIG
    one "$w" "a type behind the name, then -c ANY" 0 "a.test:p1:t46:c255" "" -p "$P1" a.test RRSIG -c ANY
    # ~/.digrc: each of its lines is a list of its own, its names are passed over, and its -t is no type that was given
    DIGRC="-c CH"
    one "$w" "digrc -c: the command line's words stay types" 0 "a.test:p1:t15:c3 b.test:p1:t1:c3" "" -p "$P1" a.test MX b.test
    DIGRC="-c ANY;MX"
    one "$w" "digrc -c, a type on the next line" 0 "a.test:p1:t15:c255 b.test:p1:t15:c255" "" -p "$P1" a.test b.test
    DIGRC="x.test;-q y.test;-c CH z.test TXT"
    one "$w" "digrc names are passed over" 0 "a.test:p1:t1:c3" "" -p "$P1" a.test
    # an option at a line's end has no value: none is taken from the next line or from the command line
    for o in -c -t -p -q -x -b -k -y -f; do
        DIGRC="$o"
        one "$w" "digrc $o without a value" 1 "" "" -p "$P1" a.test
        said "$w" "digrc $o without a value" 1 "Invalid option: $o"
    done
    for lines in "-c;CH" "-t;MX" "-4 -q" "-t MX;-p"; do
        DIGRC="$lines"
        one "$w" "digrc '$lines'" 1 "" "" -p "$P1" a.test MX b.test
        said "$w" "digrc '$lines'" 1 "Invalid option: -"
    done
    # -x with its address is passed over.  Only dag: dig asks that PTR question at the system's resolver, which a test must not do
    if [ "$w" = dag ]; then
        DIGRC="-x 192.0.2.7"
        one "$w" "digrc -x" 0 "a.test:p1:t1" "" -p "$P1" a.test
        one "$w" "digrc -x, no name" 0 ".:p1:t2" "" -p "$P1"
        DIGRC="-x192.0.2.7;MX"
        one "$w" "digrc -xADDRESS" 0 "a.test:p1:t15" "" -p "$P1" a.test
        DIGRC="-t MX -x 192.0.2.7"
        one "$w" "digrc -x behind -t" 0 "a.test:p1:t15" "" -p "$P1" a.test
    fi
    DIGRC="-t MX"
    one "$w" "digrc -t: the default type" 0 "a.test:p1:t16 b.test:p1:t15" "" -p "$P1" a.test TXT b.test
    said "$w" "digrc -t: the default type" 0 "extra type option"
    one "$w" "digrc -t and -x: PTR" 0 "1.2.0.192.in-addr.arpa:p1:t12" "" -p "$P1" -x 192.0.2.1
    one "$w" "digrc -t and a batch file" 0 "a.test:p1:t15 b.test:p1:t16" "a.test;b.test TXT" -p "$P1" -f FILE
    said "$w" "digrc -t and a batch file" 0 "extra type option"
    DIGRC="MX"
    one "$w" "digrc word and -x: that type" 0 "1.2.0.192.in-addr.arpa:p1:t15" "" -p "$P1" -x 192.0.2.1
    one "$w" "digrc word, then a type" 0 "a.test:p1:t16" "" -p "$P1" a.test TXT
    said "$w" "digrc word, then a type" 1 "extra type option"
    DIGRC="-t ANY"
    one "$w" "digrc -t ANY and -x: PTR over TCP" 0 "1.2.0.192.in-addr.arpa:p1:t12:tcp" "" -p "$P1" -x 192.0.2.1
    DIGRC=""
    # no limit of names on a command line
    many=""; asked=""; i=1
    while [ "$i" -le 70 ]; do many="$many n$i.test"; asked="$asked n$i.test:p1:t1"; i=$((i + 1)); done
    one "$w" "70 names on one line" 0 "${asked# }" "" -p "$P1" $many

    [ -n "$V6" ] || return 0
    # "(N servers found)": the addresses of the last @
    one "$w" "two @, the count of the banner" 0 "a.test:p1:t1" "" -p "$P1" a.test @::1
    said "$w" "two @, the count of the banner" 1 "; (1 server found)"
    # -4 (and an IPv4 -b) after an IPv6 server was given: it is passed over; with no other, nothing is asked and the status is 9
    SERVER=@::1
    one "$w" "-4 of the first line, an IPv6 server" 9 "" "-4" -p "$P1" a.test -f FILE
    said "$w" "-4 of the first line, an IPv6 server" 1 ";; no servers could be reached"
    one "$w" "-4 of the second line: from there on" 9 "b.test:p1:t1:v6" "b.test;-4 c.test;d.test" -p "$P1" -f FILE
    said "$w" "-4 of the second line: from there on" 2 ";; no servers could be reached"
    one "$w" "-4 later, an IPv4 server beside it" 0 "a.test:p1:t1" "-4" -p "$P1" a.test @127.0.0.1 -f FILE
    one "$w" "-b 127.0.0.1 behind an IPv6 server" 9 "" "" -p "$P1" -b 127.0.0.1 a.test
    said "$w" "-b 127.0.0.1 behind an IPv6 server" 1 ";; no servers could be reached"
    SERVER=@127.0.0.1
    # several @: one list, the next server is asked when the one before does not answer
    one "$w" "@ after a name, the first answers" 0 "a.test:p1:t1" "" -p "$P1" a.test @::1
    one "$w" "@ after a name, the first is mute" 0 "mute4.test:p1:t1 mute4.test:p1:t1:v6 a.test:p1:t1" "" -p "$P1" +time=1 mute4.test @::1 a.test
    one "$w" "two @ before the name" 0 "mute4.test:p1:t1 mute4.test:p1:t1:v6" "" -p "$P1" +time=1 @::1 mute4.test
    one "$w" "the first has all of +tries" 0 "mute4.test:p1:t1 mute4.test:p1:t1 mute4.test:p1:t1:v6" "" -p "$P1" +time=1 +tries=2 mute4.test @::1
    one "$w" "the same server twice" 9 "mute4.test:p1:t1 mute4.test:p1:t1" "" -p "$P1" +time=1 mute4.test @127.0.0.1
    one "$w" "@ of a line is added" 0 "mute4.test:p1:t1 mute4.test:p1:t1:v6 a.test:p1:t1" "mute4.test @::1;a.test" -p "$P1" +time=1 -f FILE
    # -6: an IPv4 address is passed over
    one "$w" "-6 and an IPv4 server alone" 0 "" "" -p "$P1" -6 a.test
    said "$w" "-6 and an IPv4 server alone" 1 "$SKIPPED"
    said "$w" "-6 and an IPv4 server alone" 1 "$NONE_LEFT"
    one "$w" "-6 and an IPv6 one beside it" 0 "a.test:p1:t1:v6" "" -p "$P1" -6 a.test @::1
    said "$w" "-6 and an IPv6 one beside it" 1 "$SKIPPED"
    said "$w" "-6 and an IPv6 one beside it" 0 "$NONE_LEFT"
    # -b: the other family is off, as with -4 / -6
    one "$w" "-b ::1 and an IPv4 server, two names" 0 "" "" -p "$P1" -b ::1 a.test b.test
    said "$w" "-b ::1 and an IPv4 server, two names" 2 "$SKIPPED"
    said "$w" "-b ::1 and an IPv4 server, two names" 2 "$NONE_LEFT"
    one "$w" "-b after the name" 0 "" "" -p "$P1" a.test -b ::1
    said "$w" "-b after the name" 1 "$NONE_LEFT"
    one "$w" "-b ::1, the IPv6 server beside it" 0 "a.test:p1:t1:v6" "" -p "$P1" -b ::1 a.test @::1
    said "$w" "-b ::1, the IPv6 server beside it" 1 "$SKIPPED"
    said "$w" "-b ::1, the IPv6 server beside it" 0 "$NONE_LEFT"
    SERVER=@::1
    one "$w" "-b ::1, the IPv6 server first" 0 "a.test:p1:t1:v6" "" -p "$P1" -b ::1 a.test @127.0.0.1
    said "$w" "-b ::1, the IPv6 server first" 0 "$SKIPPED"
    SERVER=@127.0.0.1
    one "$w" "-b 127.0.0.1 and an IPv6 server" 1 "" "" -p "$P1" -b 127.0.0.1 a.test @::1
    said "$w" "-b 127.0.0.1 and an IPv6 server" 1 "couldn't get address for '::1': address family not supported"
    one "$w" "-4 after -b ::1" 1 "" "" -p "$P1" -b ::1 -4 a.test
    said "$w" "-4 after -b ::1" 1 "invalid address ::1"
    one "$w" "-b of a line turns the other family off" 0 "a.test:p1:t1" "a.test;-b ::1 b.test" -p "$P1" -f FILE
    # the system's servers stay with -b and are passed over: with IPv4 ones only nothing is asked (+tries=1 stands where no server is given)
    if grep -q '^nameserver[[:space:]]' /etc/resolv.conf 2>/dev/null && ! grep -q '^nameserver.*:' /etc/resolv.conf; then
        SERVER=+tries=1
        one "$w" "-b ::1, IPv4 system servers only" 0 "" "" -p "$P1" -b ::1 a.test
        said "$w" "-b ::1, IPv4 system servers only" 1 "$NONE_LEFT"
        SERVER=@127.0.0.1
    else
        echo "SKIP: the system's resolver list is not IPv4 alone: -b without @ is not tried"
    fi
}

# ---------------------------------------------------------------- 1. dag
cases dag
one dag "+bogus on a later line: that line" 1 "a.test:p1:t1 d.test:p1:t1" "a.test;b.test c.test +bogus;d.test" -p "$P1" -f FILE
# -b: every query from that port (dig cannot send the second one from the same port while its first socket is open)
one dag "-b holds for the query before it" 0 "a.test:p1:t1:src b.test:p1:t1:src" "" -p "$P1" a.test -b "127.0.0.1#$BP" b.test
one dag "-b of a later line stays" 0 "a.test:p1:t1 b.test:p1:t1:src c.test:p1:t1:src" "a.test;-b 127.0.0.1#$BP b.test;c.test" -p "$P1" -f FILE
one dag "-k on a later line is said" 0 "a.test:p1:t1 b.test:p1:t1" "a.test;-k $W/k3 b.test" -p "$P1" -f FILE
grep -q "^dag: -k on line 2 of the batch file has no effect" "$W/out" || fail "-k on line 2: $(cat "$W/out")"
SERVER=@localhost
one dag "-4 after a name" 0 "a.test:p1:t1 b.test:p1:t1" "" -p "$P1" a.test -4 b.test
SERVER=@127.0.0.1
# a comma list (dag's own: each server of it is asked): -6 and an IPv6 -b pass its IPv4 entries over
if [ -n "$V6" ]; then
    SERVER=@127.0.0.1,::1
    for o in "-6" "-b ::1"; do
        one dag "$o and a comma list" 0 "a.test:p1:t1:v6" "" -p "$P1" $o a.test
        said dag "$o and a comma list" 1 "$SKIPPED"
    done
    for o in "-4" "-b 127.0.0.1"; do
        one dag "$o and a comma list" 0 "a.test:p1:t1" "" -p "$P1" $o a.test
    done
    SERVER=@127.0.0.1
fi
# +tls and +https before the first name of a batch line stay for the later names, ANY or not (dig: the first name alone, below)
for o in +tls +https; do
    one dag "$o before two names" 9 "tls tls" "" -p "$P1" $o a.test b.test
    for line in "$o" "$o ANY" "ANY $o"; do
        one dag "batch: $line before two names" 9 "tls tls" "$line a.test b.test" -p "$P1" -f FILE
    done
done

# ---------------------------------------------------------------- 2. dig
if "$DIG" -v 2>&1 | grep -q '^DiG 9\.20'; then
    cases dig
    one dig "+tls before two names" 0 "tls tls" "" -p "$P1" +tls a.test b.test
    one dig "+https before two names" 9 "tls tls" "" -p "$P1" +https a.test b.test
    for o in +tls +https; do
        one dig "batch: $o before two names: the first only" 0 "tls b.test:p1:t1" "$o ANY a.test b.test" -p "$P1" -f FILE
    done
else
    echo "SKIP: no dig 9.20: not compared"
fi

# ---------------------------------------------------------------- 3. WHO LABEL STATUS ATTEMPTS arguments...: the lines about a failed attempt, and "too many lookups" at the end when ATTEMPTS is 65
limit() {
    who=$1; label=$2; want=$3; attempts=$4; shift 4
    if [ "$who" = dig ]; then
        timeout 60 "$DIG" -r @127.0.0.1 +nocookie +time=1 "$@" > "$W/out" 2>&1 < /dev/null; rc=$?; end="dig: too many lookups"
    else
        timeout 60 "$DAG" -r @127.0.0.1 +nocookie +time=1 +nohexdump "$@" > "$W/out" 2>&1 < /dev/null; rc=$?; end="dag: too many lookups"
    fi
    n=$(grep -c 'refused\|end of file' "$W/out")
    CHECKS=$((CHECKS + 1))
    [ "$attempts" -eq 65 ] || end=""
    last=$(grep -c 'too many lookups' "$W/out")
    [ "$rc" -eq "$want" ] && [ "$n" -eq "$attempts" ] && { [ -z "$end" ] && [ "$last" -eq 0 ] || [ "$(tail -1 "$W/out")" = "$end" ]; } ||
        fail "$who, $label: status $rc ($want), $n attempts ($attempts): $(tail -2 "$W/out")"
}
perl tests/mock_xfr_cut.pl "$(kari_port_outside 5)" > "$W/cut" 2>&1 & PIDS="$PIDS $!"
kari_wait_log "$W/cut" '^port ' 10 || { cat "$W/cut"; echo "FAIL: mock_xfr_cut.pl did not start"; exit 1; }
CP=$(sed -n 's/^port //p' "$W/cut")
HUGE=+tries=4294967295
limits() {
    w=$1
    limit "$w" "refused over TCP, the next query is not asked" 9 65 -p "$NOBODY" +tcp "$HUGE" a.test A b.test A
    limit "$w" "a cut transfer" 1 65 -p "$CP" "$HUGE" eof1.zone.test AXFR
    limit "$w" "a UDP answer that is refused is not counted" 9 70 -p "$NOBODY" +notcp +tries=70 a.test A
}
limits dag
if "$DIG" -v 2>&1 | grep -q '^DiG 9\.20'; then limits dig; fi

if [ "$FAILED" -eq 0 ]; then echo "PASS: run_dag_run_options_test ($CHECKS checks)"; else echo "FAILED: $FAILED of $CHECKS"; fi
[ "$FAILED" -eq 0 ]

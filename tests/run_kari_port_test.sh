#!/bin/sh
# run_kari_port_test.sh - kari_port of tests/lib_proc.sh outside tests/run_all_suite.sh: every script gets a window of ports of its own (two
# servers of one user on one port share its queries, SO_REUSEPORT_LB, and neither says anything), the claim of a script that is gone blocks
# nothing, and under the suite (KARI_PORT_BASE) nothing is claimed.  SKIP where no window can be claimed (no `ps -o lstart=`).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/tests/lib_proc.sh"
T=$(mktemp -d "${TMPDIR:-/tmp}/kari_port.XXXXXX") || exit 1
trap 'pkill -P $$ 2>/dev/null; rm -rf "$T"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
unset KARI_PORT_BASE
KARI_CLAIM_DIR=$T/claims
export KARI_CLAIM_DIR
[ -n "$(kari_started $$)" ] || { echo "SKIP: ps -o lstart= does not work here"; exit 0; }
FAILS=0
pass() { echo "  [ OK ] $1"; }
fail() { echo "  [FAIL] $1"; FAILS=$((FAILS + 1)); }

# one window a script, the same one in every $(...) of it
a=$(kari_port 0 11); b=$(kari_port 7 12); c=$( (kari_port 990) )
[ $((a % 1000)) = 0 ] && [ "$b" = $((a + 7)) ] && [ "$c" = $((a + 990)) ] && pass "one window for the script: $a" || fail "ports of one script: $a $b $c"
[ "$(ls "$KARI_CLAIM_DIR" | wc -l | tr -d ' ')" = 1 ] && pass "one claim" || fail "claims: $(ls "$KARI_CLAIM_DIR")"
[ "$(KARI_PORT_BASE=30000 kari_port 5 11)" = 30005 ] && pass "KARI_PORT_BASE (the suite) is used as it is" || fail "KARI_PORT_BASE ignored"

# a port that no client gets: outside the ephemeral ports also when the window is inside them, another one for another offset, and not one that is in use
set -- $(kari_ephemeral); lo=$1; hi=$2
outside() { [ "$1" -lt "$lo" ] || [ "$1" -gt "$hi" ]; }
if [ "$lo" -gt 5000 ]; then
    in=$((lo + 10)); p=$(KARI_PORT_BASE=$in kari_port_outside 0); q=$(KARI_PORT_BASE=$in kari_port_outside 1)
    perl -MSocket -e 'socket(S, PF_INET, SOCK_DGRAM, 0) && bind(S, sockaddr_in($ARGV[0], inet_aton("127.0.0.1"))) or die "bind: $!\n"; open(F, ">", $ARGV[1]); close F; sleep 60' "$p" "$T/held" &
    held=$!; i=0; while [ ! -e "$T/held" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    r=$(KARI_PORT_BASE=$in kari_port_outside 0); kill $held; wait $held 2>/dev/null
    outside "$p" && outside "$q" && outside "$r" && [ "$p" != "$q" ] && [ "$r" != "$p" ] && [ "$r" != "$q" ] && pass "kari_port_outside beside the ephemeral ports $lo to $hi: $p, $q; $p in use: $r" || fail "kari_port_outside, ephemeral $lo to $hi: $p $q, $p in use: $r"
    [ "$(KARI_PORT_BASE=3000 kari_port_outside 7)" = 3007 ] && pass "kari_port_outside: a window outside is used as it is" || fail "kari_port_outside of a window outside"
else
    echo "  (the ephemeral ports begin at $lo: kari_port_outside is not checked)"
fi

# scripts started at the same moment: every one has its own window.  Each holds its window until all of its round have one.
cat > "$T/one.sh" <<'EOF'
. "$1/tests/lib_proc.sh"
while [ ! -e "$2/go" ]; do sleep 0.05; done
kari_port 0 0 > "$2/port.$3"
i=0; while [ ! -e "$2/done" ] && [ $i -lt 1200 ]; do sleep 0.05; i=$((i + 1)); done
EOF
ROUNDS=${KARI_PORT_ROUNDS:-10}; N=6; bad=0; r=0
while [ $r -lt "$ROUNDS" ]; do
    r=$((r + 1))
    d=$T/r$r; mkdir "$d"; k=0; pids=""
    while [ $k -lt $N ]; do k=$((k + 1)); sh "$T/one.sh" "$ROOT" "$d" $k & pids="$pids $!"; done
    : > "$d/go"
    i=0; while [ "$(cat "$d"/port.* 2>/dev/null | wc -l)" -lt $N ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
    n=$(cat "$d"/port.* 2>/dev/null | sort -u | grep -c '^[0-9]*000$')
    [ "$n" = $N ] || { bad=$((bad + 1)); echo "    round $r: $(cat "$d"/port.* 2>/dev/null | tr '\n' ' ')"; }
    : > "$d/done"
    for p in $pids; do wait "$p"; done
done
[ $bad = 0 ] && pass "$ROUNDS rounds of $N scripts started together: $N different windows in every round" || fail "$bad of $ROUNDS rounds without $N different windows"

# a claim is read alike whatever the time zone and the language of who reads it (ps writes lstart= in them)
rm -rf "$KARI_CLAIM_DIR"; d=$T/tz; mkdir "$d"; : > "$d/go"
TZ=Asia/Tokyo LC_ALL=C sh "$T/one.sh" "$ROOT" "$d" 1 & first=$!
i=0; while [ ! -s "$d/port.1" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done
TZ=America/New_York LC_ALL=ja_JP.UTF-8 sh "$T/one.sh" "$ROOT" "$d" 2 2>/dev/null & second=$!
i=0; while [ ! -s "$d/port.2" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i + 1)); done
p1=$(cat "$d/port.1" 2>/dev/null); p2=$(cat "$d/port.2" 2>/dev/null)
[ -n "$p1" ] && [ -n "$p2" ] && [ "$p1" != "$p2" ] && pass "two scripts with their own TZ and locale: two windows ($p1, $p2)" || fail "two scripts with their own TZ and locale: '$p1' and '$p2'"
: > "$d/done"; wait $first; wait $second

# no window to be had: said once a script, and the script's own ports
once() {    # once CLAIM-DIR WORDS
    out=$(KARI_CLAIM_DIR=$1 sh -c '. "$1/tests/lib_proc.sh"; echo "$(kari_port 0 4444) $(kari_port 1 4445)"' once "$ROOT" 2>&1)
    [ "$(echo "$out" | grep -c "$2")" = 1 ] && [ "$(echo "$out" | wc -l | tr -d ' ')" = 2 ] && [ "$(echo "$out" | tail -1)" = "4444 4445" ] && pass "claim directory that $2: said once, the old ports" || fail "claim directory that $2: $out"
}
: > "$T/afile"; once "$T/afile" "is not a directory"
mkdir "$T/real"; ln -s "$T/real" "$T/alink"; once "$T/alink" "is a symbolic link"
if [ "$(id -u)" != 0 ]; then mkdir -m 555 "$T/ro"; once "$T/ro" "cannot be written"; chmod 755 "$T/ro"; fi

# the claim of a script that was killed with -9 blocks nothing: with only dead claims on every window, one is had
rm -rf "$KARI_CLAIM_DIR"; mkdir -m 1777 "$KARI_CLAIM_DIR"
sleep 30 & gone=$!; kill -9 $gone; wait $gone 2>/dev/null
for w in $(kari_windows); do mkdir "$KARI_CLAIM_DIR/w$w-$gone-1"; done
p=$(kari_port 0 4444)
[ "$p" != 4444 ] && [ ! -d "$KARI_CLAIM_DIR/w$p-$gone-1" ] && pass "claims of a process that is gone are taken over ($p)" || fail "no window beside dead claims: $p"

# running claims are respected: every window but two is claimed by a process that runs, and one of the two has a bound port (a server that
# a killed script left): the other one is taken
sleep 300 & live=$!
start=$(kari_started $live)
rm -rf "$KARI_CLAIM_DIR"; mkdir -m 1777 "$KARI_CLAIM_DIR"
set -- $(kari_windows)
x=""; y=""
for w in "$@"; do
    case " $(kari_bound_ports | awk '{ print int($1 / 1000) * 1000 }' | tr '\n' ' ') " in *" $w "*) continue ;; esac
    if [ -z "$x" ]; then x=$w; elif [ -z "$y" ]; then y=$w; fi
done
for w in "$@"; do [ "$w" = "$x" ] || [ "$w" = "$y" ] || mkdir "$KARI_CLAIM_DIR/w$w-$live-$start"; done
perl -MSocket -e 'socket(S, PF_INET, SOCK_DGRAM, 0) && bind(S, sockaddr_in($ARGV[0], inet_aton("127.0.0.1"))) or die "bind: $!\n"; open(F, ">", $ARGV[1]); close F; sleep 60' $((x + 500)) "$T/bound" &
holder=$!
i=0; while [ ! -e "$T/bound" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
p=$(kari_port 0 4444)
[ "$p" = "$y" ] && pass "running claims and a window with a bound port ($x) are left alone: $p" || fail "expected the window $y, got $p (bound: $x)"
kill $holder; wait $holder 2>/dev/null

# every window taken: the script's own port, as before
rm -rf "$KARI_CLAIM_DIR"; mkdir -m 1777 "$KARI_CLAIM_DIR"
for w in $(kari_windows); do mkdir "$KARI_CLAIM_DIR/w$w-$live-$start"; done
p=$(kari_port 0 4444 2>/dev/null)
[ "$p" = 4444 ] && pass "no free window: the fallback of the script" || fail "no free window: got $p"
kill $live; wait $live 2>/dev/null

# the server configuration of kari_private_zones takes the port of the script
kari_private_zones "$ROOT" "$T/priv" 4321 && grep -q "^[[:space:]]*port 4321;" "$T/priv/karidns.conf" && ! grep -q 10053 "$T/priv/karidns.conf" && pass "kari_private_zones: the port given replaces 10053" || fail "kari_private_zones with a port: $(grep -n port "$T/priv/karidns.conf" 2>/dev/null)"
kari_private_zones "$ROOT" "$T/priv2" && grep -q "port 10053;" "$T/priv2/karidns.conf" && pass "kari_private_zones: without a port, 10053" || fail "kari_private_zones without a port"

[ $FAILS = 0 ] && echo "run_kari_port_test: all checks passed" || echo "run_kari_port_test: $FAILS check(s) FAILED"
[ $FAILS = 0 ]

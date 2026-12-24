#!/bin/sh
# run_thread_names_test.sh - every process and thread of a running karidns has a role name (0.7; dns_thread_name.h, docs/karidns.md "Thread names").
#
# `ps -H -o tdname`, `top -H`, `procstat -t` and dtrace showed every thread as "karidns" in the benchmark diagnosis.  This test starts a server with a zone
# file and checks that the thread names of its processes list the roles: the manager, the connect broker, the Backend (which runs in capability mode: its
# threads name themselves after cap_enter()), a router, a worker and the control thread; that the numbered names count from 0; and that no name is
# longer than 15 characters.  Then it asks the server a question.  Root or not (the server runs as the caller, or as nobody when root).
# FreeBSD only.  About 3 seconds.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$DIR/.."
. "$DIR/lib_proc.sh"
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: the server runs on FreeBSD only"; exit 0; }
KARIDNS=${KARIDNS:-$ROOT/karidns}
[ -x "$KARIDNS" ] && [ -x "$ROOT/dag" ] || { echo "SKIP: $KARIDNS or dag is not built"; exit 0; }

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_thrnames.XXXXXX") || exit 1
chmod 755 "$T"
SRV=""
cleanup() {
    [ -n "$SRV" ] && { kill -TERM "$SRV" 2>/dev/null; i=0; while [ $i -lt 300 ] && kill -0 "$SRV" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done; kari_kill_tree "$SRV" 2>/dev/null; }
    rm -rf "$T"
}
trap cleanup EXIT
trap "exit 130" INT TERM
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -20 | sed 's/^/         /'; }

PORT=$(kari_port 0)
printf '$ORIGIN example.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\n' > "$T/ex.zone"
U=""; [ "$(id -u)" = 0 ] && U='user "nobody"; group "nobody";'
cat > "$T/k.conf" <<EOF
options { $U pid-file "none"; listen-on { 127.0.0.1; }; port $PORT; };
zone "example.test" { type primary; file "$T/ex.zone"; };
EOF
chmod 644 "$T/k.conf" "$T/ex.zone"
"$KARIDNS" -c "$T/k.conf" -f > "$T/srv.log" 2>&1 &
SRV=$!
NR=""
kari_wait_log "$T/srv.log" "\[Startup\] [0-9]* routers" 20 1 && NR=$(sed -n 's/^KariDNS [0-9]* - - \[Startup\] \([0-9][0-9]*\) routers.*/\1/p' "$T/srv.log" | head -n 1)
if [ -n "$NR" ] && kari_wait_log "$T/srv.log" "UDP Router process started" 20 "$NR" && [ "$("$ROOT/dag" @127.0.0.1 -p "$PORT" www.example.test A +short +time=10 +tries=3 2>/dev/null)" = 192.0.2.10 ]; then
    ok "the server answers ($NR router(s) started)"
else
    bad "the server did not start, did not start its ${NR:-?} router(s), or does not answer" "$(tail -n 20 "$T/srv.log")"; exit 1
fi

# the thread names of all the processes of this server (the manager is $SRV; the others are its children)
# (procstat -t: `ps -H -o tdname` leaves the name empty for a process with one thread: the manager, the broker and the routers)
NAMES=$(for p in $(pgrep -f -- "$T/k.conf"); do procstat -t "$p" 2>/dev/null | awk 'NR > 1 { print $4 }'; done)
ALL=$(echo "$NAMES" | sort | uniq -c | awk '{printf "%s x%s  ", $2, $1}')
has() { echo "$NAMES" | grep -qx -- "$1"; }
for n in kd-manager kd-broker kd-backend kd-router0 kd-worker0 kd-control; do
    if has "$n"; then ok "a thread is named $n"; else bad "no thread is named $n" "thread names: $ALL"; fi
done
# one router process per router and one worker thread per worker: the numbers count up from 0 without a gap
RN=$(echo "$NAMES" | grep -c '^kd-router[0-9]*$')
if [ "$RN" = "$NR" ]; then ok "$RN router name(s), as many as routers"; else bad "$RN router names for $NR routers" "thread names: $ALL"; fi
WN=$(echo "$NAMES" | grep -c '^kd-worker[0-9]*$')
WMAX=$(echo "$NAMES" | sed -n 's/^kd-worker\([0-9][0-9]*\)$/\1/p' | sort -n | tail -n 1)
if [ "$WN" -ge 1 ] && [ "$WMAX" = $((WN - 1)) ]; then ok "$WN worker name(s), numbered 0..$WMAX"; else bad "worker names are not 0..N-1 ($WN names, highest ${WMAX:-none})" "thread names: $ALL"; fi
# every name is short enough for Linux's 15 too (FreeBSD cuts at MAXCOMLEN, 19); none of the threads is still called "karidns"
LONG=$(echo "$NAMES" | awk 'length($0) > 15')
if [ -z "$LONG" ]; then ok "no name is longer than 15 characters"; else bad "names longer than 15 characters" "$LONG"; fi
# (ThreadSanitizer adds a background thread without a name, procstat shows "-", to every process: at most one per process, the manager, the broker, the
# Backend and the routers)
OTHER=$(echo "$NAMES" | grep -v '^kd-' | grep -v '^-$' | sort -u)
NONAME=$(echo "$NAMES" | grep -c '^-$')
if [ -z "$OTHER" ] && [ "$NONAME" -le $((NR + 3)) ]; then ok "every thread has a kd- role name"; else bad "threads without a role name" "$OTHER
thread names: $ALL"; fi
if [ "$("$ROOT/dag" @127.0.0.1 -p "$PORT" www.example.test A +short +time=10 +tries=3 2>/dev/null)" = 192.0.2.10 ]; then ok "the server still answers"; else bad "no answer after the names were read"; fi

echo "thread names: $ALL"
echo "passed $PASS, failed $FAILS"
[ "$FAILS" = 0 ]

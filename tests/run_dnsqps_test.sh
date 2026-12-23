#!/bin/sh
# dnsqps CLI and engine test, on every platform (FreeBSD, Linux, macOS, Windows MinGW): the options and their errors, ~/.dnsqpsrc and -r, every example of
# --help, the engine against dnsqps's own loopback reflector (closed loop, open loop, the I/O paths of the platform, generated queries, interval lines, the
# JSON report, the null target, a target that does not answer), and the paths that are not built or not on this OS.
# A real server is used by tests/run_dnsqps_karidns_test.sh; the kernel-bypass paths by run_dnsqps_xdp_test.sh and run_dnsqps_netmap_test.sh.
# No real domain names (no-real-domains convention): example.test, 127.0.0.1.
#
# Usage: sh tests/run_dnsqps_test.sh          (DNSQPS=./dnsqps.exe on Windows)
. "$(dirname "$0")/lib_proc.sh"
set -u
cd "$(dirname "$0")/.."

DQ="${DNSQPS:-./dnsqps}"
[ -x "$DQ" ] || kari_make dnsqps >/dev/null 2>&1 || { echo "FAIL: no $DQ"; exit 1; }
DQ="$(cd "$(dirname "$DQ")" && pwd)/$(basename "$DQ")"   # absolute: the examples run in the test directory
PORT="${PORT:-$(kari_port 0 17653)}"
T=$(mktemp -d "${TMPDIR:-/tmp}/dnsqps_test.XXXXXX") || exit 1
REFL_PID=""
TREFL_PID=""
FAILED=0
cleanup() {
    [ -n "$REFL_PID" ] && kill "$REFL_PID" 2>/dev/null
    [ -n "$TREFL_PID" ] && kill "$TREFL_PID" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

fail() { echo "FAIL: $*"; FAILED=1; }
ok() { echo "ok: $*"; }
# the number after "key": in a JSON line
jnum() { sed -n "s/.*\"$1\":\([0-9.]*\).*/\1/p" | head -1; }

cat > "$T/queries.txt" <<EOF
www.example.test A
mail.example.test MX +dnssec
# a comment
ipv6.example.test AAAA +bufsize=4096 +nsid
txt.example.test TXT +nord +cookie
ns.example.test NS +padding=128 +subnet=192.0.2.0/24
EOF
cat > "$T/names.txt" <<EOF
www.example.test.
mail.example.test.  3600 IN A 192.0.2.5
ftp.example.test.
; a comment
ns1.example.test.
EOF
mkdir -p "$T/home" "$T/home2"
printf '# defaults for the test\n-p %s -T 2\n' "$PORT" > "$T/home/.dnsqpsrc"
printf -- '--no-such-option\n' > "$T/home2/.dnsqpsrc"

# ---------------------------------------------------------------- 1. help, version, usage errors
"$DQ" --help > "$T/help.out" 2>&1 || fail "--help exits non-zero"
grep -q '^Usage: dnsqps' "$T/help.out" || fail "--help has no Usage line"
"$DQ" -V | grep -q '^dnsqps ' || fail "--version"
for args in "-Z" "--rate" "-Q 0" "+bogus" "--io rio" "-p 70000" "-d" "--null-target=x"; do
    # shellcheck disable=SC2086
    out=$(HOME="$T/home2" "$DQ" -r $args 2>&1 >/dev/null); rc=$?
    [ "$rc" -eq 2 ] || fail "dnsqps -r $args: exit $rc, expected 2"
    [ -n "$out" ] || fail "dnsqps -r $args: no message"
done
out=$("$DQ" -r 2>&1 >/dev/null); [ $? -eq 2 ] && echo "$out" | grep -q 'no queries' || fail "no query file: expected the message 'no queries' and exit 2"
out=$("$DQ" -r -d "$T/queries.txt" -z "$T/names.txt" 2>&1 >/dev/null); [ $? -eq 2 ] || fail "-d with -z"
out=$("$DQ" -r -d "$T/no-such-file" 2>&1 >/dev/null); [ $? -eq 2 ] && echo "$out" | grep -q 'cannot open' || fail "a query file that does not exist"
printf 'bad..name A\n' > "$T/bad.txt"
out=$("$DQ" -r -d "$T/bad.txt" 2>&1 >/dev/null); [ $? -eq 2 ] && echo "$out" | grep -q 'line 1' || fail "a bad line of the query file is named"
# a refused value says what is allowed (-c is per thread: -T threads times -c sockets in all)
out=$("$DQ" -r -d "$T/queries.txt" -c 70000 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q "bad value '70000' for --sockets (1 to 60000 sockets (source ports) per thread" || fail "-c 70000 names the limit (exit $rc: $out)"
out=$("$DQ" -r -d "$T/queries.txt" -T 0 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q "for --threads (1 to 256" || fail "-T 0 names the range (exit $rc: $out)"
out=$("$DQ" -r -d "$T/queries.txt" -p 70000 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q "for --port (1 to 65535" || fail "-p 70000 names the range (exit $rc: $out)"
# DNS over TLS (the runs: tests/run_dnsqps_tls_test.sh): what does not go together is refused, with the reason
tls_bad() { # PATTERN option...
    _p=$1; shift
    out=$("$DQ" -r -d "$T/queries.txt" "$@" 2>&1 >/dev/null); rc=$?
    [ "$rc" -eq 2 ] && echo "$out" | grep -q -- "$_p" || fail "dnsqps $*: exit $rc, expected 2 and '$_p' ($out)"
}
tls_bad "1.2 or 1.3" --tls --tls-min 1.1
tls_bad "tls-ca .*no-such.pem" --tls --tls-ca "$T/no-such.pem" -N 1
tls_bad "need --tls" --tls-insecure
tls_bad "port 53" --tls -p 53
tls_bad "stream sockets" --tls --io xdp
tls_bad "stream sockets" --tls --io netmap
tls_bad "no TLS" --tls --null-target
tls_bad "udp, tcp or tls" --proto quic
ok "help, version, usage errors"

# ---------------------------------------------------------------- 2. the rc file and -r
out=$(HOME="$T/home2" "$DQ" -d "$T/queries.txt" 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q 'dnsqpsrc' && echo "$out" | grep -q -- '-r' || fail "a bad ~/.dnsqpsrc is named with the hint -r (exit $rc: $out)"
out=$(HOME="$T/home2" "$DQ" -r -d "$T/queries.txt" -N 1 -t 0.2 -p 9 2>&1 >/dev/null); rc=$?
[ "$rc" -ne 2 ] || fail "-r does not skip the rc file (exit $rc: $out)"
ok "rc file and -r"

# ---------------------------------------------------------------- 3. the examples of --help
"$DQ" --reflect "127.0.0.1:$PORT" > "$T/refl.log" 2>&1 &
REFL_PID=$!
i=0
until grep -q 'reflecting' "$T/refl.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { cat "$T/refl.log"; fail "the reflector did not start"; exit 1; }
    sleep 0.1
done
# the TCP reflector on the same port number (TCP and UDP ports are apart): the TCP examples of --help use it
"$DQ" --reflect "127.0.0.1:$PORT" +tcp > "$T/refl_tcp.log" 2>&1 &
TREFL_PID=$!
i=0
until grep -q 'reflecting' "$T/refl_tcp.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { cat "$T/refl_tcp.log"; fail "the TCP reflector did not start"; exit 1; }
    sleep 0.1
done
sed -n '/^Examples:/,/^$/p' "$T/help.out" | grep '^  dnsqps ' | sed 's/^  dnsqps //' > "$T/examples.txt"
nex=$(wc -l < "$T/examples.txt" | tr -d ' ')
[ "$nex" -ge 5 ] || fail "--help lists $nex examples, expected at least 5"
while IFS= read -r line; do
    # the examples name queries.txt and names.txt: the files of the test directory; the port comes from ~/.dnsqpsrc
    # shellcheck disable=SC2086
    (cd "$T" && HOME="$T/home" "$DQ" $line > "$T/ex.out" 2>&1)
    rc=$?
    [ "$rc" -eq 0 ] || { fail "example 'dnsqps $line' exits $rc"; cat "$T/ex.out"; }
done < "$T/examples.txt"
ok "every example of --help ($nex)"

# ---------------------------------------------------------------- 4. closed loop against the reflector
HOME="$T/home" "$DQ" -d "$T/queries.txt" -N 20000 --json -T 2 -c 2 > "$T/r1.json" 2> "$T/r1.err"; rc=$?
[ "$rc" -eq 0 ] || fail "closed loop: exit $rc"
sent=$(jnum sent < "$T/r1.json"); done_=$(jnum completed < "$T/r1.json")
[ "$sent" = "20000" ] || fail "closed loop: sent $sent, expected 20000"
[ "${done_:-0}" -ge 19000 ] 2>/dev/null || fail "closed loop: completed ${done_:-?} of 20000"
grep -q '"NOERROR":' "$T/r1.json" || fail "closed loop: no NOERROR in the report"
grep -q '"p99":' "$T/r1.json" || fail "closed loop: no latency percentiles"
ok "closed loop: sent $sent, completed $done_"

# ---------------------------------------------------------------- 5. open loop: the rate is kept
HOME="$T/home" "$DQ" -d "$T/queries.txt" -Q 2000 -l 2 --json > "$T/r2.json" 2>/dev/null
sent=$(jnum sent < "$T/r2.json")
{ [ "${sent:-0}" -ge 3000 ] && [ "${sent:-0}" -le 4400 ]; } 2>/dev/null || fail "open loop 2000 qps for 2 s: sent ${sent:-?}, expected about 4000"
ok "open loop: sent $sent at 2000 qps for 2 s"

# ---------------------------------------------------------------- 6. text report and interval lines
HOME="$T/home" "$DQ" -d "$T/queries.txt" -Q 1000 -l 2.5 -S 1 > "$T/r3.out" 2>&1
grep -q '^Statistics:' "$T/r3.out" && grep -q 'Queries sent:' "$T/r3.out" && grep -q 'Average Latency' "$T/r3.out" || fail "text report"
n=$(grep -c '^\[Interval\]' "$T/r3.out")
[ "$n" -ge 2 ] || fail "interval lines: $n, expected at least 2"
ok "text report, $n interval lines"

# ---------------------------------------------------------------- 7. the I/O paths of this OS
case "$(uname -s)" in
    Linux|FreeBSD) paths="sendto mmsg auto" ;;
    *) paths="sendto auto" ;;
esac
for p in $paths; do
    HOME="$T/home" "$DQ" -d "$T/queries.txt" -N 3000 --io "$p" --json -T 1 > "$T/io.json" 2>"$T/io.err" || fail "--io=$p: exit $?"
    d=$(jnum completed < "$T/io.json")
    [ "${d:-0}" -ge 2900 ] 2>/dev/null || fail "--io=$p: completed ${d:-?} of 3000"
done
case "$(uname -s)" in
    Linux|FreeBSD) ;;
    *) out=$("$DQ" -r -d "$T/queries.txt" --io mmsg 2>&1 >/dev/null); [ $? -eq 2 ] || fail "--io=mmsg should not exist here" ;;
esac
out=$(HOME="$T/home" "$DQ" -d "$T/queries.txt" -N 10 --io xdp 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && [ -n "$out" ] || fail "--io=xdp without its prerequisites: exit $rc, expected 2 with a message ($out)"
case "$(uname -s)" in
    FreeBSD) ;;
    *) out=$(HOME="$T/home" "$DQ" -d "$T/queries.txt" -N 10 --io netmap 2>&1 >/dev/null); [ $? -eq 2 ] && echo "$out" | grep -q 'FreeBSD' || fail "--io=netmap off FreeBSD: message and exit 2 ($out)" ;;
esac
ok "I/O paths: $paths; xdp / netmap refuse without their prerequisites"

# ---------------------------------------------------------------- 8. generated queries
HOME="$T/home" "$DQ" -z "$T/names.txt" --miss 0.3 --qtypes A:3,AAAA:1 --zipf 1 --seed 5 -N 6000 --json > "$T/g.json" 2>/dev/null || fail "generated mode: exit $?"
[ "$(jnum sent < "$T/g.json")" = "6000" ] || fail "generated mode: sent"
HOME="$T/home" "$DQ" -z "$T/names.txt" -d "$T/queries.txt" 2>/dev/null; [ $? -eq 2 ] || fail "-z with -d"
HOME="$T/home" "$DQ" -d "$T/queries.txt" --miss 0.3 2>/dev/null; [ $? -eq 2 ] || fail "--miss without -z"
ok "generated mode"

# ---------------------------------------------------------------- 9. the null target
# many sockets per thread: answers are found with the readiness set (epoll / kqueue / poll), not by trying every socket; the path stops with the limit named
"$DQ" -r -z "$T/names.txt" --null-target -N 6000 -T 1 -c 600 --json > "$T/c1.json" 2>"$T/c1.err"; rc=$?
if [ "$rc" -eq 2 ] && grep -q 'open files' "$T/c1.err"; then echo "SKIP: -c 600 does not fit the open-file limit here ($(head -1 "$T/c1.err"))"
else
    d=$(jnum completed < "$T/c1.json"); [ "$rc" -eq 0 ] && [ "${d:-0}" -ge 5900 ] 2>/dev/null || fail "-c 600: exit $rc, completed ${d:-?} of 6000 ($(head -1 "$T/c1.err"))"
fi
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ulimit_ok=0 ;; *) ulimit_ok=1 ;; esac   # (Winsock has no table of descriptors to limit)
out=$( (ulimit -n 64 2>/dev/null && [ "$ulimit_ok" = 1 ] || exit 9; "$DQ" -r -z "$T/names.txt" --null-target -N 100 -T 1 -c 500 2>&1 >/dev/null) ); rc=$?
if [ "$rc" -ne 9 ]; then
    [ "$rc" -eq 2 ] && echo "$out" | grep -q 'RLIMIT_NOFILE' && echo "$out" | grep -q -- '-c 500' || fail "-c 500 with 64 open files: exit $rc ($out)"
fi
"$DQ" -r -z "$T/names.txt" --null-target -N 5000 -T 2 --json > "$T/n1.json" 2>/dev/null || fail "null target: exit $?"
d=$(jnum completed < "$T/n1.json"); [ "${d:-0}" -ge 4500 ] 2>/dev/null || fail "null target reflector: completed ${d:-?} of 5000"
"$DQ" -r -z "$T/names.txt" --null-target=sink -N 5000 -T 1 > "$T/n2.out" 2>&1 || fail "null target sink: exit $?"
grep -q 'Queries sent:         5000' "$T/n2.out" && grep -q 'n/a' "$T/n2.out" || fail "null target sink: report"
ok "null target: reflector and sink"

# ---------------------------------------------------------------- 9b. DNS over TCP (RFC 7766)
# one query per connection (dig's +tcp): every query has its own connection, the report says so and counts the connects
"$DQ" -r -z "$T/names.txt" --null-target +tcp -N 3000 -T 1 -c 8 --json > "$T/t1.json" 2>"$T/t1.err"; rc=$?
d=$(jnum completed < "$T/t1.json"); cn=$(jnum connects < "$T/t1.json")
[ "$rc" -eq 0 ] && [ "${d:-0}" -ge 2900 ] 2>/dev/null && [ "${cn:-0}" -ge 100 ] 2>/dev/null && grep -q '"tcp":{"keepopen":false' "$T/t1.json" || fail "+tcp, a query per connection: exit $rc, completed ${d:-?}, connects ${cn:-?} ($(head -1 "$T/t1.err"))"
"$DQ" -r -z "$T/names.txt" --null-target +tcp -N 300 -T 1 -c 4 > "$T/t1.out" 2>&1
grep -q 'TCP:                  one query per connection; connections made' "$T/t1.out" && grep -q 'Connect time (s):' "$T/t1.out" || fail "+tcp text report: no TCP and Connect time lines"
# connections that stay, many queries outstanding on each (RFC 7766 6.2.1.1)
"$DQ" -r -z "$T/names.txt" --null-target +tcp +keepopen --pipeline 16 -N 20000 -T 2 -c 4 --json > "$T/t2.json" 2>"$T/t2.err"; rc=$?
d=$(jnum completed < "$T/t2.json")
[ "$rc" -eq 0 ] && [ "${d:-0}" -ge 19000 ] 2>/dev/null && grep -q '"keepopen":true,"pipeline":16' "$T/t2.json" || fail "+tcp +keepopen --pipeline 16: exit $rc, completed ${d:-?} ($(head -1 "$T/t2.err"))"
# --queries-per-conn: 1000 queries, 50 on a connection: 20 connections, of which the first 2 are made before the run; none is lost
"$DQ" -r -z "$T/names.txt" --null-target +tcp +keepopen --pipeline 4 --queries-per-conn 50 -N 1000 -T 1 -c 2 --json > "$T/t7.json" 2>"$T/t7.err"; rc=$?
d=$(jnum completed < "$T/t7.json"); cn=$(jnum connects < "$T/t7.json")
[ "$rc" -eq 0 ] && [ "${d:-0}" -eq 1000 ] && [ "${cn:-0}" -ge 17 ] && [ "${cn:-0}" -le 21 ] || fail "--queries-per-conn 50: exit $rc, completed ${d:-?} of 1000, connects ${cn:-?} ($(head -1 "$T/t7.err"))"
# open loop over TCP: the rate is kept.  The token bucket of a worker holds max(2 * batch, rate / 100) tokens: 128 at -B 64 and 2000/s, 64 ms of the schedule.  Tokens earned in a
# longer stall are lost (a late worker does not send a burst), so a run on a shared host (a sanitizer build on a macOS runner; 6 busy loops on a 6 CPU host gave 2717..2921 of 3000)
# sends fewer than the 3000 when the worker was off the CPU for longer than the bucket.  The lower bound is two thirds: it still finds a rate that is not kept.  The 5000 qps check
# below (Linux and FreeBSD only) and the closed-loop checks hold the rate itself.
"$DQ" -r -z "$T/names.txt" --null-target +tcp +keepopen -Q 2000 -l 1.5 -T 1 -c 2 --json > "$T/t3.json" 2>/dev/null
s=$(jnum sent < "$T/t3.json"); [ "${s:-0}" -ge 2000 ] && [ "${s:-0}" -le 3200 ] || fail "+tcp open loop: sent ${s:-?} for 2000/s over 1.5 s"
# the wait for the next send slot is a sleep, not a spin: 2000 qps over TCP on one thread uses a small part of a CPU (on Linux and FreeBSD, where the wait is in nanoseconds)
case "$(uname -s)" in
Linux|FreeBSD)
    # (perl runs it as a list, not through a shell, and says how it ended: a dnsqps that failed at once would use no CPU, and pass for the wrong reason)
    perl -e '$o = shift; $c = shift; open(STDOUT, ">", $o) or die; open(STDERR, ">", "/dev/null"); $rc = system(@ARGV); @t = times; open(C, ">", $c) or die; printf C "%.2f %d\n", $t[2] + $t[3], $rc >> 8; close C' \
        "$T/cpu.json" "$T/cpu.txt" "$DQ" -r -z "$T/names.txt" --null-target +tcp +keepopen -Q 2000 -l 3 -T 1 -c 2 -t 1 --json
    read -r cpu cpurc < "$T/cpu.txt"
    s=$(jnum sent < "$T/cpu.json")
    [ "${cpurc:-1}" = 0 ] && [ "${s:-0}" -ge 5400 ] && [ "${s:-0}" -le 6600 ] || fail "+tcp at 2000 qps for 3 s: exit ${cpurc:-?}, sent ${s:-?}, expected about 6000"
    [ "$(echo "${cpu:-9} 1.5" | awk '{ if ($1 < $2) print 1; else print 0 }')" = 1 ] || fail "+tcp at 2000 qps for 3 s used ${cpu:-?} s of CPU (a waiting worker sleeps)"
    # the rate asked for is the rate sent: 5000 qps for 4 s is 20000 queries, within 5 % (a stall of the host loses tokens: the bucket holds 10 ms)
    "$DQ" -r -z "$T/names.txt" --null-target +tcp +keepopen --pipeline 8 -Q 5000 -l 4 -T 2 -c 4 --json > "$T/t6.json" 2>/dev/null
    s=$(jnum sent < "$T/t6.json"); [ "${s:-0}" -ge 19000 ] && [ "${s:-0}" -le 21000 ] || fail "+tcp -Q 5000 -l 4: sent ${s:-?}, expected 20000 +-5 %"
    ;;
esac
# a server that closes a connection after 50 answers: the connection is made again; the query that was written to a connection the server was closing is lost (RFC 7766 6.2.1: dnsqps counts it, it does not send it again), every other is answered
TPORT=$((PORT + 1))
"$DQ" --reflect "127.0.0.1:$TPORT" +tcp --reflect-close-after 50 -l 60 > "$T/refl_tcp2.log" 2>&1 &
TREFL2=$!
i=0
until grep -q 'reflecting' "$T/refl_tcp2.log" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 50 ] || { cat "$T/refl_tcp2.log"; fail "the closing TCP reflector did not start"; break; }
    sleep 0.1
done
"$DQ" -r -s 127.0.0.1 -p "$TPORT" -z "$T/names.txt" +tcp +keepopen -N 3000 -T 1 -c 2 --json > "$T/t4.json" 2>"$T/t4.err"; rc=$?
d=$(jnum completed < "$T/t4.json"); sc=$(jnum server_closes < "$T/t4.json"); rs=$(jnum resets < "$T/t4.json"); lo=$(jnum lost < "$T/t4.json")
[ "$rc" -eq 0 ] && [ "$((${d:-0} + ${lo:-0}))" -eq 3000 ] && [ "${lo:-3000}" -le 150 ] && [ "$((${sc:-0} + ${rs:-0}))" -ge 20 ] 2>/dev/null || fail "a server that closes: exit $rc, completed ${d:-?}, lost ${lo:-?}, closed by the server ${sc:-?} ($(head -1 "$T/t4.err"))"
kill "$TREFL2" 2>/dev/null
wait "$TREFL2" 2>/dev/null
# nobody listens: a clear message
out=$("$DQ" -r -s 127.0.0.1 -p "$TPORT" -z "$T/names.txt" +tcp -N 5 -t 0.5 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q 'cannot connect to the server over TCP' || fail "no TCP listener: exit $rc ($out)"
# a server that goes away in the middle of the run: the run ends (a timeout without a connection), it does not wait for ever
"$DQ" --reflect "127.0.0.1:$TPORT" +tcp -l 2 > "$T/refl_tcp3.log" 2>&1 &
TREFL3=$!
i=0
until grep -q 'reflecting' "$T/refl_tcp3.log" 2>/dev/null; do i=$((i + 1)); [ "$i" -le 50 ] || break; sleep 0.1; done
t0=$(date +%s)
"$DQ" -r -s 127.0.0.1 -p "$TPORT" -z "$T/names.txt" +tcp +keepopen -Q 200 -N 100000 -T 1 -c 2 -t 1 > "$T/t5.out" 2> "$T/t5.err"; rc=$?
t1=$(date +%s)
wait "$TREFL3" 2>/dev/null
[ "$((t1 - t0))" -le 20 ] && grep -q 'giving up' "$T/t5.err" || fail "a TCP server that goes away: the run took $((t1 - t0)) s, message: $(head -1 "$T/t5.err")"
# a server that speaks no TLS: the TCP reflector waits for the rest of what it takes for a long message
out=$("$DQ" -r -s 127.0.0.1 -p "$PORT" -z "$T/names.txt" --tls --tls-insecure -N 5 -t 0.5 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q 'no TLS session with the server' || fail "--tls with a server without TLS: exit $rc ($out)"
# the refusals
out=$("$DQ" -r -d "$T/queries.txt" +tcp --io netmap 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q '+tcp runs on stream sockets' || fail "+tcp with --io netmap: exit $rc ($out)"
out=$("$DQ" -r -d "$T/queries.txt" +tcp --io mmsg 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q '+tcp runs on stream sockets' || fail "+tcp with --io mmsg: exit $rc ($out)"
out=$("$DQ" -r -d "$T/queries.txt" +keepopen 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q 'needs +tcp' || fail "+keepopen without +tcp: exit $rc ($out)"
out=$("$DQ" -r -d "$T/queries.txt" +tcp --pipeline 4 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q '+tcp +keepopen' || fail "--pipeline without +keepopen: exit $rc ($out)"
printf 'www.example.test A +tcp\n' > "$T/tcpline.txt"
out=$("$DQ" -r -d "$T/tcpline.txt" -N 1 2>&1 >/dev/null); rc=$?
[ "$rc" -eq 2 ] && echo "$out" | grep -q 'whole run' || fail "+tcp in a query-file line: exit $rc ($out)"
ok "DNS over TCP: a query per connection, kept connections with a pipeline, a closing server, the refusals"

# ---------------------------------------------------------------- 10. a target that does not answer
HOME="$T/home" "$DQ" -d "$T/queries.txt" -N 5 -t 0.3 -p $((PORT + 1)) > "$T/dead.out" 2>&1; rc=$?
[ "$rc" -eq 1 ] || fail "no answer: exit $rc, expected 1"
grep -q 'no answer at all' "$T/dead.out" || fail "no answer: message"
ok "no answer: exit 1"

[ "$FAILED" -eq 0 ] || { echo "FAIL: dnsqps test"; exit 1; }
echo "PASS: dnsqps test"
exit 0

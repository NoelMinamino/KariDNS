#!/bin/sh
# run_replicate_servers_test.sh - a server that takes a feed from two others, which have their zones from a database and a zone store: three real servers (0.8 B3; docs/karidns.md "Taking zones from
# other servers", docs/kdctl1-spec.md 13.5, 14.11).  ns1 comes first, then ns2.  The two have the same names with other data, so that every answer of R says from where it is.
#   A  the zones come from ns1; ns1 ends: they are those of ns2 after a minute; ns1 is back, and so are its zones
#   B  whatever ends, on both sides and whenever, while zones change: karidns-ctrl, the Backend, the loader, all of a server.  R answers every zone all the time, and has the right ones in the end
#   C  the file system with the state-dir of ns1 is full: after two minutes the zones are those of ns2.  (Without tmpfs: left out)
#   D  the database of ns1 is away: R goes on, also when ns1 starts without it; when ns1 was in the middle of a change, it has no whole list, and R takes ns2
#   E  R starts without ns1 and ns2: every zone answers before the first question, also one that was a zone { } of R until then
# With SERVERS_DRIVER=postgresql (run_replicate_servers_pg_test.sh) the database of ns1 is a PostgreSQL one.  ROUNDS: of B, 14.
# SKIP (exit 0, with the reason) without FreeBSD, root, sqlite3 or an OpenSSL with ML-KEM.  About 700 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"
DRV=${SERVERS_DRIVER:-sqlite3}
ctrl_need
[ -x "$CTRLTEST" ] || kari_make -C "$ROOT" karidns-ctrl-test > /dev/null || exit 1
command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: sqlite3 is not installed"; exit 0; }
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
[ -x "$LOADER" ] || kari_make -C "$ROOT" karidns-dbloader > /dev/null || exit 1
for d in sqlite3 $DRV; do "$LOADER" --drivers | grep -qx "$d" || { echo "SKIP: $LOADER has no $d driver"; exit 0; }; done
FAILS=0; CHECKS=0; LOOP=""; FULL=""; PGDB=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
# the variables of lib_ctrl.sh are those of one server: 1, 2 or R
at() { ME=$1; eval "W=\$W_$1; P=\$P_$1; CP=\$CP_$1; PID=\$PID_$1"; shift; "$@"; }
ctrl_setup; W_1=$W; P_1=$P; CP_1=$CP; PID_1=""
ctrl_setup; W_2=$W; P_2=$(kari_port 4 16914); CP_2=$(kari_port 5 16915); PID_2=""
ctrl_setup; W_R=$W; P_R=$(kari_port 6 16916); CP_R=$(kari_port 7 16917); PID_R=""
T=$W_1
# R: with the test build, which leaves an upstream alone for 90 s and not for 10 minutes
cp "$CTRLTEST" "$W_R/karidns-ctrl"; chown root:wheel "$W_R/karidns-ctrl"; chmod 755 "$W_R/karidns-ctrl"
end() {
    [ -n "$LOOP" ] && kill "$LOOP" 2>/dev/null
    at 1 true; [ -n "$PID" ] && { kari_kill_tree "$PID"; PID_1=""; }
    [ -z "$FULL" ] || { _i=0; while ! umount "$FULL" 2>/dev/null && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done; }
    for s in 1 2 R; do at $s ctrl_cleanup; done
    [ -z "$PGDB" ] || pg_cleanup
}
trap end EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
mount -t tmpfs -o size=96m tmpfs "$W_1/state" 2> "$W_1/mount.err" && { FULL=$W_1/state; chown "$CU" "$FULL"; chmod 700 "$FULL"; }
LU=nobody
if [ "$DRV" = postgresql ]; then . "$DIR/db/pg_lib.sh"; pg_setup replsrv || exit 0; [ -n "$PG_AS" ] && LU=$PG_AS; fi
for s in 1 2; do at $s true; cp "$LOADER" "$W/karidns-dbloader"; chown 0:0 "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"; mkdir "$W/db"; done

# ---- the databases: every SQL here is that of both
is_pg() { [ "$DRV" = postgresql ] && [ "$ME" = 1 ]; }
sql() { if is_pg; then pq "$1" > /dev/null; else sqlite3 -cmd ".timeout 5000" "$W/db/z.db" "$1" > /dev/null; fi; }
db_new() {
    if is_pg; then pf "$ROOT/tests/db/pdns_schema.pgsql.sql" > /dev/null 2>&1; pf "$ROOT/db/karidns_ext.pgsql.sql" > /dev/null 2>&1; pg_conninfo_file "$W/ci"
    else sqlite3 "$W/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; chown -R nobody "$W/db"; fi
}
db_zone() {      # NAME: with the serial 1
    _r="INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, "; _w="300 FROM domains WHERE name = '$1'"
    echo "INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE'); $_r name, 'SOA', 'ns1.$1 h.$1 1 3600 600 86400 60', $_w; $_r name, 'NS', 'ns1.$1', $_w; $_r 'ns1.$1', 'A', '192.0.2.1', $_w; $_r 'www.$1', 'A', '192.0.2.$ME', $_w;"
}
rnd() { is_pg && echo "md5(random()::text) || md5(random()::text)" || echo "lower(hex(randomblob(32)))"; }
db_large() {     # 40,000 records that do not get smaller when they are packed
    sql "BEGIN; $(db_zone large.test) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40000) INSERT INTO records (domain_id, name, type, content, ttl)
         SELECT d.id, 'n' || i || '.large.test', 'TXT', '\"' || $(rnd) || '\"', 300 FROM n, domains d WHERE d.name = 'large.test'; COMMIT;"
}
# the zones $2 ... of the selected server get the serial $1 in one transaction, and large.test other data
change() {
    _v=$1; shift; _sq="BEGIN;"
    for z in "$@"; do
        _sq="$_sq UPDATE records SET content = 'ns1.$z h.$z $_v 3600 600 86400 60' WHERE type = 'SOA' AND name = '$z';"
        [ "$z" = large.test ] && _sq="$_sq UPDATE records SET content = '\"' || $(rnd) || '\"' WHERE type = 'TXT' AND name LIKE 'n%.large.test';"
    done
    sql "$_sq COMMIT;"
}
db_away() { if is_pg; then psql -X -q -d "$PGMAINT" -c "ALTER DATABASE $PGDB ALLOW_CONNECTIONS false" > /dev/null; psql -X -q -At -d "$PGMAINT" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$PGDB'" > /dev/null; else mv "$W/db/z.db" "$W/db/away"; fi; }
db_back() { if is_pg; then psql -X -q -d "$PGMAINT" -c "ALTER DATABASE $PGDB ALLOW_CONNECTIONS true" > /dev/null; else mv "$W/db/away" "$W/db/z.db"; fi; }

# ---- the servers
common() {
    cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; $1
  remote-control {
    listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx"; bulk-rate-limit 60M;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
EOC
}
uconf() {
    if is_pg; then _d="driver postgresql; conninfo-file \"$W/ci\"; loader-user \"$LU\";"; else _d="driver sqlite3; database-file \"$W/db/z.db\"; loader-user \"nobody\";"; fi
    { common "database { $_d loader-path \"$W/karidns-dbloader\"; store \"$W/store\"; poll-interval 1; coalesce 100; auto-reload yes; };"; echo 'publish-feed "all" { peers { "rep"; }; };'; } > "$W/s.conf"
}
TAKES="replicate \"all\" { upstreams { \"ns1\" 127.0.0.1 port $CP_1; \"ns2\" 127.0.0.1 port $CP_2; }; };"
rconf() { { common "zone-store \"$W/store\";"; echo "$TAKES"; echo "$1"; } > "$W/s.conf"; }
start() { at "$1" ctrl_start && ctrl_answers z0.test; _r=$?; eval "PID_$1=\$PID"; return $_r; }
stop() { at "$1" ctrl_stop; eval "PID_$1=''"; }
kill9() { at "$1" true; kari_kill_tree "$PID"; wait "$PID" 2>/dev/null; kari_kill_conf "$W/s.conf"; eval "PID_$1=''"; }
whole() { at "$1" ctrl_ready "feed 'all' has its first complete set" "${2:-60}"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
backend() { sed -n 's/^KariDNS \([0-9]*\) .*\[Control\].*/\1/p' "$W/s.log" | tail -1; }
loader() { for _p in "$PID" $(pgrep -P "$PID"); do pgrep -P "$_p" -f karidns-dbloader; done | head -1; }

ask() { "$DAG" @127.0.0.1 -p "$P" "$@" +tries=1 +time=2 2>/dev/null; }
serial() { ask "$1" SOA +short | awk '{ print $3 }'; }
SMALL=""; i=0; while [ $i -lt 20 ]; do SMALL="$SMALL z$i.test"; i=$((i + 1)); done
ALL="$SMALL large.test"
# until R has every zone as server $1 has it, with the serials $V (z1.test to z4.test and large.test) and 1; at most $2 seconds
right() {
    _t=$(date +%s)
    while :; do
        _bad=""; at R true
        for z in $ALL; do
            case $z in z1.test | z2.test | z3.test | z4.test | large.test) _w=$V ;; *) _w=1 ;; esac
            _is="$(serial "$z") $(ask "www.$z" A +short)"; [ "$_is" = "$_w 192.0.2.$1" ] || { _bad="$z: $_is, not $_w 192.0.2.$1"; break; }
        done
        TOOK=$(($(date +%s) - _t)); [ -z "$_bad" ] && return 0
        [ $TOOK -lt "$2" ] || return 1
        sleep 0.25
    done
}
# R gives the data of server $1 for the large zone, 40,000 names: at most 90 s, for the server may have just been started, or read the zone.  What does not come is said with every answer that there was, and when
large_is() { ask n39999.large.test TXT | awk '/status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); s = $0 } /^[^;].*[ \t]TXT[ \t]/ { v = $NF } END { if (v != "") print v; else if (s != "") print s; else print "no answer" }'; }
same_large() {
    _t1=$(date +%s); _had=""; _was=""
    while :; do
        _a=$(at R large_is); _b=$(at "$1" large_is); _is="R $_a, server $1 $_b"
        case $_a in \"*) [ "$_a" = "$_b" ] && return 0 ;; esac
        _s1=$(($(date +%s) - _t1)); [ "$_is" = "$_was" ] || _had="$_had
      after $_s1 s: $_is"; _was=$_is
        [ $_s1 -lt 90 ] || break
        sleep 0.5
    done
    echo "  (n39999.large.test is not the same within $_s1 s:$_had"
    for _s1 in R "$1"; do echo "      zonestatus of $_s1: $(at "$_s1" kc zonestatus large.test 2>&1 | grep -iE 'serial|feed|store|error' | head -4 | cut -c1-160 | tr '\n' ';')"; done
    echo "      the log of $1: $(eval "tail -3 \"\$W_$1/s.log\"" | cut -c1-200))"
    return 1
}
# the server $1 ends by itself: a manager whose Backend was killed ends the others first, and that can take longer than a second on a busy host.  Who asks too early finds it alive, and does not start it again
gone() { at "$1" true; _j=0; while [ -n "$PID" ] && kari_alive "$PID" && [ $_j -lt 300 ]; do sleep 0.1; _j=$((_j + 1)); done; [ -z "$PID" ] || ! kari_alive "$PID" || fail "round $r: $1 has not ended, 30 s after its Backend"; }
why() { echo "$_bad; $(at R kc zonestatus z1.test | grep Feed) $(tail -2 "$W_R/s.log" | cut -c1-200)"; }
# every small zone is asked at R again and again: a line in loop.out for each question that has no answer, or a wrong one.  The queue of the loopback interface is that of the whole host, and drops
# datagrams when another program fills it.  A question that gets nothing at all is asked again, over TCP, only when that queue has dropped something meanwhile (kari_kernel_lost(); loop.lost: how
# many there were); else it is R that was silent
loop_ask() { "$DAG" @127.0.0.1 -p "$P_R" "www.$1" A +tries=1 "$2" "$3" > "$W_R/loop.is" 2>&1; grep -q 'IN.*A.*192' "$W_R/loop.is"; }
loop_start() {
    : > "$W_R/loop.out"; rm -f "$W_R/loop.stop"
    ( while [ ! -e "$W_R/loop.stop" ]; do
          for z in $SMALL; do
              sysctl -n net.inet.ip.intr_queue_drops > "$W_R/iqd"
              loop_ask "$z" +notcp +time=1 && continue
              if grep -q 'timed out' "$W_R/loop.is" && kari_kernel_lost "$W_R"; then echo "$z" >> "$W_R/loop.lost"; loop_ask "$z" +tcp +time=2 && continue; fi
              echo "$(date +%T) $z: $(grep -v '^$' "$W_R/loop.is" | head -4 | tr '\n' ' ' | cut -c1-200)" >> "$W_R/loop.out"
          done
      done ) & LOOP=$!
}
loop_end() { : > "$W_R/loop.stop"; wait "$LOOP" 2>/dev/null; LOOP=""; [ ! -s "$W_R/loop.out" ]; }

V=1
for s in 1 2; do
    at $s db_new; _q="BEGIN;"; for z in $SMALL; do _q="$_q $(db_zone $z)"; done; sql "$_q COMMIT;"; db_large; uconf
    start $s && whole $s 90 || { fail "ns$s does not start: $(tail -5 "$W/s.log")"; exit 1; }
done
at R rconf ""; su -m "$CU" -c "'$W/karidns-ctrl' keygen --state-dir '$W/state' --name rep" > "$W/keygen.out" 2>&1; _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$W/keygen.out")
for s in 1 2; do
    at $s ctrl_code --name rep --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code of ns$s: $(cat "$W/enroll.out")"; exit 1; }
    echo "$CODE" | su -m "$CU" -c "'$W_R/karidns-ctrl' enroll --state-dir '$W_R/state' --server 127.0.0.1:$CP --name ns$s --timeout 20" > "$W/client.out" 2>&1 || { fail "enroll at ns$s: $(cat "$W/client.out")"; exit 1; }
    wait "$EPID"; EPID=""
done
start R || { fail "R does not start: $(tail -5 "$W_R/s.log")"; exit 1; }

echo "== A: the first upstream, the second one, and the first one again"
right 1 60 && same_large 1 && pass "21 zones from ns1 after $TOOK s" || { fail "$(why)"; exit 1; }
V=2; for s in 1 2; do at $s change $V z1.test z2.test z3.test z4.test large.test; done
right 1 40 && same_large 1 && pass "a change after $TOOK s" || fail "$(why)"
loop_start; kill9 1
right 2 120 && [ $TOOK -ge 40 ] && same_large 2 && pass "ns1 has ended: from ns2 after $TOOK s" || fail "after $TOOK s: $(why)"
start 1 || fail "ns1 does not start again"
right 1 150 && same_large 1 && pass "ns1 is back: from ns1 after $TOOK s" || fail "$(why)"
loop_end && pass "every zone answered all the time" || fail "without an answer: $(sort -u "$W_R/loop.out" | head -3)"

echo "== B: whatever ends, and whenever"
r=0; while [ $r -lt "${ROUNDS:-14}" ]; do
    r=$((r + 1)); V=$((V + 1)); _d=$("$PERL" -e 'printf "%.2f", rand(2.4)'); _s=1; loop_start
    for s in 2 1; do at $s change $V z1.test z2.test z3.test z4.test large.test; done
    sleep "$_d"
    case $((r % 7)) in
        1) _what="karidns-ctrl of R"; at R true; kill -9 "$(ctrl_pid karidns-ctrl)" ;;
        2) _what="karidns-ctrl of ns1"; at 1 true; kill -9 "$(ctrl_pid karidns-ctrl)" ;;
        3) _what="the Backend of ns1"; _s=1; at 1 true; kill -9 "$(backend)"; gone 1 ;;
        4) _what="the loader of ns1"; at 1 true; kill -9 "$(loader)" ;;
        5) _what="the Backend of R"; _s=R; loop_end || fail "round $r: $(head -2 "$W_R/loop.out")"; at R true; kill -9 "$(backend)"; gone R ;;
        6) _what="ns1"; _s=1; kill9 1 ;;
        0) _what="R"; _s=R; loop_end || fail "round $r: $(head -2 "$W_R/loop.out")"; kill9 R ;;
    esac
    # what has ended with it is started again; a server that has its zones again answers all of them from its first answer on
    sleep 1; at $_s true
    if [ -z "$PID" ] || ! kari_alive "$PID"; then eval "PID_$_s=''"; kari_kill_conf "$W/s.conf"; start $_s || fail "round $r: ${_s} does not start again: $(tail -3 "$W/s.log")"; fi
    [ -n "$LOOP" ] || { at R true; _i=0; while [ "$(serial z0.test)" != 1 ] && [ $_i -lt 100 ]; do sleep 0.1; _i=$((_i + 1)); done; loop_start; }
    right 1 150 && same_large 1 && _ok=1 || _ok=0
    loop_end && [ $_ok = 1 ] && pass "round $r: $_what after $_d s; all is right after $TOOK s" || fail "round $r: $_what after $_d s: $(why) $(sort -u "$W_R/loop.out" | head -3)"
done
grep -E 'ctrl\.feed\.(wrong|room|refused)|ctrl\.link\.broken' "$W_R/s.log" && fail "R complains" || true

echo "== C: the disk of ns1 is full"
if [ -n "$FULL" ]; then
    loop_start; dd if=/dev/zero of="$FULL/fill" bs=1m count=48 2>/dev/null
    V=$((V + 1)); for s in 1 2; do at $s change $V z1.test z2.test z3.test z4.test large.test; done
    right 2 240 && same_large 2 && pass "from ns2 after $TOOK s" || fail "after $TOOK s: $(why)"
    at R kc zonestatus z1.test | grep -q "^Feed: 'all', from upstream 'ns2'; ns1 is left alone until 20.* UTC: it gives its manifest, but not what is in it: zones: busy" && pass "$(at R kc zonestatus z1.test | grep Feed)" || fail "zonestatus: $(at R kc zonestatus z1.test | grep Feed)"
    rm -f "$FULL/fill"; V=$((V + 1)); for s in 1 2; do at $s change $V z1.test z2.test z3.test z4.test large.test; done
    right 1 240 && same_large 1 && pass "there is room again: from ns1 after $TOOK s" || fail "after $TOOK s: $(why)"
    loop_end && pass "every zone answered all the time" || fail "without an answer: $(sort -u "$W_R/loop.out" | head -3)"
else
    echo "SKIP: C: $(cat "$W_1/mount.err")"
fi

echo "== D: the database of ns1 is away"
loop_start; at 1 db_away; sleep 5; right 1 1 && pass "R goes on" || fail "$(why)"
stop 1; start 1 || fail "ns1 does not start without its database: $(tail -3 "$W_1/s.log")"
whole 1 60 && sleep 75 && right 1 5 && pass "ns1 starts without it: it has its list from the store, and R stays with ns1" || fail "$(why)"
at 1 db_back; V=$((V + 1)); for s in 1 2; do at $s change $V z1.test z2.test z3.test z4.test large.test; done
right 1 90 && pass "it is back: a change after $TOOK s" || fail "$(why)"
# the loader stands still in the middle of a transaction of 3,000 zones, and ns1 ends: what it has is no whole list
at 1 true; { echo "BEGIN;"; i=0; while [ $i -lt 3000 ]; do db_zone "m$i.test"; i=$((i + 1)); done; echo "COMMIT;"; } > "$W/many.sql"; chmod 644 "$W/many.sql"
_h=0; if is_pg; then pf "$W/many.sql" > /dev/null; else sqlite3 -cmd ".timeout 5000" "$W/db/z.db" < "$W/many.sql" > /dev/null; fi
_i=0; while [ $_i -lt 400 ]; do kc store -k 2>/dev/null | grep -Eq '^store\.zones\.(stored|known)=([1-9][0-9]{2}|1[0-9]{3})$' && { _h=1; break; }; sleep 0.02; _i=$((_i + 1)); done
kill9 1; db_away; start 1 || fail "ns1 does not start: $(tail -3 "$W_1/s.log")"
if grep -q "feed 'all' has its first complete set" "$W_1/s.log" || kari_wait_log "$W_1/s.log" "feed 'all' has its first complete set" 5; then
    _n=$(at 1 kc store -k | sed -n 's/^store\.zones\.stored=//p'); echo "  (it was over before the end: $_n zones)"; right 1 60 && pass "ns1 has a whole list, and R has it" || fail "$(why)"
else
    right 2 150 && pass "ns1 has no whole list: from ns2 after $TOOK s" || fail "$(why)"
fi
[ "$(at R serial z0.test)" = 1 ] || fail "z0.test has gone"
at 1 db_back; right 1 200 && pass "the database is back: from ns1 after $TOOK s" || fail "$(why)"
_i=0; while [ "$(at R serial m2999.test)" != 1 ] && [ $_i -lt 240 ]; do sleep 0.5; _i=$((_i + 1)); done; [ "$(at R serial m0.test) $(at R serial m2999.test)" = "1 1" ] && pass "and with it the 3000 zones" || fail "m0.test $(at R serial m0.test), m2999.test $(at R serial m2999.test)"
loop_end && pass "every zone answered all the time" || fail "without an answer: $(sort -u "$W_R/loop.out" | head -3)"

echo "== E: R starts without them"
printf '$TTL 300\n@ SOA ns1 h 7 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.77\n' > "$W_R/own.zone"; chmod 644 "$W_R/own.zone"
at R rconf "zone \"own.test\" { type master; file \"$W_R/own.zone\"; };"; kc reload > /dev/null; [ "$(at R ask www.own.test A +short)" = 192.0.2.77 ] || fail "own.test: $(at R ask www.own.test A +short)"
_i=0; while ! at R kc zonestatus large.test | grep -q 'Store: copy' && [ $_i -lt 90 ]; do sleep 1; _i=$((_i + 1)); done
stop 1; stop 2; at R rconf ""; kc reload > /dev/null; sleep 3
[ "$(at R ask www.own.test A +short)" = 192.0.2.77 ] && kc zonestatus own.test | grep -q '^Held-over: since' && pass "a zone { } that goes is held over" || fail "own.test: $(kc zonestatus own.test | head -4)"
for how in stop kill9; do
    $how R; start R || fail "R does not start after $how: $(tail -5 "$W_R/s.log")"
    right 1 1 && pass "after $how: every zone answers" || fail "after $how: $(why)"
done
grep -E 'proc.died|ctrl\.feed\.(wrong|room)' "$W_R/s.log" | head -3
[ ! -s "$W_R/loop.lost" ] || echo "($(wc -l < "$W_R/loop.lost" | tr -d ' ') datagrams were lost on the loopback interface; over TCP there was an answer)"
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]

#!/bin/sh
# run_replicate_secondaries_test.sh - publish-feed with `secondaries yes` (0.8 B3; docs/karidns.md "Giving zones to other servers"), three real servers: M has the zones (BIND, or KariDNS when there is
# no named), U takes them by AXFR, two of them as members of a catalog zone, and one from a database (SQLite3), and gives them to R as a feed.  R must never lose a zone that has not gone.
#   A  U starts without M: it does not know the members, so it gives no list, and says which catalog zone is missing.  Then M is there
#   B  a new version; the catalog zone is broken: nothing goes; it is good again without one member: only that one goes
#   C  a zone of the database is a primary one and becomes a secondary one while R is asked all the time, and a primary one again
#   D  U starts again without M: its copies are there, and R keeps everything
# SKIP (exit 0, with the reason) without FreeBSD, root, sqlite3 or an OpenSSL with ML-KEM.  About 90 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"
ctrl_need
command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: sqlite3 is not installed"; exit 0; }
[ -x "$LOADER" ] || kari_make -C "$ROOT" karidns-dbloader > /dev/null || exit 1
"$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $LOADER has no SQLite3 driver"; exit 0; }
NAMED="${NAMED:-$(command -v named || ls /usr/local/sbin/named 2>/dev/null)}"
FAILS=0; CHECKS=0; LOOP=""; MPID=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup; UW=$W; UP=$P; UCP=$CP; UPID=""
ctrl_setup; RW=$W; RP=$(kari_port 4 16914); RCP=$(kari_port 5 16915); RPID=""
MP=$(kari_port 6 16916); M=$UW/m; mkdir "$M"
at() { if [ "$1" = U ]; then W=$UW; P=$UP; CP=$UCP; PID=$UPID; else W=$RW; P=$RP; CP=$RCP; PID=$RPID; fi; shift; "$@"; }
start() { at "$1" ctrl_start; _r=$?; [ "$1" = U ] && UPID=$PID || RPID=$PID; return $_r; }
stop() { at "$1" ctrl_stop; [ "$1" = U ] && UPID="" || RPID=""; }
m_stop() { [ -z "$MPID" ] || kari_kill_tree "$MPID"; MPID=""; }
end() {
    [ -n "$LOOP" ] && kill "$LOOP" 2>/dev/null
    m_stop
    at U ctrl_cleanup; at R ctrl_cleanup
}
trap end EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$LOADER" "$UW/karidns-dbloader"; chown 0:0 "$UW/karidns-dbloader"; chmod 755 "$UW/karidns-dbloader"; mkdir "$UW/db"

# ---- M: www says the version, 192.0.2.SERIAL
m_zone() { printf '$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$2" "$2" > "$M/$1.zone"; }
m_cat() { { printf '$TTL 60\n@ SOA invalid. h %s 3600 600 86400 60\n@ NS invalid.\n' "$1"; shift; for _l in "$@"; do echo "$_l"; done; } > "$M/cat.test.zone"; }
V2='version TXT "2"'
m_zones() { for z in cat m1 m2 s turn; do echo "zone \"$z.test\" { type master; file \"$M/$z.test.zone\"; allow-transfer { any; }; also-notify { 127.0.0.1 port $UP; }; };"; done; }
m_start() {
    if [ -n "$NAMED" ]; then
        { echo "options { directory \"$M\"; pid-file none; listen-on port $MP { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; notify explicit; }; controls { };"; m_zones; } > "$M/m.conf"
        "$NAMED" -g -n 2 -c "$M/m.conf" > "$M/m.log" 2>&1 & MPID=$!
    else
        { echo "options { pid-file \"none\"; user \"nobody\"; group \"nobody\"; port $MP; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify explicit; };"; m_zones; } > "$M/m.conf"
        "$KARIDNS" -f -c "$M/m.conf" > "$M/m.log" 2>&1 & MPID=$!
    fi
    kari_wait_port "$MP" 20
}
m_reload() { kill -HUP "$MPID"; }

common() {
    cat <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; $1
  remote-control {
    listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx"; bulk-rate-limit 100M;
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
EOC
}
sql() { sqlite3 -cmd ".timeout 5000" "$UW/db/u.db" "$1" > /dev/null; }
www() { "$DAG" @127.0.0.1 -p "$RP" "www.$1" A +short +tries=1 +time=2 2>/dev/null; }
# until R answers with this address (none: with nothing), at most $3 seconds
says() { _i=0; while [ "$(www "$1")" != "$2" ] && [ $_i -lt $(($3 * 5)) ]; do sleep 0.2; _i=$((_i + 1)); done; [ "$(www "$1")" = "$2" ]; }
loop_start() {
    : > "$RW/loop.out"; rm -f "$RW/loop.stop"
    # (without an answer: what came instead, and after how long: a zone that is not there is another thing than a host that was busy for 2 s)
    ( while [ ! -e "$RW/loop.stop" ]; do for z in "$@"; do
        _t=$(date +%s); _a=$("$DAG" @127.0.0.1 -p "$RP" "www.$z" A +tries=1 +time=2 2>&1)
        echo "$_a" | grep -qE "^www[^;]*IN[[:space:]]+A[[:space:]]+[0-9]" || echo "$(date +%T) $z after $(($(date +%s) - _t)) s: $(echo "$_a" | grep "status:\|timed out\|no servers\|failed" | head -2 | tr "\n" " ")" >> "$RW/loop.out"
    done; done ) & LOOP=$!
}
loop_end() { : > "$RW/loop.stop"; wait "$LOOP" 2>/dev/null; LOOP=""; [ ! -s "$RW/loop.out" ]; }
u_log() { kari_wait_log "$UW/s.log" "$1" "$2" "${3:-1}"; }

for z in m1 m2 s turn; do m_zone $z.test 1; done
m_cat 1 "$V2" 'a.zones PTR m1.test.' 'b.zones PTR m2.test.'
chmod -R a+rX "$M"
at U true
sqlite3 "$UW/db/u.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$UW/db/u.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; chown -R nobody "$UW/db"
_r="INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, "
sql "BEGIN; INSERT INTO domains (name, type) VALUES ('turn.test', 'NATIVE'); $_r name, 'SOA', 'ns1.turn.test h.turn.test 7 3600 600 86400 60', 300 FROM domains; $_r name, 'NS', 'ns1.turn.test', 300 FROM domains;
     $_r 'ns1.turn.test', 'A', '192.0.2.1', 300 FROM domains; $_r 'www.turn.test', 'A', '198.51.100.7', 300 FROM domains; COMMIT;"
{ common "database { driver sqlite3; database-file \"$W/db/u.db\"; loader-user \"nobody\"; loader-path \"$W/karidns-dbloader\"; poll-interval 1; coalesce 100; auto-reload yes; store \"$W/store\"; };"
  echo 'publish-feed "all" { peers { "rep"; }; secondaries yes; };'
  echo "zone \"cat.test\" { type slave; masters { 127.0.0.1 port $MP; }; catalog-zone yes; }; zone \"s.test\" { type slave; masters { 127.0.0.1 port $MP; }; };"; } > "$W/s.conf"
at R true
{ common "zone-store \"$W/store\";"; echo "replicate \"all\" { upstreams { \"u\" 127.0.0.1 port $UCP; }; };"; } > "$W/s.conf"

echo "= A: U without M (${NAMED:-KariDNS})"
start U && start R || { fail "a server does not start: $(tail -5 "$UW/s.log") $(tail -5 "$RW/s.log")"; exit 1; }
at R true
su -m "$CU" -c "'$W/karidns-ctrl' keygen --state-dir '$W/state' --name rep" > "$W/keygen.out" 2>&1; _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$W/keygen.out")
at U ctrl_code --name rep --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code: $(cat "$UW/enroll.out")"; exit 1; }
echo "$CODE" | su -m "$CU" -c "'$RW/karidns-ctrl' enroll --state-dir '$RW/state' --server 127.0.0.1:$UCP --name u --timeout 20" > "$RW/client.out" 2>&1 || { fail "enroll: $(cat "$RW/client.out")"; exit 1; }
wait "$EPID"; EPID=""
u_log "feed 'all' has had no complete set for 60 s: the catalog zone 'cat.test.' has not been received yet" 90 && pass "no list, and the reason names the catalog zone" || fail "U says: $(grep feed "$UW/s.log" | tail -3)"
_o=$("$KARICTL" -c "$UW/ctl.conf" replstatus); _x=$?
[ $_x = 1 ] && echo "$_o" | grep -q "^give all no-list .*: the catalog zone 'cat.test.' has not been received yet$" && pass "karictl replstatus says it too, and ends with 1" || fail "replstatus ($_x): $_o"
[ -z "$(www s.test)$(www turn.test)" ] && pass "R has nothing" || fail "s.test $(www s.test), turn.test $(www turn.test)"
m_start || { fail "M does not start: $(tail -5 "$M/m.log")"; exit 1; }
"$KARICTL" -c "$UW/ctl.conf" retransfer cat.test > /dev/null; "$KARICTL" -c "$UW/ctl.conf" retransfer s.test > /dev/null
says m1.test 192.0.2.1 90 && says m2.test 192.0.2.1 20 && says s.test 192.0.2.1 20 && says turn.test 198.51.100.7 20 && pass "R has the secondary zone, the members and the zone of the database" ||
    { fail "m1 $(www m1.test), m2 $(www m2.test), s $(www s.test), turn $(www turn.test); U: $(tail -5 "$UW/s.log")"; exit 1; }

_i=0; while ! _o=$("$KARICTL" -c "$UW/ctl.conf" replstatus all) && [ $_i -lt 50 ]; do sleep 0.2; _i=$((_i + 1)); done
[ "$_o" = "give all ok 5 zones" ] && pass "replstatus: ok" || fail "replstatus: $_o"
echo "= B: versions of the zones and of the catalog zone"
loop_start m1.test m2.test s.test turn.test
m_zone m1.test 2; m_reload; says m1.test 192.0.2.2 30 && pass "a new version of a member" || fail "m1.test: $(www m1.test)"
m_cat 2 'b.zones PTR m2.test.'; m_reload
u_log "catalog.broken" 30 || fail "U does not say that the catalog zone is broken"
m_zone s.test 3; m_reload; says s.test 192.0.2.3 30 && pass "a broken catalog zone: the feed goes on" || fail "s.test: $(www s.test)"
loop_end && pass "and nothing has gone" || fail "without an answer: $(head -3 "$RW/loop.out")"
m_cat 3 "$V2" 'a.zones PTR m1.test.'; m_reload; says m2.test "" 30 && [ "$(www m1.test)" = 192.0.2.2 ] && pass "a member that is no longer listed goes, and only that one" || fail "m1 $(www m1.test), m2 $(www m2.test)"

echo "= C: a zone of the database is a primary one, a secondary one, and a primary one again"
loop_start m1.test s.test turn.test
sql "UPDATE domains SET type = 'SLAVE', master = '127.0.0.1:$MP' WHERE name = 'turn.test';"
says turn.test 192.0.2.1 60 && pass "R has the one that M gives" || fail "turn.test: $(www turn.test), $("$KARICTL" -c "$UW/ctl.conf" zonestatus turn.test | head -4)"
sql "BEGIN; UPDATE records SET content = '198.51.100.9' WHERE name = 'www.turn.test'; UPDATE records SET content = replace(content, ' 7 3600', ' 9 3600') WHERE type = 'SOA'; UPDATE domains SET type = 'NATIVE', master = NULL; COMMIT;"
says turn.test 198.51.100.9 60 && pass "and that of the database again" || fail "turn.test: $(www turn.test), $("$KARICTL" -c "$UW/ctl.conf" zonestatus turn.test | head -4)"
loop_end && pass "and there was always an answer" || fail "without an answer: $(head -3 "$RW/loop.out")"

echo "= D: U starts again, without M"
sleep 3; m_stop; loop_start m1.test s.test turn.test
stop U; start U || fail "U does not start"
u_log "feed 'all' has its first complete set: 4 zones, 0 of them unavailable" 60 && pass "it has its list from its copies" || fail "U says: $(grep feed "$UW/s.log" | tail -3)"
sleep 5; loop_end && pass "R has all of them all the time" || fail "without an answer: $(head -3 "$RW/loop.out")"
[ "$(www m1.test) $(www s.test) $(www turn.test)" = "192.0.2.2 192.0.2.3 198.51.100.9" ] || fail "m1 $(www m1.test), s $(www s.test), turn $(www turn.test)"
grep -E 'ctrl.feed.(wrong|room)|ctrl.link' "$RW/s.log" && fail "R complains" || true
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]

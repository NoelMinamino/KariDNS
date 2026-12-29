#!/bin/sh
# run_replicate_db_test.sh - zones of another server's feed beside those of a database (0.8 B3; docs/karidns.md "Taking zones from other servers"), SQLite3 and two real servers.  The database has its names
# as soon as it can answer, and never a moment before; a feed gets a name back when the database lets it go.  With and without the zone store.
#   A  a zone comes into the database, has a new version, and goes, while it is asked all the time
#   B  a zone that the loader refuses: the one of the feed stays; then it is repaired
#   C  the start: the database has a name that the stored copies have too, and with the upstream and the database away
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
FAILS=0; CHECKS=0; LOOP=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
# the two servers, as in run_replicate_test.sh
ctrl_setup; UW=$W; UP=$P; UCP=$CP; UPID=""
ctrl_setup; RW=$W; RP=$(kari_port 4 16914); RCP=$(kari_port 5 16915); RPID=""
at() { if [ "$1" = U ]; then W=$UW; P=$UP; CP=$UCP; PID=$UPID; else W=$RW; P=$RP; CP=$RCP; PID=$RPID; fi; shift; "$@"; }
start() { at "$1" ctrl_start; _r=$?; [ "$1" = U ] && UPID=$PID || RPID=$PID; return $_r; }
stop() { at "$1" ctrl_stop; [ "$1" = U ] && UPID="" || RPID=""; }
end() {
    [ -n "$LOOP" ] && kill "$LOOP" 2>/dev/null
    at U ctrl_cleanup; at R ctrl_cleanup
}
trap end EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
cp "$LOADER" "$RW/karidns-dbloader"; chown 0:0 "$RW/karidns-dbloader"; chmod 755 "$RW/karidns-dbloader"; mkdir "$RW/db"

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
sql() { sqlite3 -cmd ".timeout 5000" "$RW/db/r.db" "$1" > /dev/null; }
# the zone NAME of the database with SERIAL; www says who answers: 192.0.2.80 the feed, 198.51.100.SERIAL the database
db_zone() {
    _r="INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, "
    sql "BEGIN; INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE'); $_r name, 'SOA', 'ns1.$1 h.$1 $2 3600 600 86400 60', 300 FROM domains WHERE name = '$1'; $_r name, 'NS', 'ns1.$1', 300 FROM domains WHERE name = '$1';
         $_r 'ns1.$1', 'A', '192.0.2.1', 300 FROM domains WHERE name = '$1'; $_r 'www.$1', 'A', '${3:-198.51.100.$2}', 300 FROM domains WHERE name = '$1'; COMMIT;"
}
db_gone() { sql "BEGIN; DELETE FROM records WHERE domain_id IN (SELECT id FROM domains WHERE name = '$1'); DELETE FROM domains WHERE name = '$1'; COMMIT;"; }
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
www() { "$DAG" @127.0.0.1 -p "$RP" "www.$1" A +short +tries=1 +time=2 2>/dev/null; }
# until R answers with this address, at most $3 seconds
says() { _i=0; while [ "$(www "$1")" != "$2" ] && [ $_i -lt $(($3 * 5)) ]; do sleep 0.2; _i=$((_i + 1)); done; [ "$(www "$1")" = "$2" ]; }
loop_start() {
    : > "$RW/loop.out"; rm -f "$RW/loop.stop"
    ( while [ ! -e "$RW/loop.stop" ]; do www "$1" | grep -q '^1' || echo "$(date +%T)" >> "$RW/loop.out"; done ) & LOOP=$!
}
loop_end() { : > "$RW/loop.stop"; wait "$LOOP" 2>/dev/null; LOOP=""; [ ! -s "$RW/loop.out" ]; }

at U true
for z in a b c d; do printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.80\n' > "$W/$z.zone"; done
{ common "zone-store none;"; echo 'publish-feed "all" { peers { "rep"; }; };'; for z in a b c d; do echo "zone \"$z.test\" { type master; file \"$W/$z.zone\"; };"; done; } > "$W/s.conf"
start U && ctrl_ready 'has its first complete set' 40 || { fail "U does not start: $(tail -5 "$UW/s.log")"; exit 1; }

for STORE in "store \"$RW/store\";" "store none;"; do
    echo "== R with $(echo "$STORE" | cut -d' ' -f1,2 | sed 's/ ".*/ a directory/')"
    at R true; rm -f "$W/db/r.db"; sqlite3 "$W/db/r.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/r.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; chown -R nobody "$W/db"
    db_zone other.test 1
    { common "database { driver sqlite3; database-file \"$W/db/r.db\"; loader-user \"nobody\"; loader-path \"$W/karidns-dbloader\"; poll-interval 1; coalesce 100; auto-reload yes; $STORE };"
      echo "replicate \"all\" { upstreams { \"u\" 127.0.0.1 port $UCP; }; };"; } > "$W/s.conf"
    start R || { fail "R does not start: $(tail -5 "$RW/s.log")"; exit 1; }
    if [ ! -e "$W/keygen.out" ]; then
        su -m "$CU" -c "'$W/karidns-ctrl' keygen --state-dir '$W/state' --name rep" > "$W/keygen.out" 2>&1; _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$W/keygen.out")
        at U ctrl_code --name rep --allow read,bulk-get --expect-fingerprint "$_f" || { fail "no code: $(cat "$UW/enroll.out")"; exit 1; }
        echo "$CODE" | su -m "$CU" -c "'$RW/karidns-ctrl' enroll --state-dir '$RW/state' --server 127.0.0.1:$UCP --name u --timeout 20" > "$RW/client.out" 2>&1 || { fail "enroll: $(cat "$RW/client.out")"; exit 1; }
        wait "$EPID"; EPID=""
    fi
    at R true
    says d.test 192.0.2.80 70 && says a.test 192.0.2.80 5 && says other.test 198.51.100.1 20 && pass "zones of the feed and of the database" || { fail "a.test: $(www a.test), other.test: $(www other.test)"; exit 1; }

    echo "= A: a name that both have"
    loop_start a.test
    db_zone a.test 7; says a.test 198.51.100.7 20 && pass "the database has it" || fail "a.test: $(www a.test), $(kc dbstatus a.test | head -3)"
    sql "BEGIN; UPDATE records SET content = '198.51.100.8' WHERE name = 'www.a.test'; UPDATE records SET content = replace(content, ' 7 3600', ' 8 3600') WHERE type = 'SOA' AND name = 'a.test'; COMMIT;"
    says a.test 198.51.100.8 20 && pass "a new version of it" || fail "a.test: $(www a.test)"
    loop_end && pass "and there was always an answer" || fail "without an answer: $(head -3 "$RW/loop.out")"
    kc zonestatus a.test | grep -q 'source=database.*result=applied' || fail "zonestatus: $(kc zonestatus a.test)"
    grep -q "zone a.test. (view '__default__') is served from the DB: the zone of another server's feed is gone" "$RW/s.log" || fail "the log does not say it"
    db_gone a.test; says a.test 192.0.2.80 30 && pass "it goes from the database, and the feed has it again" || fail "a.test: $(www a.test), $(kc zonestatus a.test)"

    echo "= B: a zone that the loader refuses"
    loop_start b.test
    db_zone b.test 9 "not an address"; _i=0; while ! kc dbstatus b.test 2>/dev/null | grep -q rejected && [ $_i -lt 100 ]; do sleep 0.2; _i=$((_i + 1)); done
    sleep 3; [ "$(www b.test)" = 192.0.2.80 ] && pass "the zone of the feed stays" || fail "b.test: $(www b.test), $(kc dbstatus b.test | head -4)"
    kc zonestatus b.test | grep -q '^Database: it has a zone of this name too' && pass "zonestatus says that the database has the name too" || fail "zonestatus: $(kc zonestatus b.test)"
    sql "UPDATE records SET content = '198.51.100.9' WHERE name = 'www.b.test';"
    says b.test 198.51.100.9 20 && loop_end && pass "repaired: the database has it, and there was always an answer" || fail "b.test: $(www b.test) $(head -3 "$RW/loop.out")"

    echo "= C: a start"
    db_zone c.test 5; says c.test 198.51.100.5 20 || fail "c.test: $(www c.test)"
    sleep 2; stop R; start R || fail "R does not start"
    says b.test 198.51.100.9 20 && says c.test 198.51.100.5 5 && says a.test 192.0.2.80 40 && pass "each name has the one that had it" || fail "b $(www b.test), c $(www c.test), a $(www a.test)"
    if [ "$STORE" != "store none;" ]; then
        # a zone of the feed whose copy is in the store, and that the database gets while R is down
        stop R; db_zone d.test 6; start R || fail "R does not start"
        says d.test 198.51.100.6 20 && pass "a zone that the database got meanwhile" || fail "d.test: $(www d.test)"
        db_gone d.test; says d.test 192.0.2.80 30 || fail "d.test: $(www d.test)"
        _i=0; while ! kc zonestatus d.test | grep -q 'Store: copy' && [ $_i -lt 100 ]; do sleep 1; _i=$((_i + 1)); done
        stop R; stop U; mv "$RW/db/r.db" "$RW/db/away"; start R || fail "R does not start"
        [ "$(www d.test) $(www a.test) $(www b.test) $(www c.test)" = "192.0.2.80 192.0.2.80 198.51.100.9 198.51.100.5" ] && pass "without the upstream and the database: every zone answers at once" || fail "d $(www d.test), a $(www a.test), b $(www b.test), c $(www c.test)"
        mv "$RW/db/away" "$RW/db/r.db"; start U || fail "U does not start"
    fi
    stop R
done
grep -E 'ctrl.feed.(wrong|room)|ctrl.link' "$RW/s.log" && fail "R complains" || true
echo "$((CHECKS - FAILS)) of $CHECKS checks passed"; [ $FAILS -eq 0 ]

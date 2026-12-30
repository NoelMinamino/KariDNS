#!/bin/sh
# run_ctrl_one_zone_test.sh - the control commands that name one zone look it up, and do not walk all zones on the control thread (0.8, F3 of the audit of the remote control channel).
#   A  `observatory <zone> [view]` gives the rows that the list of all zones has for it, octet for octet and in its order: zones of files, a secondary, a member of a catalog, one shared by in-view, zones
#      and a SLAVE of the database in 9 views, in memory and not, in views that say `database none;` now, one that has left memory with its queries counted; with the zone store and without
#   B  a server with ZONES zones of the database (default 100000): `observatory <zone>`, `stats <zone>` over the remote channel (it is the same function) and `dbstatus <zone>` cost about as much as
#      `zonestatus <zone>`; a walk over all of them takes many times that.  The times are printed.  Another ZONES measures larger servers
# SKIP (exit 0) without FreeBSD, root, perl, sqlite3 or karidns-dbloader.  About 60 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
ZONES=${ZONES:-100000}; ROUNDS=${ROUNDS:-41}
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root (the loader of the database runs as another user)"; exit 0; }
for b in "$KARIDNS" "$KARICTL" "$DAG" "$LOADER"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
command -v sqlite3 > /dev/null 2>&1 && "$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: needs sqlite3 and karidns-dbloader with its driver"; exit 0; }
PERL=$(command -v perl) && "$PERL" -MDigest::SHA -MMIME::Base64 -MTime::HiRes -e 1 2>/dev/null || { echo "SKIP: perl with Digest::SHA is needed"; exit 0; }
FAILS=0; CHECKS=0; PID=""; PPID2=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
W=$(mktemp -d "${TMPDIR:-/tmp}/karidns-onezone.XXXXXX") || exit 1
chmod 755 "$W"; mkdir "$W/db"
cleanup() { set +e; [ -n "$PID" ] && kari_kill_tree "$PID"; [ -n "$PPID2" ] && kari_kill_tree "$PPID2"; kari_kill_conf "$W/s.conf"; kari_kill_conf "$W/p.conf"; [ "$FAILS" -eq 0 ] || tail -30 "$W/s.log" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
P=$(kari_port 1 16921); PP=$(kari_port 2 16922)
SECRET="b25lLXpvbmUtdGVzdC1zZWNyZXQtMDEyMzQ1Njc4OWFi"
printf 'key "karictl" { algorithm hmac-sha256; secret "%s"; };\nsocket "%s/ctl.sock";\n' "$SECRET" "$W" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
cp "$LOADER" "$W/karidns-dbloader"; chown 0:0 "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"
kc() { "$KARICTL" -c "$W/ctl.conf" "$@" 2>&1; }
sql() { sqlite3 "$W/db/z.db" "$1"; }
newdb() { rm -f "$W/db/"*; sqlite3 "$W/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; }
owned() { chown -R nobody "$W/db"; chmod 600 "$W/db/z.db"*; }
start() { : > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!; kari_wait_log "$W/s.log" "\[DB\] initial load complete" "${1:-60}" || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }; }
stop() { kill -TERM "$PID"; _i=0; while kari_alive "$PID" && [ $_i -lt 600 ]; do sleep 0.1; _i=$((_i + 1)); done; kari_alive "$PID" && { fail "the server does not end"; kari_kill_tree "$PID"; }; wait "$PID" 2>/dev/null; PID=""; }

# ---- A
printf '$TTL 60\n@ IN SOA ns h 7 60 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n' > "$W/z.zone"
printf '$TTL 60\n@ IN SOA ns.example. h.example. 1 60 60 86400 60\n@ IN NS invalid.\nversion IN TXT "2"\nm1.zones IN PTR member.test.\n' > "$W/cat.zone"
{
    echo "options { pid-file \"none\"; user \"nobody\"; port $PP; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; zone-store none; worker-threads 1; allow-transfer { any; }; };"
    echo "zone \"cat.test\" { type master; file \"$W/cat.zone\"; };"
    for z in member sec slave; do echo "zone \"$z.test\" { type master; file \"$W/z.zone\"; };"; done
} > "$W/p.conf"
"$KARIDNS" -f -c "$W/p.conf" > "$W/p.log" 2>&1 & PPID2=$!
kari_wait_answer "$DAG" "$PP" member.test || { fail "the primary does not start"; exit 1; }
newdb
i=1; while [ $i -le 6 ]; do sql "INSERT INTO domains (name, type) VALUES ('d$i.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.example. h.example. $i 3600 600 86400 60', 300 FROM domains WHERE name = 'd$i.test'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.example.', 300 FROM domains WHERE name = 'd$i.test'"; i=$((i + 1)); done
sql "INSERT INTO domains (name, type, master) VALUES ('slave.test', 'SLAVE', '127.0.0.1:$PP')"
owned
VIEWS="v1 v2 v3 v4 v5 v6 v7 v8 v9"
conf() {   # conf STORE [VIEW...]: these views say database none
    _st=$1; shift
    {
        for v in $VIEWS; do echo "key \"$v\" { algorithm hmac-sha256; secret \"$SECRET\"; };"; done
        echo "options { pid-file \"none\"; user \"nobody\"; group \"nobody\"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no;"
        echo "  database { driver sqlite3; database-file \"$W/db/z.db\"; loader-user \"nobody\"; loader-path \"$W/karidns-dbloader\"; store $_st; db-reload-timeout 10; }; };"
        echo "control-channel { socket \"$W/ctl.sock\"; secret \"$SECRET\"; algorithm hmac-sha256; };"
        for v in $VIEWS; do
            _x=""; case " $* " in *" $v "*) _x="database none;" ;; esac
            case $v in
            v1) _x="$_x catalog-zones { zone \"cat.test\" default-primaries { 127.0.0.1 port $PP; }; }; zone \"cat.test\" { type slave; masters { 127.0.0.1 port $PP; }; };" ;;
            v2) _x="$_x zone \"file.test\" { type master; file \"$W/z.zone\"; }; zone \"sec.test\" { type slave; masters { 127.0.0.1 port $PP; }; };" ;;
            v3) _x="$_x zone \"file.test\" { in-view \"v2\"; }; zone \"d6.test\" { type master; file \"$W/z.zone\"; };" ;;
            v4) _x="$_x zone \"file.test\" { type master; file \"$W/z.zone\"; }; zone \"d5.test\" { in-view \"v2\"; }; zone \"member.test\" { in-view \"v1\"; };" ;;
            esac
            echo "view \"$v\" { match-clients { key \"$v\"; }; $_x };"
        done
    } > "$W/s.conf"
}
q() { "$DAG" @127.0.0.1 -p "$P" -y "hmac-sha256:$1:$SECRET" "$2" SOA +short +tries=2 +time=3 2>/dev/null; }
got() { i=0; while kari_poll i 100 20; do [ -n "$(q "$1" "$2")" ] && return 0; sleep 0.2; i=$((i + 1)); done; fail "$2 is not answered in view $1"; }
same() {   # same TEXT ROWS-WANTED...: "zone. rows"
    _t=$1; shift; _o=$("$PERL" "$DIR/lib/ctrl_observe.pl" "$W/ctl.sock" "$SECRET" same 2>&1) && pass "$_t: $(echo "$_o" | head -1)" || { fail "$_t: $_o"; return; }
    for _w in "$@"; do echo "$_o" | grep -qx "${_w%=*} ${_w#*=}" && pass "$_t: ${_w%=*} in ${_w#*=} view(s)" || fail "$_t: ${_w%=*} is not in ${_w#*=} views: $_o"; done
}
for st in "\"$W/store\"" none; do
    n="with the store"; [ "$st" = none ] && n="without a store"
    echo "== A: $n"
    conf "$st"; start
    got v1 member.test; got v2 sec.test; got v7 slave.test
    for v in $VIEWS; do for z in d1 d3; do got $v $z.test; done; done
    got v2 d5.test; got v8 d2.test
    if [ "$st" = none ]; then same "$n" d1.test.=9 d4.test.=9 d5.test.=8 d6.test.=9 file.test.=2 member.test.=1 sec.test.=1 slave.test.=9
    else same "$n" d1.test.=9 d3.test.=9 d2.test.=1 d5.test.=1 file.test.=2 member.test.=1 sec.test.=1 slave.test.=9; fi
    conf "$st" v5 v8; _r=$(kc reconfig); [ "$_r" = OK ] || fail "reconfig: $_r"
    # (with the store the zones of the two views leave memory, and those that had queries are listed with what was counted)
    if [ "$st" = none ]; then same "$n, two views without the database" d1.test.=7 slave.test.=7; else same "$n, two views without the database" slave.test.=7; fi
    stop
done
kari_kill_tree "$PPID2"; PPID2=""

# ---- B
echo "== B: $ZONES zones"
newdb
sqlite3 "$W/db/z.db" "PRAGMA synchronous = OFF; PRAGMA journal_mode = OFF; BEGIN;
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $ZONES) INSERT INTO domains (id, name, type) SELECT i, 'z' || i || '.bulk.test', 'NATIVE' FROM n;
INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.example. h.example. 1 3600 600 86400 60', 300 FROM domains;
INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.example.', 300 FROM domains;
COMMIT;" > /dev/null
owned
VIEWS=v1
{ echo "options { pid-file \"none\"; user \"nobody\"; group \"nobody\"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 1; notify no;"
  echo "  database { driver sqlite3; database-file \"$W/db/z.db\"; loader-user \"nobody\"; loader-path \"$W/karidns-dbloader\"; store none; }; };"
  echo "control-channel { socket \"$W/ctl.sock\"; secret \"$SECRET\"; algorithm hmac-sha256; };"; } > "$W/s.conf"
start $((60 + ZONES / 2000))
kc zonestatus "z$ZONES.bulk.test" | grep -q "^OK serial=1 " || fail "z$ZONES.bulk.test: $(kc zonestatus "z$ZONES.bulk.test")"
ms() { "$PERL" "$DIR/lib/ctrl_observe.pl" "$W/ctl.sock" "$SECRET" ms "$ROUNDS" "$@"; }
_z=$(ms zonestatus "z$ZONES.bulk.test")
for op in observatory dbstatus; do
    _m=$(ms $op "z$ZONES.bulk.test")
    # (one look-up more or less is nothing; a walk over 100,000 zones is several milliseconds)
    "$PERL" -e 'exit($ARGV[0] <= 3 * $ARGV[1] + 1 ? 0 : 1)' "${_m%% *}" "${_z%% *}" && pass "$op of one zone of $ZONES: $_m ms (zonestatus: $_z)" || fail "$op of one zone of $ZONES: $_m ms, zonestatus $_z ms"
done
_m=$(ms observatory nosuch.test); "$PERL" -e 'exit($ARGV[0] <= 3 * $ARGV[1] + 1 ? 0 : 1)' "${_m%% *}" "${_z%% *}" && pass "observatory of a zone that is not there: $_m ms" || fail "observatory of a zone that is not there: $_m ms"
stop
echo "$CHECKS checks, $FAILS failed"
[ "$FAILS" -eq 0 ] && { echo "PASS: run_ctrl_one_zone_test"; exit 0; }
echo "FAIL: run_ctrl_one_zone_test"; exit 1

#!/bin/sh
# run_ctrl_backend_test.sh - the operations of the DNS process over the remote control channel, with real processes and karidns-ctrl call as the client (0.8 B1, docs/karidns-ctrl.md):
#   A  every operation that reads: the values are those that `karictl stats -f json` shows; zones that are not there, in several views, of a secondary that has expired, of a program in a
#      view with a space in its name; pages, a cursor, all pages; more views than an answer holds
#   B  every operation that changes something: a zone file that is right, damaged and gone, if_serial, rollback and what a reload does after it, a configuration with an error,
#      retransfer, NOTIFY; a request that is repeated; a zone called "-force" does not make `reload -force`; what is said in the log
#   C  rights and permissions-ceiling, also one that the reload of the peer itself takes away; a peer that asks 400 times and another one beside it
#   D  a karidns-ctrl that is killed, a server that crashes (restart-on-crash): both work again with the same key; a new kqueue of the control thread; a slow reload while another peer asks
#   E  a database: a zone that the loader is asked for, one that waits longer than db-reload-timeout while others are answered, an unknown zone.
#      SQLite3 (skipped without sqlite3); CTRL_DRIVER=postgresql (run_ctrl_backend_pg_test.sh) runs this part alone, on PostgreSQL
# SKIP (exit 0, with the reason) without FreeBSD, root or an OpenSSL with ML-KEM.  About 60 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
ctrl_need
PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
FAILS=0; CHECKS=0; PPID2=""; PG=""; DRV=${CTRL_DRIVER:-sqlite3}
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
cleanup() { [ -n "$PG" ] && pg_cleanup; [ -n "$PPID2" ] && kari_kill_tree "$PPID2"; kari_kill_conf "$W/p.conf"; ctrl_cleanup; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PP=$(kari_port 3 16913)
if [ "$DRV" = postgresql ]; then
    [ -x "$LOADER" ] && "$LOADER" --drivers | grep -qx postgresql || { echo "SKIP: $LOADER has no PostgreSQL driver"; exit 0; }
    T=$W; . "$DIR/db/pg_lib.sh"; pg_setup ctrlbe || exit 0
    PG=1; [ -n "$PG_AS" ] || { echo "SKIP: no unprivileged PostgreSQL user (the loader cannot run as root); set KARIDNS_TEST_PG_USER"; exit 0; }
fi

zone() {   # zone NAME SERIAL [EXPIRE]
    printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 2 2 %s 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.80\n' "$1" "$2" "${3:-86400}"
}
kc() { "$KARICTL" -c "$W/ctl.conf" "$@"; }
# ask PEER JSON...: one request, or several; the answers are in $W/call.out, the exit status in $RC
ask() { _d=$1; shift; printf '%s\n' "$@" > "$W/ask.in"; ctrl_call "$_d" < "$W/ask.in" > "$W/call.out" 2> "$W/call.err"; RC=$?; }
has() {    # has STATUS-OF-CALL PATTERN TEXT [PATTERN...]
    [ "$RC" = "$1" ] && grep -Eq "$2" "$W/call.out" && { [ -z "${4:-}" ] || grep -Eq "$4" "$W/call.out"; } && pass "$3" || fail "$3: status $RC, $(cut -c1-900 "$W/call.out") $(cat "$W/call.err")"
}
op() { ask all "{\"id\":\"1\",\"op\":\"$1\"${2:+,$2}}"; }
poll() { _t=$1; shift; _i=0; while ! "$@"; do _i=$((_i + 1)); [ $_i -lt $((_t * 5)) ] || return 1; sleep 0.2; done; }
serial_is() { kc zonestatus "$1" | grep -q "^OK serial=$2 "; }

CEIL="read; reload; reload-zone; reconfig; notify; retransfer; rollback;"
conf() {   # the server; $CEIL, $OPTIONS and $TAIL are the test's
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; allow-program-zones yes; program-zone-mode free;
  restart-on-crash yes; notify no; ${OPTIONS:-zone-store none;}
  remote-control {
    listen-on port $CP { 127.0.0.1; };
    permissions-ceiling { $CEIL };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
view "my view" {
  match-clients { 127.0.0.2; };
  zone "both.test" { type master; file "$W/both.zone"; };
  zone "prog.test" { type program; program "$W/prog.pl"; program-user "nobody"; program-timeout 2000; };
};
view "outside" {
  match-clients { any; };
  zone "one.test" { type master; file "$W/one.zone"; };
  zone "both.test" { type master; file "$W/both.zone"; };
  zone "copied.test" { type secondary; masters { 127.0.0.1 port $PP; }; min-refresh-time 1; min-retry-time 1; };
  zone "tell.test" { type master; file "$W/tell.zone"; notify explicit; also-notify { 127.0.0.1 port $PP; }; };
$(cat "$W/many.conf")
};
${TAIL:-}
EOC
}
zone one.test 1 > "$W/one.zone"; zone both.test 1 > "$W/both.zone"; zone tell.test 1 > "$W/tell.zone"; zone copied.test 5 4 > "$W/copied.zone"
printf '#!%s\n$| = 1;\nwhile (<STDIN>) { print "END\\n"; }\n' "$PERL" > "$W/prog.pl"; chmod 755 "$W/prog.pl"
i=0; while [ $i -lt 300 ]; do echo "  zone \"m$i.many.test\" { type master; file \"$W/many.zone\"; };"; i=$((i + 1)); done > "$W/many.conf"
printf '$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n' > "$W/many.zone"
cat > "$W/p.conf" <<EOC
options { pid-file "none"; user "nobody"; port $PP; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; zone-store none; worker-threads 1; };
zone "copied.test" { type master; file "$W/copied.zone"; allow-transfer { any; }; };
zone "tell.test" { type secondary; masters { 127.0.0.1 port $P; }; };
EOC
"$KARIDNS" -f -c "$W/p.conf" > "$W/p.log" 2>&1 & PPID2=$!
conf
ctrl_start || { fail "the server does not start: $(tail -5 "$W/s.log")"; exit 1; }
ctrl_peer all all read,reload,reload-zone,reconfig,notify,retransfer,rollback || { fail "no peer all"; exit 1; }
ctrl_peer ro ro read || { fail "no peer ro"; exit 1; }
[ "$(ctrl_show backend-link)" = 1 ] && pass "the server and karidns-ctrl are connected" || fail "backend-link: $(ctrl_show backend-link)"

if [ -z "$PG" ]; then
echo "== A: operations that read"
poll 20 serial_is copied.test 5 || fail "copied.test does not come: $(tail -3 "$W/s.log")"
"$DAG" @127.0.0.1 -p "$P" www.one.test A +short +tries=1 +time=2 > /dev/null; "$DAG" @127.0.0.1 -p "$P" www.nozone.example A +short +tries=1 +time=2 > /dev/null
# every number and text of `karictl stats -f json` that status or stats gives has to be the same there (names of members inside another are joined by "_"); what changes by itself is left out
cat > "$W/same.pl" <<'EOP'
use strict; use warnings; use JSON::PP;
my ($a, $b) = map { open my $f, '<', $_ or die; local $/; <$f> } @ARGV;
my %l; my $w; $w = sub { my ($p, $v) = @_; if (ref $v eq 'HASH') { $w->($p eq '' ? $_ : "${p}_$_", $v->{$_}) for keys %$v } elsif (ref $v eq 'ARRAY') {} elsif (JSON::PP::is_bool($v)) { $l{lc $p} = $v ? 'true' : 'false' } else { $l{lc $p} = $v } };
$w->('', decode_json($a)->{server});
my ($n, $bad, %seen) = (0, 0);
for my $line (split /\n/, $b) { my $d = decode_json($line); die "not ok: $line\n" if $d->{status} ne 'ok'; for my $k (sort keys %{ $d->{data} }) { $seen{$k} = 1; next unless exists $l{$k};
  next if $k =~ /age_ms|_us$|db_start_ms|snapshots_waiting|versions_waiting|retired|resident|tcp_clients/; my $v = $d->{data}{$k}; $v = $v ? 'true' : 'false' if JSON::PP::is_bool($v); $n++; next if $v eq $l{$k}; print "$k: $v, not $l{$k}\n"; $bad = 1 } }
for (sort keys %l) { next if $seen{$_} || /^ipc_/; print "missing: $_\n"; $bad = 1 }
print "$n values\n"; exit($bad || $n < 50);
EOP
kc stats -f json > "$W/local.json"
ask all '{"id":"1","op":"status"}' '{"id":"2","op":"stats"}'
_o=$("$PERL" "$W/same.pl" "$W/local.json" "$W/call.out" 2>&1) && pass "status and stats are what karictl shows: $_o" || fail "status, stats: $_o"
grep -q '"ctrl_drop_format":' "$W/call.out" && pass "status has the counters of karidns-ctrl" || fail "no counters of karidns-ctrl"
op zonestatus '"zone":"One.Test"'; has 0 '"serial":1,"refresh":2,"retry":2,"expire":86400' "zonestatus" '"text":"serial=1 refresh=2 '
op zonestatus '"zone":"both.test"'; has 1 '"status":"ambiguous-view".*specify view' "a zone in two views"
op zonestatus '"zone":"both.test","view":"my view"'; has 0 '"serial":1,' "... with the view, which has a space in its name"
op zonestatus '"zone":"nosuch.test"'; has 1 '"status":"not-found"' "a zone that is not there"
op zonestatus '"zone":"prog.test","view":"my view"'; has 0 'plugin: zone=prog.test. view=my view mode=free state=up' "a program zone, with its plugin"
op zonestatus '"zone":"copied.test"'; has 0 '"expired":false' "a secondary, with its refresh times" 'Last-refresh: 20'
op observatory '"zone":"both.test"'; has 0 '"view":"my view".*"view":"outside"' "observatory: a zone in two views"
op observatory '"zone":"nosuch.test"'; has 1 '"status":"not-found"' "observatory: a zone that is not there"
op stats '"zone":"one.test","view":"outside"'; has 0 '"zone":"one.test.","view":"outside","role":"primary","serial":1,.*"queries_udp":1,' "stats of one zone"
op plugins; has 0 '"zone":"prog.test.","view":"my view","mode":"free","state":"up"' "plugins: a view with a space in its name"
op plugins '"zone":"prog.test","view":"outside"'; has 1 '"status":"not-found"' "plugins of a zone and a view"
op dbstatus; has 0 '"state":"none"' "dbstatus without a database"
op store; has 0 '"store_state":"none"' "store without a store"
op ipcstats; has 0 '"ipc_router_worker_spilled":0' "ipcstats"
op obspage '"limit":2,"pattern":"*.many.test"'; has 0 '"next_cursor":"' "obspage: a page"
_c=$(sed -n 's/.*"next_cursor":"\([^"]*\)".*/\1/p' "$W/call.out"); _first=$(grep -o '"zone":"[^"]*"' "$W/call.out" | head -1)
op obspage "\"limit\":2,\"pattern\":\"*.many.test\",\"cursor\":\"$_c\""; [ "$(grep -o '"zone":' "$W/call.out" | wc -l | tr -d ' ')" = 2 ] && ! grep -qF "$_first" "$W/call.out" && pass "... and the next one" || fail "the second page: $(cut -c1-300 "$W/call.out")"
op obspage; [ "$(grep -o '"zone":"' "$W/call.out" | wc -l | tr -d ' ')" = 128 ] && pass "a page has 128 zones at most" || fail "obspage: $(grep -o '"zone":"' "$W/call.out" | wc -l) zones"
op obspage '"all":true'; [ "$(grep -o '"zone":"[^"]*","view":"[^"]*"' "$W/call.out" | sort -u | wc -l | tr -d ' ')" = 306 ] && pass "all pages: 306 zones, each once" || fail "all: $(grep -o '"zone":"[^"]*","view":"[^"]*"' "$W/call.out" | sort -u | wc -l)"
kari_kill_tree "$PPID2"; PPID2=""
expired() { op zonestatus '"zone":"copied.test"'; grep -q '"expired":true' "$W/call.out" && grep -q 'Expired: since ' "$W/call.out"; }
poll 20 expired && pass "a secondary that has expired says so: $(grep -o 'Expired: [^\\"]*' "$W/call.out")" || fail "expired: $(cat "$W/call.out")"

echo "== B: operations that change something"
MARK=$(wc -l < "$W/s.log"); since() { tail -n +$((MARK + 1)) "$W/s.log"; }
zone one.test 2 > "$W/one.zone"
op reload-zone '"zone":"one.test","if_serial":7'; has 1 '"status":"precondition".*serial 1, not 7' "reload-zone with if_serial: another serial"
serial_is one.test 1 && pass "... and nothing was done" || fail "it was reloaded"
op reload-zone '"zone":"one.test","if_serial":1'; has 0 '"text":"reloaded"' "reload-zone"
serial_is one.test 2 || fail "one.test is not reloaded"
echo 'www A not-an-address' >> "$W/one.zone"; op reload-zone '"zone":"one.test"'; has 1 '"status":"failed".*parse error' "a damaged zone file"
rm "$W/one.zone"; op reload-zone '"zone":"one.test"'; has 1 '"status":"failed".*file read error' "a zone file that is gone"
op reload-zone '"zone":"both.test"'; has 1 '"status":"ambiguous-view"' "reload-zone: which view"
zone one.test 3 > "$W/one.zone"; op reload-zone '"zone":"one.test"'
op rollback '"zone":"one.test","local":true'; has 0 'rolled back \(local\): serial 2 \(was 3\)' "rollback, only here"
op zonestatus '"zone":"one.test"'; has 0 '"serial":2,' "zonestatus says that it is rolled back" 'rolled back'
op reload-zone '"zone":"one.test"'; has 0 'kept the rolled-back version' "a reload keeps it"
op reload-zone '"zone":"one.test","force":true'; has 0 '"text":"reloaded"' "... unless it is forced"
op rollback '"zone":"copied.test"'; has 1 '"status":"failed"' "rollback of a secondary"
op notify '"zone":"tell.test"'; has 0 '"status":"ok"' "notify"
op retransfer '"zone":"one.test"'; has 1 '"status":"failed".*not a secondary' "retransfer of a primary"
op retransfer '"zone":"copied.test"'; has 0 '"status":"ok"' "retransfer"
op reconfig; has 0 '"status":"ok"' "reconfig"
op reload; has 0 '"text":"reloaded"' "reload"
cp "$W/s.conf" "$W/good.conf"; echo 'options { nonsense' >> "$W/s.conf"
op reload; has 1 '"status":"failed"' "a configuration with an error: the code of the error" '"conf.reload.failed"'
cp "$W/good.conf" "$W/s.conf"; rm "$W/one.zone"
op reload; has 1 '"zone.load.failed"' "a zone that cannot be loaded: the code of the error"
zone one.test 4 > "$W/one.zone"; op reload; has 0 '"status":"ok"' "... and right again"
op reload-zone '"zone":"-force"'; has 1 '"status":"not-found"' "a zone called -force is a name"
since | grep -q 'mass-delete guard' && fail "a peer has made a reload -force" || pass "... and no peer makes a reload -force"
ask all '{"id":"1","op":"reload","force":true}'; [ "$RC" = 2 ] && pass "karidns-ctrl call does not send one" || fail "force: $RC $(cat "$W/call.out")"
# a request that is repeated with its number runs once, and gets the same answer (spec 12.5)
_was=$(since | grep -c "(remote): notify tell.test: ok")
op notify '"zone":"tell.test"'; _id=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$W/call.out"); _in=$(sed -n 's/.*"instance":"\([0-9a-f]*\)".*/\1/p' "$W/call.out")
op notify "\"zone\":\"tell.test\",\"request_id\":\"$_id\",\"if_instance\":\"$_in\""; [ "$RC" = 0 ] && [ "$(since | grep -c "(remote): notify tell.test: ok")" = $((_was + 1)) ] && pass "a request that is sent twice with the same number runs once" || fail "repeated: $RC, $(cat "$W/call.out")"
since | grep -q "\[Control\] peer 'all' (remote): reload-zone one.test: ok" && since | grep -q "\[Control\] peer 'all' (remote): reload: failed" && pass "the log says who, what and how it went" || fail "log: $(since | grep remote | head -5)"

echo "== C: rights"
ask ro '{"id":"1","op":"zonestatus","zone":"one.test"}' '{"id":"2","op":"reload-zone","zone":"one.test"}' '{"id":"3","op":"rollback","zone":"one.test"}' '{"id":"4","op":"reload"}'
[ "$(grep -c '"status":"denied"' "$W/call.out")" = 3 ] && grep -q '"id":"1".*"status":"ok"' "$W/call.out" && pass "a peer that may only read" || fail "ro: $(cat "$W/call.out")"
CEIL="read; reload;"; conf
# (a session of a peer that has lost a right ends, spec 14.9: when karidns-ctrl hears of it before the reload is over the answer is lost, and `result` has it)
op reload; has "$RC" '"status":"(ok|lost)"' "a peer reloads a configuration that takes rights away from it"
_id=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$W/call.out"); op result "\"query_request_id\":\"$_id\""; has 0 'reloaded' "... and result says how it went"
op notify '"zone":"tell.test"'; has 1 '"status":"denied"' "... which holds for its next request"
op status; has 0 '"status":"ok"' "... and it may still read"
CEIL="read; reload; reload-zone; reconfig; notify; retransfer; rollback;"; conf
op reload; has 0 '"status":"ok"' "the rights are given back"
op notify '"zone":"tell.test"'; has 0 '"status":"ok"' "... and hold"
# requests that come together: one runs in a turn of the control thread, and the next turn comes at once, not with the timer of 1 s
set --; for i in 1 2 3 4 5 6 7 8; do set -- "$@" "{\"id\":\"$i\",\"op\":\"stats\"}"; done
_t=$(date +%s); for i in 1 2 3; do ask all "$@"; done; _t=$(($(date +%s) - _t))
[ "$RC" = 0 ] && [ "$(grep -c '"status":"ok"' "$W/call.out")" = 8 ] && [ $_t -le 8 ] && pass "three times 8 requests together: $_t s" || fail "8 requests together: $RC, $_t s for three times"
# one peer that asks as fast as it can, and another one beside it
i=0; while [ $i -lt 400 ]; do echo "{\"id\":\"$i\",\"op\":\"status\"}"; i=$((i + 1)); done > "$W/many.in"
(ctrl_call ro --timeout 60 < "$W/many.in" > "$W/many.out" 2>&1; echo "status $?" >> "$W/many.out") & _x=$!
sleep 1; _ok=0; for i in 1 2 3; do op zonestatus '"zone":"one.test"'; [ "$RC" = 0 ] && _ok=$((_ok + 1)); done
_n=$(grep -c '"id"' "$W/many.out"); wait $_x
[ $_ok = 3 ] && [ "$_n" -lt 400 ] && [ "$(grep -c '"status":"ok"' "$W/many.out")" = 400 ] && [ "$(tail -1 "$W/many.out")" = "status 0" ] && pass "400 requests of one peer (after $_n of them another one had 3 answers): all are answered" || fail "a busy peer: $_ok of 3 beside it; $_n, then $(grep -c '"status":"ok"' "$W/many.out") of 400, $(tail -1 "$W/many.out")"

echo "== D: processes that end"
_old=$(ctrl_pid karidns-ctrl); kill -9 "$_old"
ready() { [ -n "$(ctrl_pid karidns-ctrl)" ] && [ "$(ctrl_pid karidns-ctrl)" != "$1" ] && [ "$(ctrl_show backend-link 2>/dev/null)" = 1 ]; }
poll 40 ready "$_old" && op status && [ "$RC" = 0 ] && pass "karidns-ctrl killed: the next one is connected to the same server" || fail "after kill -9 of karidns-ctrl: $(tail -5 "$W/s.log")"
kill -STOP "$(ctrl_pid karidns-ctrl)"; "$DAG" @127.0.0.1 -p "$P" www.one.test A +short +tries=1 +time=2 | grep -q 192.0.2.80 && kc status > /dev/null && pass "karidns-ctrl stands still: DNS and karictl answer" || fail "a karidns-ctrl that stands still holds the server up"
kill -CONT "$(ctrl_pid karidns-ctrl)"; op status; has 0 '"status":"ok"' "... and goes on"
backend() { for _m in "$PID" $(pgrep -P "$PID"); do for _c in $(pgrep -P "$_m"); do procstat -t "$_c" 2>/dev/null | grep -q kd-control && echo "$_c"; done; done | head -1; }
_old=$(ctrl_pid karidns-ctrl); _b=$(backend); [ -n "$_b" ] && kill -SEGV "$_b"
poll 60 ready "$_old" && op status && [ "$RC" = 0 ] && [ "$(backend)" != "$_b" ] && pass "the server crashed and started again: the peer goes on with its key" || fail "after the crash of the server: $(tail -8 "$W/s.log")"

# the wait of the control thread fails once (the test build only): both the connection and the socket on which the next one comes are in the new kqueue
# (the server of `make coverage` has the failure in it, as karidns-evict)
_e=""; for _b in "$KARIDNS" "$ROOT/karidns-evict"; do [ -z "$_e" ] && [ -x "$_b" ] && grep -q KARIDNS_TEST_CTRL_KEVENT_FAIL "$_b" && _e=$_b; done
if [ -n "$_e" ]; then
    ctrl_stop; _k=$KARIDNS; KARIDNS=$_e; export KARIDNS_TEST_CTRL_KEVENT_FAIL=once:6000
    ctrl_start || fail "the test build does not start: $(tail -4 "$W/s.log")"
    ctrl_ready 'watching the control socket on a new kqueue' 60 && op status && [ "$RC" = 0 ] && pass "a new kqueue of the control thread has the connection" || fail "after a new kqueue: $RC, $(cat "$W/call.out") $(tail -4 "$W/s.log")"
    _old=$(ctrl_pid karidns-ctrl); kill -9 "$_old"
    poll 40 ready "$_old" && op status && [ "$RC" = 0 ] && pass "... and the next one comes to it" || fail "karidns-ctrl killed after a new kqueue: $(tail -5 "$W/s.log")"
    ctrl_stop; KARIDNS=$_k; unset KARIDNS_TEST_CTRL_KEVENT_FAIL; ctrl_start || fail "the server does not start again"
else
    echo "(SKIP: a new kqueue of the control thread needs karidns-evict)"
fi
fi

echo "== E: a database ($DRV)"
if [ -z "$PG" ] && { ! command -v sqlite3 > /dev/null 2>&1 || ! [ -x "$LOADER" ] || ! "$LOADER" --drivers | grep -qx sqlite3; }; then
    echo "(SKIP: E needs sqlite3 and karidns-dbloader with its driver)"
else
    ctrl_stop
    if [ -n "$PG" ]; then
        sql() { pq "$1"; }
        pf "$ROOT/tests/db/pdns_schema.pgsql.sql" > /dev/null 2>&1; pf "$ROOT/db/karidns_ext.pgsql.sql" > /dev/null 2>&1; pg_conninfo_file "$W/ci"
        SRC="conninfo-file \"$W/ci\";"; LU=$PG_AS
    else
        sql() { sqlite3 "$W/db/z.db" "$1"; }
        mkdir "$W/db"; sqlite3 "$W/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"
        SRC="database-file \"$W/db/z.db\";"; LU=nobody
    fi
    for z in db1 db2; do sql "INSERT INTO domains (name, type) VALUES ('$z.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.$z.test h.$z.test 10 3600 600 86400 60', 300 FROM domains WHERE name = '$z.test'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.$z.test', 300 FROM domains WHERE name = '$z.test'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'ns1.' || name, 'A', '192.0.2.1', 300 FROM domains WHERE name = '$z.test';"; done
    [ -n "$PG" ] || { chown -R nobody "$W/db"; chmod 600 "$W/db/z.db"*; }
    cp "$LOADER" "$W/karidns-dbloader"; chown 0:0 "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"
    OPTIONS="database { driver $DRV; $SRC loader-user \"$LU\"; loader-path \"$W/karidns-dbloader\"; store \"$W/store\"; db-reload-timeout 4; };"
    conf; sed -i '' -e 's/^view "my view" {/&\n  database none;/' "$W/s.conf"
    ctrl_start && kari_wait_log "$W/s.log" "\[DB\] initial load complete" 30 || fail "the server with a database does not start: $(tail -5 "$W/s.log")"
    op dbstatus; has 0 '"state":"ready"' "dbstatus" '"text":"'
    op zonestatus '"zone":"db1.test"'; has 0 '"serial":10,.*"source":"database","view":"outside".*"result":"applied"' "zonestatus of a zone of the database" 'in the zone store, not in memory'
    op store; has 0 '"store_state":"ok"' "store"
    sql "UPDATE records SET content = replace(content, ' 10 3600', ' 11 3600') WHERE type = 'SOA' AND name = 'db1.test'"
    op reload-zone '"zone":"db1.test","if_serial":9'; has 1 '"status":"precondition"' "reload-zone of the database with another serial"
    op reload-zone '"zone":"db1.test"'; has 0 'applied, serial 11' "reload-zone: the loader has read it"
    op reload-zone '"zone":"nosuch.test"'; has 1 '"status":"not-found"' "a zone that the database does not have"
    [ -z "$PG" ] || zone one.test 4 > "$W/one.zone"
    _p() { kc store -k | sed -n 's/^store\.recon\.passes=//p'; }
    _n=$(_p); op reload-zone '"zone":"-force"'; op reload; sleep 2; [ "$(_p)" = "$_n" ] && pass "no reload of a peer lists the database again ($_n)" || fail "passes: $_n, then $(_p)"
    LP=$(for _m in "$PID" $(pgrep -P "$PID"); do pgrep -P "$_m" -f karidns-dbloader; done | head -1); kill -STOP "$LP"
    (printf '{"id":"slow","op":"reload-zone","zone":"db2.test"}\n' | ctrl_call all > "$W/slow.out" 2>&1; echo $? >> "$W/slow.out") & _x=$!
    sleep 1; ask ro '{"id":"1","op":"zonestatus","zone":"one.test"}'; has 0 '"serial":4' "while one peer waits for the loader another is answered"
    [ -s "$W/slow.out" ] && fail "the one that waits has an answer: $(cat "$W/slow.out")"
    wait $_x; kill -CONT "$LP"; grep -q '"status":"timeout".*db-reload-timeout' "$W/slow.out" && [ "$(tail -1 "$W/slow.out")" = 1 ] && pass "it gets \"timeout\" when db-reload-timeout is over" || fail "slow: $(cat "$W/slow.out")"
    op reload-zone '"zone":"db2.test"'; has 0 '"status":"ok"' "the loader goes on, and so does the zone"
fi
grep -q 'ctrl.link.broken' "$W/s.log" && fail "a connection was broken: $(grep ctrl.link "$W/s.log")"
ctrl_stop && pass "the server ends" || fail "the server does not end"
echo "$CHECKS checks, $FAILS failed"
[ "$FAILS" -eq 0 ] && { echo "PASS: run_ctrl_backend_test"; exit 0; }
echo "FAIL: run_ctrl_backend_test"; exit 1

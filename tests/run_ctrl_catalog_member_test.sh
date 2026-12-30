#!/bin/sh
# run_ctrl_catalog_member_test.sh - karictl and the remote control channel name the members of a catalog zone (RFC 9432) like any other secondary, as BIND's rndc does.  A member has no zone { }.
#   A  zonestatus, retransfer, reload, notify and rollback of a member get the answer that a secondary zone { } gets, transferred or not (a primary that refuses it); a new transfer really comes
#   B  views: a member of two views is ambiguous without the view, so is one that is a zone { } of another view; a member that another view shares (in-view) is one zone; no such name, no such view
#   C  the same over the remote control channel, with if_serial (SKIP without an OpenSSL that has ML-KEM)
#   D  with a database: a member is asked for there too when it is reloaded, its own answer stays; a zone of the database in another view makes the name ambiguous; one that comes with the
#      name of a member is found by `reload`; a condition on the serial needs the view then (SKIP without sqlite3 and karidns-dbloader)
#   E  views that had zones of the database and say `database none;` now, with a zone store that still has their records: the member counts, after a reload and after a restart; the zone of
#      the database in the last view is seen behind a hidden record in the first one.  A name that only the database has is that of the one view that serves it, also for a zone that comes
#      later; it is hidden when no view takes zones from the database any more
#   F  `dbstatus <zone>` of a zone that 12 views have, with a zone store: every view once, one that has it in memory too; "shadowed" with the reason for the views that hide it.
#      30 views with long names, with a store and without: what does not fit is counted in the last line
# SKIP (exit 0) without FreeBSD or root.  About 80 s.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
NOPQ=""
ctrl_need NOPQ
FAILS=0; CHECKS=0; PPID2=""
pass() { CHECKS=$((CHECKS + 1)); echo "PASS: $*"; }
fail() { CHECKS=$((CHECKS + 1)); echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ctrl_setup
cleanup() { [ -n "$PPID2" ] && kari_kill_tree "$PPID2"; kari_kill_conf "$W/p.conf"; ctrl_cleanup; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
PP=$(kari_port 3 16913)

# ---- the primary: two catalogs, and the members; it refuses dead.test and deadplain.test
catalog() { _n=0; printf '$TTL 60\n@ IN SOA ns.example. h.example. 1 60 60 86400 60\n@ IN NS invalid.\nversion IN TXT "2"\n'; for _m in "$@"; do _n=$((_n + 1)); printf 'm%s.zones IN PTR %s.\n' $_n "$_m"; done; }
catalog m1.test two.test mixed.test dead.test indb.test late.test hid.test > "$W/cat.zone"; catalog two.test > "$W/cat2.zone"
printf '$TTL 60\n@ IN SOA ns h 7 60 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n' > "$W/z.zone"
{
    echo "options { pid-file \"none\"; user \"nobody\"; port $PP; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; notify no; zone-store none; worker-threads 1; allow-transfer { any; }; };"
    echo "zone \"cat.test\" { type master; file \"$W/cat.zone\"; }; zone \"cat2.test\" { type master; file \"$W/cat2.zone\"; };"
    for z in m1 plain two mixed indb late hid; do echo "zone \"$z.test\" { type master; file \"$W/z.zone\"; };"; done
    for z in dead deadplain; do echo "zone \"$z.test\" { type master; file \"$W/z.zone\"; allow-transfer { none; }; };"; done
} > "$W/p.conf"
"$KARIDNS" -f -c "$W/p.conf" > "$W/p.log" 2>&1 & PPID2=$!
kari_wait_answer "$DAG" "$PP" m1.test || { fail "the primary does not start: $(tail -5 "$W/p.log")"; exit 1; }

RC_BLOCK=""
[ -n "$NOPQ" ] || RC_BLOCK="remote-control { listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; reload; reload-zone; notify; retransfer; rollback; }; user \"$CU\"; tx-user \"$TU\";
    state-dir \"$W/state\"; admin-socket \"$W/run/adm.sock\"; ctrl-path \"$W/karidns-ctrl\"; tx-path \"$W/karidns-ctrl-tx\"; };"
SLAVE="type slave; masters { 127.0.0.1 port $PP; };"
CATP="default-primaries { 127.0.0.1 port $PP; }"
conf() {   # conf [OPTIONS] [IN-THE-INNER-VIEW]
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; notify no; ${1:-zone-store none;} $RC_BLOCK };
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
view "inner" { match-clients { 127.0.0.2; }; ${2:-}
  catalog-zones { zone "cat2.test" $CATP; };
  zone "cat2.test" { $SLAVE };
  zone "mixed.test" { type master; file "$W/z.zone"; };
};
view "outer" { match-clients { !127.0.0.3; any; };
  catalog-zones { zone "cat.test" $CATP; };
  zone "cat.test" { $SLAVE };
  zone "plain.test" { $SLAVE };
  zone "deadplain.test" { $SLAVE };
};
view "sharing" { match-clients { any; };
  zone "m1.test" { in-view "outer"; };
};
EOC
}
start() {  # start [stored]: stored: the secondary zones have copies in the zone store, so no transfer is waited for
    : > "$W/s.log"
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 &
    PID=$!
    [ -n "$NOPQ" ] || ctrl_ready 'ready: remote control on' 30 || return 1
    [ -z "${1:-}" ] || { kari_wait_answer "$DAG" "$P" m1.test; return; }
    for _z in plain m1 mixed two; do kari_wait_log "$W/s.log" "Successfully transferred zone $_z.test" 30 || return 1; done
    kari_wait_log "$W/s.log" "Successfully transferred zone two.test" 30 2
}
kc() { "$KARICTL" -c "$W/ctl.conf" "$@" 2>&1; }
is() {     # is TEXT WANT ARGS...: the first line of karictl's answer
    _t=$1; _w=$2; shift 2; _o=$(kc "$@"); _r=$?; _g=$(echo "$_o" | head -1); _x=3; case $_w in OK*) _x=0 ;; esac
    case $_g in "$_w"*) [ $_r = $_x ] && { pass "$_t: $_g"; return; } ;; esac
    fail "$_t: karictl $*: '$_g', exit status $_r; not: '$_w'"
}
came() { grep -c "Successfully transferred zone $1" "$W/s.log"; }
again() {  # again TEXT ZONE WAS: one more transfer of the zone than WAS
    kari_wait_log "$W/s.log" "Successfully transferred zone $2" 20 $(($3 + 1)) && pass "$1: a new transfer" || fail "$1: no new transfer of $2"
}

conf
"$KARICHECK" conf "$W/s.conf" > "$W/check.out" 2>&1 || { fail "karicheck: $(cat "$W/check.out")"; exit 1; }
start || { fail "the server does not start, or the zones do not come: $(tail -20 "$W/s.log")"; exit 1; }

echo "== A: a member gets the answers of a secondary zone"
shape() { sed -E 's/[0-9]+/N/g; s/(dead)?plain\.test/Z/g; s/(m1|dead)\.test/Z/g'; }        # (times and counters)
for pair in "m1.test plain.test" "dead.test deadplain.test"; do
    set -- $pair
    for op in "zonestatus" "notify" "retransfer" "reload" "rollback" "rollback local"; do
        set -- "$1" "$2" $op
        for v in "" outer; do
            _a=$(kc $3 "$1" $v ${4:-}); _ra=$?; _b=$(kc $3 "$2" $v ${4:-}); _rb=$?
            [ "$3" = zonestatus ] && { _a=$(echo "$_a" | head -1); _b=$(echo "$_b" | head -1); }
            [ $_ra = $_rb ] && [ "$(echo "$_a" | shape)" = "$(echo "$_b" | shape)" ] && case $_a in *"zone not found"*) false ;; esac && pass "$op $1 $v: $_a" || fail "$op $1 $v: '$_a' ($_ra); of $2: '$_b' ($_rb)"
        done
    done
done
is "the serial of a member" "OK serial=7 refresh=" zonestatus M1.Test
is "a member that has never been transferred" "OK serial=0 " zonestatus dead.test
is "reload of a member" "OK reloaded (slave)" reload m1.test
is "rollback of a member" "ERROR rollback is for primary zones" rollback m1.test
# the transfers asked for above have ended before the next ones are counted
sleep 3
for op in retransfer reload; do _w=$(came m1.test); kc $op m1.test > /dev/null; again "$op m1.test" m1.test "$_w"; sleep 2; done

echo "== B: views"
MV="ERROR zone exists in multiple views; specify view"
for op in zonestatus notify retransfer reload rollback; do
    is "a member of two views" "$MV" $op two.test
    is "a member here, a zone { } there" "$MV" $op mixed.test
    is "no such zone" "ERROR zone not found" $op nosuch.test
    is "not in this view" "ERROR zone not found" $op m1.test "inner"
    is "no such view" "ERROR zone not found" $op m1.test nosuch
done
is "one of the two" "OK serial=7 " zonestatus two.test "inner"
is "the other" "OK serial=7 " zonestatus two.test outer
is "through the view that shares it" "OK serial=7 " zonestatus m1.test sharing
is "... retransfer" "OK" retransfer m1.test sharing
is "the zone { } in its view" "OK reloaded" reload mixed.test "inner"
is "... which can say that it has no older version" "ERROR no previous version" rollback mixed.test "inner"
is "the member in its view" "OK reloaded (slave)" reload mixed.test outer

if [ -n "$NOPQ" ]; then echo "SKIP: C: this OpenSSL has no ML-KEM-1024 and ML-DSA-87"; else
echo "== C: over the remote control channel"
ctrl_peer all all read,reload,reload-zone,notify,retransfer,rollback || { fail "no peer"; exit 1; }
op() {     # op STATUS PATTERN TEXT OP MEMBERS
    printf '{"id":"1","op":"%s",%s}\n' "$4" "$5" > "$W/ask.in"; ctrl_call all < "$W/ask.in" > "$W/call.out" 2> "$W/call.err"; _r=$?
    [ $_r = "$1" ] && grep -Eq "$2" "$W/call.out" && pass "$3" || fail "$3: status $_r, $(cut -c1-600 "$W/call.out") $(cat "$W/call.err")"
}
op 0 '"serial":7,"refresh":300,.*"expired":false' "zonestatus" zonestatus '"zone":"m1.test"'
op 0 '"serial":0,' "zonestatus of a member that has never been transferred, with its view" zonestatus '"zone":"dead.test","view":"outer"'
op 1 '"status":"precondition".*serial 7, not 6' "retransfer with another serial" retransfer '"zone":"m1.test","if_serial":6'
sleep 2; _w=$(came m1.test); op 0 '"status":"ok"' "retransfer with its serial" retransfer '"zone":"m1.test","if_serial":7'; again "... and" m1.test "$_w"
op 0 '"text":"reloaded \(slave\)"' "reload-zone" reload-zone '"zone":"m1.test"'
op 0 '"status":"ok"' "notify" notify '"zone":"m1.test"'
op 1 '"status":"failed".*rollback is for primary zones' "rollback" rollback '"zone":"m1.test"'
op 1 '"status":"ambiguous-view"' "a member of two views" retransfer '"zone":"two.test"'
op 0 '"status":"ok"' "... with the view" retransfer '"zone":"two.test","view":"inner"'
op 1 '"status":"not-found"' "no such zone" retransfer '"zone":"nosuch.test"'
fi

echo "== D: with a database"
if ! command -v sqlite3 > /dev/null 2>&1 || ! [ -x "$LOADER" ] || ! "$LOADER" --drivers | grep -qx sqlite3; then echo "SKIP: D needs sqlite3 and karidns-dbloader with its driver"; else
    ctrl_stop || fail "the server does not end"
    sql() { sqlite3 "$W/db/z.db" "$1"; }
    addzone() { sql "INSERT INTO domains (name, type) VALUES ('$1', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.$1 h.$1 $2 3600 600 86400 60', 300 FROM domains WHERE name = '$1'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.example.', 300 FROM domains WHERE name = '$1';"; }
    mkdir "$W/db"; sqlite3 "$W/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$W/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"
    addzone db1.test 10; addzone indb.test 20
    chown -R nobody "$W/db"; chmod 600 "$W/db/z.db"*
    cp "$LOADER" "$W/karidns-dbloader"; chown 0:0 "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"
    DBO="database { driver sqlite3; database-file \"$W/db/z.db\"; loader-user \"nobody\"; loader-path \"$W/karidns-dbloader\"; store none; db-reload-timeout 10; };"
    # the zones of the database are in the inner view only: indb.test is a zone of it, and a member in the outer one
    conf "$DBO"; sed -i '' -e 's/^view "outer" {/& database none;/' -e 's/^view "sharing" {/& database none;/' "$W/s.conf"
    if ! grep -q 'view "outer" { database none;' "$W/s.conf"; then fail "s.conf has no database none"; fi
    start && kari_wait_log "$W/s.log" "\[DB\] initial load complete" 30 && kari_wait_log "$W/s.log" "Successfully transferred zone indb.test" 20 || fail "the server with a database does not start: $(tail -8 "$W/s.log")"
    for op in zonestatus notify retransfer rollback; do is "a member here, a zone of the database there" "$MV" $op indb.test; done
    is "the member in its view" "OK serial=7 " zonestatus indb.test outer
    is "the zone of the database in its view" "OK serial=20 refresh=3600 source=database " zonestatus indb.test "inner"
    is "without a view reload asks the database" "OK zone indb.test. (view inner): unchanged, serial 20" reload indb.test
    is "in a view without a database the member alone" "OK reloaded (slave)" reload indb.test outer
    is "a zone of the database, as before" "OK serial=10 refresh=3600 source=database " zonestatus db1.test
    is "no such zone, as before" "ERROR zone not found (it is not in the database of view inner)" reload nosuch.test
    if [ -z "$NOPQ" ]; then
        _was=$(grep -c "reload of zone 'indb.test.'" "$W/s.log")
        for s in 7 20 6; do op 1 '"status":"precondition".*name the view for a condition' "if_serial $s without a view" reload-zone "\"zone\":\"indb.test\",\"if_serial\":$s"; done
        [ "$(grep -c "reload of zone 'indb.test.'" "$W/s.log")" = "$_was" ] && pass "... and the loader was not asked" || fail "the loader was asked for indb.test"
        op 0 '"text":"reloaded \(slave\)"' "... with the view of the member" reload-zone '"zone":"indb.test","view":"outer","if_serial":7'
        op 0 'unchanged, serial 20' "... with the view of the database zone" reload-zone '"zone":"indb.test","view":"inner","if_serial":20'
        # one that the server does not know yet has no serial that could be compared: it is not looked for
        addzone m1.test 40; op 0 '"text":"reloaded \(slave\)"' "if_serial of a member, with a new zone of the database for another view" reload-zone '"zone":"m1.test","if_serial":7'
        is "... which was not read" "ERROR zone not found" zonestatus m1.test inner
        sql "DELETE FROM records WHERE name = 'm1.test'; DELETE FROM domains WHERE name = 'm1.test'"
    fi
    ctrl_stop || fail "the server does not end"
    # the database in the view of the members: one that the database gets too is found by reload (it wins there)
    conf "$DBO" "database none;"; sed -i '' -e 's/^view "sharing" {/& database none;/' "$W/s.conf"
    start && kari_wait_log "$W/s.log" "\[DB\] initial load complete" 30 && kari_wait_log "$W/s.log" "Successfully transferred zone late.test" 20 || fail "the server with a database does not start again: $(tail -8 "$W/s.log")"
    sleep 2; _was=$(came m1.test); is "reload of a member that the database does not have" "OK reloaded (slave)" reload m1.test; again "... and" m1.test "$_was"
    is "... with its view" "OK reloaded (slave)" reload late.test outer
    [ -n "$NOPQ" ] || op 0 '"text":"reloaded \(slave\)"' "... over the remote control channel" reload-zone '"zone":"m1.test"'
    is "... a member of two views" "$MV" reload two.test
    if [ -z "$NOPQ" ]; then op 1 '"status":"ambiguous-view"' "... over the remote control channel" reload-zone '"zone":"two.test"'; fi
    addzone two.test 31; is "a zone of the database that comes with the name of a member of two views" "OK zone two.test. (view outer): applied, serial 31" reload two.test
    is "... the member of the other view stays" "OK serial=7 " zonestatus two.test inner
    sql "DELETE FROM records WHERE name = 'two.test'; DELETE FROM domains WHERE name = 'two.test'"; is "... it leaves again" "OK zone two.test. (view outer): deleted" reload two.test outer
    addzone late.test 30
    is "a zone of the database that comes with the name of a member" "OK zone late.test. (view outer): applied, serial 30" reload late.test
    i=0; while kari_poll i 50 10; do kc zonestatus late.test | grep -q "source=database" && break; sleep 0.2; i=$((i + 1)); done
    is "... takes its place" "OK serial=30 refresh=3600 source=database " zonestatus late.test

    echo "== E: views that no longer take zones from the database"
    ctrl_stop || fail "the server does not end"
    addzone hid.test 50; addzone solo.test 60
    DBS=$(echo "$DBO" | sed "s|store none;|store \"$W/store\";|")
    none() { _s=$1; shift; conf "$DBS"; for _v in "$@"; do sed -i '' -e "s/^view \"$_v\" {/& database none;/" "$W/s.conf"; done; [ "$(grep -c 'database none;' "$W/s.conf")" = $# ] && [ -n "$_s" ] || fail "$_s: s.conf"; }
    none "the first start"; start && kari_wait_log "$W/s.log" "\[DB\] initial load complete" 30 || fail "the server with a store does not start: $(tail -8 "$W/s.log")"
    for v in inner outer sharing; do is "a zone of the database in view $v" "OK serial=50 " zonestatus hid.test $v; done
    member() {   # member WHEN: hid.test is a member in the outer view
        is "$1: zonestatus" "OK serial=7 " zonestatus hid.test outer; is "$1: retransfer" "OK" retransfer hid.test outer; is "$1: notify" "OK" notify hid.test outer
        is "$1: reload" "OK reloaded (slave)" reload hid.test outer; is "$1: rollback" "ERROR rollback is for primary zones" rollback hid.test outer
    }
    here() { i=0; while kari_poll i 100 20; do "$DAG" @127.0.0.1 -p "$P" hid.test SOA +short +tries=1 +time=2 2>/dev/null | grep -q ' 7 ' && return 0; sleep 0.2; i=$((i + 1)); done; fail "$1: the member hid.test does not come: $(tail -5 "$W/s.log")"; }
    none "two views" inner outer; is "reconfig" "OK" reconfig; here "after a reload"
    for w in "after a reload" "after a restart"; do
        member "$w"
        for op in zonestatus retransfer notify rollback; do is "$w: a member, and a zone of the database in the last view" "$MV" $op hid.test; done
        is "$w: the zone of the database" "OK serial=50 " zonestatus hid.test sharing
        # a zone of the database alone: one view serves it, two have hidden records
        is "$w: solo.test: zonestatus" "OK serial=60 refresh=0 source=database view=sharing " zonestatus solo.test
        # (rollback first: the NOTIFY brings the zone into memory)
        is "$w: ... rollback" "ERROR the zone is in the zone store and not in memory" rollback solo.test
        is "$w: ... retransfer" "ERROR zone is a primary zone from the database" retransfer solo.test; is "$w: ... notify" "OK" notify solo.test
        is "$w: ... reload" "OK zone solo.test. (view sharing): unchanged, serial 60" reload solo.test
        is "$w: ... in a view where it is hidden" "OK serial=60 refresh=0 source=database view=inner id=5 result=shadowed (the view says" zonestatus solo.test inner
        if [ -z "$NOPQ" ]; then
            op 0 'view sharing\): unchanged, serial 60' "$w: ... reload-zone" reload-zone '"zone":"solo.test"'
            op 0 'view sharing\): unchanged, serial 60' "$w: ... with its serial" reload-zone '"zone":"solo.test","if_serial":60'
            op 1 '"status":"precondition".*serial 60, not 61' "$w: ... with another serial" reload-zone '"zone":"solo.test","if_serial":61'
        fi
        [ "$w" = "after a restart" ] || { ctrl_stop || fail "the server does not end"; start stored || fail "the server does not start again"; here "after a restart"; }
    done
    # no view at all is left with it: the hidden records make no name ambiguous
    sql "DELETE FROM records WHERE name = 'hid.test'; DELETE FROM domains WHERE name = 'hid.test'"
    is "the zone leaves the database" "OK zone hid.test. (view sharing): deleted" reload hid.test sharing
    is "a member beside hidden records: zonestatus" "OK serial=7 " zonestatus hid.test; is "... retransfer" "OK" retransfer hid.test; is "... reload" "OK reloaded (slave)" reload hid.test
    # hidden records alone, and then a new zone in the view that takes zones from the database
    sql "DELETE FROM records WHERE name = 'solo.test'; DELETE FROM domains WHERE name = 'solo.test'"
    is "solo.test leaves the database" "OK zone solo.test. (view sharing): deleted" reload solo.test
    _o=$(kc zonestatus solo.test); case $_o in *"result=shadowed (the view says "*) pass "only hidden records: $_o" ;; *) fail "only hidden records: $_o" ;; esac
    is "... reload looks where the database is used" "ERROR zone not found (it is not in the database of view sharing)" reload solo.test
    [ -n "$NOPQ" ] || op 1 '"status":"precondition".*no serial yet' "... and there is no serial" reload-zone '"zone":"solo.test","if_serial":60'
    addzone solo.test 61; is "... and finds a new zone there" "OK zone solo.test. (view sharing): applied, serial 61" reload solo.test
    is "... which is the one that is meant" "OK serial=61 " zonestatus solo.test
    none "no view" inner outer sharing; is "reconfig" "OK" reconfig
    _o=$(kc zonestatus solo.test); case $_o in *"result=shadowed (the view says "*) pass "no view takes zones from the database: $_o" ;; *) fail "no view takes zones from the database: $_o" ;; esac
    is "... notify" "ERROR zone is not served from the database (the view says" notify solo.test

    echo "== F: dbstatus of a zone in many views"
    ctrl_stop || fail "the server does not end"
    addzone many.test 70
    # many STORE N PAD [VIEW-WITH-A-SETTING STATEMENTS]...: N views v01<PAD> ... with the zones of the database; queries go to the first one
    many() {
        conf "$(echo "$DBO" | sed "s|store none;|store $1;|")"; _n=$2; _pad=$3; shift 3
        sed -i '' -e '/^view /,$d' "$W/s.conf"
        _i=1; while [ $_i -le $_n ]; do
            _v=$(printf 'v%02d' $_i); _m=none; [ $_i = 1 ] && _m=any; _x=""
            for _s in "$@"; do case $_s in "$_v "*) _x=${_s#* } ;; esac; done
            echo "view \"$_v$_pad\" { match-clients { $_m; }; $_x };" >> "$W/s.conf"; _i=$((_i + 1))
        done
    }
    # `initial load complete` counts the zones of the store that have no body yet, and dbstatus says so of each: the checks below begin when every body is there
    loaded() { : > "$W/s.log"; "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 & PID=$!; { [ -n "$NOPQ" ] || ctrl_ready 'ready: remote control on' 30; } && kari_wait_log "$W/s.log" "\[DB\] initial load complete" 40 || fail "the server with many views does not start: $(tail -8 "$W/s.log")"; filled; }
    filled() { i=0; while kari_poll i 150 30; do kc dbstatus | grep -q "zone(s) without a body yet" || return 0; sleep 0.2; i=$((i + 1)); done; fail "zones without a body: $(kc dbstatus | grep "without a body yet")"; }
    views() { grep "^zone $1[.] view " "$W/st.out" | sed "s/^zone $1[.] view \([^:]*\):.*/\1/" | sort | uniq | wc -l | tr -d " "; }
    lines() { grep -c "^zone $1[.] view " "$W/st.out"; }
    all12() { kc dbstatus many.test > "$W/st.out"; [ "$(lines many.test)" = 12 ] && [ "$(views many.test)" = 12 ] && ! grep -q "more view" "$W/st.out" && pass "$1: 12 views, each once" || fail "$1: $(lines many.test) lines of $(views many.test) views: $(cut -c1-120 "$W/st.out")"; }
    says() { grep "^zone many.test. view $2: " "$W/st.out" | grep -q "serial 70, status $3" && pass "$1: $2: $3" || fail "$1: $2: not '$3': $(grep "view $2:" "$W/st.out")"; }
    many "\"$W/store2\"" 12 ""; loaded
    all12 "in the zone store"; says "in the zone store" v12 "applied (in the zone store, not in memory: it is attached when a query needs it)"
    i=0; while kari_poll i 50 10; do "$DAG" @127.0.0.1 -p "$P" many.test SOA +short +tries=1 +time=2 2>/dev/null | grep -q " 70 " && break; sleep 0.2; i=$((i + 1)); done
    all12 "one view has it in memory"; says "one view has it in memory" v01 "applied$"
    many "\"$W/store2\"" 12 "" "v01 database none;" "v02 database none;" "v03 zone \"many.test\" { type master; file \"$W/z.zone\"; };"; is "reconfig" "OK" reconfig
    for w in "after a reload" "after a restart"; do
        all12 "$w"; says "$w" v01 'shadowed (the view says "database none;")'; says "$w" v02 'shadowed (the view says "database none;") (in the zone store, not in memory)'
        says "$w" v03 "shadowed (hidden by a zone in karidns.conf)"; says "$w" v04 "applied "
        kc dbstatus many.test v02 > "$W/st.out"; [ "$(lines many.test)" = 1 ] && pass "$w: one view when it is named" || fail "$w: dbstatus many.test v02: $(cat "$W/st.out")"
        [ "$w" = "after a restart" ] || { ctrl_stop || fail "the server does not end"; loaded; }
    done
    # a reply has 8 KB: 30 views with names of 60 characters, and a zone name of 249
    L=$(printf 'a%.0s' $(seq 1 60)); LONG="$L.$L.$L.$L.test"
    addzone "$LONG" 80
    for st in "\"$W/store3\"" none; do
        ctrl_stop || fail "the server does not end"
        many "$st" 30 "$(echo "$L" | cut -c1-57)"; loaded
        kc dbstatus "$LONG" > "$W/st.out"; _l=$(lines "$LONG"); _k=$(sed -n '$s/^\.\.\. \([0-9]*\) more view(s) know the zone.*/\1/p' "$W/st.out")
        [ -n "$_k" ] && [ "$_l" -gt 8 ] && [ $((_l + _k)) = 30 ] && [ "$(views "$LONG")" = "$_l" ] && [ "$(grep -c "serial 80, status applied" "$W/st.out")" = "$_l" ] && pass "store $([ "$st" = none ] && echo none || echo on): $_l views, and the last line says that there are $_k more" || fail "30 views, store $st: $_l lines, '$_k' more: $(cut -c1-40 "$W/st.out" | tail -3)"
        [ "$(wc -c < "$W/st.out")" -lt 8192 ] || fail "the reply has $(wc -c < "$W/st.out") octets"
    done
fi
ctrl_stop && pass "the server ends" || fail "the server does not end"
echo "$CHECKS checks, $FAILS failed"
[ "$FAILS" -eq 0 ] && { echo "PASS: run_ctrl_catalog_member_test"; exit 0; }
echo "FAIL: run_ctrl_catalog_member_test"; exit 1

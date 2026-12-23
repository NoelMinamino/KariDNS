#!/bin/sh
# ==============================================================================
# KariDNS type "program" zones 0.8 A2: program-zone-mode guarded (the default)
#
#   A. karicheck (any user): a program zone without program-user, with the user of options, with a user another plugin has, is an error in guarded mode;
#      free mode and users of their own are accepted; program-max-waiting is 1..16.
#   B. not root: a guarded start is refused, the message names program-zone-mode free; free mode starts.
#   C. root (SKIP otherwise; the plugins need users of their own: made here with pw useradd and removed at the end, never accounts of the host, because stopping a
#      plugin kills every process of its user):
#      1. the start is refused for a plugin that has the user of options, a user another plugin has, no user, the group karidns runs as (the primary group of the
#         run user, or options { group } when that is set) or a user that has a process the manager did not start
#      2. a guarded plugin sees what the manager made it: its own user, its own session, no new privileges, RLIMIT_NOFILE 64, RLIMIT_NPROC 32,
#         RLIMIT_CORE 0, RLIMIT_AS 2 GiB; karictl plugins and karictl stats show it
#      3. a descendant that setsid()s and forks twice is killed when the plugin is replaced (karictl reload <zone>) and when program-max-failures kills
#         the plugin; the new plugin is not hurt by the sweep of the old one's user.  A tree of processes that keep forking is gone, all of it, when the server stops
#      4. a hung plugin: past program-max-waiting the queries are dropped at once and counted (ipc.worker.async.dropped_cap, karictl plugins), one
#         WARNING names the zone, another program zone and a forward zone keep answering, a TCP query past the cap is closed, not left waiting
#      5. a reload to program-zone-mode free replaces the plugins; a reload back to guarded with two plugins of one user is refused (the plugins
#         keep answering); the plugins and what they started end with the server
# ==============================================================================
. "$(dirname "$0")/lib_proc.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${BIN_DIR:-$BASE_DIR}"
KARIDNS="${BIN_DIR}/karidns"
KARICTL="${BIN_DIR}/karictl"
KARICHECK="${BIN_DIR}/karicheck"
DAG="${DAG:-$BIN_DIR/dag}"
PROBE_SRC="$BASE_DIR/tests/plugins/guard_probe.c"
CLIENT="$BASE_DIR/tests/guard_dns_client.pl"
MOCK="$BASE_DIR/tests/mock_alias_upstream.pl"

for b in "$KARIDNS" "$KARICTL" "$KARICHECK" "$DAG"; do
    [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }
done
command -v perl >/dev/null 2>&1 || { echo "SKIP: perl is not installed"; exit 0; }

TMP_DIR="$(mktemp -d /tmp/karidns_program_guarded.XXXXXX)"
SERVER_PID=""
MOCK_PID=""
cleanup() {
    set +e
    for f in "$TMP_DIR"/ev/daemon.*.pid; do   # (the daemons of the plugins left their process groups: no tree reaches them)
        [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null
    done
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
    [ -n "${BUSYPID:-}" ] && kill "$BUSYPID" 2>/dev/null
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$TMP_DIR/karidns.conf"
    for u in ${MADE:-}; do pw userdel -n "$u" >/dev/null 2>&1; pw groupdel -n "$u" >/dev/null 2>&1; done
    for g in ${MADEGROUPS:-}; do pw groupdel -n "$g" >/dev/null 2>&1; done
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
chmod 755 "$TMP_DIR"

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }
IS_ROOT=0; [ "$(id -u)" = "0" ] && IS_ROOT=1
wait_for() {   # wait_for SECONDS COMMAND...: until COMMAND succeeds (a bounded wait: the other side only needs time, it never gets a different answer accepted)
    _s=$1; shift
    _i=0
    while kari_poll _i $((_s * 5)) $((_s + 60)); do "$@" && return 0; sleep 0.2; _i=$((_i + 1)); done
    return 1
}

# the accounts: a run user and three plugin users of their own, with different uids and primary groups.  Root makes them (pw useradd, each with a group of its own;
# removed at the end): a plugin that is stopped takes every process of its user with it, so no account of the host is borrowed.  Without root (or without pw) the
# karicheck part (it runs nothing) reads accounts of the host and the part with the server is skipped.
MADE=""; MADEGROUPS=""
mkuser() {   # mkuser NAME [GROUP]: a user with its own uid (a group of its own unless GROUP is given); ok when it exists afterwards
    if [ -n "${2:-}" ]; then pw useradd -n "$1" -g "$2" -s /usr/sbin/nologin -d /nonexistent -c "karidns test" >/dev/null 2>&1
    else pw useradd -n "$1" -s /usr/sbin/nologin -d /nonexistent -c "karidns test" >/dev/null 2>&1; fi
    id -u "$1" >/dev/null 2>&1 && MADE="$MADE $1"
}
RUNU=""; U1=""; U2=""; U3=""
if [ "$(id -u)" = "0" ] && command -v pw >/dev/null 2>&1 &&
   mkuser "kdgt$$r" && mkuser "kdgt${$}a" && mkuser "kdgt${$}b" && mkuser "kdgt${$}c" &&
   [ "$(id -u "kdgt$$a")" != 0 ] && [ "$(id -g "kdgt$$a")" != 0 ] && [ "$(id -g "kdgt$$r")" != "$(id -g "kdgt$$a")" ] &&
   [ "$(id -g "kdgt$$a")" != "$(id -g "kdgt$$b")" ] && [ "$(id -g "kdgt$$b")" != "$(id -g "kdgt$$c")" ]; then
    RUNU="kdgt$$r"; U1="kdgt${$}a"; U2="kdgt${$}b"; U3="kdgt${$}c"
else
    acct() { id -u "$1" >/dev/null 2>&1 && [ "$(id -u "$1")" != 0 ] && [ "$(id -g "$1")" != 0 ]; }
    PU=""
    for u in nobody daemon www news man games; do
        acct "$u" || continue
        if [ -z "$RUNU" ]; then RUNU=$u; continue; fi
        dup=0
        for x in $RUNU $PU; do
            [ "$(id -u "$x")" = "$(id -u "$u")" ] && dup=1
            [ "$(id -g "$x")" = "$(id -g "$u")" ] && dup=1
        done
        [ $dup = 0 ] && PU="$PU $u"
    done
    set -- $PU
    U1=${1:-}; U2=${2:-}; U3=""
fi

echo "== A. karicheck"
W=$TMP_DIR/kc; mkdir "$W"
kc() {   # kc NAME 'config' -> $W/NAME.out, $KCRC
    printf '%s\n' "$2" > "$W/$1.conf"
    "$KARICHECK" conf "$W/$1.conf" > "$W/$1.out" 2>&1; KCRC=$?
}
if [ -n "$U1" ] && [ -n "$U2" ]; then
    kc unset 'options { allow-program-zones yes; }; zone "a.test" { type program; program "/bin/sh"; };'
    [ $KCRC = 1 ] && grep -q "program-user is not set" "$W/unset.out" && grep -q "program-zone-mode free;" "$W/unset.out" && ok "guarded: no program-user is an error that names program-zone-mode free" || bad "guarded: no program-user" "$(cat "$W/unset.out")"
    kc same "options { user \"$RUNU\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$RUNU\"; };"
    [ $KCRC = 1 ] && grep -q "options { user }" "$W/same.out" && ok "guarded: the user of options is an error" || bad "guarded: the user of options" "$(cat "$W/same.out")"
    kc shared "options { user \"$RUNU\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; }; zone \"b.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; };"
    [ $KCRC = 1 ] && grep -q "also the program-user of zone" "$W/shared.out" && ok "guarded: one user for two plugins is an error" || bad "guarded: one user for two plugins" "$(cat "$W/shared.out")"
    kc views "options { user \"$RUNU\"; allow-program-zones yes; }; view \"v1\" { match-clients { any; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; }; }; view \"v2\" { match-clients { any; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; }; };"
    [ $KCRC = 1 ] && grep -q "also the program-user of zone" "$W/views.out" && ok "guarded: the same program in two views needs two users" || bad "guarded: two views" "$(cat "$W/views.out")"
    kc good "options { user \"$RUNU\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; }; zone \"b.test\" { type program; program \"/bin/sh\"; program-user \"$U2\"; program-max-waiting 16; };"
    [ $KCRC = 0 ] && ok "guarded: a user of its own for each plugin is accepted" || bad "guarded: users of their own" "$(cat "$W/good.out")"
    # the group karidns keeps is options { group } when it is set (H-1), not the primary group of options { user }
    kc grpgid "options { user \"$RUNU\"; group \"$(id -gn "$U1")\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; };"
    [ $KCRC = 1 ] && grep -q "has the group karidns runs as" "$W/grpgid.out" && ok "guarded: a plugin in the group of options { group } is an error" || bad "guarded: options { group }" "$(cat "$W/grpgid.out")"
    kc grpok "options { user \"$RUNU\"; group \"$(id -gn "$RUNU")\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-user \"$U1\"; };"
    [ $KCRC = 0 ] && ok "guarded: options { group } that is no plugin's group is accepted" || bad "guarded: options { group } of another group" "$(cat "$W/grpok.out")"
    kc free "options { user \"$RUNU\"; allow-program-zones yes; program-zone-mode free; }; zone \"a.test\" { type program; program \"/bin/sh\"; }; zone \"b.test\" { type program; program \"/bin/sh\"; program-user \"$RUNU\"; };"
    [ $KCRC = 0 ] && ok "free: the 0.7 rules (no program-user, the user of options) are accepted" || bad "free: the 0.7 rules" "$(cat "$W/free.out")"
else
    echo "  (SKIP: fewer than three distinct accounts for the karicheck part)"
fi
for v in 0 17; do
    kc "wait$v" "options { allow-program-zones yes; program-zone-mode free; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-max-waiting $v; };"
    [ $KCRC = 1 ] && ok "program-max-waiting $v is refused (1..16)" || bad "program-max-waiting $v" "$(cat "$W/wait$v.out")"
done
# a system account that other programs run as: karicheck warns (guarded kills every process of the program-user when the plugin stops), whether or not it exists here
kc sysacct 'options { allow-program-zones yes; }; zone "a.test" { type program; program "/bin/sh"; program-user "www"; };'
grep -q "system account that other programs run as" "$W/sysacct.out" && ok "guarded: a shared system account as program-user is a warning" || bad "guarded: a shared system account" "$(cat "$W/sysacct.out")"
kc badmode 'options { program-zone-mode jailed; };'
[ $KCRC = 1 ] && grep -q "expected guarded or free" "$W/badmode.out" && ok "program-zone-mode jailed is refused" || bad "program-zone-mode jailed" "$(cat "$W/badmode.out")"

# a server, started in the background with CONF; waits until it answers (or ends)
SECRET="dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl"
PORT=$(kari_port 0 $((31000 + $$ % 5000)))
MPORT=$(kari_port 1 $((36000 + $$ % 5000)))
cat << EOF > "$TMP_DIR/karictl.conf"
socket "$TMP_DIR/ctl.sock";
key "karictl" {
    algorithm hmac-sha256;
    secret "$SECRET";
};
EOF
chmod 600 "$TMP_DIR/karictl.conf"
ctl() { "$KARICTL" -f "$TMP_DIR/karictl.conf" "$@"; }

echo "== B. a start that is not by root"
if [ $IS_ROOT = 0 ]; then
    cat << EOF > "$TMP_DIR/b.conf"
options { port $PORT; bind-address { 127.0.0.1; }; pid-file "none"; allow-program-zones yes; };
zone "p.test" { type program; program "/bin/cat"; program-user "$(id -un)"; };
EOF
    "$KARIDNS" -f "$TMP_DIR/b.conf" > "$TMP_DIR/b.log" 2>&1 &
    BPID=$!
    i=0; while [ $i -lt 150 ] && kari_alive $BPID; do sleep 0.2; i=$((i + 1)); done
    if kari_alive $BPID; then bad "guarded, not root: the server refused to start" "$(cat "$TMP_DIR/b.log" | tail -5)"; kari_kill_tree $BPID
    else ok "guarded, not root: the server did not start"; fi
    grep -q "program-zone-mode guarded needs karidns started as root" "$TMP_DIR/b.log" && grep -q "program-zone-mode free;" "$TMP_DIR/b.log" && ok "... and says why, and what to use instead" || bad "the message of the refused start" "$(tail -5 "$TMP_DIR/b.log")"
    sed 's/allow-program-zones yes;/allow-program-zones yes; program-zone-mode free;/' "$TMP_DIR/b.conf" > "$TMP_DIR/b2.conf"
    "$KARIDNS" -f "$TMP_DIR/b2.conf" > "$TMP_DIR/b2.log" 2>&1 &
    BPID=$!
    wait_for 10 sh -c "grep -q 'program-zone-mode free: 1 plugin' '$TMP_DIR/b2.log'"   # (the manager says it when the plugins are started)
    if kari_alive $BPID; then ok "free, not root: the server starts"; else bad "free, not root: the server starts" "$(tail -5 "$TMP_DIR/b2.log")"; fi
    grep -q "program-zone-mode free: 1 plugin(s) run unconfined" "$TMP_DIR/b2.log" && ok "... with the WARNING that the plugin is unconfined" || bad "the WARNING of free mode" "$(tail -5 "$TMP_DIR/b2.log")"
    kari_kill_tree $BPID
else
    echo "  (the not-root part is for a user that is not root)"
fi

if [ $IS_ROOT = 0 ]; then
    echo "== C. (SKIP: the plugins of guarded mode need root: run this test as root)"
    echo "run_program_zone_guarded_test: $PASS ok, $FAILS failed"
    [ $FAILS = 0 ]
    exit $?
fi
if [ -z "$U3" ]; then
    echo "== C. (SKIP: three plugin users and a run user of different uids and groups are needed)"
    echo "run_program_zone_guarded_test: $PASS ok, $FAILS failed"
    [ $FAILS = 0 ]
    exit $?
fi
if ! cc -Wall -Wextra -O1 -o "$TMP_DIR/probe" "$PROBE_SRC" 2> "$TMP_DIR/cc.err"; then
    echo "== C. (SKIP: no C compiler for the plugin: $(head -1 "$TMP_DIR/cc.err"))"
    echo "run_program_zone_guarded_test: $PASS ok, $FAILS failed"
    [ $FAILS = 0 ]
    exit $?
fi
chmod 755 "$TMP_DIR/probe"
mkdir "$TMP_DIR/ev"; chmod 1777 "$TMP_DIR/ev"
RUNG=$(id -gn "$RUNU")
PROBE=$TMP_DIR/probe
EV=$TMP_DIR/ev

zone_conf() {   # zone_conf NAME USER 'extra statements'
    cat << EOF
zone "$1" {
    type program;
    program "$PROBE";
    program-args { "$EV"; };
    program-user "$2";
    $3
};
EOF
}
write_conf() {   # write_conf 'options extra' 'zones'
    {
        cat << EOF
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    pid-file "none";
    user "$RUNU";
    group "$RUNG";
    allow-program-zones yes;
    $1
};
control-channel { socket "$TMP_DIR/ctl.sock"; algorithm hmac-sha256; secret "$SECRET"; };
EOF
        printf '%s\n' "$2"
    } > "$TMP_DIR/karidns.conf"
}
ask() { "$DAG" @127.0.0.1 -p "$PORT" "$1" "${2:-TXT}" +short +nohexdump +time=10 +tries=1 2>/dev/null | head -1 | tr -d '"'; }
up_ask() { [ -n "$(ask "$1")" ]; }
gone() { ! kill -0 "$1" 2>/dev/null; }
start_server() {
    "$KARIDNS" -f "$TMP_DIR/karidns.conf" > "$TMP_DIR/karidns.log" 2>&1 &
    SERVER_PID=$!
}
plugin_field() {   # plugin_field ZONE KEY: from karictl plugins
    ctl plugins "$1" 2>/dev/null | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1
}

echo "== C1. the start is refused"
refused() {   # refused LABEL 'zones' PATTERN
    write_conf "" "$2"
    "$KARIDNS" -f "$TMP_DIR/karidns.conf" > "$TMP_DIR/r.log" 2>&1 &
    _rp=$!
    wait_for 15 sh -c "! kill -0 $_rp 2>/dev/null"
    if kari_alive $_rp; then bad "$1: the server did not refuse" "$(tail -3 "$TMP_DIR/r.log")"; kari_kill_tree $_rp
    elif grep -q "$3" "$TMP_DIR/r.log"; then ok "$1"
    else bad "$1: refused, but not with '$3'" "$(tail -4 "$TMP_DIR/r.log")"; fi
}
refused "no program-user" "$(zone_conf a.example "$U1" "" | sed '/program-user/d')" "program-user is not set"
refused "the user of options" "$(zone_conf a.example "$RUNU" "")" "is the user karidns runs as"
refused "one user for two plugins" "$(zone_conf a.example "$U1" ""; zone_conf b.example "$U1" "")" "is also the program-user of zone"
# the group karidns runs as: the primary group of the run user, and (H-1) options { group } when that is set (then the primary group of the run user is not the
# group karidns keeps, and a plugin in it is allowed)
mkuser "kdgt${$}g" "$RUNG" && refused "the primary group of the run user" "$(zone_conf a.example "kdgt${$}g" "")" "has the group karidns runs as"
GRP2="kdgt${$}grp"
if pw groupadd -n "$GRP2" >/dev/null 2>&1; then
    MADEGROUPS="$MADEGROUPS $GRP2"
    mkuser "kdgt${$}h" "$GRP2" && {
        SAVEG=$RUNG; RUNG=$GRP2
        refused "options { group }: a plugin in that group" "$(zone_conf a.example "kdgt${$}h" "")" "has the group karidns runs as"
        RUNG=$SAVEG
    }
else
    echo "  (SKIP: pw groupadd failed)"
fi

echo "== C2. what the manager made of the plugin"
MPID=""
printf 'ok.fwd.example A 60 192.0.2.78\n' > "$TMP_DIR/upstream.data"
perl "$MOCK" --port "$MPORT" --data "$TMP_DIR/upstream.data" > "$TMP_DIR/mock.log" 2>&1 &
MOCK_PID=$!
# a user that already has a process the manager did not start (H-2: the sweep when a plugin stops kills every process of its user, so the manager refuses to start a
# plugin for such a user until the process is gone)
BUSYU="kdgt${$}p"
mkuser "$BUSYU" || echo "  (SKIP: pw useradd failed for the busy user)"
perl -e 'my @p = getpwnam($ARGV[0]); $( = $) = "$p[3] $p[3]"; $< = $> = $p[2]; exec "/bin/sleep", "600"' "$BUSYU" &
BUSYPID=$!
wait_for 5 sh -c "ps -U '$BUSYU' -o pid= | grep -q $BUSYPID"
ZONES="$(zone_conf p1.example "$U1" 'program-timeout 1000; program-max-failures 2;')
$(zone_conf p2.example "$U2" 'program-timeout 500; program-max-failures 2;')
$(zone_conf hang.example "$U3" 'program-timeout 3000; program-max-waiting 2;')
$(zone_conf busy.example "$BUSYU" 'program-timeout 1000;')
zone \"fwd.example\" { type forward; forwarders { 127.0.0.1 port $MPORT; }; forward-timeout 2000; };"
write_conf "" "$ZONES"
start_server
if wait_for 20 up_ask info.p1.example. && wait_for 10 up_ask info.p2.example. && wait_for 10 up_ask info.hang.example.; then ok "the three guarded plugins answer"
else bad "the plugins answer" "$(tail -8 "$TMP_DIR/karidns.log")"; fi
INFO=$(ask info.p1.example.)
field() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1; }
U1ID=$(id -u "$U1"); U1GID=$(id -g "$U1")
[ "$(field "$INFO" uid)" = "$U1ID" ] && [ "$(field "$INFO" euid)" = "$U1ID" ] && [ "$(field "$INFO" gid)" = "$U1GID" ] && ok "the plugin runs as its own user ($U1: uid $U1ID, gid $U1GID)" || bad "the identity of the plugin" "$INFO"
[ "$(field "$INFO" uid)" != "$(id -u "$RUNU")" ] && ok "... not as the user karidns runs as ($RUNU)" || bad "the user of the plugin is the run user" "$INFO"
[ "$(field "$INFO" sid)" = "$(field "$INFO" pid)" ] && [ "$(field "$INFO" pgid)" = "$(field "$INFO" pid)" ] && ok "its own session and process group (getsid = getpgrp = pid)" || bad "session / process group" "$INFO"
[ "$(field "$INFO" nnp)" = "1" ] && ok "no new privileges (procctl PROC_NO_NEW_PRIVS_STATUS is enabled)" || bad "no new privileges" "$INFO"
[ "$(field "$INFO" nofile)" = "64" ] && [ "$(field "$INFO" nproc)" = "32" ] && [ "$(field "$INFO" core)" = "0" ] && [ "$(field "$INFO" as)" = "2147483648" ] && ok "RLIMIT_NOFILE 64, RLIMIT_NPROC 32, RLIMIT_CORE 0, RLIMIT_AS 2 GiB" || bad "the limits" "$INFO"
ctl plugins > "$TMP_DIR/plugins.txt" 2>&1
n=$(grep -c "mode=guarded state=up" "$TMP_DIR/plugins.txt")
[ "$n" = 3 ] && grep -q "zone=p1.example. view=__default__ mode=guarded state=up pid=$(field "$INFO" pid) user=$U1 starts=1 " "$TMP_DIR/plugins.txt" && ok "karictl plugins: three plugins up, mode guarded, the pid and user of each" || bad "karictl plugins" "$(cat "$TMP_DIR/plugins.txt")"
ctl plugins p2.example. | grep -q "^zone=p2.example. " && [ "$(ctl plugins p2.example. | wc -l | tr -d ' ')" = 1 ] && ok "karictl plugins <zone>: that zone only" || bad "karictl plugins <zone>"
[ "$(ctl plugins p1.example. __default__ | wc -l | tr -d ' ')" = 1 ] && ctl plugins p1.example. nosuchview | grep -q "no program zone has a plugin" && ok "karictl plugins <zone> <view>: the view filters" || bad "karictl plugins <zone> <view>" "$(ctl plugins p1.example. nosuchview 2>&1)"
ctl zonestatus p1.example. 2>&1 | grep -q "plugin: zone=p1.example. view=__default__ mode=guarded state=up" && ok "karictl zonestatus <program zone> shows the plugin" || bad "zonestatus of a program zone" "$(ctl zonestatus p1.example. 2>&1)"
ctl stats > "$TMP_DIR/stats.prom" 2>&1
grep -q '^karidns_plugin_up{zone="p1.example.",view="__default__"} 1$' "$TMP_DIR/stats.prom" && grep -q '^karidns_plugin_restarts_total{zone="p1.example.",view="__default__"} 0$' "$TMP_DIR/stats.prom" &&
    grep -q '^karidns_plugin_waiting{zone="p1.example.",view="__default__"} 0$' "$TMP_DIR/stats.prom" && grep -q '^karidns_plugin_dropped_cap_total{zone="hang.example.",view="__default__"} 0$' "$TMP_DIR/stats.prom" &&
    grep -q '^karidns_plugin_timeouts_total{zone="p1.example.",view="__default__"} 0$' "$TMP_DIR/stats.prom" && grep -q '^karidns_plugin_failures_total{zone="p1.example.",view="__default__"} 0$' "$TMP_DIR/stats.prom" &&
    ok "karictl stats: karidns_plugin_up / restarts / waiting / dropped_cap / timeouts / failures" || bad "karictl stats: the plugin families" "$(grep karidns_plugin "$TMP_DIR/stats.prom" | head -8)"
ctl stats -f json 2>/dev/null | perl -MJSON::PP -e 'local $/; my $d = JSON::PP->new->decode(<STDIN>); my $p = $d->{server}{plugins} || $d->{plugins}; exit(($p && @$p >= 3 && $p->[0]{zone}) ? 0 : 1)' 2>/dev/null && ok "karictl stats -f json: the plugins" || echo "  (note: the JSON check is skipped or its layout differs)"
grep -q "program-zone-mode guarded" "$TMP_DIR/karidns.log" && ok "the log: N program zone(s) enabled (program-zone-mode guarded)" || bad "the INFO line of guarded mode" "$(grep -i plugin "$TMP_DIR/karidns.log" | head -3)"
grep -q "TEST-ONLY" "$TMP_DIR/karidns.log" && bad "the log still says TEST-ONLY" || ok "the log does not say TEST-ONLY"

echo "== C2b. a user that has a process the manager did not start"
if wait_for 10 sh -c "grep -q \"program-user '$BUSYU' has other processes (pid $BUSYPID)\" '$TMP_DIR/karidns.log'"; then ok "busy.example: the START is refused, naming the user and the pid of the process"
else bad "the refusal of a user that has a process" "$(grep -i 'busy.example\|other processes' "$TMP_DIR/karidns.log" | tail -3)"; fi
kill -0 "$BUSYPID" 2>/dev/null && [ "$(ask info.busy.example.)" = "" ] && ok "... the process is left alone, the plugin does not run" || bad "the process of the busy user, or the plugin that runs anyway" "$(ctl plugins busy.example. 2>&1)"
kill "$BUSYPID" 2>/dev/null; wait "$BUSYPID" 2>/dev/null
if wait_for 40 up_ask info.busy.example.; then ok "... and once the process is gone the plugin starts (the Backend asks again)"; else bad "busy.example did not start after its process ended" "$(ctl plugins busy.example. 2>&1)"; fi

echo "== C3. the descendants of a plugin"
daemon_pid() { cat "$EV/daemon.$(id -u "$1").pid" 2>/dev/null; }
rm -f "$EV"/daemon.*.pid
[ "$(ask fork.p2.example.)" = "forked" ] && ok "p2's plugin forked a daemon that left its process group" || bad "fork.p2.example" "$(ask fork.p2.example.)"
wait_for 5 sh -c "[ -s '$EV/daemon.$(id -u "$U2").pid' ]"
D1=$(daemon_pid "$U2")
OLDP=$(plugin_field p2.example. pid)
S0=$(plugin_field p2.example. starts)
if [ -n "$D1" ] && kill -0 "$D1" 2>/dev/null; then ok "the daemon runs (pid $D1) as $U2: $(ps -o user= -p "$D1" | tr -d ' ')"; else bad "the daemon is up" "pid '$D1'"; fi
sleep 1   # (a process that started less than 0.1 s before the replacement is left to the sweep that comes when the replacement stops)
ctl reload p2.example. > "$TMP_DIR/ctl.out" 2>&1
if wait_for 15 gone "$D1"; then ok "karictl reload <zone>: the daemon of the old plugin is gone"; else bad "the daemon survived karictl reload <zone>" "$(cat "$TMP_DIR/ctl.out")"; fi
NEWP=$(plugin_field p2.example. pid)
wait_for 10 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p2.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p2.example. | tr ' ' '\\n' | sed -n 's/^pid=//p')\" != '$OLDP' ]"
NEWP=$(plugin_field p2.example. pid)
if [ -n "$NEWP" ] && [ "$NEWP" != "$OLDP" ] && kill -0 "$NEWP" 2>/dev/null && gone "$OLDP"; then ok "the replacement plugin (pid $NEWP) runs; the old one (pid $OLDP) is gone"; else bad "the replacement" "old $OLDP new $NEWP: $(ctl plugins p2.example.)"; fi
[ "$(ask info.p2.example. | tr ' ' '\n' | sed -n 's/^pid=//p')" = "$NEWP" ] && ok "... and it answers (the sweep of the old plugin's user did not hurt it)" || bad "the new plugin answers" "$(ask info.p2.example.)"
sleep 2   # (a sweep that took the replacement too would show as a second start: the manager starts a plugin that was killed again)
[ "$(plugin_field p2.example. starts)" = "$((S0 + 1))" ] && [ "$(plugin_field p2.example. pid)" = "$NEWP" ] && ok "... and it was started once: the sweep of the old plugin's user did not kill it" || bad "the replacement was started again" "$(ctl plugins p2.example.)"
# program-max-failures: two queries it does not answer in program-timeout (500 ms) kill it
rm -f "$EV"/daemon.*.pid
[ "$(ask fork.p2.example.)" = "forked" ] || bad "fork.p2.example (second)"
wait_for 5 sh -c "[ -s '$EV/daemon.$(id -u "$U2").pid' ]"
D2=$(daemon_pid "$U2")
KILLP=$(plugin_field p2.example. pid)
"$DAG" @127.0.0.1 -p "$PORT" hang.p2.example. TXT +short +nohexdump +time=10 +tries=1 >/dev/null 2>&1
"$DAG" @127.0.0.1 -p "$PORT" hang.p2.example. TXT +short +nohexdump +time=10 +tries=1 >/dev/null 2>&1
if wait_for 15 gone "$D2" && wait_for 5 gone "$KILLP"; then ok "program-max-failures: the plugin and its daemon are both gone"; else bad "program-max-failures did not take the daemon" "daemon $D2 plugin $KILLP: $(grep "p2.example" "$TMP_DIR/karidns.log" | tail -4)"; fi
if wait_for 15 up_ask info.p2.example.; then ok "... and the manager started the plugin again"; else bad "p2 did not come back" "$(ctl plugins p2.example.)"; fi
[ "$(plugin_field p2.example. starts)" -ge 3 ] 2>/dev/null && ok "karictl plugins counts the starts ($(plugin_field p2.example. starts)); stats: restarts_total is starts - 1" || bad "the starts of p2" "$(ctl plugins p2.example.)"
ctl stats 2>/dev/null | grep -E '^karidns_plugin_(restarts_total|failures_total|timeouts_total)\{zone="p2.example."' > "$TMP_DIR/p2stats.txt"
grep -q 'failures_total{zone="p2.example.",view="__default__"} [2-9]' "$TMP_DIR/p2stats.txt" && grep -q 'timeouts_total{zone="p2.example.",view="__default__"} [2-9]' "$TMP_DIR/p2stats.txt" && ok "karictl stats counted the two timeouts and failures" || bad "failures / timeouts of p2" "$(cat "$TMP_DIR/p2stats.txt")"

echo "== C4. a hung plugin"
# hang.example (program-max-waiting 2, program-timeout 3000): 40 queries at once.  The other zones must answer meanwhile.
HP=$(plugin_field hang.example. pid)
perl "$CLIENT" burst 127.0.0.1 "$PORT" x.hang.example. 1 >/dev/null     # (x: an ordinary answer, so the plugin is not hung before the burst)
perl "$CLIENT" burst 127.0.0.1 "$PORT" hang.hang.example. 40 > "$TMP_DIR/burst.out"
wait_for 5 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins hang.example. | tr ' ' '\n' | sed -n 's/^waiting=//p')\" = 2 ]"   # (the cap is held: the plugin has its two queries)
t0=$(perl -MTime::HiRes=time -e 'print time')
A1=$(ask info.p1.example.)
A2=$(ask info.p2.example.)
AF=$("$DAG" @127.0.0.1 -p "$PORT" ok.fwd.example. A +short +nohexdump +time=10 +tries=1 2>/dev/null | head -1)
t1=$(perl -MTime::HiRes=time -e 'print time')
[ -n "$A1" ] && [ -n "$A2" ] && [ "$AF" = "192.0.2.78" ] && ok "while hang.example is hung: p1, p2 and the forward zone answer" || bad "the other zones during the hang" "p1='$A1' p2='$A2' fwd='$AF'"
perl -e 'exit(($ARGV[1] - $ARGV[0]) < 2.5 ? 0 : 1)' "$t0" "$t1" && ok "... at once (not after the 3 s program-timeout of the hung plugin)" || bad "the answers took $(perl -e 'printf "%.1f", $ARGV[1]-$ARGV[0]' "$t0" "$t1") s"
TCPR=$(perl "$CLIENT" tcp 127.0.0.1 "$PORT" hang.hang.example. 2)
[ "$TCPR" = "closed" ] && ok "a TCP query past the cap: the connection is closed, not left waiting" || bad "a TCP query past the cap" "got '$TCPR'"
H=$(plugin_field hang.example. waiting)
[ -n "$H" ] && [ "$H" -le 2 ] && ok "no more than program-max-waiting (2) queries hold the plugin (waiting=$H)" || bad "waiting" "$(ctl plugins hang.example.)"
DROPPED=$(plugin_field hang.example. dropped_cap)
[ -n "$DROPPED" ] && [ "$DROPPED" -ge 30 ] && ok "karictl plugins counted the drops (dropped_cap=$DROPPED of 41)" || bad "dropped_cap" "$(ctl plugins hang.example.)"
GLOBAL=$(ctl ipcstats 2>/dev/null | sed -n 's/^ipc\.worker\.async\.dropped_cap=//p')
[ -n "$GLOBAL" ] && [ "$GLOBAL" -ge "$DROPPED" ] && ok "ipcstats: ipc.worker.async.dropped_cap=$GLOBAL (in ipc.dropped.total)" || bad "ipcstats dropped_cap" "global '$GLOBAL' plugin '$DROPPED'"
wait_for 5 sh -c "grep -q \"zone 'hang.example.' (view .*): [0-9]* queries dropped since the last report\" '$TMP_DIR/karidns.log'"
W=$(grep -c "zone 'hang.example.' (view .*): [0-9]* queries dropped since the last report" "$TMP_DIR/karidns.log")
[ "$W" = 1 ] && ok "one WARNING names the zone ($(grep "queries dropped since" "$TMP_DIR/karidns.log" | sed 's/.*\] //' | head -1 | cut -c1-120))" || bad "the cap WARNING appears $W times (once a minute at most)" "$(grep "dropped since" "$TMP_DIR/karidns.log" | head -3)"
# the plugin is alive; once its three seconds are over it is asked again (and times out again): the other zones are not hurt
wait_for 15 sh -c "$KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins hang.example. | grep -q 'failures=[1-9]'"
[ -n "$(ask info.p1.example.)" ] && ok "after the timeouts p1 still answers" || bad "p1 after the hang"
ctl plugins hang.example. | grep -q "failures=[1-9]" && ok "the hung plugin's timeouts and failures are counted" || bad "failures of hang.example." "$(ctl plugins hang.example.)"

echo "== C5. a reload to free, a reload back"
write_conf "program-zone-mode free;" "$ZONES"
ctl reload > "$TMP_DIR/ctl.out" 2>&1
if wait_for 20 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p1.example. | tr ' ' '\\n' | sed -n 's/^mode=//p')\" = free ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p1.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ]"; then
    ok "a reload to program-zone-mode free replaces the plugins (mode=free)"
else bad "reload to free" "$(ctl plugins)"; fi
grep -q "program-zone-mode free: 4 plugin(s) run unconfined with the authority of each plugin's program-user (default options { user }: $RUNU;" "$TMP_DIR/karidns.log" && ok "the WARNING of free mode was logged when the reload made it the mode" || bad "the WARNING of free mode" "$(grep -i "program zone\|unconfined" "$TMP_DIR/karidns.log" | tail -3)"
[ "$(grep -c "program-zone-mode free: " "$TMP_DIR/karidns.log")" = 1 ] && ok "... once" || bad "the WARNING of free mode more than once" "$(grep "program-zone-mode free: " "$TMP_DIR/karidns.log" | head -3)"
INFO=$(ask info.p1.example.)
[ "$(field "$INFO" nofile)" != "64" ] && [ "$(field "$INFO" nnp)" != "1" ] && ok "free: the plugin has none of the guarded limits (0.7 behaviour)" || bad "free mode limits" "$INFO"
# back to guarded with two plugins of one user: refused, the running plugins keep answering
BEFORE=$(plugin_field p1.example. pid)
write_conf "" "$(zone_conf p1.example "$U1" 'program-timeout 1000; program-max-failures 2;')
$(zone_conf p2.example "$U1" 'program-timeout 500; program-max-failures 2;')"
ctl reload > "$TMP_DIR/ctl.out" 2>&1
wait_for 15 sh -c "grep -q 'is also the program-user of zone' '$TMP_DIR/karidns.log'"
grep -q "the plugin is not started: program-user '$U1' is also the program-user of zone" "$TMP_DIR/karidns.log" && ok "a reload back to guarded with one user for two plugins: the manager refuses it" || bad "the manager's refusal" "$(grep -i "not started" "$TMP_DIR/karidns.log" | tail -3)"
[ -n "$(ask info.p1.example.)" ] && [ -n "$(ask info.p2.example.)" ] && ok "... and the running plugins keep answering" || bad "the plugins after the refused reload"

echo "== C6. the end of the server"
# (back to guarded with a user for each plugin: the plugins are started again, as guarded ones)
write_conf "" "$ZONES"
ctl reload > "$TMP_DIR/ctl.out" 2>&1
wait_for 25 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p1.example. | tr ' ' '\\n' | sed -n 's/^mode=//p')\" = guarded ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p1.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ]" && ok "a reload back to guarded with a user for each plugin: the plugins are guarded again" || bad "reload back to guarded" "$(ctl -t 5 plugins)"
wait_for 10 up_ask info.p1.example.
# M-1: options { user } is restart-only, so the server still runs as $RUNU after a reload that wrote another user there; the manager checks the plugin's user against the
# identity the server runs as (what it was started with), not against the new text of the file.  The file now says options { user } is $U2, the user of p2's plugin:
# a reload that also changes p2's program-timeout (so that the manager reads the file again and replaces the plugin) must still start that plugin (checked against the file it
# would be refused: the same uid as options { user })
wait_for 10 up_ask info.p2.example.
S1=$(plugin_field p2.example. starts)
cp "$TMP_DIR/karidns.conf" "$TMP_DIR/karidns.conf.keep"
U2NAME="$U2" perl -pi -e 's/^    user "[^"]*";/    user "$ENV{U2NAME}";/' "$TMP_DIR/karidns.conf"
sed -i.bak 's/program-timeout 500;/program-timeout 501;/' "$TMP_DIR/karidns.conf"; rm -f "$TMP_DIR/karidns.conf.bak"
grep -q "^    user \"$U2\";" "$TMP_DIR/karidns.conf" || bad "M-1: the conf was not edited" "$(head -5 "$TMP_DIR/karidns.conf")"
ctl reload > "$TMP_DIR/ctl.out" 2>&1   # (the manager reads the new file: user is restart-only, the running server keeps its identity)
wait_for 15 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p2.example. | tr ' ' '\\n' | sed -n 's/^starts=//p')\" -gt $S1 ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf -t 5 plugins p2.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ]"
if [ "$(plugin_field p2.example. state)" = up ] && [ "$(plugin_field p2.example. starts)" -gt "$S1" ] && [ "$(field "$(ask info.p2.example.)" uid)" = "$(id -u "$U2")" ]; then
    ok "options { user } edited and reloaded (restart-only): the plugin of that user is still started (the manager checks the identity the server runs as)"
else
    bad "M-1: the plugin was refused by the edited options { user }" "$(ctl plugins p2.example.) | $(grep -i "not started" "$TMP_DIR/karidns.log" | tail -2)"
fi
cp "$TMP_DIR/karidns.conf.keep" "$TMP_DIR/karidns.conf"
ctl reload > "$TMP_DIR/ctl.out" 2>&1
wait_for 15 up_ask info.p2.example.
rm -f "$EV"/daemon.*.pid
[ "$(ask fork.p1.example.)" = "forked" ] || bad "fork before the stop"
wait_for 5 sh -c "ls '$EV'/daemon.*.pid >/dev/null 2>&1"
DD=$(daemon_pid "$U1")
# a tree of processes that keep forking, each in a session of its own (until RLIMIT_NPROC 32 stops it): one pass of a sweep cannot be trusted to find a process that
# forks while it runs, so the sweep goes on until nothing of the user is left (M-2)
wait_for 10 up_ask info.p2.example.
# forkloop is a fork bomb that RLIMIT_NPROC holds: it runs only when the manager says it is not root and the limit is in force (the probe checks it as well and answers
# "refused" otherwise), and it ends by itself 20 s after it starts (CLOCK_MONOTONIC)
INFO2=$(ask info.p2.example.)
if [ "$(field "$INFO2" uid)" != "0" ] && [ "$(field "$INFO2" euid)" != "0" ] && [ "$(field "$INFO2" uid)" = "$(id -u "$U2")" ] && [ "$(field "$INFO2" nproc)" = "32" ]; then
    [ "$(ask forkloop.p2.example.)" = "forked" ] || bad "forkloop before the stop"
else
    bad "forkloop is not run: the plugin is not a non-root user under RLIMIT_NPROC 32" "$INFO2"
fi
NU2=$(id -u "$U2")
wait_for 10 sh -c "[ \$(ps -U $NU2 -o pid= | wc -l) -ge 12 ]"
TREE=$(ps -U "$NU2" -o pid= | wc -l | tr -d ' ')
[ "$TREE" -ge 12 ] && ok "a tree of $TREE processes of $U2 keeps forking" || bad "the fork loop did not grow" "$TREE processes"
SPID=$SERVER_PID
kill -TERM "$SPID"
wait_for 20 gone "$SPID"
if [ -n "$DD" ] && wait_for 10 gone "$DD"; then ok "stopping the server kills the daemon of a plugin"; else bad "the daemon outlived the server" "pid '$DD'"; fi
if wait_for 10 sh -c "[ -z \"\$(ps -U $NU2 -o pid=)\" ]"; then ok "... and every process of the tree that kept forking"; else bad "processes of $U2 are left after the server stopped" "$(ps -U "$NU2" -o pid=,command= | head -5)"; fi
SERVER_PID=""
grep -q "cannot sweep\|the sweep of uid" "$TMP_DIR/karidns.log" && bad "a sweep of a user failed" "$(grep "cannot sweep\|the sweep of uid" "$TMP_DIR/karidns.log" | head -4)" || ok "no sweep of a plugin's user failed in the whole run"

echo "run_program_zone_guarded_test: $PASS ok, $FAILS failed"
[ $FAILS = 0 ]

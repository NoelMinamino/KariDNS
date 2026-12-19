#!/bin/sh
# ==============================================================================
# KariDNS type "program" zones 0.8 A2: program-zone-mode guarded (the default)
#
#   A. karicheck (any user): a program zone without program-user, with the user of options, with a user another plugin has, is an error in guarded mode;
#      free mode and users of their own are accepted; program-max-waiting is 1..16.
#   B. not root: a guarded start is refused, the message names program-zone-mode free; free mode starts.
#   C. root (SKIP otherwise; the plugins need users of their own, from the accounts the host has):
#      1. the start is refused for a plugin that has the user of options, a user another plugin has, no user, or the primary group of the run user
#      2. a guarded plugin sees what the manager made it: its own user, its own session, no new privileges, RLIMIT_NOFILE 64, RLIMIT_NPROC 32,
#         RLIMIT_CORE 0, RLIMIT_AS 2 GiB; karictl plugins and karictl stats show it
#      3. a descendant that setsid()s and forks twice is killed when the plugin is replaced (karictl reload <zone>) and when program-max-failures kills
#         the plugin; the new plugin is not hurt by the sweep of the old one's user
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
    [ -n "$SERVER_PID" ] && kari_kill_tree "$SERVER_PID"
    kari_kill_conf "$TMP_DIR/karidns.conf"
    [ -n "${TMPUSER:-}" ] && pw userdel -n "$TMPUSER" >/dev/null 2>&1
    rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
chmod 755 "$TMP_DIR"

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }
IS_ROOT=0; [ "$(id -u)" = "0" ] && IS_ROOT=1

# the accounts: a run user and plugin users of their own, with different uids and primary groups (SKIP the root part without four)
# (a plugin that is stopped takes every process of its user with it: an account that has a process of another service on this host is not used)
acct() { id -u "$1" >/dev/null 2>&1 && [ "$(id -u "$1")" != 0 ] && [ "$(id -g "$1")" != 0 ] && [ -z "$(ps -U "$1" -o pid= 2>/dev/null)" ]; }
RUNU=""; PU=""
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
U1=${1:-}; U2=${2:-}; U3=${3:-}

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
    kc free "options { user \"$RUNU\"; allow-program-zones yes; program-zone-mode free; }; zone \"a.test\" { type program; program \"/bin/sh\"; }; zone \"b.test\" { type program; program \"/bin/sh\"; program-user \"$RUNU\"; };"
    [ $KCRC = 0 ] && ok "free: the 0.7 rules (no program-user, the user of options) are accepted" || bad "free: the 0.7 rules" "$(cat "$W/free.out")"
else
    echo "  (SKIP: fewer than three distinct accounts for the karicheck part)"
fi
for v in 0 17; do
    kc "wait$v" "options { allow-program-zones yes; program-zone-mode free; }; zone \"a.test\" { type program; program \"/bin/sh\"; program-max-waiting $v; };"
    [ $KCRC = 1 ] && ok "program-max-waiting $v is refused (1..16)" || bad "program-max-waiting $v" "$(cat "$W/wait$v.out")"
done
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
    i=0; while [ $i -lt 60 ] && kari_alive $BPID; do sleep 0.2; i=$((i + 1)); done
    if kari_alive $BPID; then bad "guarded, not root: the server refused to start" "$(cat "$TMP_DIR/b.log" | tail -5)"; kari_kill_tree $BPID
    else ok "guarded, not root: the server did not start"; fi
    grep -q "program-zone-mode guarded needs karidns started as root" "$TMP_DIR/b.log" && grep -q "program-zone-mode free;" "$TMP_DIR/b.log" && ok "... and says why, and what to use instead" || bad "the message of the refused start" "$(tail -5 "$TMP_DIR/b.log")"
    sed 's/allow-program-zones yes;/allow-program-zones yes; program-zone-mode free;/' "$TMP_DIR/b.conf" > "$TMP_DIR/b2.conf"
    "$KARIDNS" -f "$TMP_DIR/b2.conf" > "$TMP_DIR/b2.log" 2>&1 &
    BPID=$!
    sleep 2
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
ask() { "$DAG" @127.0.0.1 -p "$PORT" "$1" "${2:-TXT}" +short +nohexdump +time=2 +tries=1 2>/dev/null | head -1 | tr -d '"'; }
wait_for() {   # wait_for SECONDS COMMAND...: until COMMAND succeeds
    _s=$1; shift
    _i=0
    while [ $_i -lt $((_s * 5)) ]; do "$@" && return 0; sleep 0.2; _i=$((_i + 1)); done
    return 1
}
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
# the primary group of the run user: a temporary account (removed at the end)
if command -v pw >/dev/null 2>&1; then
    TMPUSER=karidnsgt$$
    TMPUID=$((61000 + $$ % 1000))
    while id "$TMPUID" >/dev/null 2>&1; do TMPUID=$((TMPUID + 1)); done
    if pw useradd -n "$TMPUSER" -u "$TMPUID" -g "$RUNG" -s /usr/sbin/nologin -d /nonexistent -c "karidns test" >/dev/null 2>&1; then
        refused "the primary group of the run user" "$(zone_conf a.example "$TMPUSER" "")" "has the primary group of options"
        pw userdel -n "$TMPUSER" >/dev/null 2>&1; TMPUSER=""
    else
        echo "  (SKIP: pw useradd failed)"; TMPUSER=""
    fi
fi

echo "== C2. what the manager made of the plugin"
MPID=""
printf 'ok.fwd.example A 60 192.0.2.78\n' > "$TMP_DIR/upstream.data"
perl "$MOCK" --port "$MPORT" --data "$TMP_DIR/upstream.data" > "$TMP_DIR/mock.log" 2>&1 &
MOCK_PID=$!
ZONES="$(zone_conf p1.example "$U1" 'program-timeout 1000; program-max-failures 2;')
$(zone_conf p2.example "$U2" 'program-timeout 500; program-max-failures 2;')
$(zone_conf hang.example "$U3" 'program-timeout 3000; program-max-waiting 2;')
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
ctl stats -f json 2>/dev/null | perl -MJSON::PP -e 'local $/; my $d = JSON::PP->new->decode(<STDIN>); my $p = $d->{server}{plugins} || $d->{plugins}; exit(($p && @$p == 3 && $p->[0]{zone}) ? 0 : 1)' 2>/dev/null && ok "karictl stats -f json: the plugins" || echo "  (note: the JSON check is skipped or its layout differs)"
grep -q "program-zone-mode guarded" "$TMP_DIR/karidns.log" && ok "the log: N program zone(s) enabled (program-zone-mode guarded)" || bad "the INFO line of guarded mode" "$(grep -i plugin "$TMP_DIR/karidns.log" | head -3)"
grep -q "TEST-ONLY" "$TMP_DIR/karidns.log" && bad "the log still says TEST-ONLY" || ok "the log does not say TEST-ONLY"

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
wait_for 10 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p2.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p2.example. | tr ' ' '\\n' | sed -n 's/^pid=//p')\" != '$OLDP' ]"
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
"$DAG" @127.0.0.1 -p "$PORT" hang.p2.example. TXT +short +nohexdump +time=2 +tries=1 >/dev/null 2>&1
"$DAG" @127.0.0.1 -p "$PORT" hang.p2.example. TXT +short +nohexdump +time=2 +tries=1 >/dev/null 2>&1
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
sleep 0.3
t0=$(perl -MTime::HiRes=time -e 'print time')
A1=$(ask info.p1.example.)
A2=$(ask info.p2.example.)
AF=$("$DAG" @127.0.0.1 -p "$PORT" ok.fwd.example. A +short +nohexdump +time=2 +tries=1 2>/dev/null | head -1)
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
sleep 1
W=$(grep -c "zone 'hang.example.' (view .*): [0-9]* queries dropped since the last report" "$TMP_DIR/karidns.log")
[ "$W" = 1 ] && ok "one WARNING names the zone ($(grep "queries dropped since" "$TMP_DIR/karidns.log" | sed 's/.*\] //' | head -1 | cut -c1-120))" || bad "the cap WARNING appears $W times (once a minute at most)" "$(grep "dropped since" "$TMP_DIR/karidns.log" | head -3)"
# the plugin is alive; once its three seconds are over it is asked again (and times out again): the other zones are not hurt
sleep 3.5
[ -n "$(ask info.p1.example.)" ] && ok "after the timeouts p1 still answers" || bad "p1 after the hang"
ctl plugins hang.example. | grep -q "failures=[1-9]" && ok "the hung plugin's timeouts and failures are counted" || bad "failures of hang.example." "$(ctl plugins hang.example.)"

echo "== C5. a reload to free, a reload back"
write_conf "program-zone-mode free;" "$ZONES"
ctl reload > "$TMP_DIR/ctl.out" 2>&1
if wait_for 20 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p1.example. | tr ' ' '\\n' | sed -n 's/^mode=//p')\" = free ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p1.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ]"; then
    ok "a reload to program-zone-mode free replaces the plugins (mode=free)"
else bad "reload to free" "$(ctl plugins)"; fi
grep -q "program-zone-mode free: 3 plugin(s) run unconfined with the authority of user '$RUNU'" "$TMP_DIR/karidns.log" && ok "the WARNING of free mode was logged when the reload made it the mode" || bad "the WARNING of free mode" "$(grep -i "program zone\|unconfined" "$TMP_DIR/karidns.log" | tail -3)"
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
wait_for 25 sh -c "[ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p1.example. | tr ' ' '\\n' | sed -n 's/^mode=//p')\" = guarded ] && [ \"\$($KARICTL -f $TMP_DIR/karictl.conf plugins p1.example. | tr ' ' '\\n' | sed -n 's/^state=//p')\" = up ]" && ok "a reload back to guarded with a user for each plugin: the plugins are guarded again" || bad "reload back to guarded" "$(ctl plugins)"
wait_for 10 up_ask info.p1.example.
rm -f "$EV"/daemon.*.pid
[ "$(ask fork.p1.example.)" = "forked" ] || bad "fork before the stop"
wait_for 5 sh -c "ls '$EV'/daemon.*.pid >/dev/null 2>&1"
DD=$(daemon_pid "$U1")
SPID=$SERVER_PID
kill -TERM "$SPID"
wait_for 20 gone "$SPID"
if [ -n "$DD" ] && wait_for 10 gone "$DD"; then ok "stopping the server kills the daemon of a plugin"; else bad "the daemon outlived the server" "pid '$DD'"; fi
SERVER_PID=""
grep -q "cannot sweep" "$TMP_DIR/karidns.log" && bad "a sweep of a user failed" "$(grep "cannot sweep" "$TMP_DIR/karidns.log" | head -3)" || ok "no sweep of a plugin's user failed in the whole run"

echo "run_program_zone_guarded_test: $PASS ok, $FAILS failed"
[ $FAILS = 0 ]

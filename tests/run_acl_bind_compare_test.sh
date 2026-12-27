#!/bin/sh
# run_acl_bind_compare_test.sh - address match lists by chance: KariDNS and named of BIND 9.20 get the same ones (match-clients, match-destinations, allow-query, allow-query-on, allow-transfer; options, view
# and zone; addresses, prefixes, any, none, keys, "!", nested and named lists) and the same questions, over IPv4 and IPv6, unsigned and with two keys.  Each must decide as acl_bind_compare.pl says: KariDNS as the
# manual (the first match), named as its source; these two readings differ only where named turns the sign of a prefix that was in its table before (bind_list() there).
# SEED=n ROUNDS=n ZONES=n: other lists, more of them.  Without named: SKIP.  About 2 s a round.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
ROOT="$DIR/.."
KARIDNS="${KARIDNS:-$ROOT/karidns}"; DAG="${DAG:-$ROOT/dag}"
NAMED=${NAMED:-$(PATH=$PATH:/usr/local/sbin:/usr/sbin command -v named 2>/dev/null)}
[ -n "$NAMED" ] && "$NAMED" -v 2>/dev/null | grep -q '^BIND 9\.20\.' || { echo "SKIP: named of BIND 9.20 is not installed"; exit 0; }
[ -x "$KARIDNS" ] && [ -x "$DAG" ] || kari_make -C "$ROOT" karidns dag >/dev/null || exit 1
W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-aclcmp.XXXXXX")" || exit 1
chmod 755 "$W"; PIDS=""; FAILS=0
cleanup() { kari_kill_tree $PIDS; rm -rf "${W:?}"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
USER_OPT=""; [ "$(id -u)" -ne 0 ] || USER_OPT='user "nobody"; group "nobody";'
P=$(kari_port 0 $((31000 + $$ % 3000))); Q=$(kari_port 1 $((34100 + $$ % 3000)))
SEED=${SEED:-1}; ROUNDS=${ROUNDS:-20}; ZONES=${ZONES:-60}
# up PORT LOG [WORDS]: any answer but SERVFAIL (the lists decide what it is; a server that still reads its zones says SERVFAIL), and WORDS in its log: named answers before it has read every zone
up() { _i=0; while [ $_i -lt 100 ]; do "$DAG" @127.0.0.1 -p "$1" up.test SOA +time=1 +tries=1 2>/dev/null | grep 'status:' | grep -qv SERVFAIL && grep -q -- "${3:-}" "$2" && return 0; sleep 0.1; _i=$((_i + 1)); done; echo "no server on port $1:"; tail -5 "$2"; return 1; }
r=0
while [ $r -lt "$ROUNDS" ]; do
    s=$((SEED + r)); r=$((r + 1))
    perl "$DIR/acl_bind_compare.pl" conf "$W" "$s" "$ZONES" "$P" "$Q" "$USER_OPT" || exit 1
    chmod 644 "$W"/*
    "$KARIDNS" -f "$W/k.conf" > "$W/k.log" 2>&1 & K=$!
    "$NAMED" -g -c "$W/n.conf" > "$W/n.log" 2>&1 & N=$!
    PIDS="$K $N"
    if up "$P" "$W/k.log" && up "$Q" "$W/n.log" "all zones loaded"; then
        perl "$DIR/acl_bind_compare.pl" ask "$W" "$P" "$Q" > "$W/out"; rc=$?
        [ $rc -eq 0 ] && echo "PASS: seed $s: $(tail -1 "$W/out")" || { FAILS=$((FAILS + 1)); echo "FAIL: seed $s: $(tail -1 "$W/out")"; head -"${SHOW:-5}" "$W/out"; }
        [ $rc -eq 0 ] || [ -z "${KEEP:-}" ] || cp "$W/k.conf" "$KEEP/seed$s.conf"
    else FAILS=$((FAILS + 1)); echo "FAIL: seed $s: a server did not start"; fi
    kill "$K" "$N" 2>/dev/null; wait "$K" "$N" 2>/dev/null; PIDS=""
done
[ "$FAILS" -eq 0 ] && { echo "run_acl_bind_compare_test: all passed"; exit 0; }
echo "run_acl_bind_compare_test: $FAILS failed"; exit 1

#!/bin/sh
# run_upgrade_files_test.sh - the upgrade from the previous release with zone files: a primary and a secondary of that release, the same files served
# by this tree, the two mixed in both directions, and the way back.
#
# Needs a built tree of the previous release: KARI_OLD_TREE=/path (karidns, karictl there); SKIP (exit 0) without it.  New: the programs of this tree.
# The answers (AXFR of every zone, from the primary and from the secondary) must be the same at every step, the secondary must serve its zones from its
# zone store after the upgrade without a new transfer and also while the primary is down, and NOTIFY / IXFR must work between a new and an old server.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/tests/lib_proc.sh"

OLD=${KARI_OLD_TREE:-}
NEW=$ROOT
DAG=${DAG:-$ROOT/dag}
[ -n "$OLD" ] || { echo "SKIP: set KARI_OLD_TREE to a built tree of the previous release"; exit 0; }
for b in "$OLD/karidns" "$OLD/karictl" "$NEW/karidns" "$NEW/karictl" "$DAG"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_upg_f.XXXXXX") || exit 1
chmod 755 "$T"
P_PID=""; S_PID=""
cleanup() {
    for p in $P_PID $S_PID; do kari_kill_tree "$p"; done
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
trap cleanup EXIT
trap "exit 130" INT TERM

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

PPORT=$(kari_port 0 $((21000 + $$ % 20000)))
SPORT=$(kari_port 1 $((PPORT + 1)))
# m1.test is a member of the catalog; 0.7 transfers a member on only with an allow-transfer that its primary sent
# key.test is transferred with a TSIG key alone, also from the secondary (the allow-transfer that its primary sent)
ZONES="ex.test key.test cat.test m1.test"
KEY="c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI="
mkdir "$T/p" "$T/s"
# a server that is started as root must drop to a user; the zone store of the secondary is that user's (the control sockets stay in root's directories)
USERLINE=""
if [ "$(id -u)" = 0 ]; then USERLINE='user "nobody"; group "nobody";'; mkdir "$T/s/store"; chmod 700 "$T/s/store"; chown nobody "$T/s/store"; fi

zone_file() {   # zone_file ORIGIN SERIAL
    printf '$ORIGIN %s.\n$TTL 300\n@ IN SOA ns1 h %s 3600 600 86400 30\n@ IN NS ns1\nns1 IN A 192.0.2.1\n' "$1" "$2"
}
ex_zone() {     # ex_zone SERIAL: the records of the last serial stay, one new record for each
    zone_file ex.test "$1"
    printf 'www IN A 192.0.2.10\nwww IN AAAA 2001:db8::10\n*.wild IN TXT "w"\nsub IN NS ns.sub\nns.sub IN A 192.0.2.20\n_s._tcp IN SRV 1 2 53 www\n'
    _i=2; while [ "$_i" -le "$1" ]; do printf 'r%d IN A 192.0.2.%d\n' "$_i" "$_i"; _i=$((_i + 1)); done
}
key_zone() { zone_file key.test "$1"; printf 'www IN A 192.0.2.%d\n' "$1"; }
ex_zone 1 > "$T/p/ex.zone"; key_zone 1 > "$T/p/key.zone"
{ zone_file cat.test 1; printf 'version IN TXT "2"\nabc.zones IN PTR m1.test.\n'; } > "$T/p/cat.zone"
zone_file m1.test 1 > "$T/p/m1.zone"

cat > "$T/p/k.conf" <<EOF
key "k" { algorithm hmac-sha256; secret "$KEY"; };
options { directory "$T/p"; listen-on port $PPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; $USERLINE allow-transfer { 127.0.0.1; };
    notify explicit; also-notify { 127.0.0.1 port $SPORT; }; notify-delay 0; };
control-channel { socket "$T/p/ctl"; secret "dXBncmFkZXVwZ3JhZGV1cGdyYWRldXBncmFkZXVwZ3I="; };
zone "ex.test" { type primary; file "ex.zone"; };
zone "key.test" { type primary; file "key.zone"; allow-transfer { key "k"; }; also-notify { 127.0.0.1 port $SPORT key "k"; }; };
zone "cat.test" { type primary; file "cat.zone"; };
zone "m1.test" { type primary; file "m1.zone"; allow-transfer { 127.0.0.1; }; };
EOF
cat > "$T/s/k.conf" <<EOF
key "k" { algorithm hmac-sha256; secret "$KEY"; };
options { directory "$T/s"; listen-on port $SPORT { 127.0.0.1; }; listen-on-v6 { none; }; pid-file "none"; $USERLINE allow-transfer { 127.0.0.1; };
    zone-store "$T/s/store"; catalog-zones { zone "cat.test"; }; };
zone "ex.test" { type secondary; primaries { 127.0.0.1 port $PPORT; }; };
zone "key.test" { type secondary; primaries { 127.0.0.1 port $PPORT key "k"; }; };
zone "cat.test" { type secondary; primaries { 127.0.0.1 port $PPORT; }; };
EOF
printf 'socket "%s";\nkey "karictl" { algorithm "hmac-sha256"; secret "dXBncmFkZXVwZ3JhZGV1cGdyYWRldXBncmFkZXVwZ3I="; };\n' "$T/p/ctl" > "$T/p/karictl.conf"
chmod 600 "$T/p/karictl.conf"

soa() { "$DAG" -r @127.0.0.1 -p "$1" "$2" SOA +short +norecurse +nohexdump +time=2 +tries=1 2>/dev/null | awk 'NF >= 7 { print $3; exit }'; }
wait_serial() {     # wait_serial PORT ZONE SERIAL
    _i=0
    while [ "$_i" -lt 300 ]; do [ "$(soa "$1" "$2")" = "$3" ] && return 0; sleep 0.1; _i=$((_i + 1)); done
    return 1
}
start_p() { "$1/karidns" -f -c "$T/p/k.conf" > "$T/p/log" 2>&1 & P_PID=$!; }
start_s() { "$1/karidns" -f -c "$T/s/k.conf" > "$T/s/log" 2>&1 & S_PID=$!; }
stop() {            # stop PID
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null
    _i=0; while [ "$_i" -lt 300 ] && kari_alive "$1"; do sleep 0.1; _i=$((_i + 1)); done
    if kari_alive "$1"; then bad "the server $1 did not stop"; kari_kill_tree "$1"; fi
    wait "$1" 2>/dev/null
}
stop_p() { stop "$P_PID"; P_PID=""; }
stop_s() { stop "$S_PID"; S_PID=""; }
up() {              # up SERIAL LABEL (the serial of ex.test and key.test): both servers answer for every zone
    for z in $ZONES; do
        _n=1; case $z in ex.test|key.test) _n=$1 ;; esac
        for port in ${P_PID:+$PPORT} $SPORT; do
            wait_serial "$port" "$z" "$_n" || { bad "$2: no serial $_n of $z on port $port" "$(tail -8 "$T/s/log")"; return 1; }
        done
    done
    return 0
}
dump() {            # dump PORT: the records of every zone
    for z in $ZONES; do
        _y=""; [ "$z" = key.test ] && _y="-y hmac-sha256:k:$KEY"
        "$DAG" -r @127.0.0.1 -p "$1" $_y "$z" AXFR +noall +answer +nohexdump +time=5 2>/dev/null | awk '$3 == "IN" { $1 = $1; print }' | LC_ALL=C sort
    done
}
same() {            # same LABEL WANT GOT
    if [ -s "$2" ] && cmp -s "$2" "$3"; then ok "$1"; else bad "$1" "$(diff "$2" "$3")"; fi
}
restored() {        # the secondary read its copies from the store (the catalog member after its catalog) and asked for no transfer
    if grep -q "secondaries: 3 restored" "$T/s/log" && ! grep -q "Successfully transferred" "$T/s/log"; then ok "$1"; else bad "$1" "$(grep -E 'secondaries:|transferred' "$T/s/log")"; fi
}
reload_p() {        # reload_p BUILD SERIAL
    ex_zone "$2" > "$T/p/ex.zone"; key_zone "$2" > "$T/p/key.zone"
    for z in ex.test key.test; do "$1/karictl" -c "$T/p/karictl.conf" reload $z > "$T/p/ctl.out" 2>&1 || bad "reload of $z, serial $2" "$(cat "$T/p/ctl.out")"; done
}

echo "-- the previous release: primary and secondary"
start_p "$OLD"; start_s "$OLD"
up 1 "old pair" || exit 1
reload_p "$OLD" 2
up 2 "old pair, serial 2" || exit 1
dump "$PPORT" > "$T/old.p"; dump "$SPORT" > "$T/old.s"
same "the old secondary holds what the old primary holds" "$T/old.p" "$T/old.s"
stop_s; stop_p

echo "-- the upgrade: this tree on the same files"
start_p "$NEW"; start_s "$NEW"
if up 2 "new pair"; then
    dump "$PPORT" > "$T/new.p"; dump "$SPORT" > "$T/new.s"
    same "the new primary answers as the old one" "$T/old.p" "$T/new.p"
    same "the new secondary answers as the old one" "$T/old.s" "$T/new.s"
    restored "the new secondary serves the copies of the old store, without a transfer"
fi
stop_p
dump "$SPORT" > "$T/alone"
same "the new secondary answers while the primary is down" "$T/old.s" "$T/alone"
stop_s

echo "-- new primary, old secondary"
start_p "$NEW"; start_s "$OLD"
if up 2 "new primary, old secondary"; then
    reload_p "$NEW" 3
    if up 3 "new primary, old secondary, after a change"; then
        dump "$PPORT" > "$T/m1.p"; dump "$SPORT" > "$T/m1.s"
        same "NOTIFY and the transfer from a new primary to an old secondary" "$T/m1.p" "$T/m1.s"
    fi
fi
stop_s; stop_p

echo "-- old primary, new secondary"
start_p "$OLD"; start_s "$NEW"
if up 3 "old primary, new secondary"; then
    reload_p "$OLD" 4
    if up 4 "old primary, new secondary, after a change"; then
        dump "$PPORT" > "$T/m2.p"; dump "$SPORT" > "$T/m2.s"
        same "NOTIFY and the transfer from an old primary to a new secondary" "$T/m2.p" "$T/m2.s"
    fi
fi
stop_s; stop_p

echo "-- the way back: the previous release on the files and the store this tree has used"
start_p "$OLD"; start_s "$OLD"
if up 4 "back to the old pair"; then
    dump "$PPORT" > "$T/back.p"; dump "$SPORT" > "$T/back.s"
    same "the old primary answers as before" "$T/m2.p" "$T/back.p"
    same "the old secondary answers as before" "$T/m2.s" "$T/back.s"
    restored "the old secondary serves the copies of the store the new one wrote"
fi
stop_s; stop_p

echo
echo "=== run_upgrade_files_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

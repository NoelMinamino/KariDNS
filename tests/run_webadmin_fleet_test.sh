#!/bin/sh
# run_webadmin_fleet_test.sh - the WebAdmin without a database (mode = stateless; docs/karidns-api.md, "STATELESS MODE") with the real karidns-ctrl and two real servers: `a` has zone
# files, a secondary and a database (SQLite3), `b` has zone files.  webadmin/test/e2e/fleet.mjs is the browser's side of it, over HTTP, and root at the terminal of karictl.
#   1  enrollment: the fingerprints, an approval after karidns-ctrl has ended, an answer that is lost before and after the approval, root says no, the window is closed; the code is in no
#      log, argument or file
#   2  the state of the servers, and every action, with the rights that each server gives; a reload that ends the own session; a loader that is slow, and one that does not answer
#   3  a new key of a server with three copies of the list, a peer that is revoked, a host with another key
# KARI_FLEET_REMOTE=DIR, by hand and not in the suite: the WebAdmin and karidns-ctrl are on another host, for example the client on Linux.  The servers of this script listen on
# KARI_FLEET_ADDR for them (UDP; the DNS stays on 127.0.0.1); DIR/url is the address of that service as this host reaches it, and DIR/admin.txt what its --create-admin printed.  What
# only the host of the service can show is left out.  Then root answers for the command line there: DIR/cli has the address and the code of an enrollment, and the files that
# somebody makes in DIR say what comes next (rotate, finish, end; webadmin/test/e2e/fleet.mjs).
# KARI_FLEET_GUI=1 (run_webadmin_fleet_gui_test.sh) runs webadmin/test/e2e/gui_fleet.mjs in its place: the page of this mode in Firefox.
# KEEP=1 keeps the work directory.
# SKIP (exit 0, with the reason) without node 22.13, FreeBSD, root, or an OpenSSL with ML-KEM.  About 5 minutes: an enrollment waits 15 s for root, a reload 30 s for the loader.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
. "$DIR/lib_proc.sh"
. "$DIR/lib_ctrl.sh"
ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; NODE=${NODE:-node}
command -v "$NODE" > /dev/null 2>&1 || { echo "SKIP: node is not installed"; exit 0; }
"$NODE" -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 13) ? 0 : 1)' || { echo "SKIP: node 22.13 or newer is needed"; exit 0; }
NODE=$(command -v "$NODE")
ctrl_need
T="$(mktemp -d "${TMPDIR:-/tmp}/karidns-fleet.XXXXXX")"; chmod 755 "$T"
ok() { echo "  [ OK ] $1"; }
bad() { FAILS=1; echo "  [FAIL] $1"; }
GUI_MEM=""
if [ -n "${KARI_FLEET_GUI:-}" ]; then
    . "$DIR/lib_webadmin_gui.sh"
    gui_browser_check || { rm -rf "$T"; exit 0; }
fi
REMOTE=${KARI_FLEET_REMOTE:-}; ADDR=${KARI_FLEET_ADDR:-127.0.0.1}
[ -z "$REMOTE" ] || { [ -s "$REMOTE/url" ] && [ -s "$REMOTE/admin.txt" ]; } || { echo "FAIL: $REMOTE needs the files url and admin.txt"; rm -rf "$T"; exit 1; }
PIDS=""; WEB=""; FAILS=1
cleanup() {
    trap '' INT TERM
    [ -n "$GUI_MEM" ] && kill "$GUI_MEM" 2>/dev/null
    if [ -n "$WEB" ]; then
        kill -TERM "$(cat "$T/web/pid" 2>/dev/null)" 2>/dev/null; wait "$WEB" 2>/dev/null
        # (the port is free again, or the service has not ended)
        _i=0; while ! port_free && [ $_i -lt 50 ]; do sleep 0.1; _i=$((_i + 1)); done
        port_free || { echo "FAIL: port $HP is still taken: the service (PID $(cat "$T/web/pid" 2>/dev/null)) has not ended"; kill -KILL "$(cat "$T/web/pid" 2>/dev/null)" 2>/dev/null; FAILS=1; }
    fi
    for _p in $PIDS; do kari_kill_tree "$_p"; done
    if [ "$FAILS" -ne 0 ]; then for _s in a b; do echo "--- s.log of $_s (tail)"; tail -15 "$T/$_s/s.log" 2>/dev/null; done; echo "--- the service (tail)"; tail -15 "$T/web.log" 2>/dev/null; fi
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
    [ "$FAILS" -eq 0 ] || exit 1
}
port_free() { "$NODE" -e 'require("net").createServer().on("error", () => process.exit(1)).listen(Number(process.argv[1]), "127.0.0.1", () => process.exit(0))' "$HP"; }
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

zone() { printf '$ORIGIN %s.\n$TTL 300\n@ SOA ns1 h %s 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2.%s\n' "$1" "$2" "${3:-80}"; }
# server NAME PORTS CEILING OPTIONS ZONES: a server in $T/NAME, started; $PORTS: the number of its first port in the window of this test
server() {
    TMPDIR=$T ctrl_setup; mv "$W" "$T/$1"; W=$T/$1
    P=$(kari_port "$2" $((16950 + $2))); CP=$(kari_port $(($2 + 1)) $((16951 + $2)))
    printf 'key "karictl" { algorithm hmac-sha256; secret "%s"; };\nsocket "%s/ctl.sock";\nadmin-socket "%s/run/adm.sock";\n' "$CSEC" "$W" "$W" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 1; notify no; $(echo "$4" | sed "s|@W|$W|g")
  remote-control {
    listen-on port $CP { $ADDR; };
    permissions-ceiling { $3 };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
  };
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
$(echo "$5" | sed "s|@W|$W|g")
EOC
    zone files.test 1 > "$W/files.zone"; zone other.test 5 > "$W/other.zone"; zone copied.test 7 > "$W/copied.zone"
    ctrl_start || { echo "FAIL: server $1 does not start"; tail -8 "$W/s.log"; exit 1; }
    PIDS="$PIDS $PID"; echo "$PID" > "$W/pid"; echo "$ADDR:$CP" > "$W/addr"
}
FILES='zone "files.test" { type master; file "@W/files.zone"; }; zone "other.test" { type master; file "@W/other.zone"; };'
ALL="read; reload; reload-zone; reconfig; notify; retransfer; rollback;"
DB="zone-store none;"; HAVE_DB=0
if command -v sqlite3 > /dev/null 2>&1 && [ -x "$LOADER" ] && "$LOADER" --drivers | grep -qx sqlite3; then
    HAVE_DB=1; mkdir "$T/db"; cp "$LOADER" "$T/karidns-dbloader"; chown 0:0 "$T/karidns-dbloader"; chmod 755 "$T/karidns-dbloader"
    sqlite3 "$T/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" > /dev/null; sqlite3 "$T/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"
    for z in db1 db2 db3; do sqlite3 "$T/db/z.db" "INSERT INTO domains (name, type) VALUES ('$z.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.$z.test h.$z.test 10 3600 600 86400 60', 300 FROM domains WHERE name = '$z.test'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'NS', 'ns1.$z.test', 300 FROM domains WHERE name = '$z.test'; INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, 'ns1.' || name, 'A', '192.0.2.1', 300 FROM domains WHERE name = '$z.test';"; done
    chown -R nobody "$T/db"; chmod 600 "$T/db/z.db"*
    DB="database { driver sqlite3; database-file \"$T/db/z.db\"; loader-user \"nobody\"; loader-path \"$T/karidns-dbloader\"; store \"@W/store\"; };"
else echo "(SKIP: a server with a database needs sqlite3 and karidns-dbloader with its driver)"; fi
server b 1 "$ALL" "zone-store none;" "$FILES zone \"copied.test\" { type master; file \"@W/copied.zone\"; allow-transfer { any; }; };"
BP=$P
# (one secondary has its zone from b, the other one is refused there)
server a 3 "$ALL" "$DB" "$FILES zone \"copied.test\" { type secondary; masters { 127.0.0.1 port $BP; }; }; zone \"never.test\" { type secondary; masters { 127.0.0.1 port $BP; }; };"
[ $HAVE_DB = 0 ] || kari_wait_log "$T/a/s.log" "\[DB\] initial load complete" 30 || { echo "FAIL: the database of server a"; exit 1; }

if [ -n "$REMOTE" ]; then
    cp "$REMOTE/admin.txt" "$T/admin.txt"
    env FLEET_DIR="$T" FLEET_REMOTE="$REMOTE" FLEET_URL="$(cat "$REMOTE/url")" KARICTL="$KARICTL" HAVE_DB="$HAVE_DB" "$NODE" "$ROOT/webadmin/test/e2e/fleet.mjs" && FAILS=0
    [ "$FAILS" -eq 0 ] && { echo "PASS: run_webadmin_fleet_test, with a service on another host"; exit 0; }
    echo "FAIL: run_webadmin_fleet_test, with a service on another host"; exit 1
fi

# the service, as nobody, with a copy of the program that this user can read
mkdir "$T/web"; chown nobody "$T/web"; cp "$CTRLBIN" "$T/karidns-ctrl"; chmod 755 "$T/karidns-ctrl"
cp -R "$ROOT/webadmin" "$ROOT/node" "$ROOT/include" "$T/" 2>/dev/null; chmod -R a+rX "$T/webadmin" "$T/node"
HP=$(kari_port 5 16955)
cat > "$T/w.conf" <<EOC
mode = stateless
listen = 127.0.0.1:$HP
public-origin = http://127.0.0.1:$HP
require-totp = none
seal-key-file = $T/web/seal.key
karidns-ctrl = $T/karidns-ctrl
ctrl-state-dir = $T/web/ctrl
rate-login = 600
rate-api = 6000
rate-write = 6000
rate-reload = 600
EOC
chmod 644 "$T/w.conf"
as_nobody "'$NODE' '$T/webadmin/bin/karidns-webadmin.js' -c '$T/w.conf' --create-admin alice" > "$T/admin.txt" 2>&1 || { echo "FAIL: --create-admin: $(cat "$T/admin.txt")"; exit 1; }
# (su(1) stays as the parent, and does not hand a signal on: the service has its own PID in web/pid)
su -m nobody -c "echo \$\$ > '$T/web/pid'; cd / && exec '$NODE' '$T/webadmin/bin/karidns-webadmin.js' -c '$T/w.conf'" > "$T/web.log" 2>&1 & WEB=$!
kari_wait_log "$T/web.log" "started (stateless" 20 || { echo "FAIL: the service does not start: $(cat "$T/web.log")"; exit 1; }

if [ -n "${KARI_FLEET_GUI:-}" ]; then
    GUI_DPORT=$(kari_port 6 16956)
    gui_run_driver fleet "$T/gui" "$ROOT/webadmin/test/e2e/gui_fleet.mjs" FLEET_DIR="$T" FLEET_URL="http://127.0.0.1:$HP" KARICTL="$KARICTL" HAVE_DB="$HAVE_DB" ${GUI_SHOTS:+GUI_SHOTS="$GUI_SHOTS"}
    [ "$GUI_RC" = 3 ] && { FAILS=0; exit 0; }
    [ "$GUI_RC" = 0 ] && [ ! -f "$T/gui/mem.cap" ] && FAILS=0
    N=run_webadmin_fleet_gui_test
else
    env FLEET_DIR="$T" FLEET_URL="http://127.0.0.1:$HP" KARICTL="$KARICTL" HAVE_DB="$HAVE_DB" "$NODE" "$ROOT/webadmin/test/e2e/fleet.mjs" && FAILS=0
    N=run_webadmin_fleet_test
fi
[ "$FAILS" -eq 0 ] && { echo "PASS: $N"; exit 0; }
echo "FAIL: $N"; exit 1

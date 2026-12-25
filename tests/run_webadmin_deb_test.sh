#!/bin/sh
# run_webadmin_deb_test.sh - the Debian packages karidns-tools and karidns-webadmin (packaging/linux/build_webadmin_deb.sh): installed, run, upgraded, removed, purged.
#
#   KARIDNS_DEB_TEST=1 sh tests/run_webadmin_deb_test.sh DIR      # as root; DIR holds the two .deb files
#
# It installs packages, makes a user, writes /etc/karidns and /etc/hosts, and removes its packages again, so it is for a THROW-AWAY Ubuntu or Debian system
# (a container that has booted systemd: tests/run_webadmin_deb_container.sh), and runs only when KARIDNS_DEB_TEST=1 says so.
# KARIDNS_DEB_NODE says where Node.js comes from, as docs/karidns-webadmin.md tells for the system: tarball (default), archive (the system's own nodejs, which
# apt installs with karidns-webadmin) or nodesource.  For tarball and nodesource the commands of the manual are run as they are written there; with
# nodesource (Debian 13) the tarball ones are run first too.  They download from nodejs.org, GitHub and NodeSource.
#
# 1. the packages: names, dependencies, files, modes and owners, no test file, the web interface of the repository, no path of the FreeBSD package;
# 2. the installation: refused without Node.js >= 22.13, then with it (not with KARIDNS_DEB_NODE=archive, where apt installs it by itself); the service is
#    neither enabled nor started; the user, the state directory, the programs, `karicheck db` without a loader;
# 3. SQLite3: --check, --create-admin, the service under systemd (the user, no capability, what it can write), a login over HTTP, a zone made through
#    the API, reload, a UNIX socket, a second start after a crash;
# 4. PostgreSQL over TCP with sslmode=verify-full (as with a database on another host), when postgres is installed: the same with the API and the check role;
# 5. mode = stateless: the sign-in with the operator file; when DIR holds the package karidns-ctrl too: apt refuses it where OpenSSL is older than 3.5, elsewhere
#    it is installed, --check is silent about it, and it passes its self-test and makes its key under the unit of the service;
# 6. upgrade (the edited configuration stays, a running service is restarted), remove (configuration and state stay), purge (both go; the files the
#    administrator made in /etc/karidns stay).
# SKIP, with the reason, for the parts that need a running systemd or postgres; KARIDNS_TEST_REQUIRE=1 makes that a failure.
set -u
{ [ "${KARIDNS_DEB_TEST:-}" = 1 ] && [ "$(id -u)" = 0 ]; } || { echo "SKIP: only as root in a throw-away Ubuntu or Debian system (KARIDNS_DEB_TEST=1)"; exit 0; }
[ $# -eq 1 ] || { echo "usage: run_webadmin_deb_test.sh DIR" >&2; exit 2; }
DIR=$(cd "$1" && pwd) || exit 2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
umask 022
export DEBIAN_FRONTEND=noninteractive

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; if [ $# -ge 2 ]; then printf '%s\n' "$2" | sed 's/^/         /' | head -30; fi; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')"; fi; }
has() { if printf '%s\n' "$2" | grep -Eq -- "$3"; then ok "$1"; else bad "$1 (no /$3/)" "$2"; fi; }
skip() { echo "SKIP: $1"; if [ "${KARIDNS_TEST_REQUIRE:-0}" = 1 ]; then bad "a part was skipped (KARIDNS_TEST_REQUIRE=1)"; fi; }
done_() { echo; echo "=== run_webadmin_deb_test: $FAILS failed, $PASS passed ==="; [ "$FAILS" = 0 ]; exit $?; }

ARCH=$(dpkg --print-architecture)
TOOLS=$(ls "$DIR"/karidns-tools_*_"$ARCH".deb 2> /dev/null | head -1)
WEB=$(ls "$DIR"/karidns-webadmin_*_"$ARCH".deb 2> /dev/null | head -1)
{ [ -n "$TOOLS" ] && [ -n "$WEB" ]; } || { bad "the two packages for $ARCH are not in $DIR"; done_; }
NODE_FROM=${KARIDNS_DEB_NODE:-tarball}
case $NODE_FROM in
    tarball|archive|nodesource) ;;
    *) bad "KARIDNS_DEB_NODE=$NODE_FROM"; done_ ;;
esac
U=karidns-webadmin
ETC=/etc/karidns
VAR=/var/lib/karidns-webadmin
CONF=$ETC/karidns-webadmin.conf
SQL=/usr/share/karidns/db
PORT=8053
DROPIN=/etc/systemd/system/$U.service.d
{ [ ! -e "$VAR" ] && [ ! -e "$ETC" ]; } || { bad "$VAR or $ETC exists: this is not a clean system"; done_; }
T=$(mktemp -d /tmp/karidns_deb.XXXXXX) || exit 1
chmod 755 "$T"
cp "$ROOT/webadmin/test/deb_probe.mjs" "$T/"               # (the service user may not be able to enter ROOT)
SD=no; if [ -d /run/systemd/system ]; then SD=yes; fi
SRV=""
PGBIN=$(ls -d /usr/lib/postgresql/*/bin 2> /dev/null | tail -1)
pgdo() { (cd / && setpriv --reuid=postgres --regid=postgres --init-groups "$@"); }
cleanup() {
    if [ -n "$SRV" ]; then kill "$SRV" 2> /dev/null; fi
    if [ -f "$T/pg/postmaster.pid" ]; then pgdo "$PGBIN/pg_ctl" -D "$T/pg" -m immediate stop > /dev/null 2>&1; fi
    if [ -f "$T/hosts" ]; then cat "$T/hosts" > /etc/hosts; fi
    rm -rf "$DROPIN" "$T"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT TERM
apti() { apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y --no-install-recommends "$@"; }
as() { (cd / && setpriv --reuid=$U --regid=$U --init-groups env HOME=$VAR "$@"); }      # (what `sudo -u` does; a minimal system has no sudo)
probe() { node --no-warnings "$T/deb_probe.mjs" "$@"; }

echo "-- the packages"
D=$(dpkg-deb -f "$TOOLS" Depends)
for l in libc6 libssl3 libsqlite3-0 libpq5 libidn2-0; do has "karidns-tools depends on $l" "$D" "(^|[ ,])$l"; done
D=$(dpkg-deb -f "$WEB" Depends)
has "karidns-webadmin depends on nodejs (>= 22.13)" "$D" 'nodejs \(>= 22\.13\)'
has "...and on karidns-tools of its version" "$D" "karidns-tools \\(>= $(dpkg-deb -f "$WEB" Version)\\)"
mkdir "$T/x" "$T/y"
dpkg-deb -x "$TOOLS" "$T/x"
dpkg-deb -x "$WEB" "$T/y"
{ dpkg-deb -c "$TOOLS"; dpkg-deb -c "$WEB"; } > "$T/lst"
same "every file belongs to root" "$(awk '$2 != "root/root"' "$T/lst" | wc -l)" 0
same "nothing the group or others can write, no symbolic link" "$(grep -cvE '^[-d]rw[x-]r-[x-]r-[x-] ' "$T/lst")" 0
same "karidns-tools: two programs, their pages, the SQL files, the documents" "$(cd "$T/x" && find . -type f | grep -v "^.$SQL/karidns_.*[.]sql\$" | LC_ALL=C sort | tr '\n' ' ')" \
    "./usr/bin/karicheck ./usr/bin/karidns-zone ./usr/share/doc/karidns-tools/changelog.gz ./usr/share/doc/karidns-tools/copyright ./usr/share/man/man8/karicheck.8.gz ./usr/share/man/man8/karidns-zone.8.gz "
same "...every SQL file of db/" "$(cd "$T/x$SQL" && ls)" "$(cd "$ROOT/db" && ls ./*.sql | sed 's|^\./||')"
same "karidns-webadmin: nothing outside its paths" "$(cd "$T/y" && find . -type f | grep -Ev '^./usr/(lib|share/doc)/karidns-webadmin/' | LC_ALL=C sort | tr '\n' ' ')" \
    "./etc/karidns/karidns-webadmin.conf ./usr/lib/systemd/system/karidns-webadmin.service ./usr/sbin/karidns-webadmin ./usr/share/man/man8/karidns-webadmin.8.gz "
L=$T/y/usr/lib/karidns-webadmin
same "...no test file, no node_modules/.bin" "$(find "$L" \( -path "$L/webadmin/test" -o -path "$L/node/test" -o -name .bin \) | wc -l)" 0
if diff -r "$ROOT/webadmin/ui" "$L/webadmin/ui" > "$T/ui.diff" 2>&1; then ok "the web interface is the repository's"; else bad "the web interface differs" "$(cat "$T/ui.diff")"; fi
same "the conffiles" "$(dpkg-deb -I "$WEB" conffiles)" "$CONF"
same "no path of the FreeBSD package in the configuration, the unit and the wrapper" "$(cat "$T/y$CONF" "$T/y/usr/lib/systemd/system/$U.service" "$T/y/usr/sbin/karidns-webadmin" | grep -cE '/usr/local|/var/db')" 0

echo "-- the installation"
if command -v node > /dev/null 2>&1; then bad "this system has a node already: it is not clean"; fi
if apti "$TOOLS" > "$T/apt.out" 2>&1; then ok "apt-get install karidns-tools"; else bad "karidns-tools" "$(tail -15 "$T/apt.out")"; done_; fi
if [ "$NODE_FROM" != archive ]; then
    if apti "$WEB" > "$T/apt.out" 2>&1; then bad "karidns-webadmin was installed without Node.js 22.13"; else ok "karidns-webadmin is refused without Node.js 22.13"; fi
    has "...and apt-get names what is missing" "$(cat "$T/apt.out")" 'nodejs \(>= 22\.13\)'
    printf '  apt-get said:\n'; grep -E 'nodejs' "$T/apt.out" | head -5 | sed 's/^/         /'
fi
# the commands of the manual, as they are written there (root here: sudo does nothing)
DOC=$ROOT/docs/karidns-webadmin.md
block() { awk -v h="$1" 'index($0, h) == 1 { s = 1; next } s && /^```/ { if (f) exit; f = 1; next } f' "$DOC" | tr -d '\r'; }
# tarball_run DIR [CACHE [signature|checksum]]: the block of the official tarball in the new directory DIR, without `set -e` (as pasted into a shell: the
# chain of the block alone must stop it).  CACHE: a directory of an earlier run, from which the downloads are taken; then one of them is spoiled.
tarball_run() {
    mkdir -p "$1"
    {
        echo 'sudo() { "$@"; }'
        if [ -n "${2:-}" ]; then
            printf 'CACHE=%s SPOIL=%s\n' "$2" "$3"
            cat <<'EOS'
curl() {
    for _a in "$@"; do _f=${_a##*/}; done
    case " $* " in *' -o '*) _f=nodejs-keyring.kbx ;; esac
    cp "$CACHE/$_f" "$_f" || return 1
    case $SPOIL:$_f in
        signature:*.asc) sed -i 's/^[0-9a-f]\{8\}\([0-9a-f]*  node-\)/00000000\1/' "$_f" ;;      # the signed text is changed: "BAD signature"
        checksum:*.tar.xz) echo x >> "$_f" ;;
    esac
}
EOS
        fi
        block '**The official tarball**' | sed "s/; A=x64; D=amd64 /; A=$NA; D=$ARCH /"
    } > "$1.sh"
    (cd "$1" && sh "$1.sh") > "$1.out" 2>&1
}
node_state() { dpkg-query -W -f '${db:Status-Status}' nodejs 2> /dev/null | grep -v not-installed; ls /usr/bin/node 2> /dev/null; }
tarball_test() {
    case $ARCH in amd64) NA=x64 ;; *) NA=$ARCH ;; esac
    i=1
    while ! tarball_run "$T/tb" && [ $i -lt 3 ]; do i=$((i + 1)); sleep 15; rm -rf "$T/tb"; done
    V=$(sed -n 's/^V=\([0-9.]*\);.*/\1/p' "$T/tb.sh")
    has "the tarball of the manual: a good signature" "$(cat "$T/tb.out")" 'Good signature'
    same "...the checksum, and nodejs $V is the package installed" "$(dpkg-query -W -f '${Version}' nodejs 2> /dev/null) $(/usr/bin/node --version 2> /dev/null)" "$V-0local1 v$V"
    cp "$T/tb/nodejs_local.deb" "$T/nodejs.deb" 2> /dev/null || { bad "the manual's commands made no package" "$(tail -15 "$T/tb.out")"; done_; }
    dpkg -P nodejs > "$T/apt.out" 2>&1 || bad "nodejs cannot be removed again" "$(cat "$T/apt.out")"
    for spoil in signature checksum; do
        if tarball_run "$T/$spoil" "$T/tb" $spoil; then bad "a bad $spoil: the commands of the manual succeed" "$(tail -15 "$T/$spoil.out")"; else ok "a bad $spoil: the commands of the manual fail"; fi
        case $spoil in signature) has "...at the signature" "$(cat "$T/$spoil.out")" 'BAD signature' ;; *) has "...at the checksum" "$(cat "$T/$spoil.out")" 'FAILED' ;; esac
        same "...and nothing is unpacked, packed or installed" "$(cd "$T/$spoil" && ls -d nodejs nodejs_local.deb node-v*/ 2> /dev/null)$(node_state)" ""
    done
}
case $NODE_FROM in
tarball)
    tarball_test
    if apti "$T/nodejs.deb" > "$T/apt.out" 2>&1; then ok "the package of the tarball is installed again"; else bad "nodejs" "$(tail -5 "$T/apt.out")"; done_; fi ;;
nodesource)
    tarball_test
    # NodeSource; the fingerprint the manual names is the one of the key
    block '**NodeSource**' > "$T/ns.cmds"
    { echo 'set -e'; echo 'sudo() { "$@"; }'; cat "$T/ns.cmds"; } > "$T/ns.sh"
    i=1
    while ! { rm -f /usr/share/keyrings/nodesource.gpg; sh "$T/ns.sh" > "$T/apt.out" 2>&1; } && [ $i -lt 3 ]; do i=$((i + 1)); sleep 15; done
    FPR=$(sed -n 's/^gpg --show-keys .*# *//p' "$T/ns.cmds" | tr -d ' ')
    if [ -n "$FPR" ] && tr -d ' ' < "$T/apt.out" | grep -qx "$FPR"; then ok "NodeSource: the key has the fingerprint of the manual"; else bad "NodeSource: the fingerprint of the manual ($FPR)" "$(tail -30 "$T/apt.out")"; fi
    same "...apt takes the repository without a complaint" "$(grep -E '^(W|E|Warning|Error):' "$T/apt.out")" ""
    has "...and nodejs is its package" "$(dpkg-query -W -f '${Version}' nodejs 2>&1)" 'nodesource' ;;
esac
if apti "$WEB" > "$T/apt.out" 2>&1; then ok "apt-get install karidns-webadmin"; else bad "karidns-webadmin" "$(tail -15 "$T/apt.out")"; done_; fi
NV=$(dpkg-query -W -f '${Version}' nodejs 2> /dev/null)
if dpkg --compare-versions "${NV:-0}" ge 22.13; then ok "nodejs $NV is installed"; else bad "nodejs '$NV'"; fi
if [ "$NODE_FROM" = archive ]; then has "...which apt took from the archive of the system (universe)" "$(apt-cache policy nodejs)" '/universe '; fi
same "the user: no login shell, its home the state directory" "$(getent passwd $U | cut -d: -f6,7)" "$VAR:/usr/sbin/nologin"
same "the state directory" "$(stat -c '%U:%G %a' $VAR)" "$U:$U 700"
same "the configuration" "$(stat -c '%U:%G %a' $CONF)" "root:root 644"
if [ $SD = yes ]; then
    same "the service is not enabled" "$(systemctl is-enabled $U)" disabled
    same "...and not started" "$(systemctl is-active $U)" inactive
fi
same "karidns-zone has both drivers" "$(karidns-zone --version | sed 's/^karidns-zone [^ ]* //')" "(drivers: sqlite3, postgresql)"
if karicheck --version > /dev/null; then ok "karicheck runs"; else bad "karicheck does not run"; fi
echo 'options {' > $ETC/karidns.conf
has "karidns-zone looks for its configuration in /etc/karidns" "$(karidns-zone export example.test 2>&1)" "$ETC/karidns.conf"
rm -f $ETC/karidns.conf
printf 'options { database { driver sqlite3; database-file "/x"; }; };\n' > "$T/k.conf"
has "karicheck db says that the loader is part of the server on FreeBSD" "$(karicheck db "$T/k.conf" 2>&1)" 'DB support is not installed: .*runs on FreeBSD only'
has "the service with the configuration as it is installed: --check names what is missing" "$(as karidns-webadmin --check 2>&1)" "problem: api-conninfo-file: cannot read $ETC/api.conninfo"

admin() {        # admin NAME [OPTION...]: --create-admin; its password in KW_PW
    if as karidns-webadmin --create-admin "$@" > "$T/admin.out" 2> "$T/admin.err"; then ok "--create-admin $1"; else bad "--create-admin $1" "$(cat "$T/admin.err")"; fi
    KW_PW=$(sed -n 's/^password (shown once): //p' "$T/admin.out"); export KW_PW
}
logs() { if [ $SD = yes ]; then journalctl -u $U -o cat --no-pager; else cat "$T/server.log"; fi; }
healthy() { i=0; while [ $i -lt 100 ]; do if probe health $PORT; then return 0; fi; sleep 0.2; i=$((i + 1)); done; return 1; }
start_() {       # systemctl where systemd runs, else the wrapper as the service user
    if [ $SD = yes ]; then systemctl start $U; else
        setpriv --reuid=$U --regid=$U --init-groups env HOME=$VAR karidns-webadmin > "$T/server.log" 2>&1 &
        SRV=$!
    fi
    if healthy; then ok "$1: the service answers"; else bad "$1: the service does not answer" "$(logs | tail -15)"; fi
}
stop_() {
    if [ $SD = yes ]; then systemctl stop $U; same "$1: the stop is a clean end" "$(systemctl show -p Result --value $U)" success; else
        kill "$SRV"; wait "$SRV"; same "$1: SIGTERM ends it with status 0" "$?" 0; SRV=""
    fi
}
common() { printf 'listen = 127.0.0.1:%s\npublic-origin = http://127.0.0.1:%s\nrequire-totp = none\nscrypt-ln = 14\nlog = stderr\n' $PORT $PORT; }

echo "-- SQLite3"
install -m 644 "$ROOT/tests/db/pdns_schema.sqlite3.sql" "$T/pdns.sql"
if as sh -c "umask 077; node --no-warnings $T/deb_probe.mjs sql $VAR/zones.sqlite3 $T/pdns.sql $SQL/karidns_ext.sqlite3.sql $SQL/karidns_audit.sqlite3.sql && node --no-warnings $T/deb_probe.mjs sql $VAR/auth.sqlite3 $SQL/karidns_auth.sqlite3.sql" > "$T/sql.out" 2>&1; then
    ok "the databases are made with the SQL files of karidns-tools"
else bad "the databases" "$(cat "$T/sql.out")"; fi
{ common; printf 'database = sqlite3\nsqlite-file = %s/zones.sqlite3\nauth-file = %s/auth.sqlite3\n' $VAR $VAR; } > $CONF
if as karidns-webadmin --check > "$T/check.out" 2>&1; then ok "--check without -c reads $CONF: fine"; else bad "--check" "$(cat "$T/check.out")"; fi
admin admin
start_ SQLite3
same "SQLite3: /health, the page, the login, /auth/me, a new zone and its records" "$(probe login $PORT http://127.0.0.1:$PORT admin example.test 2>&1)" "200 200 200 200 true 201 200 true"
same "...karidns-zone reads the zone the service wrote" "$(as karidns-zone export --no-config --sqlite3 $VAR/zones.sqlite3 example.test 2> /dev/null | grep -c '192\.0\.2\.1')" 1
if [ $SD != yes ]; then
    stop_ SQLite3
    skip "systemd does not run here: the unit, the reload, the journal, the socket and the restart"
else
    MP=$(systemctl show -p MainPID --value $U)
    same "it runs as $U" "$(stat -c %U "/proc/$MP")" $U
    same "...without a capability, with no_new_privs and a system call filter" "$(awk '/^(CapEff|CapBnd|NoNewPrivs|Seccomp):/ { printf "%s ", $2 }' "/proc/$MP/status")" "0000000000000000 0000000000000000 1 2 "
    same "...without core dumps" "$(awk '/^Max core file size/ { print $5, $6 }' "/proc/$MP/limits")" "0 0"
    same "...and can write its two directories and nothing else" "$(nsenter -t "$MP" -m -- setpriv --reuid=$U --regid=$U --init-groups sh -c 'for d in / /etc /etc/karidns /usr /var /var/lib /home /root /var/lib/karidns-webadmin /run/karidns-webadmin; do if [ -w $d ]; then printf "%s " $d; fi; done')" "/var/lib/karidns-webadmin /run/karidns-webadmin "
    has "...the log is in the journal" "$(logs)" 'POST /datasets/:ds/zones 201'
    # (verify runs `man` for Documentation=: the image of Debian has no such command)
    MANCHECK=yes; command -v man > /dev/null 2>&1 || MANCHECK=no
    systemd-analyze verify --man=$MANCHECK /usr/lib/systemd/system/$U.service > "$T/verify.out" 2>&1
    same "systemd-analyze verify succeeds" "$?" 0
    same "...and has nothing to say about the unit" "$(grep "$U" "$T/verify.out")" ""
    sed -i 's#^public-origin = .*#public-origin = http://127.0.0.1:9999#' $CONF
    systemctl reload $U
    i=0; while [ $i -lt 100 ] && ! logs | grep -q 'read again'; do sleep 0.1; i=$((i + 1)); done
    same "systemctl reload reads the configuration again: the new origin signs in" "$(probe login $PORT http://127.0.0.1:9999 admin 2>&1)" "200 200 200 200 true"
    same "...in the same process" "$(systemctl show -p MainPID --value $U)" "$MP"
    kill -KILL "$MP"
    i=0; while [ $i -lt 100 ] && [ -d "/proc/$MP" ]; do sleep 0.1; i=$((i + 1)); done
    if healthy; then ok "after a crash systemd starts it again"; else bad "it was not started again" "$(logs | tail -5)"; fi
    stop_ SQLite3
    sed -i -e 's#^listen = .*#listen = /run/karidns-webadmin/api.sock#' -e 's#^public-origin = .*#public-origin = https://dns.example.test\ntrusted-proxy = local#' $CONF
    systemctl start $U
    i=0; while [ $i -lt 100 ] && [ ! -S /run/karidns-webadmin/api.sock ]; do sleep 0.1; i=$((i + 1)); done
    same "a UNIX socket for the proxy: mode 0660" "$(stat -c '%U:%G %a' /run/karidns-webadmin/api.sock 2>&1)" "$U:$U 660"
    same "...and a login through it" "$(probe login /run/karidns-webadmin/api.sock https://dns.example.test admin 2>&1)" "200 200 200 200 true"
    stop_ "the UNIX socket"
fi

echo "-- PostgreSQL over TCP, sslmode=verify-full"
if [ -z "$PGBIN" ]; then skip "postgres is not installed: the service on PostgreSQL"; else
    install -d -o postgres -g postgres -m 700 "$T/pg"
    printf 'owner-secret\n' > "$T/pw"
    pgdo "$PGBIN/initdb" -D "$T/pg" -A scram-sha-256 --pwfile="$T/pw" -E UTF8 --locale=C.UTF-8 > "$T/pg.out" 2>&1 || bad "initdb" "$(tail -5 "$T/pg.out")"
    # the certificate of the database host, signed by itself: Node.js and libpq are told to trust it
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=db.example.test -addext subjectAltName=DNS:db.example.test -keyout "$T/pg/server.key" -out "$T/pg/server.crt" 2> /dev/null
    echo "hostssl all all 127.0.0.1/32 scram-sha-256" > "$T/pg/pg_hba.conf"
    chown postgres:postgres "$T/pg/server.key" "$T/pg/server.crt" "$T/pg/pg_hba.conf"
    chmod 600 "$T/pg/server.key"
    install -m 644 "$T/pg/server.crt" $ETC/db-ca.crt
    cp /etc/hosts "$T/hosts"
    echo "127.0.0.1 db.example.test" >> /etc/hosts
    touch "$T/pglog"; chown postgres "$T/pglog"
    if pgdo "$PGBIN/pg_ctl" -D "$T/pg" -w -l "$T/pglog" -o "-p 55432 -c listen_addresses=127.0.0.1 -c unix_socket_directories= -c ssl=on" start > "$T/pg.out" 2>&1; then
        ok "a private cluster that takes TLS connections only"
    else bad "postgres does not start" "$(cat "$T/pg.out" "$T/pglog")"; fi
    pgs() {      # pgs DATABASE PSQL-OPTION...: as the owner of the tables
        _db=$1; shift
        PGPASSWORD=owner-secret PGOPTIONS='-c client_min_messages=warning' psql -X -q -v ON_ERROR_STOP=1 "$@" "host=db.example.test port=55432 user=postgres dbname=$_db sslmode=verify-full sslrootcert=$ETC/db-ca.crt" > "$T/psql.out" 2>&1 \
            || bad "psql $*" "$(tail -5 "$T/psql.out")"
    }
    pgs postgres -c 'CREATE DATABASE karidns'
    pgs karidns -f "$ROOT/tests/db/pdns_schema.pgsql.sql" -f $SQL/karidns_ext.pgsql.sql
    pgs karidns -v role=karidns_api -v schema=public -f $SQL/karidns_api_role.pgsql.sql
    pgs karidns -v role=karidns_check -v schema=public -f $SQL/karidns_check_role.pgsql.sql
    pgs karidns -c "CREATE ROLE karidns_web LOGIN PASSWORD 'api-secret' IN ROLE karidns_api" -c "CREATE ROLE karidns_webck LOGIN PASSWORD 'check-secret' IN ROLE karidns_check"
    conninfo() { install -m 0600 -o $U -g $U /dev/null "$1"; printf 'host=db.example.test port=55432 dbname=karidns user=%s password=%s sslmode=verify-full\n' "$2" "$3" > "$1"; }
    conninfo $ETC/api.conninfo karidns_web api-secret
    conninfo $ETC/check.conninfo karidns_webck check-secret
    conninfo $VAR/owner.conninfo postgres owner-secret
    { common; printf 'database = pg\napi-conninfo-file = %s/api.conninfo\ncheck-conninfo-file = %s/check.conninfo\n' $ETC $ETC; } > $CONF
    # the CA of the database, as docs/karidns-webadmin.md tells: ~/.postgresql/root.crt for karidns-zone (libpq), NODE_EXTRA_CA_CERTS for the service
    as sh -c "mkdir -p $VAR/.postgresql && cp $ETC/db-ca.crt $VAR/.postgresql/root.crt"
    NODE_EXTRA_CA_CERTS=$ETC/db-ca.crt; export NODE_EXTRA_CA_CERTS
    if as karidns-webadmin --check > "$T/check.out" 2>&1; then ok "PostgreSQL: --check is fine"; else bad "PostgreSQL: --check" "$(cat "$T/check.out")"; fi
    admin pgadmin --bootstrap-conninfo-file $VAR/owner.conninfo
    if [ $SD = yes ]; then
        mkdir -p $DROPIN
        printf '[Service]\nEnvironment=NODE_EXTRA_CA_CERTS=%s/db-ca.crt\n' $ETC > $DROPIN/override.conf
        systemctl daemon-reload
    fi
    start_ PostgreSQL
    same "PostgreSQL: /health, the page, the login, /auth/me, a new zone and its records" "$(probe login $PORT http://127.0.0.1:$PORT pgadmin example.test 2>&1)" "200 200 200 200 true 201 200 true"
    stop_ PostgreSQL
    pgdo "$PGBIN/pg_ctl" -D "$T/pg" -m fast stop > /dev/null 2>&1
fi

echo "-- mode = stateless"
{ common; echo 'mode = stateless'; } > $CONF
R=$(as karidns-webadmin --check 2>&1)
has "stateless: --check is fine" "$R" 'the configuration is fine'
has "...and warns that no server can be asked without karidns-ctrl" "$R" 'warning: karidns-ctrl /usr/bin/karidns-ctrl: ENOENT'
if as karidns-webadmin --create-admin op > "$T/op.out" 2>&1; then ok "stateless: --create-admin prints an operator file"; else bad "stateless: --create-admin" "$(cat "$T/op.out")"; fi
start_ stateless
same "stateless: the page of this mode and the sign-in with the operator file" "$(probe operator $PORT "$T/op.out" 2>&1)" "true 200 signed-in"
same "...the sealing key" "$(stat -c '%U %a' $VAR/seal.key)" "$U 600"
CTRL=$(ls "$DIR"/karidns-ctrl_*_"$ARCH".deb 2> /dev/null | head -1)
if [ -n "$CTRL" ]; then
    has "karidns-webadmin suggests karidns-ctrl" "$(dpkg-deb -f "$WEB" Suggests)" '(^|, )karidns-ctrl(,|$)'
    if ! dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libssl3t64)" ge 3.5; then
        if apti "$CTRL" > "$T/apt.out" 2>&1; then bad "apt-get installs karidns-ctrl without OpenSSL 3.5"; else has "apt-get refuses karidns-ctrl without OpenSSL 3.5" "$(cat "$T/apt.out")" 'libssl3t64 \(>= 3\.5\)'; fi
    elif apti "$CTRL" > "$T/apt.out" 2>&1; then
        ok "apt-get install karidns-ctrl"
        same "...and --check has no warning about it" "$(as karidns-webadmin --check 2>&1 | grep -c 'warning: karidns-ctrl ')" 0
        if [ $SD = yes ]; then
            stop_ stateless
            mkdir -p $DROPIN
            printf '[Service]\nExecStartPre=/usr/bin/karidns-ctrl --self-test\nExecStartPre=/usr/bin/karidns-ctrl keygen --name web1 --state-dir %s/ctrl\n' $VAR > $DROPIN/ctrl.conf
            systemctl daemon-reload
            start_ "stateless, with karidns-ctrl run under the unit"
            same "...where it has made its key" "$(stat -c '%U %a' $VAR/ctrl/client.key)" "$U 600"
            rm $DROPIN/ctrl.conf; systemctl daemon-reload
        fi
    else
        bad "apt-get install karidns-ctrl" "$(tail -15 "$T/apt.out")"
    fi
fi

echo "-- upgrade, remove, purge"
echo '# edited by the administrator' >> $CONF
SUM=$(md5sum < $CONF)
dpkg-deb -R "$WEB" "$T/up"
sed -i 's/^Version: .*/&+up1/' "$T/up/DEBIAN/control"
echo "# a new line of the package" >> "$T/up$CONF"
dpkg-deb -Zgzip -z1 --root-owner-group --build "$T/up" "$T/up.deb" > /dev/null
if [ $SD = yes ]; then systemctl enable --quiet $U; MP=$(systemctl show -p MainPID --value $U); fi
if apti "$T/up.deb" > "$T/apt.out" 2>&1; then ok "the upgrade"; else bad "the upgrade" "$(tail -15 "$T/apt.out")"; fi
same "...keeps the edited configuration" "$(md5sum < $CONF)" "$SUM"
if [ $SD = yes ]; then
    if healthy && [ "$(systemctl show -p MainPID --value $U)" != "$MP" ]; then ok "...and restarts the service that runs"; else bad "the service was not restarted by the upgrade" "$(systemctl status $U 2>&1 | head -8)"; fi
    same "...which stays enabled" "$(systemctl is-enabled $U)" enabled
    systemctl stop $U
    apti --reinstall "$T/up.deb" > "$T/apt.out" 2>&1
    same "...a stopped service is not started" "$(systemctl is-active $U)" inactive
    systemctl start $U
    if ! healthy; then bad "the service does not start again" "$(logs | tail -5)"; fi
else
    kill "$SRV"; wait "$SRV" 2> /dev/null; SRV=""
fi
echo keep > $ETC/mine.conninfo
if dpkg -r $U > "$T/rm.out" 2>&1; then ok "remove"; else bad "remove" "$(cat "$T/rm.out")"; fi
if [ -f $CONF ] && [ -f $VAR/seal.key ]; then ok "...keeps the configuration and the state"; else bad "remove took the configuration or the state" "$(ls -la $ETC $VAR)"; fi
if [ ! -e /usr/sbin/karidns-webadmin ] && [ ! -e /usr/lib/karidns-webadmin ]; then ok "...the program is gone"; else bad "the program is still there" "$(find /usr/lib/karidns-webadmin | head -5)"; fi
if [ $SD = yes ]; then
    same "...the service was stopped" "$(pgrep -u $U | wc -l)" 0
fi
if apti "$WEB" > "$T/apt.out" 2>&1; then ok "a new installation after the remove"; else bad "a new installation after the remove" "$(tail -15 "$T/apt.out")"; fi
same "...finds the edited configuration" "$(md5sum < $CONF)" "$SUM"
if [ $SD = yes ]; then same "...and the service enabled as before, not started" "$(systemctl is-enabled $U) $(systemctl is-active $U)" "enabled inactive"; fi
dpkg -r $U > /dev/null 2>&1
if dpkg -P $U > "$T/rm.out" 2>&1; then ok "purge"; else bad "purge" "$(cat "$T/rm.out")"; fi
if [ ! -e $CONF ] && [ ! -e $VAR ]; then ok "...removes the configuration and the state"; else bad "purge left something" "$(ls -la $ETC $VAR 2>&1)"; fi
if [ ! -L /etc/systemd/system/multi-user.target.wants/$U.service ]; then ok "...and the link of the enabled service"; else bad "the link of the enabled service is left"; fi
if [ -f $ETC/mine.conninfo ]; then ok "...but no file the administrator made in $ETC"; else bad "purge removed a file of the administrator"; fi
if getent passwd $U > /dev/null; then ok "...and not the user, who may own such files"; else bad "purge removed the user"; fi
# an existing user with another primary group, and no group of the name of the package
userdel $U > /dev/null 2>&1; groupdel $U > /dev/null 2>&1
useradd --system --gid nogroup --home-dir /nonexistent --shell /usr/sbin/nologin $U
if apti "$WEB" > "$T/apt.out" 2>&1; then ok "an installation over an existing user with another primary group"; else bad "an existing user with another primary group" "$(tail -15 "$T/apt.out")"; fi
same "...leaves the user as it is, and makes the group and the state directory" "$(getent passwd $U | cut -d: -f6) $(id -gn $U) $(stat -c '%U:%G %a' $VAR)" "/nonexistent nogroup $U:$U 700"
# the state directory as a mount point
if mount -t tmpfs tmpfs $VAR; then
    echo secret > $VAR/totp.key; mkdir $VAR/.postgresql
    if dpkg -P $U > "$T/rm.out" 2>&1; then ok "purge with the state directory as a mount point"; else bad "purge with a mount point" "$(cat "$T/rm.out")"; fi
    same "...deletes what is in it" "$(ls -A $VAR | wc -l)" 0
    has "...says that the directory stays" "$(cat "$T/rm.out")" "$VAR stays"
    same "...and the package is gone" "$(dpkg-query -W -f '${db:Status-Status}' $U 2> /dev/null)" ""
    umount $VAR; rmdir $VAR
else skip "no tmpfs can be mounted here: the purge with a mount point"; dpkg -P $U > /dev/null 2>&1; fi
# ... and as a symbolic link
apti "$WEB" > "$T/apt.out" 2>&1 || bad "the installation before the symbolic link" "$(tail -5 "$T/apt.out")"
mv $VAR "$T/elsewhere"; ln -s "$T/elsewhere" $VAR; echo secret > "$T/elsewhere/totp.key"
if dpkg -P $U > "$T/rm.out" 2>&1 && [ ! -L $VAR ]; then ok "purge with the state directory as a symbolic link: the link is gone"; else bad "purge with a symbolic link" "$(cat "$T/rm.out")"; fi
has "...the message names where the keys still are" "$(cat "$T/rm.out")" "$T/elsewhere are not: delete them yourself"
if [ -f "$T/elsewhere/totp.key" ]; then ok "...and they are there"; else bad "purge followed the link"; fi
if dpkg -P karidns-tools > "$T/rm.out" 2>&1 && [ ! -e /usr/share/karidns ]; then ok "purge karidns-tools"; else bad "purge karidns-tools" "$(cat "$T/rm.out")"; fi
done_

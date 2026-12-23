#!/bin/sh
# run_webadmin_pkg_test.sh - the FreeBSD package of karidns-webadmin (packaging/freebsd/build_webadmin_pkg.sh, the rc script and the wrapper; 0.6.0 items D and E, M5).
#
# 1. the scripts parse (sh -n);
# 2. the package is built in a temporary copy (npm ci --omit=dev --ignore-scripts) and looked at with pkg: name, version, the dependency on node24, the files and their
#    modes, the sample configuration and the manuals, no test and no node_modules/.bin in it, the pre-install script (the user, the refusal without karidns-zone);
# 3. the package is unpacked into a temporary root and the program in that layout runs: --version, the `pg` module found, --check, --create-admin and a real
#    server on a real port (login, /health, SIGTERM);
# 4. as root: the rc script itself (onestart with another user and a program wrapper of the test, the directories it makes, both pid files, configtest, reload =
#    SIGHUP reads the configuration again, onestop).
# 5. karidns-tools (packaging/freebsd/build_tools_pkg.sh --no-build, 0.8): karidns-zone, karicheck and their two manual pages and nothing else, no node24, and it
#    provides what karidns-webadmin requires.  As root: the packages are installed for real into a private root (pkg -r): karidns-webadmin alone is refused, on
#    karidns-tools it goes in, and a server package beside karidns-tools is refused.  It runs before part 3, so that a host without sqlite3(1) has it too.
# SKIP (exit 0, with the reason) for the parts without FreeBSD's pkg, the node24 package, npm, the sqlite3 tool or the built karidns-zone / karicheck.
# Environment: ZONE (default ./karidns-zone), KARICHECK (default ./karicheck).  Needs the network or the npm cache for `npm ci` (npm_config_prefer_offline is set).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/tests/lib_proc.sh"
cd "$ROOT" || exit 1

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')"; fi; }
done_() { echo; echo "=== run_webadmin_pkg_test: $FAILS failed, $PASS passed ==="; [ "$FAILS" = 0 ]; exit $?; }

echo "-- the scripts"
for f in packaging/freebsd/build_webadmin_pkg.sh packaging/freebsd/build_tools_pkg.sh packaging/freebsd/karidns-webadmin packaging/freebsd/rc.d/karidns_webadmin; do
    sh -n "$f" 2> /tmp/kwp_syntax.$$ && ok "$f parses" || bad "$f does not parse" "$(cat /tmp/kwp_syntax.$$)"
done
rm -f /tmp/kwp_syntax.$$
grep -q '^ulimit -c 0' packaging/freebsd/karidns-webadmin && ok "the wrapper switches core dumps off" || bad "the wrapper has no ulimit -c 0"
grep -q '^exec /usr/local/bin/node /usr/local/libexec/karidns-webadmin/webadmin/bin/karidns-webadmin.js "\$@"$' packaging/freebsd/karidns-webadmin && ok "...and starts the program with the fixed path of node" || bad "the wrapper does not exec the fixed node and program"
for k in PROVIDE REQUIRE KEYWORD; do grep -q "^# $k:" packaging/freebsd/rc.d/karidns_webadmin && ok "the rc script has $k" || bad "the rc script has no $k"; done

command -v pkg > /dev/null 2>&1 || { echo "SKIP: pkg is not installed (this is not FreeBSD): the package parts"; done_; }
pkg query '%n' node24 > /dev/null 2>&1 || { echo "SKIP: the node24 package is not installed: the package parts"; done_; }
command -v npm > /dev/null 2>&1 || { echo "SKIP: npm is not installed: the package parts"; done_; }
NODE=/usr/local/bin/node
[ -x "$NODE" ] || NODE=$(command -v node)
ZONE=${ZONE:-$ROOT/karidns-zone}
KARICHECK=${KARICHECK:-$ROOT/karicheck}
case $ZONE in /*) ;; *) ZONE=$ROOT/${ZONE#./} ;; esac
case $KARICHECK in /*) ;; *) KARICHECK=$ROOT/${KARICHECK#./} ;; esac

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_webadmin_pkg.XXXXXX") || exit 1
SRV=""
RKD=""
cleanup() {
    if [ -n "$SRV" ]; then kill -KILL "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; fi
    [ -n "$RKD" ] && rm -rf "$RKD"
    # the rc part made both directories (root's pid directory, the user's socket directory): whatever is left of them, also after an abort
    if [ -n "${RCDIRS:-}" ]; then
        for p in $(cat /var/run/karidns_webadmin_pid/child.pid /var/run/karidns_webadmin_pid/supervisor.pid 2> /dev/null); do kill -KILL "$p" 2> /dev/null; done
        rm -rf /var/run/karidns_webadmin /var/run/karidns_webadmin_pid
    fi
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else chmod -R u+rwX "$T" 2>/dev/null; rm -rf "$T"; fi
}
trap cleanup EXIT
trap "exit 130" INT TERM

echo "-- the package"
# a copy of what the script reads, so that `npm ci` does not touch the working copy
mkdir -p "$T/src/webadmin" "$T/src/node" "$T/src/packaging" "$T/src/docs" "$T/out"
cp -R webadmin/bin webadmin/lib webadmin/ui webadmin/package.json webadmin/package-lock.json "$T/src/webadmin/"
cp -R node/lib node/package.json "$T/src/node/"
cp -R packaging/freebsd packaging/version.sh packaging/install.sh "$T/src/packaging/" && cp VERSION Makefile "$T/src/"      # (version.sh: the number of the package, docs/RELEASING.md)
cp docs/karidns-webadmin.md docs/karidns-api.md docs/karidns-webadmin-gui.md docs/karidns-webadmin-gui-checklist.md "$T/src/docs/"
mkdir -p "$T/src/man" && cp man/karidns-webadmin.8 "$T/src/man/"      # (the package is staged with make install-webadmin install-man-webadmin install-docs-webadmin)
cp karidns-webadmin.conf.sample "$T/src/"
export npm_config_prefer_offline=true
if (cd "$T/src" && sh packaging/freebsd/build_webadmin_pkg.sh 9.9.9 "$T/out") > "$T/build.out" 2>&1; then ok "build_webadmin_pkg.sh builds the package"; else bad "build_webadmin_pkg.sh failed" "$(tail -15 "$T/build.out")"; done_; fi
PKG=$(ls "$T"/out/karidns-webadmin-9.9.9-*.pkg 2> /dev/null | head -1)
[ -n "$PKG" ] && ok "...named karidns-webadmin-<version>-<ABI>.pkg" || { bad "no package file" "$(ls "$T/out")"; done_; }
pkg info -F "$PKG" > "$T/info.out" 2>&1
grep -q '^Name *: karidns-webadmin$' "$T/info.out" && grep -q '^Version *: 9.9.9$' "$T/info.out" && ok "name and version" || bad "name / version" "$(head -5 "$T/info.out")"
grep -q '^Origin *: dns/karidns-webadmin$' "$T/info.out" && ok "origin dns/karidns-webadmin" || bad "origin"
pkg info -d -F "$PKG" 2> /dev/null | grep -q 'node24-' && ok "it depends on node24" || bad "no dependency on node24"
pkg info -d -F "$PKG" 2> /dev/null | grep -q 'bind-tools' && bad "it depends on bind-tools (only the signer needs them)" || ok "...and on nothing else it does not use"
pkg info -l -F "$PKG" 2> /dev/null | tail -n +2 | sed 's/^[[:space:]]*//' > "$T/files.txt"
for f in /usr/local/sbin/karidns-webadmin /usr/local/etc/rc.d/karidns_webadmin /usr/local/etc/karidns/karidns-webadmin.conf.sample /usr/local/share/man/man8/karidns-webadmin.8.gz /usr/local/share/doc/karidns/karidns-webadmin.md \
         /usr/local/share/doc/karidns/karidns-api.md /usr/local/share/doc/karidns/karidns-webadmin-gui.md /usr/local/share/doc/karidns/karidns-webadmin-gui-checklist.md /usr/local/libexec/karidns-webadmin/webadmin/bin/karidns-webadmin.js /usr/local/libexec/karidns-webadmin/webadmin/lib/cli.js /usr/local/libexec/karidns-webadmin/webadmin/ui/index.html \
         /usr/local/libexec/karidns-webadmin/node/lib/run.js /usr/local/libexec/karidns-webadmin/node/package.json /usr/local/libexec/karidns-webadmin/node_modules/pg/package.json; do
    grep -qx "$f" "$T/files.txt" && ok "the package holds $f" || bad "the package does not hold $f"
done
grep -Eq '^/usr/local/libexec/karidns-webadmin/(webadmin|node)/test/' "$T/files.txt" && bad "the package holds the test files of the program" || ok "no test file of the program in the package"
grep -q 'node_modules/\.bin' "$T/files.txt" && bad "the package holds node_modules/.bin" || ok "no node_modules/.bin (no link into the tree)"
grep -v '^/usr/local/\(sbin/karidns-webadmin\|etc/rc.d/karidns_webadmin\|etc/karidns/karidns-webadmin.conf.sample\|share/man/man8/karidns-webadmin.8.gz\|share/doc/karidns/karidns-\(webadmin\|webadmin-gui\|webadmin-gui-checklist\|api\).md\|libexec/karidns-webadmin/\)' "$T/files.txt" > "$T/other.txt"
[ ! -s "$T/other.txt" ] && ok "nothing outside the paths of the package" || bad "files outside the paths of the package" "$(head -5 "$T/other.txt")"
# the scripts and the user
mkdir "$T/root" && tar -xf "$PKG" -C "$T/root" 2> /dev/null
grep -q 'pw useradd karidns-webadmin .*-d /var/db/karidns-webadmin -s /usr/sbin/nologin' "$T/root/+MANIFEST" && ok "the pre-install script makes the user (no login shell, no password)" || bad "pre-install script: no useradd"
grep -q 'karidns-zone' "$T/root/+MANIFEST" && grep -q 'exit 1' "$T/root/+MANIFEST" && ok "...and refuses to install without karidns-zone and karicheck" || bad "pre-install script: no check of karidns-zone"
L=$T/root/usr/local/libexec/karidns-webadmin
same "the wrapper is mode 0555" "$(stat -f %Lp "$T/root/usr/local/sbin/karidns-webadmin")" 555
same "the rc script is mode 0555" "$(stat -f %Lp "$T/root/usr/local/etc/rc.d/karidns_webadmin")" 555
same "the program is mode 0555" "$(stat -f %Lp "$L/webadmin/bin/karidns-webadmin.js")" 555
same "the libraries are mode 0444" "$(stat -f %Lp "$L/webadmin/lib/cli.js")" 444
same "the sample configuration is mode 0644" "$(stat -f %Lp "$T/root/usr/local/etc/karidns/karidns-webadmin.conf.sample")" 644
cmp -s karidns-webadmin.conf.sample "$T/root/usr/local/etc/karidns/karidns-webadmin.conf.sample" && ok "the sample is the one of the repository" || bad "the sample differs"
# the web interface (item F, F-12): all of webadmin/ui/, nothing else, the files of the repository, the modes of the rest of the program (0444 files in 0755 directories)
(cd webadmin/ui && find . -type f | sort) > "$T/ui_src.txt"
(cd "$L/webadmin/ui" && find . -type f | sort) > "$T/ui_pkg.txt"
[ -s "$T/ui_src.txt" ] && cmp -s "$T/ui_src.txt" "$T/ui_pkg.txt" && ok "the package holds every file of webadmin/ui/ and nothing more ($(wc -l < "$T/ui_src.txt" | tr -d ' ') files)" || bad "the files of webadmin/ui/ in the package differ from the repository" "$(diff "$T/ui_src.txt" "$T/ui_pkg.txt" | head -6)"
diff -r webadmin/ui "$L/webadmin/ui" > /dev/null 2>&1 && ok "...with the contents of the repository" || bad "the contents of webadmin/ui/ in the package differ"
same "...all of mode 0444" "$(find "$L/webadmin/ui" -type f ! -perm 0444 | wc -l | tr -d ' ')" 0
same "...in directories of mode 0755" "$(find "$L/webadmin/ui" -type d ! -perm 0755 | wc -l | tr -d ' ')" 0
grep 'needs karidns-zone and karicheck: install' "$T/root/+MANIFEST" | grep -q 'karidns-tools' && ok "the refusal names karidns-tools too" || bad "the refusal does not name karidns-tools"
grep -q 'web interface' "$T/root/+MANIFEST" && ok "the description of the package names the web interface" || bad "the description does not name the web interface"
cmp -s docs/karidns-webadmin-gui.md "$T/root/usr/local/share/doc/karidns/karidns-webadmin-gui.md" && cmp -s docs/karidns-webadmin-gui-checklist.md "$T/root/usr/local/share/doc/karidns/karidns-webadmin-gui-checklist.md" && ok "the user manual of the web interface and its checklist are the repository's" || bad "the manuals of the web interface differ"

echo "-- karidns-tools, the package of the two programs for a host without the server"
grep -q '^requires: \[ "karidns-zone", "karicheck" \]$' packaging/freebsd/MANIFEST.webadmin.in && ok "karidns-webadmin requires the provides karidns-zone and karicheck" || bad "MANIFEST.webadmin.in does not require karidns-zone and karicheck"
sh packaging/freebsd/build_tools_pkg.sh --db none > /dev/null 2>&1; same "build_tools_pkg.sh refuses --db none" "$?" 2
TDB=""
[ -x "$ZONE" ] && [ -x "$KARICHECK" ] && case $("$ZONE" --version | sed -n 's/.*(drivers: \(.*\))$/\1/p') in
    "sqlite3, postgresql"|"sqlite3 postgresql") TDB=both ;;
    sqlite3) TDB=sqlite3 ;;
    postgresql) TDB=postgresql ;;
esac
if [ -z "$TDB" ]; then
    echo "SKIP: $ZONE (with a database driver) or $KARICHECK is not built: the package karidns-tools"
else
    cp "$ZONE" "$T/src/karidns-zone" && cp "$KARICHECK" "$T/src/karicheck" && cp man/karidns-zone.8 man/karicheck.8 "$T/src/man/"
    if (cd "$T/src" && ALLOW_PORTS_OPENSSL=1 sh packaging/freebsd/build_tools_pkg.sh --db "$TDB" --no-build 9.9.9 "$T/out") > "$T/tools.out" 2>&1; then ok "build_tools_pkg.sh builds the package"; else bad "build_tools_pkg.sh failed" "$(tail -15 "$T/tools.out")"; fi
    TPKG=$(ls "$T"/out/karidns-tools-9.9.9-*.pkg 2> /dev/null | head -1)
    if [ -z "$TPKG" ]; then bad "no package file karidns-tools-<version>-<ABI>.pkg" "$(ls "$T/out")"; else
        ok "...named karidns-tools-<version>-<ABI>.pkg"
        same "it holds the two programs and their manual pages, no server, no loader, no service" "$(pkg info -l -F "$TPKG" 2> /dev/null | tail -n +2 | sed 's/^[[:space:]]*//' | sort | tr '\n' ' ')" \
            "/usr/local/bin/karicheck /usr/local/bin/karidns-zone /usr/local/share/man/man8/karicheck.8.gz /usr/local/share/man/man8/karidns-zone.8.gz "
        same "it provides what karidns-webadmin requires" "$(pkg query -F "$TPKG" '%y' | sort | tr '\n' ' ')" "karicheck karidns-zone "
        pkg query -F "$TPKG" '%dn' > "$T/tools.deps"
        grep -Eq '^(node|npm|karidns)' "$T/tools.deps" && bad "it depends on node or on another package of KariDNS" "$(cat "$T/tools.deps")" || ok "no dependency on node24 or on another package of KariDNS"
        case $TDB in both|sqlite3) grep -qx sqlite3 "$T/tools.deps" && ok "it depends on sqlite3" || bad "no dependency on sqlite3" "$(cat "$T/tools.deps")" ;; esac
        case $TDB in both|postgresql) grep -q '^postgresql[0-9]*-client$' "$T/tools.deps" && ok "it depends on postgresqlNN-client" || bad "no dependency on postgresqlNN-client" "$(cat "$T/tools.deps")" ;; esac
        mkdir "$T/tools" && tar -xf "$TPKG" -C "$T/tools" 2> /dev/null
        cmp -s "$ZONE" "$T/tools/usr/local/bin/karidns-zone" && cmp -s "$KARICHECK" "$T/tools/usr/local/bin/karicheck" && ok "the programs are the ones of the tree" || bad "a program in the package differs"
        same "...of mode 0555" "$(stat -f %Lp "$T/tools/usr/local/bin/karidns-zone" "$T/tools/usr/local/bin/karicheck" | tr '\n' ' ')" "555 555 "
        pkg query -F "$TPKG" '%e' | tr '\n' ' ' | grep -q 'karicheck db needs karidns-dbloader, which is not in this package' && ok "the description says that karicheck db does not work here" || bad "the description promises the check of databases" "$(pkg query -F "$TPKG" '%e')"
        if [ "$(id -u)" != 0 ]; then echo "SKIP: not root: the installation of the packages into a private root (pkg -r)"; else
            # the packages these two need, made again from the ones of this host, in the directory where pkg add looks for them
            R=$T/proot; D=$T/pdeps
            mkdir -p "$D" "$R/etc" "$R/var/db/pkg" "$R/usr/local" "$R/tmp"
            cp /etc/master.passwd /etc/group "$R/etc/" && pwd_mkdb -d "$R/etc" "$R/etc/master.passwd" && cp /etc/login.conf "$R/etc/" 2> /dev/null
            # (pkg looks for the libraries of the base system below the root too: "Missing shlib libc.so.7" without them)
            mkdir -p "$R/lib" "$R/usr/lib" && cp -P /lib/*.so.* "$R/lib/" && cp -P /usr/lib/*.so.* "$R/usr/lib/"
            need=$( { cat "$T/tools.deps"; echo node24; } | sort -u); seen=""
            while [ -n "$need" ]; do
                more=""
                for p in $need; do
                    case " $seen " in *" $p "*) continue ;; esac
                    seen="$seen $p"; more="$more $(pkg query '%dn' "$p")"
                done
                need=$(printf '%s\n' $more | sort -u)
            done
            # shellcheck disable=SC2086
            pkg create -l fast -o "$D" $seen > "$T/pdeps.out" 2>&1 || bad "the packages of the dependencies cannot be made" "$(tail -5 "$T/pdeps.out")"
            cp "$PKG" "$TPKG" "$D/"
            # a server package: a stand-in with the name, the provides and the two shared files of karidns-sqlite3 (the real one takes a full build: the release build tests with it)
            mkdir -p "$T/srv" "$T/srvroot/usr/local/bin" && cp "$ZONE" "$T/srvroot/usr/local/bin/karidns-zone" && cp "$KARICHECK" "$T/srvroot/usr/local/bin/karicheck"
            cat > "$T/srv/+MANIFEST" <<EOF
name: "karidns-sqlite3"
version: "9.9.9"
origin: "dns/karidns-sqlite3"
comment: "stand-in for the server package"
desc: "stand-in for the server package"
www: "https://example.test/"
maintainer: "nobody@example.test"
prefix: "/usr/local"
arch: "$(pkg config ABI)"
provides: [ "karidns-zone", "karicheck" ]
files: {
$(. packaging/freebsd/pkg_files.sh; pkg_files "$T/srvroot")
}
EOF
            pkg create -m "$T/srv" -r "$T/srvroot" -o "$T/srv" > "$T/srv.out" 2>&1
            SPKG=$(ls "$T"/srv/karidns-sqlite3-*.pkg 2> /dev/null | head -1)
            [ -n "$SPKG" ] && cp "$SPKG" "$D/" || bad "the stand-in server package cannot be made" "$(tail -5 "$T/srv.out")"
            padd() { env ASSUME_ALWAYS_YES=yes pkg -r "$R" add "$D/$(basename "$1")" > "$T/padd.out" 2>&1; }
            has() { pkg -r "$R" info -e "$1" > /dev/null 2>&1; }
            padd "$PKG"; { ! has karidns-webadmin && [ ! -e "$R/usr/local/sbin/karidns-webadmin" ] && grep -Eq 'Missing provide|needs karidns-zone' "$T/padd.out"; } && ok "pkg add refuses karidns-webadmin while nothing provides its programs" || bad "karidns-webadmin was installed without karidns-zone" "$(tail -5 "$T/padd.out")"
            padd "$TPKG" && has karidns-tools && [ -x "$R/usr/local/bin/karidns-zone" ] && ok "pkg add karidns-tools" || bad "karidns-tools was not installed" "$(tail -8 "$T/padd.out")"
            padd "$PKG" && has karidns-webadmin && [ -x "$R/usr/local/sbin/karidns-webadmin" ] && ok "pkg add karidns-webadmin on top of it" || bad "karidns-webadmin was not installed beside karidns-tools" "$(tail -8 "$T/padd.out")"
            pw -R "$R" usershow karidns-webadmin > /dev/null 2>&1 && ok "...with its user" || bad "the user karidns-webadmin was not made in the private root"
            [ -n "$SPKG" ] && { padd "$SPKG"; { ! has karidns-sqlite3 && has karidns-tools; } && grep -qi 'conflict' "$T/padd.out" && ok "pkg add refuses a server package beside karidns-tools (the same files)" || bad "a server package beside karidns-tools was not refused for its files" "$(tail -8 "$T/padd.out")"; }
            chflags -R noschg "$R"; rm -rf "$R" "$D"
        fi
    fi
fi

echo "-- the program in the installed layout"
[ "$($NODE "$L/webadmin/bin/karidns-webadmin.js" --version 2>&1)" = "karidns-webadmin $(cat "$ROOT/VERSION")" ] && ok "--version" || bad "--version" "$($NODE "$L/webadmin/bin/karidns-webadmin.js" --version 2>&1)"
(cd "$L/webadmin" && $NODE -e 'import("pg").then((m) => process.exit(typeof (m.default ?? m).Pool === "function" ? 0 : 1), () => process.exit(1))') && ok "the pg module is found from the installed program (node_modules next to webadmin/ and node/)" || bad "pg is not found in the installed layout"
command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed: the installed program on a database"; done_; }
[ -x "$ZONE" ] && [ -x "$KARICHECK" ] || { echo "SKIP: $ZONE or $KARICHECK is not built: the installed program on a database"; done_; }
"$ZONE" --version | grep -q sqlite3 || { echo "SKIP: $ZONE has no SQLite3 driver: the installed program on a database"; done_; }

cp "$ZONE" "$T/karidns-zone" && cp "$KARICHECK" "$T/karicheck" && chmod 755 "$T/karidns-zone" "$T/karicheck"      # (the rc script part runs the service as another user: the binaries must be where it can enter)
DB=$T/zones.sqlite3
AUTH=$T/auth.sqlite3
sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_ext.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_audit.sqlite3.sql > /dev/null || { bad "cannot make the zone file"; done_; }
sqlite3 "$AUTH" < db/karidns_auth.sqlite3.sql > /dev/null || { bad "cannot make the auth file"; done_; }
chmod 600 "$AUTH"
PORT=$(kari_port 0 $((22000 + $$ % 20000)))
CONF=$T/karidns-webadmin.conf
cat > "$CONF" <<EOF
listen = 127.0.0.1:$PORT
public-origin = http://127.0.0.1:$PORT
database = sqlite3
sqlite-file = $DB
auth-file = $AUTH
totp-key-file = $T/key/totp.key
karidns-zone = $T/karidns-zone
karicheck = $T/karicheck
scrypt-ln = 14
require-totp = none
log = stderr
EOF
mkdir -p "$T/key"
APP="$NODE $L/webadmin/bin/karidns-webadmin.js -c $CONF"
$APP --check > "$T/check.out" 2> "$T/check.err" && ok "--check is fine" || bad "--check" "$(cat "$T/check.err" "$T/check.out")"
grep -q "^ok: ui $L/webadmin/ui/" "$T/check.out" && ok "...and it reports the files of the web interface of the installed layout" || bad "--check does not report the files of the web interface" "$(grep -i '^.*ui' "$T/check.out" | head -3)"
$APP --create-admin admin > "$T/admin.out" 2> "$T/admin.err" && ok "--create-admin" || bad "--create-admin" "$(cat "$T/admin.err")"
PW=$(sed -n 's/^password (shown once): //p' "$T/admin.out")
$APP > "$T/server.log" 2>&1 &
SRV=$!
i=0; while [ $i -lt 150 ] && ! grep -q "started" "$T/server.log" 2> /dev/null; do sleep 0.2; i=$((i + 1)); done
grep -q "karidns-webadmin [^ ]* started" "$T/server.log" && ok "the server starts" || { bad "the server did not start" "$(cat "$T/server.log")"; done_; }
cat > "$T/probe.mjs" <<'EOF'
const base = process.argv[2];
const h = await fetch(`${base}/health`);
const r = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: process.argv[3], password: process.argv[4] }) });
const me = await fetch(`${base}/auth/me`, { headers: { Cookie: /karidns_session=[^;]+/.exec(r.headers.get('set-cookie'))[0] } });
console.log(h.status, r.status, me.status, (await me.json()).capabilities?.global);
EOF
same "/health, the login and /auth/me through the installed program" "$($NODE "$T/probe.mjs" "http://127.0.0.1:$PORT/api/v1" admin "$PW" 2>&1)" "200 200 200 true"
# the web interface from the unpacked package: the page and its policy, every file as the package holds it, the answers for what is not a file, nothing outside the map
cat > "$T/gui_probe.mjs" <<'EOF'
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
const [base, dir] = process.argv.slice(2);
const bad = [];
const raw = (method, p) => new Promise((resolve) => {
  const u = new URL(base);
  const req = http.request({ host: u.hostname, port: u.port, method, path: p }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
  req.on('error', () => resolve(0));
  req.end();
});
const walk = (d, rel = '') => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name), `${rel}/${e.name}`) : [`${rel}/${e.name}`]));
// (the page of mode = stateless is no part of a service with a database)
const files = walk(dir).filter((f) => f !== '/fleet.html');
let served = 0;
for (const rel of files) {
  const r = await fetch(`${base}${rel === '/index.html' ? '/' : `/ui${rel}`}`);
  const body = Buffer.from(await r.arrayBuffer());
  if (r.status !== 200 || !body.equals(fs.readFileSync(path.join(dir, rel)))) bad.push(`${rel}: ${r.status}`);
  else served++;
}
const page = await fetch(`${base}/`);
const csp = page.headers.get('content-security-policy') ?? '';
if (!csp.startsWith("default-src 'none'; script-src 'self'; style-src 'self'") || !csp.includes("require-trusted-types-for 'script'") || !csp.includes("frame-ancestors 'none'")) bad.push(`the policy of the page: ${csp}`);
if (page.headers.get('cache-control') !== 'no-store') bad.push('the page is kept');
if (page.headers.get('x-content-type-options') !== 'nosniff') bad.push('no nosniff');
if (page.headers.get('cross-origin-opener-policy') !== 'same-origin') bad.push('no COOP');
const js = await fetch(`${base}/ui/js/app.js`);
if (!/^text\/javascript/.test(js.headers.get('content-type') ?? '')) bad.push(`app.js is ${js.headers.get('content-type')}`);
const again = await fetch(`${base}/ui/js/app.js`, { headers: { 'If-None-Match': js.headers.get('etag') ?? '' } });
if (again.status !== 304) bad.push(`the entity tag gives ${again.status}, not 304`);
const head = await fetch(`${base}/`, { method: 'HEAD' });
if (head.status !== 200 || (await head.text()) !== '') bad.push('HEAD /');
const post = await fetch(`${base}/`, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' } });
if (post.status !== 405 || !/GET/.test(post.headers.get('allow') ?? '')) bad.push(`POST / is ${post.status}`);
for (const p of ['/ui/fleet.html', '/ui/nothing.js', '/nothing', '/etc/passwd', '/ui/', '/ui', '/ui/js/', '/ui/%2e%2e/%2e%2e/etc/passwd', '/ui/js/app.js%00', '/ui/..%2f..%2fetc%2fpasswd']) {
  const s = await raw('GET', p);
  if (s !== 404 && s !== 400) bad.push(`GET ${p} is ${s}`);
}
const rawTraversal = await raw('GET', '/ui/../../../../etc/passwd');
if (rawTraversal !== 404) bad.push(`a path with .. is ${rawTraversal}`);
console.log(bad.length === 0 ? `ok ${served}` : bad.join('; '));
EOF
GUI_OUT=$($NODE "$T/gui_probe.mjs" "http://127.0.0.1:$PORT" "$L/webadmin/ui" 2>&1)
case "$GUI_OUT" in ok\ *) ok "the unpacked service answers GET / with the page and the policy of the GUI, serves the ${GUI_OUT#ok } files of webadmin/ui byte for byte (all but the page of the stateless mode), 304 for the entity tag, 405/404 for the rest" ;; *) bad "the web interface of the unpacked package" "$GUI_OUT" ;; esac
kill -TERM "$SRV" 2> /dev/null
i=0; while [ $i -lt 300 ] && kill -0 "$SRV" 2> /dev/null; do sleep 0.1; i=$((i + 1)); done
kill -0 "$SRV" 2> /dev/null && { bad "the server did not stop after SIGTERM"; kill -KILL "$SRV"; } || { wait "$SRV" 2> /dev/null; same "SIGTERM stops it with status 0" "$?" 0; }
SRV=""
same "the TOTP key file was made with mode 0600" "$(stat -f %Lp "$T/key/totp.key")" 600

echo "-- the rc script (root)"
if [ "$(id -u)" != 0 ]; then echo "SKIP: not root: the rc script is started only as root"; done_; fi
id nobody > /dev/null 2>&1 || { echo "SKIP: no user nobody for the rc script test"; done_; }
for _d in /var/run/karidns_webadmin /var/run/karidns_webadmin_pid; do
    [ -e "$_d" ] && { echo "SKIP: $_d exists (a real karidns_webadmin service?): the rc script test would use its directory"; done_; }
done
RCDIRS=1
# the service user of the test is `nobody`: the files it uses are its own, and the directories above them can be entered
chown nobody "$DB" "$AUTH"
chown nobody "$T/key" && rm -f "$T/key/totp.key"
chmod 755 "$T" "$T/root" "$T/root/usr" "$T/root/usr/local" "$T/root/usr/local/libexec" "$L" 2> /dev/null
chown nobody "$T"
# (0.7: the directories above the one the start makes must be root's, so it is made in a directory of root outside $T, which is nobody's)
RKD=$(mktemp -d "${TMPDIR:-/tmp}/karidns_webadmin_rc.XXXXXX") || { bad "mktemp"; done_; }
chmod 755 "$RKD"
KEYDIR=$RKD/keys
cat > "$T/wrapper.sh" <<EOF
#!/bin/sh
exec $NODE $L/webadmin/bin/karidns-webadmin.js "\$@"
EOF
chmod 755 "$T/wrapper.sh"
sed -e "s|^totp-key-file = .*|totp-key-file = $KEYDIR/totp.key|" -e 's/^log = .*/log = stderr/' "$CONF" > "$T/rc.conf" && mv "$T/rc.conf" "$CONF"
chmod 644 "$CONF"
RC="env karidns_webadmin_user=nobody karidns_webadmin_config=$CONF karidns_webadmin_wrapper=$T/wrapper.sh sh $ROOT/packaging/freebsd/rc.d/karidns_webadmin"
$RC oneconfigtest > "$T/rc_cfg.out" 2>&1 && ok "configtest runs --check as the service user" || bad "configtest" "$(cat "$T/rc_cfg.out")"
grep -q "the configuration is fine" "$T/rc_cfg.out" && ok "...and the configuration is fine" || bad "configtest output" "$(cat "$T/rc_cfg.out")"
[ ! -e "$KEYDIR" ] && ok "...and makes nothing (the start makes the directory of the TOTP key)" || bad "configtest made the directory of the TOTP key"
$RC onestart > "$T/rc_start.out" 2>&1 && ok "onestart" || bad "onestart" "$(cat "$T/rc_start.out")"
[ -d "$KEYDIR" ] && same "the start made the directory of the TOTP key, mode 0700" "$(stat -f %Lp "$KEYDIR")" 700 || bad "the directory of the TOTP key was not made"
same "...owned by the service user" "$(stat -f %Su "$KEYDIR")" nobody
i=0; while [ $i -lt 150 ] && ! $NODE -e "fetch('http://127.0.0.1:$PORT/api/v1/health').then((r) => process.exit(r.status === 200 ? 0 : 1), () => process.exit(1))"; do sleep 0.2; i=$((i + 1)); done
$NODE -e "fetch('http://127.0.0.1:$PORT/api/v1/health').then((r) => process.exit(r.status === 200 ? 0 : 1), () => process.exit(1))" && ok "the daemon answers /health" || bad "the daemon does not answer" "$(cat "$T/rc_start.out")"
# both pid files through a bounded wait, as in run_signer_pkg_test.sh (CI flake row 60)
SUP=""; CHILD=""
i=0; while [ $i -lt 300 ] && { [ -z "$SUP" ] || [ -z "$CHILD" ]; }; do SUP=$(cat /var/run/karidns_webadmin_pid/supervisor.pid 2> /dev/null); CHILD=$(cat /var/run/karidns_webadmin_pid/child.pid 2> /dev/null); [ -n "$SUP" ] && [ -n "$CHILD" ] && break; sleep 0.1; i=$((i + 1)); done
{ [ -n "$SUP" ] && kill -0 "$SUP" 2> /dev/null; } && ok "the supervisor pid file names a live process" || bad "no live supervisor ($SUP)"
{ [ -n "$CHILD" ] && kill -0 "$CHILD" 2> /dev/null; } && ok "the child pid file names a live process" || bad "no live child ($CHILD)"
same "the pid directory is root's (0.7.x: the service user cannot swap a pid file), the directory of the socket the service user's" "$(stat -f %Su /var/run/karidns_webadmin_pid /var/run/karidns_webadmin | tr '\n' ' ')" "root nobody "
same "...and both pid files are the service user's" "$(stat -f %Su /var/run/karidns_webadmin_pid/supervisor.pid /var/run/karidns_webadmin_pid/child.pid | tr '\n' ' ')" "nobody nobody "
same "the daemon runs as the service user" "$(ps -o user= -p "$CHILD" 2> /dev/null | tr -d ' ')" nobody
$RC onestatus > /dev/null 2>&1 && ok "status finds it" || bad "status"
# reload = SIGHUP: public-origin is read again (a login that names the new origin is refused before, accepted after)
# the password goes in the environment: as an argument one that starts with '-' (it is random base64url) is read by node as an option
login() { KW_PW="$PW" $NODE -e "fetch('http://127.0.0.1:$PORT/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: '$1' }, body: JSON.stringify({ user: 'admin', password: process.env.KW_PW }) }).then((r) => console.log(r.status))"; }
same "a login with the origin of the new configuration is refused at first" "$(login http://127.0.0.1:$((PORT + 1)))" 403
sed -i '' "s|^public-origin = .*|public-origin = http://127.0.0.1:$((PORT + 1))|" "$CONF"
$RC onereload > "$T/rc_reload.out" 2>&1 && ok "reload" || bad "reload" "$(cat "$T/rc_reload.out")"
sleep 1
same "...and accepted after the reload (SIGHUP read the configuration again)" "$(login http://127.0.0.1:$((PORT + 1)))" 200
{ kill -0 "$CHILD" 2> /dev/null && [ "$(cat /var/run/karidns_webadmin_pid/child.pid)" = "$CHILD" ]; } && ok "the same process went on (no restart)" || bad "the process was restarted by the reload"
$RC onestop > "$T/rc_stop.out" 2>&1 && ok "onestop" || bad "onestop" "$(cat "$T/rc_stop.out")"
i=0; while [ $i -lt 300 ] && kill -0 "$CHILD" 2> /dev/null; do sleep 0.1; i=$((i + 1)); done
kill -0 "$CHILD" 2> /dev/null && { bad "the daemon is still running"; kill -KILL "$CHILD" "$SUP" 2> /dev/null; } || ok "the daemon is gone"
# the supervisor exits after it has reaped the child: wait for it too (bounded), not one look right after the child is gone
i=0; while [ $i -lt 300 ] && kill -0 "$SUP" 2> /dev/null; do sleep 0.1; i=$((i + 1)); done
kill -0 "$SUP" 2> /dev/null && { bad "the supervisor is still running 10 s after the stop" "$(ps -o pid,stat,etime,command -p "$SUP" 2> /dev/null)"; kill -KILL "$SUP" 2> /dev/null; } || ok "...and the supervisor"
[ ! -e /var/run/karidns_webadmin_pid/child.pid ] && ok "the child pid file is removed after the stop" || bad "child.pid is left"
rm -rf /var/run/karidns_webadmin /var/run/karidns_webadmin_pid
$RC onereload > /dev/null 2>&1 && bad "reload of a service that is not running succeeded" || ok "reload says 'not running' and fails when nothing runs"
done_

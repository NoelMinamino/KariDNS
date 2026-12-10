#!/bin/sh
# run_rc_service_dirs_test.sh - the directories the rc scripts of karidns-signer and karidns-webadmin make (0.7; packaging/freebsd/rc.d/karidns_signer
# karidns_signer_dirs, rc.d/karidns_webadmin karidns_webadmin_dirs; docs/karidns-signer.md, docs/karidns-webadmin.md).
#
# Neither script ever changes the owner or mode of a directory that exists, makes a missing directory only in an existing parent (the signer also
# /var/db/karidns-signer, the parent of its default work-dir), refuses a relative path, a . or .. component and a symbolic link in the path, and
# makes nothing for configtest.  The signer refuses an existing work-dir that karidns-signer --check would refuse (not the user's, or open to group
# or others: workdir.js checkWorkDir).  The scripts run with a stub of rc.subr, id(1), install(1) (recorded, so nothing is made), su(1), mount(8)
# and the program (karidns_*_wrapper); /var/db and /var/run in the scripts are replaced by directories of the test, so nothing of the host is used or changed:
#   signer: the default work-dir on a fresh installation (parent and work directory made), configtest on it (nothing made, the note, --check run),
#   an existing work-dir of the user (left as it is), one of another user or with mode 0755 (refused, left as it is, also by configtest), work-dir
#   in /var/tmp (only the work directory is made, never /var/tmp), a missing parent, a relative path, a .. component, a symbolic link in the path,
#   a file in the place of the work directory, the tmpfs mounted on the work directory;
#   webadmin: the default directory of the TOTP key (made at start, not by configtest), an existing one of another user (left alone), a missing
#   parent, a symbolic link, a .. component.
# FreeBSD only (stat -f, the rc scripts); everything it writes is in its own temporary directory, as root or not.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -10 | sed 's/^/         /'; }
[ "$(uname -s)" = FreeBSD ] || { echo "SKIP: not FreeBSD (the rc scripts and stat -f)"; exit 0; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_rcdirs.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 130' INT TERM
ME=$(id -u)
TRUST=$ME
if [ "$ME" = 0 ] && [ "$(stat -f %u /)" != 0 ]; then
    TRUST=$(stat -f %u /)
    echo "  (/ belongs to uid $TRUST on this host, not to root: the rc scripts would refuse every work-dir here; the test trusts that uid too)"
fi

# the stub rc.subr: run_rc_command runs its argument; id knows "svc" (the uid of this test, so that its directories are svc's) and "other"
cat > "$T/rc.subr" <<'EOF'
load_rc_config() { :; }
run_rc_command() { eval "$1"; }
warn() { echo "${name}: WARNING: $*" >&2; }
checkyesno() { eval "_v=\${$1}"; case "$_v" in [Yy][Ee][Ss]) return 0 ;; *) return 1 ;; esac; }
id() {
    case "$1:$2" in
        -u:svc) echo "$SVC_UID" ;;
        -g:svc|-gn:svc) echo svcg ;;
        -u:other) echo 4242 ;;
        -g:other|-gn:other) echo otherg ;;
        -u:*|-g:*|-gn:*) return 1 ;;
        *) command id "$@" ;;
    esac
}
install() { echo "install $*" >> "$RC_LOG"; }
mount() { [ "$1" = -p ] && return 0; echo "mount $*" >> "$RC_LOG"; }
su() { while [ $# -gt 0 ]; do [ "$1" = -c ] && { sh -c "$2"; return; }; shift; done; }
kill() { echo "kill $*" >> "$RC_LOG"; }
# 0.7.x (R3 PR 4): SWAP_FILE names a pid file that the service user replaces by a FIFO after the tests of the rc script and before its read (head and timeout are the
# commands that open it): the race itself, made certain
_swap() { [ -n "${SWAP_FILE:-}" ] && [ -f "$SWAP_FILE" ] && { rm -f "$SWAP_FILE"; mkfifo "$SWAP_FILE"; }; return 0; }
head() { _swap; command head "$@"; }
timeout() { _swap; command timeout "$@"; }
EOF
printf '#!/bin/sh\necho "program $*" >> "$RC_LOG"\n' > "$T/program"
chmod 755 "$T/program"
mkdir -p "$T/var/db"
for s in signer webadmin; do
    # (the directories of the test are ours: the owner the directories above a work-dir may have besides root is this user; as root, the owner of /
    # when a host has given / to another user)
    sed -e "s|^\. /etc/rc.subr$|. $T/rc.subr|" -e "s|/var/db|$T/var/db|g" -e "s|/var/run/|$T/var/run/|g" -e "s|^_rcdirs_trusted_uid=0 |_rcdirs_trusted_uid=$TRUST |" "$ROOT/packaging/freebsd/rc.d/karidns_$s" > "$T/rc_$s"
    grep -q "^\. $T/rc.subr$" "$T/rc_$s" || { echo "  [FAIL] rc.d/karidns_$s does not source /etc/rc.subr"; exit 1; }
    grep -q "^_rcdirs_trusted_uid=$TRUST " "$T/rc_$s" || { echo "  [FAIL] rc.d/karidns_$s has no _rcdirs_trusted_uid"; exit 1; }
done
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')"; fi; }
# sig CMD WORKDIR [USERUID] [TMPFS]: run the signer's rc script (onestart's precmd or configtest) with work-dir WORKDIR (none: the default)
sig() {
    : > "$T/log"
    if [ "$2" = none ]; then : > "$T/s.conf"; else printf 'work-dir = %s\n' "$2" > "$T/s.conf"; fi
    SVC_UID=${3:-$ME} RC_LOG=$T/log karidns_signer_user=svc karidns_signer_config=$T/s.conf karidns_signer_wrapper=$T/program \
        karidns_signer_tmpfs=${4:-NO} sh "$T/rc_signer" "$1" > "$T/out" 2>&1
}
# made: the directories install was asked to make, one per line (the pid directory left out)
made() { awk '$1 == "install" { print $NF }' "$T/log" | grep -v '/var/run/' ; }

echo "-- karidns-signer: the default work-dir ($T/var/db standing for /var/db)"
if sig karidns_signer_prestart none; then ok "a fresh installation: the start goes on"; else bad "fresh installation refused" "$(cat "$T/out")"; fi
same "...it makes /var/db/karidns-signer (root's, 0755: 0.7) and the work directory, the user's, 0700" "$(awk '$1 == "install" && $NF !~ /var\/run/ { sub(/^install /, ""); print }' "$T/log" | tr '\n' '|')" "-d -o root -g wheel -m 0755 $T/var/db/karidns-signer|-d -o svc -g svcg -m 0700 $T/var/db/karidns-signer/work|"
grep -qx "install -d -o root -g wheel -m 0755 $T/var/run/karidns_signer" "$T/log" && ok "...and the pid directory: root's (the user cannot swap a pid file in it)" || bad "no pid directory" "$(cat "$T/log")"
grep -qx "install -o svc -g svcg -m 0600 /dev/null $T/var/run/karidns_signer/supervisor.pid" "$T/log" && grep -qx "install -o svc -g svcg -m 0600 /dev/null $T/var/run/karidns_signer/child.pid" "$T/log" && ok "...with both pid files made for the user, empty (daemon opens them)" || bad "no pid files made" "$(cat "$T/log")"
sig karidns_signer_configtest none
same "configtest on it makes nothing" "$(grep -c '^install' "$T/log")" 0
grep -q 'does not exist yet: start makes it' "$T/out" && grep -q '^program --check' "$T/log" && ok "...says the start makes the work directory, and runs --check" || bad "configtest, fresh" "$(cat "$T/out" "$T/log")"

echo "-- karidns-signer: an existing work-dir is never changed"
mkdir -p "$T/own/work" && chmod 700 "$T/own/work"
sig karidns_signer_prestart "$T/own/work" && [ -z "$(made)" ] && ok "a work-dir of the user, 0700: used as it is (no install)" || bad "own work-dir" "$(cat "$T/out" "$T/log")"
sig karidns_signer_prestart "$T/own/work" 4242 && bad "a work-dir of another user was accepted" || { [ -z "$(made)" ] && grep -q 'is not a directory of svc with mode 0700: it is left as it is' "$T/out" && ok "a work-dir of another user: refused, left as it is" || bad "work-dir of another user" "$(cat "$T/out" "$T/log")"; }
sig karidns_signer_configtest "$T/own/work" 4242 && bad "configtest accepted a work-dir of another user" || { [ -z "$(cat "$T/log")" ] && ok "...configtest refuses it too and changes nothing" || bad "configtest, another user" "$(cat "$T/log")"; }
chmod 755 "$T/own/work"
sig karidns_signer_prestart "$T/own/work" && bad "a work-dir with mode 0755 was accepted" || { [ "$(stat -f %Lp "$T/own/work")" = 755 ] && grep -q 'mode 755' "$T/out" && ok "a work-dir with mode 0755: refused, its mode left as it is" || bad "work-dir 0755" "$(cat "$T/out")"; }
chmod 700 "$T/own/work"
mkdir -p "$T/tm" && TM="$T/tm/stays"; [ -d "$TM" ] || mkdir "$TM"
sig karidns_signer_prestart "$TM/../work" && bad "a .. component was accepted" || { [ -z "$(made)" ] && grep -q '\. or \.\. component' "$T/out" && ok "a .. component: refused" || bad ".. component" "$(cat "$T/out")"; }

echo "-- karidns-signer: where a missing work-dir may be made"
W=/var/tmp/karidns-rcdirs-test-$$
[ -e "$W" ] && { bad "$W exists"; }
sig karidns_signer_prestart "$W" && bad "a work-dir in /var/tmp was accepted (the user could rename it there)" || { [ -z "$(made)" ] && grep -q "/var/tmp may be written by others" "$T/out" && ok "work-dir in /var/tmp: refused (0.7: others may write /var/tmp, and the user could rename its own directory there), nothing made" || bad "work-dir in /var/tmp" "$(cat "$T/out" "$T/log")"; }
[ ! -e "$W" ] && ok "...(install is a stub: nothing was made on the host)" || bad "$W was made on the host"
sig karidns_signer_prestart "$T/nope/work" && bad "a work-dir with a missing parent was accepted" || { [ -z "$(made)" ] && grep -q "the parent $T/nope of work-dir .* does not exist: create it" "$T/out" && ok "a missing parent (not /var/db/karidns-signer): refused, nothing made" || bad "missing parent" "$(cat "$T/out" "$T/log")"; }
sig karidns_signer_prestart "relative/work" && bad "a relative work-dir was accepted" || { [ -z "$(made)" ] && grep -q 'is not an absolute path' "$T/out" && ok "a relative path: refused" || bad "relative path" "$(cat "$T/out")"; }
mkdir -p "$T/real" && ln -s "$T/real" "$T/link"
sig karidns_signer_prestart "$T/link/work" && bad "a work-dir through a symbolic link was accepted" || { [ -z "$(made)" ] && grep -q "$T/link is a symbolic link" "$T/out" && ok "a symbolic link in the path: refused, nothing made" || bad "symbolic link" "$(cat "$T/out")"; }
ln -s "$T/own/work" "$T/worklink"
sig karidns_signer_prestart "$T/worklink" && bad "a work-dir that is a symbolic link was accepted" || ok "a work-dir that is itself a symbolic link: refused"
: > "$T/afile"
sig karidns_signer_prestart "$T/afile" && bad "a file as work-dir was accepted" || { grep -q 'exists and is not a directory' "$T/out" && ok "a file in the place of the work directory: refused" || bad "file as work-dir" "$(cat "$T/out")"; }
sig karidns_signer_prestart "$T/own/new" "" YES && { grep -q "^install -d -o svc -g svcg -m 0700 $T/own/new$" "$T/log" && grep -q "^mount -t tmpfs .*mode=0700,uid=$ME.* tmpfs $T/own/new$" "$T/log" && ok "tmpfs: the work directory is made, then the tmpfs mounted on it" || bad "tmpfs" "$(cat "$T/log")"; } || bad "tmpfs start refused" "$(cat "$T/out")"

echo "-- karidns-signer: the directories above the work-dir are root's (0.7: the user could swap the path between the checks and the mount)"
mkdir -p "$T/open/work" && chmod 700 "$T/open/work" && chmod 777 "$T/open"
sig karidns_signer_prestart "$T/open/work" "" YES && bad "a work-dir in a directory that others may write was accepted" || { [ -z "$(made)" ] && ! grep -q '^mount' "$T/log" && grep -q "$T/open may be written by others (mode 0777)" "$T/out" && ok "a parent that others may write: refused, no mount" || bad "parent 0777" "$(cat "$T/out" "$T/log")"; }
sig karidns_signer_configtest "$T/open/work" && bad "configtest accepted it" || ok "...configtest refuses it too"
chmod 1777 "$T/open"
sig karidns_signer_prestart "$T/open/work" "" YES && ok "...a sticky one is accepted when its entry is root's (the test's uid stands for root here)" || bad "sticky parent, entry of root" "$(cat "$T/out")"
if [ "$ME" = 0 ]; then
    chown 4242 "$T/open/work"
    sig karidns_signer_prestart "$T/open/work" 4242 YES && bad "a work-dir of the user in a sticky directory was accepted (the user may rename its own entry)" || { ! grep -q '^mount' "$T/log" && grep -q "may be written by others (mode 1777)" "$T/out" && ok "root: ...not when the entry is the user's (it could rename it), no mount" || bad "sticky parent, entry of the user" "$(cat "$T/out" "$T/log")"; }
    chown 0 "$T/open/work"
fi
chmod 755 "$T/open"
sig karidns_signer_prestart "$T/open/work" "" YES && grep -q "^mount -t tmpfs .* $T/open/work$" "$T/log" && ok "...and accepted once it is closed to others" || bad "parent 0755" "$(cat "$T/out" "$T/log")"
if [ "$ME" = 0 ]; then
    # the layout of 0.6 and of the 0.7 betas: /var/db/karidns-signer was the user's
    mkdir -p "$T/var/db/karidns-signer/work" && chown 4242 "$T/var/db/karidns-signer" "$T/var/db/karidns-signer/work" && chmod 700 "$T/var/db/karidns-signer" "$T/var/db/karidns-signer/work"
    sig karidns_signer_prestart none 4242 YES && bad "a parent of the service user was accepted" || { [ -z "$(made)" ] && ! grep -q '^mount' "$T/log" && grep -q "karidns-signer belongs to uid 4242: the directories above the work directory must be root's (chown root:wheel" "$T/out" && ok "root: /var/db/karidns-signer of the user (the old layout) is refused with the fix, no mount" || bad "old layout" "$(cat "$T/out" "$T/log")"; }
    rm -rf "$T/var/db/karidns-signer"
else
    echo "  (not root: a parent of another user cannot be made; the mode cases above stand for it)"
fi

echo "-- the package's post-install gives /var/db/karidns-signer of the user back to root (0.7, so that pkg upgrade leaves a service that starts)"
# the script of packaging/freebsd/MANIFEST.signer.in with chown / chmod recorded, the service user's name replaced by the owner of the test's directories
awk '/post-install: <<EOD/ { on = 1; next } on && /^EOD/ { exit } on' "$ROOT/packaging/freebsd/MANIFEST.signer.in" | tr -d '\r' > "$T/postinst.body"
{ printf 'chown() { echo "chown $*" >> "$RC_LOG"; }\nchmod() { echo "chmod $*" >> "$RC_LOG"; }\n'; sed "s/= karidns-signer ]/= $(id -un) ]/" "$T/postinst.body"; } > "$T/postinst.sh"
grep -q 'karidns-signer' "$T/postinst.body" || bad "MANIFEST.signer.in has no post-install script for /var/db/karidns-signer"
mkdir -p "$T/pr/var/db/karidns-signer/work"
: > "$T/log"; PKG_ROOTDIR=$T/pr RC_LOG=$T/log sh "$T/postinst.sh" > "$T/out" 2>&1
same "the directory of the user: root:wheel 0755, the work directory below left alone" "$(tr '\n' '|' < "$T/log")" "chown -h root:wheel $T/pr/var/db/karidns-signer|chmod 0755 $T/pr/var/db/karidns-signer|"
rm -rf "$T/pr/var/db/karidns-signer" && mkdir -p "$T/pr/real" && ln -s "$T/pr/real" "$T/pr/var/db/karidns-signer"
: > "$T/log"; PKG_ROOTDIR=$T/pr RC_LOG=$T/log sh "$T/postinst.sh" > "$T/out" 2>&1
same "...a symbolic link in its place is not followed" "$(cat "$T/log")" ""
rm -f "$T/pr/var/db/karidns-signer"
: > "$T/log"; PKG_ROOTDIR=$T/pr RC_LOG=$T/log sh "$T/postinst.sh" > "$T/out" 2>&1
same "...a fresh installation: nothing to do (the rc script makes it root's)" "$(cat "$T/log")" ""

echo "-- reload and stop signal only a process of the service user (0.7: the pid files are the user's)"
RUN=$T/var/run/karidns_signer
mkdir -p "$RUN" "$T/var/run/karidns_webadmin" "$T/var/run/karidns_webadmin_pid"
sleep 300 &
SLP=$!
for s in signer webadmin; do
    case $s in signer) R=$T/var/run/karidns_signer ;; *) R=$T/var/run/karidns_webadmin_pid ;; esac
    rc() { : > "$T/log"; env SVC_UID="$2" RC_LOG="$T/log" "karidns_${s}_user=svc" "karidns_${s}_config=$T/s.conf" "karidns_${s}_wrapper=$T/program" timeout 20 sh "$T/rc_$s" "$1" > "$T/out" 2>&1; }
    printf '%s\n' "$SLP" > "$R/child.pid"
    rc karidns_${s}_reload "$ME" && grep -qx "kill -HUP $SLP" "$T/log" && ok "$s: reload signals the user's process" || bad "$s reload" "$(cat "$T/out" "$T/log")"
    rc karidns_${s}_reload 4242 && bad "$s: a process of another user was signalled" || { [ -z "$(cat "$T/log")" ] && grep -q "names $SLP, which is not a process of svc: nothing is signalled" "$T/out" && ok "$s: ...not a process of another user (root's init, anybody's)" || bad "$s other user" "$(cat "$T/out" "$T/log")"; }
    for p in -1 0 1x 0042 "$SLP
$SLP" "$SLP $SLP"; do
        printf '%s\n' "$p" > "$R/child.pid"
        pp=$(printf '%s' "$p" | tr '\n' '|')
        rc karidns_${s}_reload "$ME" && bad "$s: pid file '$pp' accepted" || { [ -z "$(cat "$T/log")" ] && ok "$s: pid file '$pp': nothing is signalled (-1 would be every process; two lines are not joined)" || bad "$s pid '$pp'" "$(cat "$T/log")"; }
    done
    rm -f "$R/child.pid" && mkfifo "$R/child.pid"
    rc karidns_${s}_reload "$ME" && bad "$s: a FIFO accepted" || { grep -q 'is not running' "$T/out" && ok "$s: a FIFO as the pid file does not hold the reload" || bad "$s FIFO" "$(cat "$T/out")"; }
    rm -f "$R/child.pid"
    # the swap between the tests and the read: the FIFO appears after [ -f ] and [ ! -L ] passed (a FIFO that is there from the start is refused by them)
    printf '%s\n' "$SLP" > "$R/child.pid"
    SWAP_FILE=$R/child.pid; export SWAP_FILE
    rc karidns_${s}_reload "$ME"; _st=$?; unset SWAP_FILE
    if [ $_st = 124 ]; then bad "$s: a FIFO put in place of child.pid after the tests held the reload (timeout of the test)" "$(cat "$T/out")"
    elif [ $_st != 0 ] && grep -q 'is not running' "$T/out" && [ -z "$(cat "$T/log")" ]; then ok "$s: a FIFO swapped in after the tests does not hold the reload (read with a time limit)"
    else bad "$s FIFO swap" "status $_st: $(cat "$T/out" "$T/log")"; fi
    rm -f "$R/child.pid"
    rc "rc_pid=$SLP; karidns_${s}_prestop" "$ME" && ok "$s: stop goes on for the user's supervisor" || bad "$s prestop" "$(cat "$T/out")"
    rc "rc_pid=$SLP; karidns_${s}_prestop" 4242 && bad "$s: stop signalled another user's process" || { grep -q "supervisor.pid names $SLP, which is not a process of svc" "$T/out" && ok "$s: ...not a process of another user" || bad "$s prestop other" "$(cat "$T/out")"; }
    printf '%s\n' 1 > "$R/supervisor.pid"; printf '%s\n' 1 > "$R/child.pid"
    rc karidns_${s}_poststop "$ME"; [ ! -e "$R/supervisor.pid" ] && [ ! -e "$R/child.pid" ] && ok "$s: after the stop both pid files are removed (the daemon cannot remove its own in root's directory)" || bad "$s poststop" "$(cat "$T/out")"
done
command kill "$SLP" 2>/dev/null; wait "$SLP" 2>/dev/null

echo "-- karidns-webadmin: the directory of the TOTP key"
wa() {
    : > "$T/log"
    if [ "$2" = none ]; then : > "$T/w.conf"; else printf 'totp-key-file = %s\n' "$2" > "$T/w.conf"; fi
    SVC_UID=${3:-$ME} RC_LOG=$T/log karidns_webadmin_user=svc karidns_webadmin_config=$T/w.conf karidns_webadmin_wrapper=$T/program sh "$T/rc_webadmin" "$1" > "$T/out" 2>&1
}
wa karidns_webadmin_prestart none && same "the default (/var/db/karidns-webadmin): made at start, the user's, 0700" "$(made | tr '\n' '|')" "$T/var/db/karidns-webadmin|" || bad "webadmin default" "$(cat "$T/out")"
grep -qx "install -d -o root -g wheel -m 0755 $T/var/run/karidns_webadmin_pid" "$T/log" && grep -qx "install -d -o svc -g svcg -m 0755 $T/var/run/karidns_webadmin" "$T/log" && grep -qx "install -o svc -g svcg -m 0600 /dev/null $T/var/run/karidns_webadmin_pid/supervisor.pid" "$T/log" && grep -qx "install -o svc -g svcg -m 0600 /dev/null $T/var/run/karidns_webadmin_pid/child.pid" "$T/log" && ok "...the pid directory is root's with both pid files made for the user, the directory of the socket stays the user's" || bad "webadmin pid directory" "$(cat "$T/log")"
wa karidns_webadmin_configtest none
same "...configtest makes nothing" "$(grep -c '^install' "$T/log")" 0
grep -q 'does not exist yet: start makes it' "$T/out" && grep -q '^program --check' "$T/log" && ok "...says so and runs --check" || bad "webadmin configtest" "$(cat "$T/out" "$T/log")"
mkdir -p "$T/keys"
wa karidns_webadmin_prestart "$T/keys/totp.key" 4242 && [ -z "$(made)" ] && ok "an existing directory of another user: left alone" || bad "webadmin existing directory" "$(cat "$T/out" "$T/log")"
wa karidns_webadmin_prestart "$T/nope/keys/totp.key" && bad "webadmin: a missing parent was accepted" || { [ -z "$(made)" ] && grep -q 'does not exist: create it' "$T/out" && ok "a missing parent: refused, nothing made" || bad "webadmin missing parent" "$(cat "$T/out")"; }
wa karidns_webadmin_prestart "$T/link/keys/totp.key" && bad "webadmin: a symbolic link was accepted" || { [ -z "$(made)" ] && ok "a symbolic link in the path: refused" || bad "webadmin symbolic link" "$(cat "$T/log")"; }
wa karidns_webadmin_prestart "$T/keys/../k2/totp.key" && bad "webadmin: a .. component was accepted" || ok "a .. component: refused"
mkdir -p "$T/open2" && chmod 777 "$T/open2"
wa karidns_webadmin_prestart "$T/open2/keys/totp.key" && bad "webadmin: a directory made in a parent that others may write" || { [ -z "$(made)" ] && grep -q "$T/open2 may be written by others" "$T/out" && ok "0.7: a missing directory in a parent that others may write: refused, nothing made (install -d follows a link)" || bad "webadmin parent 0777" "$(cat "$T/out" "$T/log")"; }

echo
echo "=== run_rc_service_dirs_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

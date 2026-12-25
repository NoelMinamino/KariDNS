#!/bin/sh
# run_pkg_rootdir_test.sh - the install scripts of the FreeBSD packages (packaging/freebsd/MANIFEST.in, MANIFEST.signer.in, MANIFEST.webadmin.in) with
# PKG_ROOTDIR, the directory of `pkg -r DIR` (Review 3, 0.7.x; docs/distribution.md "Created by the package").  pkg runs the scripts of a package that is
# installed into DIR on the host, with PKG_ROOTDIR=DIR: they must make the user and the group in DIR (pw -R DIR), the directories below DIR and look
# for karidns-zone, karicheck and karidns-signzone below DIR, never on the host.  /var/db/karidns is made only when it does not exist: an existing one belongs to the
# operator (its owner and mode are not reset by an install or an upgrade).  The scripts run with stubs of pw(8) and install(1) that record their
# arguments, so nothing of the host is used or changed; this test runs on every system with a POSIX sh.
#   pre-install of karidns, karidns-signer, karidns-webadmin: every pw call has -R DIR (none without PKG_ROOTDIR), the refusal of the two
#   Node.js packages looks at DIR/usr/local/bin (karidns-zone, karicheck, karidns-signzone);
#   post-install of karidns: /var/run/karidns and /var/db/karidns below DIR, the second one only when it is not there.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -10 | sed 's/^/         /'; }
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_pkgroot.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT TERM
R=$T/root
LOG=$T/log
mkdir -p "$T/bin" "$R"
# pw: the user and the group are never there (the scripts then make them); install: only recorded
cat > "$T/bin/pw" <<'EOF'
#!/bin/sh
echo "pw $*" >> "$STUB_LOG"
# PW_UID: the service user is in the passwd of DIR with that uid (the post-install of karidns-signer asks for it); else it is never there
case " $* " in *" usershow "*) [ -n "${PW_UID:-}" ] && { echo "karidns-signer:*:$PW_UID:$PW_UID::0:0:KariDNS signer:/var/db/karidns-signer:/usr/sbin/nologin"; exit 0; } ;; esac
case " $* " in *" groupshow "*|*" usershow "*) exit 1 ;; esac
exit 0
EOF
cat > "$T/bin/install" <<'EOF'
#!/bin/sh
echo "install $*" >> "$STUB_LOG"
EOF
for c in chown chmod; do printf '#!/bin/sh\necho "%s $*" >> "$STUB_LOG"\n' "$c" > "$T/bin/$c"; chmod 755 "$T/bin/$c"; done
chmod 755 "$T/bin/pw" "$T/bin/install"

# script_of FILE SECTION: the body of `SECTION: <<EOD` ... EOD of a MANIFEST (the package scripts are not run by pkg here)
script_of() { awk -v s="$2:" '$1 == s && /<<EOD/ { on = 1; next } on && /^EOD/ { exit } on' "$ROOT/packaging/freebsd/$1" | tr -d '\r'; }
# run SCRIPT [ROOTDIR]: the script as pkg runs it (sh), ROOTDIR as PKG_ROOTDIR (none: not set); the stubs first in PATH; the status in $st, the output in $T/out
run() {
    : > "$LOG"
    printf '%s\n' "$1" > "$T/script.sh"
    if [ -n "${2:-}" ]; then
        STUB_LOG=$LOG PATH="$T/bin:$PATH" PKG_ROOTDIR=$2 sh "$T/script.sh" > "$T/out" 2>&1; st=$?
    else
        STUB_LOG=$LOG PATH="$T/bin:$PATH" sh -c 'unset PKG_ROOTDIR; exec sh "$1"' x "$T/script.sh" > "$T/out" 2>&1; st=$?
    fi
}
# every recorded call of CMD has -R $R (pw) or names only paths below $R (install)
count() { grep -c "$1" "$LOG"; }

for pkg in MANIFEST.in:karidns MANIFEST.signer.in:karidns-signer MANIFEST.webadmin.in:karidns-webadmin; do
    f=${pkg%%:*}; n=${pkg##*:}
    pre=$(script_of "$f" pre-install)
    [ -n "$pre" ] || { bad "$f has no pre-install script"; continue; }
    echo "-- $f: pre-install"
    mkdir -p "$R/usr/local/bin"; : > "$R/usr/local/bin/karidns-zone"; : > "$R/usr/local/bin/karicheck"; : > "$R/usr/local/bin/karidns-signzone"
    chmod 755 "$R/usr/local/bin/karidns-zone" "$R/usr/local/bin/karicheck" "$R/usr/local/bin/karidns-signzone"
    run "$pre" "$R"
    if [ "$st" = 0 ]; then ok "$n: the script runs with PKG_ROOTDIR (the programs it needs are below it)"; else bad "$n: pre-install failed ($st)" "$(cat "$T/out")"; fi
    total=$(count '^pw '); inroot=$(count "^pw -R $R ")
    if [ "$total" -ge 4 ] && [ "$total" = "$inroot" ]; then ok "$n: every pw call ($total) works in the root directory (pw -R DIR): the user and the group are not made on the host"; else bad "$n: pw calls ($inroot of $total with -R $R)" "$(cat "$LOG")"; fi
    run "$pre" ""
    if [ "$st" != 0 ]; then
        # without PKG_ROOTDIR the programs are looked for on the host (/usr/local/bin): a host that has none refuses, as before
        [ "$f" != MANIFEST.in ] && ok "$n: without PKG_ROOTDIR the host's /usr/local/bin is looked at (refused here: the host has no karidns-zone)" || bad "$n: pre-install failed without PKG_ROOTDIR" "$(cat "$T/out")"
    else
        if [ "$(count '^pw ')" -ge 4 ] && [ "$(count '^pw -R ')" = 0 ]; then ok "$n: without PKG_ROOTDIR pw has no -R (an ordinary installation)"; else bad "$n: pw calls without PKG_ROOTDIR" "$(cat "$LOG")"; fi
    fi
    if [ "$f" != MANIFEST.in ]; then
        # the programs are not below the root directory (the host may have them): the package is refused, nothing is made
        rm -f "$R/usr/local/bin/karidns-zone"
        run "$pre" "$R"
        if [ "$st" = 1 ] && grep -q "needs karidns-zone" "$T/out" && [ ! -s "$LOG" ]; then ok "$n: karidns-zone missing below the root directory: refused, no user made (the host's copy does not count)"; else bad "$n: karidns-zone missing below the root" "status $st: $(cat "$T/out" "$LOG")"; fi
        : > "$R/usr/local/bin/karidns-zone"; chmod 755 "$R/usr/local/bin/karidns-zone"
    fi
    if [ "$f" = MANIFEST.signer.in ]; then
        rm -f "$R/usr/local/bin/karidns-signzone"
        run "$pre" "$R"
        if [ "$st" = 1 ] && grep -q "needs karidns-zone and karidns-signzone" "$T/out" && [ ! -s "$LOG" ]; then ok "$n: karidns-signzone missing below the root directory: refused"; else bad "$n: karidns-signzone missing below the root" "status $st: $(cat "$T/out" "$LOG")"; fi
        : > "$R/usr/local/bin/karidns-signzone"; chmod 755 "$R/usr/local/bin/karidns-signzone"
    fi
    if [ "$f" = MANIFEST.webadmin.in ]; then
        rm -f "$R/usr/local/bin/karicheck"
        run "$pre" "$R"
        if [ "$st" = 1 ] && grep -q "needs karidns-zone and karicheck" "$T/out" && [ ! -s "$LOG" ]; then ok "$n: karicheck missing below the root directory: refused"; else bad "$n: karicheck missing below the root" "status $st: $(cat "$T/out" "$LOG")"; fi
    fi
done

echo "-- MANIFEST.in: post-install"
post=$(script_of MANIFEST.in post-install)
[ -n "$post" ] || bad "MANIFEST.in has no post-install script"
rm -rf "$R"; mkdir -p "$R"
run "$post" "$R"
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', wanted '$3')" "$(cat "$LOG")"; fi; }
same "a fresh root: /var/run/karidns and /var/db/karidns are made below it, root:wheel 0755, nothing outside it" \
    "$(tr '\n' '|' < "$LOG")" "install -d -o root -g wheel -m 0755 $R/var/run/karidns|install -d -o root -g wheel -m 0755 $R/var/db/karidns|"
# an existing /var/db/karidns is the operator's: nothing is done to its owner and mode (the rc script makes /var/run/karidns again at every start, so that one stays)
mkdir -p "$R/var/db/karidns"
run "$post" "$R"
same "an existing /var/db/karidns is left as it is (no install, no change of owner or mode); /var/run/karidns is still made" \
    "$(tr '\n' '|' < "$LOG")" "install -d -o root -g wheel -m 0755 $R/var/run/karidns|"

echo "-- MANIFEST.signer.in: post-install (pkg -r DIR: the user of DIR, by its uid)"
# /var/db/karidns-signer of the user (the layout of 0.6) is given back to root.  The user is looked for in the passwd of DIR (pw -R DIR) and the owner of the
# directory is compared as a number: `stat -f %Su` named the owner by the passwd of the host, which has no such user, so a pkg -r upgrade did not chown it.
post=$(script_of MANIFEST.signer.in post-install)
[ -n "$post" ] || bad "MANIFEST.signer.in has no post-install script"
if [ "$(uname -s)" != FreeBSD ]; then
    echo "  [SKIP] not FreeBSD: the script uses stat -f %u"
else
    rm -rf "$R"; mkdir -p "$R/var/db/karidns-signer"
    ME=$(id -u)
    export PW_UID=$ME
    run "$post" "$R"
    same "the directory is the user's (its uid in DIR, a name the host does not know): root:wheel 0755, asked with pw -R DIR" "$(tr '\n' '|' < "$LOG")" \
        "pw -R $R usershow karidns-signer|chown -h root:wheel $R/var/db/karidns-signer|chmod 0755 $R/var/db/karidns-signer|"
    run "$post" ""
    same "...without PKG_ROOTDIR: pw has no -R (the directory is the host's, not below DIR)" "$(grep -c '^pw -R' "$LOG")" 0
    export PW_UID=$((ME + 1))
    run "$post" "$R"
    same "the user of DIR has another uid than the owner of the directory: nothing is changed" "$(grep -vc '^pw ' "$LOG")" 0
    unset PW_UID
    run "$post" "$R"
    same "no such user in DIR: nothing is changed" "$(grep -vc '^pw ' "$LOG")" 0
fi

echo
echo "=== run_pkg_rootdir_test: $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

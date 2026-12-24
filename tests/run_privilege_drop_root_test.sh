#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
PORT=$(kari_port 0 10053)
ROOT="$DIR/.."
BIN="$ROOT/karidns"

[ -x "$ROOT/karidns" ] || {
    echo "[*] Building karidns..."
    [ -x "$ROOT/karidns" ] || kari_make -C "$ROOT" karidns
}

CONF_NO_USER="$DIR/conf_no_user.conf"
CONF_WITH_USER="$DIR/conf_with_user.conf"

cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    kari_kill_conf "$CONF_NO_USER" "$CONF_WITH_USER"
    rm -f "$CONF_NO_USER" "$CONF_WITH_USER"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

cat << EOF > "$CONF_NO_USER"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
};
EOF

cat << EOF > "$CONF_WITH_USER"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
};
EOF

# Check if running as root
if [ "$(id -u)" -eq 0 ]; then
    echo "[*] Running as root: testing privilege drop requirement..."
    if "$BIN" -f "$CONF_NO_USER" > /dev/null 2>&1; then
        echo "[FAIL] karidns should have refused to start as root without 'user' directive!"
        exit 1
    fi
    echo "[OK] karidns correctly refused to start as root without 'user' directive."
else
    echo "[*] Running as non-root (UID=$(id -u)): skipping root refusal test."
fi

echo "[PASS] Privilege drop root enforcement check passed successfully!"
exit 0

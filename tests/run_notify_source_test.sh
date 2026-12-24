#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
. "$(dirname "$0")/lib_proc.sh"
PORT=$(kari_port 0 10053)
NPORT=$(kari_port 1 10054)    # (the NOTIFY listener)
ROOT="$DIR/.."
BIN="$ROOT/karidns"
DAG="$ROOT/dag"
KARICTL="$ROOT/karictl"

[ -x "$ROOT/karidns" ] && [ -x "$ROOT/dag" ] && [ -x "$ROOT/karictl" ] || {
    echo "[*] Building targets..."
    kari_make -C "$ROOT" karidns dag karictl
}

# every file of the run in a directory of its own (two copies of the test in one tree used to read each other's configuration), and the control socket there
TMP_DIR=$(mktemp -d "/tmp/notify_src.XXXXXX") || exit 1   # (/tmp: a socket path is short; a socket in /tmp itself is refused)
chmod 755 "$TMP_DIR"
CONF="$TMP_DIR/karidns.conf"
ZONE="$TMP_DIR/notify_source_test.zone"
OUT_NOTIFY="$TMP_DIR/notify_received.log"
LOG="$TMP_DIR/server.log"
CTL_CONF="$TMP_DIR/karictl.conf"

# -----------------------------------------------------------------------------
# FreeBSD / OS loopback alias configuration
# FreeBSD defaults to having only 127.0.0.1 on lo0.
# Testing notify-source with another address ensures we verify that packets actually
# originate from the explicit notify-source IP rather than the default 127.0.0.1.
# -----------------------------------------------------------------------------
# The address is the script's own (from its port window): a shared one that this script added was taken away at its end under another run that had found it there.
TEST_SRC_IP="127.1.$((PORT / 1000 % 256)).2"
ALIAS_ADDED=0

# (before anything that can end the test: a listener that did not start used to leave the alias and the directory behind)
cleanup() {
    set +e  # trap handler: with set -e a failing command here would become the exit status of the test (FreeBSD sh)
    echo "[*] Cleaning up test processes and aliases..."
    kari_kill_tree "${SERVER_PID:-}"
    kari_kill_tree "${PERL_PID:-}"
    if [ "$ALIAS_ADDED" = "1" ]; then
        ifconfig lo0 inet "$TEST_SRC_IP" -alias 2>/dev/null || \
        ifconfig lo inet "$TEST_SRC_IP" -alias 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

check_ip_available() {
    if ifconfig lo0 2>/dev/null | grep -q "inet $1 " || \
       ifconfig lo 2>/dev/null | grep -q "inet $1 "; then
        return 0
    fi
    return 1
}

if ! check_ip_available "$TEST_SRC_IP"; then
    if [ "$(id -u)" -eq 0 ]; then
        echo "[*] Adding loopback alias $TEST_SRC_IP for FreeBSD/Unix testing..."
        if ifconfig lo0 inet "$TEST_SRC_IP/32" alias 2>/dev/null; then
            ALIAS_ADDED=1
        elif ifconfig lo inet "$TEST_SRC_IP/32" alias 2>/dev/null; then
            ALIAS_ADDED=1
        fi
    else
        echo "[!] Non-root user: cannot add $TEST_SRC_IP alias via ifconfig."
        echo "[!] Falling back to 127.0.0.1 for basic smoke test (run as root or add the $TEST_SRC_IP alias for strict source IP verification)."
        TEST_SRC_IP="127.0.0.1"
    fi
fi

cat << 'EOF' > "$ZONE"
$ORIGIN notify.test.
$TTL 3600
@   IN SOA  ns1.notify.test. hostmaster.notify.test. 2026082401 7200 3600 1209600 3600
@   IN NS   ns1.notify.test.
ns1 IN A    127.0.0.1
EOF

cat << EOF > "$CONF"
options {
    port $PORT;
    bind-address { 127.0.0.1; };
    user "nobody";
    group "nobody";
};
control-channel {
    socket "$TMP_DIR/ctl.sock";
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};
zone "notify.test" {
    type master;
    file "$ZONE";
    also-notify { 127.0.0.1 port $NPORT; };
    notify-source "$TEST_SRC_IP";
};
EOF

cat << EOF > "$CTL_CONF"
socket "$TMP_DIR/ctl.sock";
key "karictl" {
    algorithm hmac-sha256;
    secret "dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl";
};
EOF
chmod 600 "$CTL_CONF"   # karictl refuses a karictl.conf with the secret that others can read

# Start UDP Listener on 10054 using Perl to capture sender IP and packet details
perl -e '
use strict;
use warnings;
use Socket;

my $port = $ARGV[2];
socket(my $sock, PF_INET, SOCK_DGRAM, getprotobyname("udp")) or die "socket: $!";
bind($sock, sockaddr_in($port, inet_aton("127.0.0.1"))) or die "bind: $!";

open(my $rd, ">", $ARGV[1]) or die $!;   # the socket is bound: the shell waits for this file
print $rd "LISTENER_READY\n";
close($rd);

my $buf;
my $from = recv($sock, $buf, 4096, 0);
if ($from) {
    my ($src_port, $src_ip) = sockaddr_in($from);
    my $ip_str = inet_ntoa($src_ip);
    my ($id, $flags, $qd, $an, $ns, $ar) = unpack("n6", $buf);
    my $opcode = ($flags >> 11) & 0x0F;
    open(my $fh, ">", $ARGV[0]) or die $!;
    print $fh "SRC_IP=$ip_str\n";
    print $fh "SRC_PORT=$src_port\n";
    print $fh "OPCODE=$opcode\n";
    print $fh "QDCOUNT=$qd\n";
    close($fh);
}
' "$OUT_NOTIFY" "$TMP_DIR/listener.ready" "$NPORT" > "$TMP_DIR/listener.err" 2>&1 &
PERL_PID=$!
if ! kari_wait_log "$TMP_DIR/listener.ready" LISTENER_READY 10; then
    echo "[FAIL] the NOTIFY listener on 127.0.0.1:$NPORT did not start:"
    cat "$TMP_DIR/listener.err"
    exit 1
fi

echo "[*] Starting KariDNS on port $PORT (notify-source: $TEST_SRC_IP)..."
$BIN -f -c "$CONF" > "$LOG" 2>&1 &
SERVER_PID=$!

if ! kari_wait_answer "$DAG" "$PORT" notify.test. 30; then
    echo "[FAIL] the server did not answer notify.test SOA within 30 s"
    cat "$LOG"
    exit 1
fi

# Send notify command via karictl.  The control socket is bound before the server answers
# (dns_server_core.c binds it before the Backend fork), so it exists by now.
echo "[*] Sending NOTIFY via karictl..."
if ! $KARICTL -f "$CTL_CONF" notify notify.test > "$TMP_DIR/karictl.out" 2>&1; then
    echo "[FAIL] karictl notify failed:"
    cat "$TMP_DIR/karictl.out"
    ls -l "$TMP_DIR"
    cat "$LOG"
    exit 1
fi

# Wait for notification capture (the listener exits after one datagram)
i=0
while [ ! -s "$OUT_NOTIFY" ] && [ "$i" -lt 200 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -f "$OUT_NOTIFY" ] || [ ! -s "$OUT_NOTIFY" ]; then
    echo "[FAIL] No NOTIFY packet received by listener on 127.0.0.1:$NPORT"
    cat "$TMP_DIR/karictl.out" "$TMP_DIR/listener.err"
    cat "$LOG"
    exit 1
fi

cat "$OUT_NOTIFY"

if grep -q "SRC_IP=$TEST_SRC_IP" "$OUT_NOTIFY" && grep -q "OPCODE=4" "$OUT_NOTIFY"; then
    echo "[PASS] NOTIFY packet verified: received from configured notify-source ($TEST_SRC_IP) with OPCODE=4 (NOTIFY)"
else
    echo "[FAIL] NOTIFY packet verification failed (expected SRC_IP=$TEST_SRC_IP)!"
    exit 1
fi

exit 0

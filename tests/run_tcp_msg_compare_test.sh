#!/bin/sh
# run_tcp_msg_compare_test.sh - about two thousand messages over TCP: each has the same answer alone and in company, however the octets arrive (tests/tcp_msg_compare.pl says what is sent and
# how to compare two builds of the server with it).  And the same answer over TLS, but for what is different on purpose.
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
BIN_DIR="${BIN_DIR:-.}"
KARIDNS="${KARIDNS:-$BIN_DIR/karidns}"
[ -x "$KARIDNS" ] && [ -x "$BIN_DIR/karictl" ] || { echo "SKIP: karidns or karictl not built"; exit 0; }
# DNS over TLS (0.8 A3): each message has the answer over TLS that it has over TCP
TLSBIN="${TLSBIN:-$BIN_DIR/karidns-tls}"
if [ -x "$TLSBIN" ] && command -v openssl >/dev/null 2>&1; then set -- --tls "$TLSBIN"; else echo "SKIP: karidns-tls not built, or no openssl command: the messages are not sent over TLS"; set --; fi
perl tests/tcp_msg_compare.pl --new "$KARIDNS" --karictl "$BIN_DIR/karictl" --port "$(kari_port 0 $((21000 + $$ % 15000)))" --random 150 "$@"
RC=$?
[ $RC -eq 77 ] && exit 0
exit $RC

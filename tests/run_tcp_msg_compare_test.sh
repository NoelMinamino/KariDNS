#!/bin/sh
# run_tcp_msg_compare_test.sh - about two thousand messages over TCP: each has the same answer alone and in company, however the octets arrive (tests/tcp_msg_compare.pl says what is sent and
# how to compare two builds of the server with it).
. "$(dirname "$0")/lib_proc.sh"
cd "$(dirname "$0")/.." || exit 1
BIN_DIR="${BIN_DIR:-.}"
KARIDNS="${KARIDNS:-$BIN_DIR/karidns}"
[ -x "$KARIDNS" ] && [ -x "$BIN_DIR/karictl" ] || { echo "SKIP: karidns or karictl not built"; exit 0; }
perl tests/tcp_msg_compare.pl --new "$KARIDNS" --karictl "$BIN_DIR/karictl" --port "$(kari_port 0 $((21000 + $$ % 15000)))" --random 150
RC=$?
[ $RC -eq 77 ] && exit 0
exit $RC

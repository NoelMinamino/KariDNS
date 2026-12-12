# lib.sh -- sourced (not run) by the driver scripts: the configuration, the ssh helpers, the label suffix.
# The driver runs on your workstation (any POSIX sh with ssh, scp, awk, sed, perl); the DNS servers and the load generators run on the two hosts.
BD=$(cd "$(dirname "$0")" && pwd)
CONF=${BENCH_CONF:-$BD/bench.conf}     # BENCH_CONF: another file, e.g. one per client host
[ -f "$CONF" ] || { echo "$CONF not found: copy bench.conf.example to bench.conf and edit it" >&2; exit 2; }
. "$CONF"
RD=${RD:-$RESULTS_DIR}; case $RD in /*|?:*) ;; *) RD=$PWD/$RD;; esac; export RD     # raw data: never commit or publish it
SO="-i $SSH_KEY -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15 $SSH_EXTRA_OPTS"
srv() { ssh $SO $SERVER_SSH "$@"; }
cli() { ssh $SO $CLIENT_SSH "$@"; }
SRVSH="sh $SERVER_DIR/server.sh"
TT=${TT:-$SENDER_THREADS}; export TT
# the label suffix of a run: a sender-thread count other than the default (_T6), a source-spread prefix (_b20 = a /20)
SUF=""; [ "$TT" != "$SENDER_THREADS" ] && SUF=_T$TT; [ -n "$SRC_PREFIX" ] && SUF=${SUF}_b${SRC_PREFIX#*/}
# form A|B -> the CPU list and the worker count of that form
formcpus() { if [ "$1" = A ]; then NC=$FORM_A_NCPU; CL=$FORM_A_CPUS; else NC=$FORM_B_NCPU; CL=$FORM_B_CPUS; fi; }

#!/bin/sh
# chain.sh [run | retry-cb]   (driver)
#   run       (default)  every server of CHAIN_SERVERS x every size of CHAIN_SIZES x every form of CHAIN_FORMS through cell.sh.  Resumable: cell.sh skips
#             knees that raw/knees.txt already has, so after an interruption (or a busy server host: exit 3) run it again.
#   retry-cb             recompute the client-bound flags (flags.pl), then run every flagged cell again with RETRY_THREADS (default 6) sender threads
#             for both tools.  The first values stay in the data as "sender limit at -T <SENDER_THREADS>"; a reported knee must be server-bound.
# Source-spread rows: SRC_PREFIX=198.18.0.0/20 sh chain.sh   (dnsqps only; label suffix _b20; the server needs the route of README "Many source addresses").
. "$(dirname "$0")/lib.sh"; mkdir -p $RD/raw; L=$RD/raw/chain.log
stopped() { [ $1 = 3 ] || [ $1 = 7 ]; }
case ${1:-run} in
run)
  # the databases of the DB rows are made once, before the first DB server
  for n in $CHAIN_SERVERS; do case $n in *sq|*pg) srv "SIZES='$CHAIN_SIZES' sh $SERVER_DIR/gendb.sh" >> $L 2>&1; break;; esac; done
  for n in $CHAIN_SERVERS; do for sz in $CHAIN_SIZES; do for f in $CHAIN_FORMS; do
    echo "$(date +%H:%M:%S) cell $n $sz $f" >> $L
    sh $BD/cell.sh $n $sz $f >> $L 2>&1; rc=$?
    if stopped $rc; then echo "STOP rc=$rc" >> $L; exit $rc; fi
  done; done; done
  echo "$(date +%H:%M:%S) chain done" >> $L ;;
retry-cb)
  perl $BD/flags.pl $RD/raw > /dev/null || exit 1
  awk -F'\t' '$4==1 && $1 !~ /_(T[0-9]+|b[0-9]+)$/{print $1}' $RD/raw/knees_cb.tsv | sed -E 's/^(dnsqps|dnsperf)_(.+)_([0-9]+)_([AB])_f[0-9]+$/\2 \3 \4/' | sort -u > $RD/raw/retry.list
  while read n sz f; do
    echo "$(date +%H:%M:%S) cell $n $sz $f -T ${RETRY_THREADS:-6}" >> $L
    sh $BD/cell.sh $n $sz $f ${RETRY_THREADS:-6} < /dev/null >> $L 2>&1; rc=$?
    if stopped $rc; then echo "STOP rc=$rc" >> $L; exit $rc; fi
  done < $RD/raw/retry.list
  echo "$(date +%H:%M:%S) retry-cb done" >> $L ;;
*) echo "usage: chain.sh [run | retry-cb]" >&2; exit 2 ;;
esac

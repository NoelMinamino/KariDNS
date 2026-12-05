#!/bin/sh
# cell.sh NAME SIZE FORM [TT]   (driver): start NAME on the server host (FORM A = FORM_A_CPUS and FORM_A_NCPU workers, B = FORM_B_*), wait until
# every sampled domain answers, run the pre-flight cpuset check, record the start time and the RSS after the load (raw/starts.tsv), then the knees:
# every flow count of CHAIN_FLOWS with every tool of CHAIN_TOOLS (dnsqps only in source-spread mode), skipping a knee that raw/knees.txt already
# has (resumable), then stop the server.  Exit 3 = the server host is busy, 5 = not ready, 6 = a knee failed, 7 = pre-flight failed.
NAME=$1; SZ=$2; FORM=$3; [ -n "$4" ] && TT=$4
. "$(dirname "$0")/lib.sh"; mkdir -p $RD/raw
formcpus $FORM
TOOLS=$CHAIN_TOOLS; [ -n "$SRC_PREFIX" ] && TOOLS=dnsqps
todo=0; for fl in $CHAIN_FLOWS; do for tl in $TOOLS; do grep -q "^${tl}_${NAME}_${SZ}_${FORM}_f${fl}${SUF} " $RD/raw/knees.txt 2>/dev/null || todo=1; done; done
[ $todo = 0 ] && { echo "cell $NAME $SZ $FORM already done"; exit 0; }
srv "$SRVSH stop >/dev/null 2>&1; true"
T0=$(date +%s); srv "$SRVSH start $NAME $SZ $NC $CL >/dev/null 2>&1; true"
rd=$(srv "$SRVSH ready $SZ 1200" | tail -1); T1=$(date +%s)
[ "$rd" = NOTREADY ] && { echo "$NAME $SZ $FORM NOTREADY" | tee -a $RD/raw/starts.tsv; srv "$SRVSH stop"; exit 5; }
chk=$(srv "$SRVSH check $CL" 2>&1); echo "$NAME $SZ $FORM preflight: $(echo "$chk" | tail -3 | tr '\n' ' ')" | tee -a $RD/raw/starts.tsv
echo "$chk" | grep -q CPUSET-OK || { echo "$NAME $SZ $FORM PREFLIGHT FAILED (cpuset mask): abort" | tee -a $RD/raw/starts.tsv; srv "$SRVSH stop"; exit 7; }
sleep 5
PIDS=$(srv "$SRVSH pids" | tr '\n' ' ')
rss=$(srv "perl $SERVER_DIR/samp.pl /tmp/bench_rss 0 $PIDS; cat /tmp/bench_rss.sum; rm -f /tmp/bench_rss.*; sysctl -n kstat.zfs.misc.arcstats.size 2>/dev/null || echo 0; sudo tail -c 400 $SERVER_DIR/run/${NAME}_$SZ/out | tr '\n' '|' | cut -c1-200" | tr '\n' ' ')
printf '%s\t%s\t%s\twall_start_to_ready_s=%s\t%s\t%s\n' $NAME $SZ $FORM $((T1-T0)) "$rd" "$rss" | tee -a $RD/raw/starts.tsv
for fl in $CHAIN_FLOWS; do for tl in $TOOLS; do
  grep -q "^${tl}_${NAME}_${SZ}_${FORM}_f${fl}${SUF} " $RD/raw/knees.txt 2>/dev/null && continue
  sh $BD/knee.sh $tl $fl $NAME $SZ $FORM; rc=$?
  [ $rc = 0 ] || { echo "knee $tl $fl failed rc=$rc"; srv "$SRVSH stop"; [ $rc = 3 ] && exit 3; exit 6; }
done; done
srv "$SRVSH stop"

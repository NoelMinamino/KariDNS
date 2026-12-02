#!/bin/sh
# knee.sh TOOL FLOWS NAME SIZE FORM [START_KQPS]   (driver; the server NAME/SIZE/FORM must be running on the server host -- see cell.sh)
# 30 s runs; a rate passes when 2 of 3 runs lose <= 0.1 % and the client really sent >= CB_STOP_PCT % of the offered rate (else: client-bound, stop).
# Walks the ladder up from a start rate (a 10 s probe at a high rate sets it); the knee is the highest passing rate; then one 30 s run at 50 % of the knee
# (p50/p99).  Every run appends one TSV line to RD/raw/runs.tsv:
#   label tool flows size name form phase rate run sent completed lost lostpct sent_qps p50_ms p99_ms rss_max_kib cpu_mean cpu_peak pg_rss_kib pg_cpu_mean
#   pg_cpu_peak arc_bytes snd_rss_kib snd_cpu_mean snd_cpu_peak client_bound_run restart
# client_bound_run (column 27) = ONE criterion for both tools: at a rate >= CB_MIN_RATE the sender sent < CB_FLAG_PCT % of the asked rate.  The sender's CPU
# is its own column, not a criterion.  A knee is reported client-bound when any knee-phase run at or above it has the flag (knees.txt).
TOOL=$1; FL=$2; NAME=$3; SZ=$4; FORM=$5; START=$6
. "$(dirname "$0")/lib.sh"; mkdir -p $RD/raw/runs
CB_STOP_PCT=${CB_STOP_PCT:-93}; CB_FLAG_PCT=${CB_FLAG_PCT:-99}; CB_MIN_RATE=${CB_MIN_RATE:-50000}; KNEE_SECS=${KNEE_SECS:-30}
TAB=$(printf '\t')
LAB=${TOOL}_${NAME}_${SZ}_${FORM}_f${FL}${SUF}; LOG=$RD/raw/$LAB.log; log() { echo "$*" | tee -a $LOG >&2; }
[ -n "$SRC_PREFIX" ] && [ $TOOL = dnsperf ] && { echo "dnsperf has no source range: SRC_PREFIX is for dnsqps only" >&2; exit 2; }
LAD=${KNEE_LADDER:-"1 2 3 5 6 7 8 10 12 14 16 18 20 23 26 30 34 38 43 48 54 60 68 76 85 95 105 120 135 150 170 190 215 240 270 300 330 360 400 440 480 520 560 600 640 680 720 760 800 840 880 920 960 1000 1050 1100"}
N=$(echo $LAD | awk '{print NF}'); ladv() { echo $LAD | awk -v i=$1 '{print $(i+1)}'; }      # ladv I = the I-th (0-based) rate of the ladder, in kqps
PIDS=$(srv "$SRVSH pids" | tr '\n' ' ')
jn() { sed -n "s/.*\"$1\":\([0-9.e+-]*\).*/\1/p" $2 | head -1; }
dpn() { sed -n "s/^ *$1: *\([0-9.]*\).*/\1/p" $2 | head -1; }
# dpct Q FILE: the Q-quantile (seconds, the upper edge of its bucket) of dnsperf's latency histogram (only the lat phase asks for it)
dpct() { awk -v q=$1 '$2=="-" && $3 ~ /:$/ { h=$3; sub(/:/, "", h); n++; hi[n]=h+0; c[n]=$4+0; t+=c[n] } END { if (!t) exit; for (i=1; i<=n; i++) { s+=c[i]; if (s >= q*t) { printf "%.9f", hi[i]; exit } } }' $2; }
tsv() { _o=$1; shift; for _a in "$@"; do _o=$_o$TAB$_a; done; printf '%s\n' "$_o"; }
# run RATE PHASE RUNNO SECS -> sets PASS (1 pass, 0 lost > 0.1 %, 2 client-bound), and appends the TSV line
run() {
  local R=$1 PH=$2 NO=$3 S=$4 T=${LAB}_${2}_${1}_$3 X=""
  b=$(srv "ps -axo pid,args | grep -E '$BUSY_PATTERN' | grep -v grep | head -3"); [ -n "$b" ] && { log "BUSY server host: $b"; exit 3; }
  # the server must answer before EVERY run (a run into a server that is down or still loading its zones measures nothing), and its process tree is noted to see a restart
  w=$(srv "$SRVSH ready $SZ $((${PRE_WAIT:-120} * 2))" < /dev/null | tail -1)
  case $w in
  "ready after"*) _ws=${w#ready after ~}; _ws=${_ws% s}; [ "$_ws" -ge 2 ] 2>/dev/null && log "waited ${_ws} s for the server to answer before $PH rate=$R (the run before may have overloaded it)" ;;
  *) log "SERVER NOT ANSWERING (dag, no answer within ${PRE_WAIT:-120} s) before $PH rate=$R run=$NO of $LAB: aborted.  It may have crashed or be re-reading its zones after an overload; see SERVER_DIR/run/${NAME}_${SZ}/out"; exit 4 ;;
  esac
  tr0=$(srv "$SRVSH tree" < /dev/null)
  [ "$TOOL" = dnsperf ] && [ $PH = lat ] && X="-O latency-histogram"
  cli "env TT=$TT SRC_PREFIX=$SRC_PREFIX sh $CLIENT_DIR/client.sh $TOOL $T $R $FL $SZ $S $X; cat $CLIENT_DIR/out/$T.json $CLIENT_DIR/out/$T.dp 2>/dev/null; echo ---; cat $CLIENT_DIR/out/$T.rc; cat $CLIENT_DIR/out/$T.snd" > $RD/raw/runs/$T.res 2>&1 &
  local cp=$!; sleep 1.5
  srv "perl $SERVER_DIR/samp.pl /tmp/bench_$T $((S-3)) $PIDS; cat /tmp/bench_$T.sum; sysctl -n kstat.zfs.misc.arcstats.size 2>/dev/null || echo 0; rm -f /tmp/bench_$T.*" > $RD/raw/runs/$T.srv 2>&1
  wait $cp
  tr1=$(srv "$SRVSH tree" < /dev/null); rst=0; [ "$tr0" != "$tr1" ] && rst=1
  local F=$RD/raw/runs/$T.res sent comp lost sq p50 p99
  if [ "$TOOL" = dnsqps ]; then sent=$(jn sent $F); comp=$(jn completed $F); lost=$(jn lost $F); sq=$(jn sent_qps $F); p50=$(jn p50 $F); p99=$(jn p99 $F)
  else sent=$(dpn "Queries sent" $F); comp=$(sed -n 's/^ *Queries completed: *\([0-9]*\).*/\1/p' $F | head -1); lost=$(sed -n 's/^ *Queries lost: *\([0-9]*\).*/\1/p' $F | head -1)
       sq=$(awk -v s=$sent -v t=$(dpn "Run time (s)" $F) 'BEGIN{printf "%.0f", (t>0? s/t : 0)}'); p50=$(dpct 0.50 $F); p99=$(dpct 0.99 $F); fi
  [ -z "$sent" ] && { log "no result for $T"; PASS=0; return; }
  local snd=$(grep snd_rss $F | tail -1); local srss scm scp
  srss=$(echo "$snd" | sed -En 's/.*snd_rss_max_kib=([0-9]+).*/\1/p'); scm=$(echo "$snd" | sed -En 's/.*snd_cpu_mean_pct=([0-9]+).*/\1/p'); scp=$(echo "$snd" | sed -En 's/.*snd_cpu_peak_pct=([0-9]+).*/\1/p')
  local srv_=$(sed -n 1p $RD/raw/runs/$T.srv); local arc=$(sed -n 2p $RD/raw/runs/$T.srv)
  local s1=$(echo "$srv_" | awk '{print $1" "$2" "$3}') s2=$(echo "$srv_" | awk '{print $4" "$5" "$6}')
  local rm cm cpk prm pcm pcp
  rm=$(echo "$s1" | sed -En 's/rss_max_kib=([0-9]+).*/\1/p'); cm=$(echo "$s1" | sed -En 's/.*cpu_mean_pct=([0-9]+).*/\1/p'); cpk=$(echo "$s1" | sed -En 's/.*cpu_peak_pct=([0-9]+).*/\1/p')
  prm=$(echo "$s2" | sed -En 's/rss_max_kib=([0-9]+).*/\1/p'); pcm=$(echo "$s2" | sed -En 's/.*cpu_mean_pct=([0-9]+).*/\1/p'); pcp=$(echo "$s2" | sed -En 's/.*cpu_peak_pct=([0-9]+).*/\1/p')
  local lp=$(awk -v s=$sent -v l=$lost 'BEGIN{printf "%.4f", (s? l*100/s : 100)}')
  local p50ms=$(awk -v x="$p50" 'BEGIN{if(x!="") printf "%.3f", x*1000}') p99ms=$(awk -v x="$p99" 'BEGIN{if(x!="") printf "%.3f", x*1000}')
  local cbr=$(awk -v sq="$sq" -v r=$R -v f=$CB_FLAG_PCT -v m=$CB_MIN_RATE 'BEGIN{print (r>=m && sq<f/100*r)?1:0}')
  tsv $LAB $TOOL $FL $SZ $NAME $FORM $PH $R $NO "$sent" "$comp" "$lost" $lp "$sq" "$p50ms" "$p99ms" "$rm" "$cm" "$cpk" "$prm" "$pcm" "$pcp" "$arc" "$srss" "$scm" "$scp" $cbr $rst >> $RD/raw/runs.tsv
  log "$PH rate=${R} run=$NO sent=$sent comp=$comp lost=$lost lost%=$lp sent_qps=$sq p50=${p50ms}ms p99=${p99ms}ms rss=${rm}K cpu=${cm}/${cpk}% snd=${srss}K,${scm}/${scp}% $( [ -n "$prm" ] && echo pg:${prm}K,${pcm}/${pcp}%)"
  PASS=$(awk -v lp=$lp -v sq=$sq -v r=$R -v c=$CB_STOP_PCT 'BEGIN{ if (lp > 0.1) print 0; else if (sq < c/100*r) print 2; else print 1 }')
  [ $rst = 1 ] && { log "SERVER RESTARTED during $T (its process tree changed: $tr0 -> $tr1): this run and any run after it are not the server's steady state; aborted (exit 4).  Lower PROBE_MAX, check the server log, run the cell again"; exit 4; }
  sleep 2
}
# evalrate RATE: 2 of 3 runs -> sets RES = pass|fail|cbound
evalrate() {
  local R=$1 ok=0 bad=0 cb=0 n
  for n in 1 2 3; do
    if [ $ok -ge 2 ] || [ $bad -ge 2 ]; then break; fi
    run $R knee $n $KNEE_SECS; case $PASS in 1) ok=$((ok+1));; 2) cb=1; bad=$((bad+1));; *) bad=$((bad+1));; esac
  done
  if [ $ok -ge 2 ]; then RES=pass; elif [ $cb = 1 ]; then RES=cbound; else RES=fail; fi
  log "RATE ${R} $RES ($ok of $((ok+bad)))"
}
log "== $LAB $(date)"
# probe: one 10 s run at a high rate; capacity = completed / run time
PR=${PROBE_MAX:-400000}      # the probe must not flood the server into a restart (an overloaded PowerDNS respawned and re-read its zones for ~80 s)
run $PR probe 1 10
CAP=$(awk -F'\t' -v l=$LAB '$1==l && $7=="probe"{c=$11} END{print int(c/10)}' $RD/raw/runs.tsv)
[ -z "$START" ] && START=$(awk -v c=$CAP -v ladder="$LAD" 'BEGIN{n=split(ladder,a," "); s=a[1]; for(i=1;i<=n;i++) if(a[i]*1000 <= 0.95*c) s=a[i]; print s}')
log "probe capacity ~${CAP} qps -> start ${START}k"
i=0; for k in $LAD; do [ $k -ge $START ] && break; i=$((i+1)); done
# gallop up from the start (step 1, 2, 4, ... ladder places) to the first failing rate, then bisect between the last pass and that failure on the ladder
# (a bad probe -- a server that collapses under the offered 1.1 M -- only changes the starting point).  If the start itself fails, walk down 1, 2, 4 places.
best=0; CB=0; lo=-1; hi=-1; step=1
while :; do
  if [ $i -lt 0 ]; then break; fi; [ $i -ge $N ] && i=$((N-1))
  k=$(ladv $i); evalrate $((k*1000))
  if [ $RES = pass ]; then
    lo=$i; best=$((k*1000)); if [ $i -ge $((N-1)) ] || [ $hi -ge 0 ]; then break; fi
    i=$((i+step)); step=$((step*2))
  else
    [ $RES = cbound ] && CB=1; hi=$i; [ $lo -ge 0 ] && break
    if [ $i -gt 0 ] && [ $((i-step)) -lt 0 ]; then i=0; else i=$((i-step)); fi; step=$((step*2))
  fi
done
if [ $lo -ge 0 ] && [ $hi -gt $lo ]; then
  while [ $((hi-lo)) -gt 1 ]; do
    mid=$(((lo+hi)/2)); k=$(ladv $mid); evalrate $((k*1000))
    if [ $RES = pass ]; then lo=$mid; best=$((k*1000)); else [ $RES = cbound ] && CB=1; hi=$mid; fi
  done
fi
log "KNEE $LAB ${best} qps (client-bound=$CB)"
if [ $best -gt 0 ]; then run $((best/2)) lat 1 $KNEE_SECS; fi
CB=$(awk -F'\t' -v l=$LAB -v b=$best '$1==l && $7=="knee" && $8>=b && $27==1{f=1} END{print f+0}' $RD/raw/runs.tsv); echo "$LAB $best $CB" >> $RD/raw/knees.txt
log "== done $(date)"

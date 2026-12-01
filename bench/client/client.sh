#!/bin/sh
# client.sh TOOL TAG RATE FLOWS SIZE SECS [extra args]   (runs on the CLIENT host, synchronous)  TOOL = dnsqps | dnsperf
# Offers RATE qps for SECS s against SERVER_IP:53 (env TARGET_IP: another address, the sender mode's sink) with the query file
# $CLIENT_DIR/data/q$SIZE.txt.  RATE 0 = no -Q (as fast as the tool goes: the sender mode).  FLOWS sockets = TT threads x FLOWS/TT each.
# TT (env, default SENDER_THREADS) = sender threads: dnsqps -T TT -c FLOWS/TT; dnsperf -T TT -c FLOWS clients.  Output $CLIENT_DIR/out/TAG.{json|dp,snd,rc}.
# SRC_PREFIX (env, dnsqps only) = source-address spread: -b SRC_PREFIX --io=netmap --iface CLIENT_IFACE (README "Many source addresses").
# TAG.snd: the sender's own RSS and CPU, sampled every second (100 = one CPU): snd_rss_max_kib snd_cpu_mean_pct snd_cpu_peak_pct
# FreeBSD: ps usertime/systime; Linux: /proc/PID/stat (utime + stime, 100 ticks per second) and VmRSS.
D=$(cd "$(dirname "$0")" && pwd); . "$D/bench.conf"
TL=$1; T=$2; R=$3; F=$4; Z=$5; S=$6; shift 6; O=$CLIENT_DIR/out; mkdir -p $O; rm -f $O/$T.*
TT=${TT:-$SENDER_THREADS}; TIP=${TARGET_IP:-$SERVER_IP}; QR=""; [ "$R" != 0 ] && QR="-Q $R"
if [ $TL = dnsqps ]; then
  NM=""; [ -n "$SRC_PREFIX" ] && NM="-b $SRC_PREFIX --io=netmap --iface $CLIENT_IFACE"
  $DNSQPS_BIN -s $TIP -d $CLIENT_DIR/data/q$Z.txt $QR -l $S -t 1 -j -T $TT -c $((F/TT)) $NM $DNSQPS_EXTRA "$@" > $O/$T.json 2> $O/$T.err &
else
  [ -n "$SRC_PREFIX" ] && { echo "dnsperf has no source range: SRC_PREFIX is for dnsqps only" >&2; exit 2; }
  $DNSPERF_BIN -s $TIP -d $CLIENT_DIR/data/q$Z.txt $QR -l $S -c $F -T $TT -q 20000 -t 1 -O suppress=timeout "$@" > $O/$T.dp 2> $O/$T.err &
fi
P=$!
while kill -0 $P 2>/dev/null; do
  if [ -r /proc/$P/stat ]; then
    awk -v r="$(awk '/^VmRSS:/{print $2}' /proc/$P/status 2>/dev/null)" '{print r+0, $14/100, $15/100}' /proc/$P/stat >> $O/$T.ps 2>/dev/null
  else
    ps -o rss= -o usertime= -o systime= -p $P >> $O/$T.ps 2>/dev/null
  fi
  sleep 1
done
wait $P; echo $? > $O/$T.rc
awk 'function tm(t,  a,n,s,i){n=split(t,a,":");s=0;for(i=1;i<=n;i++)s=s*60+a[i];return s}
 {c=tm($2)+tm($3); if($1>m)m=$1; if(NR>1){d=(c-pc)*100; if(d>pk)pk=d} else c0=c; pc=c; n=NR}
 END{printf "snd_rss_max_kib=%d snd_cpu_mean_pct=%.0f snd_cpu_peak_pct=%.0f\n", m, (n>1?(pc-c0)*100/(n-1):0), pk}' $O/$T.ps > $O/$T.snd

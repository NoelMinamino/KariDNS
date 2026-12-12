#!/bin/sh
# sender.sh [GROUP ...]   (driver)  The sender-capacity benchmark: how many queries per second can a load generator SEND, against a sink that
# answers everything (`dnsqps --reflect` on the server host, server/reflect.sh), so that no DNS server limits the figure.  Every point runs
# SENDER_SECS (20) seconds, up to SENDER_RUNS (3) times, as fast as the tool goes (no -Q), and records sent qps, completed, loss, the sender's CPU and RSS
# (sampled every second), the CPU and RSS of the sink and of the agent host, the wire rate in Mbit/s and the line rate of the link for that frame size.
# One TSV line per run: RD/sender/sender.tsv; the summary table: perl sender_summ.pl RD/sender   (README "Sender capacity").
# Order: breadth first -- run 1 of every point, then run 2 of every point, then run 3 -- and run 3 of a point is skipped when its runs 1 and 2 agree within
# SENDER_AGREE_PCT (2) %.  The estimate is printed first.
# The sink is ONE raw netmap reflector (SINK_IFACE) for every group, so no group is capped by the one thread of a socket reflector (it answers on the
# wire whatever sent the frame); without SINK_IFACE (or with SENDER_SINK=sock) it is the socket reflector, and the summary says "sink-limited" where it is the ceiling.
# GROUPS (default SENDER_GROUPS = "dnsperf sendto mmsg netmap spread opts agents"; Linux client: "dnsperf sendto mmsg xdp"):
#   dnsperf  dnsperf (sockets), -T of SENDER_T_LIST (1 2 4 6 8)       sendto  dnsqps --io=sendto, same -T      mmsg  dnsqps --io=mmsg, same -T
#   netmap   dnsqps --io=netmap (raw frames built at start), -T of SENDER_NETMAP_T (1 2 4)
#   spread   netmap with -b SENDER_SPREAD_PREFIX (a source range; the raw sink answers every source, so completed counts)
#   opts     the cost of per-query work: +edns, +cookie=random and SENDER_0X20_OPT (if your dnsqps has a 0x20 option) on mmsg and on netmap
#   agents   a controller (the client host) and an agent on AGENT_SSH (--agents); the merged report is the sum; the agent's CPU and RSS are sampled over ssh
#   xdp      dnsqps --io=xdp --iface CLIENT_IFACE, -T of SENDER_XDP_T (Linux only)
# TCP mode: not in this dnsqps; the sender mode says so.  SENDER_DRYRUN=1 prints the commands and runs nothing.
. "$(dirname "$0")/lib.sh"
SECS=${SENDER_SECS:-20}; RUNS=${SENDER_RUNS:-3}; FL=${SENDER_FLOWS:-192}; SZ=${SENDER_SIZE:-100}; LINK=${LINK_MBIT:-1000}; AGREE=${SENDER_AGREE_PCT:-2}
TLIST=${SENDER_T_LIST:-"1 2 4 6 8"}; NMT=${SENDER_NETMAP_T:-"1 2 4"}; XT=${SENDER_XDP_T:-"1"}; OT=${SENDER_OPT_T:-4}
SPREAD=${SENDER_SPREAD_PREFIX:-198.18.0.0/20}; TARGET=${SINK_IP:-$SERVER_IP}
GRPS=${*:-${SENDER_GROUPS:-"dnsperf sendto mmsg netmap spread opts agents"}}
mkdir -p $RD/sender; OUT=$RD/sender/sender.tsv; SPEC=$RD/sender/points.lst; TAB=$(printf '\t'); : > $SPEC
SINKTYPE=${SENDER_SINK:-raw}; if [ "$SINKTYPE" = raw ] && [ -z "$SINK_IFACE" ]; then SINKTYPE=sock; fi
log() { echo "$*" >&2; }
jn() { sed -n "s/.*\"$1\":\([0-9.e+-]*\).*/\1/p" $2 | head -1; }
dpn() { sed -n "s/^ *$1: *\([0-9.]*\).*/\1/p" $2 | head -1; }
tsv() { _o=$1; shift; for _a in "$@"; do _o=$_o$TAB$_a; done; printf '%s\n' "$_o"; }
kv() { echo "$1" | sed -En "s/.*$2=([0-9]+).*/\1/p"; }          # kv "LINE" KEY : the number after KEY=
# add ID GROUP TOOL T "ARGS" [SUDO] : one point of the matrix (run later, breadth first)
add() { printf '%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" "$6" >> $SPEC; }
# one run of one point: appends the TSV line
one_run() {
  _id=$1; _g=$2; _tool=$3; _t=$4; _x=$5; _su=$6; _r=$7; _tag=snd_${_id}_$_r; _res=$RD/sender/$_tag.res
  _cmd="$_su env TT=$_t TARGET_IP=$TARGET sh $CLIENT_DIR/client.sh $_tool $_tag 0 $FL $SZ $SECS $_x; cat $CLIENT_DIR/out/$_tag.json $CLIENT_DIR/out/$_tag.dp 2>/dev/null; echo ---; cat $CLIENT_DIR/out/$_tag.rc; cat $CLIENT_DIR/out/$_tag.snd"
  if [ -n "$SENDER_DRYRUN" ]; then log "DRY run $_r: cli $_cmd"; return; fi
  # the sink (and the agent host) are sampled every second while the client runs, like the server in knee.sh
  cli "$_cmd" > $_res 2>&1 < /dev/null &
  _cp=$!; sleep 1.5
  srv "perl $SERVER_DIR/samp.pl /tmp/bench_$_tag $((SECS-3)) \$(cat $SERVER_DIR/reflect.pid); cat /tmp/bench_$_tag.sum; rm -f /tmp/bench_$_tag.*" > $RD/sender/$_tag.sink 2>&1 < /dev/null &
  _sp=$!; _ap=""
  if [ $_g = agents ]; then
    ssh $SO $AGENT_SSH "perl $CLIENT_DIR/samp.pl /tmp/bench_$_tag $((SECS-3)) \$(cat $CLIENT_DIR/out/agent.pid); cat /tmp/bench_$_tag.sum; rm -f /tmp/bench_$_tag.*" > $RD/sender/$_tag.agt 2>&1 < /dev/null & _ap=$!
  fi
  wait $_cp; wait $_sp; [ -n "$_ap" ] && wait $_ap
  sent=""; comp=""; lost=""; sq=""; cq=""; pk=""
  if [ $_tool = dnsqps ]; then
    sent=$(jn sent $_res); comp=$(jn completed $_res); lost=$(jn lost $_res); sq=$(jn sent_qps $_res); cq=$(jn qps $_res)
    pk=$(awk -v b=$(jn sent_bytes $_res) -v s="$sent" 'BEGIN{if (s+0>0) printf "%.0f", b/s}')
  else
    sent=$(dpn "Queries sent" $_res); comp=$(sed -n 's/^ *Queries completed: *\([0-9]*\).*/\1/p' $_res | head -1); lost=$(sed -n 's/^ *Queries lost: *\([0-9]*\).*/\1/p' $_res | head -1)
    _rt=$(dpn "Run time (s)" $_res); sq=$(awk -v s="$sent" -v t="$_rt" 'BEGIN{if (t>0) printf "%.0f", s/t}'); cq=$(dpn "Queries per second" $_res)
    pk=$(sed -n 's/^ *Average packet size: *request \([0-9]*\).*/\1/p' $_res | head -1)
  fi
  _rc=$(sed -n '/^---$/{n;p;}' $_res | head -1); _snd=$(grep snd_rss $_res | tail -1)
  _rss=$(kv "$_snd" snd_rss_max_kib); _cm=$(kv "$_snd" snd_cpu_mean_pct); _cpk=$(kv "$_snd" snd_cpu_peak_pct)
  _sk=$(sed -n 1p $RD/sender/$_tag.sink); _skr=$(kv "$_sk" rss_max_kib); _skm=$(kv "$_sk" cpu_mean_pct); _skp=$(kv "$_sk" cpu_peak_pct)
  _ag=""; [ -n "$_ap" ] && _ag=$(sed -n 1p $RD/sender/$_tag.agt); _agr=$(kv "$_ag" rss_max_kib); _agm=$(kv "$_ag" cpu_mean_pct); _agp=$(kv "$_ag" cpu_peak_pct)
  if [ -z "$sent" ]; then
    _why=$(cli "grep -v libbpf $CLIENT_DIR/out/$_tag.err 2>/dev/null | tail -2" < /dev/null | tr "
" " ")
    log "$_tag: no result (rc=$_rc): $_why"
    tsv $_id $_g $SINKTYPE $_tool $_t "$_x" $_r "" "" "" "" "" "" "" "" "" "" "" "" "" "$_rc" "$_skm" "$_skp" "$_skr" "$_agr" "$_agm" "$_agp" >> $OUT; return
  fi
  # wire: DNS payload + UDP 8 + IP 20 + Ethernet 14 + FCS 4 + preamble 8 + gap 12 = payload + 66 octets, at least 84 (a 64-octet minimum frame)
  set -- $(awk -v q="$sq" -v p="$pk" -v l="$LINK" -v lo="$lost" -v s="$sent" 'BEGIN{w=p+66; if (w<84) w=84; line=l*1e6/(w*8); printf "%.4f %.1f %.0f %.1f", (s>0? lo*100/s : 0), q*w*8/1e6, line, (line>0? 100*q/line : 0)}')
  tsv $_id $_g $SINKTYPE $_tool $_t "$_x" $_r "$sent" "$comp" "$lost" $1 "$sq" "$cq" "$pk" $2 $3 $4 "$_rss" "$_cm" "$_cpk" "$_rc" "$_skm" "$_skp" "$_skr" "$_agr" "$_agm" "$_agp" >> $OUT
  log "$_tag sink=$SINKTYPE sent=$sent comp=$comp lost%=$1 sent_qps=$sq wire=${2}Mbit/s (${4}% of the $3 pps line rate) snd=${_rss}K,${_cm}/${_cpk}% sink cpu=${_skm}% agent cpu=${_agm}%"
  sleep 2
}
# the points (nothing runs here)
for g in $GRPS; do
  case $g in
  dnsperf) for t in $TLIST; do add dnsperf_T$t dnsperf dnsperf $t "" ""; done ;;
  sendto)  for t in $TLIST; do add sendto_T$t sendto dnsqps $t "--io=sendto" ""; done ;;
  mmsg)    for t in $TLIST; do add mmsg_T$t mmsg dnsqps $t "--io=mmsg" ""; done ;;
  netmap)  for t in $NMT; do add netmap_T$t netmap dnsqps $t "--io=netmap --iface $CLIENT_IFACE -b $CLIENT_IP" "$CLIENT_SUDO"; done ;;
  spread)  for t in $NMT; do add spread_T$t spread dnsqps $t "--io=netmap --iface $CLIENT_IFACE -b $SPREAD" "$CLIENT_SUDO"; done ;;
  opts)    for o in "+edns" "+cookie=random" $SENDER_0X20_OPT; do
             n=$(echo "$o" | sed "s/[^a-zA-Z0-9]/_/g;s/^_*//"); add opt_${n}_mmsg opts dnsqps $OT "--io=mmsg $o" ""
           done
           [ -n "$CLIENT_IFACE" ] && for o in "+edns" "+cookie=random" $SENDER_0X20_OPT; do
             n=$(echo "$o" | sed "s/[^a-zA-Z0-9]/_/g;s/^_*//"); add opt_${n}_netmap opts dnsqps ${XT%% *} "--io=netmap --iface $CLIENT_IFACE -b $CLIENT_IP $o" "$CLIENT_SUDO"
           done
           [ -z "$SENDER_0X20_OPT" ] && log "0x20: no SENDER_0X20_OPT set (this dnsqps has no 0x20 option): row not run" ;;
  agents)  if [ -n "$AGENT_SSH" ] && [ -n "$AGENT_ADDR" ]; then AKEY=$CLIENT_DIR/agent.key; WANT_AGENT=1
             add agents_T$OT agents dnsqps $OT "--io=mmsg --agents $AGENT_ADDR --agent-key $AKEY" ""
           else log "agents: set AGENT_SSH and AGENT_ADDR (host:port) in bench.conf: skipped"; fi ;;
  xdp)     for t in $XT; do add xdp_T$t xdp dnsqps $t "--io=xdp --iface $CLIENT_IFACE -b $CLIENT_IP $SENDER_XDP_EXTRA" "$CLIENT_SUDO"; done ;;
  tcp)     log "TCP mode: not available in this dnsqps" ;;
  *) log "unknown group $g" ;;
  esac
done
NP=$(wc -l < $SPEC | tr -d ' ')
[ "$NP" -gt 0 ] || { log "no points"; exit 0; }
_per=$((SECS+5)); _max=$((NP*RUNS*_per)); _min=$((NP*2*_per))
log "estimate: $NP points x $RUNS runs x ${SECS}s (+5 s each) = up to $((_max/60)) min; $((_min/60)) min if every point agrees within ${AGREE}% after 2 runs (run 3 is then skipped); sink: $SINKTYPE"
[ -n "$SENDER_DRYRUN" ] && log "DRY: sink: srv $SERVER_DIR/reflect.sh start $SINKTYPE"
if [ -z "$SENDER_DRYRUN" ]; then
  srv "sh $SERVER_DIR/reflect.sh start $SINKTYPE" >&2 || { log "the sink did not start"; exit 1; }
  if [ -n "$WANT_AGENT" ]; then
    _k="bench-agent-key-$(date +%s)-$$"
    cat $BD/server/samp.pl | ssh $SO $AGENT_SSH "cat > $CLIENT_DIR/samp.pl"
    cli "printf '%s' $_k > $AKEY" && ssh $SO $AGENT_SSH "printf '%s' $_k > $AKEY; ${AGENT_SUDO:+$AGENT_SUDO }sh -c 'nohup $DNSQPS_BIN --agent $AGENT_ADDR --agent-key $AKEY --io=mmsg -T $OT > $CLIENT_DIR/out/agent.log 2>&1 < /dev/null & echo \$! > $CLIENT_DIR/out/agent.pid'" || { log "the agent did not start"; srv "sh $SERVER_DIR/reflect.sh stop" >&2; exit 1; }
    sleep 2
  fi
else
  [ -n "$WANT_AGENT" ] && log "DRY: start the agent on $AGENT_SSH"
fi
# breadth first: run 1 of every point, then run 2, then run 3 (skipped for a point whose runs 1 and 2 agree within AGREE %)
r=1
while [ $r -le $RUNS ]; do
  while IFS='|' read id g tool t x su; do
    if [ $tool = dnsperf ] && [ -z "$SENDER_DRYRUN" ] && ! cli "command -v $DNSPERF_BIN >/dev/null" < /dev/null; then [ $r = 1 ] && log "$id: $DNSPERF_BIN not found on the client: skipped"; continue; fi
    if [ $r -ge 2 ] && [ -z "$SENDER_DRYRUN" ]; then
      # no result in run 1: the options are not supported, do not repeat
      awk -F'\t' -v i=$id '$1==i && $7==1 && $8==""{f=1} END{exit !f}' $OUT 2>/dev/null && continue
    fi
    if [ $r -ge 3 ] && [ -z "$SENDER_DRYRUN" ]; then
      awk -F'\t' -v i=$id -v a=$AGREE '$1==i && $7==1{x=$12} $1==i && $7==2{y=$12} END{m=(x>y?x:y); exit !(m>0 && (x>y?x-y:y-x)*100/m <= a)}' $OUT 2>/dev/null && { log "$id: runs 1 and 2 agree within ${AGREE}%: run 3 skipped"; continue; }
    fi
    one_run $id $g $tool $t "$x" "$su" $r
  done < $SPEC
  r=$((r+1))
done
[ -n "$SENDER_DRYRUN" ] && exit 0
srv "sh $SERVER_DIR/reflect.sh stop" >&2
[ -n "$WANT_AGENT" ] && ssh $SO $AGENT_SSH "kill \$(cat $CLIENT_DIR/out/agent.pid) 2>/dev/null; true"
perl $BD/sender_summ.pl $RD/sender

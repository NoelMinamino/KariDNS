#!/bin/sh
# sender.sh [GROUP ...]   (driver)  The sender-capacity benchmark: how many queries per second can a load generator SEND, against a sink that
# answers everything (`dnsqps --reflect` on the server host, server/reflect.sh), so that no DNS server limits the figure.  Every point runs
# SENDER_SECS (20) seconds, SENDER_RUNS (3) times, as fast as the tool goes (no -Q), and records sent qps, completed, loss, the sender's CPU and RSS
# (sampled every second), the wire rate in Mbit/s and the line rate of the link for that frame size.  One TSV line per run: RD/sender/sender.tsv;
# the summary table: perl sender_summ.pl RD/sender   (README "Sender capacity").
# GROUPS (default SENDER_GROUPS = "dnsperf sendto mmsg netmap spread opts agents"; Linux client: "dnsperf sendto mmsg xdp"):
#   dnsperf  dnsperf (sockets), -T of SENDER_T_LIST (1 2 4 6 8)       sendto  dnsqps --io=sendto, same -T      mmsg  dnsqps --io=mmsg, same -T
#   netmap   dnsqps --io=netmap (raw frames built at start), -T of SENDER_NETMAP_T (1 2 4); raw sink
#   spread   netmap with -b SENDER_SPREAD_PREFIX (a source range; the raw sink answers every source, so completed counts)
#   opts     the cost of per-query work: +edns, +cookie=random and SENDER_0X20_OPT (if your dnsqps has a 0x20 option) on mmsg and on netmap
#   agents   a controller (the client host) and an agent on AGENT_SSH (--agents); the merged report is the sum
#   xdp      dnsqps --io=xdp --iface CLIENT_IFACE, -T of SENDER_XDP_T (Linux only; raw sink)
# TCP mode: not in this dnsqps; the sender mode says so.  SENDER_DRYRUN=1 prints the commands and runs nothing.
. "$(dirname "$0")/lib.sh"
SECS=${SENDER_SECS:-20}; RUNS=${SENDER_RUNS:-3}; FL=${SENDER_FLOWS:-192}; SZ=${SENDER_SIZE:-100}; LINK=${LINK_MBIT:-1000}
TLIST=${SENDER_T_LIST:-"1 2 4 6 8"}; NMT=${SENDER_NETMAP_T:-"1 2 4"}; XT=${SENDER_XDP_T:-"1"}; OT=${SENDER_OPT_T:-4}
SPREAD=${SENDER_SPREAD_PREFIX:-198.18.0.0/20}; TARGET=${SINK_IP:-$SERVER_IP}
GRPS=${*:-${SENDER_GROUPS:-"dnsperf sendto mmsg netmap spread opts agents"}}
mkdir -p $RD/sender; OUT=$RD/sender/sender.tsv; TAB=$(printf '\t'); CURSINK=""
log() { echo "$*" >&2; }
jn() { sed -n "s/.*\"$1\":\([0-9.e+-]*\).*/\1/p" $2 | head -1; }
dpn() { sed -n "s/^ *$1: *\([0-9.]*\).*/\1/p" $2 | head -1; }
tsv() { _o=$1; shift; for _a in "$@"; do _o=$_o$TAB$_a; done; printf '%s\n' "$_o"; }
# sink TYPE: the reflector that runs on the server host (raw falls back to sock when SINK_IFACE is not set; the column says which ran)
sink() {
  [ "$1" = raw ] && [ -z "$SINK_IFACE" ] && { log "no SINK_IFACE: the raw sink is a socket reflector (one thread: it may be the limit)"; set -- sock; }
  SINKNOW=$1; [ "$CURSINK" = "$1" ] && return 0
  if [ -n "$SENDER_DRYRUN" ]; then log "DRY: srv $SERVER_DIR/reflect.sh start $1"; CURSINK=$1; return 0; fi
  srv "sh $SERVER_DIR/reflect.sh start $1" >&2 || return 1; CURSINK=$1
}
# point ID GROUP SINKTYPE TOOL T "ARGS" [SUDO]
point() {
  _id=$1; _g=$2; _tool=$4; _t=$5; _x=$6; _su=$7
  if [ $_tool = dnsperf ] && [ -z "$SENDER_DRYRUN" ] && ! cli "command -v $DNSPERF_BIN >/dev/null"; then log "$_id: $DNSPERF_BIN not found on the client: skipped"; return; fi
  sink $3 || { log "$_id: the sink did not start: skipped"; return; }
  _r=1
  while [ $_r -le $RUNS ]; do
    _tag=snd_${_id}_$_r; _res=$RD/sender/$_tag.res
    _cmd="$_su env TT=$_t TARGET_IP=$TARGET sh $CLIENT_DIR/client.sh $_tool $_tag 0 $FL $SZ $SECS $_x; cat $CLIENT_DIR/out/$_tag.json $CLIENT_DIR/out/$_tag.dp 2>/dev/null; echo ---; cat $CLIENT_DIR/out/$_tag.rc; cat $CLIENT_DIR/out/$_tag.snd"
    if [ -n "$SENDER_DRYRUN" ]; then log "DRY: cli $_cmd"; _r=$((_r+1)); continue; fi
    cli "$_cmd" > $_res 2>&1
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
    _rss=$(echo "$_snd" | sed -En 's/.*snd_rss_max_kib=([0-9]+).*/\1/p'); _cm=$(echo "$_snd" | sed -En 's/.*snd_cpu_mean_pct=([0-9]+).*/\1/p'); _cp=$(echo "$_snd" | sed -En 's/.*snd_cpu_peak_pct=([0-9]+).*/\1/p')
    if [ -z "$sent" ]; then log "$_tag: no result (rc=$_rc; the tool may not support these options): n/a"; tsv $_id $_g $SINKNOW $_tool $_t "$_x" $_r "" "" "" "" "" "" "" "" "" "" "" "" "" "$_rc" >> $OUT; _r=$((_r+1)); continue; fi
    # wire: DNS payload + UDP 8 + IP 20 + Ethernet 14 + FCS 4 + preamble 8 + gap 12 = payload + 66 octets, at least 84 (a 64-octet minimum frame)
    set -- $(awk -v q="$sq" -v p="$pk" -v l="$LINK" -v lo="$lost" -v s="$sent" 'BEGIN{w=p+66; if (w<84) w=84; line=l*1e6/(w*8); printf "%.4f %.1f %.0f %.1f", (s>0? lo*100/s : 0), q*w*8/1e6, line, (line>0? 100*q/line : 0)}')
    tsv $_id $_g $SINKNOW $_tool $_t "$_x" $_r "$sent" "$comp" "$lost" $1 "$sq" "$cq" "$pk" $2 $3 $4 "$_rss" "$_cm" "$_cp" "$_rc" >> $OUT
    log "$_tag sink=$SINKNOW sent=$sent comp=$comp lost%=$1 sent_qps=$sq wire=${2}Mbit/s (${4}% of the $3 pps line rate) snd=${_rss}K,${_cm}/${_cp}%"
    sleep 2; _r=$((_r+1))
  done
}
# the agent of the "agents" group: started on AGENT_SSH, stopped at the end
agent_up() {
  [ -n "$AGENT_SSH" ] && [ -n "$AGENT_ADDR" ] || { log "agents: set AGENT_SSH and AGENT_ADDR (host:port) in bench.conf: skipped"; return 1; }
  AKEY=$CLIENT_DIR/agent.key; _k="bench-agent-key-$(date +%s)-$$"
  [ -n "$SENDER_DRYRUN" ] && { log "DRY: start the agent on $AGENT_SSH"; return 0; }
  cli "printf '%s' $_k > $AKEY" && ssh $SO $AGENT_SSH "printf '%s' $_k > $AKEY; ${AGENT_SUDO:+$AGENT_SUDO }sh -c 'nohup $DNSQPS_BIN --agent $AGENT_ADDR --agent-key $AKEY --io=mmsg -T $OT > $CLIENT_DIR/out/agent.log 2>&1 < /dev/null & echo \$! > $CLIENT_DIR/out/agent.pid'" || return 1
  sleep 2; return 0
}
agent_down() { [ -n "$SENDER_DRYRUN" ] || [ -z "$AGENT_SSH" ] || ssh $SO $AGENT_SSH "kill \$(cat $CLIENT_DIR/out/agent.pid) 2>/dev/null; true"; }
log "sender mode: ${SECS}s x $RUNS, flows $FL, sink $TARGET, link $LINK Mbit/s, groups: $GRPS"
for g in $GRPS; do
  case $g in
  dnsperf) for t in $TLIST; do point dnsperf_T$t dnsperf sock dnsperf $t ""; done ;;
  sendto)  for t in $TLIST; do point sendto_T$t sendto sock dnsqps $t "--io=sendto"; done ;;
  mmsg)    for t in $TLIST; do point mmsg_T$t mmsg sock dnsqps $t "--io=mmsg"; done ;;
  netmap)  for t in $NMT; do point netmap_T$t netmap raw dnsqps $t "--io=netmap --iface $CLIENT_IFACE -b $CLIENT_IP" "$CLIENT_SUDO"; done ;;
  spread)  for t in $NMT; do point spread_T$t spread raw dnsqps $t "--io=netmap --iface $CLIENT_IFACE -b $SPREAD" "$CLIENT_SUDO"; done ;;
  opts)    for o in "+edns" "+cookie=random" $SENDER_0X20_OPT; do
             n=$(echo "$o" | sed "s/[^a-zA-Z0-9]/_/g;s/^_*//"); point opt_${n}_mmsg opts sock dnsqps $OT "--io=mmsg $o"
           done
           [ -n "$CLIENT_IFACE" ] && for o in "+edns" "+cookie=random" $SENDER_0X20_OPT; do
             n=$(echo "$o" | sed "s/[^a-zA-Z0-9]/_/g;s/^_*//"); point opt_${n}_netmap opts raw dnsqps ${XT%% *} "--io=netmap --iface $CLIENT_IFACE -b $CLIENT_IP $o" "$CLIENT_SUDO"
           done
           [ -z "$SENDER_0X20_OPT" ] && log "0x20: no SENDER_0X20_OPT set (this dnsqps has no 0x20 option): row not run" ;;
  agents)  if agent_up; then point agents_T$OT agents sock dnsqps $OT "--io=mmsg --agents $AGENT_ADDR --agent-key $AKEY"; agent_down; fi ;;
  xdp)     for t in $XT; do point xdp_T$t xdp raw dnsqps $t "--io=xdp --iface $CLIENT_IFACE -b $CLIENT_IP $SENDER_XDP_EXTRA" "$CLIENT_SUDO"; done ;;
  tcp)     log "TCP mode: not available in this dnsqps" ;;
  *) log "unknown group $g" ;;
  esac
done
[ -n "$SENDER_DRYRUN" ] || srv "sh $SERVER_DIR/reflect.sh stop" >&2
[ -n "$SENDER_DRYRUN" ] || perl $BD/sender_summ.pl $RD/sender

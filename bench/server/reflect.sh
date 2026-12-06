#!/bin/sh
# reflect.sh start sock|raw | stop | status   (runs on the SINK host = the server host of the bench.conf; sender mode only)
# The sink of the sender-capacity runs: `dnsqps --reflect` answers every datagram with QR set, so no DNS server's limit is in the measurement.
#   sock  a socket reflector on SINK_IP:53 (for dnsperf and the socket paths of dnsqps; one thread)
#   raw   a raw netmap reflector on SINK_IFACE (MAC SINK_MAC), which also answers ARP, for the kernel-bypass paths.  netmap takes the interface
#         away from the host's own stack while it runs: use a NIC you do not log in through.
# Needs root (port 53, netmap): sudo.  State: $SERVER_DIR/reflect.pid, reflect.out.
D=$(cd "$(dirname "$0")" && pwd); . "$D/bench.conf"
H=$SERVER_DIR; PIDF=$H/reflect.pid; OUT=$H/reflect.out; SIP=${SINK_IP:-$SERVER_IP}; BIN=${SINK_DNSQPS_BIN:-$H/bin/dnsqps}
stop() { [ -f $PIDF ] && { sudo kill $(cat $PIDF) 2>/dev/null; i=0; while sudo kill -0 $(cat $PIDF) 2>/dev/null && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done; sudo rm -f $PIDF; }; }
case $1 in
start)
  stop
  case $2 in
  sock) CMD="$BIN --reflect $SIP:53 -l 86400" ;;
  raw)  [ -n "$SINK_IFACE" ] && [ -n "$SINK_MAC" ] || { echo "raw reflector: set SINK_IFACE and SINK_MAC in bench.conf" >&2; exit 2; }
        CMD="$BIN --reflect $SIP:53 --io=netmap --iface $SINK_IFACE --src-mac $SINK_MAC -l 86400" ;;
  *) echo "usage: reflect.sh start sock|raw | stop | status" >&2; exit 2 ;;
  esac
  : > $OUT
  nohup sudo sh -c "echo \$\$ > $PIDF; exec $CMD" > $OUT 2>&1 < /dev/null &
  i=0; while [ $i -lt 50 ]; do grep -q "reflecting on" $OUT 2>/dev/null && { echo "reflector $2 up"; exit 0; }; sleep 0.2; i=$((i+1)); done
  echo "reflector $2 did not start:"; cat $OUT; exit 1 ;;
stop) stop; echo stopped ;;
status) [ -f $PIDF ] && sudo kill -0 $(cat $PIDF) 2>/dev/null && echo "running pid $(cat $PIDF)" || echo "not running" ;;
*) echo "usage: reflect.sh start sock|raw | stop | status" >&2; exit 2 ;;
esac

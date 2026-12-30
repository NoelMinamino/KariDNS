#!/bin/sh
# the pairs with transfers of test_tls_bell, over and over: which end does the Backend's process have?
mkdir -p /tmp/bell; T=$PWD
I=""; for d in src/lib src/ctl src/ctrld src/tls src/config src/zone src/db src/zoneio src/server/core src/server/query src/server/xfr src/server/store src/server/dbsync tools/common; do I="$I -I$T/$d"; done
cc -g -O2 -pipe -O3 -flto -Wall -Wextra -Wno-unused-function -std=c11 -D_GNU_SOURCE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE -DKARIDNS_VERSION=\"exp\" $I -DKARIDNS_UNIT_TEST=1 -I. -Itests tests/bell_dbg.c src/tls/tls_ring.c src/tls/tls_conn.c src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/lib/dns_log_front.c -o /tmp/bell/bell -flto -pthread -lm -pie -Wl,-z,relro,-z,now || exit 1
cd /tmp/bell || exit 1
sysctl kern.hz kern.timecounter.hardware kern.eventtimer.timer hw.ncpu
sysctl kern.corefile=/tmp/bell/%N.%P.core; ulimit -c unlimited
bad=0
for round in 1 2 3 4 5 6; do
  case "$1$round" in 1[135]|2[246]) MS=700; N=6;; 3*) MS=700; N=16;; *) MS=20; N=6;; esac
  export MS
  rm -f o.*
  i=0; while [ $i -lt $N ]; do ./bell one $((7 + i % 3)) 300 > o.$i 2>&1 & i=$((i + 1)); done; wait
  echo "round $round: MS $MS, $N at once: $(cat o.* | grep -c 'answers/s') runs, $(cat o.* | grep -c VALUES) bad"
  if grep -q -E 'VALUES|WRONG|STILL' o.*; then
    bad=1; for f in $(grep -l -E 'VALUES|WRONG|STILL' o.*); do echo "== $f"; tail -14 $f | cut -c1-400; done
    for c in /tmp/bell/*.core; do [ -f "$c" ] && { echo "== $c"; lldb -b -c "$c" ./bell -o 'thread backtrace all' -o 'register read' 2>&1 | tail -120; }; done
    dmesg | tail -5
    break
  fi
done
tail -5 o.2 | cut -c1-300
exit $bad

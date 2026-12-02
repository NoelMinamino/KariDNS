#!/bin/sh
# server.sh (runs on the SERVER host)  start NAME SIZE NCPU CPULIST | stop | check CPULIST | pids | ready SIZE [MAXHALFSECS]
# NAME: k_<tag>[min|sq|pg] (a KariDNS build in $SERVER_DIR/<tag>/src), nsd nsdmin knot bind pdns pdnssq pdnspg
#   k_<tag>     zone files          k_<tag>min  zone files + minimal-responses     k_<tag>sq  SQLite3     k_<tag>pg  PostgreSQL
# One server at a time.  State in $SERVER_DIR/cur.  The server runs as root through daemon(8) (the KariDNS frontend drops to
# KARIDNS_USER itself), under `cpuset -l CPULIST`; NCPU = the thread/worker count given to the servers that need one (nsd, knot, bind, pdns).
# The configuration files are made from templates/*.in (@NAME@ placeholders, one zone line per domain from templates/*zone*.in).
D=$(cd "$(dirname "$0")" && pwd); . "$D/bench.conf"
H=$SERVER_DIR; IP=$SERVER_IP; TPL=$D/templates
PGP=$PG_PORT; PGS=$H/pgsock; PGD=$H/pgdata
pgstart() { mkdir -p $PGS; chmod 755 $PGS; cpuset -l $1 pg_ctl -D $PGD -l $H/pg.log -w -t 60 start >/dev/null; }
# rend FILE KEY=VALUE ...  : FILE with every @KEY@ replaced by VALUE (awk, so any character is safe in a value)
rend() { _f=$1; shift; env "$@" _KEYS="$(for _kv in "$@"; do echo "${_kv%%=*}"; done | tr '\n' ' ')" awk '{ n = split(ENVIRON["_KEYS"], k, " "); s = $0
  for (i = 1; i <= n; i++) { v = ENVIRON[k[i]]; o = ""; while ((j = index(s, "@" k[i] "@")) > 0) { o = o substr(s, 1, j - 1) v; s = substr(s, j + length(k[i]) + 2) } s = o s }
  print s }' "$_f"; }
# zl TEMPLATE : the zone line(s) of TEMPLATE for domains 1..SIZE (@N@ = the number, @ZONES@ = the zone directory)
zl() { awk -v n=$SIZE -v z=$Z -v f="$1" 'BEGIN { while ((getline l < f) > 0) t[++m] = l
  for (i = 1; i <= n; i++) for (j = 1; j <= m; j++) { s = t[j]; gsub(/@N@/, i, s); gsub(/@ZONES@/, z, s); print s } }'; }
case $1 in
start)
 NAME=$2; SIZE=$3; NCPU=$4; CL=$5; Z=$H/data$SIZE/zones; C=$H/run/${NAME}_$SIZE; rm -rf $C; mkdir -p $C
 echo "$NAME $SIZE" > $H/cur; WITHPG=0; JAIL=0
 case $NAME in
 k_*)
  V=${NAME#k_}; EX=""; DB=""
  case $V in *min) V=${V%min}; EX="minimal-responses yes;";; *sq) V=${V%sq}; DB=sq;; *pg) V=${V%pg}; DB=pg;; esac
  B=$H/$V/src
  if [ -z "$DB" ]; then
   { rend $TPL/karidns.conf.in USER=$KARIDNS_USER IP=$IP "EXTRA=$EX"; zl $TPL/zone-master.in; } > $C/karidns.conf
  else
   sudo mkdir -p $H/rootrun/$V; sudo install -o root -m 555 $B/karidns-dbloader $H/rootrun/$V/karidns-dbloader
   if [ $DB = sq ]; then SRC=$(rend $TPL/karidns-db-sqlite3.src.in DBFILE=$H/db/${V}_$SIZE.sqlite3)
   else WITHPG=1; pgstart $CL; echo "host=$PGS port=$PGP dbname=bench_${V}_$SIZE user=karidns_loader" > $C/conninfo; sudo chown $KARIDNS_USER $C/conninfo; sudo chmod 600 $C/conninfo
        SRC=$(rend $TPL/karidns-db-pgsql.src.in CONNINFO=$C/conninfo); fi
   rend $TPL/karidns-db.conf.in USER=$KARIDNS_USER IP=$IP "SRC=$SRC" LOADER=$H/rootrun/$V/karidns-dbloader ACL=$CLIENT_NET > $C/karidns.conf
  fi
  sudo sh -c ": > $C/out"
  # a build in PINNING_TAGS re-pins its worker threads to CPUs 0..7 itself (escaping `cpuset -l`): in a form that is not the full CPU set it
  # starts inside a jail whose cpuset is the hard limit (created here, removed by `stop`; times in $H/jail.log)
  for _t in $PINNING_TAGS; do [ "$_t" = "$V" ] && [ "$CL" != "$FORM_B_CPUS" ] && JAIL=1; done
  if [ "$JAIL" = 1 ]; then
    sudo jail -c name=$JAIL_NAME path=/ host=inherit ip4=inherit ip6=inherit persist securelevel=-1 && echo "$(date '+%F %T') jail $JAIL_NAME created (cpuset $CL) for $NAME" >> $H/jail.log
    sudo cpuset -l $CL -j $JAIL_NAME; touch $C/jail
    sudo env KARIDNS_NOSYSLOG=1 daemon -f -p $C/pid -o $C/out jexec $JAIL_NAME $B/karidns -c $C/karidns.conf -f
  else
    sudo env KARIDNS_NOSYSLOG=1 daemon -f -p $C/pid -o $C/out cpuset -l $CL $B/karidns -c $C/karidns.conf -f
  fi ;;
 nsd|nsdmin)
  X=""; [ $NAME = nsdmin ] && X="$(printf '\tminimal-responses: yes')"
  { rend $TPL/nsd.conf.in IP=$IP NCPU=$NCPU RUN=$C ZONES=$Z "EXTRA=$X"; zl $TPL/nsd.zone.in; } > $C/nsd.conf
  sudo daemon -f -p $C/pid -o $C/out cpuset -l $CL $NSD_BIN -d -c $C/nsd.conf ;;
 knot)
  { rend $TPL/knot.conf.in IP=$IP NCPU=$NCPU RUN=$C ZONES=$Z; zl $TPL/knot.zone.in; } > $C/knot.conf; mkdir -p $C/run $C/db
  sudo daemon -f -p $C/pid -o $C/out cpuset -l $CL $KNOT_BIN -c $C/knot.conf ;;
 bind)
  { rend $TPL/bind.conf.in IP=$IP RUN=$C; zl $TPL/zone-primary.in; } > $C/named.conf
  sudo daemon -f -p $C/pid -o $C/out cpuset -l $CL /usr/bin/env ${BIND_LIBDIR:+LD_LIBRARY_PATH=$BIND_LIBDIR} $BIND_NAMED -f -c $C/named.conf -n $NCPU ;;
 pdns|pdnssq|pdnspg)
  mkdir -p $C/sock
  case $NAME in
  pdns) zl $TPL/zone-master.in > $C/named.conf; BK=$(rend $TPL/pdns-backend-bind.in RUN=$C) ;;
  pdnssq) BK=$(rend $TPL/pdns-backend-gsqlite3.in DBFILE=$H/db/${PDNS_DB_TAG}_$SIZE.sqlite3) ;;
  pdnspg) WITHPG=1; pgstart $CL; BK=$(rend $TPL/pdns-backend-gpgsql.in PGSOCK=$PGS PGPORT=$PGP DBNAME=bench_${PDNS_DB_TAG}_$SIZE PGUSER=$PG_USER) ;;
  esac
  { echo "$BK"; rend $TPL/pdns.conf.in IP=$IP NCPU=$NCPU RUN=$C; } > $C/pdns.conf
  sudo daemon -f -p $C/pid -o $C/out cpuset -l $CL $PDNS_BIN --config-dir=$C --daemon=no ;;
 esac
 echo $WITHPG > $C/withpg; sleep 1; cat $C/pid 2>/dev/null || sudo cat $C/pid ;;
stop)
 read NAME SIZE < $H/cur; C=$H/run/${NAME}_$SIZE
 if sudo test -f $C/pid; then P=$(sudo cat $C/pid)
   # some old builds leave their children alive when the parent is TERMed: the descendants are killed too
   DESC=$(ps -ax -o pid= -o ppid= | awk -v r=$P '{p[$1]=$2} END{in_[r]=1; for(k=0;k<8;k++) for(q in p) if(p[q] in in_) in_[q]=1; for(q in in_) if(q!=r) print q}')
   sudo kill -TERM $P 2>/dev/null; i=0; while sudo kill -0 $P 2>/dev/null && [ $i -lt 200 ]; do sleep 0.3; i=$((i+1)); done
   sudo kill -0 $P 2>/dev/null && { sudo kill -KILL $P; echo killed; }; [ -n "$DESC" ] && sudo kill -KILL $DESC 2>/dev/null; sudo rm -f $C/pid; fi
 [ "$(cat $C/withpg 2>/dev/null)" = 1 ] && pg_ctl -D $PGD -m fast -w stop >/dev/null
 [ -f $C/jail ] && { sudo jail -r $JAIL_NAME; rm -f $C/jail; echo "$(date '+%F %T') jail $JAIL_NAME removed ($NAME)" >> $H/jail.log; }
 echo stopped ;;
# pre-flight (README "Method"): every thread of the server tree must have an affinity mask inside CPULIST (`cpuset -g -t`), else exit 1
check) CL=$2; read NAME SIZE < $H/cur; C=$H/run/${NAME}_$SIZE; R=$(sudo cat $C/pid)
 ALLOW=$(echo $CL | awk -F- '{for(i=$1;i<=(NF>1?$2:$1);i++) printf "%d ", i}')
 TREE=$(ps -axH -o pid= -o lwp= -o ppid= | awk -v r=$R '{pp[$1]=$3} END{in_[r]=1; for(k=0;k<8;k++) for(q in pp) if(pp[q] in in_) in_[q]=1; for(q in in_) print q}' | sort -u | tr "
" " ")
 bad=0; n=0
 for l in $(ps -axH -o pid= -o lwp= | awk -v t="$TREE" 'BEGIN{n=split(t,a," "); for(i=1;i<=n;i++) ok[a[i]]=1} ($1 in ok){print $2}'); do
   m=$(sudo cpuset -g -t $l 2>/dev/null | head -1 | sed 's/.*mask: //; s/,/ /g'); [ -z "$m" ] && continue; n=$((n+1))
   for c in $m; do case " $ALLOW" in *" $c "*) ;; *) bad=$((bad+1)); echo "VIOLATION lwp $l mask $m not within $CL";; esac; done
 done
 [ $bad = 0 ] && [ $n -gt 0 ] && echo "CPUSET-OK $n threads within $CL" || exit 1 ;;
tree) read NAME SIZE < $H/cur; C=$H/run/${NAME}_$SIZE; R=$(sudo cat $C/pid)   # the PIDs of the server and its descendants: a change between two runs = a restart
 ps -ax -o pid= -o ppid= | awk -v r=$R '{p[$1]=$2} END{in_[r]=1; for(k=0;k<8;k++) for(q in p) if(p[q] in in_) in_[q]=1; for(q in in_) print q}' | sort -n | tr "
" " "; echo ;;
pids) read NAME SIZE < $H/cur; C=$H/run/${NAME}_$SIZE; sudo cat $C/pid; echo; [ "$(cat $C/withpg 2>/dev/null)" = 1 ] && head -1 $PGD/postmaster.pid ;;
# ready: the first, the middle and the last domain answer (the load of the zones is done); MAXHALFSECS polls of 0.5 s
ready) SIZE=$2; MAXI=${3:-600}; i=0
 while [ $i -lt $MAXI ]; do ok=1
  for n in 1 $((SIZE/2+1)) $SIZE; do a=$(${DAG_BIN:-$H/bin/dag} @$IP -p 53 www.z$n.test A +short +nohexdump +time=1 +tries=1 2>/dev/null); echo "$a" | grep -q "^192.0.2." || ok=0; done
  [ $ok = 1 ] && { echo "ready after ~$((i/2)) s"; exit 0; }; sleep 0.5; i=$((i+1)); done; echo NOTREADY; exit 1 ;;
esac

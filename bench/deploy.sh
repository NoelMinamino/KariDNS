#!/bin/sh
# deploy.sh   (driver): put the scripts and templates on the two hosts, make the zone files and query files for CHAIN_SIZES on the server host and
# copy the query files to the client host.  Safe to run again (existing data directories are kept; delete them to regenerate).
# Needs: ssh key access to both hosts, tar, perl on the server host.  It does not install servers, build KariDNS or build dnsqps (README step 2).
. "$(dirname "$0")/lib.sh"
echo "server $SERVER_SSH:$SERVER_DIR   client $CLIENT_SSH:$CLIENT_DIR"
cd "$BD" || exit 1
srv "mkdir -p $SERVER_DIR/templates $SERVER_DIR/db $SERVER_DIR/run" || exit 1
cat "$CONF" | srv "cat > $SERVER_DIR/bench.conf" || exit 1
(cd server && tar cf - server.sh samp.pl gen.pl gendb.sh reflect.sh) | srv "cd $SERVER_DIR && tar xf -" || exit 1
tar cf - templates | srv "cd $SERVER_DIR && tar xf -" || exit 1
cli "mkdir -p $CLIENT_DIR/bin $CLIENT_DIR/data $CLIENT_DIR/out" || exit 1
cat "$CONF" | cli "cat > $CLIENT_DIR/bench.conf" && (cd client && tar cf - client.sh) | cli "cd $CLIENT_DIR && tar xf -" || exit 1
for sz in $CHAIN_SIZES; do
  srv "[ -d $SERVER_DIR/data$sz/zones ] || perl $SERVER_DIR/gen.pl $sz $SERVER_DIR/data$sz" || exit 1
  # the same query file for both tools (dnsqps and dnsperf read "name type" lines)
  srv "cat $SERVER_DIR/data$sz/q.txt" | cli "cat > $CLIENT_DIR/data/q$sz.txt" || exit 1
  echo "size $sz: zones on the server, q$sz.txt on the client"
done
# dag, the dig-compatible client of this repository, answers the "is the server up" question (server.sh ready): built with the server tree, no bind-tools needed
srv "[ -x $DAG_BIN ] || { [ -d $SERVER_DIR/$DAG_BUILD_TAG/src ] && (cd $SERVER_DIR/$DAG_BUILD_TAG/src && make dag >/dev/null 2>&1 && mkdir -p $(dirname $DAG_BIN) && cp dag $DAG_BIN); }; [ -x $DAG_BIN ] || echo 'WARNING: $DAG_BIN missing: build dag (make dag) in the KariDNS tree and copy it there (server.sh ready needs it)'"
cli "[ -x $DNSQPS_BIN ] || echo 'WARNING: $DNSQPS_BIN missing (build dnsqps from this repository and copy it there)'; command -v $DNSPERF_BIN >/dev/null || echo 'WARNING: $DNSPERF_BIN not found on the client'"
echo deployed

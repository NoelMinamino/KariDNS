#!/bin/sh
# gendb.sh (runs on the SERVER host): the same data as gen.pl (SIZE domains zK.test, SOA + 2 NS + 7 A = 10 records each) as
# PowerDNS 5.1 tables in SQLite3 files and in a private PostgreSQL cluster ($SERVER_DIR/pgdata, UNIX socket only, trust, port PG_PORT).
# One database per KariDNS tag in DB_TAGS (that build's own tests/db/pdns_schema + db/karidns_ext + loader role): bench_<tag>_<N>;
# PowerDNS reads those of PDNS_DB_TAG.  SIZES="1 100" sh gendb.sh  (default: CHAIN_SIZES).  If you change the records in gen.pl, change them here too.
D=$(cd "$(dirname "$0")" && pwd); . "$D/bench.conf"
H=$SERVER_DIR; PGP=$PG_PORT; PGS=$H/pgsock; PGD=$H/pgdata; export PGOPTIONS="-c client_min_messages=warning"
mkdir -p $H/db $PGS; chmod 755 $H $H/db $PGS
HAVEPG=1; command -v initdb >/dev/null || { HAVEPG=0; echo "no initdb: the PostgreSQL databases are skipped (SQLite3 only)"; }
if [ $HAVEPG = 1 ] && [ ! -d $PGD ]; then
  initdb -D $PGD -U $PG_USER --encoding=UTF8 --locale=C --auth=trust > $H/pg_initdb.log 2>&1 || exit 1
  cat >> $PGD/postgresql.conf <<X
listen_addresses = ''
port = $PGP
unix_socket_directories = '$PGS'
max_connections = 100
shared_buffers = 512MB
X
fi
[ $HAVEPG = 1 ] && { pg_ctl -D $PGD -l $H/pg.log -w -t 60 start > /dev/null || exit 1; }
for N in ${SIZES:-$CHAIN_SIZES}; do
  perl -e '
    my $n = shift; my $c = 400; my (@d, @r); my $id = 0;
    print "BEGIN;\n";
    for my $i (1 .. $n) {
      push @d, "($i,\x27z$i.test\x27,\x27NATIVE\x27)";
      my @rec = (["z$i.test","SOA","ns1.example.test. host.example.test. 1 3600 600 86400 300"],["z$i.test","NS","ns1.example.test."],["z$i.test","NS","ns2.example.test."],
                 ["z$i.test","A","192.0.2.".($i%250+1)],["www.z$i.test","A","192.0.2.".(($i+7)%250+1)]);
      push @rec, ["h$_.z$i.test","A","192.0.2.".(($i+$_)%250+1)] for 1..5;
      for my $r (@rec) { $id++; push @r, "($id,$i,\x27$r->[0]\x27,\x27$r->[1]\x27,\x27$r->[2]\x27,300,0,false,NULL,true)"; }
      if (@d >= $c || $i == $n) { print "INSERT INTO domains (id,name,type) VALUES ", join(",", @d), ";\n"; print "INSERT INTO records (id,domain_id,name,type,content,ttl,prio,disabled,ordername,auth) VALUES ", join(",", @r), ";\n"; @d = (); @r = (); }
    }
    print "COMMIT;\n";' $N > $H/data$N.sql
  for V in $DB_TAGS; do
    S=$H/$V/src; DB=$H/db/${V}_$N.sqlite3; rm -f $DB
    sqlite3 $DB < $S/tests/db/pdns_schema.sqlite3.sql && sqlite3 $DB < $S/db/karidns_ext.sqlite3.sql && sqlite3 $DB < $H/data$N.sql || echo "sqlite FAILED $V $N"
    chmod 644 $DB; sudo chown $KARIDNS_USER $DB
    if [ $HAVEPG = 0 ]; then echo "$V $N: sqlite domains=$(sqlite3 $DB 'select count(*) from domains') records=$(sqlite3 $DB 'select count(*) from records')"; continue; fi
    DBN=bench_${V}_$N; psql -X -q -At -U $PG_USER -h $PGS -p $PGP -d postgres -c "DROP DATABASE IF EXISTS $DBN" -c "CREATE DATABASE $DBN" || exit 1
    P="psql -X -q -At -v ON_ERROR_STOP=1 -U $PG_USER -h $PGS -p $PGP -d $DBN"
    $P -f $S/tests/db/pdns_schema.pgsql.sql >/dev/null && $P -f $S/db/karidns_ext.pgsql.sql >/dev/null && $P -f $H/data$N.sql >/dev/null || echo "pg FAILED $V $N"
    $P -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='karidns_loader') THEN CREATE ROLE karidns_loader LOGIN; END IF; END \$\$"
    $P -v role=karidns_loader -v schema=public -f $S/db/karidns_loader_role.pgsql.sql >/dev/null || echo "pg role FAILED $V $N"
    $P -c "VACUUM ANALYZE" >/dev/null
    echo "$V $N: sqlite domains=$(sqlite3 $DB 'select count(*) from domains') records=$(sqlite3 $DB 'select count(*) from records') pg records=$($P -c 'select count(*) from records')"
  done
done
[ $HAVEPG = 1 ] && pg_ctl -D $PGD -m fast -w stop >/dev/null
echo GENDB-DONE

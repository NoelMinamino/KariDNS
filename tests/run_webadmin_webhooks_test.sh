#!/bin/sh
# run_webadmin_webhooks_test.sh - the webhooks of karidns-webadmin (webadmin/, 0.8; docs/karidns-api.md, "WEBHOOKS") on SQLite3, end to end.
#
# The real service on a real port with the real karidns-zone and karicheck, and a receiver (webadmin/test/it_webhooks.mjs) on HTTP and on HTTPS with a certificate of a CA
# made here.  zone.created, zone.changed, zone.deleted and zone.changed_outside arrive, signed (HMAC-SHA256); a re-sign of the signer only where it was asked for;
# retries with a growing wait, a redirect that is not followed, a certificate of another name, the bound of the queue; global masters in a session only; the URLs that are
# refused and webhook-allow; the secrets in the audit log and at rest; --rotate-totp-key wraps them again; the history is pruned; without webhook-allow a name with the
# address of this machine is refused at the connection.
# tests/run_webadmin_webhooks_pg_test.sh runs this file with WH_DB=pg: the service as the role karidns_api (row level security on), the signer as its own role.
# Environment: ZONE, KARICHECK, NODE.  SKIP (exit 0, with the reason) without node 22.13, openssl, the binaries, and sqlite3 or PostgreSQL (a role that may create roles,
# a password login over 127.0.0.1, webadmin/node_modules/pg).  About 1 minute.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/tests/lib_proc.sh"
cd "$ROOT" || exit 1

WH_DB=${WH_DB:-sqlite}
NODE=${NODE:-node}
ZONE=${ZONE:-$ROOT/karidns-zone}
KARICHECK=${KARICHECK:-$ROOT/karicheck}
for v in ZONE KARICHECK; do eval "p=\$$v"; case $p in /*) ;; *) eval "$v=$ROOT/\${p#./}" ;; esac; done
command -v "$NODE" >/dev/null 2>&1 || { echo "SKIP: node is not installed"; exit 0; }
"$NODE" -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 13) ? 0 : 1)' || { echo "SKIP: node 22.13 or newer is needed (node:sqlite)"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "SKIP: openssl is not installed"; exit 0; }
for b in "$ZONE" "$KARICHECK"; do [ -x "$b" ] || { echo "SKIP: $b is not built"; exit 0; }; done
if [ "$WH_DB" = pg ]; then
    [ -d webadmin/node_modules/pg ] || { echo "SKIP: webadmin/node_modules/pg is missing (run npm ci --ignore-scripts in webadmin/)"; exit 0; }
    "$ZONE" --version | grep -q postgresql || { echo "SKIP: $ZONE has no PostgreSQL driver"; exit 0; }
else
    command -v sqlite3 >/dev/null 2>&1 || { echo "SKIP: the sqlite3 command line tool is not installed"; exit 0; }
    "$ZONE" --version | grep -q sqlite3 || { echo "SKIP: $ZONE has no SQLite3 driver"; exit 0; }
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_webadmin_hook.XXXXXX") || exit 1
chmod 755 "$T"
WEB=""; ROLES=""; PG_AS=""
stop_web() {
    [ -n "$WEB" ] || return 0
    kill -TERM "$WEB" 2>/dev/null
    _i=0; while [ $_i -lt 150 ] && kari_alive "$WEB"; do sleep 0.1; _i=$((_i + 1)); done
    if kari_alive "$WEB"; then kill -KILL "$WEB" 2>/dev/null; WEB=""; return 1; fi
    WEB=""
}
cleanup() {
    stop_web
    if [ "$WH_DB" = pg ]; then
        pg_cleanup
        for r in $ROLES; do psql -X -q -d "$PGMAINT" -c "DROP ROLE IF EXISTS $r" > /dev/null 2>&1; done
    fi
    if [ -n "${KEEP:-}" ]; then echo "(kept $T)"; else rm -rf "$T"; fi
}
if [ "$WH_DB" = pg ]; then . "$ROOT/tests/db/pg_lib.sh"; else as_pg() { "$@"; }; fi
trap cleanup EXIT
trap "exit 130" INT TERM

PASS=0; FAILS=0
ok() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
bad() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }

echo "-- the database"
mkdir "$T/web"
if [ "$WH_DB" = pg ]; then
    pg_setup webhooks || exit 0
    RA=kwh_api_$$; RK=kwh_chk_$$; RS=kwh_sig_$$; ROLES="$RA $RK $RS"
    PW="pw$$x$(date +%s)"
    psql -X -q -d "$PGMAINT" -c "CREATE ROLE $RA LOGIN PASSWORD '$PW'" -c "CREATE ROLE $RK LOGIN PASSWORD '$PW'" -c "CREATE ROLE $RS LOGIN PASSWORD '$PW'" > /dev/null 2>&1 ||
        { echo "SKIP: the PostgreSQL role may not create roles (set KARIDNS_TEST_PG_USER to a user that may)"; exit 0; }
    PORT_PG=$(pq "SHOW port")
    OWNER=$(pq "SELECT current_user")
    PGSOCK=$(pq "SHOW unix_socket_directories" | cut -d, -f1)
    rc_of() { echo "host=127.0.0.1 port=$PORT_PG user=$1 password=$PW dbname=$PGDB"; }
    PGCONNECT_TIMEOUT=5 psql -X -q -At "$(rc_of $RA)" -c "SELECT 1" > /dev/null 2>&1 || { echo "SKIP: the server does not accept a password login over 127.0.0.1:$PORT_PG (pg_hba.conf)"; exit 0; }
    pf tests/db/pdns_schema.pgsql.sql > /dev/null && pf db/karidns_ext.pgsql.sql > /dev/null || { echo "  [FAIL] cannot create the schema"; exit 1; }
    for x in "api $RA" "check $RK" "signer $RS"; do
        psql -X -q -At -v ON_ERROR_STOP=1 -v role="${x#* }" -v schema=public -f "db/karidns_${x% *}_role.pgsql.sql" "$PGC" > "$T/role.out" 2>&1 && ok "the ${x% *} role script" || bad "the ${x% *} role script" "$(head -5 "$T/role.out")"
    done
    mkci() { printf '%s\n' "$2" > "$1"; [ -z "$PG_AS" ] || chown "$PG_AS" "$1"; chmod 600 "$1"; }
    mkci "$T/ci_owner" "host=$PGSOCK port=$PORT_PG user=$OWNER dbname=$PGDB"
    mkci "$T/ci_api" "$(rc_of $RA)"
    mkci "$T/ci_check" "$(rc_of $RK)"
    DBOPT="--conninfo-file $T/ci_owner"; BOOT="--bootstrap-conninfo-file $T/ci_owner"
    DBCONF="database = pg
api-conninfo-file = $T/ci_api
check-conninfo-file = $T/ci_check"
    export PGC
    if [ -n "$PG_AS" ]; then
        printf '#!/bin/sh\nexec su -m "%s" -c '"'"'exec psql -X -q -At -v ON_ERROR_STOP=1 "$PGC"'"'"'\n' "$PG_AS" > "$T/sql.sh"
    else
        printf '#!/bin/sh\nexec psql -X -q -At -v ON_ERROR_STOP=1 "$PGC"\n' > "$T/sql.sh"
    fi
    cp "$T/sql.sh" "$T/authsql.sh"
    { echo '#!/bin/sh'; echo "exec sh -c '{ echo \"BEGIN;\"; cat; echo \"COMMIT;\"; } | psql -X -q -At -v ON_ERROR_STOP=1 \"\$1\"' sh '$(rc_of $RS)'"; } > "$T/sigsql.sh"
else
    DB=$T/web/zones.sqlite3; AUTH=$T/web/auth.sqlite3
    sqlite3 "$DB" < tests/db/pdns_schema.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_ext.sqlite3.sql > /dev/null && sqlite3 "$DB" < db/karidns_audit.sqlite3.sql > /dev/null &&
        sqlite3 "$AUTH" < db/karidns_auth.sqlite3.sql > /dev/null || { echo "  [FAIL] cannot make the database files"; exit 1; }
    chmod 600 "$AUTH"
    DBOPT="--sqlite3 $DB"; BOOT=""
    DBCONF="database = sqlite3
sqlite-file = $DB
auth-file = $AUTH"
    printf '#!/bin/sh\nexec sqlite3 -bail -cmd ".timeout 10000" "%s"\n' "$DB" > "$T/sql.sh"
    printf '#!/bin/sh\nexec sqlite3 -bail -cmd ".timeout 10000" "%s"\n' "$AUTH" > "$T/authsql.sh"
    # (the signer writes in one transaction)
    printf '#!/bin/sh\n{ echo "BEGIN IMMEDIATE;"; cat; echo "COMMIT;"; } | sqlite3 -bail -cmd ".timeout 10000" "%s"\n' "$DB" > "$T/sigsql.sh"
fi
chmod 755 "$T"/*.sh
mkdir -p "$T/app/webadmin" "$T/app/node" "$T/cert"
[ -z "$PG_AS" ] || chown "$PG_AS" "$T/web"
cp "$ZONE" "$T/karidns-zone"; cp "$KARICHECK" "$T/karicheck"; chmod 755 "$T/karidns-zone" "$T/karicheck"
cp -R webadmin/bin webadmin/lib webadmin/ui webadmin/package.json "$T/app/webadmin/" && cp -R node/lib "$T/app/node/"
[ ! -d webadmin/node_modules ] || cp -R webadmin/node_modules "$T/app/webadmin/"
chmod -R a+rX "$T/app"
cat > "$T/example.test.zone" <<'EOF'
$ORIGIN example.test.
$TTL 300
@ IN SOA ns1 hostmaster 10 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
EOF
chmod 644 "$T/example.test.zone"
as_pg "$T/karidns-zone" import --no-config $DBOPT example.test "$T/example.test.zone" > "$T/import.out" 2>&1 && ok "example.test is imported" || bad "the import" "$(cat "$T/import.out")"

# a CA of our own, and a certificate for the name localhost (not for 127.0.0.1)
(
    cd "$T/cert" || exit 1
    printf 'subjectAltName=DNS:localhost\n' > san.ext
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=KariDNS webhook test CA" &&
        openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost" &&
        openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile san.ext -out server.crt
) > "$T/cert.out" 2>&1 && ok "a certificate for localhost" || bad "the certificate" "$(tail -5 "$T/cert.out")"
chmod 755 "$T/cert"; chmod 644 "$T/cert/ca.crt"

WPORT=$(kari_port 0 $((20000 + $$ % 20000)))
HPORT=$(kari_port 1 $((WPORT + 1)))
SPORT=$(kari_port 2 $((WPORT + 2)))
CONF=$T/karidns-webadmin.conf
mkconf() {
    cat > "$CONF" <<EOF
listen = 127.0.0.1:$WPORT
public-origin = http://127.0.0.1:$WPORT
$DBCONF
totp-key-file = $T/web/totp.key
karidns-zone = $T/karidns-zone
karicheck = $T/karicheck
scrypt-ln = 14
require-totp = none
rate-login = 600
rate-api = 5000
rate-write = 5000
webhook-queue = 3
$1
log = stderr
EOF
    chmod 644 "$CONF"
}
mkconf "webhook-allow = localhost, 127.0.0.1
webhook-allow-http = yes"
APP="$NODE $T/app/webadmin/bin/karidns-webadmin.js -c $CONF"
NODE_EXTRA_CA_CERTS=$T/cert/ca.crt; export NODE_EXTRA_CA_CERTS
: > "$T/server.log"
start_web() {
    _n=$(($(grep -c "karidns-webadmin [^ ]* started" "$T/server.log") + 1))
    rm -f "$T/web/server.pid"
    as_pg sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$T/web/server.pid" $APP >> "$T/server.log" 2>&1 &
    if kari_wait_log "$T/server.log" "karidns-webadmin [^ ]* started" 20 "$_n"; then WEB=$(cat "$T/web/server.pid"); ok "the service started"; else bad "the service did not start" "$(tail -20 "$T/server.log")"; exit 1; fi
}
as_pg $APP --check > "$T/check.out" 2>&1 && ok "--check is fine" || bad "--check" "$(cat "$T/check.out")"
as_pg $APP --create-admin admin $BOOT > "$T/admin.out" 2> "$T/admin.err" || bad "--create-admin" "$(cat "$T/admin.err")"
ADMIN_PW=$(sed -n 's/^password (shown once): //p' "$T/admin.out")
phase() {
    IT_PHASE=$1 IT_BASE="http://127.0.0.1:$WPORT/api/v1" IT_ORIGIN="http://127.0.0.1:$WPORT" IT_ADMIN_PASSWORD="$ADMIN_PW" IT_DB=$WH_DB IT_SQL="$T/sql.sh" IT_AUTH_SQL="$T/authsql.sh" IT_SIGNER_SQL="$T/sigsql.sh" \
        IT_HTTP=$HPORT IT_HTTPS=$SPORT IT_CERT="$T/cert" IT_STATE="$T/state.json" "$NODE" webadmin/test/it_webhooks.mjs && ok "phase $1 (webadmin/test/it_webhooks.mjs)" || bad "phase $1 failed" "$(tail -8 "$T/server.log")"
}
start_web
phase 1

echo "-- the rotation of the key, with the service stopped"
stop_web && ok "the service stops on SIGTERM" || bad "the service did not stop on SIGTERM"
A=""; [ "$WH_DB" != pg ] || A=karidns_auth.
wrapped() { echo "SELECT id, secret FROM ${A}webhooks ORDER BY id;" | "$T/authsql.sh"; }
OLDW=$(wrapped)
[ "$(printf '%s\n' "$OLDW" | grep -c .)" = 2 ] && ok "two webhooks have a secret" || bad "the webhooks before the rotation" "$OLDW"
# deliveries of long ago (retention_days is 7), which the start prunes
echo "INSERT INTO ${A}webhook_deliveries (webhook_id, event_id, type, zone, body, state, next_at, created_at, finished_at) SELECT id, 'old-1', 'zone.changed', 'x.test', '{}', 'delivered', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z' FROM ${A}webhooks;" | "$T/authsql.sh" || bad "the old deliveries"
as_pg $APP --rotate-totp-key $BOOT > "$T/rot.out" 2>&1 && grep -q "2 secret(s) wrapped again" "$T/rot.out" && ok "--rotate-totp-key wrapped both again" || bad "--rotate-totp-key" "$(cat "$T/rot.out")"
[ "$(wrapped)" != "$OLDW" ] && [ -f "$T/web/totp.key.old" ] && ok "...the stored secrets are new, the old key is kept" || bad "the stored secrets did not change"
start_web
phase 2

echo "-- webhook-allow is taken out (SIGHUP)"
mkconf ""
kill -HUP "$WEB"
kari_wait_log "$T/server.log" "the configuration was read again" 10 && ok "the configuration is read again" || bad "SIGHUP" "$(tail -5 "$T/server.log")"
phase 3

echo "-- afterwards"
stop_web && ok "the service stops on SIGTERM" || bad "the service did not stop on SIGTERM"
grep -q "(a bug)" "$T/server.log" && bad "row level security refused what the API had allowed" "$(grep '(a bug)' "$T/server.log" | head -3)" || ok "the service never disagreed with the database"
grep -Eq '^[^ ]+ error ' "$T/server.log" && bad "the service logged an error" "$(grep ' error ' "$T/server.log" | head -3)" || ok "the service logged no error"
if grep -Eq 'whsec_|Sunrise-Harbor|karidns_session=|kdt_|192\.0\.2\.77' "$T/server.log"; then bad "the log holds a secret or record data"; else ok "the log holds no secret and no record data"; fi

echo
echo "=== run_webadmin_webhooks_test ($WH_DB): $FAILS failed, $PASS passed ==="
[ "$FAILS" = 0 ]

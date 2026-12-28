# tests/lib/signer_lib.sh - shared by tests/run_signer_test.sh (SQLite3) and tests/run_signer_pg_test.sh (PostgreSQL): sourced, not run.
#
# The scenarios of karidns-signer (0.6.0 item C) are the same on both databases; a test script sets the database up, defines the
# hooks below, and calls the sg_phase_* functions it wants.  Everything is plain sh (FreeBSD has no bash).
#
# Variables the script sets:
#   ROOT T            the source tree, the temporary directory (mode 0755); the signer's work-dir is $T/work (0700, owned by the signer's user)
#   PASS FAILS        counters; pass / fail DESCRIPTION are defined here
#   SG_CONF SG_LOG    the signer's configuration file (the script writes it with sg_write_conf) and log
#   ZDB               the database words of karidns-zone as the owner: "--no-config --sqlite3 FILE" or "--no-config --conninfo-file FILE"
#   SG_SIGNED_AT      SQL for karidns_signer_state.signed_at as unix seconds;   SG_DUE0   SQL for "next_due = the beginning of time"
#   SG_SERVER         1 when a karidns server serves the database (root only); then qa_dnssec NAME TYPE and sg_server_reload exist
# Functions the script defines:
#   dbq SQL           run SQL as the owner of the database, print the result (one value per line, no headers)
#   asu CMD ARGS...   run a command as the user the signer runs as (the PostgreSQL user when the test is root; else ourselves)
# What this file provides is prefixed sg_.

NODE=${NODE:-node}
SG_SZDIR="$T/sz"                   # karidns-signzone, with a sign that can be slowed down (a file $T/out/slow, see sg_slow)
SG_SZ="$SG_SZDIR/karidns-signzone"
SG_NOBIND="$T/nobind"              # BIND's tool names that only leave a mark: the signer runs none of them (0.8); the configuration names this directory as bind-tools
SG_PIDFILE="$T/out/sg.pid"           # (in out: the signer writes it, as the PostgreSQL user when the test is root)
SG_PID=""
SG_SHELL=""
SG_RC=0

pass() { PASS=$((PASS + 1)); echo "  [ OK ] $1"; }
fail() { FAILS=$((FAILS + 1)); echo "  [FAIL] $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | head -12 | sed 's/^/         /'; }
sg_eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got '$2', wanted '$3')"; fi; }
sg_has() { if printf '%s\n' "$2" | grep -q -- "$3"; then pass "$1"; else fail "$1 (no '$3' in: $(printf '%s' "$2" | head -c 300))"; fi; }
sg_hasnt() { if printf '%s\n' "$2" | grep -q -- "$3"; then fail "$1 ('$3' found)"; else pass "$1"; fi; }
sg_logtail() { tail -n 25 "$SG_LOG" | sed 's/^/         | /'; }
# qa_dnssec NAME TYPE: one try of 3 s at the server of the test (SG_SERVER).  A try that times out is a lost query of a database zone (CI flakes rows 1, 2, 9,
# 10: not explained yet): the server's IPC drop counters, its buffer lines, the UDP counters of the host and a query made now go to stderr, so that the
# next CI failure says where it was lost; the output (stdout) is dag's, as before.
qa_dnssec() {
    kari_try_snap "$T/noanswer" "./karictl -c $T/main-karictl.conf"
    _qa=$(./dag @127.0.0.1 -p "$PORT" "$1" "$2" +dnssec +nohexdump +time=3 +tries=1 2>&1)
    case $_qa in
        *"timed out"*)
            {
                echo "  [note] $1 $2: the try of 3 s timed out"
                # (2026-11-22, row 34: the lost queries had been read by a worker; this tells a silent drop of the server, a late reply and a loss after the router apart)
                kari_noanswer_diag "$T/noanswer" "./karictl -c $T/main-karictl.conf" "$T/server.log" "$PORT" "$1" "$2"
                echo "    kern.ipc.maxsockbuf=$(sysctl -n kern.ipc.maxsockbuf 2>/dev/null); the first buffer warning of the server: $(grep -h '\[IPC\] WARNING' "$T/server.log" 2>/dev/null | head -1 | cut -c1-200)"
            } >&2 ;;
    esac
    printf '%s\n' "$_qa"
}

# sg_wait SECONDS DESCRIPTION CONDITION : poll the condition (evaluated by sh) every half second
sg_wait() {
    _w_n=$(( $1 * 2 )); _w_d=$2; shift 2; _w_i=0
    while [ "$_w_i" -lt "$_w_n" ]; do
        if eval "$*"; then pass "$_w_d"; return 0; fi
        sleep 0.5; _w_i=$((_w_i + 1))
    done
    fail "$_w_d (waited)"; sg_logtail
    return 1
}
sg_quiet_wait() {   # the same without a result line (the caller reports)
    _w_n=$(( $1 * 2 )); shift; _w_i=0
    while [ "$_w_i" -lt "$_w_n" ]; do
        if eval "$*"; then return 0; fi
        sleep 0.5; _w_i=$((_w_i + 1))
    done
    return 1
}

sg_alive() { _s=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' '); [ -n "$_s" ] && case $_s in Z*) return 1 ;; esac && [ -n "$_s" ]; }

# --- tools ---------------------------------------------------------------------------------------------------------------------------------
# karidns-signzone (SG_SIGNZONE_BIN, default ./karidns-signzone) behind a script whose sign waits while the file $T/out/slow exists (so that a test can change a
# zone, or stop the signer, while the signer is signing); keygen and key dnskey run at once.  And a directory of BIND's tool names that only leave a mark
# ($T/out/bind-called): the configuration names it (bind-tools, obsolete since 0.8), and sg_no_bind checks that nothing ran them.
sg_make_tools() {
    _real=${SG_SIGNZONE_BIN:-$ROOT/karidns-signzone}
    mkdir -p "$SG_SZDIR" "$SG_NOBIND"
    cat > "$SG_SZ" <<EOF
#!/bin/sh
z=""; p=""
for a in "\$@"; do [ "\$p" = -o ] && z=\$a; p=\$a; done
if [ "\$1" = sign ] && [ -e "$T/out/slow" ] && [ "\$(cat "$T/out/slow.zone")" = "\$z" ]; then : > "$T/out/signing.\$z"; sleep \$(cat "$T/out/slow"); fi
exec "$_real" "\$@"
EOF
    for t in dnssec-keygen dnssec-signzone dnssec-verify dnssec-dsfromkey dnssec-settime; do
        printf '#!/bin/sh\necho "%s $*" >> "%s"\nexit 1\n' "$t" "$T/out/bind-called" > "$SG_NOBIND/$t"
        chmod 755 "$SG_NOBIND/$t"
    done
    chmod 755 "$SG_SZ" "$SG_SZDIR" "$SG_NOBIND"
}
# sg_no_bind: no BIND tool was run (0.8: karidns-signer needs no BIND), and the obsolete setting bind-tools was reported
sg_no_bind() {
    if [ -e "$T/out/bind-called" ]; then fail "a BIND tool was run" "$(cat "$T/out/bind-called")"; else pass "no BIND tool was run by the signer (bind-tools names a directory of traps)"; fi
    sg_has "...and the obsolete setting bind-tools is reported in the log" "$(cat "$SG_LOG")" 'bind-tools: karidns-signer runs no BIND tool since 0.8'
}
# sg_has_mldsa: karidns-signzone can make ML-DSA-44 keys here (OpenSSL 3.5 or later)
sg_has_mldsa() { "${SG_SIGNZONE_BIN:-$ROOT/karidns-signzone}" keygen -a 18 --json probe.test > /dev/null 2>&1; }
# sg_slow SECONDS ZONE: karidns-signzone sign waits that long when it signs ZONE (the other zones are signed at the usual speed); $T/out/signing.ZONE says that it waits
sg_slow() { rm -f "$T/out/signing.$2"; echo "$2" > "$T/out/slow.zone"; echo "$1" > "$T/out/slow"; }
sg_unslow() { rm -f "$T/out/slow" "$T/out/slow.zone" "$T"/out/signing.*; }

# sg_write_conf [EXTRA-GLOBAL-LINES]: $SG_CONF; the database lines come from SG_DBCONF and the [zone ...] sections from SG_ZONES (set by the script)
sg_write_conf() {
    cat > "$SG_CONF" <<EOF
# karidns-signer test configuration
$SG_DBCONF
work-dir = $T/work
workers = ${SG_WORKERS:-2}
karidns-zone = ${SG_ZONE_BIN:-$ROOT/karidns-zone}
karicheck = ${SG_KARICHECK:-$ROOT/karicheck}
karictl = ${SG_KARICTL:-$ROOT/karictl}
karidns-signzone = $SG_SZ
bind-tools = $SG_NOBIND
validity = 1h
refresh = 20m
jitter = 2m
debounce = 2
timeout = 120
log = stderr
${1:-}
${SG_ZONES:-}
EOF
    chmod 644 "$SG_CONF"
}

# --- the signer process --------------------------------------------------------------------------------------------------------------------
sg_start() {
    rm -f "$SG_PIDFILE"
    # the log is appended to by every start: wait for one more "started" line than there was, not for any (an earlier start's line is already there)
    SG_STARTS=$(grep -c "karidns-signer $(cat "$ROOT/VERSION") started" "$SG_LOG" 2>/dev/null || true); SG_STARTS=${SG_STARTS:-0}
    asu sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$SG_PIDFILE" "$NODE" "${SG_APP:-$ROOT/signer}/bin/karidns-signer.js" -c "$SG_CONF" >> "$SG_LOG" 2>&1 &
    SG_SHELL=$!
    sg_quiet_wait 10 '[ -s "$SG_PIDFILE" ]'
    SG_PID=$(cat "$SG_PIDFILE" 2>/dev/null)
    if sg_quiet_wait 20 '[ "$(grep -c "karidns-signer $(cat "$ROOT/VERSION") started" "$SG_LOG" 2>/dev/null || true)" -gt "$SG_STARTS" ]'; then pass "the signer started (pid $SG_PID)"; else fail "the signer did not start"; sg_logtail; fi
}
# stop with SIGTERM and wait for the exit (a signer that is signing finishes the zone first)
sg_stop() {
    [ -n "$SG_PID" ] || return 0
    kill -TERM "$SG_PID" 2>/dev/null
    _i=0; while [ "$_i" -lt "${1:-60}" ] && sg_alive "$SG_PID"; do sleep 0.5; _i=$((_i + 1)); done
    if sg_alive "$SG_PID"; then fail "the signer did not stop after SIGTERM"; sg_kill_tree "$SG_PID"; fi
    wait "$SG_SHELL" 2>/dev/null
    SG_RC=$?
    SG_PID=""
}
# SIGKILL to a process and its descendants (children first).  Not kari_kill_tree: that stops each process first, and su(1), the parent of the signer when the
# test runs as root, stops itself when its child is stopped and never wakes up again.
# The tree is listed first and the top process killed first: killed children first, the signer saw its signing child die and its finally wiped the
# work directory before its own SIGKILL came (CI 14.4, flake row 55: "no ex.test in" the work directory 1 s after kill -9).
sg_tree_pids() {
    for _c in $(pgrep -P "$1" 2>/dev/null); do echo "$_c"; sg_tree_pids "$_c"; done
}
sg_kill_tree() {
    _kt_rest=$(sg_tree_pids "$1")
    kill -KILL "$1" 2>/dev/null
    for _c in $_kt_rest; do kill -KILL "$_c" 2>/dev/null; done
}
sg_hard_kill() { sg_kill_tree "$SG_PID"; wait "$SG_SHELL" 2>/dev/null; SG_PID=""; }

sg_workdir_empty() { [ -z "$(ls -A "$T/work" 2>/dev/null)" ]; }
# sg_workdir_goes WHEN: every directory that is there now goes.  Not "it is empty": the signer can be at work on another zone at any moment (fast.test and twinfast.test are due every few seconds)
sg_workdir_left() { for _wd in $1; do [ -e "$T/work/$_wd" ] && echo "$_wd"; done; }
sg_workdir_goes() {
    _wn=$(ls -A "$T/work" 2>/dev/null)
    if sg_quiet_wait 20 '[ -z "$(sg_workdir_left "$_wn")" ]'; then pass "nothing stays in the work directory $1"
    else fail "nothing stays in the work directory $1: $(sg_workdir_left "$_wn" | tr "\n" " ")after 20 s"; sg_logtail; fi
}

# --- zones ---------------------------------------------------------------------------------------------------------------------------------
mkdir -p "$T/z" "$T/out"
# sg_zone NAME SERIAL: the zone file; a delegation, an empty non-terminal, a CNAME and an MX are in it
sg_zone() {
    cat > "$T/z/$1.zone" <<EOF
\$ORIGIN $1.
\$TTL 300
@ IN SOA ns1 hostmaster $2 7200 3600 1209600 300
@ IN NS ns1
ns1 IN A 192.0.2.1
www IN A 192.0.2.2
alias IN CNAME www
mail IN MX 10 www
txt IN TXT "hello"
a.b.c IN A 192.0.2.3
sub IN NS ns.sub.example.net.
EOF
    chmod 644 "$T/z/$1.zone"
}
sg_import() {   # sg_import ZONE FILE [OPTIONS]: as the owner
    _z=$1; _f=$2; shift 2
    $ZI import "$@" $ZDB "$_z" "$_f" > "$T/imp.out" 2>&1 || { fail "import of $_z" "$(cat "$T/imp.out")"; return 1; }
}
sg_newzone() { sg_zone "$1" 1; sg_import "$1" "$T/z/$1.zone"; }
sg_export() {   # sg_export ZONE: $T/out/ZONE.zone
    rm -f "$T/out/$1.zone"
    $ZI export $ZDB "$1" "$T/out/$1.zone" > "$T/exp.out" 2>&1 || { fail "export of $1" "$(cat "$T/exp.out")"; return 1; }
}
# the same, quiet, for a condition that is polled: a zone that was changed and is not signed yet cannot be exported (the reader refuses a chain that is out of date)
sg_try_export() { rm -f "$T/out/$1.zone"; $ZI export $ZDB "$1" "$T/out/$1.zone" > /dev/null 2>&1; }
sg_domain_id() { dbq "SELECT id FROM domains WHERE name = '$1'"; }

# sg_request ZONE KIND ALG KEYTYPE [NSEC] [BITS]: file a key request as an operator would
sg_request() {
    _ns="NULL"; [ -n "${5:-}" ] && _ns="'$5'"
    _bits="NULL"; [ -n "${6:-}" ] && _bits="$6"
    dbq "INSERT INTO karidns_key_requests (domain_id, kind, algorithm, bits, key_type, nsec) SELECT id, '$2', $3, $_bits, '$4', $_ns FROM domains WHERE name = '$1'" > /dev/null
}
sg_req_state() { dbq "SELECT state FROM karidns_key_requests WHERE domain_id = (SELECT id FROM domains WHERE name = '$1') ORDER BY id DESC LIMIT 1"; }
sg_req_msg() { dbq "SELECT message FROM karidns_key_requests WHERE domain_id = (SELECT id FROM domains WHERE name = '$1') ORDER BY id DESC LIMIT 1"; }
sg_serial() { dbq "SELECT content FROM records WHERE type = 'SOA' AND name = '$1'" | awk '{ print $3 }'; }
sg_meta() { dbq "SELECT kind || '=' || content FROM domainmetadata WHERE domain_id = (SELECT id FROM domains WHERE name = '$1') ORDER BY kind" | tr '\012' ',' | sed 's/,$//'; }
sg_keys() { dbq "SELECT count(*) || ' ' || coalesce(sum(CASE WHEN flags = 257 THEN 1 ELSE 0 END), 0) || ' ' || coalesce(sum(CASE WHEN active THEN 1 ELSE 0 END), 0) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = '$1')"; }
sg_state() { dbq "SELECT $2 FROM karidns_signer_state WHERE domain_id = (SELECT id FROM domains WHERE name = '$1')"; }
sg_signed_at() { sg_state "$1" "$SG_SIGNED_AT"; }
sg_due_now() { dbq "UPDATE karidns_signer_state SET next_due = $SG_DUE0 WHERE domain_id = (SELECT id FROM domains WHERE name = '$1')" > /dev/null; }
# sg_sig FILE OWNER TYPE exp|tag: the expiration (YYYYMMDDHHMMSS) or the key tag of the RRSIG(s) over OWNER's TYPE RRset in an exported zone; the
# fields after the word RRSIG are: type algorithm labels original-ttl expiration inception key-tag signer signature
sg_sig() {
    awk -v o="$2" -v t="$3" -v f="$4" '$1 == o { for (i = 2; i < NF; i++) if ($i == "RRSIG" && $(i + 1) == t) { print (f == "exp" ? $(i + 5) : $(i + 7)); next } }' "$1"
}
sg_ndnskey() { grep -cE '^@ ([0-9]+ )?DNSKEY ' "$T/out/$1.zone"; }
# every RRSIG row of the zone, as the database holds it (a checksum: the export refuses a zone that was changed and not signed yet)
sg_sigs() { dbq "SELECT name || ' ' || content FROM records WHERE type = 'RRSIG' AND domain_id = (SELECT id FROM domains WHERE name = '$1') ORDER BY name, content" | cksum; }

# sg_verify ZONE [split]: export the zone as the server serves it and check it with karidns-signzone verify --strict and with karicheck; and with the oracles
# that are not KariDNS code: BIND's dnssec-verify where it is installed (algorithms 8 to 16; BIND 9.20 has no 18), tests/signzone_mldsa_oracle.pl
# (openssl pkeyutl -verify) for algorithm 18
sg_verify() {
    sg_export "$1" || return 1
    _vz=-z; [ "${2:-}" = split ] && _vz=""        # a CSK (a key with the KSK flag that signs everything) needs -z; a KSK + ZSK zone is checked strictly
    if "${SG_SIGNZONE_BIN:-$ROOT/karidns-signzone}" verify --strict $_vz -o "$1" "$T/out/$1.zone" > "$T/verify.out" 2>&1; then pass "$1: karidns-signzone verify --strict accepts the zone as the database exports it"; else fail "$1: karidns-signzone verify" "$(cat "$T/verify.out")"; fi
    if "$ROOT/karicheck" zone "$1" "$T/out/$1.zone" > "$T/kc.out" 2>&1; then pass "$1: karicheck accepts it"; else fail "$1: karicheck" "$(cat "$T/kc.out")"; fi
    if grep -qE 'DNSKEY 25[67] 3 18 ' "$T/out/$1.zone"; then
        if perl "$ROOT/tests/signzone_mldsa_oracle.pl" "$1" "$T/out/$1.zone" > "$T/oracle.out" 2>&1; then pass "$1: every ML-DSA-44 RRSIG verifies with openssl pkeyutl (tests/signzone_mldsa_oracle.pl)"; else fail "$1: the ML-DSA-44 oracle" "$(tail -5 "$T/oracle.out")"; fi
    elif command -v dnssec-verify > /dev/null 2>&1; then
        if dnssec-verify $_vz -o "$1" "$T/out/$1.zone" > "$T/bverify.out" 2>&1; then pass "$1: BIND's dnssec-verify (oracle) accepts it"; else fail "$1: BIND's dnssec-verify" "$(cat "$T/bverify.out")"; fi
    fi
}

# --- phase A: first signing by request, for every algorithm ---------------------------------------------------------------------------------
# alg13 (CSK, NSEC3), alg8 (RSA 2048, NSEC), alg10 (RSA 2048), alg14, alg15, alg16, alg18 (MLDSA44, KSK + ZSK; 0.8) where karidns-signzone has ML-DSA-44;
# where it has not, the request for alg18.test fails with the reason (G1-D4).  rsa1024.test: a request for a 1024-bit RSA key (the database takes it: a 0.7 request
# can be one) fails: new RSA keys are 2048 to 4096 bits (G1-D6)
sg_phase_algorithms() {
    if sg_has_mldsa; then SG_MLDSA=1; else SG_MLDSA=0; fi
    if [ "$SG_MLDSA" = 0 ] && [ "${KARIDNS_REQUIRE_MLDSA:-}" = 1 ]; then fail "KARIDNS_REQUIRE_MLDSA=1: karidns-signzone cannot make an ML-DSA-44 key here"; fi
    echo "== A: first signing by request: algorithms 13 (ex.test), 8 (NSEC), 10, 14, 15, 16, 18 (ML-DSA-44 here: $SG_MLDSA)"
    for z in ex.test alg8.test alg10.test alg14.test alg15.test alg16.test alg18.test rsa1024.test; do sg_newzone "$z"; done
    sg_request ex.test enable 13 csk nsec3
    sg_request alg8.test enable 8 csk nsec 2048
    sg_request alg10.test enable 10 csk nsec3 2048
    sg_request alg14.test enable 14 csk nsec3
    sg_request alg15.test enable 15 csk nsec3
    sg_request alg16.test enable 16 csk nsec3
    sg_request alg18.test enable 18 ksk nsec3
    sg_request rsa1024.test enable 8 csk nsec3 1024
    sg_start
    for z in alg18.test rsa1024.test; do sg_wait 120 "$z: the request is answered" '[ "$(sg_req_state '"$z"')" != pending ]'; done
    sg_eq "rsa1024.test: a 1024-bit RSA key is refused (G1-D6)" "$(sg_req_state rsa1024.test)" failed
    sg_has "...with the reason" "$(sg_req_msg rsa1024.test)" 'RSA key size must be 2048 to 4096'
    sg_eq "...and no key was made" "$(sg_keys rsa1024.test)" "0 0 0"
    if [ "$SG_MLDSA" = 1 ]; then
        sg_eq "alg18.test: the request is done" "$(sg_req_state alg18.test)" done
        sg_has "alg18.test: ...a KSK and a ZSK of algorithm 18" "$(sg_req_msg alg18.test)" 'signing enabled: key [0-9]* (algorithm 18, flags 257), key [0-9]* (algorithm 18, flags 256)'
        sg_eq "alg18.test: the keys are stored as Private-key-format v1.3 with the seed (draft-westerbaan-dnssec-mldsa-04)" "$(dbq "SELECT count(*) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'alg18.test') AND content LIKE 'Private-key-format: v1.3%Algorithm: 18 (MLDSA44)%'")" 2
        sg_verify alg18.test split
        sg_has "alg18.test: the DNSKEYs have algorithm 18" "$(grep -E 'DNSKEY 257 3 ' "$T/out/alg18.test.zone" | head -1)" "DNSKEY 257 3 18 "
    else
        sg_eq "alg18.test: without ML-DSA-44 the request fails (G1-D4)" "$(sg_req_state alg18.test)" failed
        sg_has "...and says why" "$(sg_req_msg alg18.test)" 'OpenSSL 3.5 or later is required for algorithm 18'
        sg_eq "...and no key was made" "$(sg_keys alg18.test)" "0 0 0"
    fi
    for z in ex.test alg8.test alg10.test alg14.test alg15.test alg16.test; do
        sg_wait 120 "$z: the request is answered" '[ "$(sg_req_state '"$z"')" != pending ]'
        sg_eq "$z: the request is done" "$(sg_req_state "$z")" done
    done
    sg_has "ex.test: the request says which key" "$(sg_req_msg ex.test)" 'signing enabled: key [0-9]* (algorithm 13, flags 257)'
    sg_eq "ex.test: metadata PRESIGNED, NSEC3PARAM (no salt, 0 iterations, RFC 9276), X-KARIDNS-SIGNER" "$(sg_meta ex.test)" "NSEC3PARAM=1 0 0 -,PRESIGNED=1,X-KARIDNS-SIGNER=1"
    sg_eq "alg8.test: NSEC, so no NSEC3PARAM" "$(sg_meta alg8.test)" "PRESIGNED=1,X-KARIDNS-SIGNER=1"
    sg_eq "ex.test: one CSK (flags 257), active, stored after the signing" "$(sg_keys ex.test)" "1 1 1"
    sg_eq "ex.test: the key is the private key file without timing metadata" "$(dbq "SELECT count(*) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'ex.test') AND content LIKE 'Private-key-format: v1.%' AND content NOT LIKE '%Created:%' AND content NOT LIKE '%Activate:%'")" 1
    sg_eq "ex.test: the SOA serial was incremented once" "$(sg_serial ex.test)" 2
    sg_eq "ex.test: state: attempts 0, no error" "$(sg_state ex.test "attempts || '|' || coalesce(last_error, '-')")" "0|-"
    sg_has "ex.test: state: signed_serial is the serial" "$(sg_state ex.test signed_serial)" '^2$'
    # 0.7: the zone generation the signature left (karidns-zone import --signer reads it in its transaction); nothing has written the zone since
    sg_eq "ex.test: state: signed_generation is the zone's generation" "$(sg_state ex.test signed_generation)" "$(dbq "SELECT generation FROM karidns_zone_state WHERE domain_id = (SELECT id FROM domains WHERE name = 'ex.test')")"
    for z in ex.test alg8.test alg10.test alg14.test alg15.test alg16.test; do sg_verify "$z"; done
    sg_has "alg8.test: NSEC records (RSASHA256 key made by karidns-signzone keygen)" "$(grep -c ' NSEC ' "$T/out/alg8.test.zone")" '^[1-9]'
    sg_has "ex.test: NSEC3 records" "$(grep -c ' NSEC3 ' "$T/out/ex.test.zone")" '^[1-9]'
    for a in 8 10 14 15 16; do
        sg_has "alg$a.test: the DNSKEY has algorithm $a" "$(grep -E 'DNSKEY 257 3 ' "$T/out/alg$a.test.zone" | head -1)" "DNSKEY 257 3 $a "
    done
    sg_has "ex.test: the DNSKEY has algorithm 13" "$(grep -E 'DNSKEY 257 3 ' "$T/out/ex.test.zone" | head -1)" "DNSKEY 257 3 13 "
    sg_workdir_goes "after the zones"
}

# --- phase B: no loop (our own writes are not changes), a record added with `import --mode merge` is signed ---------------------------------
sg_phase_own_writes() {
    echo "== B: our own writes are not changes; a change without a serial bump is signed"
    s0=$(sg_state ex.test signed_serial); n0=$(grep -c "signed ex.test" "$SG_LOG")
    sleep 9
    sg_eq "ex.test: not signed again by itself (the key INSERT and the import --signer rows are known as ours)" "$(sg_state ex.test signed_serial)" "$s0"
    sg_eq "...the log has one 'signed ex.test' line" "$(grep -c "signed ex.test" "$SG_LOG")" "$n0"
    sg_export ex.test; cp "$T/out/ex.test.zone" "$T/out/ex.before"
    printf '$ORIGIN ex.test.\n$TTL 300\nnew IN A 192.0.2.77\n' > "$T/z/new.part"; chmod 644 "$T/z/new.part"
    sg_import ex.test "$T/z/new.part" --mode merge
    sg_wait 60 "ex.test: the merge (no SOA, so no serial bump) is signed" '[ "$(sg_state ex.test signed_serial)" != "'"$s0"'" ]'
    sg_eq "ex.test: ...at the generation the merge left (signed_generation)" "$(sg_state ex.test signed_generation)" "$(dbq "SELECT generation FROM karidns_zone_state WHERE domain_id = (SELECT id FROM domains WHERE name = 'ex.test')")"
    sg_verify ex.test
    sg_has "ex.test: new.ex.test A has a signature" "$(grep -c '^new RRSIG A ' "$T/out/ex.test.zone")" '^1$'
    sg_eq "ex.test: the serial grew" "$([ "$(sg_serial ex.test)" -gt "$s0" ] && echo yes)" yes
    # karidns-signzone sign -i keeps the signatures that are still good: the RRSIG of www A is the one it was
    sg_eq "ex.test: the signature of an unchanged RRset (www A) is kept" "$(grep '^www RRSIG A ' "$T/out/ex.test.zone")" "$(grep '^www RRSIG A ' "$T/out/ex.before")"
    sg_eq "ex.test: ...and the SOA signature is new" "$([ "$(grep '^@ RRSIG SOA ' "$T/out/ex.test.zone")" != "$(grep '^@ RRSIG SOA ' "$T/out/ex.before")" ] && echo new)" new
}

# --- phase C: a change during signing: exit status 3, signed again at once -------------------------------------------------------------------
sg_phase_changed() {
    echo "== C: a change while the zone is being signed (karidns-zone import --signer exit status 3)"
    n0=$(grep -c "changed while it was signed" "$SG_LOG")
    sg_slow 6 ex.test
    printf '$ORIGIN ex.test.\n$TTL 300\nfirst IN A 192.0.2.81\n' > "$T/z/first.part"; chmod 644 "$T/z/first.part"
    sg_import ex.test "$T/z/first.part" --mode merge
    sg_quiet_wait 30 '[ -e "$T/out/signing.ex.test" ]'
    if [ -e "$T/out/signing.ex.test" ]; then pass "ex.test: karidns-signzone sign is running (waiting)"; else fail "the signer did not start signing"; sg_logtail; fi
    printf '$ORIGIN ex.test.\n$TTL 300\nsecond IN A 192.0.2.82\n' > "$T/z/second.part"; chmod 644 "$T/z/second.part"
    sg_import ex.test "$T/z/second.part" --mode merge
    sg_unslow
    sg_wait 90 "ex.test: the zone is signed again at once" '[ "$(grep -c "changed while it was signed" "$SG_LOG")" -gt '"$n0"' ]'
    sg_wait 60 "ex.test: both new records are signed in the end" 'sg_try_export ex.test; [ "$(grep -c "^first RRSIG A \|^second RRSIG A " "$T/out/ex.test.zone")" = 2 ]'
    sg_verify ex.test
    sg_eq "ex.test: no failure was recorded for it" "$(sg_state ex.test "attempts || '|' || coalesce(last_error, '-')")" "0|-"
}

# --- phase D: a change is served only after it is signed (S-5; root, with a server) ---------------------------------------------------------
sg_phase_served() {
    echo "== D: a change is served only when it is signed (signer-wait, S-5)"
    if [ "${SG_SERVER:-0}" != 1 ]; then echo "  SKIP: no server (needs root)"; return 0; fi
    sg_wait 30 "ex.test is served with its signatures" 'qa_dnssec www.ex.test A | grep -q RRSIG'
    sg_has "ex.test: DNSKEY served with an RRSIG" "$(qa_dnssec ex.test DNSKEY)" 'RRSIG'
    sg_has "ex.test: a name that does not exist gets NSEC3 records" "$(qa_dnssec nope.ex.test A)" 'NSEC3'
    # every zone the signer has signed so far has been reloaded after the loader read its change rows or before it: either way none waits (a one-zone
    # reload covers the rows it has read, the poll of the loader must not list the zone again)
    sg_wait 120 "no zone is on the list of the zones that wait for the signer (all are signed)" '! sg_dbstatus | grep -q "waiting for the signer"'
    sg_stop
    # a change of somebody else that bumps the serial, made at once (the same second as the last signature): the scan at the start finds it by the serial
    ser=$(sg_serial ex.test)
    sg_zone ex.test $((ser + 10))
    printf 'held IN A 192.0.2.91\n' >> "$T/z/ex.test.zone"
    sg_import ex.test "$T/z/ex.test.zone"
    sleep 4
    sg_hasnt "ex.test: the new record is NOT served while the signer is stopped" "$(qa_dnssec held.ex.test A)" '192.0.2.91'
    # (the list is written by the auto batch that reads the change rows: the coalesce window and the batch after the import, which a loaded runner can take past
    # the 4 s above; read with a bounded wait, not once: CI flake row 19, "got ''" on #233.  The other zones must not join it: the wait accepts only this line)
    _w=0; _got=""
    while [ $_w -lt 300 ]; do
        _got=$(sg_dbstatus | grep 'waiting for the signer' | sed 's/^ *//')
        [ "$_got" = "waiting for the signer: 1 zone(s): ex.test" ] && break
        sleep 0.1; _w=$((_w + 1))
    done
    sg_eq "karictl dbstatus: exactly one zone waits for the signer, ex.test (after $((_w / 10)) s)" "$_got" "waiting for the signer: 1 zone(s): ex.test"
    sg_start
    sg_wait 60 "ex.test: after the signature the record is served" 'qa_dnssec held.ex.test A | grep -q 192.0.2.91'
    sg_has "ex.test: ...with its RRSIG" "$(qa_dnssec held.ex.test A)" 'RRSIG'
    sg_wait 60 "karictl dbstatus: the list of the zones that wait for the signer is empty again (and stays so)" '! sg_dbstatus | grep -q "waiting for the signer"'
    sleep 4
    sg_eq "...also after the poll of the loader has read the rows of the signature" "$(sg_dbstatus | grep -c 'waiting for the signer')" 0
}

# --- phase E: re-sign before the signatures expire ---------------------------------------------------------------------------------------
sg_phase_resign() {
    echo "== E: re-signing before expiry (fast.test: validity 60 s, refresh 20 s, jitter 5 s)"
    sg_newzone fast.test
    sg_request fast.test enable 13 csk nsec3
    sg_wait 60 "fast.test: signed" '[ "$(sg_req_state fast.test)" = done ]'
    sg_wait 30 "fast.test: exported" 'sg_try_export fast.test; [ -n "$(sg_sig "$T/out/fast.test.zone" "@" SOA exp)" ]'
    e0=$(sg_sig "$T/out/fast.test.zone" '@' SOA exp | sort -n | tail -1)
    a0=$(sg_signed_at fast.test); s0=$(sg_serial fast.test)
    d0=$(sg_state fast.test "$(echo "$SG_SIGNED_AT" | sed 's/signed_at/next_due/')")
    sg_has "fast.test: next_due is before the earliest expiration (min_expire - refresh)" "$(dbq "SELECT CASE WHEN next_due < min_expire THEN 'before' ELSE 'after' END FROM karidns_signer_state WHERE domain_id = (SELECT id FROM domains WHERE name = 'fast.test')")" before
    sg_wait 75 "fast.test: the signer signed it again (signed_at moved)" '[ "$(sg_signed_at fast.test)" != "'"$a0"'" ]'
    # not before it was due: the rows of the zone's creation, made just before the key request, are covered by the first run (Daemon.tick reads
    # the change log before it starts a run), they do not make the zone due a second time
    a1=$(sg_signed_at fast.test)
    sg_eq "fast.test: signed again when it was due, not before (signed_at $a1, next_due $d0)" "$([ -n "$d0" ] && [ "$a1" -ge "$d0" ] && echo due)" due
    sg_wait 30 "fast.test: the SOA signature expires later now" 'sg_try_export fast.test; e1=$(sg_sig "$T/out/fast.test.zone" "@" SOA exp | sort -n | tail -1); [ -n "$e1" ] && [ "$e1" -gt "$e0" ]'
    sg_eq "fast.test: the serial grew" "$([ "$(sg_serial fast.test)" -gt "$s0" ] && echo grew)" grew
    sg_verify fast.test
    sg_eq "fast.test: no attempts, no error" "$(sg_state fast.test "attempts || '|' || coalesce(last_error, '-')")" "0|-"
    # fast.test would be signed every 30 s for the rest of the test, and the work directory is looked at: it is not the signer's zone any more
    # (its metadata goes; the signer finds that at the next run of the zone and drops its state)
    dbq "DELETE FROM domainmetadata WHERE kind = 'X-KARIDNS-SIGNER' AND domain_id = (SELECT id FROM domains WHERE name = 'fast.test')" > /dev/null
    sg_due_now fast.test
    sg_wait 30 "fast.test: the signer drops a zone that is not its own any more (no state row)" '[ -z "$(sg_state fast.test attempts)" ]'
}

# --- phase F: NSEC3 opt-out, KSK + ZSK, an additional key ------------------------------------------------------------------------------------
sg_phase_variants() {
    echo "== F: NSEC3 opt-out, KSK + ZSK, request add"
    sg_newzone opt.test; sg_newzone split.test
    sg_request opt.test enable 13 csk nsec3
    sg_request split.test enable 15 ksk nsec3
    sg_wait 60 "opt.test: signed" '[ "$(sg_req_state opt.test)" = done ]'
    sg_wait 60 "split.test: signed" '[ "$(sg_req_state split.test)" = done ]'
    sg_export opt.test
    sg_has "opt.test: the NSEC3 records have the opt-out flag" "$(grep -c ' NSEC3 1 1 0 - ' "$T/out/opt.test.zone")" '^[1-9]'
    sg_hasnt "opt.test: the delegation has no NSEC3 record of its own (it is in the opt-out span)" "$(grep -c ' NSEC3 1 0 0 - ' "$T/out/opt.test.zone")" '^[1-9]'
    sg_verify opt.test
    sg_eq "split.test: two keys, one KSK, both active" "$(sg_keys split.test)" "2 1 2"
    sg_verify split.test split
    sg_export split.test
    ktag=$(sg_sig "$T/out/split.test.zone" '@' DNSKEY tag)
    ztag=$(sg_sig "$T/out/split.test.zone" www A tag)
    sg_eq "split.test: the DNSKEY RRset is signed by one key (the KSK)" "$(printf '%s
' "$ktag" | wc -l | tr -d ' ')" 1
    sg_eq "split.test: ...and www A by one key, the other one (the ZSK)" "$([ -n "$ztag" ] && [ "$ztag" != "$ktag" ] && echo different)" different
    # a key request of kind add: a second ZSK, the zone is signed with it
    s0=$(sg_state split.test signed_serial)
    sg_request split.test add 15 zsk
    sg_wait 60 "split.test: the add request is done" '[ "$(sg_req_state split.test)" = done ]'
    sg_has "split.test: ...with the key it added" "$(sg_req_msg split.test)" 'key [0-9]* (algorithm 15, flags 256) added'
    sg_eq "split.test: three keys" "$(sg_keys split.test)" "3 1 3"
    sg_wait 60 "split.test: the zone is signed again with the new key (three DNSKEYs)" 'sg_try_export split.test; [ "$(sg_ndnskey split.test)" = 3 ]'
    sg_verify split.test split
    sg_eq "split.test: the DNSKEY RRset has three keys" "$(sg_ndnskey split.test)" 3
    # a CSK zone gets a ZSK of the same algorithm, active at once, and then a name: caches have the DNSKEY RRset without the ZSK for its TTL yet, so the CSK signs the new name too
    ctag=$(sg_sig "$T/out/opt.test.zone" '@' DNSKEY tag)
    sg_request opt.test add 13 zsk
    sg_wait 60 "opt.test: a ZSK is added to the CSK" '[ "$(sg_req_state opt.test)" = done ]'
    printf '$ORIGIN opt.test.\n$TTL 300\nnew IN A 192.0.2.130\n' > "$T/z/opt.part"; chmod 644 "$T/z/opt.part"
    sg_import opt.test "$T/z/opt.part" --mode merge
    sg_wait 60 "opt.test: signed with two DNSKEYs and the new name" 'sg_try_export opt.test; [ "$(sg_ndnskey opt.test)" = 2 ] && [ -n "$(sg_sig "$T/out/opt.test.zone" new A tag)" ]'
    sg_has "opt.test: ...which has a signature of the CSK, the one key every cache has" "$(sg_sig "$T/out/opt.test.zone" new A tag)" "^$ctag\$"
    sg_verify opt.test
    # requests that cannot be done are answered failed, with a reason, and change nothing
    sg_newzone plain.test
    sg_request plain.test add 13 zsk
    sg_wait 30 "plain.test: an add request for a zone that is not signed" '[ "$(sg_req_state plain.test)" = failed ]'
    sg_has "...says to request enable first" "$(sg_req_msg plain.test)" 'request kind enable first'
    sg_eq "...and no key was made" "$(sg_keys plain.test)" "0 0 0"
    dbq "INSERT INTO cryptokeys (domain_id, flags, active, published, content) SELECT id, 257, $SG_TRUE, $SG_TRUE, 'x' FROM domains WHERE name = 'plain.test'" > /dev/null
    sg_request plain.test enable 13 csk nsec3
    sg_wait 30 "plain.test: enable for a zone that has keys but is not signed" '[ "$(sg_req_state plain.test)" = failed ]'
    sg_has "...says the server would not serve it" "$(sg_req_msg plain.test)" 'cryptokeys rows but no PRESIGNED'
    dbq "DELETE FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'plain.test')" > /dev/null
}

# --- phase K: ZONEMD (RFC 8976), opt-in per zone (0.8, G1-D3) --------------------------------------------------------------------------------
# zmd.test has `zonemd = sha384` in its [zone] section (the script's SG_ZONES): the signed zone carries a ZONEMD at the apex (scheme 1 SIMPLE, hash 1 SHA-384) whose
# serial is the SOA serial and whose digest karicheck and karidns-signzone verify --strict check; a change is signed with a new one; zonemd = off takes it out.
sg_zonemd_rr() { grep -E '^@ ([0-9]+ )?(IN )?ZONEMD ' "$T/out/$1.zone"; }
sg_phase_zonemd() {
    echo "== K: ZONEMD (RFC 8976): zmd.test has zonemd = sha384, the other zones have none"
    sg_newzone zmd.test
    sg_request zmd.test enable 13 csk nsec3
    sg_wait 60 "zmd.test: signed" '[ "$(sg_req_state zmd.test)" = done ]'
    sg_verify zmd.test
    z=$(sg_zonemd_rr zmd.test)
    sg_eq "zmd.test: one ZONEMD at the apex" "$(printf '%s\n' "$z" | grep -c ZONEMD)" 1
    sg_eq "zmd.test: ...for the SOA serial, scheme 1 (SIMPLE), hash 1 (SHA-384)" "$(printf '%s\n' "$z" | sed 's/.*ZONEMD //' | awk '{ print $1, $2, $3 }')" "$(sg_serial zmd.test) 1 1"
    sg_has "zmd.test: ...and it is signed" "$(grep -c '^@ RRSIG ZONEMD ' "$T/out/zmd.test.zone")" '^1$'
    sg_eq "ex.test: no ZONEMD (the default is off)" "$(sg_export ex.test && sg_zonemd_rr ex.test | grep -c ZONEMD)" 0
    s0=$(sg_state zmd.test signed_serial)
    printf '$ORIGIN zmd.test.\n$TTL 300\nadded IN A 192.0.2.120\n' > "$T/z/zmd.part"; chmod 644 "$T/z/zmd.part"
    sg_import zmd.test "$T/z/zmd.part" --mode merge
    sg_wait 60 "zmd.test: the change is signed" '[ "$(sg_state zmd.test signed_serial)" != "'"$s0"'" ]'
    sg_verify zmd.test
    sg_eq "zmd.test: the new ZONEMD has the new serial" "$(sg_zonemd_rr zmd.test | sed 's/.*ZONEMD //' | awk '{ print $1 }')" "$(sg_serial zmd.test)"
    sg_eq "zmd.test: still one ZONEMD" "$(sg_zonemd_rr zmd.test | grep -c ZONEMD)" 1
    # zonemd = off: the next signature takes the ZONEMD and its RRSIG out
    _zones=$SG_ZONES
    SG_ZONES=$(printf '%s\n' "$SG_ZONES" | sed 's/^zonemd = sha384$/zonemd = off/')
    n0=$(grep -c "configuration read again" "$SG_LOG")
    sg_write_conf
    kill -HUP "$SG_PID"
    sg_wait 10 "SIGHUP: zonemd = off is read" '[ "$(grep -c "configuration read again" "$SG_LOG")" -gt '"$n0"' ]'
    s1=$(sg_state zmd.test signed_serial)
    sg_due_now zmd.test
    sg_wait 60 "zmd.test: signed again" '[ "$(sg_state zmd.test signed_serial)" != "'"$s1"'" ]'
    sg_verify zmd.test
    sg_eq "zmd.test: no ZONEMD any more" "$(sg_zonemd_rr zmd.test | grep -c ZONEMD)" 0
    sg_eq "zmd.test: ...and no RRSIG over one" "$(grep -c 'RRSIG ZONEMD ' "$T/out/zmd.test.zone")" 0
    SG_ZONES=$_zones
    sg_write_conf
    kill -HUP "$SG_PID"
}

# --- phase G: a key made by PowerDNS, a published-only key -----------------------------------------------------------------------------------
# the fixture is the output of PowerDNS 5.1 (cryptokeys.content, Private-key-format: v1.2) for an ECDSAP256SHA256 key-signing key (flags 257)
sg_pdns_key() {   # sg_pdns_key ZONE: prints the INSERT statement, and writes the public key (base64) to $T/pdns.pub
    "$NODE" -e '
      const fx = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).powerdns.find((k) => k.algorithm === 13 && k.flags === 257);
      require("fs").writeFileSync(process.argv[4], fx.dnskey.trim().split(/\s+/).slice(6).join(""));
      require("fs").writeFileSync(process.argv[5], String(fx.tag));
      const q = String.fromCharCode(39);
      process.stdout.write("INSERT INTO cryptokeys (domain_id, flags, active, published, content) SELECT id, " + fx.flags + ", " + process.argv[3] + ", " + process.argv[3] + ", " + q + fx.content.split(q).join(q + q) + q + " FROM domains WHERE name = " + q + process.argv[2] + q);
    ' "$ROOT/signer/test/fixtures/keys.json" "$1" "$SG_TRUE" "$T/pdns.pub" "$T/pdns.tag"
}
sg_phase_powerdns_key() {
    echo "== G: a key made by PowerDNS (Private-key-format: v1.2 in cryptokeys), and a key that is published only"
    pk=$(sg_pdns_key ex.test)
    dbq "$pk" > /dev/null
    sg_eq "ex.test: the PowerDNS key is in cryptokeys, next to the signer's own" "$(sg_keys ex.test)" "2 2 2"
    s0=$(sg_state ex.test signed_serial)
    sg_due_now ex.test
    sg_wait 60 "ex.test: the signer follows the columns of cryptokeys: signed with both keys (two DNSKEYs, the SOA signed by two keys)" 'sg_try_export ex.test; [ "$(sg_ndnskey ex.test)" = 2 ] && [ "$(sg_sig "$T/out/ex.test.zone" "@" SOA tag | sort -u | wc -l | tr -d " ")" = 2 ]'
    sg_verify ex.test
    sg_eq "ex.test: two DNSKEYs" "$(sg_ndnskey ex.test)" 2
    sg_has "ex.test: the DNSKEY RRset has the PowerDNS key (the public key was computed from the private key text)" "$(grep -E '^@ ([0-9]+ )?DNSKEY ' "$T/out/ex.test.zone" | tr -d ' ')" "$(cat "$T/pdns.pub")"
    sg_eq "ex.test: the SOA is signed by both keys" "$(sg_sig "$T/out/ex.test.zone" '@' SOA tag | sort -u | wc -l | tr -d ' ')" 2
    # the first key becomes published only: it signs nothing new, its DNSKEY stays in the zone (appended to the input, not passed to karidns-signzone sign)
    dbq "UPDATE cryptokeys SET active = $SG_FALSE WHERE id = (SELECT min(id) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'ex.test'))" > /dev/null
    sg_eq "ex.test: one key active, two published" "$(sg_keys ex.test)" "2 2 1"
    s0=$(sg_state ex.test signed_serial)
    sg_due_now ex.test
    sg_wait 60 "ex.test: signed again with the published-only key left out (the new serial)" '[ "$(sg_state ex.test signed_serial)" != "'"$s0"'" ]'
    sg_verify ex.test
    # a signature that the retired key made over an RRset that did not change stays (caches may have it with the RRset), one that fails goes: BIND takes only one of them for an answer
    sg_eq "ex.test: the new SOA is signed by the key that is active and by no other (the PowerDNS key, tag $(cat "$T/pdns.tag"))" "$(sg_sig "$T/out/ex.test.zone" '@' SOA tag)" "$(cat "$T/pdns.tag")"
    sg_eq "ex.test: ...and www A, which has not changed, by both" "$(sg_sig "$T/out/ex.test.zone" www A tag | sort -u | wc -l | tr -d ' ')" 2
    sg_eq "ex.test: both DNSKEYs are still in the zone" "$(sg_ndnskey ex.test)" 2
    sg_eq "ex.test: no failure" "$(sg_state ex.test "attempts || '|' || coalesce(last_error, '-')")" "0|-"
}

# --- phase L: two keys with the same algorithm and key tag (RFC 4034 appendix B) ---------------------------------------------------------------
# the keys are tests/signzone/eqtag/ecdsa/kk: two ECDSAP256SHA256 key-signing keys (flags 257); a zone with such keys only is signed with each of them (-z)
sg_eq_key() {   # sg_eq_key ZONE a|b: the key becomes a row of cryptokeys
    dbq "INSERT INTO cryptokeys (domain_id, flags, active, published, content) SELECT id, 257, $SG_TRUE, $SG_TRUE, '$(cat "$ROOT/tests/signzone/eqtag/ecdsa/kk/$2/Kexample.com.+013+19347.private")' FROM domains WHERE name = '$1'" > /dev/null
}
sg_nwww() { grep -c '^www RRSIG A ' "$T/out/$1.zone"; }
# a run that took the keys as they are now: the DNSKEY RRset has N keys, and the zone is exported again
sg_eq_signed() { sg_wait 60 "$1: $3" 'sg_try_export '"$1"'; [ "$(sg_ndnskey '"$1"')" = '"$2"' ] && [ "$(sg_nwww '"$1"')" = '"$4"' ]'; }
sg_phase_equal_tags() {
    echo "== L: two keys with the same algorithm and key tag: both sign, one is withdrawn, one is published only"
    for z in twin.test twinfast.test; do
        sg_newzone $z
        sg_request $z enable 13 csk nsec
        sg_wait 60 "$z: signed" '[ "$(sg_req_state '$z')" = done ]'
        kid=$(dbq "SELECT id FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = '$z')")
        sg_eq_key $z a; sg_eq_key $z b
        dbq "DELETE FROM cryptokeys WHERE id = $kid" > /dev/null
        sg_eq "$z: the two keys with the key tag 19347 are its keys" "$(sg_keys $z)" "2 2 2"
        sg_due_now $z
        sg_eq_signed $z 2 "signed with both keys (www A has two RRSIGs)" 2
    done
    sg_verify twin.test
    www0=$(grep '^www RRSIG A ' "$T/out/twin.test.zone")
    sg_eq "twin.test: both RRSIGs of www A have the key tag 19347" "$(sg_sig "$T/out/twin.test.zone" www A tag | tr '\n' ' ')" "19347 19347 "
    # the first key is withdrawn (its row is deleted): its signatures go, and the other key has one signature per RRset, the one it had
    dbq "DELETE FROM cryptokeys WHERE id = (SELECT min(id) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'twin.test'))" > /dev/null
    sg_due_now twin.test
    sg_eq_signed twin.test 1 "signed after the first key is withdrawn (one DNSKEY, one RRSIG of www A)" 1
    sg_verify twin.test
    sg_has "twin.test: the RRSIG of www A that stays is the one the other key made" "$www0" "$(grep '^www RRSIG A ' "$T/out/twin.test.zone" | cut -d' ' -f 11- | cut -c1-40)"
    sg_eq "twin.test: no RRset has two RRSIGs" "$(awk '{ for (i = 2; i < NF; i++) if ($i == "RRSIG" && $(i + 7) == 19347) { print $1, $(i + 1); next } }' "$T/out/twin.test.zone" | sort | uniq -d | wc -l | tr -d ' ')" 0
    # (validity 60 s) the first key is published only: the good signatures it made stay, and go when they are due: they are not left to expire in the zone
    dbq "UPDATE cryptokeys SET active = $SG_FALSE WHERE id = (SELECT min(id) FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'twinfast.test'))" > /dev/null
    sg_eq "twinfast.test: one key active, two published" "$(sg_keys twinfast.test)" "2 2 1"
    sg_eq_signed twinfast.test 2 "the signature of the key that is published only goes when it is due (two DNSKEYs, one RRSIG of www A)" 1
    sg_verify twinfast.test
    sg_eq "twin.test, twinfast.test: no failure" "$(sg_state twin.test "attempts || '|' || coalesce(last_error, '-')") $(sg_state twinfast.test "attempts || '|' || coalesce(last_error, '-')")" "0|- 0|-"
}

# --- phase M: from a CSK to a KSK and a ZSK of another algorithm (RFC 6781 section 4.1.4) ----------------------------------------------------
# While both algorithms are there every RRset has a signature of each (RFC 4035 section 2.2), also a new one, and the zone goes on being signed when names come and go: roll.test has NSEC3, a name with
# empty non-terminals (a.b.c) and a ZONEMD (zonemd = sha384), rollopt.test NSEC3 with opt-out.  When the rollover has ended each RRset has one signature.
sg_algs() { awk -v o="$2" -v t="$3" '$1 == o { for (i = 2; i < NF; i++) if ($i == "RRSIG" && $(i + 1) == t) { print $(i + 2); next } }' "$T/out/$1.zone" | sort -n | tr '\n' ' '; }
sg_roll_algs() {    # ZONE WANTED (the algorithms of the signatures of one key each, one line) RRSET...: each RRset has a signature of each wanted algorithm
    _z=$1; _w=$2; shift 2
    for r in "$@"; do sg_eq "$_z: $r is signed with $_w" "$(sg_algs $_z $r | tr ' ' '\n' | sort -nu | tr '\n' ' ' | sed 's/^ *//; s/ *$//')" "$_w"; done
}
sg_roll_run() {     # ZONE LABEL: the zone is due, signed, exported
    s0=$(sg_state $1 signed_serial)
    sg_due_now $1
    sg_wait 60 "$1: $2" '[ "$(sg_state '$1' signed_serial)" != "'"$s0"'" ] && [ "$(sg_state '$1' attempts)" = 0 ]'
    sg_export $1
}
# the RRSIG rows of a zone with their ids, without those of the SOA and ZONEMD RRsets, which change in every run
sg_sig_rows() { dbq "SELECT id || ' ' || name || ' ' || content FROM records WHERE type = 'RRSIG' AND content NOT LIKE 'SOA %' AND content NOT LIKE 'ZONEMD %' AND content NOT LIKE 'TYPE63 %' AND domain_id = (SELECT id FROM domains WHERE name = '$1') ORDER BY id"; }
sg_phase_algorithm_change() {
    echo "== M: a CSK of algorithm 13 is replaced by a KSK and a ZSK of algorithm 15, names come and go"
    for z in roll.test rollopt.test; do
        zmd=; [ $z = roll.test ] && zmd="@ ZONEMD"
        sg_zone $z 1; sed 's/^\$TTL 300/$TTL 5/' "$T/z/$z.zone" > "$T/z/roll.part"; cat "$T/z/roll.part" > "$T/z/$z.zone"; sg_import $z "$T/z/$z.zone"     # (a TTL that the test can wait for)
        sg_request $z enable 13 csk nsec3
        sg_wait 60 "$z: signed with a CSK of algorithm 13" '[ "$(sg_req_state '$z')" = done ]'
        old=$(dbq "SELECT id FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = '$z')")
        sg_request $z add 15 ksk
        sg_wait 60 "$z: a KSK of algorithm 15 is added" '[ "$(sg_req_state '$z')" = done ]'
        sg_request $z add 15 zsk
        sg_wait 60 "$z: a ZSK of algorithm 15 is added" '[ "$(sg_req_state '$z')" = done ]'
        sg_wait 60 "$z: signed with the three keys (three DNSKEYs)" 'sg_try_export '$z'; [ "$(sg_ndnskey '$z')" = 3 ]'
        for run in 1 2 3; do
            printf '$ORIGIN %s.\n$TTL 300\nn%s IN A 192.0.2.%s\nd%s.e%s.f IN A 192.0.2.%s\nsub%s IN NS ns.other.example.\n' $z $run $((100 + run)) $run $run $((110 + run)) $run > "$T/z/roll.part"; chmod 644 "$T/z/roll.part"
            [ $run = 3 ] && dbq "DELETE FROM records WHERE name IN ('n1.$z', 'd1.e1.f.$z', 'sub1.$z')" > /dev/null
            sg_import $z "$T/z/roll.part" --mode merge
            sg_roll_run $z "signed with new names$([ $run = 3 ] && echo ' and without old ones') (run $run)"
            sg_roll_algs $z "13 15" "@ SOA" "@ DNSKEY" "@ NS" "www A" "n$run A" "d$run.e$run.f A"
            [ -n "$zmd" ] && sg_roll_algs $z "13 15" "$zmd"
            if [ $run = 3 ]; then sg_eq "$z: the names that were taken out are gone" "$(grep -c '^n1 \|^d1\.e1\.f ' "$T/out/$z.zone")" 0; fi
        done
        sg_verify $z
        # the old CSK is made inactive before it is deleted: it goes on signing, with a warning, and the zone stays complete
        dbq "UPDATE cryptokeys SET active = $SG_FALSE WHERE id = $old" > /dev/null
        sg_roll_run $z "signed with the old CSK published only"
        sg_roll_algs $z "13 15" "@ SOA" "@ DNSKEY" "www A"
        # (the state row and the log line are written after the signature: waited for)
        sg_wait 10 "$z: ...with a warning in the state (the WebAdmin shows it), which is no error" 'sg_state '$z' "coalesce(last_error, '"'-'"') || '"'|'"' || last_warning" | grep -q "^-|no key of algorithm 13 .* go on signing until they are deleted"'
        sg_wait 10 "$z: ...and in the log" 'grep -q "'$z': no key of algorithm 13 .* go on signing until they are deleted" "$SG_LOG"'
        sg_verify $z
        dbq "DELETE FROM cryptokeys WHERE id = $old" > /dev/null
        sg_due_now $z
        sg_wait 60 "$z: signed after the CSK is removed (two DNSKEYs)" 'sg_try_export '$z'; [ "$(sg_ndnskey '$z')" = 2 ]'
        sg_wait 10 "$z: the warning about the keys is gone" 'case "$(sg_state '$z' "coalesce(last_warning, '"'-'"')")" in -|"the server may still serve"*) true ;; *) false ;; esac'      # (without a server every reload fails, and that is a warning too)
        # (the signatures of the KSK stay until the server has had the DNSKEY RRset for its TTL; the signer looks at karidns_server_status every 5 s)
        if [ "${SG_SERVER:-0}" != 1 ]; then echo "  SKIP: the end of the rollover of $z: no server that confirms the DNSKEY RRset"; continue; fi
        sleep 12
        sg_roll_run $z "signed when the TTL of the DNSKEY RRset has passed"
        sg_verify $z split
        sg_eq "$z: the rollover has ended: no RRset has two signatures" "$(awk '{ for (i = 2; i < NF; i++) if ($i == "RRSIG") { print $1, $(i + 1); next } }' "$T/out/$z.zone" | sort | uniq -d | wc -l | tr -d ' ')" 0
        sg_roll_algs $z 15 "@ SOA" "@ DNSKEY" "www A" "n3 A"
        # a run over a zone that has not changed writes the SOA, its signature (and those of the ZONEMD) and nothing else: also the signatures over the NSEC3 RRs of empty non-terminals stay
        rows0=$(sg_sig_rows $z)
        sg_roll_run $z "signed once more, nothing has changed"
        sg_eq "$z: ...every other RRSIG row is the one it was ($(printf '%s\n' "$rows0" | wc -l | tr -d ' ') rows)" "$(sg_sig_rows $z)" "$rows0"
        # a name with empty non-terminals of its own is taken out: the signatures over their NSEC3 RRs go, the zone is signed and verifies, and the next run changes nothing again
        dbq "DELETE FROM records WHERE name = 'd3.e3.f.$z'" > /dev/null
        sg_roll_run $z "signed without d3.e3.f"
        sg_verify $z split
        rows1=$(sg_sig_rows $z)
        if [ "$(printf '%s\n' "$rows1" | wc -l)" -lt "$(printf '%s\n' "$rows0" | wc -l)" ]; then pass "$z: fewer RRSIG rows than before"; else fail "$z: no RRSIG row is gone"; fi
        sg_roll_run $z "signed once more after that"
        sg_eq "$z: ...every other RRSIG row is the one it was" "$(sg_sig_rows $z)" "$rows1"
        sg_eq "$z: no failure" "$(sg_state $z "attempts || '|' || coalesce(last_error, '-')")" "0|-"
    done
}

# --- phase H: a broken key: the zone keeps its last good data ---------------------------------------------------------------------------------
sg_phase_broken_key() {
    echo "== H: a broken key: failed, the old data stays, the work directory is empty, no key material in the log"
    sg_newzone broken.test
    sg_request broken.test enable 13 csk nsec3
    sg_wait 60 "broken.test: signed" '[ "$(sg_req_state broken.test)" = done ]'
    sig0=$(sg_sigs broken.test); ser0=$(sg_serial broken.test)
    kid=$(dbq "SELECT id FROM cryptokeys WHERE domain_id = (SELECT id FROM domains WHERE name = 'broken.test')")
    orig=$(dbq "SELECT content FROM cryptokeys WHERE id = $kid")
    dbq "UPDATE cryptokeys SET content = 'Private-key-format: v1.2
Algorithm: 13 (ECDSAP256SHA256)
PrivateKey: SECRET-NOT-BASE64!' WHERE id = $kid" > /dev/null
    printf '$ORIGIN broken.test.\n$TTL 300\nx IN A 192.0.2.99\n' > "$T/z/x.part"; chmod 644 "$T/z/x.part"
    sg_import broken.test "$T/z/x.part" --mode merge
    sg_wait 60 "broken.test: the run failed (attempts >= 1)" '[ "$(sg_state broken.test attempts)" -ge 1 ] 2>/dev/null'
    sg_has "broken.test: last_error says why" "$(sg_state broken.test last_error)" 'not base64'
    sg_hasnt "no key material in the log" "$(cat "$SG_LOG")" 'SECRET-NOT-BASE64'
    sg_hasnt "no key material in the state" "$(sg_state broken.test last_error)" 'SECRET-NOT-BASE64'
    sg_eq "broken.test: the signed data is the old data (every RRSIG row is unchanged)" "$(sg_sigs broken.test)" "$sig0"
    sg_eq "broken.test: the SOA serial was not touched by the signer" "$(sg_serial broken.test)" "$ser0"
    sg_workdir_goes "after the failure"
    # the operator puts the key back and resets the schedule: the zone is signed, the failure is forgotten
    dbq "UPDATE cryptokeys SET content = '$orig' WHERE id = $kid" > /dev/null
    sg_due_now broken.test
    sg_wait 60 "broken.test: signed again, attempts back to 0" '[ "$(sg_state broken.test attempts)" = 0 ]'
    sg_eq "broken.test: last_error is empty again" "$(sg_state broken.test "coalesce(last_error, '-')")" "-"
    sg_verify broken.test
    sg_has "broken.test: the new record is signed now" "$(grep -c '^x RRSIG A ' "$T/out/broken.test.zone")" '^1$'
}

# --- phase I: SIGHUP, SIGTERM during signing, kill -9 and the left-overs --------------------------------------------------------------------
sg_phase_signals() {
    echo "== I: SIGHUP, SIGTERM while a zone is signed, kill -9 and the left-overs"
    sg_write_conf "# changed" ""
    kill -HUP "$SG_PID"
    sg_wait 10 "SIGHUP: the configuration is read again" 'grep -q "configuration read again" "$SG_LOG"'
    printf 'workers = many\n' > "$T/bad.conf"
    cp "$SG_CONF" "$T/good.conf"; cp "$T/bad.conf" "$SG_CONF"
    kill -HUP "$SG_PID"
    sg_wait 10 "SIGHUP: a configuration with a mistake is refused, the signer goes on" 'grep -q "the configuration was not read: .*workers" "$SG_LOG"'
    cp "$T/good.conf" "$SG_CONF"
    sg_eq "...and is still running" "$(sg_alive "$SG_PID" && echo yes)" yes
    # SIGTERM while a zone is being signed: the zone is finished first
    sg_slow 5 ex.test
    printf '$ORIGIN ex.test.\n$TTL 300\nterm IN A 192.0.2.101\n' > "$T/z/term.part"; chmod 644 "$T/z/term.part"
    sg_import ex.test "$T/z/term.part" --mode merge
    sg_quiet_wait 30 '[ -e "$T/out/signing.ex.test" ]'
    s0=$(sg_state ex.test signed_serial)
    kill -TERM "$SG_PID"
    sleep 1
    sg_eq "SIGTERM: the signer is still running while the zone is signed" "$(sg_alive "$SG_PID" && echo yes)" yes
    sg_stop 60
    sg_eq "SIGTERM: exit status 0" "$SG_RC" 0
    sg_unslow
    sg_eq "SIGTERM: the zone was finished (signed_serial moved)" "$([ "$(sg_state ex.test signed_serial)" != "$s0" ] && echo moved)" moved
    sg_has "...and the log says so, in this order" "$(grep -n 'stopping\|signed ex.test\|stopped' "$SG_LOG" | tail -3 | sed 's/^[0-9]*://' | tr '\n' '|')" 'stopping.*|.*signed ex.test.*|.*stopped'
    if sg_workdir_empty; then pass "the work directory is empty after SIGTERM"; else fail "work directory not empty: $(ls -A "$T/work")"; fi
    # kill -9 while a zone is signed: its work directory (zone text only since 0.8: the keys are on descriptor 3) stays behind, the next start wipes it
    sg_start
    sg_slow 20 ex.test
    printf '$ORIGIN ex.test.\n$TTL 300\nkilled IN A 192.0.2.102\n' > "$T/z/killed.part"; chmod 644 "$T/z/killed.part"
    sg_import ex.test "$T/z/killed.part" --mode merge
    sg_quiet_wait 30 '[ -e "$T/out/signing.ex.test" ]'
    sg_has "kill -9: a zone is being signed, its directory is there" "$(ls "$T/work")" '^ex.test\.'
    sg_eq "...and holds no key file (the keys are on descriptor 3)" "$(ls "$T/work"/ex.test.* 2>/dev/null | grep -c 'private\|\.key$')" 0
    sg_hard_kill
    sg_unslow
    sleep 1
    sg_has "kill -9: the left-overs of the dead signer are there" "$(ls -A "$T/work")" 'ex.test'
    sg_start
    sg_wait 20 "the next start wipes them and says so" 'grep -q "wiped [0-9]* work directory" "$SG_LOG"'
    sg_wait 60 "ex.test: the interrupted zone is signed by the restarted signer" 'sg_try_export ex.test; [ "$(grep -c "^killed RRSIG A " "$T/out/ex.test.zone")" = 1 ]'
    sg_wait 20 "the work directory is empty again" 'sg_workdir_empty'
    sg_verify ex.test
}

# --- phase J: --check ------------------------------------------------------------------------------------------------------------------------
sg_phase_check() {
    echo "== J: karidns-signer --check"
    asu "$NODE" "${SG_APP:-$ROOT/signer}/bin/karidns-signer.js" --check -c "$SG_CONF" > "$T/check.out" 2>&1; rc=$?
    sg_eq "--check of the test configuration: exit status 0" "$rc" 0
    sg_has "...it names the tools and their versions" "$(cat "$T/check.out")" "karidns-signzone .*: karidns-signzone $(cat "$ROOT/VERSION")"
    sg_has "...says whether algorithm 18 can be used" "$(cat "$T/check.out")" 'algorithm 18 (MLDSA44)'
    sg_has "...and warns about the obsolete bind-tools" "$(cat "$T/check.out")" 'warning: line [0-9]*: bind-tools: karidns-signer runs no BIND tool'
    sg_has "...and says the configuration is fine" "$(cat "$T/check.out")" 'the configuration is fine'
    printf 'database = %s\nwork-dir = %s\nkaridns-zone = /nonexistent/karidns-zone\n' "${SG_DBKIND}" "$T/work" > "$T/bad2.conf"
    asu "$NODE" "${SG_APP:-$ROOT/signer}/bin/karidns-signer.js" --check -c "$T/bad2.conf" > "$T/check2.out" 2>&1; rc=$?
    sg_eq "--check of a configuration with problems: exit status 1" "$rc" 1
    asu "$NODE" "${SG_APP:-$ROOT/signer}/bin/karidns-signer.js" --check -c "$T/nonexistent.conf" > "$T/check3.out" 2>&1; rc=$?
    sg_eq "--check of a file that is not there: exit status 1" "$rc" 1
    sg_has "...with the reason" "$(cat "$T/check3.out")" 'cannot read'
}

# --- phase S: a server with a zone store (tests/run_signer_store_test.sh; SQLite3) -------------------------------------------------------------
# karictl and karidns-zone as the signer runs them, with a switch for each moment (files of $T/out): s.race: a change of store.test, made before the reload reaches the server; s.refuse: the
# reload is refused; s.hold-reload, s.hold-record: the signer stands before the reload, and between the import and its state (it is killed there)
sg_store_tools() {
    SG_KARICTL="$T/s-karictl"; SG_ZONE_BIN="$T/s-karidns-zone"
    cat > "$SG_KARICTL" <<EOF
#!/bin/sh
if [ -e "$T/out/s.hold-reload" ]; then : > "$T/out/s.held"; sleep 120; fi
if [ -e "$T/out/s.race" ]; then mv "$T/out/s.race" "$T/out/s.raced"; "$ROOT/karidns-zone" import --mode merge $ZDB store.test "$T/out/s.raced" > "$T/out/s.race.out" 2>&1; fi
if [ -e "$T/out/s.refuse" ]; then rm "$T/out/s.refuse"; echo "ERROR test: this reload is refused" >&2; exit 3; fi
exec "$ROOT/karictl" "\$@"
EOF
    cat > "$SG_ZONE_BIN" <<EOF
#!/bin/sh
"$ROOT/karidns-zone" "\$@"; r=\$?
case "\$1 \$2" in "import --signer") if [ -e "$T/out/s.hold-record" ]; then : > "$T/out/s.held"; sleep 120; fi ;; esac
exit \$r
EOF
    chmod 755 "$SG_KARICTL" "$SG_ZONE_BIN"
}
# sg_store_add NAME ADDRESS: one more name in store.test, as an operator adds it
sg_store_part() { printf '$ORIGIN store.test.\n$TTL 300\n%s IN A %s\n' "$1" "$2" > "$3"; chmod 644 "$3"; }
sg_store_add() { sg_store_part "$1" "$2" "$T/z/s.part"; sg_import store.test "$T/z/s.part" --mode merge; }
# auto-reload of the server on or off: with it the loader looks at the zones that wait for the signer by itself (0.8), and the reload of the signer is not needed
sg_store_auto() { perl -pi -e "s/auto-reload (yes|no);/auto-reload $1;/" "$T/s.conf"; ./karictl -c "$T/main-karictl.conf" reconfig > /dev/null 2>&1 || fail "karictl reconfig (auto-reload $1)"; }
sg_store_served() { qa_dnssec "$1.store.test" A | grep -q "$2"; }
# the signature of www.fast.test A that is served, and the one of the database
sg_store_sig() { qa_dnssec www.fast.test A | awk '$1 == "www.fast.test." && $4 == "RRSIG" && $5 == "A" { print $9 }'; }
sg_store_dbsig() { dbq "SELECT content FROM records WHERE type = 'RRSIG' AND name = 'www.fast.test' AND content LIKE 'A %'" | awk '{ print $5 }'; }
sg_phase_store() {
    echo "== S1: a server with a zone store serves what the signer has signed"
    sg_newzone store.test; sg_newzone fast.test
    sg_request store.test enable 13 csk nsec3; sg_request fast.test enable 13 csk nsec3
    sg_start
    sg_wait 60 "store.test: signed" '[ "$(sg_req_state store.test)" = done ]'
    sg_wait 60 "fast.test: signed" '[ "$(sg_req_state fast.test)" = done ]'
    sg_wait 30 "store.test is served with signatures" 'qa_dnssec www.store.test A | grep -q RRSIG'
    sg_wait 30 "fast.test is served with signatures" '[ -n "$(sg_store_sig)" ]'
    x0=$(sg_store_sig)
    sg_store_add one 192.0.2.61
    sg_wait 30 "a name that was added is served, with no other reload than the signer's" 'sg_store_served one 192.0.2.61'
    sg_has "...with its signature" "$(qa_dnssec one.store.test A)" 'RRSIG'
    sg_store_add two 192.0.2.62
    sg_wait 30 "...and the next change too" 'sg_store_served two 192.0.2.62'
    sg_zone store.test $(($(sg_serial store.test) + 1)); sg_import store.test "$T/z/store.test.zone"
    sg_wait 30 "a name that was taken out is gone" 'qa_dnssec one.store.test A | grep -q "status: NXDOMAIN"'
    sg_wait 30 "no zone waits for the signer" '! sg_dbstatus | grep -q "waiting for the signer"'

    echo "== S2: the zone changes between the signature and the reload"
    sg_store_part race 192.0.2.63 "$T/out/s.race"
    sg_store_add three 192.0.2.64
    sg_wait 60 "both changes are served" 'sg_store_served three 192.0.2.64 && sg_store_served race 192.0.2.63'
    [ -e "$T/out/s.raced" ] && pass "...and the second one came before the reload" || fail "the change was not made before the reload"
    sg_has "the signer says what happened" "$(cat "$SG_LOG")" 'store.test: changed again since it was signed: the next run signs the change and asks for the reload'
    sg_eq "...and warns of no failed reload" "$(grep -cE 'karictl reload .* failed|the server did not answer within' "$SG_LOG")" 0

    echo "== S3: a reload that is refused is asked for again, and nothing is signed for it"
    sg_store_auto no
    : > "$T/out/s.refuse"
    sg_store_add four 192.0.2.65
    sg_wait 30 "the refusal is a warning" 'grep -q "store.test: karictl reload store.test failed .*this reload is refused" "$SG_LOG"'
    s0=$(sg_serial store.test)
    sg_store_served four 192.0.2.65 && fail "the change is served although the reload was refused" || pass "the server has the old version"
    sg_wait 10 "...and last_warning says so (the WebAdmin shows it)" 'sg_state store.test last_warning | grep -q "^the server may still serve an older version of the zone: karictl reload store.test failed"'
    sg_wait 90 "the change is served after the second reload" 'sg_store_served four 192.0.2.65'
    sg_eq "...with the same serial" "$(sg_serial store.test)" "$s0"
    sg_wait 10 "...and the warning is gone" '[ "$(sg_state store.test "coalesce(last_warning, '"'-'"')")" = - ]'
    # a signer that is started again asks at once for a reload that had not worked, and signs nothing for it
    : > "$T/out/s.refuse"
    sg_store_add again 192.0.2.68
    sg_wait 30 "a reload is refused again" '[ -n "$(sg_state store.test last_warning)" ]'
    sg_stop
    s0=$(sg_serial store.test)
    sg_start
    sg_wait 15 "the signer that is started again brings the version to the server" 'sg_store_served again 192.0.2.68'
    sg_eq "...with the same serial" "$(sg_serial store.test)" "$s0"
    sg_store_auto yes

    echo "== S4: a new signature without a change is served before the old one expires"
    sg_wait 60 "fast.test: the signature of the first signing ($x0) is served no more" 'x1=$(sg_store_sig); [ -n "$x1" ] && [ "$x1" != "$x0" ]'
    sg_wait 20 "...but the one of the database, which has not expired" 'x1=$(sg_store_sig); [ "$x1" = "$(sg_store_dbsig)" ] && [ "$x1" -gt "$(date -u +%Y%m%d%H%M%S)" ]'

    for at in hold-record hold-reload; do
        case $at in hold-record) n=five; a=192.0.2.66; echo "== S5: the signer dies between the import and its state" ;; *) n=six; a=192.0.2.67; echo "== S6: the signer dies between its state and the reload" ;; esac
        sg_store_auto no
        rm -f "$T/out/s.held"; : > "$T/out/s.$at"
        sg_store_add "$n" "$a"
        sg_quiet_wait 30 '[ -e "$T/out/s.held" ] && [ "$(sg_try_export store.test; sg_sig "$T/out/store.test.zone" "$n" A tag)" ]' || fail "the signer did not come to the point where it is killed"
        sg_hard_kill
        rm -f "$T/out/s.$at"
        sg_store_served "$n" "$a" && fail "$n is served before the signer asked for it" || pass "the server has the old version"
        sg_start
        sg_wait 30 "the signer that is started again brings $n to the server" 'sg_store_served "$n" "$a"'
        sg_store_auto yes
    done
}

# --- a zone that somebody changes all the time (tests/run_signer_busy_pg_test.sh; PostgreSQL) ----------------------------------------------------
# Every 0.7 s another address, with `coalesce 3000`: a reload request that waited for the coalesce window always found a change that the signer has not signed, and the zone was held until the changes stopped
# --- a key rollover while the bodies of the server are later than the changes (0.8) ----------------------------------------------------------
sg_late_db() { dbq "SELECT split_part(content, ' ', 7) FROM records WHERE type = 'RRSIG' AND name = 'www.late.test' AND content LIKE 'A %' ORDER BY 1" | tr '\n' ' '; }      # the key tags that sign www A in the database
sg_late_keys() { qa_dnssec late.test DNSKEY | awk '$1 == "late.test." && $4 == "DNSKEY"' | wc -l | tr -d ' '; }                                                           # the DNSKEYs the server serves
sg_phase_late() {
    echo "== a CSK is replaced by a CSK and a ZSK while the zone changes every 4 s and a body needs 9 s"
    sg_zone late.test 1; sed 's/^\$TTL 300/$TTL 5/' "$T/z/late.test.zone" > "$T/z/late.part"; cat "$T/z/late.part" > "$T/z/late.test.zone"; sg_import late.test "$T/z/late.test.zone"
    sg_request late.test enable 13 csk
    sg_start
    sg_wait 60 "late.test: signed" '[ "$(sg_req_state late.test)" = done ]'
    sg_wait 60 "late.test: served with signatures" 'qa_dnssec www.late.test A | grep -q RRSIG'
    csk=$(sg_late_db)
    sg_eq "the server has one DNSKEY" "$(sg_late_keys)" 1
    : > "$T/out/late"
    ( n=10; while [ -e "$T/out/late" ]; do n=$((n + 1)); dbq "UPDATE records SET content = '198.51.100.$n' WHERE type = 'A' AND name = 'www.late.test'" > /dev/null; sleep 4; done ) &
    _bw=$!
    sg_request late.test add 13 zsk
    sg_wait 60 "a ZSK is added" '[ "$(sg_req_state late.test)" = done ]'
    sg_wait 60 "...and the zone is signed with it as well" 'case "$(sg_late_db)" in *" "*" ") true ;; *) false ;; esac'
    _i=0; _alone=0; _had=0; _both=0
    while [ $_i -lt 90 ]; do
        [ "$(sg_late_keys)" = 2 ] && _had=1
        _t=$(sg_late_db)
        case "$_t" in "$csk"|*"$csk"*) _both=$((_both + 1)) ;; ?*) [ $_had = 0 ] && _alone=$((_alone + 1)) ;; esac
        sleep 1; _i=$((_i + 1))
    done
    echo "  (90 looks: $_both with a signature of the CSK, $_alone with the ZSK alone before the server had it; the server $([ $_had = 1 ] && echo has || echo does not have) the ZSK)"
    sg_eq "the ZSK never signs alone before the server has published it" "$_alone" 0
    rm -f "$T/out/late"; wait $_bw 2>/dev/null
    sg_wait 90 "the changes stop: the server publishes the ZSK" '[ "$(sg_late_keys)" = 2 ]'
    # (a signature makes a new version, which the server needs 9 s to read: signed again every 3 s the zone would stay behind for ever)
    _i=0
    while [ $_i -lt 6 ]; do
        sg_quiet_wait 40 '[ "$(dbq "SELECT count(*) FROM karidns_server_status WHERE ok AND generation = (SELECT max(generation) FROM karidns_reload_requests)")" = 1 ]'
        sleep 12                                             # (the signer looks every 5 s, and the TTL is 5 s)
        sg_due_now late.test; sleep 5
        case "$(sg_late_db)" in *"$csk"*) ;; ?*) break ;; esac
        _i=$((_i + 1))
    done
    case "$(sg_late_db)" in *"$csk"*) fail "the rollover does not end: www A is signed by $(sg_late_db)(the CSK is $csk)"; sg_logtail ;; *) pass "...and the ZSK signs alone when the TTL of the DNSKEY RRset has passed" ;; esac
}
sg_phase_busy() {
    echo "== a zone that changes every 0.7 s is served meanwhile, with its own signatures"
    sg_newzone busy.test
    sg_request busy.test enable 13 csk nsec3
    sg_start
    sg_wait 60 "busy.test: signed" '[ "$(sg_req_state busy.test)" = done ]'
    sg_wait 30 "busy.test: served with signatures" 'qa_dnssec www.busy.test A | grep -q RRSIG'
    : > "$T/out/busy"
    ( n=10; while [ -e "$T/out/busy" ]; do n=$((n + 1)); dbq "UPDATE records SET content = '198.51.100.$n' WHERE type = 'A' AND name = 'www.busy.test'" > /dev/null; sleep 0.7; done ) &
    _bw=$!
    : > "$T/out/busy.seen"; _i=0
    while [ $_i -lt 120 ]; do
        qa_dnssec www.busy.test A | awk '$1 == "www.busy.test." && $4 == "A" { a = $5 } $1 == "www.busy.test." && $4 == "RRSIG" && $5 == "A" { s = $NF } END { if (a && s) print a, s }' >> "$T/out/busy.seen"
        sleep 0.4; _i=$((_i + 1))
    done
    rm -f "$T/out/busy"; wait $_bw 2>/dev/null
    _v=$(awk '{ print $1 }' "$T/out/busy.seen" | sort -u | grep -c '^198\.51\.100\.')
    [ "$_v" -ge 2 ] && pass "$_v versions were served while the zone changed (the signer signs every 12 s at most: debounce 2, 6 times)" || fail "$_v version(s) served while the zone changed" "$(grep -c 'signed busy.test' "$SG_LOG") signatures"
    sg_eq "...no signature was served with two addresses" "$(sort -u "$T/out/busy.seen" | awk '{ print $2 }' | sort | uniq -d | wc -l | tr -d ' ')" 0
    _a=$(dbq "SELECT content FROM records WHERE type = 'A' AND name = 'www.busy.test'")
    sg_wait 30 "the last address is served when the changes have stopped" 'qa_dnssec www.busy.test A | grep -q "$_a"'
}

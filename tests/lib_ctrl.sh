# tests/lib_ctrl.sh - what the tests of the remote control channel share (0.8 B1).  Sourced after lib_proc.sh; needs root and FreeBSD.
#
# ctrl_need [NAME]     SKIPs (exit 0) where the test cannot run.  With NAME: an OpenSSL without ML-KEM only sets NAME=1, for the test that looks at that case
# ctrl_setup           $W (a directory of its own), the users, the state directory, $CP (the UDP port), $P (DNS), the programs copied to $W
# ctrl_conf [MORE] [ALLOW]   writes $W/s.conf
# ctrl_start / ctrl_stop     the server; ctrl_start waits for "ready" of karidns-ctrl
# ctrl_code ARGS...    `karictl remote enroll ARGS` in the background; $CODE is its code, its output is in $W/enroll.out
# ctrl_peer NAME DIR [RIGHTS]   a client in $W/DIR, enrolled as NAME with its fingerprint given in advance; its profile is ns1
# ctrl_call DIR ARGS... < json   karidns-ctrl call for that client, as the client's user
# ctrl_show ITEM       a value of `karictl remote show`

ctrl_need() {
    [ "$(uname -s)" = FreeBSD ] || { echo "SKIP: karidns-ctrl serve is for FreeBSD"; exit 0; }
    [ "$(id -u)" -eq 0 ] || { echo "SKIP: needs root (the processes run as three different users)"; exit 0; }
    [ -x "$KARIDNS" ] && [ -x "$KARICTL" ] && [ -x "$KARICHECK" ] && [ -x "$CTRLBIN" ] && [ -x "$CTRLTX" ] || kari_make -C "$ROOT" karidns karictl karicheck dag karidns-ctrl karidns-ctrl-tx karidns-ctrl-test karidns-ctrl-tx-test >/dev/null || exit 1
    "$CTRLBIN" --self-test >/dev/null 2>&1 && return 0
    [ -n "${1:-}" ] && { eval "$1=1"; return 0; }
    ctrl_no_pq
}

ctrl_no_pq() { echo "SKIP: this OpenSSL has no ML-KEM-1024 and ML-DSA-87 (3.5 is needed)"; [ -z "${KARIDNS_REQUIRE_MLDSA:-}" ] || exit 1; exit 0; }

ctrl_setup() {
    # two users with a group of their own, besides nobody: any that this system has
    CU=""; TU=""
    for _u in hast _ypldap auditdistd _dhcp mailnull uucp pop; do
        [ "$(id -u "$_u" 2>/dev/null || echo 0)" -ne 0 ] && [ "$(id -g "$_u")" -ne 0 ] || continue
        if [ -z "$CU" ]; then CU=$_u; elif [ -z "$TU" ]; then TU=$_u; fi
    done
    [ -n "$TU" ] || { echo "SKIP: this system has no two users for karidns-ctrl and karidns-ctrl-tx"; exit 0; }
    W="$(mktemp -d "${TMPDIR:-/tmp}/karidns-ctrl.XXXXXX")"; chmod 755 "$W"
    P=$(kari_port 1 16911); CP=$(kari_port 2 16912)
    # the manager checks the programs (owner, mode): copies of root
    cp "$CTRLBIN" "$W/karidns-ctrl"; cp "$CTRLTX" "$W/karidns-ctrl-tx"; chown root:wheel "$W/karidns-ctrl" "$W/karidns-ctrl-tx"; chmod 755 "$W/karidns-ctrl" "$W/karidns-ctrl-tx"
    mkdir "$W/state" "$W/run" "$W/cl"; chown "$CU" "$W/state"; chmod 700 "$W/state"; chmod 755 "$W/run"; chown nobody "$W/cl"
    printf '$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.80\n' > "$W/ex.zone"
    CSEC="cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA=="
    printf 'key "karictl" { algorithm hmac-sha256; secret "%s"; };\nsocket "%s/ctl.sock";\nadmin-socket "%s/run/adm.sock";\n' "$CSEC" "$W" "$W" > "$W/ctl.conf"; chmod 600 "$W/ctl.conf"
    ADDRS="127.0.0.1;"; CIP=127.0.0.1
    PID=""; EPID=""
}

ctrl_conf() {
    cat > "$W/s.conf" <<EOC
options { pid-file "none"; user "nobody"; group "nobody"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; };
  remote-control {
    listen-on port $CP { $ADDRS };
    permissions-ceiling { read; reload; reload-zone; notify; };
    user "$CU"; tx-user "$TU";
    state-dir "$W/state"; admin-socket "$W/run/adm.sock"; ctrl-path "$W/karidns-ctrl"; tx-path "$W/karidns-ctrl-tx";
    ${2:-}
  };
  ${1:-}
};
control-channel { socket "$W/ctl.sock"; secret "$CSEC"; algorithm hmac-sha256; };
zone "ex.test" { type master; file "$W/ex.zone"; };
EOC
}

ctrl_ready() { kari_wait_log "$W/s.log" "$1" "${2:-20}" "${3:-1}"; }

ctrl_start() {
    : > "$W/s.log"
    "$KARIDNS" -f -c "$W/s.conf" > "$W/s.log" 2>&1 &
    PID=$!
    ctrl_ready 'ready: remote control on' 30
}

# ctrl_answers ZONE [SECONDS]: until the server answers a question for the zone, whatever it says, at most SECONDS (90).  ctrl_start() waits for a line of karidns-ctrl; the Backend starts beside it and opens its zone
# store meanwhile, with up to six fsync()s before the first answer: on a disk that is busy with other things that was 6 s and more (run_replicate_test.sh, round 5: "without an answer")
ctrl_answers() {
    _t1=$(date +%s)
    until "$DAG" @127.0.0.1 -p "$P" "$1" SOA +tries=1 +time=1 2>/dev/null | grep -q 'status:'; do
        if [ $(($(date +%s) - _t1)) -ge "${2:-90}" ]; then
            echo "  (no answer to $1 SOA on port $P for ${2:-90} s after the start; its log: $(grep -E '\[(Store|Backend|DB)\]' "$W/s.log" | tail -4 | cut -c1-220))"
            return 1
        fi
        sleep 0.1
    done
    _t1=$(($(date +%s) - _t1)); [ $_t1 -le 2 ] || echo "  (the first answer of the server on port $P came $_t1 s after the start of its karidns-ctrl; $(grep -m1 'was held for .* by store_open' "$W/s.log" | cut -c1-160))"
    return 0
}

ctrl_stop() {
    [ -z "$PID" ] && return 0
    kill -TERM "$PID" 2>/dev/null
    _i=0; while kari_alive "$PID" && [ $_i -lt 200 ]; do sleep 0.1; _i=$((_i + 1)); done
    kari_alive "$PID" && { kari_kill_tree "$PID"; PID=""; return 1; }
    wait "$PID" 2>/dev/null
    PID=""
    return 0
}

# karidns-ctrl or karidns-ctrl-tx of this server.  With restart-on-crash the manager is a child of $PID
ctrl_pid() { { pgrep -P "$PID" -x "$1"; for _c in $(pgrep -P "$PID" 2>/dev/null); do pgrep -P "$_c" -x "$1"; done; } 2>/dev/null | head -1; }
remote() { "$KARICTL" -c "$W/ctl.conf" remote "$@"; }
ctrl_show() { remote show | awk -v k="$1" '$1 == k { print $2; exit }'; }

ctrl_code() {
    rm -f "$W/enroll.out"
    remote enroll "$@" > "$W/enroll.out" 2>&1 &
    EPID=$!
    _i=0; while ! grep -qE '^  [A-Z2-7]{8} ' "$W/enroll.out" 2>/dev/null && [ $_i -lt 100 ] && kari_alive "$EPID"; do sleep 0.1; _i=$((_i + 1)); done
    CODE=$(sed -n 's/^  \([A-Z2-7 ]\{71\}\)$/\1/p' "$W/enroll.out")
    [ -n "$CODE" ]
}

as_nobody() { su -m nobody -c "cd / && $*"; }
CB="" # the client's program: ctrl_setup's copy unless a test sets it
ctrl_client() { _d=$1; shift; as_nobody "'${CB:-$W/karidns-ctrl}' $1 --state-dir '$W/cl/$_d' $(shift; echo "$*")"; }
ctrl_call() { _d=$1; shift; ctrl_client "$_d" call --server ns1 "$*"; }

ctrl_peer() {
    ctrl_client "$2" keygen --name "$1" > "$W/keygen.out" 2>&1 || { cat "$W/keygen.out"; return 1; }
    _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$W/keygen.out")
    ctrl_code --name "$1" --allow "${3:-read}" --expect-fingerprint "$_f" || { cat "$W/enroll.out"; return 1; }
    echo "$CODE" | ctrl_client "$2" enroll --server "$CIP:$CP" --name ns1 --timeout 20 > "$W/client.out" 2>&1 || { cat "$W/client.out" "$W/enroll.out"; return 1; }
    wait "$EPID"; EPID=""
}

ctrl_cleanup() {
    set +e
    [ -n "${EPID:-}" ] && kill "$EPID" 2>/dev/null
    [ -n "${PID:-}" ] && kari_kill_tree "$PID"
    kari_kill_conf "$W/s.conf"
    [ "${FAILS:-0}" -eq 0 ] || { echo "--- s.log (tail)"; tail -60 "$W/s.log" 2>/dev/null; }
    rm -rf "$W"
}

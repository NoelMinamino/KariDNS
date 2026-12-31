# tests/lib_t3.sh - the distribution test T3 (0.8 B3): makes the servers of a set-up, their keys, disks and ways, and runs tests/t3/t3_run.pl with them.  Sourced after lib_proc.sh and lib_ctrl.sh.
#
# t3_main SETUP...    each set-up, one after the other; the exit status of the script.  SKIPs (exit 0, with the reason) without FreeBSD, root, perl or an OpenSSL with ML-KEM
# T3_SECONDS, T3_FAULTS, ...  see tests/t3/t3_run.pl.  Without T3_FAULTS the form for the suite: 40 s of faults, and one of the two phases that take a minute and more (the origins end; the first upstream is away)
# T3_PARTS            the parts of B3 that are there: a set-up that needs another one is left out, and says so.  T3_KEEP=1: the directories stay after a failure

T3_PARTS="${T3_PARTS:-ages relay secondaries}"

ROOT="$(cd "$DIR/.." && pwd)"
KARIDNS="${KARIDNS:-$ROOT/karidns}"; KARICTL="${KARICTL:-$ROOT/karictl}"; KARICHECK="${KARICHECK:-$ROOT/karicheck}"; DAG="${DAG:-$ROOT/dag}"; LOADER="${LOADER:-$ROOT/karidns-dbloader}"
CTRLBIN="${CTRLBIN:-$ROOT/karidns-ctrl}"; CTRLTX="${CTRLTX:-$ROOT/karidns-ctrl-tx}"; CTRLTEST="${CTRLTEST:-$ROOT/karidns-ctrl-test}"
NAMED="${NAMED:-$(command -v named || true)}"
export KARIDNS KARICTL DAG NAMED
T3_DIR=""; T3_NAMES=""; T3_PID=""

t3_has() { case " $T3_PARTS " in *" $1 "*) return 0 ;; esac; return 1; }
t3_at() { eval "W=\$W_$1; P=\$P_$1; CP=\$CP_$1; PID=\${PID_$1:-}"; }

t3_end() {
    [ -n "$T3_PID" ] && { kill -TERM "$T3_PID" 2>/dev/null; wait "$T3_PID" 2>/dev/null; T3_PID=""; }
    [ -n "${EPID:-}" ] && { kill "$EPID" 2>/dev/null; EPID=""; }
    for _s in $T3_NAMES; do
        t3_at "$_s"
        [ -z "$PID" ] || kari_kill_tree "$PID"
        eval "PID_$_s=''"
        kari_kill_conf "$W/s.conf"
        for _d in state store; do
            _i=0; while mount -p | awk -v d="$W/$_d" '$2 == d { f = 1 } END { exit !f }' && [ $_i -lt 50 ]; do umount "$W/$_d" 2>/dev/null || sleep 0.1; _i=$((_i + 1)); done
        done
        [ -n "${T3_KEEP:-}" ] && [ "${T3_FAILED:-0}" -ne 0 ] || rm -rf "$W"
    done
    [ -z "$T3_DIR" ] || rm -rf "$T3_DIR"
    T3_DIR=""; T3_NAMES=""
}

t3_die() { echo "FAIL: $*"; T3_FAILED=1; exit 1; }

# a disk of its own for a directory of a server, so that it can be full
t3_disk() {      # SERVER DIRECTORY SIZE OWNER
    mkdir -p "$W/$2"
    if mount -t tmpfs -o size="$3" tmpfs "$W/$2" 2> "$T3_DIR/mount.err"; then echo "disk $1 $2" >> "$T3_DIR/world"; else echo "($1: no disk of its own for $2: $(head -1 "$T3_DIR/mount.err"))"; fi
    chown "$4" "$W/$2"; chmod 700 "$W/$2"
}

t3_setup() {
    T3_DIR=$(mktemp -d "${TMPDIR:-/tmp}/karidns-t3.XXXXXX") || exit 1
    echo "dir $T3_DIR" > "$T3_DIR/world"
    if cc -O2 -fPIC -shared -o "$T3_DIR/clock.so" "$DIR/t3/t3_clock.c" 2> "$T3_DIR/cc.err"; then chmod 755 "$T3_DIR" "$T3_DIR/clock.so"; echo "clock $T3_DIR/clock.so" >> "$T3_DIR/world"; else echo "(no clocks that jump: $(head -1 "$T3_DIR/cc.err"))"; fi
    "$PERL" "$DIR/t3/t3_run.pl" topology "$1" > "$T3_DIR/topology" || t3_die "no such set-up: $1"
    _n=0
    while read -r _name _kind _up; do
        _n=$((_n + 1))
        ctrl_setup
        T3_NAMES="$T3_NAMES $_name"
        P=$(kari_port $((_n * 10 + 1)) $((17000 + _n * 10))); CP=$(kari_port $((_n * 10 + 2)) $((17001 + _n * 10)))
        eval "W_$_name=\$W; P_$_name=\$P; CP_$_name=\$CP; PID_$_name=''; K_$_name=\$_kind; U_$_name=\$_up"
        echo "server $_name $W $P $CP $CU $TU" >> "$T3_DIR/world"
        t3_disk "$_name" state 96m "$CU"
        case $_kind in db | replica | relay | secondary) t3_disk "$_name" store 256m root ;; esac
        # the ones that take feeds are the test build, which leaves an upstream alone for 90 s and not for 10 minutes
        case $_kind in replica | relay) cp "$CTRLTEST" "$W/karidns-ctrl"; chown root:wheel "$W/karidns-ctrl"; chmod 755 "$W/karidns-ctrl" ;; esac
        if [ "$_kind" = db ]; then
            cp "$LOADER" "$W/karidns-dbloader"; chown root:wheel "$W/karidns-dbloader"; chmod 755 "$W/karidns-dbloader"; mkdir "$W/db"
            { sqlite3 "$W/db/z.db" < "$ROOT/tests/db/pdns_schema.sqlite3.sql" && sqlite3 "$W/db/z.db" < "$ROOT/db/karidns_ext.sqlite3.sql"; } > "$T3_DIR/sql.out" 2>&1 || t3_die "the database: $(head -3 "$T3_DIR/sql.out")"
            chown -R nobody "$W/db"
        fi
    done < "$T3_DIR/topology"

    # the keys: every server that takes a feed is enrolled at each of its upstreams.  For that they run without any zone
    _way=0
    for _s in $T3_NAMES; do
        t3_at "$_s"; eval "_kind=\$K_$_s"
        [ "$_kind" = named ] && continue
        { echo "options { pid-file \"none\"; user \"nobody\"; group \"nobody\"; port $P; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; zone-store none;"
          echo "remote-control { listen-on port $CP { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user \"$CU\"; tx-user \"$TU\"; state-dir \"$W/state\";"
          echo "admin-socket \"$W/run/adm.sock\"; ctrl-path \"$W/karidns-ctrl\"; tx-path \"$W/karidns-ctrl-tx\"; }; };"
          echo "control-channel { socket \"$W/ctl.sock\"; secret \"$CSEC\"; algorithm hmac-sha256; };"; } > "$W/s.conf"
        ctrl_start; _r=$?; eval "PID_$_s=\$PID"
        [ $_r = 0 ] || t3_die "$_s does not start: $(tail -5 "$W/s.log")"
    done
    for _s in $T3_NAMES; do
        eval "_ups=\$U_$_s; _kind=\$K_$_s"
        for _u in $_ups; do
            _way=$((_way + 1))
            echo "way $_s $_u $(kari_port $((200 + _way)) $((17200 + _way)))" >> "$T3_DIR/world"
            [ "$_kind" = secondary ] && continue
            t3_at "$_s"; _w=$W
            su -m "$CU" -c "'$_w/karidns-ctrl' keygen --state-dir '$_w/state' --name $_s" > "$_w/keygen.out" 2>&1
            _f=$(sed -n 's/.*--expect-fingerprint \([0-9a-f]*\)$/\1/p' "$_w/keygen.out")
            t3_at "$_u"
            ctrl_code --name "$_s" --allow read,bulk-get --expect-fingerprint "$_f" || t3_die "no code of $_u for $_s: $(cat "$W/enroll.out" "$_w/keygen.out")"
            echo "$CODE" | su -m "$CU" -c "'$_w/karidns-ctrl' enroll --state-dir '$_w/state' --server 127.0.0.1:$CP --name $_u --timeout 20" > "$_w/client.out" 2>&1 || t3_die "$_s at $_u: $(cat "$_w/client.out")"
            wait "$EPID"; EPID=""
        done
    done
    for _s in $T3_NAMES; do t3_at "$_s"; ctrl_stop || t3_die "$_s does not stop"; eval "PID_$_s=''"; done
}

t3_main() {
    ctrl_need
    PERL=$(command -v perl) || { echo "SKIP: perl is not installed"; exit 0; }
    [ -x "$CTRLTEST" ] || kari_make -C "$ROOT" karidns-ctrl-test > /dev/null || exit 1
    T3_FAILED=0
    trap t3_end EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    for _set in "$@"; do
        _need=""
        case $_set in chain | cross) _need="ages relay" ;; two) _need="ages relay secondaries" ;; axfr) _need="ages secondaries" ;; named) _need="ages secondaries"; [ -n "$NAMED" ] || { echo "SKIP: $_set: named is not installed"; continue; } ;; esac
        for _p in $_need; do t3_has "$_p" || { echo "SKIP: $_set: this server does not have it yet: $_p"; continue 2; }; done
        case $_set in
            db | cross)
                command -v sqlite3 > /dev/null 2>&1 || { echo "SKIP: $_set: sqlite3 is not installed"; continue; }
                [ -x "$LOADER" ] || kari_make -C "$ROOT" karidns-dbloader > /dev/null || exit 1
                "$LOADER" --drivers | grep -qx sqlite3 || { echo "SKIP: $_set: $LOADER has no sqlite3 driver"; continue; } ;;
        esac
        if [ -n "${T3_FAULTS+x}" ]; then _without=$T3_FAULTS; else case $_set in db | cross | named) _without=expire ;; *) _without=elsewhere ;; esac; fi
        t3_has ages || _without="$_without,clock"          # (without the ages of the zones a replica reads its wall clock)
        t3_setup "$_set"
        T3_FAULTS=$_without T3_SECONDS=${T3_SECONDS:-40} "$PERL" "$DIR/t3/t3_run.pl" run "$_set" "$T3_DIR/world" & T3_PID=$!
        wait "$T3_PID" || T3_FAILED=1
        T3_PID=""
        [ "$T3_FAILED" = 0 ] || [ -z "${T3_KEEP:-}" ] || echo "(kept:$(for _s in $T3_NAMES; do t3_at "$_s"; echo " $_s $W"; done))"
        t3_end
    done
    exit "$T3_FAILED"
}

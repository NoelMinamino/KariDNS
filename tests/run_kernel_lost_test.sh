#!/bin/sh
# run_kernel_lost_test.sh - kari_kernel_lost (tests/lib_proc.sh): the verdict that lets a test with a one-try client ask a silent query once more (CI flake row 104).
#
# A loopback datagram, query or reply, passes the host's netisr IP queue (net.inet.ip.intr_queue_maxlen 256) and is dropped there without a word when another
# test floods it.  The verdict is "lost in the kernel" only when net.inet.ip.intr_queue_drops grew since the snapshot of the try and the server counts no
# drop of its own (karictl ipcstats ipc.dropped.total=0); every other silence stays a failure.  sysctl and karictl are stubs here, so that every case is exact.
. "$(dirname "$0")/lib_proc.sh"
set -u
T=$(mktemp -d "${TMPDIR:-/tmp}/karidns_klost.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
FAILS=0
check() {   # check WANT NAME DIR [KARICTL]: WANT is 0 (lost in the kernel) or 1
    if [ -n "${4:-}" ]; then kari_kernel_lost "$3" "$4"; else kari_kernel_lost "$3"; fi
    rc=$?
    if [ "$rc" = "$1" ]; then echo "  [ OK ] $2"; else echo "  [FAIL] $2: status $rc, want $1"; FAILS=$((FAILS + 1)); fi
}
# the host's counter now: SYSCTL_NOW (a function shadows sysctl(8) in this shell, as the library calls it)
sysctl() { [ "$SYSCTL_NOW" = none ] && return 1; echo "$SYSCTL_NOW"; }
mkctl() {   # mkctl FILE LINE...: a karictl whose ipcstats prints the lines
    f=$1; shift
    { echo '#!/bin/sh'; echo '[ "$1" = ipcstats ] || exit 2'; for l in "$@"; do echo "echo '$l'"; done; } > "$f"
    chmod 755 "$f"
}
snap() { mkdir -p "$T/$1"; [ -z "$2" ] || echo "$2" > "$T/$1/iqd"; }

echo "=== kari_kernel_lost ==="
snap quiet 5;      SYSCTL_NOW=5;  check 1 "the queue dropped nothing during the try: not the kernel's" "$T/quiet"
snap grew 5;       SYSCTL_NOW=9;  check 0 "the queue dropped during the try, no karictl: lost in the kernel" "$T/grew"
mkctl "$T/ctl0" 'ipc.router.client.dropped_full=0' 'ipc.dropped.total=0' 'ipcworker.0.queries=7'
check 0 "the queue dropped and the server counts no drop (ipc.dropped.total=0): lost in the kernel" "$T/grew" "$T/ctl0"
mkctl "$T/ctl2" 'ipc.dropped.total=2'
check 1 "the queue dropped but the server counted 2 drops: the server's, not the kernel's" "$T/grew" "$T/ctl2"
mkctl "$T/ctlnone" 'ipcworker.0.queries=7'
check 1 "the queue dropped, karictl names no ipc.dropped.total: not decided, so not the kernel's" "$T/grew" "$T/ctlnone"
check 1 "the queue dropped, karictl does not exist: not decided, so not the kernel's" "$T/grew" "$T/nope"
echo 2 > "$T/grew/ipcd"
check 0 "the queue dropped, the server had counted its 2 drops before the try: lost in the kernel" "$T/grew" "$T/ctl2"
check 1 "the queue dropped, the server counts another number than before the try: not the kernel's" "$T/grew" "$T/ctl0"
: > "$T/grew/ipcd"
check 1 "the queue dropped, the server's number before the try is not known and is not 0 now: not decided" "$T/grew" "$T/ctl2"
rm "$T/grew/ipcd"
snap nosnap "";    SYSCTL_NOW=9;  check 1 "no snapshot of the counter: not decided" "$T/nosnap"
snap lower 9;      SYSCTL_NOW=5;  check 1 "the counter went down (a reboot): not the kernel's" "$T/lower"
snap nosysctl 5;   SYSCTL_NOW=none; check 1 "the host has no such counter (not FreeBSD): never" "$T/nosysctl"
snap junk x;       SYSCTL_NOW=9;  check 1 "a snapshot that is no number: not decided" "$T/junk"

# kari_dag_retry: a query stub that is silent on its first run (the counter in $T/runs) and answers on the second
echo "=== kari_dag_retry ==="
cat > "$T/q.sh" <<'QEOF'
#!/bin/sh
n=$(cat "$QDIR/runs" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$QDIR/runs"
if [ "$n" -le "${SILENT:-1}" ]; then echo ";; communications error to 127.0.0.1#53: timed out"; echo ";; no servers could be reached"; exit 9; fi
echo "status: NOERROR"; exit 0
QEOF
chmod 755 "$T/q.sh"
QDIR=$T; export QDIR
retry_case() {   # retry_case NAME SILENT-RUNS SYSCTL-STEP WANT-RUNS WANT-OUT
    rm -f "$T/runs" "$T/kari_dr.$$/n"; SILENT=$2; export SILENT; SYSCTL_STEP=$3; SYSCTL_CNT=100; export SYSCTL_STEP SYSCTL_CNT
    out=$(kari_dag_retry "$T/q.sh" 2>/dev/null | tr '
' ' '); runs=$(cat "$T/runs")
    if [ "$runs" = "$4" ] && [ "$out" = "$5" ]; then echo "  [ OK ] $1"; else echo "  [FAIL] $1: runs $runs out '$out', want $4 '$5'"; FAILS=$((FAILS + 1)); fi
}
sysctl() { SYSCTL_CNT=$((SYSCTL_CNT + SYSCTL_STEP)); echo "$SYSCTL_CNT"; }
export TMPDIR=$T
retry_case "silent once while the queue dropped: asked again, answered" 1 5 2 "status: NOERROR "
retry_case "silent once, the queue quiet: not asked again, the silence is passed on" 1 0 1 ";; communications error to 127.0.0.1#53: timed out ;; no servers could be reached "
retry_case "silent twice while the queue dropped: one retry only, the silence is passed on" 2 5 2 ";; communications error to 127.0.0.1#53: timed out ;; no servers could be reached "
retry_case "answered at once: one run" 0 5 1 "status: NOERROR "

if [ "$FAILS" = 0 ]; then echo "[PASS] kari_kernel_lost"; exit 0; fi
echo "[FAIL] $FAILS case(s)"; exit 1

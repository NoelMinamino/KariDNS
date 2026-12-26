#!/bin/sh
# karidns-alert.sh - reads the log lines of karidns from syslogd and mails those with an error code that deserves it (docs/monitoring.md).
#
#   karidns-alert.sh [-t ADDRESS] [-x PROGRAM] [-w SECONDS] [-n COUNT]
#
# -t  who is mailed (root)
# -x  run PROGRAM CLASS CODE instead of mail(1); the line is on its standard input
# -w  one message per code in this time (3600); also the time in which a `repeat' code is counted
# -n  how often a `repeat' code must come within -w before a message is sent (3)
#
# Classes: now (act at once), today (act the same day), repeat (only when it comes again and again), none (never).  A code that is not
# listed here, such as one of a newer version, is `today'.
to=root
prog=""
window=3600
repeat=3
while getopts t:x:w:n: o; do
    case $o in t) to=$OPTARG ;; x) prog=$OPTARG ;; w) window=$OPTARG ;; n) repeat=$OPTARG ;; *) exit 64 ;; esac
done

# digits only: with "1h" the comparisons below fail and nothing would ever be sent
for v in "$window" "$repeat"; do
    case $v in ''|*[!0-9]*) echo "$0: -w and -n take a whole number, not '$v'" >&2; exit 64 ;; esac
done

classify() {
    case $1 in
        start.config|start.bind|start.control-socket|start.running|start.identity|start.directory|start.sandbox|\
        proc.died|proc.thread-lost|proc.restart.gave-up|zone.load.failed|zone.expired|db.queries.dropped|db.signer.stuck|store.delete-guard|\
        tls.cert.none|tls.listener.closed|tls.off|tls.link.broken|ctrl.alert|ctrl.socket|program.start) class=now ;;
        db.loader.stopped|store.damaged|xfr.failed|notify.failed|tls.link.lost|tls.proxy.stopped|ctrl.flood|ctrl.stopped|ctrl.link.broken|ctrl.link.lost|\
        ctl.auth|program.ended) class=repeat ;;
        conf.reload.restart-needed|proc.restart.scheduled|db.starting|tls.clients.limited|tls.transfers.limited) class=none ;;
        *) class=today ;;
    esac
}

while IFS= read -r line; do
    # The code stands right after the [Prefix] that follows "name[pid]: ".  Text from the network, such as a file or zone name, comes
    # later in a line and is never taken for a code.
    code=$(printf '%s\n' "$line" | sed -n 's/^[^][]*\[[0-9][0-9]*\]: \[[A-Za-z][A-Za-z ]*[0-9]*\] (\([a-z][a-z.-]*\)) .*/\1/p')
    [ -n "$code" ] || continue
    classify "$code"
    [ "$class" != none ] || continue
    # code is [a-z.-] only (the expression above), so v is a safe part of a variable name
    v=$(printf '%s' "$code" | tr '.-' '__')
    now=$(date +%s)
    if [ "$class" = repeat ]; then
        eval "first=\${first_$v:-0} n=\${n_$v:-0}"
        [ $((now - first)) -le "$window" ] || { first=$now; n=0; }
        n=$((n + 1))
        eval "first_$v=$first n_$v=$n"
        [ "$n" -ge "$repeat" ] || continue
    fi
    eval "sent=\${sent_$v:-0}"
    [ $((now - sent)) -ge "$window" ] || continue
    eval "sent_$v=$now"
    if [ -n "$prog" ]; then
        printf '%s\n' "$line" | "$prog" "$class" "$code"
    else
        printf '%s\n' "$line" | mail -s "karidns $class: $code" "$to"
    fi
done

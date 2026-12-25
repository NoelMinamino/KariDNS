#!/bin/sh
# karidns-probe.sh - check a DNS service from outside, for cron (docs/monitoring.md "Probing from outside").
#
#   karidns-probe.sh answer [-e VALUE] NAME TYPE SERVER...
#   karidns-probe.sh serial [-w SECONDS] ZONE SERVER...
#   karidns-probe.sh rrsig  [-W DAYS] [-C DAYS] NAME TYPE SERVER...
#   karidns-probe.sh cert   [-W DAYS] [-C DAYS] [-a CAFILE] -n TLSNAME -z ZONE SERVER...
#
# SERVER is an address, or address#port (port 53, for cert 853).  One line on standard output; the exit status is 0 (OK), 1 (warning),
# 2 (critical) or 3 (usage, or a program that is missing), as monitoring systems expect.  DAG and OPENSSL name the programs.
# cron's PATH does not have /usr/local/bin, where dag, karictl and openssl of a port are
PATH=$PATH:/usr/local/bin
DAG=${DAG:-dag}
OPENSSL=${OPENSSL:-openssl}
QOPTS="+time=3 +tries=2 +nohexdump"
status=0
msg=""

usage() {
    echo "UNKNOWN usage: see the head of $0" >&2
    exit 3
}
# number VALUE...: digits only ("7d" would compare wrong and end in an OK)
number() { for v in "$@"; do case $v in ''|*[!0-9]*) usage ;; esac; done; }
# worse LEVEL TEXT: keeps the worst level and collects the texts
worse() {
    [ "$1" -gt "$status" ] && status=$1
    msg="$msg${msg:+; }$2"
}
finish() {
    case $status in 0) word=OK ;; 1) word=WARNING ;; *) word=CRITICAL ;; esac
    printf '%s\n' "$word $msg"
    exit "$status"
}
# addr SERVER DEFAULT_PORT: sets A and P
addr() {
    case $1 in
        *'#'*) A=${1%'#'*}; P=${1##*'#'} ;;
        *) A=$1; P=$2 ;;
    esac
}
# ask SERVER NAME TYPE [OPTION...]: the header and the answer section in $out; false when there is no usable answer (worse() has the reason)
ask() {
    addr "$1" 53
    n=$2; t=$3
    shift 3
    # (+norec: the server is authoritative)
    out=$("$DAG" "@$A" -p "$P" "$n" "$t" $QOPTS +norec +noall +comments +answer "$@" 2>&1)
    case $out in
        *'status: NOERROR'*) ;;
        *'status: '*) s=${out#*status: }; worse 2 "$A $n $t: ${s%%,*}"; return 1 ;;
        *) worse 2 "$A $n $t: no answer"; return 1 ;;
    esac
    printf '%s\n' "$out" | grep -q '^;; flags:[a-z ]* aa[ ;]' || { worse 2 "$A $n $t: not authoritative"; return 1; }
    return 0
}
# rrs TYPE: the answer records of TYPE in $out
rrs() {
    printf '%s\n' "$out" | awk -v t="$1" '!/^;/ && $4 == toupper(t)'
}
# utc EPOCH: as an RRSIG writes a time (GNU date, then BSD date)
utc() {
    date -u -d "@$1" +%Y%m%d%H%M%S 2>/dev/null || date -u -r "$1" +%Y%m%d%H%M%S
}

[ $# -gt 0 ] || usage
command -v "$DAG" > /dev/null 2>&1 || { echo "UNKNOWN $DAG not found"; exit 3; }
mode=$1
shift
case $mode in
answer)
    want=""
    while getopts e: o; do case $o in e) want=$OPTARG ;; *) usage ;; esac; done
    shift $((OPTIND - 1))
    [ $# -ge 3 ] || usage
    name=$1 type=$2
    shift 2
    for s in "$@"; do
        ask "$s" "$name" "$type" || continue
        if [ -z "$(rrs "$type")" ]; then
            worse 2 "$A $name $type: no record in the answer"
        elif [ -n "$want" ] && ! rrs "$type" | WANT=$want awk '{ sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, ""); if ($0 == ENVIRON["WANT"]) f = 1 } END { exit !f }'; then
            worse 2 "$A $name $type: not the expected value"
        else
            worse 0 "$A $name $type"
        fi
    done
    ;;
serial)
    wait=0
    while getopts w: o; do case $o in w) wait=$OPTARG ;; *) usage ;; esac; done
    number "$wait"
    shift $((OPTIND - 1))
    [ $# -ge 2 ] || usage
    zone=$1
    shift
    # a change takes a moment to reach the secondaries: with -w the servers that differ are asked once more
    try=0
    while :; do
        status=0 msg="" first="" differ=0
        for s in "$@"; do
            ask "$s" "$zone" SOA || continue
            serial=$(rrs SOA | awk 'NR == 1 { print $7 }')
            [ -n "$serial" ] || { worse 2 "$A $zone: no SOA"; continue; }
            worse 0 "$A serial $serial"
            [ -n "$first" ] || first=$serial
            [ "$serial" = "$first" ] || differ=1
        done
        [ "$differ" = 1 ] && worse 2 "the serials differ"
        [ "$status" = 0 ] || [ "$try" = 1 ] || [ "$wait" = 0 ] && break
        try=1
        sleep "$wait"
    done
    ;;
rrsig)
    warn=7 crit=3
    while getopts W:C: o; do case $o in W) warn=$OPTARG ;; C) crit=$OPTARG ;; *) usage ;; esac; done
    number "$warn" "$crit"
    shift $((OPTIND - 1))
    [ $# -ge 3 ] || usage
    name=$1 type=$2
    shift 2
    now=$(date +%s)
    wcut=$(utc $((now + warn * 86400)))
    ccut=$(utc $((now + crit * 86400)))
    ncut=$(utc "$now")
    [ -n "$wcut" ] && [ -n "$ccut" ] && [ -n "$ncut" ] || { echo "UNKNOWN date(1) failed"; exit 3; }
    for s in "$@"; do
        ask "$s" "$name" "$type" +dnssec || continue
        # the signature that ends first of those over TYPE: name ttl class RRSIG covered alg labels ttl expiration inception ...
        # and the latest inception of them
        exp=$(rrs RRSIG | awk -v t="$type" '$5 == toupper(t) { if (min == "" || $9 < min) min = $9; if ($10 > max) max = $10 } END { if (min != "") print min, max }')
        inc=${exp#* } exp=${exp% *}
        if [ -z "$exp" ]; then worse 2 "$A $name $type: no RRSIG"
        elif [ "$inc" -gt "$ncut" ]; then worse 2 "$A $name $type: signature is NOT YET VALID, begins $inc"
        elif [ "$exp" -le "$ncut" ]; then worse 2 "$A $name $type: signature EXPIRED $exp"
        elif [ "$exp" -le "$ccut" ]; then worse 2 "$A $name $type: signature ends $exp, within $crit days"
        elif [ "$exp" -le "$wcut" ]; then worse 1 "$A $name $type: signature ends $exp, within $warn days"
        else worse 0 "$A $name $type: signature ends $exp"
        fi
    done
    ;;
cert)
    warn=21 crit=7 ca="" tlsname="" zone=""
    while getopts W:C:a:n:z: o; do
        case $o in W) warn=$OPTARG ;; C) crit=$OPTARG ;; a) ca=$OPTARG ;; n) tlsname=$OPTARG ;; z) zone=$OPTARG ;; *) usage ;; esac
    done
    shift $((OPTIND - 1))
    [ $# -ge 1 ] && [ -n "$tlsname" ] && [ -n "$zone" ] || usage
    number "$warn" "$crit"
    command -v "$OPENSSL" > /dev/null 2>&1 || { echo "UNKNOWN $OPENSSL not found"; exit 3; }
    tlsopt="+tls-ca${ca:+=$ca}"
    for s in "$@"; do
        addr "$s" 853
        case $A in *:*) target="[$A]:$P" ;; *) target="$A:$P" ;; esac
        # (s_client waits without end for a server that takes the connection and says nothing)
        cert=$(timeout 10 "$OPENSSL" s_client -connect "$target" -servername "$tlsname" -alpn dot < /dev/null 2> /dev/null |
               "$OPENSSL" x509 2> /dev/null)
        [ -n "$cert" ] || { worse 2 "$A port $P: no certificate (no TLS connection)"; continue; }
        end=$(printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -enddate)
        end=${end#notAfter=}
        if ! printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -checkend 0 > /dev/null; then
            worse 2 "$A port $P: certificate EXPIRED $end"
            continue
        fi
        # the chain, the name and a DNS answer over TLS, as a strict client asks
        out=$("$DAG" "@$A" -p "$P" "$zone" SOA $QOPTS "$tlsopt" "+tls-hostname=$tlsname" +noall +comments 2>&1)
        case $out in
            *'status: NOERROR'*) ;;
            *) worse 2 "$A port $P: the query over TLS with a checked certificate failed"; continue ;;
        esac
        if ! printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -checkend $((crit * 86400)) > /dev/null; then
            worse 2 "$A port $P: certificate ends $end, within $crit days"
        elif ! printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -checkend $((warn * 86400)) > /dev/null; then
            worse 1 "$A port $P: certificate ends $end, within $warn days"
        else
            worse 0 "$A port $P: certificate ends $end"
        fi
    done
    ;;
*) usage ;;
esac
finish

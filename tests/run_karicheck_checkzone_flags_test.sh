#!/bin/sh
# karicheck zone / zones: the options of BIND's named-checkzone (-k -m -M -n -r -S -T -W -i -l -q).
#   1. the command line: values, joined letters, `--`, the errors (exit status 2, a message, nothing checked), --json
#   2. what each option does, on karicheck alone
#   3. the options over the check-* options and max-zone-ttl of a configuration, for `zones <conf>` and `zone <domain> <conf>`; an option changes its
#      own check only: with any other option the output and the exit status stay the same
#   4. the same command lines given to named-checkzone 9.20 (SKIP without it): the exit status and the set of findings are the same.  Both tools
#      run with `-i local` or stricter there, so that no DNS question is asked; -i full is tested in tests/test_coverage_sweep_tools.c.
# Usage: sh tests/run_karicheck_checkzone_flags_test.sh      KC=./karicheck-asan runs it with another binary
. "$(cd "$(dirname "$0")" && pwd)/lib_proc.sh"
KC=${KC:-./karicheck}
[ -x "$KC" ] || kari_make karicheck || exit 1
NCZ=${NCZ:-named-checkzone}
W=$(mktemp -d "${TMPDIR:-/tmp}/karicheck_flags.$$.XXXXXX") || exit 1
chmod 755 "$W"              # (run by root, karicheck parses as nobody)
trap 'rm -rf "$W"' EXIT
trap 'exit 1' HUP INT TERM
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL: $1"; [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/        /' | head -20; }

# zone NAME 'lines': the header of ex.test and the lines
zone() {
    printf '$ORIGIN ex.test.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n%s\n' "$2" > "$W/$1.zone"
}
# run ARGS...: karicheck with them; OUT, RC
run() { OUT=$("$KC" "$@" 2>&1 < /dev/null); RC=$?; }
# expect LABEL STATUS PATTERN|! ARGS...: the exit status, and a line that matches PATTERN (`!PATTERN`: no such line)
expect() {
    _l=$1 _x=$2 _p=$3; shift 3
    run "$@"
    if [ "$RC" -ne "$_x" ]; then bad "$_l: exit status $RC, expected $_x" "$OUT"; return; fi
    case $_p in
        !*) if printf '%s\n' "$OUT" | grep -Eq -- "${_p#!}"; then bad "$_l: unexpected ${_p#!}" "$OUT"; return; fi ;;
        *) if ! printf '%s\n' "$OUT" | grep -Eq -- "$_p"; then bad "$_l: no line matches $_p" "$OUT"; return; fi ;;
    esac
    ok "$_l"
}

zone good 'www IN A 192.0.2.2'
zone names 'bad_name A 192.0.2.7
*.ok_ A 192.0.2.7
* A 192.0.2.8
x._spf A 192.0.2.9
x._SPF_verify.y AAAA 2001:db8::9
_spf A 192.0.2.9
gc._msdcs A 192.0.2.9
gc._msdcs AAAA 2001:db8::1
@ MX 10 mail_x.other.
_s._tcp SRV 0 0 1 bad_t.other.
p PTR a_b1.other.
rp RP a_b.c_d.other. .
rp2 RP a_b\.c.d.other. .
rp3 RP a\032b.d.other. .
mi MINFO x_1.y_1.other. x_2.y.z.other.
mi2 MINFO x_1.y.other. x_2.y.z_2.other.
af AFSDB 1 a_b2.other.
rt RT 1 a_b3.other.
sv HTTPS 1 a_b4.other.
sv0 HTTPS 0 a_b5.other.
sub NS n_s.other.
-lead A 192.0.2.1
trail- A 192.0.2.1
mb_x MB mail.other.
a_ TXT x
b_ CNAME c_.other.'
sed 's/ns1 hostmaster/ns1 host_master.a_b.other./' "$W/good.zone" > "$W/soa.zone"
sed 's/ns1 hostmaster/n_s.other. host_master/' "$W/good.zone" > "$W/soa2.zone"
zone mx 'a MX 10 192.0.2.1
b MX 10 192.0.2.2.
c MX 10 2001:db8::3
c2 MX 10 2001:db8::4.
$ORIGIN deep.ex.test.
f MX 10 192.0.2.5
$ORIGIN ex.test.
g MX 10 192.0.2
h MX 10 1.2.3.4.5
e MX 10 .'
zone mxip 'b MX 10 192.0.2.2.'
zone mxnone 'd MX 10 mail'
zone alias 'c CNAME ns1
@ MX 10 c
dn DNAME other.test.
@ MX 20 x.dn
*.w CNAME ns1
@ MX 30 q.w
*.v A 192.0.2.3
@ MX 40 q.v
@ MX 45 q.ent.v
@ MX 50 ent
a.ent A 192.0.2.4
@ MX 60 x.a.ent
cut NS ns1
@ MX 70 cut
@ MX 80 below.cut
@ MX 90 .
@ MX 95 c.other.
_a._tcp SRV 0 0 1 c
_b._tcp SRV 0 0 1 x.dn
_c._tcp SRV 0 0 1 nope
_d._tcp SRV 0 0 1 .
_e._tcp SRV 0 0 1 q.v
mx.cut MX 10 c'
zone mxalias 'c CNAME ns1
@ MX 10 c'
zone srvalias 'c CNAME ns1
_a._tcp SRV 0 0 1 c'
zone ns 'sub NS 192.0.2.1.
sub2 NS 192.0.2.2
sub3 NS 2001:db8::3'
zone nsapex '@ NS 192.0.2.1'
zone same 'a A 192.0.2.5
a A 192.0.2.5
b TXT "x"
b TXT "x"
c MX 10 NS1
c MX 10 ns1
d LP 10 NS1
d LP 10 ns1
d LP 10 Ns1
d2 LP 11 NS1
d2 LP 10 ns1
e SRV 0 0 1 NS1
e SRV 0 0 1 ns1
f HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAQ== a.other. NS1
f HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAQ== a.other. ns1
h IPSECKEY 10 3 2 NS1 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
h IPSECKEY 10 3 2 ns1 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
h2 IPSECKEY 10 1 2 192.0.2.3 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
i AMTRELAY 10 0 3 NS1
i AMTRELAY 10 0 3 ns1
i2 AMTRELAY 10 0 1 192.0.2.3
j HTTPS 1 NS1
j HTTPS 1 ns1
k RP NS1 .
k RP ns1 .'
zone samensec 'g NSEC NS1 A
g NSEC ns1 A'
zone spf 'a SPF "v=spf1 -all"
b SPF "v=spf1 -all"
b TXT "v=spf1 -all"
c SPF "x"
c TXT "x"
d SPF "v=spf1 -all"
d TXT "v=spf1x"
e SPF "v=spf1"
e TXT "v=sp" "f1"
f SPF "v=spf1"
f TXT "V=SPF1 -all"
g TXT "v=spf1 -all"
h SPF "v=spf1"
h TXT "other"
h TXT "v=spf1"
sub NS ns1
x.sub SPF "v=spf1"'
zone wild 'a.*.b A 192.0.2.1
*.b2 A 192.0.2.1
*.*.b3 A 192.0.2.1
sub NS ns1
a.*.sub A 192.0.2.1
x.* TXT x
x.a* TXT x'
zone glue 's1 NS ns.s1
s2 NS ns.s1
s3 NS ns.s4
s4 NS ns1
s4 NS ns.s4
s5 NS nowhere
s6 NS q.w
*.w A 192.0.2.9
s7 NS ns.s7
ns.s7 AAAA 2001:db8::7
@ MX 10 nosuch
@ MX 20 h.s4'
zone sibling 's3 NS ns.s4
s4 NS ns1'
zone ds 'ds DS 1 8 2 0000000000000000000000000000000000000000000000000000000000000001
cut NS ns1
cut DS 1 8 2 0000000000000000000000000000000000000000000000000000000000000002
x.cut DS 1 8 2 0000000000000000000000000000000000000000000000000000000000000003'
zone apexns '@ NS nowhere'
# gen "OCTETS" NAME...: RDATA in the RFC 3597 form: the octets (hex), then the names in wire form; the hex digits in tokens of four octets
gen() {
    perl -e 'my $h = lc shift; for my $n (@ARGV) { $h .= unpack("H*", pack("C/a*", $_)) for split /\./, $n; $h .= "00" }
        printf "\\# %d %s", length($h) / 2, join(" ", $h =~ /(.{1,8})/g)' "$@"
}
zone gmx "c CNAME ns1
@ MX $(gen 000a c.ex.test)
*.w CNAME ns1
@ MX $(gen 0014 x.w.ex.test)
@ MX $(gen 001e nosuch.ex.test)
@ MX $(gen 0028 mail.other)
@ MX $(gen 0032 '')
cut NS ns1
mx.cut MX $(gen 000a c.ex.test)"
zone gmxalias "c CNAME ns1
@ MX $(gen 000a c.ex.test)"
zone gsrv "c CNAME ns1
_a._tcp SRV $(gen 000000000001 c.ex.test)
_b._tcp SRV $(gen 000000000001 nosuch.ex.test)
_c._tcp SRV $(gen 000000000001 '')"
# (named-checkzone reads no name in this form for -k, -m and -n: section 4 compares)
zone gip "a MX $(gen 000a 192.0.2.1)
b MX $(gen 000a mail.other)
s NS $(gen '' 192.0.2.2)"
zone gglue "s1 NS $(gen '' ns.s1.ex.test)
ns.s1 A $(gen C0000207)
s2 NS $(gen '' ns.s2.ex.test)
ns.s2 AAAA $(gen 20010db8000000000000000000000007)
s3 NS ns.s3
ns.s3 A $(gen C0000208)
s4 NS $(gen '' ns.s4.ex.test)
s5 NS $(gen '' ns.other)
@ MX $(gen 000a ns1.ex.test)"
zone gnames "p PTR a_b.other.
ns NS $(gen '' n_s.other)
mx MX $(gen 000a m_x.other)
sr SRV $(gen 000000000001 s_r.other)
af AFSDB $(gen 0001 a_f.other)
rt RT $(gen 0001 r_t.other)
rp RP $(gen '' a_b.c_d.other '')
mi MINFO $(gen '' x_1.y_1.other x_2.y.z.other)
sv HTTPS $(gen 0001 s_v.other)
sv0 HTTPS $(gen 0000 s_0.other)
ok MX $(gen 000a mail.other)"
# the signatures of one name are an RRset for each type they cover (the first one here has a low TTL)
SIGOF='8 3 300 20380101000000 20200101000000 1 ex.test. AAAA'
zone ttlsig "a 300 A 192.0.2.1
a 300 AAAA 2001:db8::1
a 60 RRSIG A $SIGOF
a 3600 RRSIG AAAA $SIGOF"
zone ttlsigsame "a 300 A 192.0.2.1
a 60 RRSIG A $SIGOF
a 3600 RRSIG A 8 3 300 20380101000000 20200101000000 2 ex.test. AAAA"
# SIG is a plain type, one RRset at its owner whatever it covers
zone ttlsigplain "a 300 A 192.0.2.1
a 60 SIG A $SIGOF
a 3600 SIG AAAA $SIGOF"
H=0123456789abcdefghijklmnopqrstuv
for t in KEY SIG NSEC3; do
    o=c
    case $t in
        KEY) d='256 3 8 AwEAAcbJ' ;;
        SIG) d="A $SIGOF" ;;
        NSEC3) d="1 0 0 - $H A"; o=$H ;;
    esac
    zone "cname$t" "$o CNAME a
$o $t $d
a A 192.0.2.1"
done
# data at and below a delegation, targets without an address, aliases by a wildcard: what the options look at in another way than karidns.conf
zone cut 'c CNAME ns1
*.w CNAME ns1
cut NS ns1
cut MX 10 c
mx.cut MX 20 c
_s.cut SRV 0 0 1 c
_t._tcp SRV 0 0 1 x.w
@ MX 30 x.w
g NS y.w'
zone cutmx 'c CNAME ns1
cut NS ns1
mx.cut MX 20 c'
zone mxundotted 'a MX 10 192.0.2.1'
zone ttl 'a 3600 A 192.0.2.1
b 60 A 192.0.2.1
b 7200 A 192.0.2.2
c 1800 A 192.0.2.1
c 60 A 192.0.2.2'

echo "[1] the command line"
expect "no option: the zone is valid" 0 "is valid" zone ex.test "$W/good.zone"
expect "every option at once" 0 "0 error\(s\), 0 warning\(s\)" zone -k fail -m fail -M fail -n fail -r fail -S fail -T warn -W warn -i local -l 300 ex.test "$W/good.zone"
expect "the letter and its value in one word" 1 "bad_name" zone -kfail ex.test "$W/names.zone"
expect "the last one of a kind counts" 0 "!check-names" zone -k fail -kignore ex.test "$W/names.zone"
expect "-- ends the options" 0 "is valid" zone -k warn -- ex.test "$W/good.zone"
OUT=$("$KC" zone -k fail ex.test - < "$W/names.zone" 2>&1); RC=$?
if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q "^\[ERROR\] A record owner 'bad_name"; then ok "standard input"; else bad "standard input: $RC" "$OUT"; fi
for o in k m M n r S; do
    for v in fail warn ignore; do expect "-$o $v" 0 "is valid" zone -$o $v ex.test "$W/good.zone"; done
done
for o in T W; do
    for v in warn ignore; do expect "-$o $v" 0 "is valid" zone -$o $v ex.test "$W/good.zone"; done
    expect "-$o has no fail" 2 "karicheck: invalid argument to -$o: 'fail' \(warn or ignore\)" zone -$o fail ex.test "$W/good.zone"
done
for v in full full-sibling local local-sibling none; do expect "-i $v" 0 "is valid" zone -i $v ex.test "$W/good.zone"; done
for o in k m M n r S T W i l; do
    expect "-$o with a value that is none of its own" 2 "^karicheck: invalid argument to -$o: 'bogus'" zone -$o bogus ex.test "$W/good.zone"
    expect "-$o without a value" 2 "^karicheck: -$o needs a value" zone -$o
done
expect "the values are case-sensitive" 2 "invalid argument to -k: 'FAIL'" zone -k FAIL ex.test "$W/good.zone"
for v in 1h -1 '' 4294967296 99999999999999999999 '300 ' 0x; do expect "-l '$v' is refused" 2 "invalid argument to -l" zone -l "$v" ex.test "$W/good.zone"; done
expect "an unknown option" 2 "^karicheck: unknown option '-Z' of zone" zone -Z ex.test "$W/good.zone"
expect "an option after the domain is not read as a file" 2 "'-k': the options of zone come before its other arguments" zone ex.test -k fail "$W/good.zone"
expect "an option after the file is not dropped" 2 "'-k': the options of zone come before its other arguments" zone ex.test "$W/good.zone" -k fail
expect "options and no domain" 2 "^Usage:" zone -k fail
expect "conf and db do not take them" 1 "!^karicheck: " conf -k
"$KC" zone -q -k bogus ex.test "$W/good.zone" > "$W/out" 2> "$W/err"; RC=$?
if [ $RC -eq 2 ] && [ ! -s "$W/out" ] && grep -q "invalid argument to -k" "$W/err"; then ok "-q does not hide a usage error (stderr)"; else bad "-q and a usage error: $RC" "$(cat "$W/err")"; fi
"$KC" --json zone -k bogus ex.test "$W/good.zone" > "$W/out" 2> "$W/err"; RC=$?
if [ $RC -eq 2 ] && [ ! -s "$W/err" ] && grep -q '"code": "usage.option"' "$W/out"; then ok "--json: a bad value is usage.option"; else bad "--json and a bad value: $RC" "$(cat "$W/out" "$W/err")"; fi
expect "-q with --json is refused" 2 '"usage\.option".*-q cannot be used with --json' --json zone -q ex.test "$W/good.zone"
expect "--json: the severity is the one of the option" 1 '"severity": "error", "code": "zone.names.owner"' --json zone -k fail ex.test "$W/names.zone"

echo "[2] the options on karicheck alone"
for q in "0 -q" "1 -q -k fail" "1 -qk fail" "1 -qkfail" "1 -q -l 299"; do
    x=${q%% *}; a=${q#* }
    # shellcheck disable=SC2086
    expect "$a: exit status $x and no output" "$x" '!.' zone $a ex.test "$W/names.zone"
done
printf 'not a zone' > "$W/syntax.zone"
expect "-q: a syntax error, no output" 1 '!.' zone -q ex.test "$W/syntax.zone"
expect "-q: no such file, no output" 1 '!.' zone -q ex.test "$W/nosuch.zone"
expect "standalone, no option: a bad host name is a warning (named-checkzone -k warn)" 0 "^\[WARNING\] A record owner 'bad_name\.ex\.test\.' is not a valid host name" zone ex.test "$W/names.zone"
expect "standalone, no -M: an MX target that is a CNAME stays an error" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target 'c\.ex\.test\.'" zone ex.test "$W/mxalias.zone"
expect "-M warn (the default of named-checkzone)" 0 "^\[WARNING\] MX record 'ex\.test\.' points to CNAME target" zone -M warn ex.test "$W/mxalias.zone"
expect "-M ignore" 0 "!CNAME" zone -M ignore ex.test "$W/mxalias.zone"
expect "-S fail" 1 "^\[ERROR\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target" zone -S fail ex.test "$W/srvalias.zone"
expect "-r fail" 1 "^\[ERROR\] 'd\.ex\.test\.' LP has semantically identical records" zone -r fail ex.test "$W/same.zone"
expect "-r: the same record twice is one record" 0 "!duplicate|'a\.ex|'b\.ex" zone -r warn ex.test "$W/same.zone"
expect "no -i: a DS that is at no delegation is not reported, as before" 0 "!not at a delegation point" zone ex.test "$W/ds.zone"
expect "-i local: it is an error (named-checkzone)" 1 "^\[ERROR\] DS record 'ds\.ex\.test\.' is not at a delegation point" zone -i local ex.test "$W/ds.zone"
expect "-i none: the apex NS target still needs an address" 1 "^\[ERROR\] NS target 'nowhere\.ex\.test\.' of the apex" zone -i none ex.test "$W/apexns.zone"
expect "-l 300 names the first record above it" 1 "^\[ERROR\] Zone 'ex\.test\.': 'a\.ex\.test\.' A has TTL 3600, which exceeds the maximum TTL 300 \(-l\)" zone -l 300 ex.test "$W/ttl.zone"
expect "-l: the first TTL of an RRset counts" 0 "is valid" zone -l 3600 ex.test "$W/ttl.zone"
expect "-l: the signatures of another type are an RRset of their own" 1 "'a\.ex\.test\.' RRSIG has TTL 3600, which exceeds the maximum TTL 300" zone -l 300 ex.test "$W/ttlsig.zone"
expect "-l: two signatures of one type are one RRset" 0 "!\(-l\)" zone -l 300 ex.test "$W/ttlsigsame.zone"
expect "-l: SIG is one RRset, whatever it covers" 0 "!\(-l\)" zone -l 300 ex.test "$W/ttlsigplain.zone"
expect "-l 0: no limit" 0 "is valid" zone -l 0 ex.test "$W/ttl.zone"
expect "-l 0x12c is 300" 1 "maximum TTL 300 " zone -l 0x12c ex.test "$W/ttl.zone"

echo "[3] the options over a configuration"
conf() { # conf FILE ZONE OPTIONS
    printf 'options { %s };\nzone "ex.test" { type master; file "%s/%s.zone"; };\n' "$3" "$W" "$2" > "$W/$1.conf"
}
# both LABEL STATUS PATTERN CONF OPTIONS...: `zones` and `zone <domain>` over the configuration
both() {
    _bl=$1 _bs=$2 _bp=$3 _bc=$4; shift 4
    expect "zones: $_bl" "$_bs" "$_bp" zones "$@" "$W/$_bc.conf"
    expect "zone <domain> <conf>: $_bl" "$_bs" "$_bp" zone "$@" ex.test "$W/$_bc.conf"
}
conf plain names ''
expect "zones, no option: check-names is off as before" 0 "!check-names" zones "$W/plain.conf"
expect "zone <domain> <conf>, no option: the same" 0 "!check-names" zone ex.test "$W/plain.conf"
expect "zones -k fail" 1 "^\[ERROR\] A record owner 'bad_name\.ex\.test\.'" zones -k fail "$W/plain.conf"
expect "zone -k warn <domain> <conf>" 0 "^\[WARNING\] A record owner 'bad_name\.ex\.test\.'" zone -k warn ex.test "$W/plain.conf"
conf names names 'check-names primary fail;'
expect "-k ignore over check-names fail" 0 "!check-names" zones -k ignore "$W/names.conf"
expect "another option leaves check-names fail alone" 1 "^\[ERROR\] A record owner 'bad_name" zones -m warn "$W/names.conf"
conf dup same 'check-dup-records fail;'
expect "check-dup-records fail: the same record twice" 1 "duplicate rdata" zones "$W/dup.conf"
expect "-r warn takes its place" 0 "^\[WARNING\] 'd\.ex\.test\.' LP has semantically" zones -r warn "$W/dup.conf"
conf dupw same 'check-dup-records warn;'
expect "-r warn: no finding of check-dup-records" 0 "!duplicate rdata" zones -r warn "$W/dupw.conf"
conf glue glue 'check-integrity no;'
expect "check-integrity no" 0 "!In-bailiwick" zones "$W/glue.conf"
conf noint alias 'check-integrity no;'
expect "check-integrity no: an MX target that is a CNAME is an error" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target 'c\.ex\.test\.'" zones "$W/noint.conf"
expect "... and another option does not change that" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target 'c\.ex\.test\.'" zones -k ignore "$W/noint.conf"
expect "... nor bring the addresses back" 1 "!In-bailiwick" zones -k ignore "$W/noint.conf"
expect "-i local over check-integrity no" 0 "In-bailiwick NS target 'ns\.s1\.ex\.test\.'" zones -i local "$W/glue.conf"
conf ns ns ''
both "no option: an NS target that is an address is not reported" 0 "!has the IP address" ns
both "-n fail" 1 "^\[ERROR\] NS record 'sub\.ex\.test\.' has the IP address '192\.0\.2\.1'" ns -n fail
both "-n warn, without the final dot" 0 "^\[WARNING\] NS record 'sub2\.ex\.test\.' has the IP address '192\.0\.2\.2'" ns -n warn
conf mxc mxalias 'check-mx-cname fail;'
both "check-mx-cname fail" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target" mxc
both "-M warn over check-mx-cname fail" 0 "^\[WARNING\] MX record 'ex\.test\.' points to CNAME target" mxc -M warn
both "-M ignore over check-mx-cname fail" 0 "!CNAME" mxc -M ignore
conf mxi mxalias 'check-mx-cname ignore;'
both "-M fail over check-mx-cname ignore" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target" mxi -M fail
conf srvc srvalias 'check-srv-cname ignore;'
both "check-srv-cname ignore" 0 "!CNAME" srvc
both "-S fail over check-srv-cname ignore" 1 "^\[ERROR\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target" srvc -S fail
conf srvf srvalias 'check-srv-cname fail;'
both "-S warn over check-srv-cname fail" 0 "^\[WARNING\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target" srvf -S warn
conf spf spf ''
both "no option: no SPF check" 0 "!has an SPF record" spf
both "-T warn" 0 "^\[WARNING\] 'a\.ex\.test\.' has an SPF record" spf -T warn
conf wild wild 'check-wildcard yes;'
both "check-wildcard yes" 0 "^\[WARNING\] ownername 'x\.\*\.ex\.test\.' contains a non-terminal wildcard" wild
both "-W ignore over check-wildcard yes" 0 "!non-terminal" wild -W ignore
conf nowild wild ''
both "-W warn without check-wildcard" 0 "^\[WARNING\] ownername 'x\.\*\.ex\.test\.' contains a non-terminal wildcard" nowild -W warn
conf mxf mxnone 'check-mx warn;'
both "-m fail: an MX target of the zone without an address is an error" 1 "^\[ERROR\] In-bailiwick MX target 'mail\.ex\.test\.' has no A/AAAA" mxf -m fail
expect "--json: -T is zone.spf.no-txt" 0 '"severity": "warning", "code": "zone.spf.no-txt"' --json zones -T warn "$W/spf.conf"
expect "--json: -n is zone.ns.address" 1 '"severity": "error", "code": "zone.ns.address"' --json zones -n fail "$W/ns.conf"

# isolated CONF STATUS "OPTION VALUE"...: with each of these options, which find nothing in the zone, everything is as without an option
isolated() {
    _c=$1 _x=$2; shift 2
    for _w in zones zone; do
        _dom=; [ $_w = zones ] || _dom=ex.test
        # shellcheck disable=SC2086
        run "$_w" $_dom "$W/$_c.conf"; _plain=$OUT
        if [ "$RC" -ne "$_x" ]; then bad "$_c.conf, $_w: exit status $RC, expected $_x" "$OUT"; continue; fi
        for _o in "$@"; do
            # shellcheck disable=SC2086
            run "$_w" $_o $_dom "$W/$_c.conf"
            if [ "$RC" -eq "$_x" ] && [ "$OUT" = "$_plain" ]; then ok "$_c.conf, $_w: $_o changes nothing (exit status $RC)"
            else printf '%s\n' "$_plain" > "$W/plain.txt"; bad "$_c.conf, $_w: $_o: exit status $RC, $_x without it" "$(printf '%s\n' "$OUT" | diff "$W/plain.txt" -)"; fi
        done
    done
}
conf isoname soa 'check-names primary fail;'
isolated isoname 0 "-m warn" "-m fail" "-M warn" "-n warn" "-n fail" "-r warn" "-S warn" "-T warn" "-W warn" "-i local" "-i none"
conf isonames names 'check-names primary fail;'
isolated isonames 1 "-m warn" "-M warn" "-n warn" "-r warn" "-S warn" "-T warn" "-W warn" "-i local"
conf isomx mxnone 'check-mx fail;'
isolated isomx 0 "-k warn" "-k fail" "-M warn" "-M fail" "-n warn" "-r warn" "-S warn" "-T warn" "-W warn" "-i local"
conf isocutmx cutmx ''
isolated isocutmx 1 "-k warn" "-n warn" "-r warn" "-S warn" "-S fail" "-T warn" "-W warn"
conf isocut cut 'check-srv-cname fail; check-mx-cname fail;'
isolated isocut 1 "-k ignore" "-n warn" "-r warn" "-T warn" "-W warn"
conf isoundotted mxundotted 'check-mx fail;'
isolated isoundotted 0 "-k warn" "-M warn" "-n fail" "-r warn" "-S warn" "-T warn" "-W warn" "-i local"
expect "-M leaves the SRV records below a delegation to check-srv-cname" 1 "^\[ERROR\] SRV record '_s\.cut\.ex\.test\.' points to CNAME target" zones -M warn "$W/isocut.conf"
expect "-S leaves the MX records below a delegation to check-mx-cname" 1 "^\[ERROR\] MX record 'mx\.cut\.ex\.test\.' points to CNAME target" zones -S warn "$W/isocut.conf"

# the target of a record in the RFC 3597 form is followed as that of a text record (not its length or its hex digits)
conf gmx gmxalias ''
both "MX \\#: a target that is a CNAME" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target 'c\.ex\.test\.'" gmx
both "MX \\#, -M fail" 1 "^\[ERROR\] MX record 'ex\.test\.' points to CNAME target 'c\.ex\.test\.'" gmx -M fail
both "MX \\#, -M ignore" 0 "!CNAME" gmx -M ignore
conf gsrv gsrv ''
both "SRV \\#, -S fail" 1 "^\[ERROR\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target 'c\.ex\.test\.'" gsrv -S fail
both "SRV \\#: a target without an address" 0 "^\[WARNING\] In-bailiwick SRV target 'nosuch\.ex\.test\.' has no A/AAAA" gsrv
conf gglue gglue ''
both "A, AAAA and NS \\#: glue is not occluded" 0 "!occluded|'ns\.s[123]\." gglue
both "NS \\#: a delegation without glue" 0 "^\[WARNING\] In-bailiwick NS target 'ns\.s4\.ex\.test\.' of delegation 's4\.ex\.test\.' lacks" gglue -i local

printf 'Zex.test:ns1.ex.test.:h.ex.test.:1:7200:3600:1209600:300:300\n&ex.test::ns1.ex.test.:300\n+ns1.ex.test:192.0.2.1:300\nCc.ex.test:ns1.ex.test.:300\n:_a._tcp.ex.test:33:\\000\\000\\000\\000\\000\\001\\001c\\002ex\\004test\\000:300\n' > "$W/tiny.data"
printf 'zone "ex.test" { type master; file "%s/tiny.data"; file-format tinydns; };\n' "$W" > "$W/tiny.conf"
both "an SRV record of a tinydns ':' line" 0 "^\[WARNING\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target 'c\.ex\.test\.'" tiny
both "... with -S fail" 1 "^\[ERROR\] SRV record '_a\._tcp\.ex\.test\.' points to CNAME target 'c\.ex\.test\.'" tiny -S fail
conf ttl ttl 'max-zone-ttl 300;'
expect "max-zone-ttl 300" 1 "max-zone-ttl 300" zones "$W/ttl.conf"
expect "-l 0 over max-zone-ttl" 0 "is valid" zones -l 0 "$W/ttl.conf"
expect "-q zones" 1 '!.' zones -q "$W/ttl.conf"

echo "[4] against named-checkzone"
if ! command -v "$NCZ" > /dev/null 2>&1; then
    echo "  SKIP: named-checkzone is not installed"
elif ! "$NCZ" -v 2>/dev/null | grep -q '^9\.20\.'; then
    echo "  SKIP: named-checkzone $("$NCZ" -v 2>/dev/null) is not 9.20"
else
    # the findings of either tool as "kind name" lines: the texts differ, what is found must not
    cat > "$W/norm.pl" <<'EOF'
use strict; use warnings;
my %s; my $load = 0;
while (<STDIN>) {
    s/^zone ex\.test\/IN: //;
    $load = 1 if /loading from master file .* failed/;
    # named-checkzone
    if (/: (\S+): bad owner name \(check-names\)/) { $s{"names-owner $1"} = 1 }
    elsif (/(?:warning: |near ')(.*?)\.?(?:'|): bad name \(check-names\)/) { $s{"names-target $1"} = 1 }
    elsif (/'([^']+?)\.?': MX is an address/) { $s{"mx-ip $1"} = 1 }
    elsif (/NS record '([^']+?)\.?' appears to be an address/) { $s{"ns-ip $1"} = 1 }
    elsif (/\/(MX|SRV) '([^']+)' is (?:a CNAME|below a DNAME)/) { $s{"alias-$1 $2"} = 1 }
    elsif (/\/(?:MX|SRV) '([^']+)' has no address records/) { $s{"no-address $1"} = 1 }
    elsif (/NS '([^']+)' has no (?:REQUIRED GLUE |SIBLING GLUE |)address records/) { $s{"no-glue $1"} = 1 }
    elsif (/^(\S+)\/(\S+) has semantically identical records/) { $s{"same $1 $2"} = 1 }
    elsif (/^'([^']+)' found type SPF record/) { $s{"spf $1"} = 1 }
    elsif (/ownername '([^']+)' contains an non-terminal wildcard/) { $s{"wildcard $1"} = 1 }
    elsif (/^DS not at delegation point \((\S+)\)/) { $s{"ds $1"} = 1 }
    # karicheck
    elsif (/record owner '([^']+)\.' is not a valid host name/) { $s{"names-owner $1"} = 1 }
    elsif (/the name '([^']+)\.' is not a valid (?:host|mailbox) name/) { $s{"names-target $1"} = 1 }
    elsif (/^\[\w+\] (MX|NS) record '[^']+' has the IP address '([^']+)'/) { $s{lc($1) . "-ip $2"} = 1 }
    elsif (/^\[\w+\] (MX|SRV) record '[^']+' points to (?:CNAME target )?'([^']+)\.'/) { $s{"alias-$1 $2"} = 1 }
    elsif (/In-bailiwick (?:MX|SRV) target '([^']+)\.' has no/) { $s{"no-address $1"} = 1 }
    elsif (/NS target '([^']+)\.' of (?:delegation|the apex)/) { $s{"no-glue $1"} = 1 }
    elsif (/'([^']+)\.' (\S+) has semantically identical records/) { $s{"same $1 $2"} = 1 }
    elsif (/'([^']+)\.' has an SPF record/) { $s{"spf $1"} = 1 }
    elsif (/ownername '([^']+)\.' contains a non-terminal wildcard/) { $s{"wildcard $1"} = 1 }
    elsif (/DS record '([^']+)\.' is not at a delegation/) { $s{"ds $1"} = 1 }
}
# a zone that BIND does not load is not looked at any further: only what its parser finds can be compared
print "PARSER-ONLY\n" if $load;
print map { "$_\n" } sort keys %s;
EOF
    # same LABEL ZONE ARGS...
    same() {
        _z=$1; shift
        "$NCZ" "$@" ex.test "$W/$_z.zone" > "$W/b.raw" 2>&1; _bx=$?
        "$KC" zone "$@" ex.test "$W/$_z.zone" > "$W/k.raw" 2>&1; _kx=$?
        perl "$W/norm.pl" < "$W/b.raw" > "$W/b.txt"
        perl "$W/norm.pl" < "$W/k.raw" > "$W/k.txt"
        if [ "$(head -1 "$W/b.txt")" = PARSER-ONLY ]; then
            grep -E '^(names-|mx-ip|ns-ip|wildcard)' "$W/b.txt" > "$W/b2.txt"; mv "$W/b2.txt" "$W/b.txt"
            grep -E '^(names-|mx-ip|ns-ip|wildcard)' "$W/k.txt" > "$W/k2.txt"; mv "$W/k2.txt" "$W/k.txt"
        fi
        if [ $_bx -eq $_kx ] && cmp -s "$W/b.txt" "$W/k.txt"; then
            ok "$_z: $* (exit status $_kx, $(($(wc -l < "$W/k.txt"))) findings)"
        else
            bad "$_z: $*: exit status $_kx, named-checkzone $_bx; findings (- named-checkzone, + karicheck)" "$(diff -u "$W/b.txt" "$W/k.txt" | sed '1,2d'; tail -5 "$W/b.raw")"
        fi
    }
    for m in fail warn ignore; do
        same names -i local -k $m
        same soa -i local -k $m
        same soa2 -i local -k $m
        same mx -i local -M warn -k ignore -m $m
        same mxip -i none -m $m
        same mxnone -i local -m $m
        same alias -i local -M $m -S warn
        same alias -i local -M warn -S $m
        same mxalias -i local -M $m
        same mxalias -i none -M $m
        same srvalias -i local -S $m
        same ns -i local -k ignore -n $m
        same nsapex -i local -n $m
        same same -i local -r $m
        same samensec -i local -r $m
        same mxnone -i local -k $m -m $m -M $m -n $m -r $m -S $m
        same gmx -i local -M $m -S warn
        same gmx -i local -M warn -m $m
        same gmxalias -i local -M $m
        same gsrv -i local -S $m
        same gip -i local -k ignore -m $m
        same gip -i local -k ignore -n $m
        same gnames -i local -k $m
    done
    same names -i local
    same ns -i local
    for m in warn ignore; do
        same spf -i local -T $m
        same wild -i local -k ignore -W $m
        same wild -i local -W $m
    done
    same spf -i none
    for m in local local-sibling none; do
        same glue -i $m
        same gglue -i $m
        same sibling -i $m
        same ds -i $m
        same apexns -i $m
        same alias -M warn -i $m
    done
    for v in 0 299 300 1799 1800 3599 3600 7200 0x12c 010 +300 1h; do
        if [ "$v" = 1h ]; then
            "$NCZ" -l 1h ex.test "$W/ttl.zone" > /dev/null 2>&1; b=$?; run zone -l 1h ex.test "$W/ttl.zone"
            if [ $b -eq 1 ] && [ "$RC" -eq 2 ]; then ok "-l 1h: both refuse a TTL with a unit"; else bad "-l 1h: $RC, named-checkzone $b" "$OUT"; fi
        else same ttl -i local -l $v; fi
    done
    for v in 59 60 300 3599 3600; do
        same ttlsig -i local -l $v
        same ttlsigsame -i local -l $v
    done
    # SIG as a plain type, and what may share the owner of a CNAME: changed in 9.20.32
    if "$NCZ" -v 2>/dev/null | perl -ne 'exit(/^9\.20\.(\d+)/ && $1 >= 32 ? 0 : 1)'; then
        for t in KEY SIG NSEC3; do same "cname$t" -i local; done
        for v in 59 60 300 3599 3600; do same ttlsigplain -i local -l $v; done
    else
        echo "  SKIP: CNAME beside KEY, SIG and NSEC3, -l with SIG (needs named-checkzone 9.20.32)"
    fi
    for a in "-q -k warn" "-q -k fail" "-qk fail" "-qkfail"; do
        # shellcheck disable=SC2086
        b=$("$NCZ" $a -i local ex.test "$W/names.zone" 2>&1); bx=$?
        # shellcheck disable=SC2086
        run zone $a -i local ex.test "$W/names.zone"
        if [ $bx -eq "$RC" ] && [ -z "$b" ] && [ -z "$OUT" ]; then ok "$a: exit status $RC, both print nothing"; else bad "$a: $RC, named-checkzone $bx" "$OUT$b"; fi
    done
    for o in k m M n r S T i; do
        "$NCZ" -$o bogus ex.test "$W/good.zone" > /dev/null 2>&1; b=$?; run zone -$o bogus ex.test "$W/good.zone"
        if [ $b -eq 1 ] && [ "$RC" -eq 2 ]; then ok "-$o bogus: refused by both"; else bad "-$o bogus: $RC, named-checkzone $b" "$OUT"; fi
    done
fi

echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

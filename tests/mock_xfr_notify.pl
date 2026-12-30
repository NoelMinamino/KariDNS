#!/usr/bin/env perl
# Zone transfer / NOTIFY helper for the phase 10 tests (core Perl modules only).
#
#   notify-sink  --port P --log FILE [--answer-after N]
#       UDP listener on 127.0.0.1:P. Logs one line per NOTIFY:
#       "NOTIFY n=<count> id=<id> qname=<name> tsig=<0|1> from=<addr>:<port>".
#       Answers (QR AA, NOERROR, question copied) only from the (N+1)-th packet on;
#       N = -1 (default) never answers.
#   xfr-primary  --port P --zone Z --mode M [--serial S] [--log FILE]
#       TCP primary for Z on 127.0.0.1:P. Modes:
#         ok           AXFR/IXFR answered with a full zone (SOA, www A, SOA)
#         refused      every request answered REFUSED
#         notimp-ixfr  IXFR answered NOTIMP, AXFR answered with the zone
#         formerr-ixfr IXFR answered FORMERR, AXFR answered with the zone
#         badid        zone sent with a different message ID
#         badqr        zone sent with QR=0
#         badq         zone sent with another QNAME in the question
#         stall        the first message of the zone (SOA, www A) and then nothing: the secondary has to give up (max-transfer-idle-in)
#         drip         the first message and then one more A record a second, never the closing SOA (max-transfer-time-in)
#         nid          the zone with "h NID 10 0014:4fff:ff20:ee64" (10 octets, RFC 6742 2.1.1) besides www A
#         badnid       the same NID with RDATA of 9 octets: the secondary refuses the transfer
#         ptrnames     the zone with RRSIG, NSEC, SVCB, HTTPS, HIP, IPSECKEY, TALINK, DSYNC, AMTRELAY, A6, NAPTR whose RDATA names are compression pointers
#         hold         the serial is read from the file DIR/serial (--state DIR) at each request; an IXFR request whose serial is not below it gets the one
#                      SOA; while DIR/hold exists a transfer stops after its first message ("HELD serial=<n>" in the log) and goes on when the file is gone
#         missing      the zone that is asked for (any name), its serial from DIR/serial as in hold: an IXFR deletes www A 192.0.2.80, gone A and gone2 A, which
#                      no version has, and adds www A 192.0.2.81; an AXFR of a serial above 10 has www A 192.0.2.81 and full A 192.0.2.99
#         repeat       a primary that holds and sends RRs twice (RFC 2181 section 5 knows them once), any zone, its serial from DIR/serial as in hold.  AXFR: twice
#                      www A 192.0.2.80, twice the MX of the apex (the letter case of its name differs), other A 192.0.2.9.  IXFR to an even serial: adds www A 192.0.2.80, which is
#                      there, and twice new A 192.0.2.81; to an odd one: deletes www A 192.0.2.80 twice
#         cname        any zone, its serial from DIR/serial as in hold: www A 192.0.2.80, and from serial 11 on also www CNAME good, which the secondary must refuse (RFC 1034 3.6.2); an
#                      IXFR from serial 10 adds the CNAME; at 12 and above the CNAME stands alone (an IXFR to it is answered with the whole zone)
#       Logs "REQ qtype=<n>" per request.
#   xfr-rdata  --port P [--log FILE]
#       Primary on 127.0.0.1:P, UDP and TCP, for any zone <case>.<rest>: an SOA query is answered with the SOA (UDP or TCP, the refresh of a
#       secondary), an AXFR / IXFR with SOA, NS, ns1 A, the RR of the RDATA case <case> (rdata-cases; at t.<zone>, or at the case's owner; "@": the apex),
#       SOA.  Logs "SENT zone=<zone> case=<case>" per transfer.
#   rdata-cases
#       Prints the RDATA cases of BIND 9.20's decoders (fromwire_*() of lib/dns/rdata, dig 9.20.30 / named-checkzone 9.20.31 measured) and of its NSEC3 zone
#       rules (zone.c check_nsec3param()), one per line: "<case> <type> <ok|err> <hex> <owner label>"; tests/run_rdata_bind_parity_test.sh runs them through every path
#   update  --port P --zone Z --name CASE
#       Sends one UPDATE (RFC 2136) over UDP to 127.0.0.1:P that adds the RR of the RDATA case to zone Z (no prerequisite), and prints
#       "UPDATE rcode=<n>" (or "UPDATE none")
#   notify  --port P --name N
#       Sends one NOTIFY (RFC 1996) to 127.0.0.1:P, again every second until it is answered (--timeout tries), and prints "NOTIFY rcode=<n>" or "NOTIFY none"
#   probe  --port P --name N --qtype T [--serial S] [--edns] [--udp] [--nosoa]
#       Sends one query (TCP unless --udp) and prints one line per message:
#       "MSG id=.. qr=.. opcode=.. aa=.. tc=.. rcode=.. qd=.. an=.. ns=.. ar=.. opt=0|1 soa=<serials>"
use strict;
use warnings;
use IO::Socket::INET;
use Getopt::Long;

my $cmd = shift @ARGV // '';
my %o = (port => 0, log => '', 'answer-after' => -1, zone => 'xfr.test', mode => 'ok',
         serial => 0, name => '', qtype => 'SOA', edns => 0, udp => 0, nosoa => 0, timeout => 5, state => '');
GetOptions(\%o, 'port=i', 'log=s', 'answer-after=i', 'zone=s', 'mode=s', 'serial=i',
           'name=s', 'qtype=s', 'edns', 'udp', 'nosoa', 'timeout=i', 'state=s') or die "bad options\n";
$| = 1;

my %TYPES = (A => 1, NS => 2, SOA => 6, AXFR => 252, IXFR => 251, OPT => 41, TSIG => 250);

# The RDATA cases: [name, type, verdict of BIND 9.20 (ok: loaded, err: refused), RDATA in hex, owner label (default "t")].  Each is a rule of a
# fromwire_*() function of BIND 9.20.30 (lib/dns/rdata) that KariDNS took the other way before (TLSA / SMIMEA hash sizes and the SVCB values of
# keys 8 / 9 it refused, the minimum sizes, gateway types, bit maps, ranges, regexps and NSEC3 owners it took)
my @RDATA_CASES = (
    ['tlsa-mt1-1', 52, 'ok', '03010100'], ['smimea-mt2-1', 53, 'ok', '03010200'], ['tlsa-3', 52, 'err', '030101'],
    ['svcb-key8-val', 64, 'ok', '000100' . '00080001' . '78'], ['svcb-key9-dup', 64, 'ok', '000100' . '00090004' . '001d001d'],
    ['svcb-key65535', 64, 'ok', '000100' . 'ffff0001' . '78'],
    ['cert-6', 37, 'ok', '000100010801'], ['cert-5', 37, 'err', '0001000108'],
    ['uri-5', 256, 'ok', '0001000178'], ['uri-4', 256, 'err', '00010001'],
    ['ipsk-gw0-key', 45, 'ok', '0a000201'], ['ipsk-gw0-nokey', 45, 'err', '0a0002'], ['ipsk-gw1-short', 45, 'err', '0a0102c0000226'],
    ['ipsk-gw3-nokey', 45, 'err', '0a0302' . '00'], ['ipsk-gw4', 45, 'err', '0a040201'],
    ['x25-4', 19, 'ok', '0431323334'], ['x25-3', 19, 'err', '03313233'], ['x25-alpha', 19, 'err', '0431326134'],
    ['atma-e164', 34, 'ok', '013132'], ['atma-1', 34, 'err', '01'], ['atma-e164-alpha', 34, 'err', '013161'],
    ['sink-3', 40, 'ok', '010000'], ['sink-2', 40, 'err', '0100'],
    ['doa-10', 259, 'ok', '00' x 10], ['doa-9', 259, 'err', '00' x 9], ['doa-media-past', 259, 'err', '00' x 9 . '05' . '6161'],
    ['eid-0', 31, 'err', ''], ['nimloc-0', 32, 'err', ''], ['nsap-0', 22, 'err', ''], ['dhcid-0', 49, 'err', ''],
    ['openpgpkey-0', 61, 'err', ''], ['hhit-0', 67, 'err', ''], ['brid-0', 68, 'err', ''], ['openpgpkey-1', 61, 'ok', '01'],
    ['wks-ok', 11, 'ok', 'c000020106' . '4001'], ['wks-trail0', 11, 'err', 'c000020106' . '4000'],
    ['loc-ok', 29, 'ok', '00331613' . '89170e10' . '70be15f0' . '00989a68'], ['loc-size', 29, 'err', '00a31613' . '89170e10' . '70be15f0' . '00989a68'],
    ['loc-lat', 29, 'err', '00331613' . 'ff170e10' . '70be15f0' . '00989a68'],
    ['nxt-ok', 30, 'ok', '016100' . '0040'], ['nxt-bit0', 30, 'err', '016100' . 'c0'], ['nxt-trail0', 30, 'err', '016100' . '4000'],
    ['naptr-ok', 35, 'ok', '0064000a' . '0175' . '07' . unpack('H*', 'E2U+sip') . '08' . unpack('H*', '!^.*$!x!') . '00'],
    ['naptr-badre', 35, 'err', '0064000a' . '0175' . '07' . unpack('H*', 'E2U+sip') . '09' . unpack('H*', '!^(.*$!x!') . '00'],
    ['nsec3-owner', 50, 'ok', '01000000' . '00' . '14' . ('00' x 20) . '000140', '2t7b4g4vsa5smi47k61mv5bv1a22bojr'],
    ['nsec3-badowner', 50, 'err', '01000000' . '00' . '14' . ('00' x 20) . '000140', 'zzzz'],
    ['dnskey-253-ptr', 48, 'err', '010003fd' . 'c00c'],
    # the NSEC3 zone rules of BIND 9.20 (zone.c check_nsec3param(), measured): an apex NSEC3PARAM of no supported hash algorithm (none of
    # algorithm 1 in the zone) is refused, "bad zone" for a transfer; Flags, iterations and the algorithm of an NSEC3 are taken
    ['n3p-alg2', 51, 'err', '0200000000', '@'], ['n3p-alg0', 51, 'err', '0000000000', '@'], ['n3p-alg245', 51, 'err', 'f500000000', '@'],
    ['n3p-flags1', 51, 'ok', '0101000000', '@'], ['n3p-it151', 51, 'ok', '0100009700', '@'], ['n3p-ok', 51, 'ok', '0100000000', '@'],
    ['n3-alg2', 50, 'ok', '02000000' . '00' . '14' . ('00' x 20) . '000140', '2t7b4g4vsa5smi47k61mv5bv1a22bojr'],
    ['n3-it151', 50, 'ok', '01000097' . '00' . '14' . ('00' x 20) . '000140', '2t7b4g4vsa5smi47k61mv5bv1a22bojr'],
);
my %RDATA_CASE = map { $_->[0] => $_ } @RDATA_CASES;
# the owner of the RR of a case in zone Z: <label>.Z, or Z itself for the owner label "@" (an apex RR such as NSEC3PARAM)
sub case_owner { my ($c, $z) = @_; my $l = $c->[4] // 't'; return $l eq '@' ? $z : "$l.$z"; }

sub enc_name {
    my ($n) = @_;
    $n =~ s/\.$//;
    my $w = '';
    $w .= chr(length $_) . $_ for grep { length } split /\./, $n;
    return $w . "\0";
}

# Returns (name, offset after the name); follows compression pointers.
sub dec_name {
    my ($p, $off) = @_;
    my @l; my $end; my $jumps = 0;
    while (1) {
        return (undef, undef) if $off >= length $p;
        my $c = ord substr($p, $off, 1);
        if (($c & 0xC0) == 0xC0) {
            return (undef, undef) if $off + 1 >= length $p || ++$jumps > 32;
            $end //= $off + 2;
            $off = (($c & 0x3F) << 8) | ord substr($p, $off + 1, 1);
            next;
        }
        if ($c == 0) { $end //= $off + 1; last; }
        push @l, substr($p, $off + 1, $c);
        $off += 1 + $c;
    }
    return ((@l ? join('.', @l) : '') . '.', $end);
}

sub logline {
    my ($s) = @_;
    return unless $o{log};
    open my $fh, '>>', $o{log} or die "$o{log}: $!";
    print $fh "$s\n";
    close $fh;
}

sub soa_rr {
    my ($zone, $serial) = @_;
    my $rd = enc_name("ns1.$zone") . enc_name("hostmaster.$zone") . pack('N5', $serial, 3600, 600, 86400, 60);
    return enc_name($zone) . pack('nnNn', 6, 1, 300, length $rd) . $rd;
}

sub a_rr {
    my ($name, $ip) = @_;
    return enc_name($name) . pack('nnNn', 1, 1, 300, 4) . pack('C4', split /\./, $ip);
}

sub read_tcp_msg {
    my ($s) = @_;
    my $len = '';
    while (length $len < 2) { my $r = sysread($s, $len, 2 - length $len, length $len); return undef unless $r; }
    my $n = unpack 'n', $len; my $buf = '';
    while (length $buf < $n) { my $r = sysread($s, $buf, $n - length $buf, length $buf); return undef unless $r; }
    return $buf;
}

sub send_tcp_msg { my ($s, $m) = @_; syswrite($s, pack('n', length $m) . $m); }
sub send_tcp_msg_ok { my ($s, $m) = @_; return defined syswrite($s, pack('n', length $m) . $m); }
$SIG{PIPE} = 'IGNORE';

if ($cmd eq 'notify-sink') {
    my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $o{port}, Proto => 'udp', ReuseAddr => 1)
        or die "bind: $!";
    logline("READY port=$o{port}");   # bound: the test waits for this line, not a fixed sleep
    my $count = 0;
    while (1) {
        my $from = $s->recv(my $p, 65535, 0);
        next unless defined $from && length $p >= 12;
        my ($id, $fl, $qd, $an, $ns, $ar) = unpack 'n6', $p;
        next if $fl & 0x8000;
        my ($qn, $qe) = dec_name($p, 12);
        next unless defined $qn;
        my $tsig = 0;
        # Walk to the additional section and look for TSIG (type 250).
        my $off = $qe + 4;
        for my $i (1 .. $an + $ns + $ar) {
            my ($rn, $re) = dec_name($p, $off); last unless defined $rn && $re + 10 <= length $p;
            my ($t, $c, $ttl, $rl) = unpack 'nnNn', substr($p, $re, 10);
            $tsig = 1 if $t == 250;
            $off = $re + 10 + $rl;
        }
        $count++;
        my ($port, $addr) = sockaddr_in($from);
        logline("NOTIFY n=$count id=$id qname=$qn tsig=$tsig from=" . inet_ntoa($addr) . ":$port");
        if ($o{'answer-after'} >= 0 && $count > $o{'answer-after'}) {
            my $resp = pack('n6', $id, 0x8000 | ($fl & 0x7800) | 0x0400, 1, 0, 0, 0) . substr($p, 12, $qe + 4 - 12);
            $s->send($resp, 0, $from);
        }
    }
} elsif ($cmd eq 'xfr-primary') {
    my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $o{port}, Proto => 'tcp',
                                  Listen => 8, ReuseAddr => 1) or die "listen: $!";
    logline("READY port=$o{port}");
    my $serial = $o{serial} || 10;
    while (my $c = $l->accept) {
        while (defined(my $q = read_tcp_msg($c))) {
            next if length $q < 12;
            my ($id) = unpack 'n', $q;
            my ($qn, $qe) = dec_name($q, 12);
            last unless defined $qn;
            my $qtype = unpack 'n', substr($q, $qe, 2);
            my $question = substr($q, 12, $qe + 4 - 12);
            logline("REQ qtype=$qtype expire=" . req_has_expire($q, $qe + 4));
            my $m = $o{mode};
            my $rcode = 0;
            $rcode = 5 if $m eq 'refused';
            $rcode = 4 if $m eq 'notimp-ixfr' && $qtype == 251;
            $rcode = 1 if $m eq 'formerr-ixfr' && $qtype == 251;
            if ($rcode) {
                send_tcp_msg($c, pack('n6', $id, 0x8000 | $rcode, 1, 0, 0, 0) . $question);
                next;
            }
            if ($m eq 'stall' || $m eq 'drip') {
                # a transfer that never ends: the first message (SOA, www A) and then nothing (stall) or one more A every second (drip).
                # The secondary has to give up on its own: max-transfer-idle-in (stall) or max-transfer-time-in (drip)
                send_tcp_msg($c, pack('n6', $id, 0x8400, 1, 2, 0, 0) . $question . soa_rr($o{zone}, $serial) . a_rr("www.$o{zone}", '192.0.2.80'));
                logline("STALL mode=$m t=" . time);
                if ($m eq 'stall') { sleep 3600; last; }
                for my $i (1 .. 3600) {
                    sleep 1;
                    last unless send_tcp_msg_ok($c, pack('n6', $id, 0x8400, 1, 1, 0, 0) . $question . a_rr("d$i.$o{zone}", '192.0.2.81'));
                }
                last;
            }
            if ($m eq 'hold') {
                open my $sf, '<', "$o{state}/serial" or die "$o{state}/serial: $!";
                chomp($serial = <$sf>);
                close $sf;
                my $head = pack('n6', $id, 0x8400, 1, 1, 0, 0) . $question . soa_rr($o{zone}, $serial);
                if ($qtype == 251) {
                    my ($sn, $se) = dec_name($q, $qe + 4);                  # the SOA in the authority section: the client's serial
                    (undef, $se) = dec_name($q, $se + 10);
                    (undef, $se) = dec_name($q, $se);
                    my $theirs = unpack 'N', substr($q, $se, 4);
                    if ($theirs >= $serial) { send_tcp_msg($c, $head); logline("SAME serial=$serial client=$theirs"); next; }
                }
                send_tcp_msg_ok($c, $head);
                if (-e "$o{state}/hold") {
                    logline("HELD serial=$serial");
                    select(undef, undef, undef, 0.05) while -e "$o{state}/hold";
                }
                send_tcp_msg_ok($c, pack('n6', $id, 0x8400, 1, 2, 0, 0) . $question . a_rr("www.$o{zone}", '192.0.2.80') . soa_rr($o{zone}, $serial));
                logline("SENT serial=$serial qtype=$qtype");
                next;
            }
            if ($m eq 'missing') {
                open my $sf, '<', "$o{state}/serial" or die "$o{state}/serial: $!";
                chomp($serial = <$sf>);
                close $sf;
                (my $z = $qn) =~ s/\.$//;
                my ($body, $an) = (soa_rr($z, $serial), 1);
                if ($qtype == 251) {
                    my ($sn, $se) = dec_name($q, $qe + 4);                  # the SOA in the authority section: the client's serial
                    (undef, $se) = dec_name($q, $se + 10);
                    (undef, $se) = dec_name($q, $se);
                    my $theirs = unpack 'N', substr($q, $se, 4);
                    if ($theirs < $serial) {
                        $body .= soa_rr($z, $theirs) . a_rr("gone.$z", '192.0.2.9') . a_rr("www.$z", '192.0.2.80') . a_rr("gone2.$z", '192.0.2.9');
                        $body .= soa_rr($z, $serial) . a_rr("www.$z", '192.0.2.81') . soa_rr($z, $serial);
                        $an = 8;
                    }
                } elsif ($serial <= 10) {
                    $body .= a_rr("www.$z", '192.0.2.80') . soa_rr($z, $serial);
                    $an = 3;
                } else {
                    $body .= a_rr("www.$z", '192.0.2.81') . a_rr("full.$z", '192.0.2.99') . soa_rr($z, $serial);
                    $an = 4;
                }
                send_tcp_msg($c, pack('n6', $id, 0x8400, 1, $an, 0, 0) . $question . $body);
                logline("SENT zone=$z qtype=$qtype serial=$serial");
                next;
            }
            if ($m eq 'cname') {
                open my $sf, '<', "$o{state}/serial" or die "$o{state}/serial: $!";
                chomp($serial = <$sf>);
                close $sf;
                (my $z = $qn) =~ s/\.$//;
                my $cn = do { my $rd = enc_name("good.$z"); enc_name("www.$z") . pack('nnNn', 5, 1, 300, length $rd) . $rd };
                my $ns = do { my $rd = enc_name("good.$z"); enc_name($z) . pack('nnNn', 2, 1, 300, length $rd) . $rd };
                my @rr = (soa_rr($z, $serial));
                my $theirs = 0;
                if ($qtype == 251) {
                    my ($sn, $se) = dec_name($q, $qe + 4);
                    (undef, $se) = dec_name($q, $se + 10);
                    (undef, $se) = dec_name($q, $se);
                    $theirs = unpack 'N', substr($q, $se, 4);
                }
                if ($theirs == 10 && $serial == 11) {
                    push @rr, soa_rr($z, 10), soa_rr($z, 11), $cn, $rr[0];
                } elsif (!$theirs || $theirs < $serial) {
                    push @rr, $ns, a_rr("good.$z", '192.0.2.9'), $serial < 12 ? a_rr("www.$z", '192.0.2.80') : (), $serial > 10 ? $cn : (), $rr[0];
                }
                send_tcp_msg($c, pack('n6', $id, 0x8400, 1, scalar @rr, 0, 0) . $question . join('', @rr));
                logline("SENT zone=$z qtype=$qtype serial=$serial" . ($theirs == 10 && $serial == 11 ? ' incremental' : ''));
                next;
            }
            if ($m eq 'repeat') {
                open my $sf, '<', "$o{state}/serial" or die "$o{state}/serial: $!";
                chomp($serial = <$sf>);
                close $sf;
                (my $z = $qn) =~ s/\.$//;
                my @www = (a_rr("www.$z", '192.0.2.80')) x 2;
                my @rr = (soa_rr($z, $serial));
                my $theirs = 0;
                if ($qtype == 251) {
                    my ($sn, $se) = dec_name($q, $qe + 4);                  # the SOA in the authority section: the client's serial
                    (undef, $se) = dec_name($q, $se + 10);
                    (undef, $se) = dec_name($q, $se);
                    $theirs = unpack 'N', substr($q, $se, 4);
                }
                if ($theirs && $theirs < $serial) {
                    push @rr, soa_rr($z, $theirs), $serial % 2 ? @www : (), soa_rr($z, $serial), $serial % 2 ? () : ($www[0], (a_rr("new.$z", '192.0.2.81')) x 2), $rr[0];
                } elsif (!$theirs) {
                    push @rr, @www, (map { my $rd = pack('n', 10) . enc_name("$_.$z"); enc_name($z) . pack('nnNn', 15, 1, 300, length $rd) . $rd } 'Mail', 'mail'),
                        a_rr("other.$z", '192.0.2.9'), $rr[0];
                }
                send_tcp_msg($c, pack('n6', $id, 0x8400, 1, scalar @rr, 0, 0) . $question . join('', @rr));
                logline("SENT zone=$z qtype=$qtype serial=$serial");
                next;
            }
            my $rid = $m eq 'badid' ? ($id ^ 0x5a5a) : $id;
            my $flags = $m eq 'badqr' ? 0x0400 : 0x8400;
            my $qsec = $m eq 'badq' ? enc_name("other.$o{zone}") . pack('nn', $qtype, 1) : $question;
            my $body = soa_rr($o{zone}, $serial) . a_rr("www.$o{zone}", '192.0.2.80');
            my $an = 3;
            if ($m eq 'nid' || $m eq 'badnid') {
                my $rd = pack('n', 10) . pack('H*', '00144fffff20ee64');
                $rd = substr($rd, 0, 9) if $m eq 'badnid';
                $body .= enc_name("h.$o{zone}") . pack('nnNn', 104, 1, 300, length $rd) . $rd;
                $an = 4;
            }
            if ($m eq 'ptrnames') {
                # every name in the RDATA is a pointer to the question name (offset 12): the sender MUST NOT compress them (RFC 4034 3.1.7, 4.1.1,
                # RFC 3597 4), BIND 9.20 reads them all the same (dns_message_parse(): DNS_DECOMPRESS_ALWAYS)
                my ($z, $P) = ($o{zone}, "\xc0\x0c");
                my @rr = (
                    ["www.$z", 46, pack('nCCNNNn', 1, 13, 3, 300, 0x7259f000, 0x5e0be100, 4660) . $P . "\x01\x02"],
                    ["www.$z", 47, $P . "\x00\x01\x40"],
                    ["svc.$z", 64, pack('n', 1) . $P . pack('nnn', 3, 2, 53)],
                    ["web.$z", 65, pack('n', 0) . $P],
                    ["h.$z", 55, pack('CCn', 1, 2, 1) . "\xaa\xbb" . $P],
                    ["ip.$z", 45, pack('CCC', 10, 3, 2) . $P . "\x01\x02\x03"],
                    ["tl.$z", 58, $P . $P],
                    ["d.$z", 66, pack('nCn', 59, 1, 5359) . $P],
                    ["am.$z", 260, pack('CC', 10, 3) . $P],
                    ["a6.$z", 38, pack('C', 64) . "\0\0\0\0\0\0\0\x01" . $P],
                    ["n.$z", 35, pack('nn', 1, 2) . "\x02a\x00" . "\x00" . "\x00" . $P],
                );
                $body .= enc_name($_->[0]) . pack('nnNn', $_->[1], 1, 300, length $_->[2]) . $_->[2] for @rr;
                $an += @rr;
            }
            $body .= soa_rr($o{zone}, $serial);
            send_tcp_msg($c, pack('n6', $rid, $flags, 1, $an, 0, 0) . $qsec . $body);
        }
        close $c;
    }
} elsif ($cmd eq 'xfr-rdata') {
    my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $o{port}, Proto => 'tcp', Listen => 8, ReuseAddr => 1) or die "listen: $!";
    my $u = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $o{port}, Proto => 'udp', ReuseAddr => 1) or die "udp: $!";
    logline("READY port=$o{port}");
    my $serial = $o{serial} || 10;
    # the answer to a query q: an SOA query gets the SOA, AXFR / IXFR the zone of the case
    my $answer = sub {
        my ($q) = @_;
        return undef if length $q < 12;
        my ($id, $qfl) = unpack 'nn', $q;
        return undef if $qfl & 0x8000;
        my ($qn, $qe) = dec_name($q, 12);
        return undef unless defined $qn && $qe + 4 <= length $q;
        my $qtype = unpack 'n', substr($q, $qe, 2);
        my $question = substr($q, 12, $qe + 4 - 12);
        (my $z = $qn) =~ s/\.$//;
        if ($qtype != 252 && $qtype != 251) {
            return pack('n6', $id, 0x8400, 1, $qtype == 6 ? 1 : 0, 0, 0) . $question . ($qtype == 6 ? soa_rr($z, $serial) : '');
        }
        my ($case) = $z =~ /^([^.]+)\./;
        my $rc = defined $case ? $RDATA_CASE{$case} : undef;
        my $ns = enc_name("ns1.$z");
        my $body = soa_rr($z, $serial) . enc_name($z) . pack('nnNn', 2, 1, 300, length $ns) . $ns . a_rr("ns1.$z", '192.0.2.53');
        my $an = 4;
        if ($rc) {
            my $rd = pack('H*', $rc->[3]);
            $body .= enc_name(case_owner($rc, $z)) . pack('nnNn', $rc->[1], 1, 300, length $rd) . $rd;
            $an++;
        }
        logline("SENT zone=$z case=" . ($case // '-'));
        return pack('n6', $id, 0x8400, 1, $an, 0, 0) . $question . $body . soa_rr($z, $serial);
    };
    while (1) {
        my $rin = '';
        vec($rin, fileno($l), 1) = 1;
        vec($rin, fileno($u), 1) = 1;
        next unless select(my $rout = $rin, undef, undef, undef) > 0;
        if (vec($rout, fileno($u), 1)) {
            my $from = $u->recv(my $p, 65535, 0);
            my $a = defined $from ? $answer->($p) : undef;
            $u->send($a, 0, $from) if defined $a;
        }
        if (vec($rout, fileno($l), 1)) {
            # one message per connection: the secondary keeps its end open after a transfer, and the mock serves the next one
            my $c = $l->accept or next;
            my $q = read_tcp_msg($c);
            my $a = defined $q ? $answer->($q) : undef;
            send_tcp_msg($c, $a) if defined $a;
            close $c;
        }
    }
} elsif ($cmd eq 'rdata-cases') {
    print "$_->[0] $_->[1] $_->[2] " . ($_->[3] eq '' ? '-' : $_->[3]) . " " . ($_->[4] // 't') . "\n" for @RDATA_CASES;
} elsif ($cmd eq 'update') {
    my $c = $RDATA_CASE{$o{name}} or die "no RDATA case $o{name}\n";
    my $rd = pack('H*', $c->[3]);
    my $id = int(rand(65535));
    # RFC 2136 2.2: the zone section (ZOCOUNT 1, type SOA), no prerequisite, one RR to add (CLASS IN, RFC 2136 2.5.1)
    my $m = pack('n6', $id, 0x2800, 1, 0, 1, 0) . enc_name($o{zone}) . pack('nn', 6, 1)
          . enc_name(case_owner($c, $o{zone})) . pack('nnNn', $c->[1], 1, 300, length $rd) . $rd;
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $o{port}, Proto => 'udp') or die "udp: $!";
    my $got = 'none';
    for (1 .. $o{timeout}) {
        $s->send($m);
        my $rin = ''; vec($rin, fileno($s), 1) = 1;
        next unless select($rin, undef, undef, 1);
        $s->recv(my $p, 65535);
        next unless defined $p && length $p >= 12 && unpack('n', $p) == $id;
        $got = 'rcode=' . (ord(substr($p, 3, 1)) & 15);
        last;
    }
    print "UPDATE $got\n";
} elsif ($cmd eq 'notify') {
    my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $o{port}, Proto => 'udp') or die "udp: $!";
    my $id = int(rand(65535));
    my $got = 'none';
    for (1 .. $o{timeout}) {
        $s->send(pack('n6', $id, 0x2400, 1, 0, 0, 0) . enc_name($o{name}) . pack('nn', 6, 1));
        my $rin = ''; vec($rin, fileno($s), 1) = 1;
        next unless select($rin, undef, undef, 1);
        $s->recv(my $p, 65535);
        next unless defined $p && length $p >= 12 && unpack('n', $p) == $id;
        $got = 'rcode=' . (ord(substr($p, 3, 1)) & 15);
        last;
    }
    print "NOTIFY $got\n";
} elsif ($cmd eq 'probe') {
    my $qtype = $TYPES{uc $o{qtype}} // $o{qtype};
    my $id = int(rand(65535));
    my $ns = ($qtype == 251 && !$o{nosoa}) ? 1 : 0;
    my $ar = $o{edns} ? 1 : 0;
    my $m = pack('n6', $id, 0, 1, 0, $ns, $ar) . enc_name($o{name}) . pack('nn', $qtype, 1);
    $m .= soa_rr($o{name}, $o{serial}) if $ns;
    $m .= "\0" . pack('nnNn', 41, 1232, 0, 0) if $ar;
    my @msgs;
    if ($o{udp}) {
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $o{port}, Proto => 'udp') or die "udp: $!";
        $s->send($m);
        my $rin = ''; vec($rin, fileno($s), 1) = 1;
        if (select($rin, undef, undef, $o{timeout})) { $s->recv(my $p, 65535); push @msgs, $p; }
    } else {
        my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $o{port}, Proto => 'tcp',
                                      Timeout => $o{timeout}) or die "tcp: $!";
        send_tcp_msg($s, $m);
        # Read until an error RCODE, the server closes, or 1 s without a further message.
        while (1) {
            my $rin = ''; vec($rin, fileno($s), 1) = 1;
            last unless select($rin, undef, undef, @msgs ? 1 : $o{timeout});
            my $p = read_tcp_msg($s); last unless defined $p;
            push @msgs, $p;
            my ($rid, $fl) = unpack 'nn', $p;
            last if ($fl & 0x000F) || ($qtype != 252 && $qtype != 251);
        }
    }
    for my $p (@msgs) {
        my ($rid, $fl, $qd, $an, $nsc, $arc) = unpack 'n6', $p;
        my $opt = 0;
        my @s = soa_serials($p, \$opt);
        printf "MSG id=%s qr=%d opcode=%d aa=%d tc=%d rcode=%d qd=%d an=%d ns=%d ar=%d opt=%d soa=%s\n",
            ($rid == $id ? 'match' : 'other'), ($fl >> 15) & 1, ($fl >> 11) & 15, ($fl >> 10) & 1, ($fl >> 9) & 1,
            $fl & 15, $qd, $an, $nsc, $arc, $opt, join(',', @s);
    }
    print "NOMSG\n" unless @msgs;
} else {
    die "usage: $0 notify-sink|xfr-primary|probe [options]\n";
}

# 1 when the OPT record of the request (after the question at offset $off, and its authority RRs) carries the EDNS EXPIRE option (RFC 7314), else 0
sub req_has_expire {
    my ($q, $off) = @_;
    my ($id, $fl, $qd, $an, $ns, $ar) = unpack 'n6', $q;
    for my $i (1 .. $an + $ns + $ar) {
        my ($n, $e) = dec_name($q, $off); return 0 unless defined $n && $e + 10 <= length $q;
        my ($t, $c, $ttl, $rl) = unpack 'nnNn', substr($q, $e, 10);
        if ($t == 41) {
            my $o = $e + 10; my $end = $o + $rl;
            while ($o + 4 <= $end && $o + 4 <= length $q) {
                my ($code, $len) = unpack 'nn', substr($q, $o, 4);
                return 1 if $code == 9;
                $o += 4 + $len;
            }
        }
        $off = $e + 10 + $rl;
    }
    return 0;
}

# SOA serials in the answer section; sets $$optref when an OPT is in the additional section.
sub soa_serials {
    my ($p, $optref) = @_;
    my ($id, $fl, $qd, $an, $ns, $ar) = unpack 'n6', $p;
    my $off = 12;
    for (1 .. $qd) { my ($n, $e) = dec_name($p, $off); return () unless defined $n; $off = $e + 4; }
    my @s;
    for my $i (1 .. $an + $ns + $ar) {
        my ($rn, $re) = dec_name($p, $off); last unless defined $rn && $re + 10 <= length $p;
        my ($t, $c, $ttl, $rl) = unpack 'nnNn', substr($p, $re, 10);
        if ($t == 6 && $i <= $an) {
            my ($m1, $e1) = dec_name($p, $re + 10); my ($m2, $e2) = dec_name($p, $e1);
            push @s, unpack('N', substr($p, $e2, 4)) if defined $e2;
        }
        $$optref = 1 if $optref && $t == 41 && $i > $an + $ns;
        $off = $re + 10 + $rl;
    }
    return @s;
}

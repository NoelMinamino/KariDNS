#!/usr/bin/env perl
# dag_tls_options_compare.pl DAG DIG CERT KEY [FULL|FEW]
#
# Which transport do dag and dig 9.20 choose for a list of +tls, +tls-*, +https, +http-plain and +tcp options, in every order?  Both run every single option and every pair of
# options, and a choice of longer lists (FULL or DAG_TLS_FULL=1: every list of three; FEW: the single options, type A), against a server here that says what came: UDP, TCP, TLS (with the ALPN: DoT or DoH, and the
# name in the SNI), HTTP, or nothing at all.  The same for AXFR, IXFR and ANY, which go over a stream by themselves.  Then the port: the same lists without -p, where the error of the refused connection names it (single options, and all that do not come to UDP).
# A dig that sends nothing and prints nothing is asked once more: a line says so, and more than 3 of them in a run are a failure.  dag is never asked twice.
# DAG_TLS_PORT: the port of the server, when it is outside the ephemeral ports of the host.
# Exit status 0: no difference; 1: differences (listed); 2: dig is not 9.20.  DIG "-" prints what dag does and compares nothing.
use strict;
use warnings;
use IO::Select;
use IO::Socket::INET;
use POSIX ();

my ($dag, $dig, $cert, $key, $full) = @ARGV;
die "usage: $0 DAG DIG CERT KEY [FULL]\n" unless defined $key;
my $few = ($full // '') eq 'FEW';
$full = 0 if $few;
$full = 1 if $ENV{DAG_TLS_FULL} && !$few;
if ($dig ne '-') {
    my $ver = `"$dig" -v 2>&1`;
    if ($ver !~ /DiG 9\.20\./) { print "dig is not 9.20 ($ver)\n"; exit 2; }
}

# The port of the server is not one that the kernel gives to a client.  dig binds its socket (SO_REUSEADDR, 0.0.0.0, port 0) before it connects, and FreeBSD may give it the port on which
# the server here listens at 127.0.0.1: dig is then connected to itself (127.0.0.1#P to 127.0.0.1#P), reads its own octets and never comes to the server.  With +tls it ends with status 0
# and prints nothing.  One TCP query in as many as there are ephemeral ports.
sub ephemeral {
    my ($lo, $hi);
    if (open my $h, '<', '/proc/sys/net/ipv4/ip_local_port_range') { ($lo, $hi) = split ' ', <$h> }
    else { my @v = map { `sysctl -n net.inet.ip.portrange.$_ 2>/dev/null` =~ /(\d+)/ ? $1 : () } qw(first last hifirst hilast); ($lo, $hi) = (sort { $a <=> $b } @v)[0, -1] if @v == 4 }
    return ($lo // 49152, $hi // 65535);
}
my ($lo, $hi) = ephemeral();
my ($tcp, $udp);
# (5000 to 6999: no port window of tests/lib_proc.sh; the last one is any port, for a host whose ephemeral ports are all there is)
for my $p ((grep { $_ < $lo || $_ > $hi } $ENV{DAG_TLS_PORT} || (), map { 5000 + int rand 2000 } 1 .. 200), 0) {   # one port for both
    $tcp = IO::Socket::INET->new(Listen => 32, LocalAddr => '127.0.0.1', LocalPort => $p, Proto => 'tcp', ReuseAddr => 1) or next;   # (ReuseAddr: the connections of a run before may be in TIME_WAIT)
    $udp = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $tcp->sockport, Proto => 'udp') and last;
}
die "no port\n" unless $udp;
my $port = $tcp->sockport;
print "NOTE: the server is on port $port, one of the ephemeral ports ($lo to $hi): a client can get it and talk to itself\n" if $port >= $lo && $port <= $hi;

sub hello {   # a TLS ClientHello: the ALPN and the SNI
    my $b = shift;
    my $alpn = $b =~ /\x03dot/ ? 'DoT' : $b =~ /\x02h2|\x08http\/1\.1/ ? 'DoH' : 'TLS';
    my $sni = $b =~ /\x00\x00..\x00(.)\x00\x00(.)([a-z0-9.-]+)/s && ord($2) + 3 == ord($1) ? substr($3, 0, ord $2) : '-';
    $alpn = "DoH" if $alpn eq "TLS";
    return "$alpn sni=$sni";
}

# runs PROGRAM ARGS; what the server saw first, and the output (for the message of a difference: %last)
my %last;
sub run {
    my @cmd = @_;
    pipe(my $r, my $w) or die "pipe: $!";
    my $pid = fork();
    die "fork: $!" unless defined $pid;
    if (!$pid) {
        close $r;
        open STDOUT, '>&', $w or POSIX::_exit(127);
        open STDERR, '>&', $w or POSIX::_exit(127);
        open STDIN, '<', '/dev/null';
        alarm 30;
        exec @cmd or POSIX::_exit(127);
    }
    close $w;
    my ($seen, $out) = ('', '');
    my $s = IO::Select->new($r, $tcp, $udp);
    my $ended = 0;   # (the program has ended: what still waits to be accepted is looked at, then it is over)
    while (my @f = $s->can_read($ended ? 0 : 30)) {
        for my $f (@f) {
            if ($f == $r) {
                my $n = sysread($r, my $b, 65536);
                if ($n) { $out .= $b } else { $ended = 1; $s->remove($r) }
            } elsif ($f == $udp) {
                my $from = $udp->recv(my $q, 4096);
                $seen ||= 'UDP';
                substr($q, 2, 1) = chr(ord(substr $q, 2, 1) | 0x80);   # (the query as its own answer)
                $udp->send($q, 0, $from);
            } else {
                my $c = $tcp->accept or next;
                my $b = '';
                my $cs = IO::Select->new($c);
                while (length($b) < 2 || (ord($b) == 22 && length($b) < 5 + unpack('x3n', $b . "\0" x 5))) {
                    last unless $cs->can_read(5) && sysread($c, $b, 65536, length $b);
                }
                $seen ||= !length $b ? 'TCP, nothing sent' : ord($b) == 22 ? hello($b) : $b =~ /^(?:PRI|GET|POST) / ? 'HTTP' : 'TCP';
                close $c;
            }
        }
    }
    close $r;
    waitpid($pid, 0);
    $last{$cmd[0]} = 'status ' . ($? >> 8) . ($? & 127 ? ', signal ' . ($? & 127) : '') . ": $out";
    return ($seen || 'nothing', $out);
}

# dag speaks HTTP/1.1 and names no protocol, dig HTTP/2: the one kind of ClientHello without "dot" is DoH in both
my @base = qw(-r @127.0.0.1 +tries=1 +time=2 +nocookie);
sub transport { my ($prog, $type, @o) = @_; return run($prog, @base, '-p', $port, @o, 'x.test', $type); }
sub default_port {   # (nobody listens there; when somebody does, the answer names the port too)
    my ($prog, undef, @o) = @_;
    my $out = (run($prog, @base, @o, 'x.test', 'A'))[1];
    return ($out =~ /127\.0\.0\.1#(\d+)/ ? $1 : 'none', $out);
}

my @opt = ('+tls', '+notls', '+tls-ca', "+tls-ca=$cert", '+notls-ca', '+tls-hostname=h.test', '+notls-hostname', "+tls-certfile=$cert", '+notls-certfile', "+tls-keyfile=$key", '+notls-keyfile',
           '+https', '+nohttps', '+http-plain', '+tcp', '+notcp');
my @lists = ([], map({ [$_] } @opt));
for my $a ($few ? () : @opt) { push @lists, [$a, $_] for @opt; }
if ($full) {
    for my $a (@opt) { for my $b (@opt) { push @lists, [$a, $b, $_] for @opt; } }
} elsif (!$few) {
    my $ck = ["+tls-certfile=$cert", "+tls-keyfile=$key"];
    push @lists, [@$ck, $_], [$_, @$ck] for @opt;
    push @lists, ['+tls-ca', '+notls', '+tls'], ['+tls-hostname=h.test', '+notls-ca', '+tls'], ['+tls-hostname=h.test', '+notls-ca', '+https'], ['+https', '+tls-ca', '+nohttps'],
        ['+tls-hostname=h.test', '+notls-hostname', '+tcp'], ['+notcp', '+tls-ca', '+tls-hostname=h.test'], ['+tls', '+tls-ca', '+notls'], ['+tls-ca', '+notls-ca', '+tls-ca'];
}

my ($n, $bad, $again) = (0, 0, 0);
for my $job (map { my $t = $_; map { [$t, $_] } @lists } $few ? 'A' : qw(A AXFR IXFR=1 ANY)) {
    my ($type, $l) = @$job;
    my $udp;
    for my $what (['transport', \&transport], ['port', \&default_port]) {
        next if $what->[0] eq 'port' && $type ne 'A';
        # a pair that comes to UDP in both: not asked for its port, which is 53 as for one option (a closed UDP port can take the whole time limit: the kernel limits its ICMP errors)
        next if $what->[0] eq 'port' && $udp && @$l > 1;
        my ($a) = $what->[1]->($dag, $type, @$l);
        my ($b, $said) = $dig eq '-' ? ($a, '-') : $what->[1]->($dig, $type, @$l);
        if ($b eq 'nothing' && $said !~ /\S/) {
            $again++;
            print 'AGAIN ', join(' ', @$l), " $type: dig sent nothing and printed nothing (", $last{$dig} =~ s/:.*//sr, "): asked once more\n";
            ($b) = $what->[1]->($dig, $type, @$l);
        }
        $udp = $a eq 'UDP' && $b eq 'UDP' if $what->[0] eq 'transport';
        $n++;
        (my $o = join(' ', @$l) || '(no option)') =~ s/=\/\S*\//=.../g;
        $o .= " $type" if $type ne 'A';
        print "$o: $what->[0]: $a\n" if $dig eq '-';
        next if $a eq $b;
        # known: in dig +http-plain stays in force when +https comes after it, and the query goes out in the clear; in dag the later one counts (docs/dag.md)
        next if $o =~ /\+http-plain\b.*\+https\b/ && $a =~ /^(?:DoH|443)/ && $b =~ /^(?:HTTP|80)$/;
        # known: with +notcp an AXFR without TLS or HTTP is UDP in dag (dig: TCP)
        next if $o =~ /\+notcp\b.* AXFR$/ && $a eq 'UDP' && $b eq 'TCP';
        $bad++;
        print "DIFF $what->[0], $o: dig $b, dag $a\n", map { "  $_: " . substr($last{$_} =~ s/\s+/ /gr, 0, 400) . "\n" } $dig, $dag;
    }
}
print "FAIL: dig sent nothing and printed nothing $again times, 3 are the limit\n" if $again > 3;
print "$n comparisons, $bad differences", $again ? ", dig asked again $again times" : '', "\n";
exit($bad || $again > 3 ? 1 : 0);

#!/usr/bin/perl
# deleg_client.pl - the questions and the checks of run_deleg_test.sh (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14).
#   deleg_client.pl zone ORIGIN                       print the test zone (every kind of delegation, below)
#   deleg_client.pl check HOST:PORT ORIGIN KIND [tcp] ask it: each name, QTYPE, DE and DO; KIND: unsigned, nsec, nsec3 or optout.  Prints the answers that are wrong, and "N questions, M wrong"
#   deleg_client.pl dump HOST:PORT < questions        "name type de do" lines (de, do: 0 or 1); prints the answers in a form that two servers can be compared in
#   deleg_client.pl questions ORIGIN                  the questions of `check`, for `dump`
#   deleg_client.pl ask HOST:PORT NAME TYPE DE DO [tcp] [no-edns] [mqtype=A,B] [size=N]   one question
#   deleg_client.pl mock PORT READY                   the servers for `dag +trace +deflag`: 127.0.0.1 a resolver and the root server, ::1 the server of every delegated name
# `check` compares with a model of the rules made from the records of the zone, and not from the server's code.
use strict;
use warnings;
use Digest::SHA qw(sha1);
use IO::Select;
use IO::Socket::INET;

my %type = (A => 1, NS => 2, CNAME => 5, SOA => 6, MX => 15, TXT => 16, AAAA => 28, SRV => 33, DNAME => 39, OPT => 41, DS => 43, RRSIG => 46, NSEC => 47, DNSKEY => 48, NSEC3 => 50, NSEC3PARAM => 51, DELEGPARAM => 54,
            DELEG => 61440, ANY => 255, P => 61568, D => 61696, O2 => 61441);      # P, D, O2: a type of the NS-Preserving, On-Demand and NS-Omitting range
my %text = reverse %type;
sub tnum { my $t = shift; return exists $type{$t} ? $type{$t} : $t =~ /^(?:TYPE)?(\d+)$/ ? $1 : die "type $t\n" }
sub ttext { my $t = shift; return $text{$t} || "TYPE$t" }

# ---- the wire
sub name_at {        # (message, offset): the name in lower case, the offset after it
    my ($m, $o) = @_;
    my ($n, $end, $jumps) = ('', undef, 0);
    while (1) {
        my $l = unpack('C', substr($m, $o, 1));
        if ($l >= 192) {
            $end = $o + 2 unless defined $end;
            die "a loop of pointers\n" if ++$jumps > 100;
            $o = unpack('n', substr($m, $o, 2)) & 0x3fff;
            next;
        }
        $o++;
        last if $l == 0;
        $n .= lc(substr($m, $o, $l)) . '.';
        $o += $l;
    }
    return ($n eq '' ? '.' : $n, defined $end ? $end : $o);
}
sub bitmap {
    my $b = shift;
    my @t;
    while (length $b) {
        my ($w, $l) = unpack('CC', $b);
        my @o = unpack('C*', substr($b, 2, $l));
        for my $i (0 .. $#o) { for (0 .. 7) { push @t, $w * 256 + $i * 8 + $_ if $o[$i] & (0x80 >> $_) } }
        $b = substr($b, 2 + $l);
    }
    return join ' ', map { ttext($_) } @t;
}
sub b32 { my $b = unpack('B*', shift); $b .= '0' while length($b) % 5; return join '', map { substr('0123456789abcdefghijklmnopqrstuv', oct("0b$_"), 1) } $b =~ /(.{5})/g }
sub rdata {
    my ($m, $t, $o, $len) = @_;
    return (name_at($m, $o))[0] if $t == 2 || $t == 5 || $t == 39;
    return unpack('n', substr($m, $o, 2)) . ' ' . (name_at($m, $o + 2))[0] if $t == 15;
    if ($t == 6) {
        my ($mname, $p) = name_at($m, $o);
        (my $rname, $p) = name_at($m, $p);
        return "$mname $rname " . join(' ', unpack('N5', substr($m, $p, 20)));
    }
    if ($t == 46) { my ($tc, $alg, $lab, $ottl) = unpack('nCCN', substr($m, $o, 8)); return ttext($tc) . " labels $lab ttl $ottl " . unpack('H*', substr($m, $o + $len - 6, 6)) }
    if ($t == 47) { my ($n, $p) = name_at($m, $o); return "$n " . bitmap(substr($m, $p, $o + $len - $p)) }
    if ($t == 50) {
        my ($alg, $fl, $it, $sl) = unpack('CCnC', substr($m, $o, 5));
        my $hl = unpack('C', substr($m, $o + 5 + $sl, 1));
        return "$alg $fl $it " . ($sl ? unpack('H*', substr($m, $o + 5, $sl)) : '-') . ' ' . b32(substr($m, $o + 6 + $sl, $hl)) . ' ' . bitmap(substr($m, $o + 6 + $sl + $hl, $len - 6 - $sl - $hl));
    }
    return unpack('H*', substr($m, $o, $len));
}
my $id = 0;
my %sock;
sub ask {            # ask(HOST:PORT, name, type, de, do, options): the message, parsed; undef: no answer
    my ($to, $qn, $qt, $de, $do, %o) = @_;
    $id = $id % 65535 + 1;
    my $opt = '';
    if (!$o{'no-edns'}) {
        my $rd = $o{mqtype} ? do { my @t = map { tnum($_) } split /,/, $o{mqtype}; pack('nn', $o{mqcode} || 20, 2 * @t) . pack('n*', @t) } : '';
        $opt = pack('CnnNn', 0, 41, $o{size} || 4096, ($do ? 0x8000 : 0) | ($de ? 0x2000 : 0) | ($o{version} || 0) << 16, length $rd) . $rd;
    }
    my $q = pack('n6', $id, ($o{opcode} || 0) << 11, 1, 0, 0, $opt ne '' ? 1 : 0) . join('', map { pack('C/a*', $_) } split /\./, $qn) . pack('Cnn', 0, tnum($qt), 1) . $opt;
    my $m;
    if ($o{tcp}) {
        my $c = IO::Socket::INET->new(PeerAddr => $to, Proto => 'tcp', Timeout => 5) or return undef;
        print $c pack('n/a*', $q);
        $c->flush;
        my $l;
        return undef unless (read($c, $l, 2) || 0) == 2 && (read($c, $m, unpack('n', $l)) || 0) == unpack('n', $l);
    } else {
        my $s = $sock{$to} ||= IO::Socket::INET->new(PeerAddr => $to, Proto => 'udp') || die "socket: $!\n";
        TRY: for (1 .. 3) {
            $s->send($q);
            while (IO::Select->new($s)->can_read(3)) {
                $s->recv($m, 65535);
                last TRY if length($m) >= 12 && unpack('n', $m) == $id;
                undef $m;
            }
        }
    }
    return undef unless defined $m;
    my (undef, $fl, $qd, @count) = unpack('n6', $m);
    my %r = (rcode => $fl & 15, aa => $fl >> 10 & 1, tc => $fl >> 9 & 1, sec => [[], [], []], len => length $m, order => ['', '', '']);
    my $p = 12;
    for (1 .. $qd) { (undef, $p) = name_at($m, $p); $p += 4; }
    for my $sec (0 .. 2) {
        for (1 .. $count[$sec]) {
            (my $n, $p) = name_at($m, $p);
            my ($t, $cl, $ttl, $len) = unpack('nnNn', substr($m, $p, 10));
            $p += 10;
            if ($t == 41) {
                $r{opt} = 1; $r{de} = $ttl >> 13 & 1; $r{do} = $ttl >> 15 & 1; $r{rcode} |= $ttl >> 20 & 0xff0;
                my $ob = substr($m, $p, $len);
                while (length $ob) {
                    my ($c, $l) = unpack('nn', $ob);
                    push @{$r{ede}}, unpack('n', substr($ob, 4, 2)) if $c == 15;
                    $r{mqtype} = join ',', map { ttext($_) } unpack('n*', substr($ob, 4, $l)) if $c == ($o{mqcode} || 20) + 1 || $c == ($o{mqcode} || 20);
                    $ob = substr($ob, 4 + $l);
                }
            } else {
                push @{$r{sec}[$sec]}, [$n, $t, $ttl, rdata($m, $t, $p, $len), unpack('H*', substr($m, $p, $len))];
            }
            $p += $len;
        }
    }
    die "octets left after the message\n" if $p != length $m;
    return \%r;
}
my %rc = (0 => 'NOERROR', 1 => 'FORMERR', 2 => 'SERVFAIL', 3 => 'NXDOMAIN', 4 => 'NOTIMP', 5 => 'REFUSED', 16 => 'BADVERS');
sub show {
    my $r = shift;
    return "  no answer\n" unless $r;
    my $s = '  ' . ($rc{$r->{rcode}} || $r->{rcode}) . ($r->{aa} ? ' aa' : '') . ($r->{tc} ? ' tc' : '') . ($r->{opt} ? ' opt' : '') . ($r->{do} ? ' do' : '') . ($r->{de} ? ' de' : '') . ($r->{ede} ? " ede @{$r->{ede}}" : '') .
        (defined $r->{mqtype} ? " mqtype $r->{mqtype}" : '') . "\n";
    for my $sec (0 .. 2) { $s .= join '', sort map { "  $sec $_->[0] $_->[2] " . ttext($_->[1]) . " $_->[3]\n" } @{$r->{sec}[$sec]} }
    return $s;
}

# ---- the zone: [relative owner, type, RDATA].  N, H and O: the same with NSEC, NSEC3 and NSEC3 with opt-out
my $G1 = 'A 192.0.2.';
my @zone = (
    ['@', 'NS', 'ns1'], ['ns1', 'A', '192.0.2.1'], ['host', 'A', '192.0.2.2'], ['host', 'TXT', '"x"'], ['mx', 'MX', '10 g.only'],
    ['ns', 'NS', 'ns1.ns'], ['ns1.ns', 'A', '192.0.2.11'], ['ns1.ns', 'AAAA', '2001:db8::11'], ['x.ns', 'DELEG', 'server-ipv4=192.0.2.12'], ['t.ns', 'TXT', '"hidden"'],
    ['nsds', 'NS', 'ns1.nsds'], ['ns1.nsds', 'A', '192.0.2.13'], ['nsds', 'DS', '12345 13 2 ' . 'ab' x 32],
    ['both', 'NS', 'ns1.both'], ['ns1.both', 'A', '192.0.2.14'], ['both', 'DELEG', 'server-ipv4=192.0.2.14 server-ipv6=2001:db8::14'], ['both', 'DELEG', 'server-name=ns2.example.net.,ns3.example.org.'],
    ['bothds', 'NS', 'ns1'], ['bothds', 'DELEG', 'server-ipv4=192.0.2.15'], ['bothds', 'DS', '12345 13 2 ' . 'cd' x 32],
    ['only', 'DELEG', 'server-ipv6=2001:db8::33'], ['only', 'DELEG', 'include-delegparam=cfg.example.org.'], ['only', 'TXT', '"hidden"'], ['a.only', 'A', '192.0.2.16'], ['*.only', 'TXT', '"hidden"'], ['g.only', 'A', '192.0.2.17'],
    ['n.only', 'NS', 'ns1'], ['c.only', 'CNAME', 'host'], ['d.only', 'DNAME', 'host'],
    ['onlyds', 'DELEG', 'server-ipv4=192.0.2.18'], ['onlyds', 'DS', '12345 13 2 ' . 'ef' x 32], ['a.onlyds', 'A', '192.0.2.18'],
    ['pres', 'NS', 'ns1.pres'], ['ns1.pres', 'A', '192.0.2.19'], ['pres', 'P', '\# 4 01020304'],
    ['dem', 'NS', 'ns1.dem'], ['ns1.dem', 'A', '192.0.2.20'], ['dem', 'D', '\# 1 07'],
    ['all', 'NS', 'ns1'], ['all', 'DELEG', ''], ['all', 'O2', '\# 2 0a0b'], ['all', 'P', '\# 3 616263'], ['all', 'D', '\# 0'], ['all', 'DS', '12345 13 2 ' . '01' x 32],
    ['two', 'O2', '\# 1 ff'], ['two', 'P', '\# 1 fe'], ['two', 'D', '\# 1 fd'],
    ['c.ent', 'DELEG', 'server-ipv4=192.0.2.21'],
    ['other', 'NS', 'g.only'],
    ['par', 'DELEGPARAM', 'server-ipv4=192.0.2.22'],
    ['*.w', 'TXT', '"w"'], ['h.w', 'A', '192.0.2.23'],
    ['cn', 'CNAME', 'a.only'], ['cnat', 'CNAME', 'only'], ['cnb', 'CNAME', 'foo.both'], ['*.cw', 'CNAME', 'foo.bothds'], ['*.cx', 'CNAME', 'foo.only'], ['dn', 'DNAME', 'both'],
);
my @qnames = qw(@ host nx ns foo.ns x.ns ns1.ns t.ns nsds foo.nsds both foo.both ns1.both bothds foo.bothds only a.only foo.only n.only foo.n.only c.only foo.d.only onlyds a.onlyds foo.onlyds pres foo.pres dem foo.dem all foo.all two foo.two
                ent c.ent foo.c.ent foo.ent other foo.other par mx foo.w h.w foo.h.w w cn cnat cnb foo.cw foo.cx foo.dn);
my @qtypes = qw(A NS TXT DS DELEG O2 P D ANY NSEC MX DELEGPARAM);

my ($mode, @arg) = @ARGV;
die "usage: see the head of the file\n" unless $mode;
my $origin;
sub fq { my $n = shift; return $n =~ /\.$/ ? $n : $n eq '@' ? $origin : $origin eq '.' ? "$n." : "$n.$origin" }

if ($mode eq 'zone') {
    $origin = $arg[0];
    print "\$ORIGIN $origin\n\$TTL 300\n@ SOA ns1 hostmaster 1 3600 600 86400 60\n";
    for (@zone) { my $t = $_->[1] =~ /^(P|D|O2)$/ ? "TYPE$type{$_->[1]}" : $_->[1]; print "$_->[0] $t $_->[2]\n" }
    exit 0;
}
if ($mode eq 'questions') {
    $origin = $arg[0];
    for my $n (@qnames) { for my $t (@qtypes) { for my $de (0, 1) { for my $do (0, 1) { print fq($n), ' ', $t =~ /^(P|D|O2)$/ ? "TYPE$type{$t}" : $t, " $de $do\n" } } } }
    exit 0;
}
if ($mode eq 'dump') {
    while (<STDIN>) {
        my ($n, $t, $de, $do) = split;
        print "== $n $t de$de do$do\n", show(ask($arg[0], $n, $t, $de, $do, $t eq 'ANY' ? (tcp => 1) : ()));
    }
    exit 0;
}
if ($mode eq 'ask') {
    my ($to, $n, $t, $de, $do, @o) = @arg;
    print show(ask($to, $n, $t, $de, $do, map { /^(.*?)=(.*)/ ? ($1 => $2) : ($_ => 1) } @o));
    exit 0;
}
if ($mode eq 'mock') {
    require IO::Socket::IP;
    my ($port, $ready) = @arg;
    my $v4 = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => $port, Proto => 'udp') or die "127.0.0.1: $@\n";
    my $v6 = IO::Socket::IP->new(LocalHost => '::1', LocalPort => $port, Proto => 'udp');
    open my $f, '>', $ready or die "$ready: $!\n";
    print $f $v6 ? "yes\n" : "no\n";
    close $f;
    exit 0 unless $v6;
    my $w = sub { join('', map { pack('C/a*', $_) } split /\./, $_[0]) . "\0" };
    my $i = sub { my ($k, $v) = @_; pack('nn/a*', $k, $v) };
    my $loop = pack('H*', '0' x 31 . '1');
    my %deleg = (v6 => [$i->(2, $loop)], name => [$i->(3, $w->('b.root'))], inc => [$i->(4, $w->('p1.par'))], below => [$i->(3, $w->('ns.below'))], unk => [$i->(0, pack('n', 65000)) . $i->(2, $loop) . $i->(65000, 'x')],
        miss => [$i->(0, pack('n', 1)) . $i->(2, $loop)], comb => [$i->(2, $loop) . $i->(3, $w->('b.root'))], gone => [$i->(4, $w->('nothing.par'))], deep => [$i->(4, $w->('d0.par'))], mal => [$i->(4, $w->('mal.par'))], many => [map { my $k = $_; $i->(3, join '', map { $w->("h$k-$_.none") } 1 .. 20) } 1 .. 3]);
    my %param = ('p1.par' => [$i->(4, $w->('p2.par') . $w->('p1.par'))], 'p2.par' => ['p3.par', $i->(2, $loop)], 'mal.par' => ["\0\1\0\1\0"]);
    $param{"d$_.par"} = [$i->(4, $w->('d' . ($_ + 1) . '.par'))] for 0 .. 40;
    my $rr = sub { my ($n, $t, $rd) = @_; $w->($n) . pack('nnNn/a*', $t, 1, 60, $rd) };
    my $sel = IO::Select->new($v4, $v6);
    while (1) {
        for my $s ($sel->can_read) {
            my $m;
            my $from = $s->recv($m, 4096) // next;
            next if length($m) < 17;
            my ($n, $p) = name_at($m, 12);
            $n =~ s/\.$//;
            my $t = unpack('n', substr($m, $p, 2));
            my $de = substr($m, $p + 4) =~ /^\0\0\x29(..)..(..)/s ? unpack('n', $2) & 0x2000 : 0;
            my ($an, $au, $fl) = ('', '', 0x8000);
            my ($na, $nu) = (0, 0);
            if ($s == $v6) {
                ($an, $na, $fl) = ($rr->($n, 1, pack('C4', 192, 0, 2, 42)), 1, 0x8400) if $t == 1;
            } else {
                $fl |= 0x80;
                if ($n eq '' && $t == 2) { ($an, $na) = ($rr->('', 2, $w->('a.root')), 1) }
                elsif ($n eq 'a.root' && $t == 1) { ($an, $na) = ($rr->($n, 1, pack('C4', 127, 0, 0, 1)), 1) }
                elsif ($n eq 'b.root' && $t == 28) { ($an, $na) = ($rr->($n, 28, $loop), 1) }
                elsif ($t == 54 && $param{$n}) {
                    my @r = @{$param{$n}};
                    if (@r == 2) { $an = $rr->($n, 5, $w->($r[0])); $na = 1; $n = shift @r }
                    $an .= $rr->($n, 54, $r[0]);
                    $na++;
                }
                elsif ($n =~ /^www\.(.*)/ && $deleg{$1}) { my $d = $1; ($au, $nu) = $de ? (join('', map { $rr->($d, 61440, $_) } @{$deleg{$d}}), scalar @{$deleg{$d}}) : ($rr->($d, 2, $w->('b.root')), 1) }
            }
            $s->send(substr($m, 0, 2) . pack('n5', $fl | unpack('n', substr($m, 2, 2)) & 0x100, 1, $na, $nu, 1) . substr($m, 12, $p + 4 - 12) . $an . $au . pack('CnnNn', 0, 41, 1232, $de ? 0x2000 : 0, 0), 0, $from);
        }
    }
}
die "mode $mode\n" unless $mode eq 'check';

# ---- the model
my ($to, $org, $kind, $tcp) = @arg;
$origin = $org;
my $signed = $kind ne 'unsigned';
my %rr;              # name -> type -> number of RRs
$rr{$origin}{SOA} = 1;
$rr{fq($_->[0])}{$_->[1]}++ for @zone;
if ($signed) { $rr{$origin}{DNSKEY} = 1; $rr{$origin}{NSEC3PARAM} = 1 if $kind ne 'nsec' }
sub up { my $n = shift; return undef if $n eq $origin; $n =~ s/^[^.]+\.//; return $n eq '' ? '.' : $n }
sub is_dt { return $_[0] =~ /^(DELEG|O2|P|D)$/ }
sub omits { return $_[0] =~ /^(DELEG|O2)$/ }
sub is_cut { my $n = shift; return $n ne $origin && $rr{$n} && grep { $_ eq 'NS' || omits($_) } keys %{$rr{$n}} }
sub cut_of {         # the cut nearest to the apex at or above a name
    my $n = shift;
    my $c;
    for (my $x = $n; defined $x; $x = up($x)) { $c = $x if is_cut($x) }
    return $c;
}
my %exists;          # the names of the zone as its signer sees it: owners that are no glue and not hidden, and the empty non-terminals above them
for my $n (keys %rr) {
    my $c = cut_of($n);
    next if defined $c && $c ne $n;
    for (my $x = $n; defined $x; $x = up($x)) { $exists{$x} ||= 0 }
    $exists{$n} = 1;
}
sub types_at { my $n = shift; my $c = is_cut($n); return grep { !$c || $_ eq 'NS' || $_ eq 'DS' || is_dt($_) } keys %{$rr{$n} || {}} }
sub insecure { my $n = shift; my @t = types_at($n); return is_cut($n) && @t == 1 && $t[0] eq 'NS' }        # may be left out of an opt-out chain
my %opted;           # with opt-out: the names without an NSEC3
if ($kind eq 'optout') {
    for my $n (keys %exists) { $opted{$n} = 1 unless grep { $exists{$_} && !insecure($_) && ($_ eq $n || $_ =~ /\.\Q$n\E$/ || $n eq $origin) } keys %exists }
}
# what a denial record must say: the types of a name
sub want_bits { my ($n) = @_; my @t = types_at($n); push @t, 'RRSIG' if ($kind eq 'nsec' || grep { $_ ne 'NS' || $n eq $origin } @t) && @t; push @t, 'NSEC' if $kind eq 'nsec'; return join ' ', map { ttext($_) } sort { $a <=> $b } map { $type{$_} } @t }
sub h3 { my $n = shift; return b32(sha1(join('', map { pack('C/a*', $_) } split(/\./, $n)) . "\0")) }
sub canon { return join "\0", reverse split /\./, lc shift }
sub enclosing { my $n = shift; for (my $x = up($n); defined $x; $x = up($x)) { return $x if exists $exists{$x} } return $origin }
sub next_closer { my ($n, $ce) = @_; my $x = $n; $x = up($x) while defined up($x) && up($x) ne $ce; return $x }

my @wrong;
my ($nq, $why) = (0);
sub bad { $why ||= shift }
# the denial records of a section, each with its RRSIG: owner -> [next, bits, opt-out]; `used` marks those the answer needs
sub denials {
    my $r = shift;
    my %d;
    for (@{$r->{sec}[1]}) {
        my ($n, $t, undef, $rd) = @$_;
        if ($t == 47) { my ($nx, @b) = split / /, $rd; $d{$n} = [$nx, join(' ', @b), 0] }
        if ($t == 50) { my ($alg, $fl, $it, $salt, $nx, @b) = split / /, $rd; $n =~ s/\..*//; $d{$n} = [$nx, join(' ', @b), $fl & 1] }
    }
    return \%d;
}
my %used;
sub need_match { my ($d, $n) = @_; my $k = $kind eq 'nsec' ? $n : h3($n); return bad("no denial record of $n") unless $d->{$k}; $used{$k} = 1; my $b = want_bits($n); bad("the types of $n: '$d->{$k}[1]', not '$b'") if $d->{$k}[1] ne $b }
sub need_cover {
    my ($d, $n, $opt) = @_;
    my $k = $kind eq 'nsec' ? canon($n) : h3($n);
    for (sort keys %$d) {
        my ($o, $x) = $kind eq 'nsec' ? (canon($_), canon($d->{$_}[0])) : ($_, $d->{$_}[0]);
        next unless ($o lt $x) ? ($o lt $k && $k lt $x) : ($o lt $k || $k lt $x);
        $used{$_} = 1;
        bad("the span that covers $n is not opt-out") if $opt && !$d->{$_}[2];
        return;
    }
    bad("nothing covers $n");
}
sub need_optout { my ($d, $n) = @_; my $ce = enclosing($n); $ce = up($ce) while $opted{$ce}; need_match($d, $ce); need_cover($d, next_closer($n, $ce), 1) }
sub deny_nodata { my ($d, $n) = @_; $opted{$n} ? need_optout($d, $n) : $kind eq 'nsec' && !$exists{$n} ? need_cover($d, $n) : need_match($d, $n) }
sub deny_name {          # name error, or (wild) a wildcard answer
    my ($d, $n, $ce, $wild) = @_;
    if ($kind eq 'nsec') { need_cover($d, $n); need_cover($d, $ce eq '.' ? '*.' : "*.$ce") unless $wild; return }
    $ce = up($ce) while $opted{$ce};
    need_match($d, $ce) unless $wild;
    $used{h3($ce)} = 1;      # (a wildcard answer may have it, RFC 5155 7.2.6)
    need_cover($d, next_closer($n, $ce));
    need_cover($d, "*.$ce") unless $wild;
}

my (@an, @au, @ad, @proofs);      # wanted: "owner type count"
sub want_set { my ($l, $own, $n, $t, $do) = @_; push @$l, "$own $t $rr{$n}{$t}"; push @$l, "$own RRSIG($t) 1" if $do && $signed && ($t ne 'NS' || $n eq $origin) }
sub model {              # -> (rcode, aa, ede)
    my ($q, $t, $de, $do, $depth) = @_;
    my $prove = $do && $signed;
    my $cut;
    for (my $x = $q; defined $x; $x = up($x)) {       # the referral, or the cut that hides
        next unless is_cut($x);
        my $refers = $rr{$x}{NS} || $de;
        next if $x eq $q && $refers && ($t eq 'DS' || $de && is_dt($t));
        $cut = $x;
    }
    if (defined $cut && ($rr{$cut}{NS} || $de)) {
        my @t = sort { $type{$a} <=> $type{$b} } keys %{$rr{$cut}};
        my $omit = $de && grep { omits($_) } @t;
        want_set(\@au, $cut, $cut, 'NS', 0) unless $omit;
        if ($de) { want_set(\@au, $cut, $cut, $_, $do) for grep { omits($_) || $_ eq 'P' } @t }
        want_set(\@au, $cut, $cut, 'DS', $do) if $do && $rr{$cut}{DS};
        push @proofs, [\&deny_nodata, $cut] if $prove && ($de || !$rr{$cut}{DS});
        if (!$omit) {
            for (grep { $_->[1] eq 'NS' && fq($_->[0]) eq $cut } @zone) {
                my $g = fq($_->[2]);
                want_set(\@ad, $g, $g, $_, $do && !defined cut_of($g)) for grep { $rr{$g}{$_} } qw(A AAAA);
            }
        }
        return (0, $depth ? 1 : 0, 0);
    }
    my $hidden = defined $cut;
    my $neg = sub { my $rc = shift; want_set(\@au, $origin, $origin, 'SOA', $do); return ($rc, 1, $hidden ? 34 : 0) };
    if ($hidden && $cut ne $q) { push @proofs, [\&deny_name, $q, $cut] if $prove; return $neg->(3) }
    if ($rr{$q}) {
        my @t = $hidden ? types_at($q) : keys %{$rr{$q}};
        if ($rr{$q}{CNAME} && $t ne 'CNAME' && $t ne 'ANY' && ($t ne 'NSEC' || $kind ne 'nsec') && !$hidden) {
            want_set(\@an, $q, $q, 'CNAME', $do);
            my ($tg) = map { $_->[2] } grep { fq($_->[0]) eq $q && $_->[1] eq 'CNAME' } @zone;
            return model(fq($tg), $t, $de, $do, 1);
        }
        if ($t eq 'NSEC' && $kind eq 'nsec') { push @an, "$q NSEC 1"; push @an, "$q RRSIG(NSEC) 1" if $do; return (0, 1, 0) }
        my @have = $t eq 'ANY' ? @t : grep { $_ eq $t } @t;
        if (@have) {
            want_set(\@an, $q, $q, $_, $do) for @have;
            if ($t eq 'ANY') { if ($kind eq 'nsec') { push @an, "$q NSEC 1"; push @an, "$q RRSIG(NSEC) 1" if $do } push @an, "$q RRSIG *" if $signed && !$do }
            return (0, 1, 0);
        }
        push @proofs, [\&deny_nodata, $q] if $prove;
        return $neg->(0);
    }
    for (my $x = up($q); defined $x; $x = up($x)) {
        next unless $rr{$x} && $rr{$x}{DNAME};
        want_set(\@an, $x, $x, 'DNAME', $do);
        push @an, "$q CNAME 1";
        my ($tg) = map { $_->[2] } grep { fq($_->[0]) eq $x && $_->[1] eq 'DNAME' } @zone;
        (my $new = $q) =~ s/\Q$x\E$/fq($tg)/e;
        return model($new, $t, $de, $do, 1);
    }
    if (exists $exists{$q}) { push @proofs, [\&deny_nodata, $q] if $prove; return $neg->(0) }
    my $ce = enclosing($q);
    my $w = "*.$ce";
    if ($rr{$w}) {
        if ($rr{$w}{CNAME} && $t ne 'ANY' && ($t ne 'NSEC' || $kind ne 'nsec')) {
            want_set(\@an, $q, $w, 'CNAME', $do);
            push @proofs, [\&deny_name, $q, $ce, 1] if $prove;
            my ($tg) = map { $_->[2] } grep { fq($_->[0]) eq $w && $_->[1] eq 'CNAME' } @zone;
            return model(fq($tg), $t, $de, $do, 1);
        }
        push @proofs, [\&deny_name, $q, $ce, 1] if $prove;
        if ($t eq 'NSEC' && $kind eq 'nsec') { push @an, "$q NSEC 1"; push @an, "$q RRSIG(NSEC) 1" if $do; return (0, 1, 0) }
        my @have = $t eq 'ANY' ? keys %{$rr{$w}} : grep { $_ eq $t } keys %{$rr{$w}};
        if (@have) {
            want_set(\@an, $q, $w, $_, $do) for @have;
            if ($t eq 'ANY') { if ($kind eq 'nsec') { push @an, "$q NSEC 1"; push @an, "$q RRSIG(NSEC) 1" if $do } push @an, "$q RRSIG *" if $signed && !$do }
            return (0, 1, 0);
        }
        if ($prove) { push @proofs, [\&need_match, $ce] if $kind ne 'nsec'; push @proofs, [\&need_match, $w] }
        return $neg->(0);
    }
    push @proofs, [\&deny_name, $q, $ce] if $prove;
    return $neg->(3);
}
sub have {               # the RRsets of a section, without the denial records of the Authority section
    my ($r, $sec) = @_;
    my %n;
    my $any_rrsig = $sec == 0 && $_[2];
    for (@{$r->{sec}[$sec]}) {
        my ($n, $t, undef, $rd) = @$_;
        my $k = $t == 46 ? ($any_rrsig ? "$n RRSIG" : "$n RRSIG(" . (split / /, $rd)[0] . ')') : "$n " . ttext($t);
        next if $sec == 1 && $k =~ / (NSEC3?|RRSIG\(NSEC3?\))$/;
        $n{$k}++;
    }
    return join ', ', sort map { / RRSIG$/ ? "$_ *" : "$_ $n{$_}" } keys %n;
}
for my $qn (@qnames) { for my $t (@qtypes) { for my $de (0, 1) { for my $do (0, 1) {
    $nq++;
    my $q = fq($qn);
    my $r = ask($to, $q, $t, $de, $do, $tcp || $t eq 'ANY' ? (tcp => 1) : ());
    undef $why;
    if (!$r) { push @wrong, "$q $t de$de do$do: no answer"; next }
    @an = @au = @ad = @proofs = ();
    %used = ();
    my ($rcode, $aa, $ede) = model($q, $t, $de, $do, 0);
    bad("$rc{$r->{rcode}}, not $rc{$rcode}") if $r->{rcode} != $rcode;
    bad("AA $r->{aa}, not $aa") if $r->{aa} != $aa;
    bad('TC') if $r->{tc};
    bad('the flags of the OPT') if !$r->{opt} || $r->{de} != $de || $r->{do} != $do;
    my $e = join ' ', @{$r->{ede} || []};
    bad("EDE '$e', not '" . ($ede || '') . "'") if $e ne ($ede || '');
    # (with minimal-responses yes the Additional section has something only in a referral, and the QTYPE NS has it always)
    if ($t eq 'NS' && @an && $r->{aa} && !@au) { @ad = (); $r->{sec}[1] = []; $r->{sec}[2] = [] }
    my %u;
    for ([0, \@an, 'Answer'], [1, \@au, 'Authority'], [2, \@ad, 'Additional']) {
        my ($sec, $w, $l) = @$_;
        my ($h, $x) = (have($r, $sec, $t eq 'ANY' && !$do), join(', ', sort grep { !$u{"$l$_"}++ } @$w));
        bad("$l: '$h', not '$x'") if $h ne $x;
    }
    if ($do && $signed) {
        my $d = denials($r);
        for (@proofs) { my ($f, @a) = @$_; $f->($d, @a) }
        my @more = grep { !$used{$_} } sort keys %$d;
        bad("denial records that prove nothing here: @more") if @more;
        my $sigs = grep { $_->[1] == 46 && $_->[3] =~ /^NSEC3? / } @{$r->{sec}[1]};
        bad("$sigs signatures of the denial records, " . keys(%$d) . " records") if $sigs != keys %$d;
        # the order: the records that delegate, DS, then the proof
        my @o = map { $_->[1] == 46 ? () : $_->[1] == 2 ? 0 : $_->[1] == 43 ? 3 : $_->[1] == 47 || $_->[1] == 50 ? 4 : $_->[1] >= 0xf000 ? 1 + ($_->[1] >= 0xf080) : () } @{$r->{sec}[1]};
        bad("the order of the referral: @o") if $rcode == 0 && !$aa && "@o" ne join(' ', sort { $a <=> $b } @o);
    } else {
        bad('denial records without DO') if keys %{denials($r)};
    }
    push @wrong, "$q $t de$de do$do: $why\n" . show($r) if $why;
} } } }
print "$_\n" for @wrong[0 .. ($#wrong < 24 ? $#wrong : 24)];
print "$nq questions, ", scalar(@wrong), " wrong\n";
exit(@wrong ? 1 : 0);

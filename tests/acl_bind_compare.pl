#!/usr/bin/env perl
# acl_bind_compare.pl - address match lists by chance, for run_acl_bind_compare_test.sh: the same lists in a configuration of KariDNS and one of BIND 9.20, and the same questions to both.
#   conf DIR SEED ZONES PORT-KARIDNS PORT-NAMED [HEAD]    writes DIR/k.conf, DIR/n.conf (HEAD: the first lines of k.conf's options), the zone files and DIR/zones
#   ask  DIR PORT-KARIDNS PORT-NAMED                      asks every zone as 127.0.0.1 and ::1, unsigned, signed with k1 and with k2; prints each question the two decide differently and
#                                                         "asked N, D differ, U of them unexplained": the others are where BIND's table of prefixes forgets the order (see bind_list())
# The lists have addresses, prefixes, any, none, keys, "!", nested lists and named ones, at options, view and zone, in match-clients, match-destinations, allow-query, allow-query-on and allow-transfer.
# The client is always the same and the lists vary, so no loopback alias is needed.
use strict; use warnings;
use Socket qw(:DEFAULT inet_pton pack_sockaddr_in6 AF_INET6 IPPROTO_UDP); use Digest::SHA qw(hmac_sha256); use Time::HiRes qw(time); use Storable qw(store retrieve);
my ($cmd, $dir, @a) = @ARGV;
my %secret = (k1 => 'a' x 32, k2 => 'b' x 32);
sub b64 { my $s = shift; require MIME::Base64; MIME::Base64::encode_base64($s, '') }

# ---- a list: [ [ '!' or '', kind, value ], ... ]; kind: net any none key list acl
my %acl;
my @net = qw(127.0.0.1 127.0.0.0/8 127.0.0.0/24 127.0.0.2 192.0.2.0/24 0.0.0.0/0 ::1 ::1/128 ::/64 ::/0 2001:db8::/32);
sub any_of { $_[int rand @_] }
sub gen {
    my ($depth, $names) = @_;
    my @l;
    for (1 .. int(rand 5) + (rand() < 0.08 ? 0 : 1)) {
        my $neg = rand() < 0.35 ? '!' : '';
        if (rand() < 0.1) {                         # "address and key", both ways round
            my @e = ([ 'key', any_of('k1', 'k2') ], [ 'net', any_of(@net) ]); @e = reverse @e if rand() < 0.5;
            push @l, [ '!', 'list', [ [ '!', @{ $e[0] } ], [ '', 'any' ] ] ], [ '', @{ $e[1] } ]; next;
        }
        my $r = rand;
        if ($r < 0.42) { push @l, [ $neg, 'net', any_of(@net) ] }
        elsif ($r < 0.50) { push @l, [ $neg, 'any' ] }
        elsif ($r < 0.60) { push @l, [ $neg, 'none' ] }
        elsif ($r < 0.72) { push @l, [ $neg, 'key', any_of('k1', 'k2') ] }
        elsif ($r < 0.88 && $depth < 3) { push @l, [ $neg, 'list', gen($depth + 1, $names) ] }
        elsif (@$names) { push @l, [ $neg, 'acl', any_of(@$names) ] }
    }
    return \@l;
}
# is there a key that is negated, or in something that is?
sub neg_key { my ($l, $neg) = @_; for (@$l) { my ($n, $k, $v) = @$_; my $e = $neg || $n; return 1 if $k eq 'key' ? $e : $k eq 'list' ? neg_key($v, $e) : $k eq 'acl' && neg_key($acl{$v}, $e) } 0 }
# KariDNS refuses the start with such an acl in the allow-transfer of a zone ("is a negated key, which is not supported"): not asked
sub without_neg_key { my ($l, $neg) = @_; [ map { my ($n, $k, $v) = @$_; my $e = $neg || $n; $k eq 'acl' && neg_key([ $_ ], $neg) ? [ $n, 'any' ] : $k eq 'list' ? [ $n, $k, without_neg_key($v, $e) ] : $_ } @$l ] }
sub text { my $l = shift; '{ ' . join('', map { my ($n, $k, $v) = @$_; $n . ($k eq 'net' || $k eq 'acl' ? $v : $k eq 'key' ? "key $v" : $k eq 'list' ? text($v) : $k) . '; ' } @$l) . '}' }

if ($cmd eq 'conf') {
    my ($seed, $zones, $pk, $pn, $head) = @a;
    srand $seed;
    my (@names, $acls, $keys);
    $keys = join '', map { "key $_ { algorithm hmac-sha256; secret \"" . b64($secret{$_}) . "\"; };\n" } sort keys %secret;
    for my $i (0 .. 7) { my $n = "a$i"; $acl{$n} = gen(1, [ @names ]); push @names, $n; $acls .= "acl $n " . text($acl{$n}) . ";\n" }
    my (%all, $where);                  # every list, for the two models: $all{'' (options), view or "view zone"}{statement}
    my $stmt = sub { my ($what, $l) = @_; $all{$where}{$what} = $l; "  $what " . text($l) . ";\n" };
    my $some = sub { my ($what, $p) = @_; rand() < $p ? $stmt->($what, $where =~ / t/ ? without_neg_key(gen(0, \@names), '') : gen(0, \@names)) : '' };
    $where = '';
    my $opt = $some->('allow-query', 0.6) . $some->('allow-query-on', 0.2) . $some->('allow-transfer', 0.6);
    my ($vk, $vn) = ('', '');
    my @z;
    for my $v (1 .. 4) {
        $where = "v$v";
        my $m = $stmt->('match-clients', $v == 4 ? [ [ '', 'any' ] ] : gen(0, \@names)) . ($v == 4 ? '' : $some->('match-destinations', 0.3));
        my $b = $m . $some->('allow-query', 0.5) . $some->('allow-query-on', 0.2) . $some->('allow-transfer', 0.5);
        for my $i (0 .. $zones - 1) {
            my $x = $i % 3 == 2;                # a zone for the transfers: everybody may ask it
            $where = "v$v " . ($x ? 't' : 'q') . "$i.test";
            my $s = $x ? $stmt->('allow-query', [ [ '', 'any' ] ]) . $stmt->('allow-query-on', [ [ '', 'any' ] ]) . $some->('allow-transfer', 0.8) : $some->('allow-query', 0.7) . $some->('allow-query-on', 0.2);
            $s =~ s/\n/ /g;
            $b .= "  zone \"" . ($x ? 't' : 'q') . "$i.test\" { type primary; file \"$dir/v$v.zone\"; $s};\n";
        }
        $vk .= "view v$v {\n$b};\n";
    }
    for my $v (1 .. 4) { open my $f, '>', "$dir/v$v.zone" or die; print $f "\$TTL 300\n\@ IN SOA ns h 5 3600 600 86400 60\n\@ IN NS ns\nns IN A 192.0.2.1\nw IN TXT \"v$v\"\n" }
    open my $z, '>', "$dir/zones" or die; print $z ($_ % 3 == 2 ? 't' : 'q'), "$_.test\n" for 0 .. $zones - 1;
    open my $k, '>', "$dir/k.conf" or die;
    print $k "$keys${acls}options { port $pk; listen-on { 127.0.0.1; }; listen-on-v6 { ::1; }; pid-file \"none\"; $head\n$opt};\n$vk";
    open my $n, '>', "$dir/n.conf" or die;
    print $n "$keys${acls}options { directory \"$dir\"; listen-on port $pn { 127.0.0.1; }; listen-on-v6 port $pn { ::1; }; pid-file none; session-keyfile none; recursion no; dnssec-validation no; notify no;\n$opt};\n",
             "controls { };\n$vk";
    store({ acl => \%acl, all => \%all }, "$dir/lists") or die;
    exit 0;
}

# ---- the two readings of a list: > 0 allowed, < 0 denied, 0 no match
my %f = (4 => inet_aton('127.0.0.1'), 6 => inet_pton(AF_INET6, '::1'));
sub net_of { my ($n, $len) = split m{/}, shift; my $v6 = $n =~ /:/; my ($b) = unpack 'B*', $v6 ? inet_pton(AF_INET6, $n) : inet_aton($n); return ($v6 ? 6 : 4, substr($b, 0, $len // length $b)) }
# the manual's: the first element that matches decides, `none` is `!any`, and a nested list matches when its own first match is not a negated one
sub first_match {
    my ($l, $fam, $key) = @_;
    for (@$l) {
        my ($n, $k, $v) = @$_; my $neg = $n eq '!'; my $m;
        if ($k eq 'any' || $k eq 'none') { $m = 1; $neg = !$neg if $k eq 'none' }
        elsif ($k eq 'net') { my ($nf, $bits) = net_of($v); $m = $nf == $fam && index(unpack('B*', $f{$fam}), $bits) == 0 }
        elsif ($k eq 'key') { $m = $key eq $v }
        else { $m = first_match($k eq 'acl' ? $acl{$v} : $v, $fam, $key) > 0 }
        return $neg ? -1 : 1 if $m;
    }
    return 0;
}
# BIND's (lib/isccfg/aclconf.c cfg_acl_fromconfig(), lib/dns/acl.c dns_acl_merge() and dns_acl_match(), lib/dns/iptable.c, lib/isc/radix.c): the prefixes of a list and of those nested lists that have no
# negated element are one table, prefix -> number of the element, sign; the rest are elements with a number.  The lowest number that matches decides.  A negated nested list is merged by dns_iptable_merge() with
# the signs turned, and that turns the sign of a prefix which was in the table before as well: `127.0.0.1; !{ 127.0.0.1; };` denies 127.0.0.1, against the order.
sub bind_list {
    my $l = shift; my %t = (n => 0, neg => 0, tab => {}, el => []);
    my $put = sub { my ($bits, $fams, $pos) = @_; my $e = $t{tab}{$bits} //= {}; my $next = $t{n} + 1; for (@$fams) { next if $e->{$_}; $e->{$_} = [ $next, $pos ]; $t{n} = $next } };
    for (@$l) {
        my ($n, $k, $v) = @$_; my $neg = $n eq '!'; $t{neg} = 1 if $neg;
        if ($k eq 'any') { $put->('', [ 4, 6 ], !$neg) }
        elsif ($k eq 'none') { $put->('', [ 4, 6 ], $neg); $t{neg} = 1 if !$neg }
        elsif ($k eq 'net') { my ($nf, $bits) = net_of($v); $put->($bits, [ $nf ], !$neg) }
        elsif ($k eq 'key') { push @{ $t{el} }, [ ++$t{n}, $neg, 'key', $v ] }
        else {
            my $in = bind_list($k eq 'acl' ? $acl{$v} : $v);
            if ($in->{neg}) { push @{ $t{el} }, [ ++$t{n}, $neg, 'list', $in ]; next }
            my ($base, $max) = ($t{n}, 0);
            for (@{ $in->{el} }) { my ($num, @r) = @$_; $max = $num if $num > $max; $r[0] = 1 if $neg; push @{ $t{el} }, [ $base + $num, @r ] }
            my $tmax = 0;
            for my $bits (keys %{ $in->{tab} }) { for my $fam (keys %{ $in->{tab}{$bits} }) {
                my ($num, $pos) = @{ $in->{tab}{$bits}{$fam} }; $tmax = $num if $num > $tmax;
                my $e = $t{tab}{$bits} //= {}; $e->{$fam} //= [ $base + $num, $pos ]; $e->{$fam}[1] = 0 if $neg && $pos;
            } }
            $t{n} = $base + ($max > $tmax ? $max : $tmax);
        }
    }
    return \%t;
}
sub bind_match {
    my ($t, $fam, $key) = @_; my ($best, $sign) = (1e9, 0); my ($addr) = unpack 'B*', $f{$fam};
    for my $bits (keys %{ $t->{tab} }) { my $e = $t->{tab}{$bits}{$fam} or next; ($best, $sign) = ($e->[0], $e->[1] ? 1 : -1) if index($addr, $bits) == 0 && $e->[0] < $best }
    for (sort { $a->[0] <=> $b->[0] } @{ $t->{el} }) {
        my ($num, $neg, $k, $v) = @$_; last if $num > $best;
        next unless $k eq 'key' ? $key eq $v : bind_match($v, $fam, $key) > 0;
        return $neg ? -1 : 1;
    }
    return $sign;
}
# what the server answers when it reads its lists so
sub expect {
    my ($all, $read, $z, $fam, $key) = @_;
    my $ok = sub { my ($l, $none) = @_; $l ? $read->($l, $fam, $key) > 0 : $none };
    for my $v (map { "v$_" } 1 .. 4) {
        next unless $ok->($all->{$v}{'match-clients'}, 1) && $ok->($all->{$v}{'match-destinations'}, 1);
        my $acl = sub { my ($w, $none) = @_; $ok->($all->{"$v $z"}{$w} // $all->{$v}{$w} // $all->{''}{$w}, $none) };
        return $acl->('allow-transfer', 0) ? 'yes' : 'rcode 5' if $z =~ /^t/;
        return $acl->('allow-query', 1) && $acl->('allow-query-on', 1) ? $v : 'rcode 5';
    }
    return 'rcode 5';
}

# ---- questions
sub name { join('', map { chr(length) . $_ } split /\./, shift) . "\0" }
sub query {
    my ($id, $zone, $key) = @_;
    my $x = $zone =~ /^t/;
    my $m = pack('n6', $id, 0, 1, 0, $x ? 1 : 0, 0) . name($x ? $zone : "w.$zone") . pack('nn', $x ? 251 : 16, 1);
    $m .= name($zone) . pack('nnNn', 6, 1, 0, 22) . "\0\0" . pack('N5', 4, 0, 0, 0, 0) if $x;
    return $m unless $key;
    my $t = int time; my $alg = name('hmac-sha256');
    my $time = pack('nNn', 0, $t, 300);
    my $mac = hmac_sha256($m . name($key) . pack('nN', 255, 0) . $alg . $time . pack('nn', 0, 0), $secret{$key});
    my $rd = $alg . $time . pack('n', 32) . $mac . pack('nnn', $id, 0, 0);
    substr($m, 10, 2) = pack('n', 1);
    return $m . name($key) . pack('nnNn', 250, 255, 0, length $rd) . $rd;
}
# the view that answered, "yes" for a transfer, or the RCODE
sub answer { my ($m, $zone) = @_; my $r = unpack('x3 C', $m) & 15; return "rcode $r" if $r; return 'yes' if $zone =~ /^t/; return $m =~ /\x02(v\d)/ ? $1 : 'no data' }

my ($pk, $pn) = @a;
open my $zf, '<', "$dir/zones" or die; chomp(my @zones = <$zf>);
my %got;
for my $srv ([ k => $pk ], [ n => $pn ]) {
    for my $fam (4, 6) {
        my $s;
        socket($s, $fam == 4 ? PF_INET : PF_INET6, SOCK_DGRAM, IPPROTO_UDP) or die "socket: $!";
        connect($s, $fam == 4 ? pack_sockaddr_in($srv->[1], inet_aton('127.0.0.1')) : pack_sockaddr_in6($srv->[1], inet_pton(AF_INET6, '::1'))) or die "connect: $!";
        my @q; for my $z (@zones) { push @q, [ $z, $_ ] for '', 'k1', 'k2' }
        my %left = map { $_ => 1 } 0 .. $#q;
        for my $try (1 .. 5) {
            my @todo = sort { $a <=> $b } keys %left; last unless @todo;
            while (my @part = splice @todo, 0, 50) {
                send($s, query($_, @{ $q[$_] }), 0) for @part;
                my $n = @part;
                while ($n > 0) {
                    my $r = ''; vec($r, fileno $s, 1) = 1; last unless select($r, undef, undef, 0.5) > 0;
                    defined recv($s, my $m, 4096, 0) or last;
                    my ($id) = unpack 'n', $m; next unless delete $left{$id};
                    $n--; $got{"$fam $q[$id][0] $q[$id][1]"}{ $srv->[0] } = answer($m, $q[$id][0]);
                }
            }
        }
        print "no answer from ", ($srv->[0] eq 'k' ? 'karidns' : 'named'), " over IPv$fam: ", join(' ', @{ $q[$_] }), "\n" for sort { $a <=> $b } keys %left;
    }
}
my $st = retrieve("$dir/lists") or die; %acl = %{ $st->{acl} };
my ($d, $u) = (0, 0);
for (sort keys %got) {
    my ($k, $n) = ($got{$_}{k} // 'nothing', $got{$_}{n} // 'nothing');
    my ($fam, $z, $key) = split / /, $_, 3;
    my $want = expect($st->{all}, \&first_match, $z, $fam, $key);
    my $bind = expect($st->{all}, sub { my $l = shift; bind_match(bind_list($l), @_) }, $z, $fam, $key);
    $d++ if $k ne $n;
    next if $k eq $want && $n eq $bind;
    $u++; print "IPv$fam $z ", ($key || 'unsigned'), ": karidns $k (by the manual $want), named $n (by its source $bind)\n";
}
print "asked ", scalar(keys %got), ", $d differ, $u unexplained\n";
exit($u ? 1 : 0);

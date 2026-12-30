#!/usr/bin/perl
# ==============================================================================
# tests/lib/ctrl_observe.pl - `observatory <zone> [view]` against the list of all zones, and what a command costs
# ==============================================================================
# Usage: ctrl_observe.pl <socket> <base64 secret (hmac-sha256)> same            every zone of `observatory`, asked for by its name, without and with each view: the same octets, in the order of
#                                                                               the whole list (which walks the zones); prints the zones and the rows
#        ctrl_observe.pl <socket> <base64 secret (hmac-sha256)> ms N <command>  the shortest of N answers in milliseconds, one connection each (what the command costs), then the median and the longest (what the host did meanwhile)
# Exit status 1 when an answer differs or the socket cannot be used.
use strict;
use warnings;
use IO::Socket::UNIX;
use Digest::SHA qw(hmac_sha256_hex);
use MIME::Base64 qw(decode_base64);
use Time::HiRes qw(time);

my ($path, $secret, $what, @arg) = @ARGV;
die "usage: $0 <socket> <base64 secret> same | ms N <command>\n" unless $path && $secret && $what;

sub ask {      # the whole answer, and the time from the command to its end
    my ($cmd) = @_;
    my $s = IO::Socket::UNIX->new(Peer => $path, Type => SOCK_STREAM) or die "$path: $!\n";
    my ($ch) = (<$s> // '') =~ /^CHALLENGE ([0-9a-f]{64})\n/ or die "no CHALLENGE\n";
    syswrite($s, 'AUTH ' . hmac_sha256_hex($ch, decode_base64($secret)) . "\n");
    (<$s> // '') eq "OK\n" or die "not authenticated\n";
    my $t = time();
    syswrite($s, "$cmd\n");
    local $/;
    my $r = <$s> // '';
    return ($r, time() - $t);
}

if ($what eq 'ms') {
    my ($n, @cmd) = @arg;
    my @t = sort { $a <=> $b } map { my ($r, $t) = ask("@cmd"); die "no answer to @cmd\n" if $r eq ''; $t } 1 .. $n;
    printf "%.3f (median %.3f, longest %.3f)\n", map { 1000 * $_ } @t[0, $n / 2, -1];
    exit 0;
}

sub rows {     # the rows of an answer: [name, view, octets]
    my ($r) = @_;
    $r =~ s/\AOK ([0-9]+)\n// or die 'not a list: ' . substr($r, 0, 80) . "\n";
    my $n = $1;
    return () if $n == 0 && $r eq '';
    die "$n zones in " . length($r) . " octets\n" if $n == 0 || length($r) % $n;
    return map { [unpack('Z256 Z64', $_), $_] } unpack('(a' . length($r) / $n . ')*', $r);
}
my @all = rows((ask('observatory'))[0]);
my (%zone, %view, $bad);
$zone{$_->[0]}++, $view{$_->[1]}++ for @all;
sub same {
    my ($cmd, @want) = @_;
    my @got = rows((ask($cmd))[0]);
    return if join('', map { $_->[2] } @got) eq join('', map { $_->[2] } @want);
    print "$cmd: " . join(', ', map { "$_->[0] in $_->[1]" } @got) . '; in the whole list: ' . join(', ', map { "$_->[0] in $_->[1]" } @want) . "\n";
    $bad = 1;
}
for my $z (sort keys %zone) {
    same("observatory $z", grep { $_->[0] eq $z } @all);
    same("observatory $z $_", do { my $v = $_; grep { $_->[0] eq $z && $_->[1] eq $v } @all }) for sort keys %view;
}
(my $up = (sort keys %zone)[0]) =~ s/\.\z//;       # (another letter case, and no dot at the end)
same('observatory ' . uc $up, grep { $_->[0] eq "$up." } @all);
same('observatory nosuch.example');
printf "%d zones, %d rows, %d views\n", scalar(keys %zone), scalar(@all), scalar(keys %view);
print "$_ $zone{$_}\n" for sort keys %zone;
exit($bad ? 1 : 0);

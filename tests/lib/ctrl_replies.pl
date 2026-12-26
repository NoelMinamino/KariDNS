#!/usr/bin/perl
# ==============================================================================
# tests/lib/ctrl_replies.pl - what the control socket answers, one connection for each command
# ==============================================================================
# Usage: ctrl_replies.pl <socket> <base64 secret (hmac-sha256)> < commands
# For each line of standard input: "> <command>" and the whole answer up to the close, line by line with "< ".  "\n" in a line makes several commands on
# one connection.  An answer with octets that are no text ("OK " and a structure of the server's memory: status, stats, observatory, obspage) is written as
# its text up to the structure and the number of octets after it: what is in it is seen through karictl.  Exit status 1 when the socket cannot be used.
use strict;
use warnings;
use IO::Select;
use IO::Socket::UNIX;
use Digest::SHA qw(hmac_sha256_hex);
use MIME::Base64 qw(decode_base64);

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($path, $secret) = @ARGV;
die "usage: $0 <socket> <base64 secret> < commands\n" unless $path && $secret;

sub reading {      # until the close, or (with $line) until the first newline; at most 60 s
    my ($s, $line) = @_;
    my ($all, $end) = ('', time() + 60);
    while (time() <= $end) {
        next unless IO::Select->new($s)->can_read(0.5);
        my $n = sysread($s, my $c, 65536);
        return $all if !$n;
        $all .= $c;
        return $all if $line && $all =~ /\n/;
    }
    return "$all<no close within 60 s>\n";
}

while (my $l = <STDIN>) {
    chomp $l;
    my $s = IO::Socket::UNIX->new(Peer => $path, Type => SOCK_STREAM) or do { print "ERROR: $path: $!\n"; exit 1; };
    my ($ch) = reading($s, 1) =~ /^CHALLENGE ([0-9a-f]{64})\n/ or do { print "ERROR: no CHALLENGE\n"; exit 1; };
    (my $cmd = $l) =~ s/\\n/\n/g;
    syswrite($s, 'AUTH ' . hmac_sha256_hex($ch, decode_base64($secret)) . "\n");
    my $ok = reading($s, 1);
    syswrite($s, "$cmd\n");
    my $r = reading($s, 0);
    print "> $l\n";
    print "< (authentication: $ok" if $ok ne "OK\n";
    if ($r =~ /[^\t\n\x20-\x7e]/) {
        my $head = $cmd =~ /^obs/ ? $r =~ s/\A([^\n]*\n)//s : $r =~ s/\A(OK )//s;
        (my $text = $head ? $1 : '') =~ s/\n//;
        $r = "$text+ " . length($r) . " octets\n";
    }
    $r = "(nothing)\n" if $r eq '';
    $r .= "(no newline at the end)\n" if $r !~ /\n\z/;
    print map { "< $_\n" } split /\n/, $r;
}

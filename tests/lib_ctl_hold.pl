#!/usr/bin/perl
# lib_ctl_hold.pl - hold control connections of karidns open (tests/run_control_conn_cap_test.sh, review of 2026-12-11 R2-2).
#
#   lib_ctl_hold.pl --sock PATH --secret BASE64 --hold N --extra M --status FILE --go FILE
#
# Opens N connections to the control socket and authenticates each with hmac-sha256 of the challenge (the CHALLENGE / AUTH / OK exchange of
# karictl), so that the server keeps them (an unauthenticated one is closed after 5 s).  Then opens M more and records what each got: "challenge",
# "eof" (closed by the server without a challenge) or "timeout" (nothing in 5 s).  Writes the result to FILE (written whole, then renamed) as
#   HELD <n authenticated> EXTRA <what the first got> <what the second got> ...
# and keeps the N connections until the file --go exists (looked at every 50 ms, at most 120 s).  Then it writes FILE.end as
#   OPEN <n of the held connections the server has not closed>
# closes them all and ends.  No command is sent on a held connection: the server ends a control connection after every command, and closes
# an authenticated one that sends nothing 15 s after its last data (here: the authentication), so a caller must finish within that time;
# FILE.end shows whether it did.
use strict;
use warnings;
use Socket;
use IO::Socket::UNIX;
use IO::Select;
use Getopt::Long;
use Digest::SHA qw(hmac_sha256_hex);
use MIME::Base64 qw(decode_base64);
use Time::HiRes qw(sleep);

my ($sock, $secret, $hold, $extra, $status, $go) = (undef, undef, 0, 0, undef, undef);
GetOptions('sock=s' => \$sock, 'secret=s' => \$secret, 'hold=i' => \$hold, 'extra=i' => \$extra, 'status=s' => \$status, 'go=s' => \$go)
    or die "bad options\n";
die "--sock, --secret, --status and --go are required\n" unless defined $sock && defined $secret && defined $status && defined $go;
my $key = decode_base64($secret);

# read one line within 5 s: the line, "" at the end of the connection, undef on a time-out
sub line_of {
    my ($c) = @_;
    my $sel = IO::Select->new($c);
    my $buf = '';
    while ($buf !~ /\n/) {
        return undef unless $sel->can_read(5);
        my $n = sysread($c, $buf, 512, length $buf);
        return $buf eq '' ? '' : $buf if !$n;
    }
    return $buf;
}

my @held;
my $authed = 0;
for my $i (1 .. $hold) {
    my $c = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $sock) or last;
    my $l = line_of($c);
    last unless defined $l && $l =~ /^CHALLENGE ([0-9a-f]+)/;
    syswrite($c, "AUTH " . hmac_sha256_hex($1, $key) . "\n");
    my $ok = line_of($c);
    last unless defined $ok && $ok =~ /^OK/;
    push @held, $c;
    $authed++;
}
my @what;
for my $i (1 .. $extra) {
    my $c = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $sock);
    if (!$c) { push @what, "noconnect"; next; }
    my $l = line_of($c);
    push @what, !defined $l ? "timeout" : $l eq '' ? "eof" : $l =~ /^CHALLENGE / ? "challenge" : "other";
    close $c;
}
open(my $fh, '>', "$status.tmp") or die "$status.tmp: $!";
print $fh "HELD $authed EXTRA @what\n";
close $fh;
rename("$status.tmp", $status) or die "rename: $!";
for (1 .. 2400) {
    last if -e $go;
    sleep 0.05;
}
# a connection the server closed is readable with end of file; one it keeps has nothing to read
my $open = 0;
for my $c (@held) {
    my $s = IO::Select->new($c);
    if (!$s->can_read(0)) { $open++; next; }
    my $junk;
    my $n = sysread($c, $junk, 512);
    $open++ if defined $n && $n > 0;
}
open(my $eh, '>', "$status.end.tmp") or die "$status.end.tmp: $!";
print $eh "OPEN $open\n";
close $eh;
rename("$status.end.tmp", "$status.end") or die "rename: $!";
close $_ for @held;
exit 0;

#!/usr/bin/perl
# ==============================================================================
# tests/lib/ctrl_client.pl - Control Socket Adversary Client for KariDNS
# ==============================================================================
# Usage: ctrl_client.pl <socket> <mode> [<base64 secret>]
# Connects, reads the server's "CHALLENGE <hex>" line, sends the attack and prints
# the server's reply as "REPLY: <line>" (or "REPLY: <closed>" when the server closed
# the connection without a reply). Exit status: 0 when a reply or a close was seen,
# 1 when the socket could not be used (the caller treats that as a failure).
# fin_cmd / fin_auth (with the secret, hmac-sha256): `AUTH <hmac>` (fin_cmd: and `zonestatus ctrl.test`) is sent in one write and the client half-closes at once
# (shutdown(SHUT_WR)); the reply printed is the last line the server sent before it closed (RFC 9293 section 3.6: a half-closed connection still receives).
# CTRL_STOP_PID (a PID): that process is stopped (SIGSTOP) around the write and the shutdown and continued (SIGCONT) right after, so the data and the FIN
# reach the control thread in one kevent() whatever the load of the host (always continued: END block, also after a die or a signal).
use strict;
use warnings;
use IO::Socket::UNIX;
use IO::Select;
use Digest::SHA qw(hmac_sha256_hex);
use MIME::Base64 qw(decode_base64);

my ($sock_path, $cmd_mode, $secret_b64) = @ARGV;
my $stop_pid = (defined $ENV{CTRL_STOP_PID} && $ENV{CTRL_STOP_PID} =~ /^[0-9]+$/) ? $ENV{CTRL_STOP_PID} + 0 : 0;
my $stopped = 0;
END { kill 'CONT', $stop_pid if $stopped; }
$SIG{INT} = $SIG{TERM} = sub { exit 130 };
die "usage: $0 <socket> <bad_hmac|giant_cmd|unknown_cmd|silent|fin_cmd|fin_auth> [<base64 secret>]\n" unless $sock_path && $cmd_mode;

my $sock = IO::Socket::UNIX->new(Peer => $sock_path, Type => SOCK_STREAM, Timeout => 2);
if (!$sock) {
    print "ERROR: cannot connect to control socket $sock_path: $!\n";
    exit 1;
}
my $sel = IO::Select->new($sock);

# Reads one line (or EOF) within $timeout seconds. Returns the line, "<closed>" or undef (timeout).
sub read_line {
    my ($timeout) = @_;
    my $buf = '';
    my $deadline = time() + $timeout;
    while (time() <= $deadline) {
        my @ready = $sel->can_read(0.2);
        next unless @ready;
        my $chunk;
        my $n = sysread($sock, $chunk, 4096);
        return "<error: $!>" if !defined $n && $buf eq '';
        return ($buf eq '' ? '<closed>' : $buf) if !$n;
        $buf .= $chunk;
        if ($buf =~ /^([^\n]*)\n/) { return $1; }
    }
    return undef;
}

my $challenge = read_line(3);
if (!defined $challenge || $challenge !~ /^CHALLENGE [0-9a-f]{64}$/) {
    print "ERROR: no CHALLENGE line (got: " . (defined $challenge ? $challenge : '<timeout>') . ")\n";
    exit 1;
}

my $reply;
if ($cmd_mode eq "bad_hmac") {
    # AUTH with a value that is not the HMAC of the challenge
    syswrite($sock, "AUTH " . ("0" x 64) . "\n");
    $reply = read_line(3);
} elsif ($cmd_mode eq "giant_cmd") {
    # more than the server's 1024-byte line buffer, before authentication
    syswrite($sock, "UNKNOWN_COMMAND_" . ("A" x 8192) . "\n");
    $reply = read_line(3);
} elsif ($cmd_mode eq "unknown_cmd") {
    # a command instead of AUTH: commands are refused before authentication
    syswrite($sock, "status\n");
    $reply = read_line(3);
} elsif ($cmd_mode eq "fin_cmd" || $cmd_mode eq "fin_auth") {
    die "$cmd_mode needs the secret\n" unless defined $secret_b64;
    my $hmac = hmac_sha256_hex(substr($challenge, 10), decode_base64($secret_b64));
    if ($stop_pid) { $stopped = 1; kill 'STOP', $stop_pid; }
    syswrite($sock, "AUTH $hmac\n" . ($cmd_mode eq "fin_cmd" ? "zonestatus ctrl.test\n" : ""));
    shutdown($sock, 1);
    if ($stopped) { kill 'CONT', $stop_pid; $stopped = 0; }
    # everything the server sends until it closes (at most 12 s: the loop ends at the close, so only a failing run waits; a 3 s fsync stall of a CI host does not end it): the last line is the answer
    my ($all, $deadline) = ('', time() + 12);
    while (time() <= $deadline) {
        next unless $sel->can_read(0.2);
        my $n = sysread($sock, my $chunk, 4096);
        last if !$n;
        $all .= $chunk;
    }
    my @lines = grep { length } split /\n/, $all;
    $reply = @lines ? $lines[-1] : '<closed>';
} elsif ($cmd_mode eq "silent") {
    # say nothing: the server drops unauthenticated clients after 5 s
    $reply = read_line(9);
} else {
    die "unknown mode $cmd_mode\n";
}
close($sock);
print "REPLY: " . (defined $reply ? $reply : '<timeout>') . "\n";
exit 0;

#!/usr/bin/perl
# check_peer_open.pl - clear text goes to a primary or a NOTIFY target only where the configuration says so (0.8 A3, docs in src/server/xfr/dns_peer.h).
#
# How a peer is reached is a value that goes with its address through every copy (peer_via_t); 0 is "not known", and peer_open() refuses that.  This holds only while
#   - nothing else opens a connection to such a peer or hands a NOTIFY to the routers,
#   - PEER_PLAIN is written only where the configuration has been read to its end, or where no statement stands behind the address (the NS hosts of a zone), and
#   - "nothing is checked" (TLS_V_NONE, TLS_CHECK_NONE) is written only by tls_verify_of(), and by karidns-tls for `tls ephemeral` and where it reads that from the connection.
# So each of these names may stand in the places below, that many times, and nowhere else in src/ (comments and strings do not count).
#
# Usage: perl tests/check_peer_open.pl [--root DIR] [--list]     Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
use File::Find;
use Cwd qw(abs_path);

# name (a regular expression), where it is looked for, [file, function ("-": outside of one), count, why]
my @rules = (
    ['broker_connect(?:_opts)?', 'src/server/xfr/',
        ['src/server/xfr/dns_peer.c', 'open_socket', 1, 'the one place that opens a connection to a primary or a NOTIFY target']],
    ['open_socket', 'src/server/xfr/',
        ['src/server/xfr/dns_peer.c', 'open_socket', 1, 'its definition'],
        ['src/server/xfr/dns_peer.c', 'open_plain', 1, 'for clear text'],
        ['src/server/xfr/dns_peer.c', 'open_tls', 1, 'the socket goes to karidns-tls']],
    ['g_notify_ipc\s*\[\s*1\s*\]', 'src/server/xfr/',
        ['src/server/xfr/dns_notify.c', 'send_single_notify', 1, 'a NOTIFY over UDP; it looks at the value itself']],
    ['PEER_PLAIN', 'src/',
        ['src/config/dns_config_parser.h', '-', 1, 'its definition'],
        ['src/config/dns_config_parser.c', 'parse_notify_targets', 1, 'a database zone: it has no lists, so nothing can give the address a tls after its statement'],
        ['src/config/dns_config_parser.c', 'expand_targets', 1, 'the lists are expanded, and nothing has said tls'],
        ['src/server/xfr/dns_notify.c', '-', 1, 'the NS hosts of a zone (k_ns_host)'],
        ['src/server/xfr/dns_notify.c', 'send_single_notify', 1, 'the comparison'],
        ['src/server/xfr/dns_notify.c', 'notify_again', 1, 'a comparison: the NOTIFY went to an NS host, whose address may not be known now'],
        ['src/server/xfr/dns_peer.c', 'peer_open', 1, 'the comparison']],
    ['TLS_V_NONE', 'src/',
        ['src/config/dns_config_parser.h', '-', 1, 'its definition'],
        ['src/config/dns_config_parser.c', 'tls_verify_of', 2, 'tls ephemeral, and a statement without ca-file and remote-hostname']],
    ['TLS_CHECK_NONE', 'src/',             # the same on the way to karidns-tls and in it (the server writes the number of tls_verify_of())
        ['src/tls/tls_msg.h', '-', 1, 'its definition'],
        ['src/server/core/dns_tls_peer.c', 'as_wanted', 1, 'the comparison'],
        ['src/server/xfr/dns_peer.c', 'open_tls', 1, 'the words for the log: what karidns-tls says that it checked'],
        ['src/server/xfr/dns_peer.c', 'peer_check_text', 1, 'the words for zonestatus'],
        ['src/tls/tls_ctx.c', 'use_check', 1, 'the comparison'],
        ['src/tls/tls_client.c', 'set_wanted', 1, 'the comparison'],
        ['src/tls/tls_client.c', 'open_one', 1, 'the comparison'],
        ['src/tls/tls_client.c', 'read_checked', 1, 'OpenSSL says that it verifies nothing'],
        ['src/tls/tls_client.c', 'ephemeral', 2, 'tls ephemeral']],
);

my ($root, $list);
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '--list') { $list = 1; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--root DIR] [--list]\n"; exit 0; }
    else { die "unknown argument: $a\n"; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;

my @files;
find({ no_chdir => 1, wanted => sub { push @files, $File::Find::name if /\.[ch]$/ && -f $File::Find::name } }, "$root/src");
@files > 100 or die "only " . scalar(@files) . " sources below $root/src\n";

my %found;      # "rule file function" => count
for my $path (sort @files) {
    (my $f = $path) =~ s{^\Q$root\E/}{};
    open my $h, '<', $path or die "$path: $!\n";
    my $t = do { local $/; <$h> };
    close $h;
    $t =~ s/\r//g;
    $t =~ s{(_Static_assert\s*\([^;]*;)}{ (my $b = $1) =~ s/[^\n]/ /g; $b }ge;      # (it compares numbers when the program is built)
    # comments and strings become blanks, the lines stay
    $t =~ s{(/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')}{ (my $b = $1) =~ s/[^\n]/ /g; $b }gse;
    my $fn = '-';
    for my $l (split /\n/, $t) {
        # a function begins at the left edge, with its name in front of the first parenthesis, and ends with a brace there
        if ($l =~ /^[A-Za-z_].*?\b([A-Za-z_]\w*)\s*\(/ && $l !~ /^(?:typedef|enum|struct\s+\w+\s*\{)/ && $l !~ /;\s*$/ && $l !~ /=/) { $fn = $1 }
        for my $i (0 .. $#rules) {
            next if index($f, $rules[$i][1]) != 0;
            my $n = () = $l =~ /(?<![\w])$rules[$i][0](?![\w])/g;
            $found{"$i $f $fn"} += $n if $n;
        }
        $fn = '-' if $l =~ /^\}/;
    }
}

my @bad;
my $places = 0;
for my $i (0 .. $#rules) {
    my ($re, $where, @ok) = @{ $rules[$i] };
    for my $e (@ok) {
        my ($f, $fn, $n, $why) = @$e;
        my $have = delete($found{"$i $f $fn"}) || 0;
        $places++;
        print "$f $fn $re $have\n" if $list;
        push @bad, "$f: $fn() has $re $have time(s), the list says $n ($why)" if $have != $n;
    }
}
for my $k (sort keys %found) {
    my ($i, $f, $fn) = split / /, $k;
    print "$f $fn $rules[$i][0] $found{$k}\n" if $list;
    push @bad, "$f: $fn() has $rules[$i][0], which only the places of tests/check_peer_open.pl may have: a peer with tls could be reached in clear text, or without the check that is written";
}
if (@bad) {
    print "check_peer_open: FAIL (", scalar(@bad), ")\n";
    print "  $_\n" for @bad;
    exit 1;
}
print "check_peer_open: OK (", scalar(@files), " files, $places places)\n";

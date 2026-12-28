#!/usr/bin/perl
# check_tls_layout.pl - what karidns and karidns-tls exchange has a number, TLS_LAYOUT in src/tls/tls_msg.h (0.8 A3): the rings, the frames, the opening message, the messages with the
# certificates, the page of counters, and the order of the descriptors and arguments that karidns-tls is started with.  The two are two programs: after a package upgrade under a running
# server a new karidns-tls can meet an old karidns, and only this number stops them.  So a definition must not change while the number stays.
#
# All of it stands between `/* layout: begin */` and `/* layout: end */` in the files of @file.  The checksum of these regions, without comments and blanks, is written down here for each
# number.  Before the first release with a number its sum may be replaced (`released` is ''); afterwards a change needs the next number, and a new line in %layout.
#
# And one rule about who writes frames: tls_ring_put() is called by end_with() (the one end of a query) and put_close() in dns_tls_conn.c, by tls_x_put() in dns_tls_xfer.c (a channel), by tls_front_queries() in tls_conn.c, for a
# connection to a primary or a NOTIFY target by tls_peer_send() in dns_tls_peer.c and put() in tls_peer.c, and by nobody else.  A second place that ends queries would be one that can forget to count them.
#
# And the two seq_cst fences of the bells in src/tls/tls_ring.c: the first statement of tls_bell(), and in tls_sleep() between the store of the wish and the last look.  Without one of
# them a wake-up is lost a few times in a hundred thousand sleeps: a test that is short enough to run always does not see it, and ThreadSanitizer does not know fences
# (`test_tls_bell fences` shows it, by hand).
#
# Usage: perl tests/check_tls_layout.pl [--root DIR]
# Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use File::Basename qw(dirname);
use File::Find ();

# number => { sum, released: the first release that has it, '' = none yet }
my %layout = (
    1 => { sum => 'e5462d41f2341f83abfe7072f3603a1bed9a70911f914d732ae430ba1f39aff5', released => '' },
    2 => { sum => '87ff0f8398a2919004237b4bd4c320577376b57f7ca8b807afe16bba757d5639', released => '' },      # --role client
);
my %file = ('src/tls/tls_msg.h' => 1, 'src/tls/tls_ring.h' => 1, 'src/server/core/dns_tls_sup.c' => 1);      # => the regions in it

my $root = dirname($0) . '/..';
if (@ARGV == 2 && $ARGV[0] eq '--root') { $root = $ARGV[1]; }
elsif (@ARGV) { print STDERR "usage: check_tls_layout.pl [--root DIR]\n"; exit 2; }

my ($all, $number, @err) = ('');
for my $f (sort keys %file) {
    open my $in, '<:raw', "$root/$f" or die "cannot read $root/$f: $!\n";
    my $t = do { local $/; <$in> };
    close $in;
    ($number) = $t =~ /^#define TLS_LAYOUT (\d+)u\b/m if $f eq 'src/tls/tls_msg.h';
    my @part = $t =~ m{/\* layout: begin \*/(.*?)/\* layout: end \*/}gs;
    my $marks = () = $t =~ m{/\* layout: (?:begin|end) \*/}g;
    push @err, "$f: " . scalar(@part) . " region(s) between `layout: begin` and `layout: end` ($marks marks), not $file{$f}" if @part != $file{$f} || $marks != 2 * $file{$f};
    for my $p (@part) {
        $p =~ s{/\*.*?\*/|//[^\n]*}{ }gs;
        $p =~ s/\s+/ /g;
        $p =~ s/ ?([^\w ]) ?/$1/g;
        $all .= "$f:$p\n";
    }
}
my $sum = sha256_hex($all);
if (!defined $number) { push @err, 'src/tls/tls_msg.h: no `#define TLS_LAYOUT <n>u`'; }
elsif (!$layout{$number}) { push @err, "TLS_LAYOUT is $number, which has no line in %layout of tests/check_tls_layout.pl: add it with the sum $sum"; }
elsif ($layout{$number}{sum} ne $sum && $layout{$number}{released} ne '') {
    push @err, "what karidns and karidns-tls exchange has changed, and TLS_LAYOUT is still $number, the layout of release $layout{$number}{released}: raise it, and add a line with the sum $sum to %layout of tests/check_tls_layout.pl";
}
elsif ($layout{$number}{sum} ne $sum) {
    push @err, "what karidns and karidns-tls exchange has changed.  Layout $number is in no release yet: if it still is in none, write the sum $sum into %layout of tests/check_tls_layout.pl; else raise TLS_LAYOUT";
}
my %put = ('src/server/core/dns_tls_conn.c' => 2, 'src/server/core/dns_tls_xfer.c' => 1, 'src/server/core/dns_tls_peer.c' => 1, 'src/tls/tls_conn.c' => 1, 'src/tls/tls_peer.c' => 1);
my %seen;
File::Find::find({ no_chdir => 1, wanted => sub {
    my $f = $File::Find::name;
    return unless $f =~ /\.[ch]$/ && $f !~ m{/src/tls/tls_ring\.[ch]$};
    open my $in, '<:raw', $f or die "cannot read $f: $!\n";
    my $t = do { local $/; <$in> };
    close $in;
    $t =~ s{/\*.*?\*/|//[^\n]*}{ }gs;
    my $n = () = $t =~ /\btls_ring_put\b/g;
    $f =~ s{^\Q$root\E/}{};
    $seen{$f} = $n if $n;
} }, "$root/src");
for my $f (sort keys %{{ %put, %seen }}) {
    push @err, "$f: names tls_ring_put() " . ($seen{$f} // 0) . ' time(s), not ' . ($put{$f} // 0) . ': who writes frames is said at the top of tests/check_tls_layout.pl' if ($seen{$f} // 0) != ($put{$f} // 0);
}
{
    open my $in, '<:raw', "$root/src/tls/tls_ring.c" or die "cannot read $root/src/tls/tls_ring.c: $!\n";
    my $t = do { local $/; <$in> };
    close $in;
    $t =~ s{/\*.*?\*/|//[^\n]*}{ }gs;
    my $fence = qr/atomic_thread_fence\s*\(\s*memory_order_seq_cst\s*\)\s*;/;
    push @err, 'src/tls/tls_ring.c: the first statement of tls_bell() must be atomic_thread_fence(memory_order_seq_cst): a wake-up is lost without it'
        unless $t =~ /\bvoid\s+tls_bell\s*\([^)]*\)\s*\{\s*$fence/;
    my ($sleep) = $t =~ /\bint\s+tls_sleep\s*\([^{]*\{(.*?)\n\}/s;
    push @err, 'src/tls/tls_ring.c: tls_sleep() must have atomic_thread_fence(memory_order_seq_cst) between the store of the wish and the look with work(arg): a wake-up is lost without it'
        unless ($sleep // '') =~ /atomic_store_explicit\s*\(\s*s->wait\s*,\s*bits\s*,\s*memory_order_\w+\s*\)\s*;\s*$fence\s*const\s+bool\s+awake\s*=\s*work\s*\(\s*arg\s*\)\s*;/;
}
if (@err) {
    print STDERR "check_tls_layout: $_\n" for @err;
    exit 1;
}
print "check_tls_layout: OK (layout $number)\n";

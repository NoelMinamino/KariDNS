#!/usr/bin/perl
# check_replica_delete.pl - who may take away a zone that came from another server's feed (0.8 B3), in memory or in the zone store.  Two functions do it, replica_take_out() and repl_delete(), and
# both ask for the verdict (repl_fate()) themselves, directly before.  This says who may call them, so that a new caller is seen and thought about.
#
#   check_replica_delete.pl [--root DIR]      exit 0 = only those; 1 = the others are on stderr
use strict;
use warnings;
use File::Find ();

my $root = $0;
$root =~ s{/[^/]*$}{} or $root = '.';
$root .= '/..';
$root = $ARGV[1] if @ARGV == 2 && $ARGV[0] eq '--root';

# the function => the functions that call it, each at least once
my %MAY = (
    replica_take_out         => ['snapshot_apply_replicas'],
    snapshot_apply_replicas  => ['view_look', 'rwalk_view'],      # (rwalk_view() only adds)
    replica_copy_goes        => ['repl_delete'],
    repl_delete              => ['xfr_store_replica_delete', 'repl_sweep'],
    xfr_store_replica_delete => ['copy_delete'],
    copy_delete              => ['zone_copy_delete', 'pass_end'],
    zone_copy_delete         => ['view_look', 'zones_sync'],
);
my (%seen, @err);
my $names = join '|', map { quotemeta } keys %MAY;
File::Find::find({ no_chdir => 1, wanted => sub {
    return unless /\.c$/;
    my $file = $_;
    open my $in, '<:raw', $file or die "cannot read $file: $!\n";
    local $/;
    my $t = <$in>;
    close $in;
    $t =~ s/\r\n/\n/g;
    $t =~ s{("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(/\*.*?\*/|//[^\n]*)}{ my ($s, $c) = ($1, $2); defined $s ? $s : do { $c =~ s/[^\n]//g; $c } }gse;
    my ($fn, $n) = ('', 0);
    for my $line (split /\n/, $t) {
        $n++;
        if ($line =~ /^\w/) {                      # a definition begins in the first column, a declaration ends there
            next unless $line =~ /^\w[^;{(]*?\b(\w+)\s*\([^{]*(\{.*)?$/ && ($2 || $line !~ /;\s*$/);
            ($fn, $line) = ($1, $2 // '');
        }
        while ($line =~ /\b($names)\s*\(/g) {
            my $to = $1;
            $seen{$to}{$fn}++;
            (my $f = $file) =~ s{^\Q$root\E/}{};
            push @err, "$f:$n: $fn() calls $to()" unless grep { $_ eq $fn } @{ $MAY{$to} };
        }
    }
} }, "$root/src");
for my $to (sort keys %MAY) { for my $by (@{ $MAY{$to} }) { push @err, "$by() does not call $to() any more" unless $seen{$to}{$by}; } }
print STDERR "$_\n" for @err;
print "check_replica_delete: OK\n" unless @err;
exit(@err ? 1 : 0);

#!/usr/bin/perl
# flags.pl RAWDIR : ONE client-bound criterion for both tools: a knee is client-bound when, in a knee-phase run at or above the knee rate,
# the sender sent < CB_FLAG_PCT % (default 99) of the asked rate, at rates >= CB_MIN_RATE (default 50000; below it dnsperf under-sends by ~3 % at any
# server: a note, not a flag).  No CPU criterion (sender CPU is its own column).  Recomputed from runs.tsv, no re-measuring.
# Writes RAWDIR/knees_cb.tsv: label best old_flag cb first_run_that_set_it.   Prints the flagged knees.
use strict; my $d = shift or die "usage: flags.pl RAWDIR\n"; my (%best, %old, %f, %why);
my $pct = ($ENV{CB_FLAG_PCT} // 99) / 100; my $minr = $ENV{CB_MIN_RATE} // 50000;
open my $k, "<", "$d/knees.txt" or die; while (<$k>) { my ($l, $b, $o) = split; $best{$l} = $b; $old{$l} = $o; } close $k;
open my $r, "<", "$d/runs.tsv" or die;
while (<$r>) { chomp; my @x = split /\t/; my $l = $x[0]; next unless $x[6] eq "knee" && exists $best{$l} && $best{$l} > 0 && $x[7] >= $best{$l} && $x[7] >= $minr;
  if ($x[13] < $pct * $x[7]) { $f{$l} = 1; $why{$l} //= sprintf("rate %d run %d sent %.0f (%.1f%%) srv cpu %d%%", $x[7], $x[8], $x[13], 100 * $x[13] / $x[7], $x[17]); } }
open my $o, ">", "$d/knees_cb.tsv" or die; my $n = 0;
for my $l (sort keys %best) { my $a = $f{$l} || 0; print $o join("\t", $l, $best{$l}, $old{$l}, $a, $why{$l} // ""), "\n"; if ($a) { $n++; print "$l best=$best{$l} $why{$l}\n"; } }
print "$n of ", scalar(keys %best), " knees client-bound\n";

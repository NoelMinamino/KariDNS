#!/usr/bin/perl
# summ.pl RAWDIR : markdown tables from runs.tsv, knees.txt, starts.tsv (and knees_cb.tsv when flags.pl has run).  One row per (size, server, form, flows, tool).
# A knee whose flag is set is printed with "(sender-bound: sent<99%)": it is a limit of the load generator, not of the server.
use strict; my $d = shift or die "usage: summ.pl RAWDIR\n"; my (%knee, %row, %start, @order);
open my $k, "<", "$d/knees.txt" or die; while (<$k>) { my ($l, $b, $cb) = split; $knee{$l} = [$b, $cb]; } close $k;
if (open my $c, "<", "$d/knees_cb.tsv") { while (<$c>) { my ($l, $b, $o, $cb) = split /\t/; $knee{$l}[1] = $cb; } close $c; }
open my $s, "<", "$d/starts.tsv"; while (<$s>) { chomp; my @f = split /\t/; $start{"$f[0] $f[1] $f[2]"} = [$f[3], $f[5]] if @f >= 6; } close $s;
open my $r, "<", "$d/runs.tsv" or die;
while (<$r>) { chomp; my @f = split /\t/; my $l = $f[0]; push @order, $l unless $row{$l}; push @{$row{$l}{$f[6]}}, \@f; }
printf "| size | server | form | flows | tool | knee kqps | p50 ms | p99 ms (at 50%%) | srv CPU mean/peak %% | srv RSS peak MB | RSS after start MB | sender CPU mean/peak %% | sender RSS MB | sender max kqps (probe) | probe served kqps | start s | arc MB |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n";
for my $l (@order) {
  my @k = @{$row{$l}{knee} || []}; my ($b, $cb) = @{$knee{$l} || [0, 0]}; my @at = grep { $_->[7] == $b } @k; @at = @k unless @at;
  my $f0 = ($row{$l}{probe} || $k[0] || $row{$l}{lat})->[0]; my @lat = @{$row{$l}{lat} || []}; my @pr = @{$row{$l}{probe} || []};
  my $mx = 0; my $cm = 0; my $cp = 0; my $rs = 0; my $sm = 0; my $sp = 0; my $sr = 0; my $arc = 0;
  for my $x (@at) { $cm = $x->[17] if $x->[17] > $cm; $cp = $x->[18] if $x->[18] > $cp; $rs = $x->[16] if $x->[16] > $rs; $sm = $x->[24] if $x->[24] > $sm; $sp = $x->[25] if $x->[25] > $sp; $sr = $x->[23] if $x->[23] > $sr; $arc = $x->[22]; }
  my $st = $start{join " ", $f0->[4], $f0->[3], $f0->[5]} || ["", ""]; my ($rss0) = $st->[1] =~ /rss_max_kib=(\d+)/; my ($ws) = $st->[0] =~ /=(\d+)/;
  printf "| %s | %s | %s | %d | %s | %s%s | %s | %s | %d/%d | %.0f | %s | %d/%d | %.0f | %.0f | %.0f | %s | %.0f |\n", $f0->[3], $f0->[4], $f0->[5], $f0->[2], $f0->[1], $b ? sprintf("%.0f", $b / 1000) : "<min", $cb ? (" (sender-bound: sent<99%)") : "",
    @lat ? $lat[0][14] : "", @lat ? $lat[0][15] : "", $cm, $cp, $rs / 1024, defined $rss0 ? sprintf("%.0f", $rss0 / 1024) : "", $sm, $sp, $sr / 1024, @pr ? $pr[0][13] / 1000 : 0, @pr ? $pr[0][10] / 10000 : 0, $ws // "", $arc / 1048576;
}

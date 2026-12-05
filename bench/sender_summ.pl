#!/usr/bin/perl
# sender_summ.pl SENDERDIR : the markdown table of the sender-capacity runs (sender.sh) from SENDERDIR/sender.tsv.  One row per point; the figures are the
# median of its runs (the range of the sent rate in brackets).  Columns of sender.tsv:
#   id group sink tool T args run sent completed lost lostpct sent_qps completed_qps pkt_bytes wire_mbit line_pps line_pct snd_rss_kib snd_cpu_mean snd_cpu_peak rc
#   sink_cpu_mean sink_cpu_peak sink_rss_kib agent_rss_kib agent_cpu_mean agent_cpu_peak
# "line %" = the sent rate as a share of the link's line rate for that frame size (payload + 66 octets on the wire, at least 84).
# "sink-limited": the sink's CPU (mean, 100 = one CPU; a reflector is one thread) is at least SINK_CPU_PCT (default 90), or the completed rate is below
# SINK_COMPLETED_PCT (default 99) % of the sent rate: then the sink or the path, not the sender, may be the ceiling of the figure.
use strict; my $d = shift or die "usage: sender_summ.pl SENDERDIR\n"; my (%p, @order);
my $cpu = $ENV{SINK_CPU_PCT} // 90; my $cmp = $ENV{SINK_COMPLETED_PCT} // 99;
open my $f, "<", "$d/sender.tsv" or die "$d/sender.tsv: $!\n";
while (<$f>) { chomp; my @x = split /\t/, $_, -1; next unless @x >= 21; my $id = $x[0]; push @order, $id unless $p{$id}; push @{$p{$id}}, \@x; }
sub med { my @s = sort { $a <=> $b } grep { defined $_ && $_ ne "" } @_; return "" unless @s; my $n = @s; return $n % 2 ? $s[($n - 1) / 2] : ($s[$n / 2 - 1] + $s[$n / 2]) / 2; }
sub num { my $v = shift; return $v eq "" ? "" : sprintf(shift, $v); }
print "| point | tool | -T | arguments | sink | sent kqps (min-max) | completed kqps | loss % | wire Mbit/s | line rate kpps | line % | sender CPU mean/peak % | sender RSS MB | sink CPU mean % | agent CPU mean/peak %, RSS MB | flag | runs |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n";
for my $id (@order) {
  my @r = @{$p{$id}}; my @ok = grep { $_->[7] ne "" } @r; my $x = $r[0];
  if (!@ok) { printf "| %s | %s | %s | %s | %s | n/a (rc %s) | | | | | | | | | | | 0/%d |\n", $id, $x->[3], $x->[4], $x->[5], $x->[2], $x->[20], scalar @r; next; }
  my @sq = map { $_->[11] } @ok; my ($mn, $mx) = (sort { $a <=> $b } @sq)[0, -1];
  my $sk = med(map { $_->[21] } @ok); my $cq = med(map { $_->[12] } @ok); my $sm = med(@sq);
  my @fl; push @fl, "sink-limited (sink CPU)" if $sk ne "" && $sk >= $cpu; push @fl, "sink-limited? (completed < ${cmp}% of sent)" if $sm > 0 && $cq ne "" && $cq < $cmp / 100 * $sm;
  my $ag = med(map { $_->[24] } @ok); my $agtxt = $ag eq "" ? "" : sprintf("%.0f/%.0f, %.0f", $ag, med(map { $_->[25] } @ok), med(map { $_->[23] } @ok) / 1024);
  printf "| %s | %s | %s | %s | %s | %.0f (%.0f-%.0f) | %.0f | %.3f | %.0f | %.0f | %.1f | %.0f/%.0f | %.0f | %s | %s | %s | %d/%d |\n", $id, $x->[3], $x->[4], $x->[5], $ok[0][2],
    $sm / 1000, $mn / 1000, $mx / 1000, $cq / 1000, med(map { $_->[10] } @ok), med(map { $_->[14] } @ok), med(map { $_->[15] } @ok) / 1000,
    med(map { $_->[16] } @ok), med(map { $_->[18] } @ok), med(map { $_->[19] } @ok), med(map { $_->[17] } @ok) / 1024, num($sk, "%.0f"), $agtxt, join("; ", @fl), scalar @ok, scalar @r;
}
print "\nTCP mode: not available in this dnsqps.  A sent rate near the line rate is the wire's limit, not the tool's.  A row flagged sink-limited may be capped by the sink; read its sent rate as a lower bound.\n";

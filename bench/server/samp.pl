#!/usr/bin/perl
# samp.pl OUT SECS ROOTPID [ROOTPID2]  (runs on the SERVER host): every second, the sum over the process tree(s) rooted at the PIDs of
# RSS (KiB), and the cumulative CPU seconds (user+sys of ps, all threads).  OUT.tsv: t rss cpu [rss2 cpu2]; OUT.sum on exit:
# rss_max_KiB cpu_mean_pct cpu_peak_pct (100 = one CPU, over 1 s intervals) and the same for the second tree.
use strict; use POSIX qw(floor);
my ($out, $secs, @roots) = @ARGV;
sub tm { my $t = shift; my $s = 0; for my $p (split /:/, $t) { $s = $s * 60 + $p } $s }   # [[H:]M:]SS.ss
sub snap {
  my (%par, %rss, %cpu);
  if (-r "/proc/self/stat") {   # Linux: /proc/PID/stat (utime, stime in 1/100 s; rss in 4 KiB pages)
    for my $dir (glob "/proc/[0-9]*") {
      open my $s, "<", "$dir/stat" or next; my $l = <$s>; close $s; next unless defined $l && $l =~ /^(\d+) \(.*\) \S (\d+) (.*)$/s;
      my ($pid, $pp, @f) = ($1, $2, split ' ', $3);   # @f starts at field 5
      $par{$pid} = $pp; $cpu{$pid} = ($f[9] + $f[10]) / 100; $rss{$pid} = $f[19] * 4;
    }
  } else {
    open my $p, "ps -ax -o pid= -o ppid= -o rss= -o usertime= -o systime= |" or die;
    while (<$p>) { my ($pid, $pp, $r, $u, $s) = split; $par{$pid} = $pp; $rss{$pid} = $r; $cpu{$pid} = tm($u) + tm($s); }
    close $p;
  }
  my @res;
  for my $root (@roots) {
    my %in = ($root => 1); my $ch = 1;
    while ($ch) { $ch = 0; for my $q (keys %par) { if (!$in{$q} && $in{$par{$q}}) { $in{$q} = 1; $ch = 1 } } }
    my ($r, $c) = (0, 0); for my $q (keys %in) { next unless exists $rss{$q}; $r += $rss{$q}; $c += $cpu{$q} }
    push @res, [$r, $c];
  }
  return @res;
}
open my $o, ">", "$out.tsv" or die; my @prev; my @mx = map { 0 } @roots; my @pk = map { 0 } @roots; my @c0; my @cl; my $n = 0; my $t0 = time;
for my $i (0 .. $secs) {
  my $tn = time; my @s = snap(); print $o join("\t", $i, map { ($_->[0], sprintf("%.2f", $_->[1])) } @s), "\n";
  for my $k (0 .. $#s) {
    $mx[$k] = $s[$k][0] if $s[$k][0] > $mx[$k]; $c0[$k] //= $s[$k][1];
    if (@prev) { my $d = ($s[$k][1] - $prev[$k][1]) * 100; $pk[$k] = $d if $d > $pk[$k]; }
    $cl[$k] = $s[$k][1];
  }
  @prev = @s; $n = $i;
  last if $i == $secs; my $w = 1 - (time - $tn); select(undef, undef, undef, $w > 0 ? $w : 0.05);
}
close $o; open my $u, ">", "$out.sum";
print $u join(" ", map { sprintf("rss_max_kib=%d cpu_mean_pct=%.0f cpu_peak_pct=%.0f", $mx[$_], ($cl[$_] - $c0[$_]) * 100 / ($n || 1), $pk[$_]) } 0 .. $#roots), "\n"; close $u;

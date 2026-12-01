#!/usr/bin/perl
# gen.pl N DIR : N domains zK.test (K = 1..N), 10 records each (SOA, 2 NS, 7 A), one zone file per domain,
# fully qualified owners with explicit TTL (no $ORIGIN/$TTL: the oldest parsers need none).  DIR/zones/zK.test.zone
# plus DIR/q.txt: 300000 random "www.zK.test A" (srand(11)).  The same files serve every server and tool.
use strict; my ($n, $d) = @ARGV; die "usage: gen.pl N DIR\n" unless $n && $d; mkdir $d; mkdir "$d/zones";
for my $i (1 .. $n) {
  open my $f, ">", "$d/zones/z$i.test.zone" or die; my $o = "z$i.test.";
  print $f "$o 300 IN SOA ns1.example.test. host.example.test. 1 3600 600 86400 300\n$o 300 IN NS ns1.example.test.\n$o 300 IN NS ns2.example.test.\n";
  print $f "$o 300 IN A 192.0.2.", $i % 250 + 1, "\nwww.$o 300 IN A 192.0.2.", ($i + 7) % 250 + 1, "\n";
  print $f "h$_.$o 300 IN A 192.0.2.", ($i + $_) % 250 + 1, "\n" for 1 .. 5;
  close $f;
}
open my $q, ">", "$d/q.txt" or die; srand(11);
print $q "www.z", int(rand($n)) + 1, ".test A\n" for 1 .. 300000;

#!/usr/bin/perl
# tests/signzone_escapes.pl - a zone of example.com. whose names have every octet 0 to 255 in a label (the text a zone file has: \DDD), for the oracle test of the zone text of
# karidns-signzone (tests/run_signzone_bind_oracle_test.sh): the owner, the next name of the NSEC records and the names in the data are written as BIND writes them, and a name
# written twice with other case keeps the case of the first.
use strict;
use warnings;
my $bs = chr(92);
print "\$ORIGIN example.com.\n\$TTL 300\n\@ IN SOA ns1 hm 1 7200 3600 1209600 300\n\@ IN NS ns1\nns1 IN A 192.0.2.1\n";
for my $b (0 .. 255) {
    my $mid = sprintf("x%s%03dy", $bs, $b);                         # the octet inside a label
    printf("%s IN A 192.0.2.%d\n", $mid, $b % 250 + 1);
    printf("c%03d IN CNAME %s\n", $b, $mid);                        # ... in the data
}
for my $b (0 .. 255) {
    my $one = sprintf("%s%03d", $bs, $b);                           # the octet as the whole label, and as the first and the last of a label
    printf("%s IN TXT \"t\"\n", $one);
    printf("%s%s IN TXT \"f\"\n", $one, "ab");
    printf("%s%s IN TXT \"l\"\n", "ab", $one);
    printf("e%03d IN MX 10 %s.sub\n", $b, $one);
}
# the case of a name: the first name read for a node (BIND keeps it), also for the next name of an NSEC
print "CaSe IN TXT \"1\"\ncase IN TXT \"2\"\nCASE IN TXT \"3\"\nb.Sub IN TXT \"4\"\nB.sub IN TXT \"5\"\nSUB IN TXT \"6\"\n";
# ... and the case an RRset of a name has: each RRset is written with the name of its own first record, the RRSIGs and the NSEC RR with the name of the first record of the name
print "CaseA IN A 192.0.2.77\ncasea IN TXT \"x\"\nCASEA IN AAAA 2001:db8::77\ncasea IN TXT \"y\"\nw.Casea IN A 192.0.2.78\nW.casea IN TXT \"w\"\n*.Wc IN A 192.0.2.79\n*.WC IN TXT \"wc\"\n";

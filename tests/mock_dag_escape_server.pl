#!/usr/bin/perl
# ==============================================================================
# mock_dag_escape_server.pl - answers with text fields that hold bytes a presentation format must escape, for
# run_dag_escape_test.sh (dag findings dag#3, H8-1, H8-2: URI target, SVCB alpn, CAA tag, DOA media type, EDE EXTRA-TEXT).
# KariDNS does not serve such records (its zone parser refuses most of them), so they come from here.
#
# The first label of the query name picks the answer (the owner is always the query name; type and class as asked):
#   uri1 / uri2   URI 10 1 with a target holding '"', '\', a control byte, DEL, UTF-8 and zone-file specials / a plain one
#   sv1 / sv2     SVCB 1 . alpn with ',', '"', '\', a control byte, a space, UTF-8 and specials / "h3,h2"
#   sv3           SVCB 1 . key65000 with a space, ',', '"', '\', a control byte and UTF-8 (the generic key: already escaped before)
#   caa1 / caa2   CAA 0 with a tag that is not letters and digits (BIND refuses it) / CAA 128 issue "ca.example.test"
#   doa1 / doa2   DOA 1 2 3 with a media type holding '"', a control byte, '\' and UTF-8 / one ending in '"'
#   ede1 .. ede9  A 192.0.2.1 and an EDE 3 (Stale Answer) whose EXTRA-TEXT holds: control bytes and a newline; a NUL; a byte that is no
#                 UTF-8; UTF-8; '"' '\' and "'"; a tab and DEL; an ESC sequence and a UTF-8 encoded C1 control (U+009B); a UTF-8
#                 encoded surrogate (U+D800) and U+FFFF (BIND lets them pass, no YAML stream may hold them); U+2028 and U+2029
#                 (valid, but YAML parsers fold them as line breaks)
#   anything else A 192.0.2.1
# Every query is logged on stdout as "Q <qname> <qtype>"; "ready" once it listens.  UDP only.  No real names: .test only.
# ==============================================================================
use strict;
use warnings;
use IO::Socket::INET;
use Getopt::Long;

my ($port, $host) = (15353, '127.0.0.1');
GetOptions('port=i' => \$port, 'host=s' => \$host) or die "usage: $0 --port N\n";
my $udp = IO::Socket::INET->new(LocalAddr => $host, LocalPort => $port, Proto => 'udp', ReuseAddr => 1) or die "udp $port: $!\n";
$| = 1;
$SIG{INT} = $SIG{TERM} = sub { exit 0 };
print "ready\n";

sub cs { return chr(length $_[0]) . $_[0] }    # a <character-string>
my $a1 = pack('C4', 192, 0, 2, 1);
my %rd = (
    uri1 => [256, pack('nn', 10, 1) . "a\x22b\x5cc\x01 d\x7f\xc3\xa9;\x40(x)"],
    uri2 => [256, pack('nn', 10, 1) . "https://www.example.test/"],
    sv1  => [64, pack('n', 1) . "\x00" . pack('n', 1) . do {
                 my $v = join('', map { cs($_) } ("h2", "a,b", "q\x22x", "b\x5cs", "c\x01d", "sp ace", "\xc3\xa9", "s;\x40(x)"));
                 pack('n', length $v) . $v }],
    sv2  => [64, pack('n', 1) . "\x00" . pack('n', 1) . do { my $v = cs("h3") . cs("h2"); pack('n', length $v) . $v }],
    sv3  => [64, pack('n', 1) . "\x00" . pack('n', 65000) . do { my $v = "a b,c\x22d\x5ce\x01\xc3\xa9;"; pack('n', length $v) . $v }],
    caa1 => [257, "\x00" . cs("is\x01s;u\x40e\x22\x5c x(y)") . "v\x02al"],
    caa2 => [257, "\x80" . cs("issue") . "ca.example.test"],
    doa1 => [259, pack('NNC', 1, 2, 3) . cs("te\x22x\x01t\x5c \xc3\xa9") . "\x01\x02"],
    doa2 => [259, pack('NNC', 1, 2, 3) . cs("image/png\x22") . "\x01\x02"],
);
my %ede = (
    ede1 => "a\x01b\nc",
    ede2 => "ab\x00cd",
    ede3 => "ab\xffcd",
    ede4 => "caf\xc3\xa9",
    ede5 => "q\x22x\x5cy'z",
    ede6 => "tab\there\x7f!",
    ede7 => "\x1b[31mred\xc2\x9bok",
    ede8 => "a\xed\xa0\x80b\xef\xbf\xbfc",
    ede9 => "a\xe2\x80\xa8b\xe2\x80\xa9c",
);

while (1) {
    my $peer = $udp->recv(my $m, 65535) or next;
    next if length($m) < 17;
    my ($off, @l) = (12);
    while ($off < length $m) {
        my $len = ord(substr($m, $off, 1));
        $off++;
        last if $len == 0;
        push @l, substr($m, $off, $len);
        $off += $len;
    }
    next if $off + 4 > length $m;
    my $q = substr($m, 12, $off + 4 - 12);
    my $qt = unpack('n', substr($m, $off, 2));
    my $key = lc($l[0] // '');
    print "Q " . join('.', @l) . ". $qt\n";
    my $r = $rd{$key} // [1, $a1];
    my $an = "\xc0\x0c" . pack('nnNn', $r->[0], 1, 300, length $r->[1]) . $r->[1];
    my $o = exists $ede{$key} ? pack('nnn', 15, 2 + length $ede{$key}, 3) . $ede{$key} : '';
    my $opt = "\x00" . pack('nnNn', 41, 1232, 0, length $o) . $o;
    $udp->send(substr($m, 0, 2) . pack('nnnnn', 0x8400, 1, 1, 0, 1) . $q . $an . $opt, 0, $peer);
}

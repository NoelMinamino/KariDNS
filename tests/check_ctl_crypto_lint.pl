#!/usr/bin/perl
# check_ctl_crypto_lint.pl - what the control channel must never contain (docs/kdctl1-spec.md 3.4, 6.7, 9.3 and 18.2).
#
# In every .c and .h file of src/ctl/ and src/ctrld/ (rules 1 and 6 also in the control tools and the server's side of the channel):
#   1. EVP_PKEY_derive_set_peer_ex(): with its last argument 0 it leaves out the check of the peer's key; EVP_PKEY_derive_set_peer() always checks;
#   2. the OpenSSL parameters that take the randomness away or change the message format of ML-KEM and ML-DSA, as a string or by the OSSL_* macro:
#      ikme, deterministic, test-entropy, mu, message-encoding.  ctl_selftest.c alone may use ikme and deterministic: known answers need them;
#   3. EVP_PKEY_CTX_set_params() and friends with a macro of such a parameter (covered by 2);
#   4. rand(), random(), srand() and arc4random() families: random bytes come from OpenSSL's RAND_* only;
#   5. memcmp() on something that is called tag or mac: CRYPTO_memcmp() compares secrets;
#   6. an option that switches the approval of an enrollment off (no-approve, auto-approve), also in the control tools.
# Comments do not count: the text above has to be allowed to explain itself.
#
# Usage: perl tests/check_ctl_crypto_lint.pl [--root DIR]     (DIR: the top of a checkout; default: the one this script is in)
# Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Basename qw(basename dirname);
use File::Spec;
use Cwd qw(abs_path);

my $root;
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--root DIR]\n"; exit 0; }
    else { die "unknown argument: $a\n"; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;

my @ctl = sort glob("'$root/src/ctl/*.[ch]' '$root/src/ctrld/*.[ch]'");
# the control tools and the server's side of the channel: only rules 1 and 6 (they may use rand() for other things)
my @other = sort grep { basename($_) =~ /ctl|ctrl|control|remote/ } glob("'$root/tools/admin/*.[ch]' '$root/src/server/*/*.[ch]'");
@ctl or die "$root/src/ctl: no source files\n";

# the text with comments blanked out, line numbers kept; strings and character constants stay
sub code_of {
    my ($f) = @_;
    open my $h, '<', $f or die "$f: $!\n";
    local $/;
    my $t = <$h>;
    close $h;
    $t =~ s{("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(/\*.*?\*/|//[^\n]*)}{ defined $1 ? $1 : do { (my $c = $2) =~ s/[^\n]//g; " $c" } }gse;
    return $t;
}

my @fail;
sub look {
    my ($f, $t, $re, $why) = @_;
    (my $rel = $f) =~ s{^\Q$root\E/}{};
    while ($t =~ /$re/g) {
        my $line = 1 + (substr($t, 0, $-[0]) =~ tr/\n//);
        push @fail, "$rel:$line: $why";
    }
}

my $PEER = qr/\bEVP_PKEY_derive_set_peer_ex\b/;
my $PEER_WHY = 'EVP_PKEY_derive_set_peer_ex(): use EVP_PKEY_derive_set_peer(), which always checks the key (3.4)';
my $APPROVE = qr/(?:no|auto)[-_]?approve/i;
my $APPROVE_WHY = 'an option without approval of an enrollment must not exist (9.3)';
for my $f (@ctl) {
    my $t = code_of($f);
    look($f, $t, $PEER, $PEER_WHY);
    look($f, $t, $APPROVE, $APPROVE_WHY);
    my $testing = basename($f) eq 'ctl_selftest.c' ? '' : 'ikme|deterministic|';
    look($f, $t, qr/"(?:${testing}test-entropy|mu|message-encoding)"/, 'this OpenSSL parameter is forbidden here (6.7)');
    my $macro = basename($f) eq 'ctl_selftest.c' ? '' : 'KEM_PARAM_IKME|SIGNATURE_PARAM_DETERMINISTIC|';
    look($f, $t, qr/\bOSSL_(?:${macro}SIGNATURE_PARAM_(?:TEST_ENTROPY|MU|MESSAGE_ENCODING))\b/, 'this OpenSSL parameter is forbidden here (6.7)');
    look($f, $t, qr/\b(?:s?rand|s?random|[dlmn]rand48|arc4random\w*)\s*\(/, 'random bytes come from RAND_bytes() / RAND_priv_bytes() only');
    look($f, $t, qr/(?<!CRYPTO_)\bmemcmp\s*\([^;]*\b\w*(?:tag|mac)\b[^;]*\)/i, 'compare a tag or a MAC with CRYPTO_memcmp()');
}
for my $f (@other) {
    my $t = code_of($f);
    look($f, $t, $PEER, $PEER_WHY);
    look($f, $t, $APPROVE, $APPROVE_WHY);
}

if (@fail) {
    print "check_ctl_crypto_lint: FAIL (", scalar(@fail), ")\n";
    print "  $_\n" for @fail;
    exit 1;
}
print "check_ctl_crypto_lint: OK (", scalar(@ctl), " files of src/ctl/ and src/ctrld/, ", scalar(@other), " others)\n";
exit 0;

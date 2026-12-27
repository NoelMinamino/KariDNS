#!/usr/bin/perl
# fake_karidns_ctrl.pl - stands in the place of karidns-ctrl for the tests of programs that run it (the WebAdmin), where there is no server or no OpenSSL 3.5.
#
# The command line, what standard input may have, the lines of an answer, the profile over descriptors and the exit status are those of docs/karidns-ctrl.md;
# tests/run_ctrl_fake_test.sh compares them with the real program.  There is no network and no cryptography.
#
# What the servers answer is in the directory $FAKE_KARIDNS_CTRL:
#   answers.json    { "SERVER/OP/ZONE": {...}, "SERVER/OP": {...}, "OP": {...} }: the first one that is there; {"status":"ok","data":{...},"text":"...","code":"..."}.
#                   Without one: status ok, and for hello, status, store and stats the members of a server that has just started (%NEW).  SERVER is the "name" of the profile.  An
#                   obspage has its rows in "data":{"rows":[...]} and gets pages of 128, or of "page" rows; a row gets the members that a server gives and it does not have
#   silent          the names of servers that do not answer (one per line)
#   hold            how many seconds the answers take after the requests were sent; not longer than --timeout, and then they are lost
#   fpr             the fingerprint of the key of this host; a profile of another key is refused then
#   next.SERVER     {"pk":"...","locator":"..."}: the server offers this next key, and takes the confirmation of it into acked.SERVER
#   code            what `enroll` accepts as a code
#   enroll          "wait": `enroll` ends before the approval (status 9); "no": root says no (status 1)
#   requests.jsonl  written: one line per request that was "sent", with "server"
use strict;
use warnings;
use Fcntl qw(:flock);
use IO::Handle;
use JSON::PP ();
use MIME::Base64 ();
binmode STDIN;
binmode STDOUT;
$| = 1;
my $J = JSON::PP->new->utf8->canonical;
my $DIR = $ENV{FAKE_KARIDNS_CTRL} // '';
my $NAME = qr/^[A-Za-z0-9._-]{1,63}\z/;
my $HEX32 = qr/^[0-9a-f]{32}\z/i;
my @keep;

sub local_error { print STDERR "karidns-ctrl: $_[0]\n"; exit 2 }
sub slurp { my ($f) = @_; open my $h, '<:raw', $f or return undef; local $/; my $d = <$h>; close $h; return $d }
sub hex32 { return join '', map { sprintf '%02x', int rand 256 } 1 .. 16 }
sub dec { my ($s) = @_; utf8::decode($s); return $s }

# one object of strings, whole numbers and booleans; dies with the reason
sub one_object {
    my ($t) = @_;
    my %o;
    my $str = qr/"((?:[^"\\\x00-\x1f]|\\(?:["\\\/bfnrt]|u[0-9a-fA-F]{4}))*)"/;
    utf8::decode(my $u = $t) or die "not UTF-8\n";
    $t =~ /\G[ \t\r]*\{[ \t\r]*/gc or die "not an object\n";
    if ($t !~ /\G\}/gc) {
        while (1) {
            $t =~ /\G$str[ \t\r]*:[ \t\r]*/gc or die "not a member\n";
            my $k = $J->decode("[\"$1\"]")->[0];
            die "a member twice\n" if exists $o{$k};
            if ($t =~ /\G$str/gc) {
                my $v = $J->decode("[\"$1\"]")->[0];
                die "a character that is not possible\n" if $v =~ /\x00/;
                utf8::encode($v);
                $o{$k} = [ 's', $v ];
            } elsif ($t =~ /\G(0|[1-9][0-9]{0,19})(?![0-9.eE])/gc) {
                die "a number that is too large\n" if length $1 == 20 && $1 gt '18446744073709551615';
                $o{$k} = [ 'n', $1 ];
            } elsif ($t =~ /\G(true|false)\b/gc) {
                $o{$k} = [ 'b', $1 eq 'true' ];
            } else {
                die "a value that is not a string, a whole number, true or false\n";
            }
            last if $t =~ /\G[ \t\r]*\}/gc;
            $t =~ /\G[ \t\r]*,[ \t\r]*/gc or die "neither , nor }\n";
        }
    }
    $t =~ /\G[ \t\r]*\z/gc or die "something behind the object\n";
    return \%o;
}

my %ZONE = map { $_ => 1 } qw(zonestatus observatory stats reload-zone notify retransfer rollback);
my %CHANGE = map { $_ => 1 } qw(reload reload-zone reconfig notify retransfer rollback);
my %SERIAL = map { $_ => 1 } qw(reload-zone notify retransfer rollback);
my %OP = map { $_ => 1 } keys %ZONE, keys %CHANGE, qw(hello result status obspage dbstatus store ipcstats plugins);
my %TYPE = (id => 's', op => 's', zone => 's', view => 's', force => 'b', local => 'b', if_serial => 'n', pattern => 's', limit => 'n', cursor => 's', all => 'b', request_id => 's',
    if_instance => 's', query_request_id => 's');

# what a server without anything to do says (28db17bf, the counters that are 0 left out where there are many)
my %NEW = (
    hello => { 'rpc-version' => 1, 'server-time-us' => 1798313234654306, 'server-name' => 'ns.example.test', 'peer-name' => 'webadmin', rights => 'read,reload,reload-zone,reconfig,retransfer' },
    status => { version => '0.8.0', hostname => 'ns.example.test', os => 'FreeBSD', os_release => '15.1-RELEASE', machine => 'amd64', config_file => '/usr/local/etc/karidns/karidns.conf', boot_time => 1798313233,
        last_configured_time => 1798313233, zones => 0, worker_threads => 1, frontend_alive => JSON::PP::true, query_logging => JSON::PP::false, zone_bytes_other_resident => 6176, db_state => 'none', db_start_ms => 0,
        db_zones_unread => 0, store_fill => 'none', store_fill_since => 0, ctrl_sessions => 1, ctrl_handshakes => 3, ctrl_drop_time => 0 },
    store => { schema => 1, store_time_unix => 1798313234, store_state => 'none', store_attach_count => 0, store_memory_level => 'ok', store_entries_available => 0 },
    stats => { zones => 0, queries_udp => 0, queries_tcp => 0, responses_noerror => 0, alerts_active => 0, alerts_zones => 0, alerts_check_us => 0, alerts_build_us => 0 },
    dbstatus => { state => 'none', start_ms => 0, zones_unread => 0, start_dropped => 0 },
);
my %ROW = (view => '__default__', role => 'primary', serial => 0, last_transfer_time => 0, queries_udp => 0, queries_tcp => 0, map { $_ => 0 } qw(responses_noerror responses_nxdomain responses_servfail
    responses_refused nodata_responses edns_queries dnssec_ok_queries ecs_queries rrl_dropped rrl_slipped notify_sent notify_acknowledged transfers_in_axfr transfers_in_ixfr transfers_in_failures
    wirecache_hit wirecache_miss));

sub has_member {
    my ($op, $k) = @_;
    return 1 if $k =~ /^(?:id|op|request_id|if_instance)$/;
    return $ZONE{$op} if $k =~ /^(?:zone|view)$/;
    return $op eq 'reload-zone' if $k eq 'force';
    return $op eq 'rollback' if $k eq 'local';
    return $SERIAL{$op} if $k eq 'if_serial';
    return $op eq 'result' if $k eq 'query_request_id';
    return $op eq 'obspage';
}

sub request {
    my ($t, $seen) = @_;
    my $o = one_object($t);
    die "\"id\" and \"op\" have to be there, as strings\n" if grep { !$o->{$_} || $o->{$_}[0] ne 's' } qw(id op);
    my ($id, $op) = ($o->{id}[1], $o->{op}[1]);
    my $chars = length dec($id);
    die "\"id\" has 1 to 64 characters\n" if $chars < 1 || $chars > 64;
    die "this \"id\" was used on an earlier line\n" if $seen->{$id}++;
    die "an operation that `call` does not have\n" if !$OP{$op};
    for my $k (sort keys %$o) {
        die "a member that is not known\n" if !$TYPE{$k};
        die "a member that this operation does not have: $k\n" if !has_member($op, $k);
        die "a member of the wrong type: $k\n" if $o->{$k}[0] ne $TYPE{$k};
    }
    my %q = map { $_ => $o->{$_}[1] } keys %$o;
    die "\"zone\" has 1 to 1004 octets\n" if defined $q{zone} && (length $q{zone} < 1 || length $q{zone} > 1004);
    die "this operation needs a \"zone\"\n" if $ZONE{$op} && $op ne 'stats' && !defined $q{zone};
    die "\"view\" has 1 to 63 octets\n" if defined $q{view} && (length $q{view} < 1 || length $q{view} > 63);
    die "\"if_serial\" is a number up to 4294967295\n" if defined $q{if_serial} && $q{if_serial} > 4294967295;
    die "\"pattern\" has 255 octets at most\n" if defined $q{pattern} && length $q{pattern} > 255;
    die "\"limit\" is a number from 1 to 100000\n" if defined $q{limit} && ($q{limit} < 1 || $q{limit} > 100000);
    die "\"cursor\" is not the next_cursor of an answer\n"
        if defined $q{cursor} && ($q{cursor} eq '' || $q{cursor} !~ m{^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\z});
    for my $k (qw(request_id if_instance query_request_id)) {
        die "\"$k\" has 32 hexadecimal digits\n" if defined $q{$k} && $q{$k} !~ $HEX32;
    }
    die "`result` needs a \"query_request_id\"\n" if $op eq 'result' && !defined $q{query_request_id};
    die "\"request_id\" of a request that changes something needs \"if_instance\" beside it\n" if $CHANGE{$op} && defined $q{request_id} && !defined $q{if_instance};
    $q{request_id} = lc($q{request_id} // hex32());
    return \%q;
}

sub options {
    my ($allowed, @a) = @_;
    my %o;
    while (@a) {
        my ($k, $v) = split /=/, shift @a, 2;
        local_error("unknown option $k") if $k !~ /^--/ || !grep { $_ eq $k } @$allowed;
        $v = shift @a if !defined $v;
        local_error("$k needs a value") if !defined $v || $v eq '';
        local_error("$k is given twice") if exists $o{$k};
        local_error("$k: not a number that is possible here")
            if ($k eq '--timeout' && ($v !~ /^[0-9]{1,3}\z/ || $v < 1 || $v > 600)) || ($k =~ /-fd$/ && ($v !~ /^[0-9]{1,9}\z/ || $v < 3));
        $o{$k} = $v;
    }
    local_error('--profile-fd and --profile-out-fd are the same descriptor') if defined $o{'--profile-fd'} && ($o{'--profile-out-fd'} // -1) == $o{'--profile-fd'};
    return \%o;
}

sub key_ok { my ($k) = @_; return ref $k eq 'HASH' && ($k->{pk} // '') =~ m{^[A-Za-z0-9+/]{3456}\z} && ($k->{locator} // '') =~ $HEX32 }
sub profile_check {
    my ($t, $what) = @_;
    my $p = eval { $J->decode($t) };
    my $ok = ref $p eq 'HASH' && ($p->{v} // 0) eq 1 && ($p->{name} // '') =~ $NAME && key_ok($p) && ($p->{key_fpr} // '') =~ $HEX32 && defined $p->{approved} && ($p->{addr} // '') =~ /:[0-9]+\z/
        && (!exists $p->{next} || key_ok($p->{next})) && !grep { !/^(?:v|name|addr|pk|locator|key_fpr|approved|next|rotate)$/ } keys %$p;
    local_error("the profile $what cannot be used") if !$ok;
    return $p;
}

sub state_dir {
    my ($o) = @_;
    return $o->{'--state-dir'} if defined $o->{'--state-dir'};
    return "$ENV{HOME}/.karidns-ctrl" if ($ENV{HOME} // '') =~ m{^/};
    local_error('HOME is not set: give the state directory with --state-dir');
}

# a profile that has changed: to its file, or as a line on the descriptor
sub profile_out {
    my ($p, $fd, $disk) = @_;
    my $t = $J->encode($p) . "\n";
    if (defined $disk) {
        open my $h, '>:raw', $disk or local_error("the profile cannot be written: $!");
        print $h $t;
        close $h;
    }
    if (defined $fd) {
        open my $h, '>>&=', $fd or local_error("descriptor $fd: $!");
        $h->autoflush(1);
        print $h $t;
        push @keep, $h;                            # (closing it would close the descriptor)
    } elsif (!defined $disk) {
        print STDERR "karidns-ctrl: WARNING: the profile of $p->{name} has changed, and there is no --profile-out-fd to give it to\n";
    }
}

sub answer {
    my ($p, $q, $answers, $instance) = @_;
    my @key = ("$p->{name}/$q->{op}", $q->{op});
    unshift @key, "$p->{name}/$q->{op}/$q->{zone}" if defined $q->{zone};
    my ($a) = grep { defined } map { $answers->{$_} } @key;
    $a //= $NEW{$q->{op}} ? { data => $NEW{$q->{op}} } : {};
    my %line = (id => dec($q->{id}), op => $q->{op}, status => $a->{status} // 'ok', request_id => $q->{request_id}, instance => $instance);
    for my $k (qw(text code)) { $line{$k} = $a->{$k} if exists $a->{$k} }
    if ($q->{op} ne 'obspage' || $line{status} ne 'ok') {
        $line{data} = $a->{data} if $a->{data};
        print $J->encode(\%line), "\n";
        return $line{status} eq 'ok';
    }
    my $rows = $a->{data}{rows} // [];
    my $page = $a->{page} // 128;
    my $at = defined $q->{cursor} ? unpack('N', MIME::Base64::decode_base64($q->{cursor}) . "\0\0\0\0") : 0;
    my $left = $q->{limit} // ($q->{all} ? 100000 : $page);
    while (1) {
        my $n = $page < $left ? $page : $left;
        my @r = map { +{ %ROW, %{ $rows->[$_] } } } grep { $_ < @$rows } $at .. $at + $n - 1;
        $at += @r;
        $left -= @r;
        my $rest = $at < @$rows;
        my $go_on = $q->{all} && $rest && $left > 0;
        my %data;
        $data{rows} = \@r if @r;
        $data{next_cursor} = MIME::Base64::encode_base64(pack('N', $at), '') if $rest && !$go_on;
        my %l = %line;
        $l{data} = \%data if %data;
        if ($go_on) { $l{more} = JSON::PP::true; $line{request_id} = hex32() }
        print $J->encode(\%l), "\n";
        last if !$go_on;
    }
    return 1;
}

sub call {
    my $o = options([qw(--server --profile-fd --profile-out-fd --state-dir --timeout)], @_);
    my $by_name = defined $o->{'--server'};
    local_error('call needs either --server NAME or --profile-fd N, and --profile-out-fd belongs to the second one')
        if $by_name == defined $o->{'--profile-fd'} || ($by_name && defined $o->{'--profile-out-fd'});
    my $dir = state_dir($o);
    my ($p, $disk);
    if ($by_name) {
        my $s = $o->{'--server'};
        local_error("$s is not a name") if $s !~ $NAME || $s =~ /^\./;
        $disk = "$dir/servers/$s";
        $p = profile_check(slurp($disk) // local_error("there is no server $s here: `karidns-ctrl enroll` adds one"), $s);
    } else {
        open my $h, '<&=', $o->{'--profile-fd'} or local_error("the profile cannot be read from descriptor $o->{'--profile-fd'}: $!");
        local $/;
        $p = profile_check(<$h> // '', 'of --profile-fd');
    }
    my $in = do { local $/; <STDIN> } // '';
    local_error('standard input: more than 1 MiB') if length $in > 1 << 20;
    my @lines = split /\n/, $in, -1;
    pop @lines if @lines && $lines[-1] eq '';      # (what follows the last line end)
    my (@q, %seen);
    for my $n (1 .. @lines) {
        my $l = $lines[$n - 1];
        local_error("line $n: longer than 64 KiB") if length $l > 65536;
        local_error("line $n: more than 1,024 requests") if @q == 1024;
        my $q = eval { request($l, \%seen) };
        if (!$q) { chomp(my $e = $@); local_error("line $n: $e") }
        push @q, $q;
    }
    local_error('standard input has no request: one JSON object per line is expected') if !@q;
    if (defined(my $own = slurp("$DIR/fpr"))) {
        chomp $own;
        local_error("the profile of $p->{name} belongs to another key than the one in client.key") if lc $p->{key_fpr} ne $own;
    }
    if (grep { $_ eq $p->{name} } split /\s+/, slurp("$DIR/silent") // '') {
        print STDERR "karidns-ctrl: no answer from $p->{addr}: wrong address or port, firewall, clock off by more than the window (120 s), key unknown or revoked, or the server is down\n";
        print $J->encode({ id => dec($_->{id}), op => $_->{op}, status => 'no-answer', request_id => $_->{request_id}, text => 'no session with the server; nothing was sent' }), "\n" for @q;
        return 9;
    }
    # the next key of the server: handed out in one run, confirmed in the one that brings it back; with a profile on disk both at once
    if (defined(my $next = slurp("$DIR/next.$p->{name}"))) {
        my $k = $J->decode($next);
        if ($p->{pk} ne $k->{pk}) {
            if ($by_name || ($p->{next} && $p->{next}{pk} eq $k->{pk} && $p->{next}{locator} eq $k->{locator})) {
                open my $h, '>', "$DIR/acked.$p->{name}" or local_error("acked: $!");
                print $h $k->{locator};
                close $h;
                @$p{qw(pk locator)} = @$k{qw(pk locator)};
                delete $p->{next};
            } else {
                $p->{next} = { pk => $k->{pk}, locator => $k->{locator} };
            }
            $p->{approved} = JSON::PP::true;
            profile_out($p, $o->{'--profile-out-fd'}, $disk);
        }
    }
    if (!$p->{approved}) {
        $p->{approved} = JSON::PP::true;
        profile_out($p, $o->{'--profile-out-fd'}, $disk);
    }
    for my $q (@q) {
        open my $log, '>>', "$DIR/requests.jsonl" or local_error("requests.jsonl: $!");
        flock $log, LOCK_EX;
        print $log $J->encode({ (map { $_ => dec($q->{$_}) } keys %$q), server => $p->{name} }), "\n";
        close $log;
    }
    if (my $hold = slurp("$DIR/hold")) {
        my $limit = $o->{'--timeout'} // 15;
        select undef, undef, undef, $hold < $limit ? $hold : $limit;
        if ($hold >= $limit) {
            print $J->encode({ id => dec($_->{id}), op => $_->{op}, status => 'lost', request_id => $_->{request_id}, text => 'the session ended after the request had been sent; its outcome is not known' }), "\n" for @q;
            return 1;
        }
    }
    my $answers = eval { $J->decode(slurp("$DIR/answers.json") // '{}') } // local_error("answers.json: $@");
    my $instance = substr(unpack('H*', $p->{name}) . '0' x 32, 0, 32);
    my $bad = 0;
    for my $q (@q) {
        $bad = 1 if !answer($p, $q, $answers, $instance);
    }
    return $bad;
}

sub key_fpr { my $f = slurp("$DIR/fpr") // '0123456789abcdef' x 2; chomp $f; return $f }
sub key_line { return 'Key fingerprint of this host: ' . join(' ', unpack '(A4)8', key_fpr()) . "\n" }

sub enroll {
    my $o = options([qw(--server --name --profile-out-fd --state-dir --timeout)], @_);
    my ($a, $name) = @$o{qw(--server --name)};
    local_error('enroll needs --server ADDR[:PORT] and --name NAME') if !defined $a || !defined $name;
    local_error("$name is not a name") if $name !~ $NAME || $name =~ /^\./;
    $a = "[$a]" if $a =~ /^[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*\z/i;
    $a .= ':954' if $a !~ /[\].0-9]:[0-9]+\z/;
    local_error("$o->{'--server'} is not an address") if $a !~ /^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9a-f:.]+\]):[0-9]{1,5}\z/i;
    my $dir = state_dir($o);
    print key_line();
    my $code = <STDIN> // '';
    my $want = slurp("$DIR/code") // '';
    s/[ \n-]//g for $code, $want;
    local_error('this is not an enrollment code of `karictl remote enroll`: 64 characters in 8 groups; its last characters find typing errors') if $code !~ /^[A-Z2-7]{64}\z/i;
    if (uc $code ne uc $want) {
        print STDERR "karidns-ctrl: no answer from $a\n";
        return 9;
    }
    my $p = { v => 1, name => $name, addr => $a, pk => 'A' x 3456, locator => hex32(), key_fpr => key_fpr(), approved => JSON::PP::false };
    my $disk;
    if (!defined $o->{'--profile-out-fd'}) {
        mkdir $dir, 0700;
        mkdir "$dir/servers", 0700;
        $disk = "$dir/servers/$name";
    }
    profile_out($p, $o->{'--profile-out-fd'}, $disk);
    print 'Waiting for approval on the server.  Fingerprint of this host: ' . join(' ', unpack '(A4)8', key_fpr()) . "\n";
    my $root = slurp("$DIR/enroll") // '';
    if ($root =~ /no/) {
        print STDERR "karidns-ctrl: the server did not approve this host, or the enrollment window has closed\n";
        return 1;
    }
    if ($root =~ /wait/) {
        print STDERR "karidns-ctrl: there was no decision in time.  If this host is approved later, `karidns-ctrl call --server $name` will work; if not, enroll it again\n";
        return 9;
    }
    $p->{approved} = JSON::PP::true;
    profile_out($p, $o->{'--profile-out-fd'}, $disk);
    print "Enrolled: $name\n";
    return 0;
}

my $cmd = shift @ARGV // '';
if ($cmd eq '--version') { print "karidns-ctrl (a test double)\n"; exit 0 }
if ($cmd eq '--self-test') { print "self-test passed: a test double, nothing was computed\n"; exit 0 }
if ($cmd eq 'keygen') {
    my $o = options([qw(--name --pubkey-out --state-dir)], @ARGV);
    local_error('keygen needs --name NAME') if ($o->{'--name'} // '') !~ $NAME;
    if (defined $o->{'--pubkey-out'}) {
        open my $h, '>:raw', $o->{'--pubkey-out'} or local_error("--pubkey-out: $!");
        print $h "\0" x 2592;
        close $h;
    }
    print key_line() . "On the server: karictl remote enroll --name $o->{'--name'} --allow read --expect-fingerprint " . key_fpr() . "\n";
    exit 0;
}
local_error('unknown command') if $cmd ne 'call' && $cmd ne 'enroll';
local_error('FAKE_KARIDNS_CTRL is not the directory of a test') if !-d $DIR;
exit($cmd eq 'call' ? call(@ARGV) : enroll(@ARGV));

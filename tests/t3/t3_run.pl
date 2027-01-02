#!/usr/bin/perl
# ==============================================================================
# tests/t3/t3_run.pl - the distribution test: real servers, edits and faults at random, and the model that says of every answer whether it may be (0.8 B3, T3)
# ==============================================================================
# Usage: t3_run.pl topology SETUP        the servers and ways of a set-up, for tests/lib_t3.sh, which makes the directories and keys
#        t3_run.pl run SETUP WORLD       WORLD: the file of lib_t3.sh that says where everything is
# Environment: T3_SEED, T3_SECONDS (of faults, 40), T3_ROUND (so many of them between two times of rest, 60), T3_FAULTS (what is left out: "clock,full,expire,moves"), T3_VERBOSE=1, T3_STOP=1 (the first round with a failure is the last one)
#              T3_ZONES=N: no faults, but the acceptance of the design (section 11): N zones that come, change in each way and go, and how long each takes with default limits
#              T3_PLAN="..."  nothing at random, but these steps, for the shortest way to something that a random run has found:
#                catalog (it is broken) | full SERVER store,SECONDS | disk SERVER SECONDS (a new one, and the database stays away for 35 s more) | loader SERVER (kill -9) | end SERVER SECONDS (kill -9, if a fault at random could do it now)
#                data ZONE,... | gone ZONE,... | broken ZONE | kill SERVER SECONDS | hold SERVER (kill -9, and it stays away) | release SERVER | clock SERVER SECONDS (0: right again) | cut WAY SECONDS | wait SECONDS | rest     with ";" between
#
# One loop does everything: it asks every server for every zone all the time (T3Model.pm judges the answers), writes the edits to the origins, and starts and ends the faults.  What happens comes
# from the seed alone, and the seed is said at the start and after a failure; when exactly it happens is up to the host.
#
# The zones, all with the number of their last edit in the MNAME of the SOA and in the TXT record "v":
#   s0 ...  never edited         b0 ...  edited, also with the same serial or a lower one      big0  3000 records, one or all of them edited
#   g0 ...  come and go          x0 ...  edited, with an EXPIRE of about a minute              m0 ... 200 zones that come and go together
#   c0 ...  their file is broken, and repaired with the next edit
#   v0 ...  with two feeds: go from one feed to the other (moves())
use strict;
use warnings;
use File::Basename;
use IO::Select;
use IO::Socket::INET;
use POSIX qw(WNOHANG);
use Socket qw(SOL_SOCKET SO_RCVBUF MSG_DONTWAIT);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Time::Local qw(timegm);
use lib dirname(__FILE__);
use T3Groups;
use T3Model;

# file: primary zones of files; db: of an SQLite3 database, with a zone store; named: a primary of BIND; replica: takes a feed; relay: ... and gives it on; secondary: by AXFR and a catalog zone, and
# gives them.  expire: of the zones x.  A replica hears of its origin every 30 s, and one level more adds as much; after a kill -9 it goes by times that were
# stored up to a minute before
my %SET = (
    files => { servers => [ [ 'O', 'file' ], [ 'L', 'replica', 'O' ], [ 'K', 'replica', 'O' ] ], expire => 45 },
    db => { servers => [ [ 'O1', 'db' ], [ 'O2', 'file' ], [ 'L', 'replica', 'O1', 'O2' ] ], expire => 45 },
    chain => { servers => [ [ 'O', 'file' ], [ 'R1', 'relay', 'O' ], [ 'R2', 'relay', 'R1' ], [ 'L', 'replica', 'R2', 'R1' ] ], expire => 170 },
    cross => { servers => [ [ 'O', 'db' ], [ 'R1', 'relay', 'O', 'R2' ], [ 'R2', 'relay', 'O', 'R1' ], [ 'L', 'replica', 'R1', 'R2' ] ], expire => 170 },
    axfr => { servers => [ [ 'P', 'file' ], [ 'S', 'secondary', 'P' ], [ 'L', 'replica', 'S' ] ], expire => 110 },
    xfr => { servers => [ [ 'P', 'file' ], [ 'S', 'secondary', 'P' ] ], expire => 60 },          # (the first half of axfr by itself: no feed)
    named => { servers => [ [ 'P', 'named' ], [ 'S', 'secondary', 'P' ], [ 'L', 'replica', 'S' ] ], expire => 110 },
    # two feeds: a server that takes both and gives both on, and one that takes both from that one.  The zones with an odd number are of b
    two => { servers => [ [ 'P1', 'file' ], [ 'P2', 'file' ], [ 'S1', 'secondary', 'P1' ], [ 'S2', 'secondary', 'P2' ], [ 'R', 'relay', 'S1', 'S2' ], [ 'L', 'replica', 'R' ] ], expire => 290,
        feeds => { a => [qw(P1 S1 R L)], b => [qw(P2 S2 R L)] } },
);
my ($mode, $setup, $world) = @ARGV;
my $set = $SET{ $setup // '' } or die "set-ups: @{[ sort keys %SET ]}\n";
if ($mode eq 'topology') { print join(' ', @$_), "\n" for @{ $set->{servers} }; exit 0 }

my $seed = length($ENV{T3_SEED} // '') ? $ENV{T3_SEED} : int(time() * 7919 + $$) % 1000000;
srand($seed);
$| = 1;
my $seconds = $ENV{T3_SECONDS} // 40;
my $round_s = $ENV{T3_ROUND} // 60;
my %without = map { $_ => 1 } split /[ ,]+/, $ENV{T3_FAULTS} // '';
my $by_axfr = grep { $_->[1] eq 'secondary' } @{ $set->{servers} };
sub now { clock_gettime(CLOCK_MONOTONIC) }
my $T0 = now();
sub said { printf "%7.1f  %s\n", now() - $T0, $_[0] }
sub talk { said($_[0]) if $ENV{T3_VERBOSE} }
my ($checks, $fails, %count) = (0, 0);
sub pass { $checks++; said("PASS: $_[0]") }
sub fail { $checks++; $fails++; said("FAIL: $_[0]") }

# ---- the world
my (%S, %W, @names, $path, $clock, $dir);
{
    open my $f, '<', $world or die "$world: $!\n";
    while (<$f>) {
        my ($k, @v) = split;
        if ($k eq 'server') { my ($n, $d, $p, $cp, $cu, $tu) = @v; $S{$n} = { name => $n, dir => $d, port => $p, cp => $cp, cu => $cu, tu => $tu, disk => {}, log => "$d/s.log", logpos => 0 }; push @names, $n }
        elsif ($k eq 'way') { $W{"$v[0]_$v[1]"} = { from => $v[0], to => $v[1], port => $v[2] } }
        elsif ($k eq 'disk') { $S{ $v[0] }{disk}{ $v[1] } = 1 }
        elsif ($k eq 'clock') { $clock = $v[0] }
        elsif ($k eq 'dir') { $dir = $v[0] }
    }
}
for (@{ $set->{servers} }) { my ($n, $kind, @up) = @$_; @{ $S{$n} }{qw(kind up)} = ($kind, \@up) }
my @origins = grep { !@{ $S{$_}{up} } } @names;
my @takers = grep { @{ $S{$_}{up} } } @names;
my %bin = map { $_ => $ENV{$_} } qw(KARIDNS KARICTL DAG);
# with two feeds each zone is of one of them; else there is one, "all"
sub feed_of { return !$set->{feeds} ? 'all' : $_[0] =~ /^\w*?[a-z]\d*[13579]\./ ? 'b' : 'a' }
my %FEEDS = $set->{feeds} ? %{ $set->{feeds} } : (all => \@names);
sub feeds_of { my ($n) = @_; return grep { grep { $_ eq $n } @{ $FEEDS{$_} } } sort keys %FEEDS }
sub in_feed { my ($f, @l) = @_; my %h = map { $_ => 1 } @{ $FEEDS{$f} }; return grep { $h{$_} } @l }
sub has_zone { my ($s, $z) = @_; return scalar in_feed(feed_of($z), $s) }
sub model { my ($f) = @_; return [ map { [ $_, in_feed($f, @{ $S{$_}{up} }), $S{$_}{kind} eq 'secondary' ? 'lazy' : () ] } in_feed($f, @names) ] }
my $m = $set->{feeds} ? T3Groups->new(group => \&feed_of, servers => { map { $_ => model($_) } keys %FEEDS }) : T3Model->new(servers => model('all'));

# ---- programs that run beside the loop
my %child;                                    # pid => what is done when it ends
sub spawn {
    my ($cmd, $done, %o) = @_;
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        open STDIN, '<', $o{in} // '/dev/null';
        open STDOUT, $o{append} ? '>>' : '>', $o{out} // '/dev/null';
        open STDERR, '>&', \*STDOUT;
        if ($o{clock}) { $ENV{LD_PRELOAD} = $clock; $ENV{T3_CLOCK} = $o{clock} }
        { no warnings 'exec'; exec @$cmd }
        POSIX::_exit(127);
    }
    $child{$pid} = $done;
    return $pid;
}
sub reap { while ((my $p = waitpid(-1, WNOHANG)) > 0) { my $st = $?; my $d = delete $child{$p}; $d->($st) if $d } }
sub clock_of { return $clock ? "$_[0]{dir}/clock" : undef }
sub karictl { my ($s, $cmd, $done) = @_; spawn([ $bin{KARICTL}, '-c', "$s->{dir}/ctl.conf", @$cmd ], $done, out => "$s->{dir}/karictl.out", clock => clock_of($s)) }
sub family {                                  # the processes of a server: [pid, name], the manager first, and "Backend" for the child that has by far the most memory
    my ($s) = @_;
    return () unless $s->{pid};
    my (%kids, %name, %vsz);
    for (split /\n/, `ps -ax -o pid= -o ppid= -o vsz= -o ucomm=`) { my ($p, $pp, $v, $c) = split; push @{ $kids{$pp} }, $p; $name{$p} = $c; $vsz{$p} = $v }
    my @l = ($s->{pid});
    for (my $i = 0; $i < @l; $i++) { push @l, @{ $kids{ $l[$i] } || [] } }
    my ($b) = sort { $vsz{$b} <=> $vsz{$a} } grep { $_ != $s->{pid} && $name{$_} =~ /^karidns(-asan|-tsan|-evict)?$/ } @l;
    $name{$b} = 'Backend' if defined $b;
    return map { [ $_, $name{$_} ] } grep { $name{$_} } @l;
}
sub kill_all {                                # stopped first, so that nobody starts another one meanwhile
    my ($s) = @_;
    my %had;
    for (1 .. 5) { my @new = grep { !$had{ $_->[0] }++ } family($s) or last; kill 'STOP', $_->[0] for @new }
    kill 'KILL', keys %had if %had;
}
sub slurp { my ($f) = @_; local $/; open my $h, '<', $f or return ''; my $t = <$h>; return $t // '' }

# ---- the zones as the operator has them, and the text of each
my %Z;
my @short = map { "x$_.test" } 0 .. 1;
my @busy = map { "b$_.test" } 0 .. 7;
my @guests = map { "g$_.test" } 0 .. 5;
my @frail = map { "c$_.test" } 0 .. 1;
my @many = map { "m$_.test" } 0 .. 199;
# with two feeds, while no origin runs: so many with long names that the list of those that are older than their feed has several frames for each feed, and the frames of the two mix.  (They are looked at less
# often than the others: a secondary begins 100 refreshes in a second, and a zone x that has to wait for its turn counts as healthy for up to a minute)
my @long = $set->{feeds} ? map { "l$_." . join('.', ('o' x 60) x 3) . '.test' } 0 .. 1199 : ();
# with two relays that give the same feed (elsewhere()): that these go has room in one answer to REPL_CHANGES (64 KiB), and that they are there again has not, so a step ends between the two
my @steps = $setup eq 'cross' ? map { "l$_." . ('o' x 50) . '.test' } 0 .. 699 : ();
sub made { my ($z) = @_; return $Z{$z} ||= { name => $z, serial => 1, there => 0, rec => $z =~ /^big/ ? [ (0) x 3000 ] : [], expire => $z =~ /^x/ ? $set->{expire} : 86400, open => 1 } }
sub filler { my ($i, $n) = @_; my $x = ($i * 40503 + $n * 7919 + 1) % 4294967291; my $t = ''; for (1 .. 6) { $x = ($x * 1664525 + 1013904223) % 4294967291; $t .= sprintf '%08x', $x } return $t }
sub soa { my ($z) = @_; return "e$z->{n}.ns.$z->{name}. h.$z->{name}. $z->{serial} " . ($z->{name} =~ /^l/ ? '20 15' : '5 2') . " $z->{expire} 60" }        # (an EXPIRE below refresh + retry would not be used)
sub text {
    my ($z) = @_;
    my $t = "\$ORIGIN $z->{name}.\n\$TTL 300\n\@ SOA " . soa($z) . "\n\@ NS ns1\nns1 A 192.0.2.1\nwww A 192.0.2." . (1 + $z->{n} % 250) . "\nv TXT \"$z->{n}\"\n";
    for my $i (0 .. $#{ $z->{rec} }) { $t .= "r$i TXT \"$z->{rec}[$i] " . filler($i, $z->{rec}[$i]) . "\"\n" }
    return $t;
}
my $cat_serial = 0;
my (%cat_good, %cat_broken);                  # the serials of those that can be used; the feeds whose last one cannot
# the catalog zone of an origin and its secondary: each feed has one of its own, because a server that takes both would refuse a name that comes from two of them
sub cat_of { my ($s) = @_; return (feeds_of($s))[0] eq 'b' ? 'catb.test' : 'cat.test' }
sub catalog {
    my ($name, $version, @members) = @_;
    $cat_serial++;
    $cat_good{$cat_serial} = 1 if $version == 2;
    my $t = "\$ORIGIN $name.\n\$TTL 60\n\@ SOA invalid. invalid. $cat_serial 5 2 $set->{expire} 60\n\@ NS invalid.\nversion TXT \"$version\"\n";
    for (@members) { my $l = $_; $l =~ s/\W/-/g; $l = substr($l, 0, 63); $t .= "$l.zones PTR $_.\n" }
    return $t;
}
sub sql_zone {                                # the zone as it is now, whatever was there; only the record $one when it is given
    my ($z, $one) = @_;
    my $id = "(SELECT id FROM domains WHERE name = '$z->{name}')";
    (my $soa = soa($z)) =~ s/\. / /g;
    my $row = sub { "INSERT INTO records (domain_id, name, type, content, ttl) VALUES ($id, '$_[0]', '$_[1]', '$_[2]', 300);\n" };
    my $big = sub { $row->("r$_[0].$z->{name}", 'TXT', "\"$z->{rec}[$_[0]] " . filler($_[0], $z->{rec}[ $_[0] ]) . '"') };
    my $q;
    if (defined $one) {
        $q = "DELETE FROM records WHERE domain_id = $id AND (type = 'SOA' OR name IN ('v.$z->{name}', 'www.$z->{name}', 'r$one.$z->{name}'));\n" . $big->($one);
    } else {
        $q = "DELETE FROM records WHERE domain_id = $id;\nINSERT INTO domains (name, type) SELECT '$z->{name}', 'NATIVE' WHERE NOT EXISTS (SELECT 1 FROM domains WHERE name = '$z->{name}');\n";
        $q .= "DELETE FROM domainmetadata WHERE domain_id = $id;\n" . ($z->{open} ? "INSERT INTO domainmetadata (domain_id, kind, content) VALUES ($id, 'ALLOW-AXFR-FROM', '127.0.0.1');\n" : "");
        $q .= $row->($z->{name}, 'NS', "ns1.$z->{name}") . $row->("ns1.$z->{name}", 'A', '192.0.2.1');
        $q .= $big->($_) for 0 .. $#{ $z->{rec} };
    }
    return $q . $row->($z->{name}, 'SOA', $soa) . $row->("v.$z->{name}", 'TXT', "\"$z->{n}\"") . $row->("www.$z->{name}", 'A', '192.0.2.' . (1 + $z->{n} % 250));
}
sub sql_gone { my ($z) = @_; return join("", map { "DELETE FROM $_ WHERE domain_id = (SELECT id FROM domains WHERE name = '$z->{name}');\n" } "records", "domainmetadata") . "DELETE FROM domains WHERE name = '$z->{name}';\n" }

# ---- the edits.  Each origin has a queue, so that it gets them in their order, one origin a little later than the other
sub put_file { my ($f, $t) = @_; open my $h, '>', "$f.new" or die "$f.new: $!\n"; print $h $t; close $h or die "$f.new: $!\n"; rename "$f.new", $f or die "$f: $!\n" }
# @do: [ zone, what, one ]: 'data' (one: the only record that changes), 'gone', 'again' (as it was before it went), 'broken' (a file that cannot be read; the zone stays as it is)
sub edit {
    my ($text, $wait, @do) = @_;
    for my $f (sort keys %FEEDS) { my @l = grep { feed_of($_->[0]) eq $f } @do; edit_feed($f, $text, $wait, @l) if @l }
    $count{edits} += @do;
    talk("edit: $text: @{[ map { $_->[0] } @do > 6 ? @do[0 .. 5] : @do ]}" . (@do > 6 ? " ..." : ""));
}
sub edit_feed {
    my ($f, $text, $wait, @do) = @_;
    my (@begin, %file, %has, $catalog);
    my $sql = "BEGIN;\n";
    for (@do) {
        my ($name, $what, $one) = @$_;
        my $z = made($name);
        if ($what eq 'broken') { $file{$name} = "this is no zone file (\n"; push @begin, [ $name, undef ]; next }
        my $as = $what eq 'again' ? $z->{was} : undef;
        $what = 'data' if defined $as;
        $z->{was} = $z->{n} if $what eq 'gone';
        $z->{n} = $m->edit($name, $what, $z->{expire}, $text, $as);
        push @begin, [ $name, $z->{n} ];
        @$z{qw(there broken)} = ($what eq 'data', 0);
        if ($what eq 'gone') { $has{$name} = undef; $sql .= sql_gone($z); next }
        if (defined $one) { $z->{rec}[$one] = $z->{n} } else { $_ = $z->{n} for @{ $z->{rec} } }
        $has{$name} = $z->{open};
        $file{$name} = text($z);
        $sql .= sql_zone($z, $one);
    }
    $catalog = catalog(cat_of((in_feed($f, @origins))[0]), 2, members($f)) if $by_axfr;
    delete $cat_broken{$f};
    my $k = 0;
    push @{ $S{$_}{queue} }, { at => now() + ($k++ ? $wait : 0), begin => \@begin, file => \%file, has => \%has, sql => "${sql}COMMIT;\n", catalog => $catalog } for in_feed($f, @origins);
}
my %V;                                        # the zones that go from one feed to the other, see moves()
sub members { my ($f) = @_; return sort((grep { $Z{$_}{there} && feed_of($_) eq $f } keys %Z), grep { $V{$_}{in}{$f} } keys %V) }
# a version of the catalog zone that nobody can use, and without members: those that there are have to stay (RFC 9432 section 5.1), until the next edit brings a good one
sub break_catalog {
    push @{ $S{$_}{queue} }, { at => now(), begin => [], file => {}, has => {}, catalog => catalog(cat_of($_), 77) } for @origins;
    $cat_broken{$_} = 1 for keys %FEEDS;
    $m->note(now(), 'the catalog zone is broken');
    talk('edit: a broken catalog zone');
}
sub work_queue {
    my ($o, $now) = @_;
    while ($o->{queue} && @{ $o->{queue} } && !$o->{busy} && !$o->{away} && $o->{queue}[0]{at} <= $now) {
        my $e = shift @{ $o->{queue} };
        for (@{ $e->{begin} }) {
            my ($z, $n) = @$_;
            if (defined $n) { $m->begun($o->{name}, $z, $n, $now) }
            elsif ($o->{kind} ne 'db') { $m->ill($o->{name}, $z); $m->note($now, "the file of $z at $o->{name} is broken") }
        }
        if ($o->{kind} eq 'db') {
            put_file("$o->{dir}/edit.sql", $e->{sql});
            $o->{busy} = 1;
            spawn([ 'sqlite3', '-bail', '-cmd', '.timeout 60000', "$o->{dir}/db/z.db" ], sub { $o->{busy} = 0; die "sqlite3 at $o->{name}: status $_[0]: " . slurp("$o->{dir}/sql.out") . "\n" if $_[0] },
                in => "$o->{dir}/edit.sql", out => "$o->{dir}/sql.out");
            last;
        }
        put_file("$o->{dir}/zones/$_", $e->{file}{$_}) for keys %{ $e->{file} };
        put_file("$o->{dir}/zones/" . cat_of($o->{name}), $e->{catalog}) if $e->{catalog};
        for (keys %{ $e->{has} }) { if (defined $e->{has}{$_}) { $o->{has}{$_} = $e->{has}{$_} } else { delete $o->{has}{$_} } }
        conf($o) if %{ $e->{has} };
        $o->{dirty} = 1;
    }
    return if !$o->{dirty} || $o->{loading} || !$o->{ready} || !$o->{alive};
    $o->{dirty} = 0;
    if ($o->{kind} eq 'named') { kill 'HUP', $o->{pid}; return }
    $o->{loading} = 1;
    karictl($o, ['reload'], sub { $o->{loading} = 0; $o->{dirty} = 1 if $_[0] && slurp("$o->{dir}/karictl.out") !~ /configuration applied/ });        # (it has ended meanwhile, or is starting: once more.  A broken file is no reason)
}

# ---- the configurations
sub conf {
    my ($s) = @_;
    my $d = $s->{dir};
    my @zones = sort keys %{ $s->{has} || {} };
    if ($s->{kind} eq 'named') {
        put_file("$d/s.conf", "options { directory \"$d/work\"; pid-file none; listen-on port $s->{port} { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; notify explicit; also-notify { 127.0.0.1 port $S{S}{port}; }; " .
            "allow-transfer { any; }; };\ncontrols { };\n" . join('', map { "zone \"$_\" { type primary; file \"$d/zones/$_\"; };\n" } 'cat.test', @zones));
        return;
    }
    my $o = "pid-file \"none\"; user \"nobody\"; group \"nobody\"; port $s->{port}; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; worker-threads 2; min-refresh-time 1; min-retry-time 1; serve-stale no;";
    my @to = grep { grep { $_ eq $s->{name} } @{ $S{$_}{up} } } @names;           # who takes from it
    my $peers = join ' ', map { "\"$_\";" } @to;
    my $rest = '';
    $o .= $by_axfr && !@{ $s->{up} } ? " notify explicit; also-notify { 127.0.0.1 port $S{ (grep { ($S{$_}{up}[0] // '') eq $s->{name} } @names)[0] }{port}; };" : " notify no;";
    # (some 230 zones with a refresh of 5 s, of which 200 can be new at a time: with the default quotas, for zones that are looked at once an hour, a secondary would be minutes behind)
    $o .= " transfers-in 100; transfers-out 100; transfers-per-ns 100; serial-query-rate 1000;" if $by_axfr;
    if ($s->{kind} eq 'file') {
        $o .= " zone-store none;";
        my $cat = cat_of($s->{name});
        $rest = $by_axfr ? "zone \"$cat\" { type primary; file \"$d/zones/$cat\"; allow-transfer { 127.0.0.1; }; };\n" : "publish-feed \"all\" { peers { $peers }; };\n";
        $rest .= "zone \"$_\" { type primary; file \"$d/zones/$_\";" . " allow-transfer { " . ($s->{has}{$_} ? "127.0.0.1" : "none") . "; };" . " };\n" for @zones;
    } elsif ($s->{kind} eq 'db') {
        $o .= " database { driver sqlite3; database-file \"$d/db/z.db\"; loader-user \"nobody\"; loader-path \"$d/karidns-dbloader\"; store \"$d/store\"; acl-ceiling { 127.0.0.1; }; poll-interval 1; coalesce 100; auto-reload yes; };";
        $rest = "publish-feed \"all\" { peers { $peers }; };\n";
    } elsif ($s->{kind} eq 'secondary') {
        my ($p, $cat) = ("127.0.0.1 port $W{\"$s->{name}_$s->{up}[0]\"}{port}", cat_of($s->{name}));
        $o .= " zone-store \"$d/store\"; allow-transfer { 127.0.0.1; }; catalog-zones { zone \"$cat\" default-primaries { $p; } min-update-interval 1s; };";
        $rest = (@to ? "publish-feed \"@{[ feeds_of($s->{name}) ]}\" { peers { $peers }; secondaries yes; };\n" : '') . "zone \"$cat\" { type secondary; primaries { $p; }; };\n";
    } else {
        $o .= " zone-store \"$d/store\";";
        # (BIND sends no settings with a zone, and an allow-transfer of `options` at S is that of S alone)
        my $who = $set->{servers}[0][1] eq 'named' ? ' allow-transfer { 127.0.0.1; };' : '';
        for my $f (feeds_of($s->{name})) {
            my $from = join ' ', map { "\"$_\" 127.0.0.1 port $W{\"$s->{name}_$_\"}{port};" } in_feed($f, @{ $s->{up} });
            $rest .= "replicate \"$f\" { upstreams { $from };$who };\n";
            $rest .= "publish-feed \"$f\" { replicated \"$f\"; peers { $peers }; };\n" if @to;
        }
    }
    $s->{rc} = !($by_axfr && !@{ $s->{up} });
    $o .= "\n  remote-control {\n    listen-on port $s->{cp} { 127.0.0.1; }; permissions-ceiling { read; bulk-get; }; user \"$s->{cu}\"; tx-user \"$s->{tu}\";\n    state-dir \"$d/state\"; admin-socket \"$d/run/adm.sock\"; " .
        "ctrl-path \"$d/karidns-ctrl\"; tx-path \"$d/karidns-ctrl-tx\"; bulk-rate-limit 100M;\n  };\n" if $s->{rc};
    put_file("$d/s.conf", "options { $o };\ncontrol-channel { socket \"$d/ctl.sock\"; secret \"cDEwLWFjbC10ZXN0LWNvbnRyb2wta2V5LXNlY3JldA==\"; algorithm hmac-sha256; };\n$rest");
}

# ---- the servers
sub start {
    my ($s) = @_;
    my $t = now();
    @$s{qw(alive ready answers since loading restart)} = (1, 0, 0, $t, 0, undef);
    $m->alive($s->{name}, $t);
    my @cmd = $s->{kind} eq 'named' ? ($ENV{NAMED}, '-g', '-c', "$s->{dir}/s.conf") : ($bin{KARIDNS}, '-f', '-c', "$s->{dir}/s.conf");
    $s->{pid} = spawn(\@cmd, sub { down($s, "it ended itself, status $_[0]") if $s->{alive}; $s->{pid} = undef }, out => $s->{log}, append => 1, clock => clock_of($s));
}
sub tail { my ($s, $n) = @_; my @l = split /\n/, slurp($s->{log}); $n ||= 5; splice @l, 0, @l - $n if @l > $n; return join ' | ', map { substr($_, 0, 220) } @l }
# it does not answer any more, or is about to
sub down {
    my ($s, $how) = @_;
    return unless $s->{alive};
    @$s{qw(alive ready answers)} = (0, 0, 0);
    delete @$s{qw(asked quiet)};
    $m->ended($s->{name}, now(), $how);
    if ($how =~ /itself/) { fail("$s->{name}: $how: " . tail($s)); $s->{restart} = now() + 1 }
}
my @bad_log = (qr/signal (?:4|6|8|10|11)\b/, qr/ctrl\.feed\.(?:wrong|room)/, qr/ctrl\.link\.broken/, qr/proc\.sandbox|Not permitted in capability mode/, qr/store\.damaged/);
sub read_log {
    my ($s) = @_;
    open my $h, '<', $s->{log} or return;
    seek $h, $s->{logpos}, 0;
    while (defined(my $l = <$h>)) {
        last unless $l =~ /\n\z/;
        $s->{logpos} += length $l;
        $s->{ready} = 1 if $s->{alive} && $s->{rc} && $l =~ /ready: remote control on/;
        $m->loading($s->{name}, $1 eq ':', now()) if $l =~ /\[DB\] starting(:| ended)/;
        for (@bad_log) { if ($l =~ $_ && !$s->{said}{$_}++) { chomp $l; fail("$s->{name} says: " . substr($l, 0, 300)) } }
    }
}

# ---- the questions
my $sel = IO::Select->new;
my @drops;                                    # [ time, what the host has dropped until then ]
for my $s (@S{@names}) {
    $s->{sock} = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $s->{port}, Proto => 'udp') or die "socket: $!\n";
    setsockopt($s->{sock}, SOL_SOCKET, SO_RCVBUF, 1 << 20);
    $sel->add($s->{sock});
    @$s{qw(turn sweep id)} = ([], 0, 0);
}
my %of = map { fileno($S{$_}{sock}) => $S{$_} } @names;
sub wire { return join('', map { pack('C/a*', $_) } split /\./, $_[0]) . "\0" }
sub ask_some {                                # so many questions to each server
    my ($k) = @_;
    for my $s (@S{@names}) {
        next unless $s->{alive};
        for (1 .. $k) {
            if (!@{ $s->{turn} }) { $s->{turn} = [ $set->{feeds} ? $m->zones($s->{name}) : $m->zones ]; $s->{sweep}++ }
            my $z = shift @{ $s->{turn} } // last;
            ask($s, $z, ($s->{sweep} + @{ $s->{turn} }) % 2);
        }
    }
}
sub ask {
    my ($s, $z, $soa) = @_;
    return unless $s->{alive};
    my $id = $s->{id} = ($s->{id} + 1) % 65536;
    my $q = pack('n6', $id, 0, 1, 0, 0, 0) . wire($soa ? $z : "v.$z") . pack('nn', $soa ? 6 : 16, 1);
    my $t = now();
    return unless defined send($s->{sock}, $q, 0);           # (ECONNREFUSED of the question before, while it starts)
    $s->{asked}{$id} = [ $z, $t, $soa ];
    $count{questions}++;
}
sub skip_name { my ($d, $p) = @_; while ($p < length $d) { my $l = ord substr($d, $p, 1); return $p + 2 if $l >= 192; return $p + 1 if !$l; $p += $l + 1 } die "name\n" }
sub first_label { my ($d, $p) = @_; my $l = ord substr($d, $p, 1); if ($l >= 192) { $p = unpack('n', substr($d, $p, 2)) & 0x3fff; $l = ord substr($d, $p, 1) } return substr($d, $p + 1, $l) }
sub understand {
    my ($d, $soa) = @_;
    my (undef, $f, undef, $an) = unpack('n4', $d);
    my $rc = $f & 15;
    return ('gone') if $rc == 5;
    return ('expired') if $rc == 2;
    return ('bad', "rcode $rc") if $rc;
    return ('bad', 'an answer without data') if !$an;
    my ($what, $n) = ('bad', 'an answer that cannot be read');
    eval {
        my $p = skip_name($d, skip_name($d, 12) + 4);
        my $x = $soa ? first_label($d, $p + 10) : substr($d, $p + 11, ord substr($d, $p + 10, 1));
        if (unpack('n', substr($d, $p, 2)) == ($soa ? 6 : 16) && $x =~ /^e?(\d+)$/) { ($what, $n) = ('data', $1) }
    };
    ($what, $n) = ('bad', 'not authoritative') if $what eq 'data' && !($f & 0x400);
    return ($what, $n);
}
my %wrong;
sub judge {
    my ($s, $z, $t0, $t1, $what, $n) = @_;
    my $e = $m->see($s->{name}, $z, $t0, $t1, $what, $n);
    $count{answers}++;
    return unless $e;
    my ($kind) = split /:/, $e;
    $count{'wrong answers'}++;
    return if $wrong{"$s->{name} $z $kind"}++ || $wrong{"$s->{name} $kind"}++ >= 3;
    fail("$s->{name}, $z: $e");
    print $m->explain($s->{name}, $z, $t1);
}
sub hear {
    my ($wait) = @_;
    for my $h ($sel->can_read($wait)) {
        my $s = $of{ fileno $h };
        for (1 .. 200) {
            my $from = recv($h, my $d, 65535, MSG_DONTWAIT);
            last unless defined $from;
            next if length $d < 12;
            my $q = $s->{asked} ? delete $s->{asked}{ unpack 'n', $d } : undef;
            next unless $q;
            my $t = now();
            if (!$s->{answers}) { $s->{answers} = 1; $s->{first} = $t; $s->{ready} = 1 if !$s->{rc}; talk("$s->{name} answers after " . sprintf('%.1f s', $t - $s->{since})) }
            if (defined(my $q0 = delete $s->{quiet}{ $q->[0] })) { my $k = "longest silence while a zone came, $s->{name}"; $count{$k} = sprintf '%.0f', $t - $q0 if $t - $q0 > ($count{$k} // 0) }
            my @is = understand($d, $q->[2]);
            next if $is[0] eq 'expired' && $s->{kind} eq 'named';               # (SERVFAIL: BIND has the zone in its configuration and is still reading its file)
            judge($s, $q->[0], $q->[1], $t, @is);
        }
    }
}
# what the host has dropped of the datagrams of anybody: a question without an answer counts only when this has not changed meanwhile
sub drops { my ($a) = `sysctl -n net.inet.ip.intr_queue_drops 2>/dev/null` =~ /(\d+)/; my ($b) = `netstat -s -p udp 2>/dev/null` =~ /(\d+) dropped due to full socket buffers/; return ($a // 0) + ($b // 0) }
sub silent {
    my ($now) = @_;
    for my $s (@S{@names}) {
        next unless $s->{alive} && $s->{asked};
        if (!$s->{answers}) {
            for (keys %{ $s->{asked} }) { delete $s->{asked}{$_} if $now - $s->{asked}{$_}[1] > 5 }
            fail("$s->{name} does not answer 90 s after its start: " . tail($s)) if $now - $s->{since} > 90 && !$s->{said}{start}++;
            next;
        }
        for my $id (keys %{ $s->{asked} }) {
            my ($z, $t) = @{ $s->{asked}{$id} };
            next if $now - $t < 4;
            delete $s->{asked}{$id};
            next if $t < $s->{first} + 1;
            if ($m->unread($s->{name}, $z, $t)) { $count{"silent while the database had not been read, $s->{name}"}++; next }
            if ($m->coming($s->{name}, $z, $t, $now)) { $count{"silent while a zone came, $s->{name}"}++; $s->{quiet}{$z} //= $t; next }
            my ($before) = grep { $_->[0] <= $t } reverse @drops;
            if (!$before || drops() != $before->[1]) { $count{'questions lost by the host'}++; next }
            $count{'questions without an answer'}++;
            next if $s->{said}{silent}++ >= 3;
            fail("$s->{name}, $z: no answer for 4 s, and the host has dropped nothing");
            print $m->explain($s->{name}, $z, $now);
        }
    }
}

# ---- one turn of the loop, 20 ms
my @later;
my ($tick_at, $slow_at) = (0, 0);
sub later { my ($wait, $do) = @_; push @later, [ now() + $wait, $do ] }
sub turn {
    ask_some(keys %Z > 100 ? 6 : 2);
    my $until = now() + 0.02;
    do { my $w = $until - now(); hear($w > 0 ? $w : 0) } while now() < $until;
    my $now = now();
    if ($now >= $tick_at) { $m->tick($now); $tick_at = $now + 0.2; read_log($_) for @S{@names} }
    if ($now >= $slow_at) { $slow_at = $now + 1; push @drops, [ now(), drops() ]; shift @drops if @drops > 60; hear(0); silent(now()) }
    reap();
    if (my @do = grep { $_->[0] <= $now } @later) { @later = grep { $_->[0] > $now } @later; $_->[1]->() for sort { $a->[0] <=> $b->[0] } @do }
    for my $s (@S{@names}) {
        work_queue($s, $now) unless @{ $s->{up} };
        if ($s->{wipe} && !$s->{pid}) { $s->{wipe} = 0; read_log($s); $m->wiped($s->{name}); for my $f (glob "$s->{dir}/store/*") { system('rm', '-rf', $f) } $m->note($now, "$s->{name}: its store is empty") }
        if ($s->{ending} && !$s->{pid}) { $s->{ending} = undef; $s->{restart} = $now + $s->{pause} }
        if ($s->{ending} && $now > $s->{ending}) { fail("$s->{name} is still there 20 s after its end"); $s->{ending} = $now + 1e6; kill_all($s) }
        start($s) if defined $s->{restart} && $now >= $s->{restart} && !$s->{pid} && !$s->{hold};
    }
}
sub turns { my ($s, $until) = @_; my $end = now() + $s; while (now() < $end) { return 1 if $until && $until->(); turn() } return $until ? $until->() : 1 }

# ---- the faults
sub target { my ($t) = @_; return $t->{kind} =~ /file|named/ && $by_axfr ? $t->{port} : $t->{cp} }
sub way { my ($w, %o) = @_; print $path "$w ", join(' ', map { "$_=$o{$_}" } sort keys %o), "\n" }
sub kill9 {         # the whole server, or one process of it whose end it does not survive
    my ($s, $which, $pause, $r) = @_;
    return 0 unless $s->{alive} && $s->{pid};
    my @v = $which eq 'all' ? ([ 0, '' ]) : grep { $which eq 'Backend' ? $_->[1] eq $which : $_->[1] =~ /^karidns(-asan|-tsan|-evict)?$/ && $_->[0] != $s->{pid} } family($s);
    return 0 if !@v;
    down($s, "kill -9: $which");
    if ($which eq 'all') { kill_all($s) } else { kill 'KILL', pick($r, @v)->[0] }
    @$s{qw(ending pause)} = (now() + 20, $pause);
    return 1;
}
# an origin with a database gets a new disk for its store: it has to read everything again before it says what it has.  $long: and it cannot, for longer than a replica needs to ask it again
sub has_all {       # after so long it has read everything; unless it has got another new disk meanwhile
    my ($s, $wait) = @_;
    my $of = ++$s->{disks};
    later($wait, sub { $m->empty($s->{name}, 0) if $s->{disks} == $of });
}
sub new_disk {
    my ($s, $pause, $long) = @_;
    return 0 if $s->{away} || $s->{filled} || $s->{busy} || !kill9($s, 'all', $pause, 0);
    $m->empty($s->{name}, 1);
    $s->{wipe} = 1;
    away($s, $pause + 35) if $long;
    has_all($s, $pause + ($long ? 80 : 45));
    return 1;
}
sub kill_part {     # one that the server starts again
    my ($s, $name) = @_;
    return 0 unless $s->{alive};
    my ($p) = grep { $_->[1] eq $name } family($s) or return 0;
    kill 'KILL', $p->[0];
    $m->disturb($s->{name}, now(), "$s->{name}: kill -9 $name");
    return 1;
}
sub halt {          # its Backend, its karidns-ctrl, or the whole server stands still for so long, as on a busy host: what comes for it waits in the pipes and the sockets
    my ($s, $for, $what) = @_;
    $what //= 'Backend';
    return 0 unless $s->{alive};
    my @p = map { $_->[0] } grep { $what eq 'all' || $_->[1] eq $what } family($s) or return 0;
    kill 'STOP', @p;
    if ($what ne 'karidns-ctrl') { @$s{qw(answers since)} = (0, now()); delete $s->{asked} }
    $m->disturb($s->{name}, now(), "$s->{name} stands still: $what");
    later($for, sub { kill 'CONT', @p; $m->disturb($s->{name}, now(), "$s->{name} goes on: $what") });
    return 1;
}
sub what_halts { my ($r) = @_; return pick($r, 'Backend', 'karidns-ctrl', 'karidns-ctrl', 'all') }
# a server stands still, and its upstream ends, or the way to it is cut, before it goes on
sub halt_beside {
    my ($s, $for, $what, $after, $end, $pause) = @_;
    halt($s, $for, $what) or return 0;
    my $u = $s->{up}[0] // return 1;
    later($after, sub { $end ? can_end($S{$u}) && kill9($S{$u}, 'all', $pause) : cut("$s->{name}_$u", $pause) });
    return 1;
}
sub stop { my ($s, $pause) = @_; return 0 unless $s->{alive} && $s->{pid}; down($s, 'stopped'); kill 'TERM', $s->{pid}; @$s{qw(ending pause)} = (now() + 20, $pause); return 1 }
sub mend { my ($w) = @_; my $x = $W{$w}; return unless $x->{ill}; $x->{ill} = 0; $m->way($x->{from}, $x->{to}, 1, now()); way($w, open => 1, loss => 0, dup => 0, late => 0, delay => 0) }
sub cut { my ($w, $s) = @_; my $x = $W{$w}; return 0 if $x->{ill}; $x->{ill} = 1; way($w, open => 0); $m->way($x->{from}, $x->{to}, 0, now()); later($s, sub { mend($w) }); return 1 }
sub poor { my ($w, $s, %o) = @_; my $x = $W{$w}; return 0 if $x->{ill}; $x->{ill} = 1; way($w, %o); $m->way($x->{from}, $x->{to}, 1, now(), join(' ', map { "$_ $o{$_}" } sort keys %o)); later($s, sub { mend($w) }); return 1 }
sub empty { my ($s) = @_; return unless $s->{filled}; unlink $s->{filled}; $s->{filled} = undef; $m->full_end($s->{name}, now()) }
sub fill {
    my ($s, $what, $for) = @_;
    return 0 if !$s->{disk}{$what} || $s->{filled};
    return 0 if $what eq 'store' && $m->is_empty($s->{name}) && !$s->{answers};       # (a new disk is not full before the server has made its store there: without room for that it does not start, and says so)
    $s->{filled} = "$s->{dir}/$what/fill";
    $m->full($s->{name}, now());
    if (open my $h, '>', $s->{filled}) { my $b = "\1" x (1 << 20); 1 while syswrite $h, $b; close $h }
    later($for, sub { empty($s) });
    return 1;
}
sub back { my ($s) = @_; return unless $s->{away}; rename "$s->{dir}/db/away", "$s->{dir}/db/z.db"; $s->{away} = 0; $m->disturb($s->{name}, now(), "$s->{name}: the database is back") }
sub away {
    my ($s, $for) = @_;
    return 0 if $s->{away} || $s->{busy};
    $s->{away} = rename "$s->{dir}/db/z.db", "$s->{dir}/db/away";
    $m->disturb($s->{name}, now(), "$s->{name}: the database is away");
    later($for, sub { back($s) });
    return 1;
}
sub set_clock { my ($s, $by) = @_; open my $h, '+<', "$s->{dir}/clock" or die "clock: $!\n"; syswrite $h, pack('q', $by); close $h }
sub jump {          # the wall clock of one server, for a while
    my ($s, $by, $for) = @_;
    return 0 if !$clock || $s->{shifted} || $s->{kind} eq 'secondary';     # (a zone that came by AXFR expires by the clock of the wall, as ever: docs/karidns.md)
    $s->{shifted} = 1;
    set_clock($s, $by);
    $m->clock($s->{name}, now(), $by);
    later($for, sub { set_clock($s, 0); $s->{shifted} = 0; $m->clock($s->{name}, now(), 0) });
    return 1;
}

# Every choice is drawn whether it is used or not, so that the plan of a seed does not depend on what happens
sub pick { my ($r, @l) = @_; return $l[ int($r * @l) % @l ] }
my %did;
sub change {
    my ($what, @r) = @_;
    my $wait = $r[0] * 3;
    my $grow = sub { made($_)->{serial} += 1 + int($r[1] * 5) for @_ };
    return break_catalog() if $by_axfr && $what >= 0.92;
    $what = 0 if $by_axfr && $what >= 0.40 && $what < 0.55;           # (AXFR goes by the serial, and takes no settings along here)
    if ($what < 0.40) { my %z = map { pick($_, @busy, @short) => 1 } @r[ 2 .. 2 + int($r[1] * 4) ]; my @z = sort keys %z; $grow->(@z); edit('a greater serial', $wait, map { [ $_, 'data' ] } @z) }
    elsif ($what < 0.50) { edit('the same serial', $wait, [ pick($r[2], @busy), 'data' ]) }
    elsif ($what < 0.55) { my $z = pick($r[2], @busy); made($z)->{serial} = 1 + int($r[3] * 5); edit('a lower serial', $wait, [ $z, 'data' ]) }
    elsif ($what < 0.65) { $grow->('big0.test'); edit('one of 3000 records', $wait, [ 'big0.test', 'data', int($r[2] * 3000) ]) }
    elsif ($what < 0.68) { $grow->('big0.test'); edit('all of 3000 records', $wait, [ 'big0.test', 'data' ]) }
    elsif ($what < 0.82) { my $z = pick($r[2], @guests); $grow->($z); edit($Z{$z}{there} ? 'it goes' : 'it comes', $wait, [ $z, $Z{$z}{there} ? 'gone' : 'data' ]) }
    elsif ($what < 0.87) { my $z = pick($r[2], @guests); if (made($z)->{there}) { edit('it goes for a moment', $wait, [ $z, 'gone' ]); $grow->($z); edit('it is back', $wait, [ $z, 'data' ]) } }
    elsif ($what < 0.92) { my $there = made($many[0])->{there}; $grow->(@many); edit($there ? '200 zones go' : '200 zones come', $wait, map { [ $_, $there ? 'gone' : 'data' ] } @many) }
    elsif ($what < 0.95) { my $z = pick($r[2], @busy); made($z)->{open} ^= 1; edit('another allow-transfer', $wait, [ $z, 'data' ]) }
    else {
        my $z = pick($r[2], @frail);
        $grow->($z);
        edit(($Z{$z}{broken} ^= 1) ? ('a broken file', $wait, [ $z, 'broken' ]) : ('the file is repaired', $wait, [ $z, 'data' ]));
        # only a start after that shows what the others make of a zone that this origin cannot give
        if ($Z{$z}{broken} && $r[4] < 0.6 && !$without{server}) { later($wait + 1 + 3 * $r[5], sub { for (@S{@origins}) { $did{'kill -9 of a server'}++ if $_->{kind} eq 'file' && kill9($_, 'all', $r[6], 0) } }) }
    }
}
# A secondary that starts with a copy of a catalog zone that it cannot use does not know its members, and has none of them until it has got a good one.  That is so without any feed, and no fault that this
# test looks for: such a server is not ended.  The copy in its store is what it starts with: with a full disk that is the broken one still, when the good one is served already.
sub can_end {
    my ($s) = @_;
    return 1 if $s->{kind} ne 'secondary';
    my ($n) = `$bin{DAG} \@127.0.0.1 -p $s->{port} @{[ cat_of($s->{name}) ]} SOA +short +time=1 +tries=1 2>/dev/null` =~ /^\S+ \S+ (\d+) /m;
    return defined $n && $cat_good{$n} && good_copy($s);
}
sub good_copy {
    my ($s) = @_;
    my ($copy) = `$bin{KARICTL} -c $s->{dir}/ctl.conf zonestatus @{[ cat_of($s->{name}) ]} 2>/dev/null` =~ /^Store: copy serial (\d+),/m;
    return defined $copy && $cat_good{$copy};
}
sub fault {
    my ($what, @r) = @_;
    my $s = $S{ pick($r[0], @names) };
    my $w = pick($r[1], sort keys %W);
    my ($d) = grep { $_->{kind} eq 'db' } @S{@origins};
    my $long = $r[2] < 0.15 ? 40 + 80 * $r[3] : 0;                                # now and then long enough for another upstream, and for the end of the zones x
    my $pause = $long || $r[3] * 8;
    my @k = (
        [ 14, 'server', 'kill -9 of a server', sub { can_end($s) && kill9($s, 'all', $pause) } ], [ 9, 'backend', 'kill -9 of a Backend', sub { can_end($s) && kill9($s, 'Backend', $pause, 0) } ],
        [ 5, 'router', 'kill -9 of a router or the connect broker', sub { can_end($s) && kill9($s, 'router', $pause, $r[4]) } ], [ 6, 'stop', 'a stop', sub { can_end($s) && stop($s, $pause) } ],
        [ 12, 'ctrl', 'kill -9 of karidns-ctrl', sub { kill_part($s, 'karidns-ctrl') } ], [ 6, 'tx', 'kill -9 of karidns-ctrl-tx', sub { kill_part($s, 'karidns-ctrl-tx') } ],
        [ 8, 'loader', 'kill -9 of a loader', sub { $d && kill_part($d, 'karidns-dbloader') } ], [ 8, 'away', 'a database that is away', sub { $d && !$m->is_empty($d->{name}) && away($d, 3 + $r[3] * 15) } ],
        [ 12, 'disk', 'a new disk', sub { $d && new_disk($d, $pause, $r[4] < 0.6) } ], [ 14, 'cut', 'a way that is cut', sub { cut($w, $long || 1 + $r[3] * 25) } ],
        [ 14, 'bad', 'a bad way', sub { poor($w, 5 + $r[3] * 30, loss => int(1 + $r[4] * 12), delay => int($r[5] * 120), dup => int($r[6] * 5), late => int($r[7] * 8)) } ],
        [ 8, 'full', 'a full disk', sub { fill($s, $r[4] < 0.6 ? 'state' : 'store', 5 + $r[3] * 25) } ],
        [ 8, 'clock', 'a clock that jumps', sub { jump($s, ($r[4] < 0.5 ? -1 : 1) * int(60 * 43200 ** $r[5]), 2 + $r[3] * 30) } ],
        [ 12, 'halt', 'a server that stands still', sub { halt($s, 1 + 14 * $r[3], what_halts($r[4])) } ],
        [ 12, 'halt', 'a server that stands still while its upstream goes', sub { halt_beside($s, 1 + 14 * $r[3], what_halts($r[4]), 3 * $r[5], $r[6] < 0.5, 5 + 90 * $r[7]) } ],
    );
    my $x = 0;
    $x += $_->[0] for @k;
    $x *= $what;
    for (@k) {
        next if ($x -= $_->[0]) >= 0;
        return if $without{ $_->[1] };
        if ($_->[3]->()) { $did{ $_->[2] }++; talk("fault: $_->[2] ($s->{name}, $w)") }
        return;
    }
}
# About 20 s with faults, then as long or longer with edits alone: a server that has lost its upstream needs up to half a minute to have it again, and what it does then is to be seen too
sub chaos {
    my ($for) = @_;
    my $t = now();
    my $end = $t + $for;
    my ($with, $period) = (15 + rand(10), 40 + rand(60));
    said(sprintf('edits and faults for %d s', $for));
    while (now() < $end) {
        my ($which, $what, $wait, @r) = map { rand } 1 .. 11;
        if (now() - $t > $period) { $t = now(); ($with, $period) = (15 + 10 * $r[0], 40 + 60 * $r[1]) }
        if ($which < 0.5) { change($what, @r) } elsif (now() - $t < $with) { fault($what, @r) }
        turns(0.2 + 2.5 * $wait ** 2);
    }
}

# ---- rest: everything runs and every way is open; all have to become equal
sub busy_origins { return grep { $_->{busy} || $_->{loading} || $_->{dirty} || ($_->{queue} && @{ $_->{queue} }) } @S{@origins} }
sub rest {
    my ($limit, $why) = @_;
    my $empty = grep { $m->is_empty($_) } @names;
    $_->[1]->() for splice @later;
    if ($empty) { $m->empty($_, 1) for grep { $S{$_}{kind} eq 'db' } @origins; has_all($_, 30) for @S{@origins} }
    mend($_) for keys %W;
    for my $s (@S{@names}) { empty($s); back($s); $s->{pause} = 0 if $s->{ending}; $s->{restart} = now() if defined $s->{restart} }
    my @ill = grep { made($_)->{broken} } @frail;
    edit('the file is repaired', 0, map { [ $_, 'data' ] } @ill) if @ill;
    if (my @l = grep { $cat_broken{ feed_of($_) } } $set->{feeds} ? qw(b0.test b1.test) : 'b0.test') { made($_)->{serial}++ for @l; edit('the catalog zone is repaired', 0, map { [ $_, 'data' ] } @l) }
    my @not;
    turns(90, sub { @not = grep { !$_->{alive} || !$_->{ready} } @S{@names}; return !@not && !busy_origins() })
        or fail('not everything runs: ' . join(', ', (map { "$_->{name}: " . tail($_, 2) } @not), map { "$_->{name} still has edits: " . slurp("$_->{dir}/karictl.out") } busy_origins()));
    my $t = now();
    my ($look, @behind) = (0);
    if (!turns($limit, sub { return 0 if now() < $look; $look = now() + 0.3; @behind = $m->behind($t); return !@behind })) {
        fail("$why: after $limit s of rest " . @behind . " zones are not as they should be, for example " . join('; ', map { "$_->[0] $_->[1]: $_->[2], not $_->[3]" } @behind[ 0 .. ($#behind < 3 ? $#behind : 3) ]));
        print $m->explain($behind[0][0], $behind[0][1], now());
        said("$_->{name}: " . tail($_, 6)) for @S{@names};
        return 0;
    }
    my $took = now() - $t;
    $count{'longest rest'} = $took if $took > ($count{'longest rest'} // 0);
    pass(sprintf('%s: all are equal after %.1f s', $why, $took));
    $m->all_equal(now());
    delete $_->{said}{silent} for values %S;
    # the copy of the catalog zone in the store of a secondary follows: its disk has room, and it asks its primary every 5 s (can_end() leaves a server alone for as long as it is not so)
    for my $s (grep { $_->{kind} eq 'secondary' } @S{@names}) {
        my ($since, $next) = (now(), 0);
        turns(40, sub { return 0 if now() < $next; $next = now() + 0.5; return good_copy($s) })
            or fail("$s->{name}: 40 s after all are equal the copy of @{[ cat_of($s->{name}) ]} in its store is still none that can be used, and its disk has room: " .
                join(' ', grep { /^Store/ } split /\n/, `$bin{KARICTL} -c $s->{dir}/ctl.conf zonestatus @{[ cat_of($s->{name}) ]} 2>&1`));
        my $x = now() - $since;
        $count{'longest wait for the copy of a catalog zone'} = sprintf '%.1f', $x if $x > ($count{'longest wait for the copy of a catalog zone'} // 0);
    }
    return 1;
}
# one change while nothing else happens
sub quick {
    my $best = 1e9;
    for (1 .. 3) {
        made('b0.test')->{serial}++;
        my $t = now();
        edit('a change in quiet', 0, [ 'b0.test', 'data' ]);
        turns(30, sub { !grep { $_->[1] eq 'b0.test' } $m->behind($t) });
        $best = now() - $t if now() - $t < $best;
        last if $best <= 10;
    }
    $count{'slowest change in quiet'} = $best if $best > ($count{'slowest change in quiet'} // 0);
    $best <= 10 ? pass(sprintf('one change is everywhere after %.1f s', $best)) : fail(sprintf('one change took %.1f s, the best of three; 10 s are the limit', $best));
}
# The whole content, by AXFR: that of every server is that of the first origin, and nobody gives a zone that the origin does not give.  Who may transfer a zone goes with a
# feed, and not with AXFR
sub contents {
    my @z = grep { $Z{$_}{there} } sort keys %Z;
    my @m = grep { /^[lm]/ } @z;
    @z = ((grep { !/^[lm]/ } @z), @m[ grep { $_ < @m } 0 .. 9 ]);
    my (%is, @todo);
    for my $z (@z) { push @todo, [ $_, $z ] for grep { has_zone($_, $z) } @names }
    my $running = 0;
    turns(120, sub {
        while ($running < 6 && @todo) {
            my ($s, $z) = @{ shift @todo };
            my $f = "$dir/axfr.$s.$z";
            $running++;
            spawn([ $bin{DAG}, '@127.0.0.1', '-p', $S{$s}{port}, $z, 'AXFR', '+nohexdump', '+noall', '+answer', '+time=20', '+tries=1' ],
                sub { $running--; $is{$s}{$z} = [ sort grep { /^\S+\s+\d+\s+IN\s/ } split /\n/, slurp($f) ]; unlink $f }, out => $f);
        }
        return !$running && !@todo;
    }) or fail('the transfers of the zones do not end');
    my @not;
    for my $z (@z) {
        my ($first) = in_feed(feed_of($z), @origins);
        next if !$Z{$z}{open} && $by_axfr;
        my $want = $Z{$z}{open} ? 6 + @{ $Z{$z}{rec} } : 0;
        for (grep { has_zone($_, $z) } @names) {
            my $has = $is{$_}{$z} || [];
            if (!!@$has != !!$want || @$has < $want) { push @not, "$_ gives " . @$has . " records of $z, not $want" }
            else {
                my (%o, @more);
                $o{$_}++ for @{ $is{$first}{$z} };
                for (@$has) { if (!$o{$_}) { push @more, $_ } elsif (!--$o{$_}) { delete $o{$_} } }
                push @not, "$z at $_ is not that of $first: " . @more . " records more (" . substr($more[0] // "", 0, 120) . "), " . keys(%o) . " missing (" . substr((sort keys %o)[0] // "", 0, 120) . ")" if @more || %o;
            }
        }
    }
    @not ? fail("the contents: " . @not . " differences: " . join('; ', @not[ 0 .. ($#not < 4 ? $#not : 4) ])) : pass(scalar(@z) . " zones have the same records everywhere");
}
# Every replica has a copy of each zone on its disk: from here on a start without its upstream is no excuse for a zone that is missing.  A change makes it write what it has, or it does so once a minute
sub copies {
    my $then = now();                         # (a copy that is found can be that of the version before the change)
    quick();
    my @z = grep { $Z{$_}{there} } sort keys %Z;
    for my $s (@S{@takers}) {
        my ($t, $busy, %left) = (now(), 0, map { $_ => 1 } grep { has_zone($s->{name}, $_) } @z);
        turns(100, sub {
            return 1 if !%left;
            return 0 if $busy || now() < $t;
            my ($z) = sort keys %left;
            $busy = 1;
            karictl($s, [ 'zonestatus', $z ], sub { $busy = 0; if (slurp("$s->{dir}/karictl.out") =~ /^Store: copy/m) { delete $left{$z} } else { $t = now() + 0.5 } });
            return 0;
        }) ? $m->copied($s->{name}, $then) : fail("$s->{name} has no copy of " . join(' ', sort keys %left));
    }
}
# the origins end: every zone of a replica goes on until its own EXPIRE, and not longer; a replica that starts meanwhile has all the others from its first answer on
sub gives { my ($s, $z) = @_; my $o = $m->obs($s, $z); return $o ? $o->[-1][2] : '' }
sub outage {
    my $limit = $set->{expire} + $m->longest + 5;
    if (@long) { made($_)->{serial}++ for @long; edit('zones with long names come', 0, map { [ $_, 'data' ] } @long); rest(150, 'the zones with long names') or return 0 }
    said("no origin runs; the zones x expire after $set->{expire} s");
    my $t = now();
    $_->{hold} = 1 for @S{@origins};
    kill9($_, 'all', 0, 0) for @S{@origins};
    turns(3);
    my $before = rand() < 0.5 || @takers > 1;       # one replica starts again before its zones expire, or after that; another one, if there is one, runs all the time
    kill9($S{ $takers[-1] }, 'all', 1, 0) if $before;
    # with two feeds: karidns-ctrl of L starts again, so it fetches the lists of the zones that are older than their feed for both at once.  Its way is closed until the Backend has said what it has, and then
    # the Backend reads nothing until both lists are there: the pipe has room for the beginning of one, and what follows is a frame of each in turn.  Several times, because a wrong word counts only when
    # it comes later than `queue` allows.  Not before all zones are in both lists of the relay: each server gives out another list once a minute at most
    my ($again, $k) = (now() + 130, 0);
    turns($limit, sub {
        if ($set->{feeds} && $k < 10 && now() >= $again) { $again = now() + 14; $k++; cut('L_R', 3); kill_part($S{L}, 'karidns-ctrl'); later(2.5, sub { halt($S{L}, 7) }) }
        for my $s (@takers) { for (grep { has_zone($s, $_) } @short) { return 0 if gives($s, $_) ne 'expired' } }
        return 1;
    })
        ? pass(sprintf('they have expired at every replica after %.0f s', now() - $t))
        : fail('they have not all expired: ' . join(', ', map { my $s = $_; map { "$s $_: " . gives($s, $_) } grep { has_zone($s, $_) } @short } @takers));
    if (!$before) { kill9($S{ $takers[-1] }, 'all', 1, 0); turns(8) }
    for (@S{@origins}) { $_->{hold} = 0; $_->{restart} //= now() unless $_->{ending} }
    return rest(300, 'the origins are back') unless @long;
    rest(300, 'the origins are back');
    edit('the zones with long names go', 0, map { [ $_, 'gone' ] } @long);
    return rest(150, 'the zones with long names have gone');
}
# the way to the first upstream of a server is cut, and stays so: after a minute it has everything from the next one.  If that has its zones from files, it has started without being able to read one of
# them: its list says so, and nobody loses the zone for it
sub elsewhere {
    return 1 if $set->{feeds};                    # (each of its upstreams has another feed)
    my ($s) = grep { @{ $_->{up} } > 1 } reverse @S{@names} or return 1;
    my $w = "$s->{name}_$s->{up}[0]";
    my $next = $S{ $s->{up}[1] };
    my $not = $next->{kind} eq 'file' ? 'c1.test' : '';
    if ($not) {
        made($not)->{broken} = 1;
        edit('a broken file', 0, [ $not, 'broken' ]);
        turns(30, sub { !busy_origins() });
        kill9($next, 'all', 0, 0);
        turns(30, sub { $next->{answers} });
    }
    # the next upstream has seen zones go, and stands still when they come back: what it knows is older than what $s has, however long its words wait in a pipe, and nobody may go back to it
    my $half = @steps && $next->{kind} eq 'relay';
    if ($half) {
        made($_)->{serial}++ for @steps;
        edit('zones with long names come', 0, map { [ $_, 'data' ] } @steps);
        rest(150, 'the zones with long names') or return 0;
        my @r = map { rand } 1 .. 4;
        # asked by itself and at once: the round over all zones takes seconds
        my $all = sub {
            my ($n, @z) = @_;
            for my $x (@S{@$n}) {
                for my $z (@z) {
                    my $l = $m->last_of($z);
                    my $t = now();
                    my $is = now_gives($x, $z);
                    judge($x, $z, $t, now(), $is =~ /^n(\d+)$/ ? ('data', $1) : $is) if $is =~ /^(?:n\d+|gone)$/;
                    return 0 if $is ne ($l->{what} eq 'gone' ? 'gone' : "n$l->{n}");
                }
            }
            return 1;
        };
        my $what = what_halts($r[1]);
        edit('... and go', 0, map { [ $_, 'gone' ] } @steps);
        if ($what eq 'karidns-ctrl') {           # just when its Backend says that they have gone, and how old that is
            turns(60, sub { now_gives($next, $steps[-1]) eq 'gone' });
            turns(1.2 * $r[0]);
            halt($next, 9 + 6 * $r[2], $what);
        }
        turns(60, sub { $all->(\@names, @steps) }) or return fail('the zones with long names do not go: ' . join(', ', map { "$_->{name}: " . tail($_, 2) } @S{@takers}));
        if ($what ne 'karidns-ctrl') { turns(3 * $r[0]); halt($next, 6 + 9 * $r[2], $what) }
        edit('... and are back as they were', 0, map { [ $_, 'again' ] } @steps);      # (the feed is as it was: the list of $s is one that the other relay has had)
        turns(12, sub { $all->([ $s->{name} ], @steps) });
        turns(2 * $r[3]);
        talk(sprintf("%s has stood still (%s), and has not heard of that; %.2f %.2f %.2f %.2f", $next->{name}, $what, @r));
    }
    cut($w, 1e6);
    $_->{serial}++ for map { made($_) } 'b1.test', @short;
    my $t = now();
    edit("$s->{name} cannot reach $s->{up}[0]", 0, map { [ $_, 'data' ] } 'b1.test', @short);
    my $ok = turns(130, sub { return !busy_origins() && !grep { $_->[1] ne $not } $m->behind($t) });
    $ok ? pass(sprintf('%s has it from %s after %.0f s', $s->{name}, $s->{up}[1], now() - $t)) : fail("$s->{name} does not go to $s->{up}[1] within 130 s: " . tail($s));
    rest(300, "$w is open again") or return 0;
    return 1 if !$half;
    edit('the zones with long names go', 0, map { [ $_, 'gone' ] } @steps);
    return rest(150, 'the zones with long names have gone');
}

# ---- zones that go from one feed to the other, while each feed has zones that are older than it.  The model does not know them, because it has one origin for each zone: they are asked for here.  R and L give
# them all the time, and at the end karictl says how old they are: a healthy one was confirmed lately, and one that its origin does not give any more was not, whatever feed it has come to
sub now_gives {                               # one question by itself
    my ($s, $z) = @_;
    my $k = $s->{own} ||= IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $s->{port}, Proto => 'udp') or die "socket: $!\n";
    my $id = $s->{own_id} = (($s->{own_id} // 0) + 1) % 65536;
    return '' unless defined send($k, pack('n6', $id, 0, 1, 0, 0, 0) . wire($z) . pack('nn', 6, 1), 0);
    my $sel = IO::Select->new($k);
    while ($sel->can_read(1)) {
        defined recv($k, my $d, 65535, MSG_DONTWAIT) or return '';
        next if length $d < 12 || unpack('n', $d) != $id;
        my ($what, $n) = understand($d, 1);
        return $what eq 'data' ? "n$n" : $what eq 'bad' ? "bad: $n" : $what;
    }
    return '';
}
sub v_edit {                                  # [ zone, feed, what ]: open (it can be transferred), closed (not any more, so it gets older), gone
    my (@do) = @_;
    for my $f (qw(a b)) {
        my (%file, %has);
        for (grep { $_->[1] eq $f } @do) {
            my ($z, undef, $what) = @$_;
            if ($what eq 'gone') { delete $V{$z}{in}{$f}; $has{$z} = undef; next }
            $V{$z}{in}{$f} = 1;
            $has{$z} = $what eq 'open' ? 1 : 0;
            $file{$z} = text({ name => $z, serial => 1, n => $V{$z}{n}, expire => 86400, rec => [] });
        }
        push @{ $S{$_}{queue} }, { at => now(), begin => [], file => \%file, has => \%has, catalog => catalog(cat_of($_), 2, members($f)) } for %has ? in_feed($f, @origins) : ();
    }
    talk('edit: ' . join(', ', map { "$_->[0] in $_->[1]: $_->[2]" } @do));
}
sub v_look {                                  # true: R and L give all of them
    my $all = 1;
    for my $s (@S{qw(R L)}) {
        for my $z (sort keys %V) {
            if (!$s->{answers}) { $all = 0; next }
            my $is = now_gives($s, $z);
            if ($is eq "n$V{$z}{n}") { $V{$z}{seen}{ $s->{name} } = 1; next }
            $all = 0;
            next if !$V{$z}{seen}{ $s->{name} } || $is eq '' || $V{$z}{said}{ $s->{name} }++;
            fail("$s->{name}, $z: $is, and it only goes from one feed to the other");
        }
    }
    return $all;
}
sub last_word {                               # what karictl zonestatus says of these zones: the time when they were known to be the present ones
    my ($s, @z) = @_;
    my ($busy, %is) = (0);
    turns(60, sub {
        return !@z if $busy || !@z;
        my $z = shift @z;
        $busy = 1;
        karictl($s, [ 'zonestatus', $z ], sub { $busy = 0; $is{$z} = timegm($6, $5, $4, $3, $2 - 1, $1) if slurp("$s->{dir}/karictl.out") =~ /Last-refresh: (\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)Z/ });
        return 0;
    });
    turns(5, sub { !$busy });
    return \%is;
}
sub moves {
    my @v = map { "v$_.test" } 0 .. 7;
    my @old = map { "s$_.test" } 0 .. 3;
    my %other = (a => 'b', b => 'a');
    my %feed = map { $v[$_] => $_ < 4 ? 'a' : 'b' } 0 .. $#v;
    my %closed;
    my $close = sub { my ($is) = @_; for my $o (@S{@origins}) { $o->{has}{$_} = $is ? 0 : 1 for grep { exists $o->{has}{$_} } @old; conf($o); $o->{dirty} = 1 } };
    said('zones go from one feed to the other, and there are zones that are older than their feed beside them');
    $V{ $v[$_] } = { n => 9000000 + $_ } for 0 .. $#v;
    v_edit(map { [ $_, $feed{$_}, 'open' ] } @v);
    turns(60, \&v_look) or return fail('R and L do not get the zones that will move');
    $close->(1);
    @closed{@old} = (time) x @old;
    for my $r (1 .. 3) {
        v_edit(map { [ $_, $other{ $feed{$_} }, 'open' ] } @v);           # (a zone that goes to another feed is in both for a while: docs/karidns.md)
        turns(20, sub { v_look(); 0 });
        if ($r == 3) {
            my @c = @v[ 0, 1, 4, 5 ];
            v_edit(map { my $z = $_; map { [ $z, $_, 'closed' ] } qw(a b) } @c);
            @closed{@c} = (time) x @c;
            turns(12, sub { v_look(); 0 });
        }
        cut('L_R', 3);
        kill_part($S{L}, 'karidns-ctrl');
        kill_part($S{R}, 'karidns-ctrl') if $r == 2;
        later(2.5, sub { halt($S{L}, 4) });
        turns(5 * rand(), sub { v_look(); 0 });
        v_edit(map { [ $_, $feed{$_}, 'gone' ] } @v);
        $_ = $other{$_} for values %feed;
        turns(20, sub { v_look(); 0 });
    }
    turns(120, sub { v_look(); 0 });              # (each server hears of its upstream every 30 s, and gives out another list once a minute)
    my @wrong;
    for my $s (@S{qw(R L)}) {
        my $is = last_word($s, @v, @old, 'b2.test', 'b3.test');
        for my $z (@v, @old, 'b2.test', 'b3.test') {
            my $at = $is->{$z};
            if (!defined $at) { push @wrong, "$s->{name} does not say how old $z is" }
            elsif (!$closed{$z}) { push @wrong, sprintf('%s: %s is healthy, and was confirmed %d s ago', $s->{name}, $z, time - $at) if time - $at > 125 }
            elsif ($at > $closed{$z} + $m->longest) { push @wrong, sprintf('%s: %s was confirmed %d s after its origin gave it for the last time', $s->{name}, $z, $at - $closed{$z}) }
        }
    }
    @wrong ? fail(join('; ', @wrong[ 0 .. ($#wrong < 7 ? $#wrong : 7) ])) : pass('zones that went from one feed to the other are as old as they are');
    $close->(0);
    v_edit(map { [ $_, $feed{$_}, 'gone' ] } @v);
    $_->{seen} = {} for values %V;
    turns(60, sub { my ($z) = @v; return !grep { now_gives($_, $z) ne 'gone' } @S{qw(R L)} }) or fail("$v[0] does not go");
    %V = ();
    return rest(150, 'after the zones that moved');
}
# memory and descriptors of every process
my @size;
sub sizes {
    my %x;
    for my $s (@S{@names}) {
        for (family($s)) {
            my ($p, $n) = @$_;
            my ($rss) = `ps -o rss= -p $p` =~ /(\d+)/;
            my $fd = () = `procstat -f $p 2>/dev/null` =~ /\n/g;
            my $k = "$s->{name} $n";
            $x{$k}[0] = $rss // 0 if ($rss // 0) >= ($x{$k}[0] // 0);
            $x{$k}[1] = $fd if $fd >= ($x{$k}[1] // 0);
        }
    }
    push @size, \%x;
}

# ---- N zones, nothing but changes: how long until every server has them.  Only the zones that a server does not have yet are asked for, so 10,000 of them are asked about every second
sub everywhere {
    my ($limit, @z) = @_;
    my $t = now();
    my %left = map { my $s = $_; $s => { map { $_ => 0 } grep { has_zone($s, $_) } @z } } @names;
    while (now() - $t < $limit) {
        for my $s (@names) {
            my $l = $left{$s};
            my $now = now();
            my $k = 0;
            for my $z (keys %$l) {
                next if $now - $l->{$z} < 0.5;
                last if ++$k > 150;
                $l->{$z} = $now;
                ask($S{$s}, $z, 1);
            }
        }
        turn();
        for my $s (@names) {
            my $l = $left{$s};
            for my $z (keys %$l) {
                my ($o, $v) = ($m->obs($s, $z), $m->last_of($z));
                delete $l->{$z} if $o && $o->[-1][3] >= $t && $o->[-1][2] eq ($v->{what} eq 'gone' ? 'gone' : "n$v->{n}");
            }
        }
        return now() - $t if !grep { %{ $left{$_} } } @names;
    }
    return undef;
}
sub scale {
    my ($n) = @_;
    my @z = map { "n$_.test" } 0 .. $n - 1;
    my @half = @z[ 0 .. int($n / 2) - 1 ];
    my $all = sub { my ($what, $grow, @l) = @_; made($_)->{serial} += $grow for @l; return map { [ $_, $what ] } @l };
    for ([ "$n zones come", sub { $all->('data', 1, @z) } ], [ 'a greater serial in each', sub { $all->('data', 1, @z) } ], [ 'the same serial in each', sub { $all->('data', 0, @z) } ],
        [ 'a serial that is 1000 higher in each', sub { $all->('data', 1000, @z) } ], [ 'another allow-transfer for each', sub { $_->{open} ^= 1 for map { made($_) } @z; $all->('data', 1, @z) } ],
        [ 'half of them go', sub { $all->('gone', 0, @half) } ], [ 'they come again', sub { $all->('data', 1, @half) } ]) {
        my ($what, $do) = @$_;
        edit($what, 0, $do->());
        my $t = everywhere(600, @z);
        defined $t ? pass(sprintf('%s: everywhere after %.1f s', $what, $t)) : fail("$what: not everywhere after 600 s");
        turns(5);
        $m->all_equal(now()) if defined $t;
    }
}

sub plan {
    for (split /\s*;\s*/, $_[0]) {
        my ($do, $what, $n) = split;
        said("plan: $_");
        my $s = $S{ $what // '' };
        if ($do eq 'wait') { turns($what) }
        elsif ($do eq 'rest') { rest(150, 'the plan') }
        elsif ($do =~ /^(?:data|gone|broken)$/) { my @z = map { "$_.test" } split /,/, $what; made($_)->{serial}++ for @z; edit("plan: $do", 0, map { [ $_, $do ] } @z) }
        elsif ($do eq 'cut' && $W{$what}) { cut($what, $n) }
        elsif ($do eq 'kill' && $s) { kill9($s, 'all', $n, 0) }
        elsif ($do eq 'hold' && $s) { $s->{hold} = 1; kill9($s, 'all', 0, 0) }
        elsif ($do eq 'release' && $s) { $s->{hold} = 0 }
        elsif ($do eq 'catalog') { break_catalog() }
        elsif ($do eq 'full' && $s && $n =~ /^(store|state),(\d+)$/) { fill($s, $1, $2) or die "T3_PLAN: '$_' is not possible\n" }
        elsif ($do eq 'disk' && $s) { new_disk($s, $n, 1) or die "T3_PLAN: '$_' is not possible\n" }
        elsif ($do eq 'loader' && $s) { kill_part($s, 'karidns-dbloader') or die "T3_PLAN: '$_' is not possible\n" }
        elsif ($do eq 'end' && $s) { said(can_end($s) && kill9($s, 'all', $n, 0) ? "$what ends" : "$what may not end now: its catalog zone, or the copy of it, is the broken one") }
        elsif ($do eq 'clock' && $s && $clock) { set_clock($s, $n); $m->clock($s->{name}, now(), $n) }
        else { die "T3_PLAN: what is '$_'?\n" }
    }
}

# ---- the course of it
END { if (($mode // '') eq 'run') { my $st = $?; for (values %S) { kill_all($_) if $_->{pid} } close $path if $path; $? = $st } }
$SIG{$_} = sub { exit 1 } for qw(INT TERM HUP);
$SIG{PIPE} = 'IGNORE';
said("set-up $setup: " . join(', ', map { "$_->[0] ($_->[1])" . (@$_ > 2 ? " from " . join(' and ', @$_[ 2 .. $#$_ ]) : '') } @{ $set->{servers} }) . "; seed $seed" . ($clock ? '' : '; no clock that jumps'));
open $path, '|-', $^X, dirname(__FILE__) . '/t3_path.pl', $seed, map { "$_=$W{$_}{port}:" . target($S{ $W{$_}{to} }) } sort keys %W or die "t3_path.pl: $!\n";
{ my $o = select $path; $| = 1; select $o }
for (@S{@names}) {
    open my $h, '>', "$_->{dir}/clock" or die "clock: $!\n"; print $h pack('q', 0); close $h;
    mkdir "$_->{dir}/zones"; mkdir "$_->{dir}/work";
    conf($_);
}
edit('the first one', 0, map { [ $_, 'data' ] } (map { "s$_.test" } 0 .. 7), @busy, @short, @frail, @guests[ 0 .. 2 ], 'big0.test');
turns(60, sub { !grep { $_->{busy} || @{ $_->{queue} } } @S{@origins} });
$m->wiped($_) for grep { $S{$_}{kind} eq 'db' } @names;
start($_) for @S{@names};
exit 1 unless rest(150, 'the start');
contents();
sizes();
copies() if !$ENV{T3_ZONES};
if ($ENV{T3_ZONES}) { scale($ENV{T3_ZONES}); $seconds = 0; $without{$_} = 1 for qw(expire empty) }
if ($ENV{T3_PLAN}) { plan($ENV{T3_PLAN}); $seconds = 0; $without{$_} = 1 for qw(expire empty) }
my $rounds = $seconds ? int($seconds / $round_s + 0.5) || 1 : 0;
for my $r (1 .. $rounds) {
    chaos($round_s < $seconds ? $round_s : $seconds);
    if (rest(300, "round $r")) { contents(); quick() }
    my @r = (rand, rand);
    if ($rounds > 1) { outage() if $r[0] < 0.25 && !$without{expire}; elsewhere() if $r[1] < 0.25 && !$without{elsewhere} }
    sizes();
    last if $fails > 20;
    if ($fails && $ENV{T3_STOP}) { said("a fault in round $r"); exit 1 }
}

# nothing happens for longer than the EXPIRE of the zones x: they stay, because their origin is heard of
if (!$without{expire} && !$set->{feeds}) {        # (with two feeds that would be five minutes for what the other set-ups see)
    turns($set->{expire} + 8);
    my @not = map { my $s = $_; map { "$s $_: " . gives($s, $_) } grep { has_zone($s, $_) && gives($s, $_) !~ /^n/ } @short } @takers;
    @not ? fail('expired while nothing happens and every origin runs: ' . join(', ', @not)) : pass('nothing expires while the origins run');
}

elsewhere() if !$without{elsewhere};
moves() if $set->{feeds} && !$without{moves};
outage() if !$without{expire};
# the last zone leaves the feed: that is a whole list too
if (!$without{empty}) {
    my @all = grep { $Z{$_}{there} } sort keys %Z;
    edit('no zone is left', 0, map { [ $_, 'gone' ] } @all);
    rest(120, 'a feed without any zone');
    $Z{$_}{serial}++ for @all;
    edit('they are back', 0, map { [ $_, 'data' ] } @all);
    contents() if rest(120, 'and all zones again');
}
sizes();
if (@size > 6) {
    for my $k (sort keys %{ $size[-1] }) {
        my ($a, $b) = ($size[1]{$k}, $size[-1]{$k});
        next unless $a;
        said("$k: $a->[0] KB and $a->[1] descriptors, at the end $b->[0] KB and $b->[1]");
        fail("$k grows") if $b->[1] > $a->[1] + 40 || $b->[0] > 2 * $a->[0] + 65536;
    }
}
$count{$_} = sprintf '%.1f s', $count{$_} // 0 for 'longest rest', 'slowest change in quiet';
said(join ', ', map { "$_: $count{$_}" } sort keys %count);
said('faults: ' . (join(', ', map { "$did{$_} x $_" } sort keys %did) || 'none'));
said(($checks - $fails) . " of $checks checks passed" . ($fails ? "; once more: T3_SEED=$seed T3_SECONDS=$seconds T3_ROUND=$round_s" : ''));
exit($fails ? 1 : 0);

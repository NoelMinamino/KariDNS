# Moving to KariDNS from another server

## NAME

**MIGRATING** — how to move a zone server from BIND, PowerDNS, tinydns (djbdns), NSD or Knot DNS to KariDNS 0.8: what to check first, a safe order of work, the way back, and what differs.

[karidns(8)](karidns.md) has every setting; this page only maps. All names and addresses are examples (`example.*`, `192.0.2.0/24`, `2001:db8::/32`). The behaviour described here was compared on the wire with BIND 9.20, NSD 4.15, Knot DNS 3.6 and PowerDNS 5.1, and with djbdns 1.05 (`tinydns-data` and `axfrdns`; `tinydns` itself was not run).

## 1. What KariDNS is, and is not

Read this first: if one point is a must for you, stop here.

- **Authoritative only.** There is no recursion and no cache. `recursion yes`, `response-policy` (RPZ), `dns64` and `rrset-order` are ignored with a warning. The zone types `hint`, `stub`, `static-stub`, `mirror` and `redirect` are not loaded. A `type forward` zone relays the queries of that one zone; it does not make KariDNS a resolver.
- **The server runs on FreeBSD** (it uses `kqueue` and Capsicum). `dag`, `dnsqps` and `dnsswarm` also run on Linux, macOS and Windows.
- **The server does not sign and does not validate.** It serves the signatures it is given. Sign zone files with `karidns-signzone`, database zones with `karidns-signer`, or keep another server as a hidden primary that signs (section 3, "DNSSEC").
- **UDP, TCP and DNS over TLS.** Zones go out over TLS too. They do not come in over TLS. There is no DoH, no DoQ and no PROXY protocol. <!-- to add: zones received over TLS (being written) -->
- **Dynamic updates are kept in memory only.** They are gone at a reload or restart, and there is no journal. Changes that must last go into the zone file or the database ([karidns-zone(8)](karidns-zone.md), or the WebAdmin API).
- **Catalog zones:** KariDNS takes one as a secondary does. It serves one that you write yourself in a zone file, and it makes one from a PowerDNS database. It does not make one from the zones of the configuration.
- **Its own control tools.** `karictl` on the host, `karidns-ctrl` from another host ([karidns-ctrl(8)](karidns-ctrl.md)). `rndc`, `nsd-control`, `knotc` and `pdns_control` do not work with it. There is no HTTP statistics channel: `karictl stats` prints Prometheus text or JSON. The WebAdmin can watch and command several servers from a browser without a database ([karidns-webadmin(8)](karidns-webadmin.md), "Several servers without a database").
- **A secondary keeps its copies in the zone store** (`/var/db/karidns/store`), not in zone files. For a text copy, transfer the zone with `dag <zone> AXFR`.

## 2. The way over

### 2.1 Take stock

`karicheck` reads the configuration and the zones without starting anything. Coming from BIND, give it `named.conf` as it is. Run it on the host that will serve: it also looks at the addresses of the interfaces.

```sh
karicheck conf named.conf      # or the karidns.conf you wrote
karicheck zones named.conf     # every primary zone file of that configuration
karicheck db karidns.conf      # database zones
```

| What you see | What it means | What to do |
|---|---|---|
| `[ERROR]` | the server does not start with this | change the line |
| `[WARNING]` | the file is read; the statement is ignored, or does something you may not expect | decide for each one |
| `[INFO]` | what is listened on, which zones are skipped | read it |
| nothing about an option of BIND | KariDNS has it, or it changes neither an answer nor who may do what (the server logs those at `debug 1`) | nothing |

Warnings do not change the exit status. Unknown statements in `options`, `view` and `zone` are errors, so a typo cannot open or close a zone silently. `karicheck zones` skips secondary zones.

For the `named.conf` of section 3 it prints:

```text
[WARNING] named.conf:3: controls: inet 127.0.0.1 port 953: rndc is not supported; karictl and control-channel are the control interface of KariDNS. The entry is accepted and has no effect
[WARNING] named.conf:4: statistics-channels: KariDNS has no statistics channel; the statement is accepted and ignored
[WARNING] zone 'signed.example.': option 'dnssec-policy' is a BIND option that KariDNS does not implement; it is ignored
[WARNING] zone 'signed.example.': option 'inline-signing' is a BIND option that KariDNS does not implement; it is ignored (BIND 9.20 calls it deprecated)
[OK] Config file named.conf is valid.
```

**A valid file is not yet a finished move.** The last two warnings mean that `signed.example` would be served **unsigned**.

### 2.2 Zone files

Master files load as they are, with `$TTL`, `$ORIGIN`, `$INCLUDE` and `$GENERATE`. KariDNS refuses some things that other servers accept; each is an error with file and line.

- BIND writes the zones of a secondary, and its `.signed` files, in **raw** format. KariDNS reads text only. Transfer the zone again, or convert it: `named-compilezone -f raw -F text -o example.org.text example.org sec/example.org`.
- A zone that takes dynamic updates has changes in a journal (`.jnl`), which KariDNS does not read. Run `rndc freeze` (or `rndc freeze <zone>`) on the old server **before you copy the files, and leave the zones frozen until the switch**: `named` writes the journal into the zone file and refuses updates. `rndc sync -clean` alone is not enough: the updates that come after it are not in your copy. (`rndc thaw` if you do not switch.)

### 2.3 A secondary first

The least risky start is one more secondary. Allow KariDNS on the primary as you allow any secondary (`allow-transfer`, `also-notify`), and write the zone as `type secondary` with `primaries`. Nothing changes for the servers in use.

**The primary must sign its NOTIFY.** When `primaries` names a key, KariDNS takes a NOTIFY from that primary only when it is signed with this key; `named` takes it by the address alone. So the primary that you keep needs the key where it names KariDNS (`192.0.2.1` here) as well: BIND `also-notify { 192.0.2.1 key xfer-key; };`, NSD `notify: 192.0.2.1 xfer-key`, Knot a `key` in the `remote`. Without it KariDNS answers REFUSED, and learns of a change only at the refresh time of the SOA.

NSD logs this answer (`received notify response error REFUSED`); `named` does not at its default log level. On KariDNS, `logging { channel notify_log { file "notify.log"; severity debug 1; }; category notify { notify_log; }; };` writes the line `received NOTIFY for zone '...' (view '...'), unsigned: refused (...)`.

If the host you replace is the primary, start KariDNS **beside** it, with the same zone files, on another port (`listen-on port 5300 { ...; };`, and the same for `listen-on-v6`) or another address. Secondary zones fill the zone store while both run.

<!-- to add: zone distribution between KariDNS servers (B3, being written): the way over for several servers -->

### 2.4 Compare before the switch

`dag` asks two servers the same queries and compares the answers ([dag_replay(1)](dag_replay.md)):

```sh
dag --replay queries.txt --server1 192.0.2.1:53 --server2 192.0.2.1:5300 --ignore-ttl --output-diff diff.txt
```

`queries.txt` has one `name type` per line. A capture of real traffic (pcap or dnstap) is better. Include the apex SOA, NS and MX, a wildcard, a name that does not exist, a CNAME, a delegation, and `+dnssec` queries for signed zones. The queries come from the host of `dag`, so its address decides which view answers. Ask views that a key selects by hand, with `dag -y`.

Compare the transfers too:

```sh
dag @192.0.2.1 example.com AXFR +noall +answer -y hmac-sha256:xfer-key:SECRET | awk '$3 == "IN"' | sort > old.txt
dag @192.0.2.1 -p 5300 example.com AXFR +noall +answer -y hmac-sha256:xfer-key:SECRET | awk '$3 == "IN"' | sort > new.txt
wc -l old.txt new.txt      # a transfer that failed leaves an empty file, and two empty files do not differ
diff old.txt new.txt
```

`awk` keeps the record lines only: for a transfer of several messages `dag` also prints a table that compares them (`dig` prints none). Each file has the records of the zone and the SOA twice, as a transfer begins and ends with it.

A zone that was signed again has other signatures and another serial, so do not compare it line by line: check that it validates (`delv`, or `dnssec-verify` on the transferred text).

### 2.5 Switch

The configuration of the package is `/usr/local/etc/karidns/karidns.conf`. The user `karidns` must be able to read the zone files, the included key files, and the certificates and keys of TLS. Give `listen-on` and `listen-on-v6` the address and port of the old server, check the file, stop the old server, **keep it from starting at boot**, and start KariDNS:

```sh
karicheck conf /usr/local/etc/karidns/karidns.conf
service named stop                 # or nsd, knot, pdns: the server you replace
sysrc named_enable="NO"            # or nsd_enable, knot_enable, pdns_enable
sysrc karidns_enable="YES"
service karidns start              # "restart" when it runs already: a reload does not open new addresses
```

`tinydns` and `axfrdns` run under daemontools: stop them with `svc -d`, and remove their links from the service directory, else they start again at boot.

The secondaries of your zones need no change when address and keys stay. Keep the old server's files. Watch the log and `karictl stats` for a day.

Write the addresses in `listen-on` and `listen-on-v6` rather than `any`: it costs less CPU per query.

### 2.6 The way back

Stop KariDNS and start the old server (`service karidns stop; sysrc karidns_enable="NO"`, then the old server's `sysrc ..._enable="YES"` and `service ... start`). KariDNS does not write to your zone files. Before you do it:

- Copy to the old files what you changed in the zones since the switch.
- A secondary does not take a serial that is lower than the one it has. Where KariDNS served a higher serial (for example after signing), raise the serial of the old server above it.
- Dynamic updates that KariDNS accepted are in memory only: transfer the zone before you stop it, `dag @192.0.2.1 example.com AXFR +noall +answer -y hmac-sha256:xfer-key:SECRET | awk '$3 == "IN"' > example.com.saved`.
- `named` 9.20 does not load a zone with more than 100 records of one name and type: it logs `too many records` (`named-checkzone` does not look). KariDNS serves such a zone. This lists the names concerned: `awk '{print $1, $4}' example.com.saved | sort | uniq -c | awk '$1 > 100'`; `max-records-per-type 0;` in `options` of `named.conf` lifts the limit.

### 2.7 Scripts that call `dig`

`dag` takes the command lines of `dig`. What a script can see:

| Case | `dig` | `dag` |
|---|---|---|
| no answer | sends 3 times | sends once (`+tries=3` for three) |
| normal output | | adds a hex dump of the messages (`+nohexdump`; none with `+short` or `+noall`) |
| truncated UDP answer | asks again over TCP | prints the truncated answer, then asks over TCP |
| `-y name:secret` | `hmac-md5` | `hmac-sha256` |
| `-y` with an unknown algorithm | warns, sends unsigned | refuses |
| no `@server`, several resolvers | asks them in turn | asks the first |
| `+tls` or `+https` before the first name of a batch line | for that name | for every name of the line |
| `~/.digrc` | ignores `+tcp`; has no comments | applies `+tcp`; `#` and `;` start a comment |

## 3. BIND

**The configuration syntax is BIND 9.20's.** Zone files, TSIG keys, `include`, `acl`, address match lists (also `none`, `!none` and an empty list), `view`, `in-view`, `server`, `logging`, `rate-limit`, `tls`, and `allow-transfer` with `port` and `transport` mean what they mean in BIND.

| BIND | KariDNS |
|---|---|
| `type primary` / `secondary`, `primaries` (also `master`, `slave`, `masters`) | the same; a secondary's `file` is only its first data and is never written |
| `allow-transfer`, `allow-query`, `allow-notify`, `allow-update`, `update-policy` | the same; without `allow-transfer` nobody may transfer |
| `also-notify`, `notify yes\|no\|explicit` | the same |
| `transfers-out 0;` | no limit, as in BIND |
| `catalog-zones { zone "c.example"; };` | the same; `default-primaries` has no effect: members come from the primaries of the catalog zone |
| `rndc reload`, `reload zone`, `reconfig` | `karictl reload`, `reload <zone>`, `reconfig` |
| `rndc notify`, `retransfer`, `zonestatus`, `status`, `stop` | `karictl notify`, `retransfer`, `zonestatus`, `status`, `stop` |
| `rndc addzone`, `delzone`, `freeze`, `thaw`, `sign` | none: edit the configuration, `karictl reconfig` |
| `rndc-confgen`, `tsig-keygen` | `karictl tsig-keygen` |
| `controls` | `control-channel { keys { "k"; }; };` and the same key in `karictl.conf` ([karictl(8)](karictl.md)) |
| `statistics-channels` | `karictl stats` |
| `dnssec-policy`, `inline-signing`, `key-directory` | none: see "DNSSEC" below |

### An example

`named.conf`:

```named-conf
include "keys.conf";
acl "office" { 192.0.2.0/24; 2001:db8::/32; };
controls { inet 127.0.0.1 allow { 127.0.0.1; } keys { "rndc-key"; }; };
statistics-channels { inet 127.0.0.1 port 8053 allow { 127.0.0.1; }; };
options {
    directory "/var/named";
    listen-on { 192.0.2.1; };
    listen-on-v6 { 2001:db8::1; };
    pid-file "/var/run/named/pid";
    recursion no;
    dnssec-validation no;
    allow-transfer { none; };
    rate-limit { responses-per-second 20; };
};
view "internal" {
    match-clients { !key k-ext; key k-int; office; };
    zone "example.com" {
        type primary;
        file "int.example.com.zone";
        allow-transfer { key xfer-key; };
        also-notify { 192.0.2.53 key xfer-key; };
    };
    zone "example.org" {
        type secondary;
        primaries { 192.0.2.53 key xfer-key; };
        file "sec/example.org";
    };
};
view "external" {
    match-clients { any; };
    zone "example.com" {
        type primary;
        file "example.com.zone";
        allow-transfer { key xfer-key; };
    };
    zone "signed.example" {
        type primary;
        file "signed.example.zone";
        dnssec-policy default;
        inline-signing yes;
    };
};
```

`keys.conf` is the one BIND uses; it is not changed. KariDNS takes a relative `include` from `directory`, so the file goes there:

```named-conf
key "k-int"    { algorithm hmac-sha256; secret "aW50ZXJuYWwtdmlldy1leGFtcGxlLWtleS0zMmIhIQ=="; };
key "k-ext"    { algorithm hmac-sha256; secret "ZXh0ZXJuYWwtdmlldy1leGFtcGxlLWtleS0zMmIhIQ=="; };
key "xfer-key" { algorithm hmac-sha256; secret "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="; };
key "rndc-key" { algorithm hmac-sha256; secret "cmFuZG9tLWNvbnRyb2wta2V5LWV4YW1wbGUtMzJi"; };
```

`karidns.conf`, written to answer as BIND does:

```karidns-conf
include "keys.conf";
acl "office" { 192.0.2.0/24; 2001:db8::/32; };
options {
    directory "/usr/local/etc/karidns/zones";
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    listen-on-v6 { 2001:db8::1; };
    recursion no;
    dnssec-validation no;
    allow-transfer { none; };
    rate-limit { responses-per-second 20; nxdomains-per-second 20; errors-per-second 20; };
    minimal-responses no-auth-recursive;    # as BIND does by default
    minimal-any no;                         # as BIND does by default
    not-ready-answer servfail;              # as BIND does
};
control-channel { keys { "rndc-key"; }; };  # for karictl
view "internal" {
    match-clients { !key k-ext; key k-int; office; };
    zone "example.com" {
        type primary;
        file "int.example.com.zone";
        allow-transfer { key xfer-key; };
        also-notify { 192.0.2.53 key xfer-key; };
    };
    zone "example.org" {
        type secondary;
        primaries { 192.0.2.53 key xfer-key; };
    };
};
view "external" {
    match-clients { any; };
    zone "example.com" {
        type primary;
        file "example.com.zone";
        allow-transfer { key xfer-key; };
    };
    zone "signed.example" {
        type primary;
        file "signed.example.zone.signed";   # see "DNSSEC"
    };
};
```

`example.com.zone` (the internal file has another address for `www`):

```zonefile
$TTL 3600
@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026122701 7200 3600 1209600 300 )
        IN NS   ns1.example.com.
        IN NS   ns2.example.com.
        IN MX   10 mail.example.com.
        IN TXT  "v=spf1 -all"
ns1     IN A    192.0.2.1
ns2     IN A    192.0.2.2
mail    IN A    192.0.2.20
www     IN A    192.0.2.10
www     IN AAAA 2001:db8::10
ftp     IN CNAME www
*.apps  IN A    192.0.2.30
_sip._tcp IN SRV 10 5 5060 sip.example.com.
sip     IN A    192.0.2.40
```

With these files BIND and KariDNS gave the same answers for SOA, NS, MX, TXT, A, AAAA, CNAME, wildcard, NXDOMAIN, SRV and DNSKEY, and the same transfer of `example.com`.

`named`'s `pid-file` line is left out on purpose. When KariDNS starts as root, the directories of the PID file and of the control socket must belong to root and not be writable by others ([karidns(8)](karidns.md)). The log files and their directories must be writable for `user`.

### What still differs

| Subject | BIND 9.20 | KariDNS |
|---|---|---|
| `minimal-responses` | `no-auth-recursive` | `no`; write `no-auth-recursive` |
| ANY, default | all RRsets (`minimal-any no`) | `yes`: `HINFO "RFC8482" ""`; write `minimal-any no;` |
| `minimal-any yes;` in `named.conf` | one RRset | the `HINFO`; write `rrset` for one RRset |
| ANY over UDP without a valid server cookie | answered (BIND 9.21.29 sends TC=1; ISC has announced that for 9.20 for January 2027) | empty answer with TC=1, whatever `minimal-any` says |
| question for type RRSIG | FORMERR from 9.20.32 on; older versions answer it | FORMERR, as BIND 9.20.32; `answer-rrsig-queries yes;` answers it |
| CNAME or DNAME whose target is in **another zone** of the same server | the CNAME or DNAME only | follows it and adds the target's records, or NXDOMAIN with the SOA; `additional-from-auth in-domain;` (in `options` or in the zone) ends the answer at the CNAME or DNAME as BIND does, and also leaves the addresses of other zones out of the Additional section |
| NOTIFY from a primary that has a `key` in `primaries` | taken by the address, signed or not | only signed with that key, else REFUSED (section 2.3) |
| secondary zone without data yet | SERVFAIL | no answer (`not-ready-answer servfail;` for SERVFAIL) |
| `rate-limit` without `nxdomains-per-second`, `errors-per-second` | the value of `responses-per-second` | no limit; write them |
| `all-per-second` | not for clients with a valid server cookie | for them too |
| `answer-cookie no;` | no cookies | ignored with a warning |
| dynamic updates | journal | in memory only |

The order of the records in an RRset can differ too; `dag --replay` does not count that.

Ignored with a warning: `ixfr-from-differences`, `sortlist`, `rrset-order`, `allow-new-zones`, `allow-update-forwarding`, `response-padding`, `plugin`, `dlz`, `dyndb` (what a module did to the answers does not happen), and the options BIND 9.20 itself warns about or no longer has.

### DNSSEC: going over from `dnssec-policy` or `inline-signing`

**Way 1: BIND stays as a hidden primary that signs.** KariDNS is its secondary; a signed zone goes over AXFR and IXFR like any other data. Keys, rollovers and the DS at the parent stay as they are.

**Way 2: sign the zone file yourself, with the same keys.** The DS at the parent does not change.

Do not do this in the middle of a key rollover: look with `rndc dnssec -status signed.example` first, and wait until the rollover is complete. KariDNS tools do not read the `.state` files that say where it stands.

1. Copy the zone's `K<zone>.+<alg>+<tag>.private` and `.key` files from BIND's key directory to a directory that only the signing user can read.
2. Ask the old server for the serial it serves (`dag @192.0.2.1 signed.example SOA +short`); with `inline-signing` it can be higher than the one in your file. Write a **higher** serial into the zone file.
3. Sign. `-S` takes the keys and their timing from the directory. `-z` is for a single key that signs everything, as `dnssec-policy default` makes it; with a KSK and a ZSK leave it out. For NSEC3 add `-3 - -H 0`.

   ```sh
   karidns-signzone sign -S -z -K keys -o signed.example -f signed.example.zone.signed signed.example.zone
   dnssec-verify -z -o signed.example signed.example.zone.signed   # -z as above
   ```

4. In `karidns.conf` give the zone `file "signed.example.zone.signed";`. Remove `dnssec-policy`, `inline-signing` and `key-directory`.
5. **Sign again regularly.** The signatures last 30 days. Each time, raise the serial in the zone file, sign, and run `karictl reload signed.example`; else the secondaries do not take the new signatures. Put this in `cron`, and watch that it runs.

**Key rollovers are yours from now on** ([karidns-signzone(8)](karidns-signzone.md)). KariDNS tools do not read BIND's `.state` files and do not apply a policy.

### DNS over TLS

As in BIND: `tls "name" { cert-file ...; key-file ...; };` and `listen-on port 853 tls "name" { ...; };`. A server with an unusable certificate does not start, and a family whose only `listen-on` has `tls` has no plain DNS. Different:

- A **reload** with a certificate that cannot be used keeps the old certificate **and applies the rest** of the configuration; `karictl reload` answers `ERROR` with the reason. `named` refuses the whole reload.
- A new address or port of a TLS listener needs a restart, as for the plain ones.
- An answer is padded when the query asks for it (to a multiple of 468 octets); `response-padding` is ignored with a warning.
- A client that offers ALPN without `dot` is refused; one that offers none is served.
- `allow-transfer transport tls { addresses; };`: BIND gives the zone unsigned to these addresses. KariDNS wants every request over such a list signed, or sent with a client certificate; addresses alone, without `ca-file` on the listener, are a configuration error.
- A transfer needs TLS 1.3 and ALPN `dot`, else REFUSED. `named` gives the zone over TLS 1.2 too.
- A listener with a `ca-file` gives no session tickets; BIND does.
- Configuration errors: `tls ephemeral`; `http` and `proxy` in `listen-on`; `tls` on port 53; plain DNS and TLS on one address and port; `tls` in `also-notify` and `primaries`. <!-- to add: zones received over TLS changes this line and the next section -->
- `dhparam-file` is ignored with a warning. `tls-clients` (200) limits the TLS connections, apart from `tcp-clients`.

## 4. PowerDNS

KariDNS reads the tables of a PowerDNS 5.1 `gsqlite3` or `gpgsql` database as they are, so the data does not move, and PowerDNS can go on using it: the way back is to start PowerDNS again. [karidns-dbloader(8)](karidns-dbloader.md), "Migrating from PowerDNS", is the reference (PostgreSQL roles, extension tables, WebAdmin).

1. Write a `database { }` block (below), and the settings of `pdns.conf` that KariDNS keeps in its own configuration.
2. For SQLite3: the database must be in WAL mode, which PowerDNS's `schema.sqlite3.sql` does not set. Run `PRAGMA journal_mode=WAL;` once; PowerDNS works with it. The user of the loader needs to read the file and to write in its directory.
3. Run `karicheck db karidns.conf`: it reports what KariDNS cannot serve.
4. Apply `db/karidns_ext.*.sql` if you can (step "Without the extension tables" below).

| PowerDNS | KariDNS |
|---|---|
| `launch=gsqlite3`, `gsqlite3-database=` | `database { driver sqlite3; database-file "..."; };` (`gpgsql`: `driver postgresql; conninfo-file ...;`) |
| `local-address`, `local-port` | `listen-on port 53 { ...; };` |
| `domains.type`, `domains.master` | NATIVE, MASTER: a primary zone; SLAVE, CONSUMER: a secondary with those primaries; PRODUCER: a catalog zone made from the database, with the member names PowerDNS makes |
| metadata `ALLOW-AXFR-FROM`, `TSIG-ALLOW-AXFR` | read; the server-wide limit `acl-ceiling { ...; };` **must be written**, else every client is refused |
| metadata `ALSO-NOTIFY`, `ALLOW-DNSUPDATE-FROM` | read as `also-notify`, `allow-update` |
| `tsigkeys` table | **not read**: write each key as a `key` statement, and name it in `acl-ceiling` for clients outside its addresses |
| `expand-alias`, `resolver` | `alias-resolver { 192.0.2.53; };` |
| `PRESIGNED` zones, NSEC and NSEC3 | served |
| online signing (`pdnsutil secure-zone`) | a zone with keys that are not `PRESIGNED` is refused |
| LUA records | not run; a zone with `ENABLE-LUA-RECORDS` is refused |
| `pdns_control reload`, `rediscover` | `karictl reload`, `reload <zone>` |
| `pdnsutil` | `karidns-zone`; the WebAdmin API |
| HTTP API | `karidns-webadmin` ([karidns-api(8)](karidns-api.md)); needs the extension tables |

The server package makes the user `karidns` only. The user of the loader, which reads the database, is yours to make:

```sh
pw groupadd karidns-db
pw useradd karidns-db -g karidns-db -h - -d /nonexistent -s /usr/sbin/nologin -c "KariDNS database loader"
```

The loader runs with one group (`loader-group`, else the group of the user) and no others. For the database that PowerDNS uses, make that PowerDNS's group, and let the group write: `chgrp pdns` the database and its directory, `chmod 0660` the database and `0770` the directory. The `-wal` and `-shm` files that the loader makes then have the group of the directory and the mode of the database, so PowerDNS can write them on the way back.

```karidns-conf
options {
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    minimal-responses no-auth;      # as PowerDNS answers
    minimal-any no;                 # as PowerDNS answers over TCP
    database {
        driver sqlite3;
        database-file "/var/db/pdns/pdns.sqlite3";
        loader-user "karidns-db";
        loader-group "pdns";
        acl-ceiling { 192.0.2.0/24; };
        alias-resolver { 192.0.2.53; };
    };
};
```

Differences that bite:

- **Without the extension tables** a reload compares the SOA serials only. A change of records or metadata that keeps the serial, such as **taking away a transfer right**, is not applied by `reload`, `reload <zone>`, `reload -force` or `reconfig`, nor by a restart, which starts from the zone store. Use `karictl reload <zone> force`. (With `store none;` in the `database` block, `reload <zone>` and a restart apply it too.)
- PowerDNS allows transfers to `127.0.0.0/8` and `::1` by default; KariDNS to nobody until the zone's metadata and `acl-ceiling` allow it.
- Below a DNAME, PowerDNS with its default `dname-processing=no` answers NXDOMAIN; KariDNS follows the DNAME.
- A zone whose serial is 0 in the database is served with that stored serial; PowerDNS computes one.
- A change shows after a reload, or by itself with `auto-reload` (on PostgreSQL that needs the extension tables).

To sign database zones, use `karidns-signer` ([karidns-signer(8)](karidns-signer.md)). For a zone whose keys are in `cryptokeys` and whose metadata say `PRESIGNED`, it uses those keys and makes none. With SQLite3, update `karidns-signer` together with the server ([UPGRADING.md](UPGRADING.md)).

## 5. tinydns (djbdns)

KariDNS reads the text file `data`, not `data.cdb`. The lines `.` `&` `+` `=` `-` `@` `'` `^` `C` `Z` `:` and the `%` locations work as in djbdns 1.05, with its default TTLs. A time stamp is evaluated at every query, as `tinydns` does. KariDNS also reads `3` and `6` (AAAA), `S` (SRV), `N` (NAPTR) and `_` (SSHFP); `tinydns-data` of djbdns 1.05 does not know all of these, so a file that uses them may not go back.

| tinydns, axfrdns | KariDNS |
|---|---|
| `data.cdb` made from `data` | for each zone: `zone "example.com" { type primary; file "data"; file-format tinydns; };` (one file can serve many zones) |
| `.example.com:192.0.2.1:ns1.example.com` | the same line: SOA, NS and A; the serial is the time of the file, as in tinydns |
| `=host:ip` (A and PTR) | the PTR is in the reverse zone, which needs **its own `.` line and `zone` statement**, else `No SOA record found` |
| `%` locations | the same; for IPv6 and ECS see [the ECS and location guide](KariDNS_How_to_use_ECS_and_location.md) |
| `tcpserver` rules for `axfrdns` | `allow-transfer { 192.0.2.10; };` in each zone |
| no NOTIFY | `also-notify`; IXFR is served too |
| `tinydns-data`, `svc -h` | `karicheck zone`, `karictl reload` |
| `dnscache` | not part of KariDNS |

```tinydns-data
.example.com:192.0.2.1:ns1.example.com:3600
&example.com:192.0.2.2:ns2.example.com:3600
@example.com:192.0.2.20:mail.example.com:10:3600
'example.com:v=spf1 -all:3600
=www.example.com:192.0.2.10:3600
Cftp.example.com:www.example.com:3600
+*.apps.example.com:192.0.2.30:3600
.2.0.192.in-addr.arpa:192.0.2.1:ns1.example.com:3600
```

```karidns-conf
options {
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
};
zone "example.com" {
    type primary;
    file "/usr/local/etc/karidns/data";
    file-format tinydns;
    allow-transfer { 192.0.2.10; };
};
zone "2.0.192.in-addr.arpa" {
    type primary;
    file "/usr/local/etc/karidns/data";
    file-format tinydns;
};
```

Differences that bite: a name outside every `zone` statement is ignored with a warning. A wrong address is an error, where `tinydns-data` can make another one of it (`999.1.1.1` becomes `231.1.1.1`). The file is read again at `karictl reload`. For a name with a CNAME, KariDNS adds the target's records when it has them.

## 6. NSD

Zone files load as they are. `nsd.conf` is converted by hand. NSD patterns have no equivalent: write the statements into every zone.

| NSD (`nsd.conf`) | KariDNS |
|---|---|
| `ip-address: 192.0.2.1@53` | `listen-on port 53 { 192.0.2.1; };` |
| `zonesdir`, `username`, `pidfile`, `logfile` | `directory`, `user` and `group`, `pid-file`, a `logging` channel |
| `hide-version: yes`, `identity:` | `version none;`, `server-id` |
| `rrl-ratelimit: 200` | `rate-limit { responses-per-second 200; };` |
| `key:` | `key "name" { algorithm ...; secret "..."; };` |
| `provide-xfr: 192.0.2.10 key` | `allow-transfer { 192.0.2.10; key "key"; }; transfer-acl-match all;` (NSD wants both; without `transfer-acl-match all` either one is enough) |
| `notify: 192.0.2.10 key` | `notify explicit; also-notify { 192.0.2.10 key "key"; };` |
| `request-xfr: AXFR 192.0.2.53 key` | `type secondary; primaries { 192.0.2.53 key "key"; };` |
| `allow-notify:` | the `primaries` are allowed; more with `allow-notify` |
| `outgoing-interface` | `transfer-source`, `notify-source` |
| `catalog: consumer` / `producer` | `catalog-zones` / write the catalog zone yourself |
| `nsd-control reload`, `reconfig`, `notify`, `transfer`, `zonestatus`, `stats`, `stop` | `karictl reload`, `reconfig`, `notify`, `retransfer`, `zonestatus`, `stats`, `stop` |

```nsd-conf
server:
    ip-address: 192.0.2.1@53
    zonesdir: "/usr/local/etc/nsd/zones"
    hide-version: yes
    rrl-ratelimit: 200
key:
    name: "xfer-key"
    algorithm: hmac-sha256
    secret: "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="
zone:
    name: "example.com"
    zonefile: "example.com.zone"
    notify: 192.0.2.10 xfer-key
    provide-xfr: 192.0.2.10 xfer-key
zone:
    name: "example.org"
    request-xfr: AXFR 192.0.2.53 xfer-key
    allow-notify: 192.0.2.53 xfer-key
```

```karidns-conf
options {
    directory "/usr/local/etc/karidns/zones";
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    version none;
    rate-limit { responses-per-second 200; };
};
key "xfer-key" { algorithm hmac-sha256; secret "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="; };
zone "example.com" {
    type primary;
    file "example.com.zone";
    allow-transfer { 192.0.2.10; key "xfer-key"; };
    transfer-acl-match all;
    notify explicit;
    also-notify { 192.0.2.10 key "xfer-key"; };
};
zone "example.org" {
    type secondary;
    primaries { 192.0.2.53 key "xfer-key"; };
};
```

Differences that bite: NSD answers ANY with the SOA; KariDNS with `HINFO "RFC8482" ""` over TCP and TC over UDP. KariDNS also adds the addresses of name servers that are in another of its zones; `additional-from-auth in-domain;` leaves them out, but also ends a CNAME or DNAME at the zone, where NSD follows it.

## 7. Knot DNS

Zone files load as they are. `knot.conf` is converted by hand; `template` has no equivalent.

| Knot (`knot.conf`) | KariDNS |
|---|---|
| `server: listen`, `user`, `rundir` | `listen-on`, `user` and `group`, `pid-file` |
| `key:` | `key "id" { ... };` |
| `remote:` with `zone: master` | `primaries { address key "id"; };` on a `type secondary` zone |
| `zone: notify` | `also-notify { address key "id"; };` |
| `acl: action: transfer` with `address` and `key` | `allow-transfer { address; key "id"; }; transfer-acl-match all;` (Knot wants both) |
| `acl: action: notify` | `allow-notify` (the `primaries` are allowed too) |
| `acl: action: update` | `allow-update` (in memory only) |
| `mod-rrl: rate-limit, slip, whitelist` | `rate-limit { responses-per-second N; slip N; exempt-clients { ...; }; };` (not the same algorithm) |
| `zone: catalog-role: interpret` | `catalog-zones { zone "<name>"; };` |
| `catalog-role: generate` / `member` | none: write the catalog zone yourself |
| `log:` | `logging { }` |
| `dnssec-signing: on` | Knot stays the signing primary and KariDNS is its secondary, or `karidns-signzone` |
| `knotc zone-reload`, `zone-notify`, `zone-retransfer`, `zone-status`, `stats`, `stop` | `karictl reload <zone>`, `notify`, `retransfer`, `zonestatus`, `stats`, `stop` |
| `knotc conf-begin` ... `conf-commit` | edit `karidns.conf`, `karicheck conf`, `karictl reconfig` |

```knot-conf
server:
    listen: 192.0.2.1@53
    user: knot:knot
key:
  - id: xfer-key
    algorithm: hmac-sha256
    secret: bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ==
remote:
  - id: secondary1
    address: 192.0.2.10@53
    key: xfer-key
  - id: primary1
    address: 192.0.2.53@53
    key: xfer-key
acl:
  - id: to-secondary1
    address: 192.0.2.10
    key: xfer-key
    action: transfer
zone:
  - domain: example.com
    file: /usr/local/etc/knot/example.com.zone
    notify: secondary1
    acl: to-secondary1
  - domain: example.org
    master: primary1
```

```karidns-conf
options {
    directory "/usr/local/etc/karidns/zones";
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    minimal-responses no-auth;      # as Knot answers
    minimal-any rrset;              # one RRset, as Knot
    answer-rrsig-queries yes;       # Knot answers them
};
key "xfer-key" { algorithm hmac-sha256; secret "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="; };
zone "example.com" {
    type primary;
    file "example.com.zone";
    allow-transfer { 192.0.2.10; key "xfer-key"; };
    transfer-acl-match all;
    also-notify { 192.0.2.10 key "xfer-key"; };
};
zone "example.org" {
    type secondary;
    primaries { 192.0.2.53 key "xfer-key"; };
};
```

With these settings the answers were the same, except that the one RRset of an ANY answer can be another one. Knot's journal, and zone contents built from differences (`zonefile-load: difference`), have no equivalent.

## 8. What is missing, in one list

No recursion and no validation; no signing in the server; no DoH and no DoQ; no zone transfer in over TLS <!-- to add: zones received over TLS -->; dynamic updates are not kept; no catalog zone made from the zones of the configuration; no HTTP statistics; no adding or removing of a zone without a change of the configuration or the database; no RPZ, DNS64 or `rrset-order`; no LUA records; no patterns or templates in the configuration (database zones have profiles).

## SEE ALSO

[karidns(8)](karidns.md), [karicheck(8)](karicheck.md), [karictl(8)](karictl.md), [karidns-signzone(8)](karidns-signzone.md), [karidns-signer(8)](karidns-signer.md), [karidns-dbloader(8)](karidns-dbloader.md), [karidns-zone(8)](karidns-zone.md), [dag_replay(1)](dag_replay.md), [UPGRADING.md](UPGRADING.md).

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

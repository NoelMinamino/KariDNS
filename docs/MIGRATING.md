# Moving to KariDNS from another server

## NAME

**MIGRATING** — what to check first, a safe order of work, and for BIND, PowerDNS, tinydns (djbdns), NSD and Knot DNS what can be taken over, what the usual settings are called in `karidns.conf`, and what differs.

[karidns(8)](karidns.md) has every setting; this page only maps. All names and addresses are examples (`example.*`, `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`). Every `karidns.conf` below passes `karicheck conf` and was loaded by a running `karidns`; the answers of the examples were compared with BIND 9.20, NSD 4.15 and PowerDNS 5.1 running side by side with `dag`. The Knot DNS and tinydns/axfrdns syntax is taken from their manuals; those servers were not run.

## 1. What KariDNS is, and is not

Read this first: if one point is a must for you, stop here.

- **Authoritative only.** There is no recursion and no cache. `recursion no`, `allow-recursion`, `dnssec-validation`, `forwarders` and `forward` in `options` are read and have no effect (a line at `debug 1`, no warning); `recursion yes`, `response-policy` (RPZ), `dns64` and `rrset-order` are ignored with a warning. The zone types `hint`, `stub`, `static-stub`, `mirror` and `redirect` are not loaded. A `type forward` zone relays the queries of that one zone to upstream servers; it does not make KariDNS a resolver.
- **The server runs on FreeBSD** (it uses `kqueue` and Capsicum). `dag`, `dnsqps` and `dnsswarm` also run on Linux, macOS and Windows; the other tools are for the server's host.
- **DNSSEC: pre-signed zones only.** KariDNS serves signatures it is given; it does not sign and does not validate. `dnssec-policy`, `inline-signing`, `auto-dnssec`, `key-directory` (BIND), `dnssec-signing` (Knot DNS) and PowerDNS online signing (`pdnsutil secure-zone`) have no effect; a PowerDNS zone whose keys are not `PRESIGNED` is refused. If your server signs for you today, choose one way: (1) sign with `dnssec-signzone` (BIND's tools) before each reload and give KariDNS the `.signed` file (tested: answers with `+dnssec` carry RRSIG and NSEC records); (2) keep a signing server as a hidden primary and make KariDNS its secondary: signed zones pass an AXFR / IXFR as data (tested between two KariDNS servers); (3) with database zones let `karidns-signer` (Node.js, BIND's `dnssec-keygen` / `dnssec-signzone`) keep the zones signed ([karidns-signer(8)](karidns-signer.md)).
- **UDP, TCP and TLS only.** DNS over TLS works with BIND's `tls` and `listen-on ... tls` statements (0.8; not `tls ephemeral`); what is different is in section 3. Zones go out to secondaries over TLS (XoT, 0.8), and do not come in over it yet. There is no DoH and no DoQ; `listen-on ... http`, `listen-on ... proxy` and `tls` in `also-notify` and `primaries` are configuration errors.
- **Dynamic Update** (`allow-update`, `update-policy`, TSIG, RFC 2136) works, but the changes are kept in memory only: they are gone when the zone is reloaded or the server restarts, and there is no journal (`max-journal-size` is ignored). Persistent changes go through the zone file or the database. For a DHCP server or an ACME client that updates DNS (RFC 2136 `nsupdate`), the changes that must survive are made in a database zone instead: a script calls `karidns-zone apply --changes - <zone>` with a change file (`--reload` on PostgreSQL, else `karictl reload <zone>` afterwards), or uses the WebAdmin API (`PATCH .../rrsets` with an API token). A BIND server that keeps its zone in a journal has no direct equivalent.
- **Catalog zones: generated from a PowerDNS database, written by hand otherwise.** KariDNS takes a catalog zone (members become secondary zones). It makes one from a PowerDNS database (`domains.type PRODUCER`, members from `domains.catalog`, the properties `coo` and `group` of `domains.options`, the member names PowerDNS makes, so no consumer resets a member when you migrate; [karidns-dbloader(8)](karidns-dbloader.md), "CATALOG ZONES (PRODUCER)"). For a zone file configuration it serves one that you write yourself, as BIND does: an ordinary primary zone with the `version` TXT record and a PTR record for each member (RFC 9432). Tested: a BIND 9.20 secondary took a catalog from KariDNS, and a member added to the database (or to the file) was served there after the NOTIFY and the transfer. What is missing is the automatic list of members for zone files: Knot `catalog-role: generate` and NSD `catalog: producer` have no equivalent there.
- **No `rndc`, `nsd-control`, `knotc` or `pdns_control` protocol.** The control tool is `karictl` ([karictl(8)](karictl.md)); a zone is added or removed by editing the configuration and `karictl reconfig`. There is no HTTP statistics channel: `karictl stats` prints Prometheus text or JSON.
- **A secondary keeps what it transferred in the zone store** (`/var/db/karidns/store`), not in a zone file: a restart serves the last good copy. For a text copy transfer the zone with `dag <zone> AXFR`.

## 2. A safe order, for every server

1. **Check the files.** Copy the zone files and, for BIND, the configuration; run `karicheck conf karidns.conf` and `karicheck zones karidns.conf`. A zone file that BIND or NSD loads is normally read as it is; KariDNS refuses some things they accept ([UPGRADING.md](UPGRADING.md), "Check every zone file"), each as an error with file and line.
2. **Start KariDNS next to the old server**: another port (`options { port 5300; };`) or another address, with the same zone files; or, for a secondary, as one more secondary of the same primary (add its address to the primary's transfer and NOTIFY lists).
3. **Compare the answers.** `dag` asks both servers the same queries and compares them without regard to order: write the queries (`name type`, one per line; or a capture file) and run

   ```sh
   dag --replay queries.txt --server1 192.0.2.1:53 --server2 192.0.2.1:5300 --ignore-ttl
   ```

   ([dag_replay(1)](dag_replay.md); `+allcompare` asks several servers once). Include the apex SOA, NS and MX, a wildcard, a name that does not exist, a CNAME, a delegation, and `+dnssec` queries for signed zones; compare an `AXFR` of both servers too. The differences you will see are mostly defaults (each section below lists them): `minimal-responses`, ANY, and the text of an EDE.
4. **Move the traffic**: swap the address or port, or move the service address. Keep the old server running, with its zones, until `karictl stats` and the logs of KariDNS look normal for a day.
5. **Go back** by moving the address back: KariDNS has changed nothing on the old server. A database is read by KariDNS read only (SQLite3) or with a role of its own (PostgreSQL), and the old server can keep using it.

## 3. BIND

**What is taken over unchanged.** The configuration syntax is BIND 9.20's: `named.conf` loads as it is (the file below gives no warning). Zone files (including `$GENERATE`, `$INCLUDE`), TSIG keys with their secrets, address match lists, `acl`, `view`, `key`, `server`, `logging` (channels and categories), `controls` (read and ignored) and the `rate-limit` block work with the same names. Unknown statements inside `zone { }`, `view { }` and `options { }` are errors (a typo is not silently ignored); a BIND option that KariDNS does not implement is a warning when its missing effect changes the answers, who may do what, or what you get from it, else a line at `debug 1`.

| BIND | KariDNS |
|---|---|
| `zone "x" { type primary; file "x.zone"; };` | the same (`master` too) |
| `type secondary; primaries { 192.0.2.53 key k; }; file ...` | the same (`masters` too); the `file` is only the initial data, transfers go to the zone store |
| `allow-transfer { key k; }` | the same; **without any `allow-transfer` transfers are refused** (the default of BIND 9.20 is `none` too) |
| `allow-transfer port 853 transport tls { key k; }` | the same syntax (0.8); over such a list every client signs or shows a certificate, see "DNS over TLS" below |
| `also-notify { 192.0.2.53 key k; }`, `notify yes\|no\|explicit` | the same |
| `allow-notify`, `allow-query`, `allow-update`, `update-policy` | the same |
| `view "v" { match-clients { office; }; match-destinations { 192.0.2.53; }; zone ...; };`, `in-view` | the same |
| `rate-limit { responses-per-second 20; slip 2; exempt-clients { office; }; }` | the same; `nxdomains-per-second` and `errors-per-second` have no limit unless they are written (BIND: that of `responses-per-second`); `all-per-second` also limits clients with a valid server cookie (BIND: not; the other limits lift for them as in BIND); also in a `view`, and each view counts apart, as in BIND |
| `catalog-zones { zone "c.example" default-primaries {...}; };` | the same, in `options` or `view`; `default-primaries` is accepted and has no effect: the members come from the primaries of the catalog zone |
| `logging { channel ...; category ...; }` | the same |
| `rndc reload` / `reload zone` / `reconfig` | `karictl reload` / `karictl reload <zone>` / `karictl reconfig` |
| `rndc notify zone`, `retransfer zone`, `zonestatus zone`, `status`, `stop` | `karictl notify`, `retransfer`, `zonestatus`, `status`, `stop` |
| `statistics-channels` | `karictl stats` |
| `tls "dot" { cert-file ...; key-file ...; };`, `listen-on port 853 tls "dot" { any; };` | the same (0.8); see "DNS over TLS" below |
| `rndc-confgen`, `tsig-keygen` | `karictl tsig-keygen` |
| `rndc addzone`, `delzone`, `freeze`, `thaw`, `sign` | none: edit the configuration and `karictl reconfig` |

**The differences that bite.**

- `minimal-responses`: BIND 9.20 acts as `no-auth-recursive` (no authority NS and no glue in answers to queries with RD set); KariDNS defaults to `no`. Write `minimal-responses no-auth-recursive;` to get the same answers.
- ANY: BIND answers all RRsets; KariDNS (`minimal-any yes`) answers `HINFO "RFC8482" ""` over TCP and an empty TC=1 over UDP without a valid server cookie. `minimal-any no;` gives the RRsets back over TCP.
- A type RRSIG or NXNAME question is FORMERR with EDE 30 (as BIND 9.20.31 does).
- **DNS over TLS** (0.8, [karidns(8)](karidns.md) "DNS over TLS"). As in BIND: a server with an unusable certificate does not start; a family whose only `listen-on` has `tls` has no plain DNS; `tcp-initial-timeout` and `tcp-idle-timeout` hold over TLS when they are written, and nobody warns before a certificate ends. Different:
  - A **reload** with a certificate that cannot be used keeps the old certificate **and applies the rest** of the configuration; `karictl reload` answers `ERROR`, with that reason (`named` refuses the whole reload). A mistake in a certificate must not hold back a zone.
  - A certificate is read again at `karictl reload`, `karictl reconfig` and `SIGHUP` only; a new address or port of a TLS listener needs a restart, as for the plain ones (`named` opens it at a reload).
  - An answer is padded when the query asks for it (the Padding option), to a multiple of 468 octets (RFC 8467 §4.1); `response-padding` is ignored with a warning.
  - A client that offers ALPN without `dot` is refused (RFC 7301 §3.2); one that offers none is served.
  - The handshake has 10 s at most. Without the two options a connection may be idle for 30 s, as in BIND.
  - `session-tickets no;` means no resumption at all. A listener with a `ca-file` gives no tickets either: BIND does, and a client that comes back in time is accepted after its certificate has expired.
  - Refused as configuration errors: `tls ephemeral`, `http` and `proxy` in `listen-on`, `tls` on port 53 (RFC 7858 §3.1), and one address and port for plain DNS and TLS or for two `tls` statements.
  - `allow-transfer transport tls { ... }`: BIND gives the zone unsigned to the addresses in the list. Here every request over such a list is signed or comes with a client certificate (RFC 9103 §7.5), and addresses alone without a `ca-file` on the listener are a configuration error.
  - A zone transfer needs TLS 1.3 and ALPN `dot` (RFC 9103 §7.1, §7.2): else REFUSED with EDE 21. `named` gives the zone over TLS 1.2, and answers SERVFAIL without ALPN. At most 32 transfers run over TLS at the same time.
  - `tls` in `also-notify` and `primaries` is a configuration error: a NOTIFY goes out in clear, and no zone comes in over TLS.
  - `dhparam-file` is ignored with a warning; `remote-hostname` does nothing for a listener.
  - `tls-clients` (200) limits the connections over TLS, apart from those of TCP (`tcp-clients` counts both in BIND).
- `allow-transfer` has the same default in both: nobody. `dnssec-policy` and the rest of section 1.
- Not implemented, ignored with a warning: `ixfr-from-differences`, `dnssec-policy`, `inline-signing`, `sortlist`, `rrset-order`, `allow-new-zones`, `allow-update-forwarding`, `statistics-channels`, `response-padding`, `plugin`, `dlz` and `dyndb` (what the module did to the answers does not happen), and the options BIND 9.20 itself warns about or no longer has. Without an effect and without a warning: `transfer-format`, `max-journal-size`, `zone-statistics`, `tcp-clients`, `interface-interval`, `empty-zones-enable` and the options of a resolver.

Before (`named.conf`) and after (`karidns.conf`); the zone files are not changed:

```named-conf
acl "office" { 192.0.2.0/24; 2001:db8::/32; };
options {
    directory "/var/named";
    listen-on { 192.0.2.1; };
    recursion no;
    version none;
    allow-transfer { none; };
    rate-limit { responses-per-second 20; };
};
key "xfer-key" { algorithm hmac-sha256; secret "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="; };
zone "example.com" {
    type primary;
    file "example.com.zone";
    allow-transfer { key xfer-key; };
    also-notify { 192.0.2.53 key xfer-key; };
};
zone "example.org" {
    type secondary;
    primaries { 192.0.2.53 key xfer-key; };
    file "example.org.db";
};
```

```karidns-conf
acl "office" { 192.0.2.0/24; 2001:db8::/32; };
options {
    directory "/usr/local/etc/karidns/zones";
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    version none;
    allow-transfer { none; };
    minimal-responses no-auth-recursive;    # BIND's behaviour
    minimal-any no;                         # BIND's ANY answer
    rate-limit { responses-per-second 20; };
};
key "karictl" { algorithm hmac-sha256; secret "cmFuZG9tLWNvbnRyb2wta2V5LWV4YW1wbGUtMzJi"; };
control-channel { keys { "karictl"; }; };   # for karictl (rndc's job)
key "xfer-key" { algorithm hmac-sha256; secret "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="; };
zone "example.com" {
    type primary;
    file "example.com.zone";
    allow-transfer { key xfer-key; };
    also-notify { 192.0.2.53 key xfer-key; };
};
zone "example.org" {
    type secondary;
    primaries { 192.0.2.53 key xfer-key; };
};
```

The zone file used for the comparison (`karicheck zone example.com example.com.zone`):

```zonefile
$TTL 3600
@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026121701 7200 3600 1209600 300 )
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

With `minimal-responses` and `minimal-any` set as above, the answers of BIND and KariDNS for this zone were identical for SOA, NS, MX, TXT, A, AAAA, CNAME, wildcard, NXDOMAIN, SRV and DNSKEY; a transfer with the TSIG key worked both ways (KariDNS as a secondary of BIND, the same zone from both servers by `AXFR`).

## 4. PowerDNS

KariDNS reads the tables of a PowerDNS 5.1 `gsqlite3` or `gpgsql` database as they are, so the data does not move. [karidns-dbloader(8)](karidns-dbloader.md), "Migrating from PowerDNS", is the reference (the steps, the PostgreSQL roles, the extension SQL files for zone versions, the WebAdmin and several servers on one database); this is the summary.

1. The tables and rows do not change (`karicheck db karidns.conf` reads them and reports what KariDNS cannot serve). For SQLite3, however, PowerDNS's `schema.sqlite3.sql` creates the database in rollback-journal (`DELETE`) mode, which `karicheck` and `karidns-dbloader` refuse: run `PRAGMA journal_mode=WAL;` once as the database owner (persisted in the file; PowerDNS works with WAL unchanged). With WAL mode enabled, both servers can run on the same SQLite3 file side by side (tested: the answers for the zone below were identical).
2. Apply `db/karidns_ext.*.sql` when you want a change log (reload finds edits that keep the serial), several views, the WebAdmin or `karidns-signer`; without it a reload compares SOA serials only.
3. Write a `database { }` block (below) and the settings of the old `pdns.conf` that KariDNS keeps in its own configuration.

| PowerDNS | KariDNS |
|---|---|
| `launch=gsqlite3`, `gsqlite3-database=` | `database { driver sqlite3; database-file "..."; };` (`gpgsql`: `driver postgresql; conninfo-file ...;`) |
| `local-address`, `local-port` | `listen-on port 53 { ...; };` |
| `domains.type` NATIVE / MASTER / SLAVE, `domains.master` | a primary zone / a secondary zone with those primaries (also CONSUMER); PRODUCER is a catalog zone made from the database (only `MASTER` and `PRODUCER` zones with `domains.catalog` are listed, as in PowerDNS) |
| `allow-axfr-ips`, metadata `ALLOW-AXFR-FROM`, `TSIG-ALLOW-AXFR` | the metadata are read; the server-wide ceiling `acl-ceiling { ...; key "k"; };` **must be written**, else database zones refuse every client |
| metadata `ALSO-NOTIFY`, `ALLOW-DNSUPDATE-FROM` | read as `also-notify`, `allow-update` |
| `tsigkeys` table | **not read**: write each key as a `key "name" { ... };` statement (the name in `TSIG-ALLOW-AXFR` or `AXFR-MASTER-TSIG`) |
| `expand-alias`, `resolver` | `alias-resolver { 192.0.2.53; };` in `options` or `database` |
| `PRESIGNED` zones, NSEC / NSEC3 | served; the NSEC3 chain is rebuilt from the rows |
| online signing (`pdnsutil secure-zone`), `cryptokeys` | not served: sign with `karidns-signer` or elsewhere (section 1) |
| LUA records (`ENABLE-LUA-RECORDS`) | not run: a zone that enables them is rejected |
| `pdns_control reload`, `rediscover` | `karictl reload`, `karictl reload <zone>` |
| `pdnsutil` (edit, import, export) | `karidns-zone import`, `export`, `apply`; the WebAdmin API |
| `api`, `webserver` (HTTP API) | `karidns-webadmin` ([karidns-api(8)](karidns-api.md)); it needs the extension tables |
| `SOA-EDIT`, `NSEC3NARROW` and other kinds that change answers | ignored with a warning once per zone |

```karidns-conf
options {
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
    minimal-responses no-auth-recursive;
    database {
        driver sqlite3;
        database-file "/var/db/karidns/zones.sqlite3";
        loader-user "karidns-db";
        acl-ceiling { 192.0.2.0/24; };
        alias-resolver { 192.0.2.53; };
    };
};
```

Differences that bite: PowerDNS allows zone transfers to `127.0.0.0/8` and `::1` by default (`allow-axfr-ips`), KariDNS to nobody until a zone has `ALLOW-AXFR-FROM` rows or `TSIG-ALLOW-AXFR` and the server has an `acl-ceiling`; a database zone with `ALLOW-AXFR-FROM` is refused without `acl-ceiling`; the SQLite3 file must be readable by the loader's user and its directory writable (WAL files); the file must be in WAL mode; the zone store is on by default (`store none;` in `database { }` turns it off); PowerDNS answers from the database at once and KariDNS from memory or its store, so a change shows after the reload (automatic with the extension or `auto-reload`).

## 5. tinydns (djbdns)

KariDNS loads the plain `data` file, not `data.cdb` (`tinydns-data` compiles the text; keep the text). The record types `.` `&` `+` `=` `-` `@` `'` `^` `C` `Z` `:` and the `%` locations are verified against the djbdns 1.05 source, with the default TTLs, the x-name expansion and the 127-byte TXT chunks; `3`, `6` (AAAA), `S` (SRV), `N` (NAPTR) and `_` (SSHFP) are extensions, and a time stamp is evaluated at every query as tinydns does ([karidns(8)](karidns.md), "TINYDNS ZONE FORMAT"; locations: [the ECS and location guide](KariDNS_How_to_use_ECS_and_location.md)).

| tinydns / axfrdns | KariDNS |
|---|---|
| `tinydns` with `data.cdb` from `data` | `zone "example.com" { type primary; file "data"; file-format tinydns; };` for each zone; one file may serve several zones (each zone keeps its own records by the longest name) |
| `.example.com:192.0.2.1:ns1.example.com:3600` | the same line: SOA + NS + A; SOA serial from the file's time, `hostmaster.<zone>`, refresh 16384, retry 2048, expire 1048576, minimum 2560, as tinydns |
| `=host:ip` makes A and PTR | the PTR is in the reverse zone, which needs **its own `.2.0.192.in-addr.arpa:...` line and `zone` statement**, else `karicheck` says `No SOA record found` |
| `%in:10.0.0.0/8` and `:in` locations by client address | the same (a prefix may end in `/n`); BIND-style tags for IPv6 and ECS: the guide above |
| `axfrdns` + `tcpserver` rules `192.0.2.:allow,AXFR="example.com"` | `allow-transfer { 192.0.2.10; };` in the zone (per zone, not per rule line) |
| axfrdns does AXFR (its manual does not mention IXFR); tinydns sends no NOTIFY and takes none (a separate script does it) | KariDNS sends NOTIFY (`also-notify`), accepts it, and does IXFR |
| `tinydns-data` (compile), `svc -h` | `karicheck zone`, `karictl reload` |
| `dnscache` (resolver) | not part of KariDNS |

```tinydns-data
.example.com:192.0.2.1:ns1.example.com:3600
&example.com:192.0.2.2:ns2.example.com:3600
@example.com:192.0.2.20:mail.example.com:10:3600
'example.com:v=spf1 -all:3600
=www.example.com:192.0.2.10:3600
3www.example.com:20010db8000000000000000000000010:3600
Cftp.example.com:www.example.com:3600
+*.apps.example.com:192.0.2.30:3600
Ssip.example.com:192.0.2.40:sip.example.com:5060:5:10:3600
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

Differences that bite: malformed addresses, locations and time stamps are errors where tinydns-data cut them silently (`999.1.1.1`, `1.2.3.4junk`); the data file is read again by `karictl reload`, not at every query (time stamps and locations are evaluated at every query); a generic `:` line must have the wire format of its type.

## 6. NSD

NSD's zone files are standard master files: they load as they are. `nsd.conf` is converted by hand (the YAML-like `key:` / `pattern:` / `zone:` blocks have no parser here); NSD patterns have no equivalent, so write the statements into every zone (or generate the file).

| NSD (`nsd.conf`) | KariDNS |
|---|---|
| `server: ip-address: 192.0.2.1@53` | `listen-on port 53 { 192.0.2.1; };` |
| `zonesdir`, `username`, `pidfile`, `logfile` | `directory`, `user` / `group`, `pid-file`, a `logging` channel with `file` |
| `hide-version: yes`, `identity:` | `version none;`, `server-id "ns1";` |
| `rrl-ratelimit: 200` | `rate-limit { responses-per-second 200; };` |
| `key: name algorithm secret` | `key "name" { algorithm hmac-sha256; secret "..."; };` |
| `zone: name zonefile` | `zone "name" { type primary; file "..."; };` |
| `provide-xfr: 192.0.2.10 key` | `allow-transfer { 192.0.2.10; key "key"; }; transfer-acl-match all;` (NSD needs both; without `transfer-acl-match all` either one lets a client in) |
| `notify: 192.0.2.10 key` | `notify explicit; also-notify { 192.0.2.10 key "key"; };` |
| `request-xfr: AXFR 192.0.2.53 key` | `type secondary; primaries { 192.0.2.53 key "key"; };` |
| `allow-notify: 192.0.2.53 key` | the address and key of `primaries` are accepted; more with `allow-notify { ...; };` |
| `outgoing-interface` | `transfer-source`, `notify-source` |
| `catalog: consumer` | `catalog-zones { zone "<name>"; };` in `options`; `catalog: producer`: none for zone files, write the catalog zone file yourself (section 1); in a database, [catalog zones](karidns-dbloader.md) are made from the PowerDNS `PRODUCER` rows |
| `pattern:`, `include-pattern:` | none: repeat the statements, or `include` a file per zone |
| `nsd-control reload`, `reconfig`, `notify`, `transfer` / `force_transfer`, `zonestatus`, `stats`, `status`, `stop` | `karictl reload`, `reconfig`, `notify`, `retransfer`, `zonestatus`, `stats`, `status`, `stop` |
| `nsd-control addzone` / `delzone` | edit the configuration, `karictl reconfig` |

```nsd-conf
server:
    ip-address: 192.0.2.1@53
    zonesdir: "/etc/nsd/zones"
    hide-version: yes
    rrl-ratelimit: 200
key:
    name: "xfer-key"
    algorithm: hmac-sha256
    secret: "bWlncmF0aW9uLWV4YW1wbGUta2V5LTMyLWJ5dGVzIQ=="
pattern:
    name: "to-secondary"
    notify: 192.0.2.10 xfer-key
    provide-xfr: 192.0.2.10 xfer-key
zone:
    name: "example.com"
    zonefile: "example.com.zone"
    include-pattern: "to-secondary"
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
key "karictl" { algorithm hmac-sha256; secret "cmFuZG9tLWNvbnRyb2wta2V5LWV4YW1wbGUtMzJi"; };
control-channel { keys { "karictl"; }; };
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

Differences that bite: NSD answered ANY with the SOA alone, KariDNS gives `HINFO "RFC8482" ""` (TCP) or TC=1 (UDP); the NSD defaults for authority and glue match KariDNS's `minimal-responses no`, so no setting is needed (the answers for the zone of section 3 were identical, ANY apart); a secondary's data is in the zone store, not in a zone file; the same zone was transferred from NSD with the TSIG key by a KariDNS secondary.

## 7. Knot DNS

Knot's zone files are standard master files. Its `knot.conf` (YAML) is converted by hand; `template` has no equivalent (repeat the statements per zone or `include` a file). The Knot syntax below is from its manual (3.4); it was not run here.

| Knot (`knot.conf`) | KariDNS |
|---|---|
| `server: listen: 192.0.2.1@53`, `user: knot:knot`, `rundir` | `listen-on port 53 { 192.0.2.1; };`, `user` and `group`, `pid-file` |
| `key: id, algorithm, secret` | `key "id" { algorithm ...; secret "..."; };` |
| `remote: id, address, key` and `zone: master: remote` | `primaries { 192.0.2.53 key "id"; };` on a `type secondary` zone |
| `zone: notify: remote` | `also-notify { 192.0.2.10 key "id"; };` |
| `acl: action: transfer` (`address`, `key`) | `allow-transfer { 192.0.2.10; key "id"; }; transfer-acl-match all;` (in the Knot manual each of `address` and `key` that is written has to match; the manual does not spell out the combination) |
| `acl: action: notify` | `allow-notify { 192.0.2.53; };` (the addresses of `primaries` are accepted too) |
| `acl: action: update` | `allow-update { key "id"; };` (in memory only: section 1) |
| `zone: domain, file, storage` | `zone "domain" { type primary; file "..."; };`, `directory` |
| `mod-rrl: rate-limit, slip, whitelist` | `rate-limit { responses-per-second N; slip N; exempt-clients { ...; }; };` |
| `zone: catalog-role: interpret` | `catalog-zones { zone "<name>"; };` in `options`; `generate` / `member` (producing a catalog): none, write the catalog zone file yourself (section 1) |
| `log: target, any: info` | `logging { channel c { syslog daemon; severity info; }; category default { c; }; };` |
| `dnssec-signing: on`, `policy` | none (section 1: sign with `dnssec-signzone`, or keep Knot as the signing primary and KariDNS as its secondary) |
| `knotc zone-reload`, `zone-notify`, `zone-retransfer` / `zone-refresh`, `zone-status`, `stats`, `stop` | `karictl reload <zone>`, `notify`, `retransfer`, `zonestatus`, `stats`, `stop` |
| `knotc conf-begin`, `conf-set`, `conf-commit` | edit `karidns.conf`, `karicheck conf`, `karictl reconfig` |
| `zonefile-load`, `journal`, `zonefile-sync` (the secondary's zone file and journal) | the zone store keeps secondary copies; no journal for updates |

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
    file: /var/lib/knot/example.com.zone
    notify: secondary1
    acl: to-secondary1
  - domain: example.org
    master: primary1
    acl: [to-secondary1]
```

```karidns-conf
options {
    directory "/usr/local/etc/karidns/zones";
    user "karidns";
    group "karidns";
    listen-on { 192.0.2.1; };
};
key "karictl" { algorithm hmac-sha256; secret "cmFuZG9tLWNvbnRyb2wta2V5LWV4YW1wbGUtMzJi"; };
control-channel { keys { "karictl"; }; };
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

Differences that bite: a Knot zone file that Knot signs automatically must be signed before KariDNS reads it; Knot's `zonefile-load: difference` and journal-based DDNS are not available; Knot defaults for answers (authority and glue, ANY) were not compared with KariDNS here, so run the comparison of section 2.

## 8. What is missing, in one list

No recursion and no validation; no signing of any kind; no DoH, DoQ, no zone transfer in over TLS; dynamic updates are not persistent; no generated catalog zones from zone files (a hand-written one is served; a PowerDNS database makes them); no statistics channel (`karictl stats` instead); no `rndc`-style runtime `addzone` / `delzone` / `freeze`; no RPZ, DNS64 or `rrset-order`; PowerDNS LUA records are not run; no patterns or templates in the configuration (database zones have profiles).

## SEE ALSO

[karidns(8)](karidns.md), [karicheck(8)](karicheck.md), [karictl(8)](karictl.md), [karidns-dbloader(8)](karidns-dbloader.md), [karidns-zone(8)](karidns-zone.md), [dag_replay(1)](dag_replay.md), [UPGRADING.md](UPGRADING.md).

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

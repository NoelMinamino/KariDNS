# Upgrading from 0.6.2 to 0.7

## NAME

**UPGRADING** — a checklist for operators who move a KariDNS server from 0.6.2 (the last 0.6 release, tag `v0.6.2`) to 0.7.

What changed is in [CHANGES.md](../CHANGES.md) (every entry names its pull request). This page
is the order of work. The manuals have the detail: [karidns(8)](karidns.md), [karicheck(8)](karicheck.md),
[karictl(8)](karictl.md), [karidns-dbloader(8)](karidns-dbloader.md), [karidns-zone(8)](karidns-zone.md),
[karidns-signer(8)](karidns-signer.md), [karidns-webadmin(8)](karidns-webadmin.md) and
[distribution.md](distribution.md) (packages).

**The order**: back up and run `karicheck` of 0.7 over the configuration, the zone files and the database (section 1); apply the
SQL files of section 5 **before 0.7 starts** (the signer, the loader and the WebAdmin refuse a database that lacks what 0.7 needs); install the packages
(section 2); start, and let a first fill of the zone store end (section 6); check (section 9). Section 3 lists the changed
defaults, section 7 what a script of the WebAdmin API has to follow, section 10 what a roll back needs.

## 1. Before the upgrade

1. **Back up** what you cannot make again: the configuration (`karidns.conf` and its includes, the `karictl.conf`,
   TSIG key files), the zone files of primary zones, and the database
   (PostgreSQL `pg_dump`, SQLite3 `.backup`, not `cp`). With the WebAdmin also the **TOTP key file**
   ([BACKUP, RESTORE, UPGRADE](karidns-webadmin.md)). `karidns-zone export --all --dir <dir>` writes every database
   zone as a zone file. Keep the 0.6.2 packages: a roll back (section 10) needs them.
2. **Check the configuration with the new `karicheck`** (install it first; it does not need the new server running):

   ```sh
   karicheck conf /usr/local/etc/karidns/karidns.conf
   karicheck --json conf /usr/local/etc/karidns/karidns.conf     # one document, a code for every message
   ```

   0.7 refuses to start on values that 0.6 accepted (#248, #234, #211, #220, #287):

   | Statement | What 0.7 refuses |
   |---|---|
   | `rate-limit { ... }` | a negative value, a value above `INT_MAX`, a non-number, `window 0`, a prefix length out of range, an unknown option in the block (only `qps-scale`, `min-table-size` and `max-table-size` are still accepted, with a warning) |
   | `alias-max-refresh-time` | below 5 seconds or above 1 day (`conf.alias-max-refresh-time`) |
   | `store-max-zones` | below 1024 or above 2^31 |
   | `router-threads`, `worker-threads` | outside 1..8 and 1..128 |
   | `program-timeout`, `forward-timeout` | 0 (it meant the default, 2000) or above 30000 ms (#287); the default is 3000 ms now (section 3) |
   | `dnstap { }` | an option that is not in the manual, a block without `socket` (unless `dnstap-output unix` gives it), a second `dnstap { }` block |
   | `database { alias-resolver }` | more than 8 addresses |
   | `key { }`, `control-channel { }` | a secret of white space only |
   | `alerts { interval }` | a value outside a 32-bit number |
   | `acl-ceiling`, `ecs-trusted-resolvers` | a negated `key`, `any` or a nested negation (#410, #415) |

   Fix what `karicheck conf` reports with its file and line before you install the new server.
3. **Check every zone file** with the new `karicheck` (0.7 is stricter, #247, #180). A file that loaded under 0.6
   can be refused under 0.7; the server then keeps the zone out or keeps the old data (as for any bad zone), so find
   them first:

   ```sh
   karicheck zones /usr/local/etc/karidns/karidns.conf           # every zone of the configuration
   karicheck zone example.test /path/to/example.test.zone        # one file
   ```

   What 0.7 now rejects (each is an error at its line):

   - tinydns IPv4 addresses that are not exactly four decimal octets 0-255 (`999.1.1.1`, `1.2.3.4junk`,
     `not-an-ip`: 0.6 accepted or dropped them), in every line type and the `%` prefix;
   - a NUL byte in a zone file, an `$INCLUDE` file, a tinydns data file or a configuration file (`io.nul-byte`);
   - `$GENERATE` that makes more than 1,000,000 records in a zone, or that would take the zone past `max-records`;
   - a quoted string that is not a field of its own (`"abc"def`), tag names above 63 characters, bad tinydns IPv6,
     location code (above 2 characters), time stamp, NAPTR strings or SSHFP fingerprint;
   - a file above 256 MiB (also for `karidns-zone import`);
   - a record that cannot be encoded (an MX without a name, a TXT without a string, a TLSA that is not hex, a number out of range;
     0.6 left it out silently, `zone.record.wire`): the zone is not loaded at the first start (SERVFAIL until it is reloaded); at a
     reload the version served before stays and `karictl reload` answers `ERROR configuration applied, but N zone(s) failed to
     load`. tinydns data lines still leave such a record out;
   - a record of the wrong size or structure on any path (zone file, database, AXFR / IXFR, UPDATE): a DS, SSHFP, TLSA or ZONEMD
     value of the wrong size, a CAA tag, a HINFO that is not two strings, an X25 address, an NID, L32, L64, EUI48 or EUI64 of the
     wrong size, a malformed APL, IPSECKEY, HIP, SVCB / HTTPS, AMTRELAY, DSYNC or TALINK, a name above 255 octets in RDATA, a TXT
     with RDLENGTH 0. A zone file line or a database zone with one is refused, an AXFR / IXFR with one is rejected (the old zone
     stays), an UPDATE with one gets FORMERR (#333-#339, #381, #383, #416);
   - a SIG / RRSIG whose type covered is not a type, a KEY with both "no key" bits and a key after them, and a `\` as the last
     byte of a file (#428, #429);
   - a `\` at the end of a line outside quotes (it joined the next line into the record) and fields after the last
     one of a type with a fixed number of fields (`x MX 10 a b`: `extra input text`; they were dropped silently),
     text after the value of `$TTL`, `$ORIGIN` or `$INCLUDE`, a quoted name, number or address (`x CNAME "a"`), an
     AMTRELAY of type 0 without the relay `.`, and an RRSIG signer with more labels than its Labels field;
   - in SVCB / HTTPS a SvcParam quoted as a whole (`"alpn=h2"`), an upper-case key, `keyNNNNN` with leading zeros,
     an escape in `mandatory` / `port` / `ipv4hint` / `ipv6hint` / `ech`, an empty alpn-id (`alpn=h2,`), `keyNNNNN`
     of a named key whose value is not that key's wire form (`key1=h2`); `key="value"` outside SVCB / HTTPS
     (`x TXT a="b"`); a DOA without its data field (write `-` for empty data); a 32-bit number that is no
     decimal number in DOA, CSYNC, ZONEMD or the RRSIG Original TTL (`1h`);
   - an SVCB in AliasMode with SvcParams, a `_dns` SVCB without `alpn` or without `dohpath` when its alpn names
     HTTP (BIND's `check-svcb`, on by default; write `check-svcb no;` in `options`, `view` or `zone` to turn these two
     checks off), a `dohpath` / `key7` that is not a relative URI template with the variable `dns` (RFC 9461 5), a
     `tls-supported-groups` / `key9` that is empty, odd-length or lists a group twice
     (draft-ietf-tls-key-share-prediction-05 3.1, also checked on the wire), and a KEY / DNSKEY number of more than
     12 characters.

   `karicheck zone` also stops reporting `zone.tinydns.skipped` (the cases are errors now), and `karicheck --json` has new
   diagnostic codes: update any script that matches on codes. `karidns-zone export` writes an escaped name as BIND does; the
   file is read back the same.
4. **Database zones**: run `karicheck db` (it runs `karidns-dbloader --check`, no database library in karicheck).
   On PostgreSQL it now warns when an integer column of the PowerDNS tables is not int2, int4 or int8 (#250), and the
   drivers read integers strictly: a cell that is not exactly `-?digits` is an error that names the column (#249,
   #250). **The SQLite3 loader opens the database file read only** (#341): the user of `karidns-dbloader` needs read
   permission on the file and a writable directory (or the `-wal` and `-shm` files); `karicheck db` no longer reports a read-only
   file. `karidns-dbloader --dump <file>` replaces its target through a temporary file and follows a symbolic link (#249).
5. **File permissions are checked more** (#187, #185):
   - the WebAdmin's TOTP key file and TLS key must be owned by the service user (they are opened once with
     `O_NOFOLLOW` and checked on the descriptor: a symbolic link is refused);
   - the zone store directory must be owned by root or the user the server runs as, not writable by group or others,
     and not locked by another server, otherwise the server refuses to start (a name you gave) or runs without a
     store (the default directory);
   - `sslmode` `allow` / `prefer` in a PostgreSQL `conninfo` to a host that is not local is refused by the WebAdmin and
     the signer (node-pg would send plain text): use `require` or better (`disable` stays a warning).
   - `karidns-signer.conf` and `karidns-webadmin.conf` must be regular files (not symbolic links) owned by root or the
     service user, with no write bit for group or others, and the signer's SQLite3 `sqlite-file` must not be readable
     by others (#253; 0.6 only warned about the SQLite3 file): `chown root <file>; chmod go-w <file>`, and
     `chmod o-rwx <sqlite-file>`. `service karidns_signer configtest` and `service karidns_webadmin configtest` name
     the file and the fix ([distribution.md](distribution.md)).
   - every `karictl.conf` that holds a `secret` must be private to its owner (#257): `karictl` refuses one that group
     or others can read or write (exit status 2, the message names the file and the fix). Check them before the
     upgrade, including the ones of the signer and the WebAdmin (`karictl-config`) and any `karidns.conf` you pass
     with `-c`:

     ```sh
     ls -l /usr/local/etc/karidns/karictl.conf     # must be -rw------- (0600) or -r-------- (0400)
     chmod 600 /usr/local/etc/karidns/karictl.conf
     ```
6. **`karictl` and `karidns` of one release.** The status structure grew (#179, #180); install both together.
   - **`dnsqps` agents and their controller of one release** (#257): the agent protocol is v2 and does not talk to
     v1 (`no valid HELLO`). Upgrade every `dnsqps --agent` host and the controller together.
   - Scripts that run `dag +trace`, `+nssearch` or `+trace2` with a TSIG key: a response that fails verification now
     ends the trace (`+nssearch` exits 1) instead of being followed as `dig` does (#257, docs/dag.md).
   - `dag --replay` refuses pcapng files (exit status 1): convert them first (`editcap -F pcap in.pcapng out.pcap`).
   - `dag` prints type 128 as `NXNAME` (dig: `TYPE128`), and `+ldnsz` makes `https://ldns.jp/#dnsz=...` (it was `/?dnsz=`): a script
     that matches on these must follow.
   - `karidns-tapstat` closes a sender that is silent for `-w` seconds (default 600) after the handshake; with a
     quiet server raise `-w` above its quietest stretch (each close costs about a second of dnstap messages).
   - `karidns-tapstat` reads at most `-l` bytes a second from one sender (default `64M`, about 200,000 dnstap
     messages a second; `-l 0` = no limit), and `-u <the user karidns runs as>` admits only that sender. Its
     summaries have two more counters (`senders refused`, `throttled`; JSON `senders_refused`, `senders_throttled`;
     Prometheus `karidns_tapstat_senders`): parsers that expect the old text lines exactly need the new line.
   - `karicheck zone <domain> <file>` run by root parses the file as `nobody` (`-u user` to choose, `-u root` to keep
     root): an `$INCLUDE` that only root may read is an error there now.
   - `karicheck zone` and `karidns-dbloader --check` warn about NSEC chains (order, closure, gaps, type bitmaps) and
     SOA timers (retry > refresh, expire < refresh + retry or <= minimum, a negative TTL over 7 days): a check that counted
     warnings may see more.
   - The log lines of the query path (workers, the async pool) pass a rate limit of their call site (20 a second; a
     `[Logging] N line(s) like "..." suppressed` line reports the rest) and go through the query logger thread
     (docs/karidns.md, logging); the other threads are not limited.
7. **Plan the disk**: with a database or secondary zones the store is on by default (section 3). About 1.2-1.6 KB of
   disk per small database zone (#185), and free space for the first fill and the cleaner.
8. Read the section "Upgrade notes / incompatible changes" of CHANGES.md once for the items that are specific to your setup (DNS Cookies, `signer-wait`).

## 2. Install

Packages: `pkg add` the 0.7 packages (the package scripts work in `PKG_ROOTDIR` too). An installation keeps its `karidns.conf` and with it the user it names
(`bind`, `named` or `karidns`); the rc scripts never change an existing `/var/log/named`, signer work directory or
WebAdmin key directory (#181). If a directory is missing the start is refused and says what to set
(`karidns_log_owner`). **The signer's work directory**: every directory above it must now belong to root and be
closed to others; an earlier rc script made `/var/db/karidns-signer` the signer user's. The 0.7 package's
post-install script gives that directory (only it, not the `work` directory below it) to root:wheel, mode 0755; an
installation from source does it by hand, else the start stops with the fix: `chown root:wheel /var/db/karidns-signer;
chmod 0755 /var/db/karidns-signer` ([karidns-signer.md](karidns-signer.md), "Setup"). **Several signers on one
PostgreSQL database**: the zone lock of 0.7 names the schema as the server resolves it; an older signer without
`schema` takes another lock for the same zone, so upgrade every signer instance of a database together. **Order with the signer and the WebAdmin**: `karidns-signer` and `karidns-webadmin` require
`karidns-zone` from a 0.7 database package: `pkg add` the database package first, or `pkg upgrade` (the table in
[distribution.md](distribution.md), 2.6 "The signer package").

From source: `./configure && make && make install` (docs/building.md; `make install` never builds anything and never
overwrites an existing configuration file, it installs `*.sample`).

Then `karicheck conf` again with the installed binary and `service karidns restart`. A `reload` does not
change the options that need a restart (`OK reloaded (restart needed for: ...)`).

## 3. Changed defaults

| What | 0.6 | 0.7 | Keep the old behaviour |
|---|---|---|---|
| Zone store | none | on in `/var/db/karidns/store` when there is a `database { }` block or a secondary zone (#185, #203); a start as root makes `/var/db/karidns` (root, 0755) when it is missing | `store none;` in `database { }`, `zone-store none;` in `options` |
| `fetch-rate` | 200 zones/s | `unlimited` (#184) | `fetch-rate 200;` |
| Requests over `fetch-concurrency` or `fetch-rate` | shed | wait in an ordered queue (#184) | none |
| Query for a database zone under overload | REFUSED / SERVFAIL | dropped and counted (#194, #195) | none |
| `park-timeout`, `park-max` (database zones) | 1500 ms, 1024 per worker | 800 ms (a longer value acts as 800), 16384 per worker (#402) | write the old numbers (the 800 ms cap stays) |
| `forward-timeout`, `program-timeout` | 2000 ms | 3000 ms, counted from the moment the worker read the query (#287, #402) | write the old value |
| A query whose zone or name could not be read (database down, loader gone, first fill, `park-timeout` over, a secondary before its first transfer) | SERVFAIL with EDE 14 | dropped and counted, never SERVFAIL while data is being loaded (#279); AXFR, IXFR and UPDATE keep SERVFAIL; a zone whose file failed to load stays SERVFAIL | `not-ready-answer servfail;` in `options` (reloadable; answers as BIND). The counter `store.lookup.servfail` is `store.lookup.drop.failed` now, and the `lookup of names` line of `karictl dbstatus` has `drop_failed` / `zone_drop_failed` |
| UDP receive | routers read, workers answer over IPC | `udp-receive backend`: each worker reads its own socket (#227) | `udp-receive frontend;` |
| Routers / workers | by all CPUs of the machine (from 4 CPUs: 2 routers + the rest) | by the CPUs the process may run on; from 4 CPUs half of them routers, up to 8 (#220, #226) | `router-threads N; worker-threads N;` |
| Zone images on ZFS (COPY mode) | n/a | aligned to the record of the dataset (`store-align yes`, #259): large zones use more disk (section 6) | `store-align no;` |
| `store-threads` | n/a (0.6 has no store) | 8 (docs/karidns.md) | `store-threads N;` |
| `udp-recvbuf-size` (4M) | refused by the kernel on a stock system, sockets stayed at 16 KiB | the most the kernel gives, with a NOTICE (`[IPC] NOTICE`, `[Network] NOTICE: ... (the default)`; a WARNING when the size is written, #224, #256) | raise the sysctls (section 6) |
| `alias-max-refresh-time` | a forged TTL of 86400 stayed about 16 h | 3600 s cap (#234) | `alias-max-refresh-time 1d;` |
| A catalog zone lists a zone that is also in the database | the catalog member was served, the database zone was hidden | the database zone is served, the member is not made, with a WARNING (#465) | none: delete the zone from the database (see below) |
| DNS Cookies to forwarders and ALIAS resolvers | none | sent and checked (#234, #238) | none; a resolver that never sends a server cookie is accepted |
| `secondary-stale-max` | n/a | `0` (unlimited), new (#203) | already the default |
| An IXFR that deletes a record the secondary does not have | passed over without a word | passed over with one WARNING for the transfer, as BIND 9.20 (`ixfr-missing-record ignore`, #465) | none; `ixfr-missing-record axfr;` asks for the whole zone instead |
| Forwarder warnings (`[Forward] ...`) | one line per event, written at once | event lines: rate-limited per category and second, a summary says how many were left out (#260) | none |
| Loader log lines | the loader chose the priority and the prefix | always `[DB] ...`, at most `LOG_ERR` (#260) | none |
| `KARIDNS_TEST_IPC_REPLY_BUDGET_US` / `_QUEUE` | read from the environment by every build | test build only (#260) | none (test switches) |
| `database { memory-limit }` not written | none: every database zone stays in memory | with the zone store: half of the RAM above 256 MB, at least `64M` (512 MB: `128M`, 1 GB: `384M`, 16 GB: `8064M`; #256); the coldest zones above it are taken out and read again from the store; the start logs `[DB] memory-limit is not set: 362M is used (the default: half of the 980 MB of RAM above 256 MB, at least 64M) ...` at NOTICE. Without the store (`store none;`, `zone-store none;`) still none | `memory-limit unlimited;` (or a size). A written value counts what a zone really takes now (the fixed cost per zone and the allocator's block sizes), so with the same value fewer zones stay in memory |
| ANY over UDP | answered (all RRsets, or the `minimal-any` answer) | empty, TC=1, unless the query has a valid server cookie (RFC 8482 4.4, #266); TCP unchanged; forward and program zones relay it as before | none (as BIND); clients retry over TCP |
| `minimal-any` | `no`: every RRset | `yes` (#266, as BIND): ANY over TCP (or UDP with a valid cookie) gets `HINFO "RFC8482" ""`; `rrset` gives one RRset as BIND does; a wildcard ANY is minimized too | `minimal-any no;` |
| Query for type RRSIG | the RRSIG RRset of the name | FORMERR + EDE 30 (#266); forward and program zones relay it | `answer-rrsig-queries yes;` |
| `dag ... ANY` | RD=1 | RD=0 unless `+recurse` / `+rdflag` (#266, as dig from BIND main) | `dag +recurse ... ANY` |
| Query for type NXNAME | NODATA | FORMERR + EDE 30 (#293); an MQTYPE option that lists NXNAME is FORMERR too; forward and program zones relay it | none |
| NOTIFY | to a primary zone: REFUSED; to a forward or program zone: NOTIMP | as BIND 9.20: NOERROR for a primary zone, NOTAUTH for a forward or program zone and for a name that is not exactly a zone of the client's view (#411) | none |
| AXFR / IXFR out of an expired secondary | the expired zone was sent | with `serve-stale no`, or past `secondary-stale-max`: SERVFAIL with EDE 24, as for a query (#459); with `serve-stale yes` (the default) and no `secondary-stale-max` nothing changes | none |
| `nocookie-udp-size` | accepted, no effect | UDP answers without a valid server cookie are limited to it (default 4096: no change with `max-udp-size 1232`; #266) | remove the statement, or raise it |

Memory notes: the Backend holds about 70 MB fixed plus about 0.45 KB for every database zone in the directory;
`memory-limit` bounds the zones in memory, not that part (docs/karidns.md "Memory limit"). The store's tables are
counted against `memory-limit` before the zones (#199).

**A zone that a catalog lists and the database has too** (#465). The server's own zone wins now, as one of `karidns.conf` always did. Before the
upgrade `karictl dbstatus` counts the database zones that are `hidden by catalog members`: after it they answer with the records of the database,
which may be old. Delete the ones that the catalog is to serve. When such a zone is deleted from the database, the member is made by itself, but it
starts without data: the name is REFUSED (or answered by a zone above it) for about a second, then SERVFAIL until its first transfer, which starts
at once. Plan for this short gap when a zone moves from the database into the catalog.

## 4. New required settings

Nothing is required for a small install. For a very large database (more than about 30 million zones, or fewer
with little RAM) set the store's address space:

```
database {
    store-max-zones 100000000;      # restart-only, 1024 .. 2^31
};
```

The default is sized from the RAM (zones = `hw.physmem` / 256 B rounded up to a power of two, 1M .. 32M zones: a 512
MB host reserves 2M, a 16 GB host 32M; #211). A table at its reservation refuses new zones (an ERROR a minute names
`store-max-zones`; the zone is served from the database). The log line `store: address space reserved for the tables`
and `karictl store` (`store.reserve.*`) show it. Reservations are `PROT_NONE`: they show in `ulimit -v` and VSZ
monitoring, not in memory.

For a ZFS host: make the dataset of the store with `recordsize=16K` (or 8K), `compression=lz4`, `atime=off`
(docs/karidns.md "The zone store", ZFS); the server logs `store.fs.recordsize_warning` above 32 KiB.

## 5. Database schema and migrations

- **Schema version stays 3.** No `karidns_ext_v1_to_v2` style migration is needed from 0.6.x (one column on SQLite3 is
  added by a small file of its own: the next item but one). The SQL files changed,
  so apply them again as the owner of the PowerDNS tables (they only create what is missing and replace functions;
  #187):
  - PostgreSQL: `db/karidns_ext.pgsql.sql`, then `db/karidns_loader_role.pgsql.sql` for the role of the server's loader (it has no rights on a `karidns_*` table
    that the first file has just made; `karicheck db` says what is missing), `db/karidns_api_role.pgsql.sql`, and the role scripts you use
    (`db/karidns_writer_role.pgsql.sql`, `db/karidns_signer_role.pgsql.sql`, `db/karidns_check_role.pgsql.sql`):
    they add the table `karidns_auth.preferences`, the function `karidns_auth.group_tokens()`, an ordered
    `karidns_changes` write, and on PostgreSQL 17+ the `MAINTAIN` privilege on `records` for the writer, signer and
    API roles (not the check role) so that `karidns-zone` can run `ANALYZE` after a large import; applying the file
    again also remakes the never-commit triggers of the check role, so that on PostgreSQL 16 and later an owner that
    created the roles with `CREATEROLE` is no longer taken for the check role, the signer or the API
    ([karidns-dbloader.md](karidns-dbloader.md), "Roles (PostgreSQL)"). The file also moves the counts of the
    audit's summary rows into the owner's table `karidns_auth.audit_counts` (the session can no longer understate
    them) and lets `bump_serial` accept the `public` schema of a database a superuser owns (PostgreSQL 15+); the
    API, signer and check role scripts take back the memberships that `createrole_self_grant` (PostgreSQL 16+) gave
    the owner, and the API and check role scripts refuse a schema that `bump_serial` would refuse. Run
    `db/karidns_writer_role.pgsql.sql` again for the role of `karidns-zone`: it takes back the write rights on the
    change log `karidns_changes` and `DELETE` on `karidns_reload_requests` that earlier versions granted (the triggers
    that write them run as the owner). Apply it again also after every later
    `pg_upgrade` from PostgreSQL 15 or older to 16 or newer (the condition of those triggers is chosen when they are
    made). **Run the script of every signer role again, all of them, in one go** (`db/karidns_signer_role.pgsql.sql`, once for each signer role): the policy
    names of a signer role are now at most 63 bytes, and a name that an older version cut to 63 bytes can be the new name of another role whose name begins the
    same (a role name of 40 bytes or more, or with multibyte characters). The script of one role replaces such a policy of the other role and prints a
    `WARNING: ... belongs to another role`; that other role has no RESTRICTIVE policy until its own script has run (its writes are then bound by its permissive
    policies only). The roles of the API, the writer and the signer take back the table-level `INSERT` on `karidns_reload_requests` (they may insert `zone` and
    `force` only) and on `karidns_zone_versions` (every column but `id` and `at`): run those scripts again too. No KariDNS role needs temporary tables:
    `REVOKE TEMPORARY ON DATABASE <database> FROM PUBLIC;` is recommended;
  - SQLite3: `db/karidns_ext.sqlite3.sql`, `db/karidns_audit.sqlite3.sql` and `db/karidns_auth.sqlite3.sql` (the
    auth file gets the table `preferences` and its audit triggers).
- **`karidns_signer_state.signed_generation`** (a DNSSEC safety fix, #420): the signer records the zone generation its
  signature left, and a zone counts as changed since its signature (the signer's catch-up scan; the loader's
  `signer-wait` after a restart) when its generation is another, or when its state row has none. 0.6 compared times, which missed a writer whose
  transaction began before a signature and committed after it with the SOA serial unchanged: a signer that did not see
  that change in the change log never signed it, and a restart of the server served it unsigned ([karidns-signer.md](karidns-signer.md), SCHEDULING).
  - PostgreSQL: applying `db/karidns_ext.pgsql.sql` again (above) adds the column.
  - SQLite3: apply `db/karidns_ext_signed_generation.sqlite3.sql` **once**, after `db/karidns_ext.sqlite3.sql`:
    `sqlite3 /var/db/karidns/zones.sqlite3 < /usr/local/share/karidns/db/karidns_ext_signed_generation.sqlite3.sql`.
    SQLite3 cannot add a column only when it is missing, so a second run (or a database made by 0.7) fails with
    `duplicate column name: signed_generation` and changes nothing.
  - **Apply the SQL before 0.7 starts** (stop `karidns-signer` and the server, apply, upgrade, start). There is no
    compatibility path: without the column `karidns-signer` refuses to start (`karidns_signer_state has no column
    signed_generation ...: apply ...`) and the loader fails the load of the database with the same hint.
  - **Every signer zone is signed once after the upgrade.** A state row written by 0.6 has no generation, so the zone
    counts as changed: the signer's first catch-up scan makes it due, and the loader keeps serving its last signed
    version (`signer-wait`) until the signer has signed it again. Plan for the signing time of all signer zones
    ([karidns-signer.md](karidns-signer.md), MEASUREMENTS).
- Until the SQL is applied `karidns-webadmin --check` and the service refuse to start with `missing tables:
  auth.preferences` or the names of the missing privileges.
- **WebAdmin: the `sessions` table has a new column `mfa_ok`** (whether the session passed a second factor). PostgreSQL: apply
  `db/karidns_ext.pgsql.sql` again (above), then `db/karidns_api_role.pgsql.sql`. SQLite3: run `DROP TABLE sessions;` in the auth
  file (everybody signs in again), then apply `db/karidns_auth.sqlite3.sql`. `karidns-webadmin --check` names the column when it is missing.
- `karidns-webadmin --check` also warns about API tokens that belong to groups (the API no longer makes them).
- **Scripts that use the WebAdmin API** have to follow the changes in section 7.
- **karidns-webadmin behind a proxy**: `--check` and the start warn when `trusted-proxy` is empty although the service listens on
  loopback or a UNIX socket and `public-origin` is another host. Set it to the address of the proxy (`local` for the socket); the
  sample file has it for a proxy on the same machine now. The entries are kept in canonical form and a value that is not an IP
  address is refused at the start and at SIGHUP.
- The server, `karidns-dbloader` and `karicheck db` use none of the WebAdmin objects, so a server-only installation
  has nothing to apply. (A PowerDNS database that has none of the `karidns_*` files yet is read as it is, without a change log; the
  steps from there to everything are in [karidns-dbloader.md](karidns-dbloader.md), "Migrating from PowerDNS".)

## 6. The zone store: first fill and disk use

- **First start.** A database server with an empty store does a **first fill**: the loader makes a manifest pass
  (the zone names, in `domains.id` order) and the Backend fetches the bodies in the background; queries are answered
  meanwhile (a zone not yet read is fetched for the query, #184, #191, #194). The first fill of an empty store keeps
  no journal (the database is the source of truth, #206): after a crash during it the pass is read again.
- **A small machine: let the first fill end before the traffic comes.** On 1 vCPU the fill and the queries share the CPU. Measured
  with 100,000 SQLite3 zones on 512 MB and 30,000 queries a second: about 48 % of the queries were answered while the store was
  filled for the first time, 100 % afterwards and after a restart. Start the server, wait for the end of the fill, then send
  traffic (or move it over in steps). The fill is over when `karictl store -k` shows `store.bulk.active=0` with `store.bulk.fills`
  of 1 or more (`store.bulk.active` is 1 or 2 while it runs; `store.bulk.ended_unix` says when it ended), and the log has
  `[Store] the first fill is over` (INFO).
- **The store format** is version 1. 0.6 had no store, so the upgrade has nothing to migrate and nothing to quarantine. A later
  release that changes the format of the store or of `settings.dat` says so in its upgrade notes: its first start quarantines the
  old store instead of migrating it, so secondary zones lose their stored copies, expire clocks and the settings of their
  primaries, and database zones are read from the database again (docs/RELEASING.md).
- **Disk use.** About 1.2-1.6 KB per small database zone, plus a journal ring (64 MiB of address space) and segment
  files (`store-segment-size`, 256 MiB). Free space is read at every checkpoint; the cleaner needs room to copy
  before it frees a segment, and a new image is refused below that (docs/karidns.md "The zone store").
- **Alignment on ZFS** (#259). In COPY mode on ZFS an image that would lie across a record boundary it need not
  cross starts at the boundary. Zones of about a kilobyte cost nothing measurable (+0.15 %); zones whose images are
  more than half a record (16 KiB records: images above 8 KiB, about 70 records and more) are stored one to a record:
  10M zones of 100 records used 84 GB instead of 51 GB. A store that exists keeps its records where they are (they
  are read as before); a zone written again, a first fill into an empty store, and a record the cleaner moves are
  aligned, so a store becomes aligned as it is rewritten. To align a whole store at once, stop the server, move the
  store away and let the next start make a first fill. `store-align no;` keeps the old layout for every write.
- **Secondary zones** (also without a database): the default store is made on the first start and a NOTICE says so;
  the copies appear with the first refresh of each zone (a zone that does not change is stored by its "up to date"
  answer). The first start after the upgrade transfers or checks every secondary as before; later restarts serve the
  last good copy at once, also with the primary down, and the expire clock is kept (#203). `[Zone]
  secondary-expired:` lines report expired, stale and refreshed zones; `secondary-stale-max` limits staleness.
- **Never touch the store while the server runs.** One store belongs to one server (a lock file).
  `karictl store` shows state, `karictl store scrub start` and `karictl store compact` run maintenance.
- **`signer-wait` zones** are held across restarts (#246): a zone whose signer state is not current waits for
  `karidns-signer` and keeps serving its signed version; keep the signer running after the upgrade. A zone with no
  signed version is served unsigned and warned about (`karictl dbstatus <zone>`).

## 7. Signer and WebAdmin

- Upgrade `karidns-webadmin`, `karidns-signer`, `karidns-zone` and `karicheck` **with the same release**: the service
  refuses a `karidns-zone` that speaks another JSON schema.
- Apply the SQL files (section 5), then `service karidns_webadmin configtest`, then restart.
- The pid files of both services are in a directory of root's (`/var/run/karidns_signer`, `/var/run/karidns_webadmin_pid`). A `karidns_webadmin` that an
  earlier build started with its pid files in `/var/run/karidns_webadmin/` is still found by `service karidns_webadmin stop`, `restart` and `status` until it
  is stopped, so `pkg upgrade` while it runs needs no stop first.
- New settings and behaviour (docs/karidns-webadmin.md, docs/karidns-api.md): `rate-reload` (6 reloads a minute per
  principal; the GUI counts down), a per-user idle sign-out (the effective idle is the smaller of `session-idle` and the
  user's choice), `karidns-webadmin --rotate-totp-key` (with the service stopped; the old key stays as `totp.key.old`,
  the service refuses to start while `totp.key.new` exists), and IDN names converted as dig does (needs libidn2 for
  `karidns-zone idn`; the packages depend on it).
- `karidns-zone` runs `ANALYZE records` after an import that changed 1000 records or more (#187).
- New setting `max-input-records` (default 20000) bounds the input of every `karidns-zone apply` run of the API; a larger import,
  rollback or diff gets a 422 that names it.
- **WebAdmin API: what a script has to follow** (#463, #467; docs/karidns-api.md):
  - A token can no longer make principals (`POST /principals`), set a password (`PUT /principals/{id}/password`), reset TOTP or
    unlock (`POST /principals/{id}/credentials`), link or unlink an identity (`PUT` / `DELETE /principals/{id}/oidc`), make a
    `global_master` grant (`POST /grants`), add a member to a group that holds one, or enable a disabled principal that holds one:
    403 `session-only`. Use a login session of a global master.
  - `POST /tokens` and TOTP enrolment (`POST /auth/totp` with `enroll` / `confirm`) take `password` (400 without it, 403
    `wrong-password`). A user without a password needs a sign-in less than 10 minutes old, else 403 `reauth-required`. No token is
    made for a disabled user (409 `disabled`).
  - A password change revokes the user's tokens unless `"tokens": false` is sent (it defaults to `true`; it was `false`). One's
    own password is not set through `PUT /principals/{self}/password` (409 `self`): use `POST /auth/password`, which replaces the
    session (the answer has the new `csrf` and `expires_at` and a `Set-Cookie`) and ends the person's other sessions unless
    `"all": false`.
  - A user made a global master loses its tokens; a TOTP reset and a changed or removed identity link revoke them too: make new ones.
  - `require-totp` is judged at every request of a session: after a SIGHUP that makes it stricter, or when a user is made a global
    master, a session that passed no second factor can do nothing but enrol or verify (API tokens are not affected).
  - `GET .../rrsets` holds at most 10,000 records and 8 MiB a page and can give fewer RRsets than `limit`: follow `next_cursor` until
    it is `null` (a larger RRset has its first records, `cut: true` and `record_count`). `GET .../versions/{n}` holds at most 8 MiB
    a page. `GET /principals/{id}/members` comes in pages (`limit`, default 100).
  - A `before` / `after` of `GET /audit` of more than 16384 characters is `{"cut": <length>}`; a difference or rollback over more than
    64 MiB of records is refused (409 `too-large`).
  - `GET .../export` is made one at a time: another request meanwhile is 503 `busy` with `Retry-After` (export one after the other,
    or with `karidns-zone export --all`).
  - The answer to a change of a subdomain master has no `records`. An `expect` on the SOA is compared without its serial (it never
    matched before).
  - Rollback, `apply-template`, import and the template editor take optional `expect_version` / `expect_revision` (409
    `version-changed` / `revision-changed`).

## 8. Recommended sysctls

Since 0.7 the server logs a WARNING at start-up when the kernel refuses a socket buffer (#224). On a stock FreeBSD
(`kern.ipc.maxsockbuf` 2 MiB) the `udp-recvbuf-size 4M` default is refused and the server falls back to about
1.8 MB:

```sh
sysctl kern.ipc.maxsockbuf=8388608            # to get the 4M buffers; put it in /etc/sysctl.conf
sysctl net.local.dgram.maxdgram=65616         # replies above 8112 octets through the IPC (type program zones; docs)
```

`net.local.dgram.maxdgram` limits one IPC message: a reply above it is refused with `EMSGSIZE` and logged (the
default 8192 gives 8112 bytes of reply; the program-zone guide says 65616 or more for 65,535). Reply frames are sized
under it (at most 64 KiB, #230). `karictl ipcstats` shows `ipcbuf.*.asked` / `.got` and every drop; `got` below `asked` means
the sysctl held the request down. Also see `net.local.dgram.recvspace` in karictl(8).

The Backend's virtual size follows the RAM (about 1 GB on a 512 MB host), so a `ulimit -v` of 1 GB on a 512 MB host does not stop the store from opening; a store that cannot reserve its tables still falls back to database-only and the log says so (#209, #211).

## 9. After the upgrade: check

```sh
karictl status          # "[Startup] N routers, M workers (C CPUs usable of T)" is in the log
karictl ipcstats        # ipc.dropped.total should stay near 0; ipcbuf.*.got = asked
karictl store           # store.* keys; store.reserve.refused must be 0
karictl dbstatus        # held= long_reader=, signer-wait: lines
```

Watch the log for `[IPC] WARNING`, `[Network] WARNING`, `[Store]` and `[Zone] secondary-expired:` lines for a day (`[IPC] NOTICE` and `[Network] NOTICE: ... (the default)` say that the default socket buffers are smaller than asked: raise the sysctls of section 8 on a busy server).
A database with the store and no `memory-limit` logs `[DB] memory-limit is not set: <L> is used ...` once at the start; `karictl dbstatus`
shows `memory-limit=<L> (default)` on its `memory:` line. Compare the `memory sizing:` line (what every zone needs) with it: a NOTICE or
WARNING after it means the default keeps only part of the zones in memory; set `memory-limit` (or `unlimited`) if the host has the RAM.

## 10. Rolling back

- **Server and tools**: `pkg add` the 0.6.x packages (with `-f` to replace). `karictl` and `karidns` must be of the
  same release.
- **Configuration**: a 0.7 configuration that uses `store-*` (`store-align` and `store-table-memory` included),
  `zone-store`, `router-threads`, `worker-threads`, `udp-receive`, `secondary-stale-max`, `ixfr-missing-record`, `alias-max-refresh-time`,
  `answer-rrsig-queries`, `not-ready-answer`, `minimal-any hinfo` / `minimal-any rrset` (0.6 takes only `yes` / `no`),
  `memory-limit unlimited`, `memory-limit auto` or `memory-limit <N>%` is not understood by 0.6: remove those lines first (0.6
  refuses to start on them). `check-svcb` is accepted by both. 0.6 answers ANY and RRSIG queries as before 0.7 (`minimal-any`
  defaults to `no` there), a NXNAME query with NODATA, NOTIFY as in the table of section 3, and drops no query for a zone that is
  not loaded: it answers SERVFAIL.
- **The store**: 0.6 reads no store. Stop the server cleanly first (the manual says to downgrade only after a clean stop, #199), then the directory can be removed; database zones are read from the database as in 0.6.
  Secondary zones start as in 0.6 (zone file or nothing, then a transfer) and lose their stored copies and expire
  clocks (docs/karidns.md "Upgrade and downgrade").
- **Database**: the SQL files only add objects (`auth.preferences`, `group_tokens()`, grants, the column
  `karidns_signer_state.signed_generation`) that 0.6 ignores; a schema rollback is not needed. Restore from the backup of step 1 if you changed data.
- **WebAdmin**: rotate-key writes `totp.key.old`; to go back keep the key file that matches the database. The column
  `sessions.mfa_ok` stays in the table and 0.6 does not use it; on SQLite3 the sessions were dropped by the upgrade, so everybody
  signs in again.
- **The signer**: 0.6 does not write `karidns_signer_state.signed_generation`, so after a new upgrade every signer zone is signed once
  again (section 5).

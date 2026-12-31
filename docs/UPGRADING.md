# Upgrading from 0.7.2 to 0.8

## NAME

**UPGRADING** — the order of work for an operator who moves a KariDNS server from 0.7.2 (tag `v0.7.2`) to 0.8. A server of 0.7.0 or 0.7.1 takes the same steps.

First the short way: the three risks and the steps (a) to (e). Behind it the lists: what 0.8 refuses, what to do before, what is different afterwards, and the
way back. Every change is in [CHANGES.md](../CHANGES.md). The settings are in the manuals ([karidns(8)](karidns.md), [karicheck(8)](karicheck.md),
[karictl(8)](karictl.md), [karidns-dbloader(8)](karidns-dbloader.md), [karidns-signer(8)](karidns-signer.md), [karidns-webadmin(8)](karidns-webadmin.md)).
From 0.6.2: first the part "Upgrading from 0.6.2 to 0.7" at the end of this page.

## Three things that can cost you data or an outage

1. **0.8 refuses some data that 0.7.2 took.** What happens to such a zone:
   - a zone file of a primary: SERVFAIL after the restart (at a reload the old data stays);
   - a zone of the database with a CNAME beside other data (the most likely case): the version in the zone store is not used either. **Queries for the zone get
     SERVFAIL**, as for a zone file, and the start logs `store.damaged` and `db.zone.rejected`;
   - a zone of the database with other refused data, with the zone store (the default): the version in the store goes on being served, **no later change of the
     zone is served**, and the start logs nothing about it. With `store none;` no refused zone of the database is served (SERVFAIL; 0.7: REFUSED);
   - a secondary: its stored copy is not served (it stays on disk), the same data from the primary is rejected, and the zone is not answered.
2. **Some configurations that 0.7.2 started with do not start** (see "What 0.8 refuses"), **and a zone of the database takes no `allow-transfer` or
   `allow-update` from `options` and `view` any more** (see "Do this before").
3. **Dynamic updates are in memory only.** Every restart loses them, this one too. The secondaries keep the newer serial and the newer records, and nothing
   reports that primary and secondaries now differ. See (a).

## The order

Steps (a) to (c) are done while 0.7.2 runs. In the commands, `example.com` stands for your zone, and the paths are those of the FreeBSD packages.

### (a) Back up, and save what is only in memory

```sh
cp -Rp /usr/local/etc/karidns /var/backups/karidns-etc     # and your zone files
pg_dump -Fc -f /var/backups/pdns.dump pdns                 # PostgreSQL
sqlite3 /var/db/karidns/zones.sqlite3 ".backup /var/backups/zones.sqlite3"     # SQLite3 (and auth.sqlite3 of the WebAdmin)
pkg create -o /var/backups karidns-db                      # the installed package as a file, to go back: karidns, -sqlite3, -postgresql or -db
pkg create -o /var/backups karidns-signer karidns-webadmin # and these two, where they are installed
```

Which zones take dynamic updates:

```sh
grep -rnE --exclude '*.sample' 'allow-update|update-policy' /usr/local/etc/karidns
sqlite3 /var/db/karidns/zones.sqlite3 "SELECT DISTINCT d.name FROM domains d JOIN domainmetadata m ON m.domain_id = d.id WHERE m.kind IN ('ALLOW-DNSUPDATE-FROM', 'TSIG-ALLOW-DNSUPDATE')"
sqlite3 /var/db/karidns/zones.sqlite3 "SELECT d.name FROM domains d JOIN domainmetadata m ON m.domain_id = d.id JOIN karidns_profiles p ON p.name = m.content WHERE m.kind = 'X-KARIDNS-PROFILE' AND (p.settings LIKE '%allow-update%' OR p.settings LIKE '%update-policy%')"
```

(The same `SELECT`s work with `psql`. An `allow-update` in `options` or in a `view` holds for every primary zone below it.)

For each such zone: **stop the programs that send updates** (what they send after the save is lost), then save the zone with a transfer and check the file.
If they cannot stand for long, do this part last, just before the restart of (e), and check the saved file with the new `karicheck` of (b) too.

```sh
dag @127.0.0.1 example.com AXFR +noall +answer | sed '$d' > /var/backups/example.com.zone    # sed drops the closing SOA
karicheck zone example.com /var/backups/example.com.zone                                      # an error: do not use the file
```

**Until the save, do not run `karictl reload` or `service karidns reload`**: a reload reads the zone again and drops the updates.

A refused transfer gives an empty file. What to do then:

- **A zone of `karidns.conf`:** add `allow-transfer { 127.0.0.1; };` to its `zone` statement and run `karictl reconfig`.
- **A zone of the database: change nothing of it in the database.** A change of its records, of its `domainmetadata` or of its profile makes the server load it
  again, and the updates are gone. Take the transfer from a place that is allowed already: run `dag` with a TSIG key that may transfer
  (`-y hmac-sha256:name:secret`), from an address that may, or against a secondary that shows the serial of the primary.
- A zone of the database **without** any `ALLOW-...` metadata and without a profile takes the list of `options`: add `allow-transfer` there and run
  `karictl reconfig`.

Put the records back before the restart, and leave the updaters stopped until after it:

- **A zone file:** copy the saved file over it. Comments, `$INCLUDE` and `$GENERATE` are not in the saved file. Do not replace a file with `$ECS-SUBNET` or
  `$LOCATION` tags (the transfer does not hold the tags): add the changed records by hand.
- **A zone of the database:** `karidns-zone import -c /usr/local/etc/karidns/karidns.conf example.com /var/backups/example.com.zone`, first with
  `--dry-run`, which lists what it would change. The import takes disabled rows out, and they are not in a transfer; neither are tags. If the `karidns-zone` of
  0.7.2 fails on a `CHECK` constraint (a disabled row), run the same command with the one of 0.8, unpacked as in (b). With PostgreSQL add `--conninfo-file` with
  the role that writes (the server's own role only reads), and then also `--schema` if the schema is not `public` ([karidns-zone(8)](karidns-zone.md)).

If you restarted without the save: the secondaries still have the records. Run the same two commands against a secondary (it has to allow the transfer),
**before** any `karictl retransfer` there.

### (b) Check everything with the new `karicheck`, before the restart

Unpack the new server package beside the installed one and make a copy of the configuration for the check. Nothing of the running server changes.

```sh
mkdir /usr/local/karidns-0.8
tar -xf karidns-db-0.8.0-FreeBSD-15-amd64.pkg -C /usr/local/karidns-0.8     # the package you are going to install
cp -p /usr/local/etc/karidns/karidns.conf /usr/local/etc/karidns/check-0.8.conf
# in the copy: add to options { }:       check-dup-records warn;
# with a database, add to database { }:  loader-path "/usr/local/karidns-0.8/usr/local/libexec/karidns-dbloader";
/usr/local/karidns-0.8/usr/local/bin/karicheck conf  /usr/local/etc/karidns/check-0.8.conf
/usr/local/karidns-0.8/usr/local/bin/karicheck zones /usr/local/etc/karidns/check-0.8.conf      # the zone files
/usr/local/karidns-0.8/usr/local/bin/karicheck db    /usr/local/etc/karidns/check-0.8.conf      # with a database
```

**The new `karicheck` must use the new loader.** With the installed loader it checks by the rules of 0.7.2 and reports nothing new.

- An error: see "What 0.8 refuses". `karicheck` stops at the first syntax error of a file: repair it and run it again, until there is none.
- Repair under 0.7.2, raise the serial, `karictl reload example.com` (a zone that takes updates: save it first, (a)), and **see that every secondary has the
  new serial before you upgrade that secondary**. Sign a signed zone again.
- `'www.example.com.' A has duplicate rdata`: the zone holds a record twice. Note these zones for (d) and (e).
- Then go through "Do this before".

### (c) The database: SQL files

**A server alone needs none**: 0.8 reads the tables of 0.7.2. The signer and the WebAdmin need the new files. 0.7.2 works with the new tables, so apply them
now, as the owner of the PowerDNS tables. Stop `karidns-signer` and the WebAdmin first, and leave them stopped until their new packages are installed.

```sh
cd /usr/local/karidns-0.8/usr/local/share/karidns/db

# PostgreSQL
psql -v ON_ERROR_STOP=1 -f karidns_ext.pgsql.sql pdns
psql -v ON_ERROR_STOP=1 -v role=karidns_api -v schema=public -f karidns_api_role.pgsql.sql pdns      # WebAdmin

# SQLite3
sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext.sqlite3.sql
sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext_key_algorithms.sqlite3.sql
sqlite3 /var/db/karidns/zones.sqlite3 < karidns_audit.sqlite3.sql
sqlite3 /var/db/karidns/zones.sqlite3 < karidns_ext_last_warning.sqlite3.sql      # once; a second time: "duplicate column name", nothing changes
sqlite3 /var/db/karidns/auth.sqlite3  < karidns_auth.sqlite3.sql                  # WebAdmin
```

### (d) Which server first

1. **The primaries**, and every secondary that other secondaries take zones from. **Then the other secondaries.** A secondary of 0.8 rejects the data that 0.8
   refuses, also from a primary of 0.7.2. With the primary first, a record that you missed shows at the primary, while the secondaries of 0.7 go on answering
   from their copies (until the zone expires). Also, what goes with a zone to a KariDNS secondary (its settings, its tags) is written by the sender.
2. **The signer after its server** (the same host: the server package first).
3. **The WebAdmin last**, after (c).

Two cases:

- **A zone holds a record twice** (see (b)). A primary of 0.8 deletes such a record with one deletion in an IXFR. A secondary of 0.7 that holds it twice removes
  one of the two and goes on answering it, with the primary's serial. So run `karictl retransfer example.com` **once at each secondary of 0.7, right after the
  primary is upgraded**. (Or upgrade these secondaries first, when `karicheck` of (b) is clean.)
- **Before you write `port` or `transport` into an `allow-transfer`** (new in 0.8): upgrade the secondaries of that zone. See "Transfers" below.

### (e) Install, restart, look

```sh
pkg add -f karidns-db-0.8.0-FreeBSD-15-amd64.pkg      # or: pkg upgrade, from your repository
service karidns restart
karictl status
karictl zonestatus example.com
karictl dbstatus                                      # with a database
grep -E '\((zone\.load\.[a-z]+|db\.zone\.rejected|start\.config|store\.damaged|xfr\.failed)\)' /var/log/messages     # or the file of your logging statement
```

- `status` says `server is up and running`, and `secondaries expired: 0` stays.
- `zonestatus`: the same serial at the primary and the secondaries. `serial=0` means that the zone is **not** loaded.
- `zone.load.parse`, `zone.load.failed`, `db.zone.rejected`: data that 0.8 refuses. A zone of the database that is served from the store logs nothing at the
  start: `karicheck db` of (b) is what finds it. `store.damaged` with `db.zone.rejected` for the same zone of the database: a CNAME beside other data. Correct the
  records in the database and raise the serial; the zone is read again (without `auto-reload`: `karictl reload example.com`).
- `store.damaged` at the first start for a zone with records of type 61440 to 61567 (`DELEG`): the stored copy of 0.7 does not say where such a zone is delegated. Nothing to do: the zone
  is read from the database or transferred again.
- `store.damaged` at a secondary: its stored copy cannot be used and is kept. The zone is answered again when the primary sends data that 0.8 takes: repair it
  there.
- **The zones with a record twice** that are served from a zone store keep both copies. At the primary, for each zone of the database:
  `karictl reload example.com force` (`karictl reload -force` reads only the zones that changed, not these). At each secondary of 0.8:
  `karictl retransfer example.com`.
- **A zone whose updates you lost**: get the records from a secondary as in (a), then run `karictl retransfer example.com` at every secondary.
- Then install the signer and the WebAdmin (`pkg add -f`), check them with `service karidns_signer oneconfigtest` and `service karidns_webadmin oneconfigtest`
  (this is `--check` as the user of the service; as root `--check` reports files of another owner), start them, and start the updaters.
- Remove `check-0.8.conf` and `/usr/local/karidns-0.8`.

`karictl`, the server, the signer, the WebAdmin, `karidns-zone` and `karicheck` are of one release: update them together.

## What 0.8 refuses

### Data

Text that 0.7.2 took, in a zone file and in a database row. The data on the wire is the same, so a secondary is not concerned:

| In the file or row | Write instead |
|---|---|
| base64 text after the `=` padding | nothing after the padding |
| EUI48 / EUI64 with `:` | with `-`: `00-11-22-33-44-55` |
| a URI target without quotes | `"https://example.com/"` |
| SVCB / HTTPS keys named `ohttp`, `tls-supported-groups` | `key8`, `key9` (a PowerDNS database keeps the names) |
| an odd number of hex digits, or another character, in an NSEC3 or NSEC3PARAM salt or a HIP HIT | the whole octets |
| an NXT record with type 0, an unknown type, or a type above 127 | take it out |

Data that 0.7.2 took and 0.8 refuses from **every** source (zone file, database, transfer, UPDATE), so a secondary rejects it from a primary of 0.7.2:

- **A CNAME beside other data** at one name (RFC 1034 section 3.6.2), as BIND: only RRSIG and NSEC may stand there. 0.7.2 loaded such a zone, although its
  `karicheck` called it an error. **The whole zone is not served after the upgrade**, also one that is in the zone store and also a secondary's stored copy,
  until the data is corrected. The `karicheck zones` and `karicheck db` commands of (b) name every such name
  (`coexists with other record type`, `zone.cname.coexists`); for a secondary ask its primary, or check the zone with
  `dag @primary example.com AXFR +noall +answer > file` and `karicheck zone example.com file`.
  Remove the CNAME or the other records (in a database: SQL, or `karidns-zone apply` with a line `delete www.example.com. A`). Records that a tinydns location, a `$LOCATION` or a `$ECS-SUBNET` tag keeps apart for every client stay allowed, and so does a tinydns record whose end is over.
- NSEC3 with an owner that is not a base32hex hash, or with a SHA-1 next hash that is not 20 octets; an apex NSEC3PARAM set without hash algorithm 1.
  Sign the zone again.
- An NSEC, NSEC3 or CSYNC type bit map with a window that ends in a zero octet; an empty NSEC type bit map.
- KEY, DNSKEY, CDNSKEY, RKEY, RRSIG or SIG of algorithm 253 whose key or signature does not start with a domain name, or of 254 without an OID; an empty key
  or signature; a KEY that says "no key" and has one; an RKEY with flags.
- A CERT of 5 octets, a URI of 4, an IPSECKEY without a key or with a gateway type above 3, short ATMA, SINK or DOA data, an ATMA of format 1 that is not
  digits, empty NSAP, EID, NIMLOC, DHCID, OPENPGPKEY, HHIT or BRID data, WKS, LOC or NXT values out of range, a NAPTR regexp that BIND refuses.
- A SHA-384 or SHA-512 ZONEMD digest of another size, of a scheme other than 1 (0.7.2 refused it for scheme 1 already).

The same for data that 0.7.2 refused as text already and took only in another form (`\#`, tinydns `:`, a transfer, an UPDATE): an RRSIG signer with more labels
than its Labels field, an X25 that is not 4 digits or more.
A6 address bits inside the prefix are refused in these forms; written as text they are cut off, as before.

A primary zone only: apex CDS or CDNSKEY with an algorithm that no apex DNSKEY has, or a delete signal (RFC 8078) beside other records.

`karicheck` also checks an NS or MX target written in the `\#` form now (an apex NS without an address is an error).

### Configuration

- **`program-user is not set: program-zone-mode guarded needs a user of its own for every plugin`** (or a similar line about that user, or about a start that
  is not by root). Either give every `type program` zone its own `program-user` and start as root ([karidns(8)](karidns.md) "PROGRAM ZONE PLUGINS"), or write
  `program-zone-mode free;` in `options`, which is what 0.7.2 did. 0.7.2 does not know that statement: **add it after the new package is installed**, just
  before the restart.
- **`allow-transfer: is written twice in the same block`** (or `allow-update`): keep the last one. That is the one 0.7.2 used.

## Do this before the upgrade

`karicheck` does not report these. Read every hit of:

```sh
grep -rnE --exclude '*.sample' 'none|\{ *\}|! *key|transfers-out|additional-from-auth|update-quota' /usr/local/etc/karidns
```

- `none`, `!none`, `{ }`, `!key`, `transfers-out 0`, `additional-from-auth no` mean something else now: see below.
- **Zones of the database that relied on the `allow-transfer` or `allow-update` of `options` or a `view`** (nothing in the configuration points at them): give
  them their own (`ALLOW-AXFR-FROM`, `TSIG-ALLOW-AXFR`, `ALLOW-DNSUPDATE-FROM`, `TSIG-ALLOW-DNSUPDATE`, or a profile) and set `acl-ceiling`, or their
  secondaries and updaters are refused. A zone that takes updates: save it first, (a). When a list of `options` or of a `view` is meant for these zones, this
  names the ones without a list of their own (SQLite3 and PostgreSQL):

```sql
SELECT name FROM domains WHERE id NOT IN (SELECT domain_id FROM domainmetadata WHERE kind IN
  ('ALLOW-AXFR-FROM', 'TSIG-ALLOW-AXFR', 'X-KARIDNS-PROFILE'));          -- for updates: 'ALLOW-DNSUPDATE-FROM', 'TSIG-ALLOW-DNSUPDATE', 'X-KARIDNS-PROFILE'
```

- **`update-quota`** (from a BIND configuration) is obeyed now, and it is 100 when it is not written.
- **`version.bind`, `hostname.bind`, `id.server`** follow `allow-query` and `allow-query-on` of `options` alone. If a `view` decides who gets them, write it in
  `options`.
- **A database shared with PowerDNS:** zones of type `PRODUCER` are served as catalog zones now (`SELECT name FROM domains WHERE type = 'PRODUCER'`).

## What is different afterwards

### Answers

- **`additional-from-auth no` and `in-domain` also end CNAME and DNAME chains** where they leave the zone of the question, as BIND with `recursion no;`: the
  client gets the CNAME alone. With `yes` (the default) nothing changes. A secondary uses the value that its primary sends; one of 0.7 takes it for the
  addresses only and goes on following the chains.
- A record that a zone has twice is answered and transferred once, as by BIND (RFC 2181 section 5). For a zone store of 0.7 see (e).
- A CNAME or DNAME loop is answered SERVFAIL with its records (0.7: NOERROR).
- A CNAME or DNAME chain that ends in a delegation has the AA bit.
- Records with a `$LOCATION` or `$ECS-SUBNET` tag, a tinydns location or a time stamp: a name that has only records below it that the client does not see is
  NXDOMAIN for that client, or the wildcard (0.7: NOERROR without data).
- Whether the ECS option counts is decided by the zone that answers, also behind a CNAME or DNAME (0.7: by the first zone).
- An RRSIG written as `TYPE46 \# ...` takes the TTL of the records it covers.
- A dynamic update that `update-policy` denies is REFUSED, whatever its prerequisites say.
- With `store none;`, a name that no zone covers is not answered while the database is starting (0.7: REFUSED).
- `blackhole` also closes TCP connections that are open already.
- **`DELEG` records are delegations** ([karidns(8)](karidns.md) "DELEG: extensible delegations"). This concerns you only when a zone has records of type 61440 to 61951 (0.7 wrote them
  `TYPE61440` and served them as data of an unknown type):
  - a zone that has `DELEG` without `NS` at a name now hides what is below the name, and a client that knows DELEG gets a referral;
  - upgrade **all** servers of the zone before you publish such records, and sign the zone again with the tools of 0.8: the NSEC chain of an older signer still has the hidden names;
  - the stored copy of such a zone of 0.7 is not used: a database zone is read again, a secondary transfers it again. `karidns-dbloader` has to be the one of 0.8 too;
  - a type 61440 or 54 whose data are no DelegInfos is refused from every source.
- Program zones: at most `program-max-waiting` (default 4) queries wait for one plugin; more are dropped, also in `free` mode.

### Access lists

- **An empty address match list matches nobody**, as in BIND: `{ }`, or an `acl` without an element, in `match-clients`, in `allow-transfer` (also beside a
  `tsig-key`) and in the `ecs-trusted-resolvers` of a zone. 0.7 took it as if the statement were not there.
- **`none` is `!any`**, as in BIND: nothing behind it counts (`{ none; 192.0.2.1; };` lets nobody in; 0.7 let that address in). **`!none` is `any`: it lets
  everybody in** (0.7: nobody).
- A key that a list refuses (`!key "k"` in front of it) is not one of its keys any more, also beside a `tsig-key` or with `transfer-acl-match`.
- **A zone of the database takes no `allow-transfer` and `allow-update` from `options` or `view`** (see "Do this before").
- **Beside the `allow-transfer` of an in-view zone (`in-view-settings view`) the `tsig-key` of the zone behind it is no way in any more**: when a secondary uses
  that key and the list has no addresses, name the key in the list. Over a zone of the database such a list decides alone; 0.7 asked for the key of its
  metadata (`AXFR-MASTER-TSIG`) beside addresses.
- `rate-limit` follows BIND 9.20: it works in a `view`, counts cookies, and no longer limits NOTIFY and UPDATE (details in [CHANGES.md](../CHANGES.md)).

### Transfers

- **`transfers-out 0;` is no limit now, as in BIND** (0.7: every transfer was refused). To forbid transfers write `allow-transfer { none; };`, which is also
  what a server without any `allow-transfer` does.
- A request over `transfers-out`, or one for which the server has no thread or memory, is answered SERVFAIL, as by BIND. A secondary treats it like REFUSED:
  next primary, or later.
- **The members of a catalog zone can be transferred from this server** when the `allow-transfer` of their view, else that of `options`, admits the client, as
  in BIND. Look at these lists on a secondary with `catalog-zones`: whoever they admit gets the members too. An `allow-transfer` that a KariDNS primary has
  sent with the member decides first.
- **A secondary that uses the `allow-transfer` received from its KariDNS primary now decides as the primary does.** For a primary's
  `allow-transfer { 192.0.2.1; key "k"; };` (without `transfer-acl-match` and `tsig-key`) the address **or** the key is enough. 0.7 secondaries asked for both.
  **This lets more clients in, also at a secondary that still runs 0.7, as soon as its primary is 0.8.** To ask for both, write `transfer-acl-match all;` in
  the zone at the primary, or an `allow-transfer` in the secondary's own `zone { }`, which wins over the received one.
- A secondary whose zone has a `tsig-key` and uses the received list: until it has the zone from a sender of 0.8, the key stays a condition as before. Then the
  key it fetches the zone with is no longer part of that list. To keep it as a condition write the list at the secondary: `allow-transfer { 192.0.2.1; };`
  beside the `tsig-key` asks for both.
- A secondary gets a new setting with the next transfer of the zone: raise the serial, or `karictl retransfer`.
- `allow-transfer` takes BIND's `port` and `transport`. **Upgrade the KariDNS secondaries of a zone before its primary gets such a statement**: a 0.7 secondary
  drops all the settings the primary sends for that zone (with a line in its log) and goes on with its own configuration. This is also so when the statement
  stands in the `options` or the `view` of the primary and the zone has a `tsig-key`.

### Log lines, monitoring and scripts

- **Messages that need an action carry an error code** after the prefix: `[Zone] (zone.load.parse) ...`. A rule that matches `[Prefix] text` has to allow for it.
  Example: `[Zone] secondary-expired:` does not match `[Zone] (zone.expired) secondary-expired:`; match `secondary-expired:` alone. The codes are in
  [errors.md](errors.md); which of them should wake somebody, with ready rules, is in [monitoring.md](monitoring.md).
- A failed authentication on the control channel is logged as an error now. A killed or crashed Backend is `proc.died`.
- The server answers before the checkpoint that begins the session of the zone store is on disk. When that checkpoint fails with an I/O error the server keeps the
  store: it answers with what the store has and takes no change of the database until a restart (`(store.write) store: the checkpoint of the start failed`, once a
  minute). 0.7 ran without the store then and followed the database. See to the disk, or start with `store none;` or with another directory.
- A new zone store that secondaries or a named store directory rely on is a WARNING (`store.new`), and so are more BIND options that do nothing here
  (`managed-keys`, `trusted-keys`, `auth-nxdomain yes`, ...).
- A transfer over `transfers-out` is answered SERVFAIL (0.7: REFUSED). A rule that counts REFUSED for this has to follow.
- The flags of a query log line are those of BIND 9.20 (`K` now means a cookie), and the response log says `BADCOOKIE` and `BADVERS`. A script that reads these
  logs has to follow.
- `karictl zonestatus`, `notify`, `retransfer` and `reload` know the members of a catalog zone: a name that is a member in one view and a zone in another now
  needs the view. `karictl dbstatus <zone>` says `shadowed` for a hidden zone that is not in memory (0.7: `applied`).
- `karicheck zone` and `zones` warn about more, as `named-checkzone`: a script that takes a warning for a failure has to follow.
- `dag` reads its command line, answers and exit status as `dig` 9.20 does, and `+http` is HTTPS now: read the entries about `dag` in
  [CHANGES.md](../CHANGES.md) before a script or a probe runs with the new one.

### The signer and the WebAdmin

- **With SQLite3 update `karidns-signer` together with the server**: the signer of 0.7 makes a server with a zone store (the default) keep the old version of a zone after each signing.
  Until then run `karictl reload <zone>` once more after a signing.
- **`karictl reload` and `karictl reload <zone>` do not serve a change of a signer's zone that is not signed yet** (`auto-reload yes;`): the answer says `held for the signer`, and the change is served when the signer has signed it.
  A script that relied on them to serve such a change at once needs `karictl reload <zone> force` (or `karictl reload -force`, which also lets go of the mass-delete guard).
- PostgreSQL: a program that reads `karidns_server_status` finds `ok` false and lines `held: <zone>` in `failed_zones` while a server holds a zone for the signer, and
  `pending: <zone>` until it has read a zone that was asked for: `ok` now means that the zones are served. A signer of 0.7 works with a server of 0.8: its zones are served
  up to `poll-interval` later, because it writes its state after the request. A signer of 0.8 works with servers of 0.7, which report nothing as held or pending: update the servers before a key rollover.
- **`karidns-signer` runs no BIND tool.** It makes the keys and signs with `karidns-signzone`, which every server package installs (`karidns` too; `karidns-zone`,
  which the signer needs as well, comes with the database packages); the `karidns-signer` package no longer depends on `bind-tools` (`pkg delete bind-tools` when
  nothing else needs it). The setting `bind-tools` is ignored with a warning: remove it from `karidns-signer.conf`. The keys in `cryptokeys` and the signed zones
  stay as they are; the next run signs with `karidns-signzone`.
- **Algorithm 18 (MLDSA44)** can be requested, and a zone can have a ZONEMD (`zonemd = sha384` in its `[zone]` section). PostgreSQL: apply `db/karidns_ext.pgsql.sql`
  again (it makes the policies of every signer role that has them again, so that the signer may write ZONEMD rows; `karidns-signer --check` reports policies of
  0.7). SQLite3: apply `db/karidns_ext.sqlite3.sql`, then `db/karidns_ext_key_algorithms.sqlite3.sql` with the `sqlite3` shell (once is enough; again does no
  harm; it stops at its first error, so a database another program holds is left as it was: stop the signer and the WebAdmin first), then
  `db/karidns_audit.sqlite3.sql`. The signer can use 18 only with OpenSSL 3.5 or later (FreeBSD 15.1); `karidns-signer --check` says whether it can.
- **The signer's warnings** about a zone that it did sign (a key rollover that is not complete) are shown by the WebAdmin and its API: a new column `karidns_signer_state.last_warning`.
  PostgreSQL gets it from `db/karidns_ext.pgsql.sql`; SQLite3: apply `db/karidns_ext_last_warning.sqlite3.sql` once after `db/karidns_ext.sqlite3.sql` (a second time it fails with
  `duplicate column name` and changes nothing). Restart `karidns-signer` after that: it looks for the column when it connects. Without the column the signer works and has the
  warnings in its log only; `karidns-signer --check` says so.
- **ZONEMD is not written through the API** (WebAdmin, any zone, signed or not): a change set, an import, a new zone or a template with a ZONEMD (also `TYPE63`) is
  refused, and no policy lists it. Applying `db/karidns_ext.pgsql.sql` / `db/karidns_auth.sqlite3.sql` of 0.8 takes ZONEMD out of the policies that list it (the
  policy `all-types` of `karidns-webadmin --create-admin` does). A ZONEMD comes from `karidns-signer` (`zonemd`) or from a zone file (`karidns-zone import`).
- **A record policy without `allow_delegation` also refuses `DELEG`** below the apex, and `TYPE61440` to `TYPE61951`, as it refuses `NS`; 0.7.2 took them as any other type that
  `allowed_types` lists. The WebAdmin does so when it is upgraded. On PostgreSQL the database decides too: **apply `db/karidns_ext.pgsql.sql` again** ((c) above), or a session that
  writes to the tables past the API is still held to the rule of 0.7.2. SQLite3 has the rule in the WebAdmin alone. Policies are not changed: who shall write `DELEG` needs a
  policy with `DELEG` in `allowed_types` and with `allow_delegation`.
- **The WebAdmin** has three new tables (webhooks): apply `db/karidns_ext.pgsql.sql` and `db/karidns_api_role.pgsql.sql`, or `db/karidns_auth.sqlite3.sql` on the auth file,
  before the new version starts; `karidns-webadmin --check` names a missing table. PostgreSQL: the file also makes the index `audit_log_xid_idx` on
  `karidns_auth.audit_log`, and while it is made, writes to that table wait, and with them every audited change of a zone: a moment, but longer with an audit log of
  many millions of rows. To avoid the wait, make it before, with `psql` as the owner:
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_log_xid_idx ON karidns_auth.audit_log (xid)`. If a concurrent build is interrupted it leaves an invalid index that
  `IF NOT EXISTS` would skip; drop it with `DROP INDEX IF EXISTS karidns_auth.audit_log_xid_idx` and run the statement again.
- **New RSA keys** have 2048 to 4096 bits: a request for another size fails (the API refuses it).

### New, and off until you configure it

- **DNS over TLS** ([karidns(8)](karidns.md) "DNS over TLS"): a certificate, a `tls` statement, `listen-on ... tls` beside the statements for plain DNS (**not in
  their place**), TCP port 853 in the packet filter, `karicheck conf`, a restart. The program that renews the certificate then runs `karictl reload`. The
  transfers that `allow-transfer` admits are possible over TLS too (a list without `transport` holds for every transport). Restart the server after every later
  update of the package: a `karidns-tls` of another version than the running server ends at once. With such a listener the port of a `notify-source` answers no
  queries.
- **Zones from primaries, and NOTIFY, over TLS**: `tls <name>` in `primaries` and `also-notify` ([karidns(8)](karidns.md) "Primaries and NOTIFY targets over
  TLS"). Nothing changes for lists without `tls`.
- **Remote control** ([karidns-ctrl(8)](karidns-ctrl.md)): the package `karidns-ctrl` on both hosts, a `remote-control` block, UDP port 954 for that host, `ntpd`
  on both, a restart, `karictl remote enroll`. Update `karidns` and `karidns-ctrl` together. `make` also builds `karidns-ctrl` and `karidns-ctrl-tx`.
- A `named.conf` with `response-padding` gets a warning now.

## Going back to 0.7.2

**What works as it is:** the zone files; the zone store (its format is unchanged; a stored copy that 0.8 could not use is still there); the database with the
new tables; the accounts and tokens of the WebAdmin.

1. **Save the dynamic updates again, as in (a).** This restart loses them too.
2. **Check with the `karicheck` of 0.7.2 before you install it**, unpacked beside as in (b):

```sh
mkdir /usr/local/karidns-0.7.2
tar -xf /var/backups/karidns-db-0.7.2.pkg -C /usr/local/karidns-0.7.2
# /usr/local/karidns-0.7.2/usr/local/bin/karicheck conf | zones | db, as in (b), with loader-path to the loader of 0.7.2
```

3. **Take out what 0.7.2 does not know**, or it does not start: `tls` after `listen-on` and `listen-on-v6`, and in `primaries` and `also-notify`;
   `tls-clients`, `tls-handshake-share`, `tls-idle-timeout`, `tls-proxy-path`, `port` and `transport` in `allow-transfer`, `remote-control`,
   `program-zone-mode`, `program-max-waiting`, `restart-on-crash`, and BIND options that only 0.8 takes (`karicheck` names them). In `karidns-signer.conf`:
   `zonemd`, `karidns-signzone`, `adt`. In `karidns-webadmin.conf`: `mode`, `webhook-allow`, `webhook-allow-http`, `webhook-queue`, `seal-key-file`, `karidns-ctrl`,
   `ctrl-state-dir`.
4. **If a primary had `port` or `transport` in an `allow-transfer`:** after you took it out, raise the serial, so that its secondaries get the new settings.
5. **Data that only 0.8 takes.** 0.7.2 does not load a zone with: NSEC3 or NSEC3PARAM of more than 150 iterations; a TLSA or SMIMEA hash of another size; an
   `ohttp` (`key8`) or `tls-supported-groups` (`key9`) value against the rules of its name; an SVCB or HTTPS `key65535`; a DSYNC type written as a number; a
   GPOS value that is not a number; nor a catalog zone made from type `PRODUCER`. A secondary of 0.7.2 also rejects the first three of these from a primary of
   0.8. Nor does it read `DELEG` and `DELEGPARAM` by name, in a file or the database: write them as `TYPE61440 \# ...` and `TYPE54 \# ...` first
   (`dag +unknownformat` prints them so). It serves them as data of an unknown type, and logs `store.damaged` once for the stored copy of 0.8 of a zone with
   type 61440 to 61567, which it reads or transfers again.
6. **Look again at what changes its meaning back:** `transfers-out 0;` refuses every transfer; `none`, `!none` and `{ }` mean what they did; database zones take
   the lists of `options` again.
7. Stop the signer and the WebAdmin. `pkg add -f /var/backups/karidns-db-0.7.2.pkg` (and the 0.7.2 packages of the signer and the WebAdmin), `karicheck conf`,
   `service karidns restart`, then start the two again. (`pkg add -f` leaves programs that only 0.8 has, such as `karidns-tls`; 0.7.2 does not use them.)

**What does not come back by itself:**

- ZONEMD in the policies of the WebAdmin and the signer roles: the SQL files of 0.8 took it out. Restore from the backup of (a) if you need it.
- Keys of algorithm 18 (MLDSA44) and a ZONEMD are not known to the signer of 0.7.2. That signer needs `bind-tools` again, and with SQLite3 a
  `karictl reload <zone>` after each signing.

# Releases 0.7.1 and 0.7.2

## From 0.7.1 to 0.7.2

Only the Linux `dag` deb and tarball change. A server of 0.7.1 gains nothing from 0.7.2; the configuration, the zone store and the database stay as they are.

The files of every earlier `dag` deb belong to uid 1001, not to root: a local user with that number (`getent passwd 1001`) could change the programs.
On Debian and Ubuntu remove the old package and install the new one:

```sh
dpkg --verify dag                            # a line with a 5 for /usr/bin/dag or /usr/bin/dnsqps: the program was changed
sudo apt-get purge dag
sudo rm -rf /usr/share/doc/dag               # its directory, if anything is left in it
sudo apt-get install ./dag_0.7.2_amd64.deb   # arm64: dag_0.7.2_arm64.deb
```

Do not only `chown` the files: a program that was changed would then be root's. If one was changed and root ran it, treat the whole system as compromised.

A tarball that root unpacked and that is used in place: delete the directory and unpack the new one. Files copied with `sudo cp` belong to root.

## From 0.7.0 to 0.7.1

Install the packages and restart; the configuration, the zone store and the database stay as they are. What an operator notices:

- **Fewer lines at start.** An ordinary configuration starts without a warning, and each message about the configuration is written once. What went to
  `debug 1` (BIND options without an effect here, a secondary without TSIG, the socket buffers) is shown by a channel with `severity debug 1`.
- **`match-destinations` in a view is applied.** 0.7.0 ignored it with a warning. A view that has it now takes only the requests to these addresses:
  look at the other views of such a configuration, which get the rest.
- **`exempt-clients` takes an address match list** (`acl` names, `!`). Lists of addresses and prefixes mean what they did.
- **Severities.** `[Zone] Reload successful` and `[AXFR] Successfully transferred zone` are `info`, not `notice`: a channel or a syslog rule at `notice`
  no longer shows them. A primary that is down is `info` while another one serves the zone, and one `error` when none does.
- **Names.** The manuals use BIND's names. The earlier ones of KariDNS (`bind-address`, `tsig-key`, ...) work as before, without a warning; before you
  replace them, read the two differences in [karidns(8)](karidns.md), "Earlier spellings".

# Upgrading from 0.6.2 to 0.7

The order of work for an operator who moves a KariDNS server from 0.6.2 (the last 0.6 release, tag `v0.6.2`) to 0.7. A move to 0.8 starts here and goes on
with the steps at the top of this page.

What changed is in [CHANGES.md](../CHANGES.md) (every entry names its pull request); the detail of each setting is in the manuals
([karidns(8)](karidns.md), [karicheck(8)](karicheck.md), [karictl(8)](karictl.md), [karidns-dbloader(8)](karidns-dbloader.md),
[karidns-signer(8)](karidns-signer.md), [karidns-webadmin(8)](karidns-webadmin.md)). A move from another DNS server is in
[MIGRATING.md](MIGRATING.md).

**The order**: back up; run the `karicheck` of 0.7 over the configuration, the zone files and the database (1); apply the SQL files
of a database installation **before 0.7 starts** (2); install the packages and start (3); let a first fill of the zone store end (4);
check (6). Section 6 also has the roll back.

## 1. Before the upgrade

1. **Back up** what you cannot make again: the configuration (`karidns.conf`, its includes, `karictl.conf`, TSIG key files), the zone files
   of primary zones, the database (PostgreSQL `pg_dump`, SQLite3 `.backup`, not `cp`) and, with the WebAdmin, the TOTP key file. Keep
   the 0.6.2 packages for a roll back.
2. **Check the configuration** with the new `karicheck` (install it first; the new server need not run):
   `karicheck conf /usr/local/etc/karidns/karidns.conf` (`karicheck --json conf ...` gives a code for every message). 0.7 refuses to
   start on values that 0.6 accepted:

   | Statement | What 0.7 refuses |
   |---|---|
   | `rate-limit { }` | a negative value, a value above `INT_MAX`, a non-number, `window 0`, a prefix out of range, an unknown option (only `qps-scale`, `min-table-size`, `max-table-size` still pass, without an effect) |
   | `alias-max-refresh-time` | below 5 seconds or above 1 day |
   | `store-max-zones` | below 1024 or above 2^31 |
   | `router-threads`, `worker-threads` | outside 1..8 and 1..128 |
   | `forward-timeout`, `program-timeout` | 0 (it meant the default) or above 30000 ms |
   | `dnstap { }` | an unknown option, a block without a socket (`dnstap-output unix`), a second block |
   | `database { alias-resolver }` | more than 8 addresses |
   | `key { }`, `control-channel { }` | a secret of white space only |
   | `alerts { interval }`, `acl-ceiling`, `ecs-trusted-resolvers` | an interval outside a 32-bit number; a negated `key`, `any` or a nested negation |

3. **Check every zone file**: `karicheck zones /usr/local/etc/karidns/karidns.conf` (or `karicheck zone <name> <file>`). A file that
   loaded under 0.6 can be refused now; each is an error at its line, and the zone is kept out (first start: SERVFAIL until reloaded)
   or keeps its old data (reload: `karictl reload` answers `ERROR configuration applied, but N zone(s) failed to load`). The list
   is the section "Stricter zone files" of [CHANGES.md](../CHANGES.md); the diagnostic codes are in [karicheck(8)](karicheck.md)
   (new codes, `zone.tinydns.skipped` retired: scripts that match on codes must follow). tinydns data lines still leave a record that
   cannot be encoded out. `karidns-zone export` writes escaped names as BIND does.
4. **Database zones**: `karicheck db` (it runs `karidns-dbloader --check`). The SQLite3 loader opens the file **read only**: its user needs
   read permission on the file and a writable directory (or the `-wal` and `-shm` files). The drivers read integers strictly (a cell
   that is not exactly `-?digits` is an error naming the column).
5. **Permissions are checked more**: a `karictl.conf` (or any file given with `-c`) that holds the secret and that group or others can
   read is refused by `karictl` (exit 2: `chmod 600`); the WebAdmin's TOTP key file and TLS key must be owned by the service user;
   `karidns-signer.conf` and `karidns-webadmin.conf` must be regular files of root or the service user with no write bit for group or
   others, and the signer's SQLite3 file must not be readable by others (`service karidns_signer configtest` names the fix);
   `sslmode` `allow` / `prefer` to a host that is not local is refused. The zone store directory must belong to root or the server's
   user and not be writable by others.
6. **Tools of one release**: `karictl` and `karidns` (and the signer, the WebAdmin, `karidns-zone`, `karicheck`) must be of the same
   release; so must `dnsqps` agents and their controller. `dag --replay` refuses pcapng (convert with `editcap -F pcap`); `dag +trace`
   with a TSIG key stops at a response that fails verification; `dag` prints type 128 as `NXNAME` and `+ldnsz` makes
   `https://ldns.jp/#dnsz=...`; `karidns-tapstat` closes a sender silent for `-w` seconds (default 600) and limits one sender to `-l`
   bytes a second (default `64M`).

## 2. The database (database installations only)

The schema version stays 3. Apply the SQL files again as the owner of the PowerDNS tables (they create what is missing and replace
functions):

- PostgreSQL: `db/karidns_ext.pgsql.sql`, `db/karidns_loader_role.pgsql.sql`, `db/karidns_api_role.pgsql.sql` and the scripts of the
  roles you use (`karidns_writer_role`, `karidns_signer_role` **once for every signer role**, `karidns_check_role`); what each does is
  in [karidns-dbloader(8)](karidns-dbloader.md) "Roles (PostgreSQL)". The API, writer and signer roles may insert only `zone` and `force`
  into `karidns_reload_requests`; the writer lost its write rights on `karidns_changes`. `REVOKE TEMPORARY ON DATABASE ... FROM PUBLIC` is
  recommended.
- SQLite3: `db/karidns_ext.sqlite3.sql`, `db/karidns_audit.sqlite3.sql`, `db/karidns_auth.sqlite3.sql`.
- **`karidns_signer_state.signed_generation`** (a DNSSEC safety fix): PostgreSQL gets the column from `karidns_ext.pgsql.sql`; on SQLite3
  apply `db/karidns_ext_signed_generation.sqlite3.sql` **once** after `karidns_ext.sqlite3.sql` (a second run fails with `duplicate
  column name` and changes nothing). Without the column `karidns-signer` refuses to start and the loader fails the load of the database.
  Every signer zone is signed once after the upgrade, and the loader keeps serving its last signed version until then.
- **WebAdmin: `sessions.mfa_ok`**: PostgreSQL gets it from the two scripts above; on SQLite3 run `DROP TABLE sessions;` in the auth
  file (everybody signs in again), then apply `karidns_auth.sqlite3.sql`. `karidns-webadmin --check` names what is missing.
- A server-only installation without the WebAdmin tables has nothing to apply. A PowerDNS database with none of the `karidns_*`
  files is read as it is ([karidns-dbloader(8)](karidns-dbloader.md), "Migrating from PowerDNS").

## 3. Install and start

`pkg add` the 0.7 packages (the database package first: `karidns-signer` and `karidns-webadmin` need its `karidns-zone`), or
`./configure && make && make install` from source ([building.md](building.md)); `make install` never overwrites a configuration
file. An installation keeps its `karidns.conf` and the user it names. The rc scripts never change an existing `/var/log/named`, signer
work directory or WebAdmin key directory; every directory above the signer's work directory must belong to root (the 0.7 package gives
`/var/db/karidns-signer` back to root, 0755; from source: `chown root:wheel /var/db/karidns-signer; chmod 0755 /var/db/karidns-signer`).
Upgrade every signer of one database together. Then `karicheck conf` with the installed binary and `service karidns restart` (a `reload`
does not apply options that need a restart: `OK reloaded (restart needed for: ...)`).

**Changed defaults** (the last column keeps the 0.6 behaviour):

| What | 0.6.2 | 0.7 | Keep the old |
|---|---|---|---|
| Zone store | none | on in `/var/db/karidns/store` with a `database { }` block or a secondary zone; a start as root makes `/var/db/karidns` (root, 0755). About 1.2-1.6 KB of disk per small database zone and a first fill | `store none;` in `database { }`, `zone-store none;` in `options` |
| `database { memory-limit }` unset | no limit | with the store: half of the RAM above 256 MB, at least `64M`; the coldest zones leave memory and are read from the store. The limit counts what a zone really takes (fewer zones fit with the same value) | `memory-limit unlimited;` |
| `fetch-rate` | 200 zones/s | `unlimited`; a request over `fetch-concurrency` waits | `fetch-rate 200;` |
| Query for a database zone under overload | REFUSED / SERVFAIL | dropped and counted | none |
| Query whose zone could not be read (database down, loader gone, first fill, a secondary before its first transfer) | SERVFAIL, EDE 14 | dropped and counted (AXFR, IXFR, UPDATE keep SERVFAIL); `store.lookup.servfail` is `store.lookup.drop.failed` | `not-ready-answer servfail;` |
| `park-timeout`, `park-max` | 1500 ms, 1024 | 800 ms (longer acts as 800), 16384 per worker | write the old numbers |
| `forward-timeout`, `program-timeout` | 2000 ms | 3000 ms, counted from the moment the worker read the query | write the old value |
| UDP receive, threads | routers read; threads by all CPUs | `udp-receive backend` (workers read their own sockets); threads by the CPUs the process may run on, half of them routers from 4 CPUs; `store-threads` 8 | `udp-receive frontend;`, `router-threads`, `worker-threads` |
| ZFS images | n/a | aligned to the record (`store-align yes`: 10M zones of 100 records take 84 GB, not 51 GB) | `store-align no;` |
| UDP socket buffers (`udp-receive-buffer`, 4M) | refused by the kernel, sockets stayed at 16 KiB | the most the kernel gives, with a NOTICE or WARNING | raise `kern.ipc.maxsockbuf` (`8388608`) |
| ANY over UDP, `minimal-any` | all RRsets (`no`) | empty with TC=1 without a valid server cookie; `minimal-any yes` gives `HINFO "RFC8482" ""`; `dag ANY` sends RD=0 | `minimal-any no;` |
| Query for type RRSIG / NXNAME | the RRset / NODATA | FORMERR with EDE 30 | `answer-rrsig-queries yes;` (RRSIG only) |
| NOTIFY | primary zone: REFUSED; forward and program zones: NOTIMP | as BIND 9.20: NOERROR; NOTAUTH (also for a name that is not a zone of the view) | none |
| AXFR / IXFR out of an expired secondary | the expired zone | with `serve-stale no` or past `secondary-stale-max`: SERVFAIL, EDE 24 | none |
| DNS Cookies to forwarders and ALIAS resolvers | none | sent and checked | none |
| `alias-max-refresh-time` | a forged TTL of 86400 stayed about 16 h | 3600 s cap | `alias-max-refresh-time 1d;` |
| A database zone and a catalog member of the same name | the member was served | the database zone is served and the member is not made (WARNING) | none |

**A zone that a catalog lists and the database has too.** Before the upgrade `karictl dbstatus` counts the database zones that are
`hidden by catalog members`: after it they answer with the records of the database, which may be old. Delete the ones that the catalog is
to serve; such a member starts without data and answers SERVFAIL until its first transfer.

## 4. The first fill of the zone store

A database server with an empty store does a **first fill** (the loader lists the zones, the Backend fetches the bodies in the
background); queries are answered meanwhile. Secondary zones get their stored copy with the first refresh of each zone. 0.6 had no
store: the **store format is version 1**, so the upgrade has nothing to migrate or quarantine; a later release that changes the format
says so, and its first start quarantines the old store instead of migrating it ([RELEASING.md](RELEASING.md)). For a very large
database set `store-max-zones` and, on ZFS, the dataset and ARC as [karidns(8)](karidns.md) "The zone store" says.

**A small machine: let the first fill end before the traffic comes.** On 1 vCPU the fill and the queries share the CPU. Measured with
100,000 SQLite3 zones, 512 MB and 30,000 queries a second: about 48 % of the queries were answered while the store was filled for the
first time, 100 % afterwards and after a restart. The fill is over when `karictl store -k` shows `store.bulk.active=0` (1 or 2 while it
runs; `store.bulk.ended_unix` says when it ended) and the log has `[Store] the first fill is over` (INFO).

## 5. WebAdmin and signer: what a script has to follow

- `max-input-records` (default 20000) bounds the input of every `karidns-zone apply` of the API (422 above it). A token can no longer
  make principals, set passwords, reset TOTP, link identities or make a `global_master` grant (403 `session-only`); `POST /tokens` and TOTP
  enrolment take `password` (403 `wrong-password` / `reauth-required`); a password change revokes the user's tokens unless `"tokens": false`;
  `PUT /principals/{self}/password` is 409 `self` (use `POST /auth/password`, which replaces the session). `GET .../rrsets` gives at most
  10,000 records and 8 MiB a page: follow `next_cursor` until `null`; `GET .../export` is one at a time (503 `busy`); rollback, import,
  `apply-template` and the template editor take `expect_version` / `expect_revision` (409). All of it is in [karidns-api(8)](karidns-api.md).
- Behind a proxy without `trusted-proxy` the start and `--check` warn; entries are kept in canonical form and a value that is not an
  IP address is refused. `karidns-webadmin --check` warns about API tokens that belong to groups.
- The pid files of the signer and the WebAdmin are in directories of root's (`/var/run/karidns_signer`, `/var/run/karidns_webadmin_pid`).

## 6. After the upgrade and rolling back

```sh
karictl status; karictl ipcstats; karictl store; karictl dbstatus
```

`ipc.dropped.total` stays near 0, `store.reserve.refused` is 0; watch the log for `[IPC]`, `[Network]`, `[Store]` warnings and
`secondary-expired:` lines for a day, and compare the `memory sizing:` line of `karictl dbstatus` with `memory-limit`.

**Rolling back to 0.6**: `pkg add -f` the 0.6.2 packages (`karictl` and `karidns` of one release). Remove from the configuration what 0.6
does not know, or it refuses to start: `store-*` (`store-align`, `store-table-memory` too), `zone-store`, `router-threads`, `worker-threads`,
`udp-receive`, `secondary-stale-max`, `ixfr-missing-record`, `alias-max-refresh-time`, `answer-rrsig-queries`, `not-ready-answer`,
`minimal-any hinfo` / `rrset`, `memory-limit unlimited` / `auto` / `<N>%` (`check-svcb` is known to both). Stop the server cleanly, then the
store directory can go: database zones are read from the database as in 0.6, secondary zones start from their file or nothing and
transfer again (they lose their stored copies and expire clocks). The SQL files only add objects that 0.6 ignores, so no schema roll back
is needed (restore the backup if you changed data); the sessions of a SQLite3 WebAdmin were dropped by the upgrade. 0.6 does not write
`signed_generation`, so a new upgrade signs every signer zone once more.

# Upgrading from 0.6.2 to 0.7

## NAME

**UPGRADING** — the order of work for an operator who moves a KariDNS server from 0.6.2 (the last 0.6 release, tag `v0.6.2`) to 0.7.

What changed is in [CHANGES.md](../CHANGES.md) (every entry names its pull request); the detail of each setting is in the manuals
([karidns(8)](karidns.md), [karicheck(8)](karicheck.md), [karictl(8)](karictl.md), [karidns-dbloader(8)](karidns-dbloader.md),
[karidns-signer(8)](karidns-signer.md), [karidns-webadmin(8)](karidns-webadmin.md)). A move from another DNS server is in
[MIGRATING.md](MIGRATING.md).

**The order**: back up; run the `karicheck` of 0.7 over the configuration, the zone files and the database (1); apply the SQL files
of a database installation **before 0.7 starts** (2); install the packages and start (3); let a first fill of the zone store end (4);
check (6). Section 6 also has the roll back.

## From 0.7 to 0.8 (DNS over TLS)

- **Nothing changes without a `listen-on ... tls` statement**: no port is opened and `karidns-tls`, a program that the server packages now install in `/usr/local/libexec`, is not started.
- To serve DNS over TLS: a certificate and its key, a `tls` statement, `listen-on ... tls` beside the statements for plain DNS (**not in their place**), TCP port 853 open in the packet filter, `karicheck conf`, and a **restart**.
  Then let the program that renews the certificate run `karictl reload` ([karidns(8)](karidns.md) "DNS over TLS").
- **The transfers that `allow-transfer` admits are possible over TLS too** as soon as there is a TLS listener. A list without `transport` holds for every transport, as in BIND.
- **Zones from primaries, and NOTIFY, over TLS**: nothing changes for `primaries` and `also-notify` without `tls`. To use it, write a `tls` statement with `ca-file` and `remote-hostname`, add `tls <name>` to the
  address (the port is then 853 unless one is written), keep the TSIG key, run `karicheck conf`, and **restart** for the first one; later a reload is enough. The zone stays served meanwhile and is refreshed over TLS at
  once. Without `ca-file` and `remote-hostname` nothing is verified, as in BIND 9.20 ([karidns(8)](karidns.md) "Primaries and NOTIFY targets over TLS").
- After every later update of the package restart the server: a `karidns-tls` of another version than the running server ends at once, and DNS over TLS stays down until then (UDP and TCP go on).
- A `named.conf` with `response-padding` gets a warning now.
- A request for a zone transfer over `transfers-out` is answered SERVFAIL, as by BIND, and so is one for which the server has no thread or memory (0.7.x: REFUSED). A secondary treats both alike: it goes to its next primary or tries again later. A monitoring rule that counts REFUSED for this has to follow.
- **`transfers-out 0;` is no limit now, as in BIND** (0.7.x: every transfer was refused). To forbid transfers write `allow-transfer { none; };`, which is also what a server without any `allow-transfer` does.
- **A `zone` with two `allow-transfer` or two `allow-update` statements is a configuration error now**, as in BIND, and the server does not start with it (0.7.x: the later one counted). `karicheck conf` of 0.8 names the zone.
- **The members of a catalog zone can be transferred from this server** when the `allow-transfer` of their view, else that of `options`, admits the client, as in BIND. Look at these lists on a secondary with `catalog-zones`: whoever they admit gets the members too. An `allow-transfer` that a KariDNS primary has sent with the member decides first, as before; in 0.7.x a member could be transferred only then.
- `allow-transfer` takes BIND's `port` and `transport` (0.7.x: configuration errors). **Upgrade the KariDNS secondaries of a zone before its primary gets such a statement**: a 0.7.x secondary drops all the settings the primary sends for that zone, not only this one (with a line in its log), and goes on with those of its own configuration. An `allow-transfer` in its `options` then decides about the zone, whatever the primary says. This is also so when the statement stands in the `options` or the `view` of the primary and the zone has a `tsig-key`. Until the secondary is upgraded, write an `allow-transfer` in its own `zone { }`.

## From 0.7 to 0.8 (remote control)

- **Nothing changes without a `remote-control` block** in `options`: no port is opened, and nothing is started.
- To let another host control this server: install the package `karidns-ctrl` on both, write the block, open UDP port 954 for that host in the packet filter, run `ntpd` on both, `karicheck conf`, and a **restart**. Then `karictl remote enroll` ([karidns-ctrl(8)](karidns-ctrl.md)).
- **Update the packages `karidns` and `karidns-ctrl` together**, and restart. With versions that do not fit, remote control stays down and the log says why; DNS is not affected.
- `make` now also builds `karidns-ctrl` and `karidns-ctrl-tx`.

## From 0.7 to 0.8 (access lists)

- **An empty address match list matches nobody**, as in BIND: look for `{ }` and for an `acl` without an element in `match-clients`, in `allow-transfer` beside a `tsig-key` and in the `ecs-trusted-resolvers` of a zone, where 0.7 took it as if the statement were not there.
- **A database zone takes no `allow-transfer` and `allow-update` from `options` or `view`**: secondaries that relied on them need the metadata of the zone (`ALLOW-AXFR-FROM`, `TSIG-ALLOW-AXFR`) or a profile, and `acl-ceiling`.
- **`none` in a list is `!any`**, as in BIND: nothing behind it counts. Write it only where nobody is meant, or take it out. `!none` is `any`: a list with it lets everybody in at that place (0.7.x: it matched nobody).
- **Beside the `allow-transfer` of an in-view zone (`in-view-settings view`) the `tsig-key` of the zone behind it is no way in any more**: when a secondary uses that key and the list has no addresses, name the key in the list.
  Over a zone of the database such a list decides alone, as the manual says; 0.7 asked for the key of its metadata (`AXFR-MASTER-TSIG`) beside addresses.

## From 0.7 to 0.8 (`additional-from-auth`)

- **`additional-from-auth no` and `in-domain` also end the CNAME and DNAME chains** where they leave the zone of the question, as BIND does with `recursion no;`: the client gets the CNAME alone and asks for
  the target itself. Nothing changes without the statement (`yes`). To keep the chains of 0.7 write `yes`; the addresses of other zones then come back into the Additional section too.
- A secondary uses the value that its primary sends. One of 0.7.x or 0.6.2 takes it for the addresses only and goes on following the chains into its other zones until it is upgraded; the zone data and the transfers are not concerned.

## From 0.7 to 0.8 (zones that hold the same record twice)

- 0.8 keeps a record that a zone file, a database or a transfer brings twice once (RFC 2181 section 5); 0.7 keeps, answers and transfers both. To find such zones:
  `check-dup-records warn;` in `options`, then `karicheck zones` (zone files); `karicheck db` for the database.
- **Where a zone holds the same record twice, upgrade its secondaries before its primary.** A primary of 0.8 deletes such a record with one deletion in an IXFR, and a
  secondary of 0.7 that holds it twice then removes one of the two: it goes on answering the deleted record, with the serial of the primary. A secondary of 0.8 removes
  both, also from a copy that 0.7 wrote into its zone store.
- **A zone store of 0.7 keeps such a record twice until the zone is read again**: find the zones with `karicheck db` and run `karictl reload <zone> force` once for each after the upgrade (`karictl reload -force`
  lists the zones and reads only those that changed); a secondary is in order after its next full transfer
  (`karictl retransfer <zone>`).
- If the primary was upgraded first: `karictl retransfer <zone>` at each secondary of 0.7, once, for every such zone.

## From 0.7 to 0.8 (the signer)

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
- **The WebAdmin** has three new tables (webhooks): apply `db/karidns_ext.pgsql.sql` and `db/karidns_api_role.pgsql.sql`, or `db/karidns_auth.sqlite3.sql` on the auth file,
  before the new version starts; `karidns-webadmin --check` names a missing table. PostgreSQL: the file also makes the index `audit_log_xid_idx` on
  `karidns_auth.audit_log`, and while it is made, writes to that table wait, and with them every audited change of a zone: a moment, but longer with an audit log of
  many millions of rows. To avoid the wait, make it before, with `psql` as the owner:
  `CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_log_xid_idx ON karidns_auth.audit_log (xid)`. If a concurrent build is interrupted it leaves an invalid index that
  `IF NOT EXISTS` would skip; drop it with `DROP INDEX IF EXISTS karidns_auth.audit_log_xid_idx` and run the statement again.
- **New RSA keys** have 2048 to 4096 bits: a request for another size fails (the API refuses it).

## From 0.7 to 0.8 (zone transfers between KariDNS servers)

- **Update the servers that send zones first**: the primaries, and the secondaries that other secondaries take zones from. What a secondary receives with a zone
  (the tag definitions, the settings of the primary) is written by the sender; a secondary of 0.6 or 0.7 understands the new text. Update the secondaries whose zones
  have a `tsig-key` as well (next point). A zone that is already there
  gets it with the next transfer: raise the serial, or run `karictl retransfer <zone>` at the secondary.
- **A secondary whose zone has a `tsig-key` and uses the received `allow-transfer` now decides as its primary does**, as soon as it has the zone from a sender of 0.8. Until then, also with the copy
  in its zone store, the key stays a condition as in 0.7: that sender did not say whether its list has one. After that the key it fetches the zone with is no longer
  mixed into the list: it lets nobody in whom the primary refuses, and a client that the primary lets in by its address alone needs no key. To keep the key as a condition write the
  list at the secondary: `allow-transfer { 192.0.2.1; };` beside the `tsig-key` asks for both, as before.
- **One case lets more clients in than before.** For a primary's `allow-transfer { 192.0.2.1; key "k"; };` (without `transfer-acl-match` and `tsig-key`) an address of the list
  **or** the key is enough at the primary; a secondary that uses the settings of its primary asked for both, and now decides as the primary does. To ask for both, write
  `transfer-acl-match all;` in the zone at the primary, or an `allow-transfer` in the secondary's own `zone { }`, which wins over the received one.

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

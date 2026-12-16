# Changes

Release notes of KariDNS, newest first. Every entry names the pull request that made the change (`#N`, in
[NoelMinamino/KariDNS](https://github.com/NoelMinamino/KariDNS)); the detailed behaviour is in the manuals under
`docs/`. Operators upgrading from 0.6 should follow the checklist in [docs/UPGRADING.md](docs/UPGRADING.md).

A pull request that changes behaviour adds its line here (docs/RELEASING.md).

## 0.7.0 (unreleased)

The pull requests of this section are the ones merged after the 0.6.2 tag (#177), from #178 on. Figures are the
ones the pull request bodies report; the host, load and method are in the pull request.

### Upgrade notes / incompatible changes

- **Zone transfers out of an expired secondary follow the query rule** (review of 2026-12-11, R2-1): a downstream secondary that
  transferred from an expired KariDNS secondary with `serve-stale no` (or past `secondary-stale-max`) now gets SERVFAIL + EDE 24 instead
  of the expired zone, as its queries did; with `serve-stale yes` (the default) and no `secondary-stale-max` nothing changes.
- **A database zone wins over a catalog member of its name** (#465): a member of a catalog zone took the name of a zone of the server's own database
  (the producer of the catalog could replace any of them). The member is not made now, with a WARNING that names the zone and the catalog, as for a
  zone of `karidns.conf`; a database zone that arrives later takes the name from the member without a gap, and when it is deleted the member is made
  without a command. Database zones that a catalog member hid until now are served after the upgrade: look for `hidden by catalog members` in
  `karictl dbstatus` before it (docs/UPGRADING.md section 3).
- **WebAdmin API: what a script may notice** (#463):
  - `POST /principals/{id}/credentials` with `reset-totp`, and `PUT` / `DELETE /principals/{id}/oidc` when they change or remove a link, revoke the API tokens of that user.
  - `GET .../rrsets`: a page holds at most 10,000 records and (#467) 8 MiB of their contents, so it can have fewer RRsets than `limit`: follow `next_cursor` until it is `null`. A
    larger RRset has its first records, `cut: true` and `record_count`. `GET .../versions/{n}` likewise holds at most 8 MiB of records a page (`cut: true` on a larger RRset).
  - The answer to a change of a subdomain master has no `records`, and its messages do not name what is outside his part of the zone.
  - An `expect` on the SOA never matched; it is compared without its serial now, so a client can say which SOA its change is based on.
  - `GET .../export` is made one at a time by the service: another request meanwhile is 503 `busy` with `Retry-After`.
  - `GET /principals/{id}/members` comes in pages (`limit`, default 100, `cursor`, `next_cursor`) as the other lists. A `before` / `after` of `GET /audit` of more than 16384
    characters is `{"cut": <length>}`. A difference or a rollback over more than 64 MiB of records is refused (409 `too-large`).
- **WebAdmin API tokens and the credential actions** (review of 2026-12-11, R4-2, R4-3, R4-4, R4-10). What API clients must change:
  - **A token can no longer** make principals (`POST /principals`), set a password (`PUT /principals/{id}/password`), reset TOTP or unlock
    (`POST /principals/{id}/credentials`), link or unlink an identity (`PUT` / `DELETE /principals/{id}/oidc`), make a `global_master` grant (`POST /grants`) or
    add a member to a group that holds one, itself or through its groups, enabled or not (`POST /principals/{id}/members`), or enable again a disabled
    principal that holds one (`PATCH /principals/{id}` with `"disabled": false`; the other fields stay open to a token): 403 `session-only`. Automation
    that did these with a token must use a login session of a global master. Everything else a global token did it still does.
  - **Making a token and TOTP enrolment need the password:** `POST /tokens` and `POST /auth/totp` with `enroll` and `confirm` take `password` (400 with the
    pointer `/password` without it, 403 `wrong-password` when it is wrong; the limits of a login). A user without a password (it signs in with an identity
    provider) leaves it out and needs a sign-in less than 10 minutes old, else 403 `reauth-required` (`GET /auth/me` says which: `session.reauth`). No token is
    made for a disabled user (409 `disabled`).
  - **A password change revokes the user's tokens unless `"tokens": false` is sent** (`tokens` defaults to `true`; it was `false`). The GUI's box is ticked.
  - **One's own password is not set through `PUT /principals/{self}/password`** (409 `self`): use `POST /auth/password`, which asks for the current one.
  - **A user made a global master loses the tokens it had** (a `global_master` grant to it or to a group it is in, being added to such a group, or such a group
    enabled again): make new ones after a promotion.
  - No schema change; on PostgreSQL the transactions take a transaction advisory lock (`pg_advisory_xact_lock`, which every role may call), nothing to grant.
- **WebAdmin: `POST /auth/password` replaces the session, and `all` defaults to `true`** (0.7 review round 3, PR 5): the session that changes the password is
  replaced by a new one, as the TOTP confirmation does (the answer has the new `csrf` and `expires_at` and a `Set-Cookie`; a script that kept its cookie and CSRF token
  across the call must take the new ones), and the other sessions of the person end unless the request says `"all": false` (the GUI sends what its box says,
  as before). `tokens` stayed `false` (it defaults to `true` since the review of 2026-12-11, above). `require-totp` is judged at every request of a session: after a SIGHUP that makes it stricter, or when a user is made a
  global master, a session that did not pass a second factor itself (a TOTP code, or a provider with `mfa = idp`) can do nothing but enrol or verify (API tokens are not
  affected); confirming TOTP ends the user's other sessions. **Schema:** `sessions` has a new column `mfa_ok` (version 3 stays). PostgreSQL: apply
  `db/karidns_ext.pgsql.sql` again, then `db/karidns_api_role.pgsql.sql` (the column is added, `session_lookup()` is made again and needs its EXECUTE grant). SQLite3:
  run `DROP TABLE sessions` in the auth file (everybody signs in again), then apply `db/karidns_auth.sqlite3.sql` again; `karidns-webadmin --check` names the column when it is
  missing. `trusted-proxy` entries are kept in their
  canonical form and a value that is no IP address is refused at the start and at SIGHUP (`karidns-webadmin --check` before the upgrade). The rate limits of logins,
  of bad credentials and of sign-in starts count an IPv6 /64 as one client.
- **Configuration: `dnstap { }` and `rate-limit { }` are strict, a second `dnstap { }` is an error** (0.7 review round 3): an option in the KariDNS
  `dnstap { }` block that is not in the manual (`socket`, `socket-path`, `identity`, `version`, `queue-size` (or `queue_size`), `log-queries`, `log-responses`,
  `auth-query`, `auth-response`, `require-connect`) is an error (a misspelt `socket` left dnstap enabled and doing nothing), and so is a block with no
  `socket` (unless `dnstap-output unix` gives it). A second `dnstap { }` block, at the top level or in `options`, is an error (it replaced the
  first one's settings in part). An unknown option in `rate-limit { }` is an error too (a misspelt limit stayed `0`, which is no limit at all);
  only `qps-scale`, `min-table-size` and `max-table-size` are still accepted, with a warning. `options { database { alias-resolver } }` takes at
  most 8 addresses, like `options` and `zone` (more were cut without a word). Run `karicheck conf` before the upgrade.
- **Zone files: BIND's SVCB checks and the dohpath rules refuse the zone** (#431): an SVCB (not HTTPS) in AliasMode with SvcParams
  (`x SVCB 0 h.example. alpn=h2`; it loaded with no word), an SVCB of a DNS server (`_dns.<name>`) without `alpn`, or without `dohpath`
  when its alpn names HTTP, and a `dohpath` / `key7` that is not a relative URI template with the variable `dns` (RFC 9460 2.4.2, RFC 9461
  4.1, 5) are errors of their line now, as named-checkzone refuses them (`check-svcb`, on by default; `check-svcb no;` in `options`, `view`
  or `zone` turns the two `check-svcb` rules off in both `karidns` and `karicheck`). Rows of a PowerDNS database (and `karidns-zone`
  export/import/apply) are not held to the `check-svcb` rules. So is a KEY / DNSKEY flags, protocol or algorithm
  number of more than 12 characters (`0000000000256`), as in BIND. Run `karicheck zone` on your zone files before the upgrade.
- **Zone files: a `\` at the end of a line and extra fields are errors** (#429): outside quotes a `\` before the line break no longer joins the
  next line into the field (it made the line break an octet of a name and lost the next record), and a type with a fixed number of fields (CNAME,
  NS, PTR, DNAME, MX, SRV, NAPTR, SOA, CAA, URI, DSYNC, ...) no longer drops what follows its last field; nor does `$TTL`, `$ORIGIN` or
  `$INCLUDE`. A quoted name, number or address (`x CNAME "a"`, `x MX 10 "a"`), an AMTRELAY of type 0 without the relay `.`, and an RRSIG
  whose signer has more labels than its Labels field are refused too. So are, in SVCB / HTTPS, a SvcParam quoted as a whole (`"alpn=h2"`),
  an upper-case key (`ALPN=h2`), a `keyNNNNN` with leading zeros, an escape in the value of `mandatory`, `port`, `ipv4hint`, `ipv6hint` or
  `ech`, an empty alpn-id (`alpn=h2,`) and a `"` inside a value (`key65000=a="b"`); a `key="value"` pair outside SVCB / HTTPS (`x TXT a="b"`,
  which BIND reads as two fields); a DOA without its data field (`-` when it is empty); and a 32-bit number that is no decimal number in DOA,
  CSYNC, ZONEMD and the RRSIG Original TTL (`1h`, `abc`). All of these refuse the zone now, as in BIND (`a '\' at the end of a
  line escapes nothing`, `extra input text`, `a quoted string where ...`). Run `karicheck zone` on your zone files before the upgrade.
- **A text record that cannot be encoded refuses the zone, it is no longer dropped** (#386, re-audit L-2, user decision 2026-12-03): an MX without a name, a TXT without a string, a
  TLSA that is not hex, a WKS port that is none, a number out of range and the like were left out with a warning (`ignoring record ... its RDATA cannot be encoded`) and the
  zone was loaded without them. They are an error of the line now, as in BIND (`zone.rdata.unencodable`; `zone.apl.item` for APL): at the first start the zone is not loaded
  (SERVFAIL until it is reloaded), at a reload the version served before stays and `karictl reload` answers `ERROR configuration applied, but N zone(s) failed to load`
  where it used to answer `OK reloaded`. `karicheck zone` reports the line. The parse error in the log now says `file:line` (and `offset=`). Run `karicheck zone` on
  your zone files before the upgrade. tinydns data lines are not parsed as text and still leave such a record out.
What changes, what it breaks, and what to do. The step-by-step version is [docs/UPGRADING.md](docs/UPGRADING.md).

- **The zone store is on by default** (#185, #203, #239). A configuration with a `database { }` block, or with
  secondary zones, uses `/var/db/karidns/store` when `/var/db/karidns` exists (the server makes the last component,
  mode 0700, owned by the run user). It needs disk space (about 1.2-1.6 KB per small database zone, #185) and, for a
  database, a first fill after the first start. Keep the 0.6 behaviour with `store none;` (database block) or
  `zone-store none;` (options). `make install` and the FreeBSD package create `/var/db/karidns`.
- **Secondary zones keep their copies in the store** (#203, #239, #240). A restart serves the last good copy at
  once, and the SOA expire clock is no longer reset by a restart (RFC 1034 section 4.3.5). A new optional
  `secondary-stale-max` (default 0, unlimited) limits how long an expired copy is served stale (RFC 8767 section 5).
  The name `_karidns-xfr` is reserved as a view name.
- **The store format is quarantined, not migrated, when it changes** (docs/RELEASING.md). 0.6 had no store, so the upgrade to 0.7.0 drops nothing; a later release that changes `STORE_FORMAT_VERSION` says so in its notes.
- **Zone images on ZFS are aligned to the record** (`store-align`, default yes, #259). An image that would lie
  across a record boundary it need not cross starts at the boundary (at most half a record skipped). Large zones
  cost disk: 10M zones of 100 records took 84 GB instead of 51 GB (+63 %); 20,000 zones of 10 records took 0.15 %
  more. A store written before keeps its layout; zones written again and records the cleaner moves are aligned.
  `store-align no;` keeps the old layout (for a large store on a tight disk).
- **ZFS: set `logbias=throughput` on the store dataset** (#318; docs/karidns.md "Cold zones while ZFS
  syncs"). During a first fill on ZFS a read of a cold stored zone waits while a transaction group or a sync of the
  segments runs, and part of the queries for such zones goes unanswered then (dropped, no SERVFAIL). On the build
  host (10M zones from PostgreSQL under load, 3 runs each) `logbias=throughput` lowered that share from about 24 %
  to 19 % of the cold queries sent during syncs, at no cost to the fill. UFS does not show the stall.
- **ZFS: cap the ARC on a host with a large store** (#319; docs/karidns.md "ARC size on a host with a large store"). The
  store's tables stay in the Backend's memory (about 12 GB for 100 million zones); an ARC left at its default
  (RAM - 1 GiB) pushes them out during a first fill and queries are lost. On a 16 GB host with 100M zones, an ARC
  capped at 4 GiB lost 5.3 % of the known-zone queries during the fill against 11.3 % uncapped (no swap against
  ~60 MB). `primarycache=metadata` on the store's dataset is no substitute (slower attaches, the loss stays).
- **A query worker never waits for the disk on the store's tables** (docs/karidns.md "The workers never wait for
  a page of the tables"). With a store larger than memory, a lookup of a cold name read pages of the name index and
  the zone cells that were not in memory, and the worker waited for each: at 100M zones on the build host the four
  workers were the whole ceiling of the queries for random names (6.9k a second at 20k offered, 0.8 % answered at
  50k). The worker now checks the pages and hands such a name to a store thread, parks the query and goes on; new
  counters `store.cold_page.*`. The check is one bit of a residency bitmap of the name index (and, for the attach on
  the worker, of each segment, #376): a worker never calls `mincore` (under page reclaim it waited for the kernel's
  page-table lock, flake 103); one residency thread per process seeds and sweeps the bitmaps at a budget, and the
  store threads set the bits of what they read. Above what the disk gives a new cold query is dropped at once
  rather than queued (`store.cold_page.shed_admit`: the oldest request to the store threads waits more than 300 ms).
- **`fetch-rate` defaults to unlimited** (was 200 zones/s) and database zones are answered, not refused (#184).
  A query beyond `fetch-concurrency` or a configured rate waits (parked) instead of being shed. Under overload a
  query for a database zone is dropped and counted, not answered REFUSED or SERVFAIL (#194, #195).
- **No SERVFAIL while data is being loaded** (#279). An ordinary query whose zone or name could not be
  read (the database is down, the loader is gone, a fetch or lookup failed) is dropped and counted
  (`store.park.drop.failed`, `store.lookup.drop.failed`, which replaces `store.lookup.servfail`), not answered
  SERVFAIL + EDE 14; one WARNING a minute says how many were not answered, a NOTICE when the database is read again.
  AXFR / IXFR and UPDATE keep SERVFAIL + EDE 14 "Not Ready". The `lookup of names` line of `karictl dbstatus` has
  `drop_failed` / `zone_drop_failed` instead of `servfail`.
  New `not-ready-answer drop|servfail;` (options, reloadable, default `drop`) chooses: `servfail` answers these
  queries, the ones whose `park-timeout` ran out, and a secondary before its first transfer (was SERVFAIL +
  EDE 14 "Zone not ready (empty)") SERVFAIL + EDE 14, as BIND; `drop` counts them in
  `karidns_not_ready_dropped_total` (karictl stats). The responses log says `[DROP:NOT-READY]`, and a TCP
  connection stays open after such a message. A zone whose file failed to load stays SERVFAIL.
- **The fill of a store has its own limit, outside `fetch-concurrency`** (#279). Its bodies take no
  place of `fetch-concurrency` (every place is the queries'): 128 for each worker of the fill (`loader-threads` - 1, 256..1024) are in flight while no query waits (32 at most
  while one does), and the loader reads up to 128 zones of the fill a statement (16 for queries) with one worker left
  to the queries. The load on the database is bounded by `loader-threads`. The loader's queue holds 1280 requests (was
  256). The loader logs its reads once a minute (`fetch reads in 60 s: ... zones a read`).
  A request of the fill never goes before a query in the loader, and a query does not wait for a body of the fill on
  its way; a fill that queries stall is counted (`store.ingest.fill_stalled_windows`, one WARNING a minute) and goes on
  by itself; one in which reads of the database fail is counted apart (`store.ingest.fill_failed_windows`). The loader
  drops a request of the fill that waited 30 s (the Backend gave it up), and a request it did not answer in time is
  counted apart (`store.ingest.fetch_timeouts`), not as a failed read of the database. While the store threads are behind with the attaches of queries (an attach request waited 300 ms, the age of the cold admission), or a checkpoint runs while an attach waits, the fill is held to a quarter of `fetch-concurrency` in flight (at most 32; `store.ingest.fill_throttled`); one signal says what waits, shown as `store.ingest.fgp.*`. While P requests of queries wait the fill's limit falls along `max(share, maximum * 4 / (4 + P))` instead of dropping from 256..1024 to the share at the first one (`FGP_HALF`). With `loader-threads 1` the loader's batch of the fill falls along the same curve (`128 * 4 / (4 + P)`, at least 16), from the pressure the server sends on every FETCH_REQ (tag 9, only to a loader that says it reads it: HELLO feature 0x20), instead of 16 for a second after any request of a query. Only the attach requests a query waits for count (a counter, `store.attach.fg_waiting`; `.bg_requests` the engine's background attaches, which no longer hold the fill or slow a bulk checkpoint; `.fg_drift` must stay 0).
- **The unlogged first fill begins when the store opens empty** (#279), not at the first pass: under
  queries from the start the lookups used to make the store non-empty and the whole fill ran with its journal. With
  no pass in 10 minutes it is given up (logged fill). Secondary copies are never written in it (put off to its end).
- **More threads by default, and different ones** (#220, #226, #227).
  - Router and worker counts follow the CPUs the process may run on (`cpuset`, jails); from 4 CPUs half of them are
    routers (4: 2+2, 8: 4+4, 16: 8+8; 1-3 CPUs: unchanged). New restart-only `router-threads` (1..8) and
    `worker-threads` (1..128).
  - `udp-receive backend` is the default: each worker reads its own `SO_REUSEPORT_LB` socket, the routers only send
    the replies. There is one socket per worker and listen address; the start is refused above 4096 sockets or
    `RLIMIT_NOFILE`. `udp-receive frontend` is the 0.6 behaviour.
  - `store-threads` defaults to 8 (it was 2, docs/karidns.md).
- **A default `memory-limit` for database zones in the store** (#256). A `database { }` block whose zones go to the
  zone store and that does not write `memory-limit` gets one from the RAM: half of the RAM above 256 MB, at least
  `64M` (512 MB: `128M`, 1 GB: `384M`, 16 GB: `8064M`). The coldest zones above it are taken out of memory and read
  again from the store when asked for; before, every attached zone stayed in memory and a database larger than the
  host grew the Backend until the kernel killed it. The start logs it at NOTICE (`[DB] memory-limit is not set: 384M
  is used (the default: half of the 1.0 GB of RAM above 256 MB, at least 64M) ...`), `karictl dbstatus` shows
  `memory-limit=384M (default)` and `limit_default=1`, and `karicheck db` says the default of its host. Keep the old
  behaviour with `memory-limit unlimited;`. Without the store (`store none;`, `zone-store none;`) an unset
  `memory-limit` is still no limit. In a jail or container whose memory is limited below the host's RAM, write
  `memory-limit` (hw.physmem is the host's).
- **Socket buffers**: the kernel refuses (does not clip) a `SO_RCVBUF` / `SO_SNDBUF` above about 8/9 of
  `kern.ipc.maxsockbuf`. On a stock system the `4M` default of `udp-recvbuf-size` was refused and the sockets stayed
  at 16 KiB. 0.7 asks for the most the kernel gives and logs a line that names the sysctl to raise (#224): a NOTICE for the default size, a WARNING for a size the configuration wrote (#256).
- **ANY and RRSIG queries follow BIND's 2026 changes** (#266; docs/karidns.md "ANY and RRSIG queries"). They apply to the
  answers from this server's own data; forward and program zones relay ANY and RRSIG as before.
  - ANY over UDP is answered empty with TC=1 (RFC 8482 section 4.4) unless the query carries a valid server cookie
    (RFC 7873, RFC 9018); over TCP it is answered as before. A client that cannot use TCP and sends no cookies no
    longer gets ANY answers over UDP. No option turns this off (BIND has none).
  - **`minimal-any` defaults to `yes`** (it was `no`), as in BIND: an ANY over TCP (or with a valid cookie) gets the
    RFC 8482 `HINFO "RFC8482" ""` (with DO=1 at a signed name, one RRset and its RRSIGs), not every RRset.
    `minimal-any no;` keeps the 0.6 answer.
    `minimal-any` also takes `hinfo` (= `yes`) and `rrset`: one RRset of the name with its RRSIGs when DO=1, as
    BIND 9.20.31 answers (RFC 8482 section 4.1). A wildcard ANY is minimized too (it never was).
  - A question for type RRSIG is answered FORMERR with EDE 30 (it was the RRSIG RRset of the name), as BIND 9.20.31.
    `answer-rrsig-queries yes;` (new, options) keeps the 0.6 answer.
  - `nocookie-udp-size` (BIND 9.20; options and view) is implemented: it was accepted with a warning and had no
    effect. A UDP answer to a query without a valid server cookie is no larger than it (default 4096, so with the
    default `max-udp-size 1232` nothing changes); below 128 is raised to 128.
  - dag, like dig from BIND main, sends ANY with RD=0 unless `+[no]recurse` / `+[no]rdflag` is given;
    `TYPE255` / `TYPE252` / `TYPE251` also go over TCP like `ANY` / `AXFR` / `IXFR`.
- **Stricter configuration** (#248, #234, #211, #220). `karidns` refuses to start, and `karicheck conf` reports an
  error with file and line, for: an invalid `rate-limit` value (negative, above INT_MAX, not a number, `window 0`,
  prefix length out of range; it was a warning and the default stayed, #248); an `alias-max-refresh-time` outside 5 s
  .. 1 day (#234); a `store-max-zones` outside 1024..2^31 (#211); `router-threads` / `worker-threads` out of range
  (#220); a `program-timeout` or `forward-timeout` of 0 or above 30000 ms (#287). Fix: correct the value;
  `karicheck conf` finds them before the upgrade.
- **Stricter zone files** (#247). 0.7 refuses what 0.6 loaded wrongly or dropped silently. Fix: run `karicheck zone`
  on every zone file before the upgrade (docs/UPGRADING.md lists them).
  - tinydns IPv4: exactly four decimal octets 0-255 in every line type (`999.1.1.1`, `1.2.3.4junk` and `not-an-ip`
    were accepted or dropped).
  - A NUL byte in a zone file, `$INCLUDE` file, tinydns file or configuration is an error (`io.nul-byte`); the
    records after it used to be lost while the load succeeded.
  - `$GENERATE`: at most 1,000,000 generated records per zone, and a statement that would pass `max-records` fails
    while parsing.
  - A quoted string must be a field of its own (`"abc"def` is an error), tag names above 63 characters are errors, and
    several tinydns fields (IPv6, location code, time stamp, NAPTR strings, SSHFP fingerprint) are errors.
  - `karidns-zone import` and `karicheck` refuse a file above 256 MiB (#180).
  - The diagnostic `zone.tinydns.skipped` is retired (the cases are errors now); scripts that match on codes need
    to follow (`karicheck --json`).
- **Forward zones and ALIAS resolvers use DNS Cookies** (RFC 7873; #234, #238, #243). A forwarder that never sent a
  server cookie is answered as before; once it did, its UDP answers without one are discarded. The client's COOKIE
  option is replaced on the hop and the forwarder's cookies never reach the client. `require-server-cookie` and the
  BADCOOKIE answer now also apply to queries for `type forward` and `type program` zones, and are answered before
  every REFUSED / SERVFAIL (#243): clients with a bad server cookie get BADCOOKIE for those zones too.
- **`signer-wait` keeps the signed version across restarts** (#237, #244, #246). A zone that waits for
  `karidns-signer` (`X-KARIDNS-SIGNER` = 1 and a `karidns_signer_state` row that is not up to date) is no longer
  served unsigned after a restart of the server or the loader, nor under `memory-limit`; it keeps serving the
  signed version until the signer signs it. If no signed version exists the server serves the unsigned one and
  warns. Keep the signer running; `karictl dbstatus <zone>` shows the waiting zones.
- **`karidns-dbloader --dump <file>`** follows a symbolic link and replaces its target through a temporary file
  (mode 0600, then the replaced file's mode, 0644 for a new file); it used to write in place. A path whose temporary
  name is too long is an error; a device or FIFO is written in place and never removed (#249).
- **Database drivers read integers strictly** (#249, #250). An integer cell that is not exactly `-?digits` in range is
  an error that names the column (PostgreSQL), SQLite3 bind failures fail the statement, and `karicheck db` warns when an
  integer column of the PowerDNS tables is not int2/int4/int8.
- **Tools: stricter checks from the tools review of 2026-11-23** (#257).
  - `karictl` refuses a `karictl.conf` (or any file given with `-c`, `karidns.conf` included) that holds the `secret`
    and that group or others can read or write: exit status 2 with the message `... holds the control secret and can
    be read or written by group or others (mode 0644); ... chmod 600 <file>`. Fix: `chmod 600` the file (0400 works
    too). A copy of `karictl.conf.sample` keeps the sample's mode 0644. It used to be a warning only.
  - `dnsqps` agents and controllers speak protocol v2: with `--agent-key` every message after the HELLO is
    authenticated in both directions (the RUN options and the agent's results included). A v1 agent and a v2
    controller (or the reverse) do not work together (`no valid HELLO`): upgrade every agent and the controller
    together. A controller with a key now refuses an agent without one.
  - `dag +trace`, `+nssearch` and `+trace2` with `-y` / `-k` stop at a response that fails TSIG verification
    (`;; TSIG verification failed, not following the referral; stopping trace.`; `+nssearch` exits 1). `dig` 9.20
    prints the same verification error and follows the referral anyway: this is an intended difference
    (docs/dag.md, TSIG).
  - `karidns-tapstat` closes a sender that sends nothing for `-w` seconds after the handshake (new option, default
    600); `karidns` reconnects with its next message and about a second of messages is counted as lost
    (`karictl status`, "dnstap dropped (not connected)"). A sender whose credentials the socket mode does not allow
    is refused, and `-m` with o+w is warned about.
  - `dag --replay` refuses a pcapng file before anything is sent (it was read as a text query list); convert it with
    `editcap -F pcap`. Nanosecond pcap files are read. Text lines with a bad name are skipped with a warning, tls/doh
    servers are verified with `+tls-ca[=file]` (a warning without it), and UDP answers must carry the query's ID.
- **`karictl` and `karidns` must be the same version** (#179, #180): `karidns_status_t` grew. `karictl ipcstats` is a
  separate text command so that an older server only shows nothing (#224).
- **Database schema**: the schema version stays 3, but the SQL files changed. Re-apply them, as the owner of the
  PowerDNS tables (#187): PostgreSQL `db/karidns_ext.pgsql.sql` then `db/karidns_api_role.pgsql.sql` (and the
  writer, signer and check role scripts for the `MAINTAIN` grant on PostgreSQL 17+); SQLite3
  `db/karidns_auth.sqlite3.sql`. Until then `karidns-webadmin --check` and the start refuse with
  `missing tables: auth.preferences` or the missing privileges.
- **WebAdmin / signer file and connection checks** (#187). The TOTP key file and the TLS key must be owned by the
  service user and are opened once with `O_NOFOLLOW` and checked on the descriptor; `sslmode` `allow` / `prefer` to a
  host that is not local is refused (node-pg would send plain text); the service refuses to start while
  `totp.key.new` exists. `karidns-signer.conf` and `karidns-webadmin.conf` must be regular files of root or the
  service user that group and others cannot write, and the signer's SQLite3 file must not be readable by others
  (#253; `service karidns_signer configtest` names the file and the fix).
- **`karidns-zone` uses libidn2** when it is found (`karidns-zone idn`, #196, #200); the FreeBSD packages already
  depend on it through dag. dag's `+idnin` follows dig 9.20 exactly: an ASCII name is sent as typed (no lower
  casing) and a name libidn2 rejects as DISALLOWED is converted again transitionally (#197).
- **dag and karicheck no longer write the shared parsers' lines to the host's syslog** (#180); what a user needed is a
  `karicheck` diagnostic now. `karicheck conf` prints a few diagnostics that were syslog-only before (an include that
  cannot be read, ignored `rate-limit` options, `conf.tsig.algorithm-deprecated`).
- **Logging** (#179). With `options { directory }` and the default routing, `<directory>/karidns.run` is created
  (empty until the debug level is above 0). A refused start now removes the pid file and control socket it made, and
  a log directory made by the start that is, or is above, the pid-file or control-socket directory is refused.
- **Packages and installation** (#181). `make install` / `make uninstall` exist; the FreeBSD packages are staged
  through them (owners root:wheel, modes 0555 for programs and 0444 for documents and SQL). The rc scripts never
  change an existing `/var/log/named`, signer work directory or WebAdmin key directory; a missing one is made for the
  configuration's user, or the start is refused and says what to set (`karidns_log_owner`); no fallback to `bind`.
  `karidns-signer` requires `karidns-zone` (docs/distribution.md has the upgrade order).

### Not in 0.7

- **Program zones are TEST-ONLY** (`type program`, `allow-program-zones`): the plugin drops to `program-user` but
  runs outside the Capsicum sandbox, not confined. Do not use them in production; a confined ("guarded") mode is
  planned for 0.8.
- **XoT and DoT are not supported**: the server has no TLS listener, so zone transfers over TLS (RFC 9103) and
  queries over TLS (RFC 7858) are planned for 0.8. dag, the client, does speak TLS and HTTPS.

### Security

Fixes from the external reviews and audits of the 0.7 cycle. Each has a test that fails before the fix.

- **WebAdmin: an administrator's repair of an account left its API tokens** (#463, review of 2026-12-11, R4-11): a changed or removed identity link and a TOTP reset ended the sessions of
  the user, but not the tokens made in them, which went on working until they expired (up to 365 days). They are revoked now, as they are when the user is disabled or an
  administrator sets its password. The user's own TOTP confirmation keeps them.
- **WebAdmin: a form wrote back what it held when the page was opened** (#463, review of 2026-12-11, R4-16, R4-17): the forms of a user or group, a policy, the catalog and views of a zone and its metadata sent
  every field, so saving an old page undid the change another administrator had made meanwhile (a user disabled since was enabled again). They send only what was changed now, and
  nothing when nothing was. A change of the SOA carries the SOA it was based on and is refused when somebody changed more than its serial since.
- **WebAdmin and signer: long work on SQLite3 did not give way** (#463, review of 2026-12-11, R4-22): a first pruning of a long audit log (WebAdmin) and a long change log (signer) were done batch after
  batch without a pause, so requests, timers and SIGTERM waited until the end. They come between the batches now, and a stop of the WebAdmin ends the pruning after the batch that runs.
- **WebAdmin on SQLite3: every page of a big zone's records held up the whole service** (#463, review of 2026-12-11, R4-9): the names of a page were found by sorting the whole zone, 0.27 seconds
  a page for 1,000,000 records in memory, and nothing else was answered meanwhile. The scan stops at the end of the page now (about 1 ms).
- **WebAdmin: a subdomain master was told of the rest of the zone** (#463, review of 2026-12-13, L16): the answer to a change held the number of all records of the zone, and a message of the zone checks could name
  records outside his part. The totals are left out and the names are hidden for a principal who has only subdomain grants on the zone.
- **WebAdmin: nothing said that `trusted-proxy` is missing** (#463, review of 2026-12-13, M8): behind a proxy without it every client has the address of the proxy, so all share one login limit and anybody can use it
  up. The line is active in the sample file now, and `--check` and the start warn. Nothing is refused.
- **WebAdmin: the second-factor code at the sign-in had no limit per account** (#463, review of 2026-12-13, M9): its tries were counted per address only. They have the limit per account now that the code check
  of a signed-in user has (`rate-login` a minute). Only somebody who knows the password can use it up.
- **WebAdmin: several exports of big zones at once could use up the memory** (#463, review of 2026-12-13, L18, and of 2026-12-11, R4-20): the text of an export, up to 256 MiB, is in memory
  until the client has it, and up to four exports ran together. The service makes one at a time now; the next request is told to try again.
- **WebAdmin: one page could hold any number of records** (#463, review of 2026-12-11, R4-21): a page of RRsets was limited in its RRsets, not in the records they hold. One zone with very
  many records under few names made an answer as large as the zone, which could use up the memory of the service for everybody; an RRset of more than about 120,000 records was a
  500. A page holds at most 10,000 records now; a larger RRset is cut and marked, with the number of its records, and the GUI shows it read only. The delta of a version, the rows
  of the audit log and the members of a group have bounds too (see the upgrade notes).
- **WebAdmin: one page of long records could be very large** (#467): a page of RRsets holds at most 8 MiB of record contents now, besides the 10,000 records.
- **WebAdmin: a change that had waited for another change of its zone used what it knew before the wait** (#467): when the zone was given to the signer, signed elsewhere or made again
  meanwhile, unsigned records could be published. The zone is looked at again after the wait, and the change is refused where it would have been refused at the start.
- **WebAdmin: a session kept its second-factor mark after TOTP was switched off** (#463, review of 2026-12-11, R4-13): when the user was made a global master afterwards, or
  `require-totp` was made stricter, that session went on (12 hours at most) although no second factor was set up. Switching TOTP off takes the mark away now: such a session can do
  nothing but enrol, as `require-totp` promises.
- **WebAdmin credential lifecycle** (review of 2026-12-11, R4-2, R4-3, R4-4, R4-6, R4-10):
  - R4-2: a global API token could make a user with a password and grant it `global_master`, set any user's password, reset another user's TOTP and link an
    identity to another global master: a stolen token became a login of its own. These routes are for a login session only now (403 `session-only`): making
    principals, setting a password, the credentials actions, the identity link, a `global_master` grant, a member of a group that holds one and enabling again a
    disabled principal that holds one. A session of a
    global master could also set its own password through `PUT /principals/{self}/password` without the current one: refused (409 `self`).
  - R4-3: TOTP enrolment and confirmation asked for nothing, and the confirmation ends every other session of the user: a stolen cookie of a session before its
    TOTP step could turn TOTP on and lock the owner out. Both ask for the password (with the bucket and the locks of a login), or for an account without one, a
    sign-in less than 10 minutes old (`sessions.created_at`, which a session that replaces another keeps: the TOTP step, a TOTP confirmation or a password
    change does not make a sign-in recent again; a session from the future is no recent one).
  - R4-4: `POST /tokens` asked for nothing (a stolen session became a credential of up to 365 days without a second factor): it asks the same as R4-3. A token
    for a disabled user is refused, and a password change revokes the tokens by default.
  - R4-6: a login checked the password against the hash of one transaction and wrote the session in another; `/auth/password` checked the old password, hashed the
    new one and wrote it unconditionally (overwriting an administrator's reset made meanwhile); a token authenticated just before a reset or a disable was
    inserted after it. The write transaction of a login, a password change, TOTP enrolment / confirmation / step / switch-off and a new token now takes the lock
    of the user's credential state, reads the state again and refuses as a failed authentication when the password (hash and time), the linked identity, the
    disabled flag, for a login the TOTP state (TOTP turned on meanwhile), or (but for a login) the session changed; the resets, disables, TOTP resets, identity links and promotions take the same lock (PostgreSQL:
    `pg_advisory_xact_lock`; SQLite3 writes one at a time; a promotion takes the locks of everyone it could promote before it writes). The sign-in with a
    provider takes the same check as a login.
  - R4-10: `require-totp` does not apply to tokens, and a token made by a user without global power kept working when the user was made a global master. Every
    principal that gains global power (a `global_master` grant to it or a group it is in, being added to such a group, such a group enabled again) loses its
    tokens, in the same transaction (audited; the service log names them).

- **PostgreSQL roles, zone history and the packages' scripts**:
  - the API, writer and signer roles may `INSERT (zone, force)` into `karidns_reload_requests` only: with the table-level `INSERT` a role could write a
    `generation` of its own (`OVERRIDING SYSTEM VALUE`), and every loader then waited for requests that never came. The three role scripts take
    back the old table-level `INSERT` when they run again (the writer script had no `REVOKE ALL`);
  - `karidns_zone_versions` is append only for the API and writer roles in more than the missing `UPDATE` and `DELETE`: a BEFORE INSERT trigger numbers a
    version (the next one of the zone; a forged `2000000000` made the prune trigger delete the history of the zone and the next number overflow the
    INTEGER), takes `principal_name` from `karidns_auth.principals` for `principal_id` and sets `db_role` to the session user; the roles may not choose
    `id` and `at` (column privileges); an RRset is added only to a version of the same transaction (also one written inside a `SAVEPOINT` or an
    `EXCEPTION` block), not to the version of an earlier one (the rollback of somebody else would have written it back). The owner and a superuser (a
    restore) are not bound by the triggers;
  - the policies of a signer role are named with the role name only when it is at most 39 bytes (it was 40 characters: a multibyte name or the 24-byte
    prefix of the RESTRICTIVE policies went over the 63 bytes of a name, which PostgreSQL cuts, so two roles with the same first bytes took over
    each other's policies and one lost its RESTRICTIVE ones); `create_signer_policies` takes back the policies a role had from an older run first, and
    `set_policy` warns when the policy it replaces belongs to another role (run the script of **every** signer role again after the upgrade:
    `docs/UPGRADING.md`, section 5);
  - the rc scripts of `karidns-signer` and `karidns-webadmin`: the directory of the pid files is root's and the two files in it are made for the service
    user at each start (the WebAdmin's are now in `/var/run/karidns_webadmin_pid/`; `/var/run/karidns_webadmin` stays the user's for the socket of `listen`),
    so the service user cannot put a FIFO in their place after the rc script tested the file (root's `head`, and rc.subr's `check_pidfile`, would wait for it
    for good); `reload` reads the file with `timeout` too. A pid directory that is not root's (the user's of 0.6 and the 0.7 betas, a link) is made again
    at the start, so is whatever stands in the place of a pid file (`install` put `null` into a directory there and said it was done; the daemon then failed). A
    `supervisor.pid` left by an exit that was not the rc script's (a `kill`, a crash: the user's `daemon(8)` cannot remove its file in root's directory)
    is removed when it names no process of the service user, so another `daemon(8)` that got the number no longer makes the service "already running"
    for good. The WebAdmin's `stop`, `restart`, `status` and `reload` still find an instance that was started with the pid files in
    `/var/run/karidns_webadmin/` (`pkg upgrade` without a stop: a start beside it ended with `EADDRINUSE`; the numbers are checked and copied into root's directory, rc.subr never reads a file of the user's), and the post-install of `karidns-signer`
    makes `/var/run/karidns_signer` root's;
  - the package scripts of `karidns`, `karidns-signer` and `karidns-webadmin` work in `PKG_ROOTDIR` (`pkg -r`): `pw -R`, the directories and the programs they look for
    are below it, not those of the host (the post-install of `karidns-signer` compares the owner of `/var/db/karidns-signer` with the uid of the user in
    that root directory, not with the passwd of the host); `/var/db/karidns` is made only when it does not exist (an install or upgrade reset the owner and mode of the
    operator's directory to root:wheel 0755; `docs/distribution.md` said so, `docs/karidns-webadmin.md` and `packaging/install.sh` said it is left as it is).
- **The zone check for names below a DNAME is linear** (review of 2026-12-11, R3-Z1): `validate_zone_dname()` walked, for every record, the whole hash chain of
  each ancestor of its owner, and all records of one owner share a chain: a zone with N apex TXT records and N child names cost N^2 string compares
  (about 10 s for 40000 and 40000) whether or not it had a DNAME, on every file reload, in the PowerDNS reader of the loader, in `karidns-zone`
  import and apply (the WebAdmin runs it on every dry run) and in `karicheck`; anybody who could write a zone could burn CPU there. A zone with no DNAME returns at once, otherwise
  the owners of the DNAME RRs are put in a set once and each ancestor is looked up in it. The verdict and the message are unchanged (RFC 6672
  section 2.4). The same shape in `harmonize_rrset_ttls()` (RFC 2181 section 5.2 TTLs, RFC 4035 section 2.2 RRSIG TTLs; run at every load, transfer and UPDATE): N RRSIGs of one owner, or N
  records of one owner and type with different time stamps, scanned the chain once per RRset or RRSIG; the RRsets are now found in a table of their own, with the same TTLs.
  The lint (`zone_lint_records()`, run by `karidns-zone` import and apply, `karidns-dbloader --check` and `karicheck`) had the same cost in three walks: the SOA timers and the NSEC type
  list restarted at the head of the owner's chain for each of its records (N apex TXT: N^2 / 2 steps on every dry run), and `check-dup-records` (which `karidns-zone` passes on) compared each record
  with the rest of its owner's chain (N^2 / 2 RDATA comparisons); they are one pass now, and the duplicates are found through a hash of the owner, type, visibility and RDATA, with the same findings
  in the same order. The lookups that ask the same question of one owner for each of its records are asked once per owner now: whether data at a name has an NS beside it
  (`lint_cut_data`), whether an MX / NS / SRV target is a CNAME (`lint_cname_targets`), whether a CNAME has another record at its name (two checks), the NSEC name kinds (an NS or DNAME at the apex or above a name, asked for every name: 20000 names beside 20000 apex TXT took 4.9 s), the catalog zone checks (a member node with 20000 PTR after 20000 TXT took 17.7 s, the orphan group check 15 s), the SOA MNAME check (20000 SOA RRs, 5.5 s), the ZONEMD duplicate check (RFC 8976 section 4, step 4: one pass counts the ZONEMD RRs of each Scheme and Hash instead of one scan of the zone for each; 20000 ZONEMD beside 20000 records took 8.7 s), the NSEC3 chains (the NSEC3PARAMs are matched to their chains once, and the chain of a parameter set is found by binary search, not a scan; 50000 chains beside 50000 records took 2.5 s), and the delegation occlusion check (whether a name has an NS: once per name; whether an NS names a host: a table of the (owner, target) pairs; 20000 names below a name of 20000 TXT took 4.7 s, 20000 glue records below a cut of 20000 TXT 7.4 s). 40000 TXT at one
  child name took 10 s, 20000 MX to a target of 40000 TXT 18 s, 40000 CNAMEs at one name 19 s; each takes milliseconds now, with the same findings in the same order.
  An allocation failure in the TTL harmonization is logged (the TTLs stay as written, as before).
- **WebAdmin, the external audit of 0.7** (#419):
  - the input of every `karidns-zone apply` run of the API is bounded (a few hundred octets of `$GENERATE` made a million records and gigabytes of
    memory): the new setting `max-input-records` (default 20000; a run costs about 6 KB a record) goes to `karidns-zone apply --max-records N`; the zone
    parser reads the text with N as its `max-records` (it stops far over it) and the text is refused when it has more than N records after the records out
    of the zone are dropped; a change file of more `rr` lines is refused before it is parsed (`zone.limits`, a 422 that names `max-input-records`). A large
    import, rollback or diff against the zone can reach it;
  - the Unicode names of a body (`POST .../zones`, `PATCH .../rrsets`, `POST /grants`, the templates) are converted only after the route's coarse authorization
    (a global master, a grant on the zone, a domain master), at most 1024 a request, and their warnings are deduplicated in linear time: any signed-in user could
    stall the service for many seconds with one request;
  - while a network is locked out of an account, the password check of `POST /auth/password` and of switching TOTP off, and the code of `POST /auth/totp`
    (`verify`, `disable`), fail even when right, as a login does;
  - a TOTP code is accepted once also by concurrent logins or `verify` steps (RFC 6238 section 5.2): the step advances by compare-and-swap;
  - `POST /grants` refuses a principal that is not domain master of the zone before it looks at the ids, and answers one 404 for a principal or a policy
    that is missing or that the caller does not see (it told which ids exist);
  - `GET /audit` on SQLite3: a principal that reads no audit row gets an empty page at once, and a domain master's query asks for its zones only, so
    `next_cursor` never names a hidden row (it gave the time and id of one, and told whether a zone had more than 2000 rows); `POST /grants` with a
    `dataset` that is not there is the same 403 as one without a grant, to a principal that is no global master;
  - the GUI repeats a write after a stale CSRF token only for the same person: when another one signed in in another tab, the write is not made as that person,
    the tab shows the other person and the unsaved work is dropped;
  - SIGHUP keeps what is used once at the start (the database and its files, the programs, `workers`, the key file, the GUI files, the log, the datasets, TLS on or off) and
    names in a warning what the file changed (a new tool path took effect without the checks of the start);
  - a path whose dot segments leave `/api/v1/` is a 404;
  - smaller: a global master that also holds a subdomain grant with `max_rr` on a new zone can create it (it was a 500); `/version` lists the datasets of the
    principal only, as `/datasets`; `PATCH` and `DELETE` of a zone read the zone under its lock (a concurrent deletion gave a 500, or a second success);
    a template refuses `TYPE6` like `SOA`; an https provider's documents may not name `localhost` (unless the issuer is such a name); every sign-in that waited
    for a failed refresh of a provider's key set gets the keys held, not only the first.
- **Server core review, 0.7 batch** (#414): the routers' one-off NOTIFY socket takes only an IPv4 or IPv6 destination from a source of the
  same family that is a NOTIFY source of the start-up configuration (a compromised Backend could have the router send an AF_UNIX
  datagram to a local socket or bind any local address); started as root, a pid file or control socket whose checked directory
  cannot be opened refuses the start instead of using the path, and a name directly in `/` or without a directory (a relative
  `socket`: the working directory) gets the same check as any other (root-owned, not writable by group or other); the three descriptors of a started plugin are limited as every
  other descriptor is, so a kernel without Capsicum (ENOSYS) no longer refuses every program zone; a UDP server socket no longer
  logs a false `cap_fcntls_limit` error (its rights have no `CAP_FCNTL`, so there is nothing to limit).
- **`karidns_auth.bump_serial()` checks the schema it is given in the catalog** (#413): it runs as the owner and accepted any schema with tables (or
  views) named `domains`, `records` and `karidns_schema_version`, the caller's temporary schema too, where a view can call a function of the caller
  that then ran with the owner's rights; any principal of the API role could do it. The three must now be permanent tables of the owner outside
  the system and temporary schemas, in a schema of the owner, of a superuser or the database owner's `public`, and the principal must hold a grant in the schema before anything there is read. `REVOKE TEMPORARY ON
  DATABASE ... FROM PUBLIC` is recommended (docs/karidns-dbloader.md).
- **rc scripts of the signer and the WebAdmin** (#413): every directory above the signer's work directory (and above a TOTP key directory the
  WebAdmin's script makes) must belong to root and be closed to others, and `/var/db/karidns-signer` is made root's (0755): the user owned it, and
  could swap the work directory for a symbolic link between the checks and the tmpfs `mount` (or `install -d`, which gives what it finds to the
  user). The package's post-install gives an existing `/var/db/karidns-signer` of the user back to root; without it the start stops with the fix
  (docs/UPGRADING.md). `reload` and `stop` signal the pid of a pid file (written by the service user) only when it is one line with a decimal id of
  a running process of that user: `-1` was every process. The server's `rc.d/karidns` reload without karictl reads the pid only from a regular
  one-line file of root, of a running process.
- **The audit's summary mode cannot be talked out of its row** (#413): a session could set the transaction-local counter of a summary row
  (`karidns.as_<md5>`, a custom setting) before its first statement, and the transaction then left no audit row at all. The counter names its row
  now and is believed only when that row is a summary row of the transaction.
- **The walk of a question section is bounded per name and made once per request** (#411): every name walked cleared an 8 KiB map of the
  offsets it had visited, and the FORMERR of a request with many questions walked the section four times, so a 65,531-octet TCP query of 10,920
  questions cost a worker about 3 ms (and about 9 ms with names of long pointer chains). A name now follows at most 128 compression pointers and
  is at most 255 octets (RFC 1035 sections 3.1, 4.1.4), which also ends any loop, with nothing to clear; the section is walked once and its error
  answer uses that walk. The cost of such a request is now linear in its size (figures in the pull request). A name that needs more than 128
  pointers, or is longer than 255 octets, is malformed (both were accepted before), also for `dag` (and its `replay` diff, which had its own walker).

- **The SQLite3 loader opens the database file read only** (#341): `karidns-dbloader` (and `--dump`, `--check`) used
  `SQLITE_OPEN_READWRITE` with `PRAGMA query_only=1`. It needs only read permission on the file now; the directory (or
  `-wal` and `-shm`) must still be writable for a WAL reader. `karicheck db` no longer reports a read-only file.

- **Program and forward zones, review D-L8** (#287): `program-timeout` and `forward-timeout` are 1 to 30000 ms. They took 0 to
  2^31-1 (24 days), so a hung plugin or forwarder could hold an async thread and a reload's reader that long; 0 (which
  meant the default, 2000) and larger values are configuration errors now.

- **Review leftovers, re-checked 2026-11-26** (#280, #281):
  - a loader that announces a large zone image and sends little no longer makes the Backend allocate the announced
    size: it is checked against `max-zone-bytes` and the buffer grows by doubling from at most 1 MiB (D-L1);
  - the general syslog path has a rate limit per call site (200 lines/s, 20/s on the query path, 1000/s while
    debugging) and says once a second how many lines like one were suppressed (`[Logging] N line(s) like "..."
    suppressed`) (M-3);
  - a failed `procctl(PROC_TRAPCAP_CTL)` is logged before `cap_enter()`;
  - `karicheck zone` run by root reads the file as root, then drops for good to `nobody` (or `-u user`; `-u root`
    keeps root) before it parses (T4-L4);
  - `karidns-tapstat -u USER` (repeatable) admits only those senders by their peer credentials (T4-L5);
  - the reconcile pass state of the store is read and written under its lock;
  - WebAdmin: the login rate bucket of a user name is per (name, address), so guesses from one address no longer
    lock the owner out from another (W2-L1, #281).

- **Server core review, group 1** (#248): a TCP client that reads a few bytes now and then no longer holds a worker in
  a send for ever (`tcp-idle-timeout` bounds the send of one answer, RFC 7766 section 6.2.3); a rollback check at
  serial 0 (a secondary at serial 0 accepted an older first SOA); the dnstap socket rights are cut where it is
  connected; a length from `snprintf()` is clamped before `write()` (loader child, supervisor, control channel,
  karicheck, karictl, dag DoH request header); the Backend's IPC `addr_len` is clamped on every router use.
- **Capsicum review, server core** (#260): every `cap_rights_limit()` of the server is checked: a start-up descriptor
  that would keep wider rights (connect broker socket, worker IPC, NOTIFY pairs, control socket, standard I/O, the
  zone store directory) refuses the start, a control connection is closed; a broker that cannot be started refuses
  the start (transfers, forward zones and dnstap failed quietly before). A read-only request for a directory that the
  cache held only as writable gets a read-only descriptor. The IPC socket pairs are `SOCK_CLOEXEC`. The IPC test
  switches `KARIDNS_TEST_IPC_REPLY_*` exist only in the test build. The forwarder warnings are rate-limited event
  lines. A zone that the loader begins and does not finish within 120 s closes its stream (the partial image is
  freed). A secondary's stored copy is checked against the zone rules and the current `max-records` & co. before it
  is restored, as a database zone's stored image is. A loader log line cannot pass for a server line (it always
  carries `[DB] `) and is never above `LOG_ERR`. docs/karidns.md "Trust boundaries" describes what a compromised
  process can still do.
- **Zone parse, import and export review, group 2** (#247): `$GENERATE` amplification (a 350 KB file could ask for
  10^9 records), NUL bytes, presigned-row empty non-terminals dropped silently, tinydns IPv4 parsing, and the low
  items listed in the pull request.
- **Database layer review, group 3** (#249, #250): the store sweep and rename paths delete the registry element
  before they forget the entry, and a failed delete fails the pass; the PostgreSQL manifest page bounds its join; the
  loader's pipe errors and hand-over failure are reported; `--dump` no longer truncates a symbolic link's target or
  creates a 0666 temporary file.
- **Audit leftovers and hardening** (#180, #183): the unsigned-transfer warning for secondaries with `primary-settings`,
  the missing-proof report for signed zones, and the audit-hardening items of B1.
- **DNS Cookies (RFC 7873) for the ALIAS resolvers and forwarders** (#234, #238, #243): protection against off-path
  forging of upstream answers; `alias-max-refresh-time` caps how long a forged long TTL stays (default 1 h, was up to
  about 16 h for a TTL of 86400).
- **Backend and loader stay hostile-input boundaries**: zone images are the only way a database zone reaches the
  Backend and are validated (`zone_image_validate_ex()`, libFuzzer target, hostile-loader test, #194); the debug level
  and log records the Backend sends to the other processes are limited to appending to files the start-up
  configuration used (#179).
- **WebAdmin / API** (#187): private files are read once through a checked descriptor (TOCTOU), the unix socket is
  made 0660 under a umask, `--check` reports group API tokens and half-applied upgrades, `rate-reload` limits the
  reload endpoints per principal (default 6 a minute).
- **No secret at any debug level** (#179): `tests/run_log_secrets_test.sh` at `-d 99` searches every channel for TSIG
  keys, the control secret, `cookie-secret`, plugin arguments and a PostgreSQL password.
- **A forward zone relays only this server's cookies** (#238): the forwarder's cookies are removed from the reply
  because a client holding them could forge the next answers.
- **WebAdmin: a rollback of many RRsets no longer stalls the service** (review of 2026-12-11, R4-1 and R4-7): the
  conflicts of a rollback were matched to its RRsets with a search per expected RRset and per diff entry (n^3 steps for
  n RRsets; a rollback may restore 50,000), and the RRsets a refused change set names with a search per diff entry
  (n^2). Any principal with a grant could hold the one event loop for minutes with a rollback dry run (a rollback of
  4,000 RRsets: 104 s before, about 2 s now). Both now look the RRset up in a map made once per request.
- **An expired secondary is not transferred out when it is not answered from** (review of 2026-12-11, R2-1): the SOA EXPIRE
  check (RFC 1034 §4.3.5) was made for queries only, so a client that `allow-transfer` admits got the whole zone of an expired
  secondary by AXFR or IXFR over TCP (also an Extended AXFR, a catalog member) while every query for it got SERVFAIL + EDE 24. A
  transfer now follows the decision of a query (one function, `serve-stale` and `secondary-stale-max`): it is refused with SERVFAIL
  and EDE 24 (RFC 5936 §2.2: one error message, no records) once queries are, and made with EDE 3 in its first message while the stale
  data is served.
- **Control connections are capped** (review of 2026-12-11, R2-2): the control socket accepted any number of connections, and a client
  of the socket (root, the run user, an `allow-group` member with a restricted key) that kept them busy held descriptors up to
  `RLIMIT_NOFILE`, which the TCP clients, the broker's connections and the database loader share; at `EMFILE` the control thread spun on
  the socket. At most 64 control connections are open now (one more is closed at once, logged at most once a second), and at
  `EMFILE` / `ENFILE` the socket is paused for 10 ms as the TCP listeners are.
- **Forged NOTIFY answers no longer hold the control thread** (review of 2026-12-11, R2-9 and R2-10): every UDP datagram with QR=1 and
  opcode NOTIFY was handed to the control thread, which read them until none was left, so a flood of forged answers kept `karictl`, SIGHUP
  and the 1 s housekeeping waiting. A worker now drops such a datagram while no NOTIFY of this server waits for its answer, and the
  control thread takes at most 64 a wake-up. Router 0 reads the queue of outgoing NOTIFY messages at most as much a turn as any other of
  its queues (it read it to the end, ahead of the queries and the answers).
- **Signer: a locked database no longer stops the whole process** (review of 2026-12-11, R4-8): the SQLite3 connection of `karidns-signer` waited for a lock of
  another process (`karidns-zone apply` holds the write lock for a whole zone) with `busy_timeout = 10000` inside SQLite, which blocks the one thread of Node.js:
  for up to 10 s no timer ran and no signal (SIGTERM, SIGHUP) was handled. The signer now waits 50 ms at a time and the rest of the 10 s with timers in between, as the
  WebAdmin does since review round 3 (js-server#2); the helper (`retryBusy()`) moved to `node/lib/sqlite.js` and both use it. Nothing changes when the lock is free; a
  lock that is not let go within 10 s is the same error as before.
- **Loader: a database with `karidns_zone_state` but without `karidns_changes` picks up changes with the zone store** (review of 2026-12-11, round 2):
  the store protocol sent such a source with the version stamps of `karidns_zone_state`, which only the change log moves, so the Backend took every zone for
  unchanged: no auto reload, `karictl reload` or restart read a changed zone, not even after a serial bump (new and deleted zones were picked up), only
  `karictl reload <zone> force` did. Such a source is now listed as a plain PowerDNS source is, and the zones are compared by SOA serial with the store too, as with
  `store none` and as `karidns-dbloader(8)` documents: an edit that keeps the serial is still not picked up without the change log (with the store `karictl reload <zone> force`
  reads one zone, a reload of one zone without `force` compares the serial too; apply `db/karidns_ext.*.sql` for the change log). With `signer-wait` the pass of a start or of an auto batch holds the zones the signer's state says
  wait, and a held zone that such a pass names again is not written again in the store (`store.recon.signer.held` counted it at every pass).

### New features

- **`memory-limit auto;` and `memory-limit <N>%;`** in `database { }`: `auto` writes the default out (half of the RAM above
  256 MB, at least `64M`) and `<N>%` (1..100) is that share of the RAM the server sees (`hw.physmem`), rounded down to a MiB; both
  are in force with or without the zone store. A share below `64M` is raised to it, with a WARNING at the start and a
  `karicheck conf` warning (`conf.database.memory-pct`). The start line, the sizing lines, `karictl dbstatus` (`memory-limit=245M
  (25%)`) and `karicheck db` name the form, and the advice also gives its recommendation as a share of the RAM. An unset
  `memory-limit` is unchanged: the default with the store, no limit without it.
- **The zone store** (#185, #191, #193, #194, #195, #199, #201, #204, #206, #209, #211): database zones are answered
  from a mapped zone image store owned by the Backend, so the Backend's and the loader's memory are nearly independent
  of the number of zones (loader about 15 MB at 1M zones, was about 600 MB). Redo journal with group commit, fuzzy
  copy checkpoints, background cleaner, scrub (`store-scrub-interval`), hot list for fast restarts, MAP mode on UFS and
  COPY mode on ZFS, first fill without a journal (bulk fill), `fsync()` at every durability point, address space
  sized from the RAM (`store-max-zones`). `karictl store` shows it (schema 1 keys). New options: `store`,
  `store-mode`, `store-threads`, `store-hot-list`, `store-segment-size`, `store-max-zones`,
  `store-scrub-interval`.
- **Zone images** (#194): the loader sends every database zone as a frozen image (`ZONE_IMAGE`); the old streaming
  mode is removed.
- **Secondary zones in the store** (#203, #239, #240): `options { zone-store "<dir>" | none; }`, kept state and
  settings of the primaries, `[Zone] secondary-expired:` log lines, `karictl status` and `karictl store` counters.
- **Database zones in more places**: names are looked up during the first pass (#191); `signer-wait` works with the
  store (#237).
- **Threads**: `router-threads`, `worker-threads`, `udp-receive` (#220, #226, #227); worker to router replies are
  packed into few IPC datagrams (#230) and wait for a full queue instead of being dropped (#252).
- **Observability**: `karictl ipcstats` and `ipc.*` in `karictl stats` count every IPC / UDP drop (#224, #225);
  dnstap loss counters (#180); the debug level in force (`karidns -d`, `karictl trace` / `notrace`, `karidns.run`,
  63 debug messages, #179); reclaim and long-reader counters (#183); store, memory-advice and park diagnostics
  (#184, #195).
- **DNS Cookie client**: for forwarders and ALIAS resolvers (#234, #238),
  `alias-max-refresh-time` (#234).
- **WebAdmin** (#187, #188, #196): per-user idle sign-out (`PUT /auth/idle-timeout`), `--rotate-totp-key`,
  `rate-reload`, IDN names converted as dig does (`karidns-zone idn`, `GET /idn`), a refreshed look with a colour
  scheme choice (system / light / dark), links to ldns.jp.
- **Installation** (#181): `make install` / `uninstall` (`PREFIX`, `SYSCONFDIR`, `LIBEXECDIR`, `DESTDIR`), manual
  pages (11 pages) generated from the Markdown manuals by `make man`.
- **dnsqps** (#210, #228, #233, #236): a new multi-platform DNS load generator written from scratch (sendto, mmsg,
  AF_XDP, netmap; open and closed loop; agent / controller mode); manual `docs/dnsqps.md`. The netmap path binds
  its rings exclusively: a second dnsqps (sender or `--reflect`) on the same ring pair or VALE port is refused with
  `EBUSY` and a message, instead of sharing the receive ring and reading corrupted answers. The netmap reflector
  (`--reflect --io netmap`) no longer stops answering for good once its transmit ring was full at a high rate.
- **Linux aarch64 (arm64) packages of the client tools** (#369): the release workflow builds the rpm, deb and tar.gz of `dag` and `dnsqps` natively on GitHub's `ubuntu-24.04-arm` runner (as for x86_64, with the Rocky Linux 9 image of that architecture), and the CI job "Build & Smoke Test dag" runs there too.
- **dnsqps fixes** (#392): a lost answer no longer stops the sender (the 16-bit IDs of a socket were handed out in strict order, so one query that was never answered blocked the sender as soon as the IDs came round to it, 0.7 s at 90 kqps on one socket, and it sent nothing until the 5 s timeout: the default `-c 1` sent half of `-Q`, `-c 16` did not show it because its IDs last 16 times as long; a busy ID is skipped now); `--io=netmap` waits for the link of the NIC to come up after the open, so that the 2.5 s the driver's reset takes is not counted in `-l` (87.4 % of `-Q` was sent); a refused option value names the allowed range (`-c 192`: `1 to 64 sockets (source ports) per thread: -T threads times -c sockets in all`).
- **dnsqps TCP: waits sleep** (#401): the wait of a TCP worker for its next send slot (all three modes: `+tcp`, `+tcp +keepopen`, with `--pipeline`) is in nanoseconds (`ppoll`, Linux and FreeBSD) like the UDP path, and no longer a spin below 1 ms (macOS and Windows still spin under 1 ms): a thread at 10 kqps used a whole CPU (2.0 cores for `-T 2`), now 0.13 (the rate is the same: 10, 20, 50 and 80 kqps over TCP, 10 s each, sent exactly the rate on a quiet FreeBSD host, in all three modes); a partial write that ends in an error counts the queries whose bytes left as sent (they are given up as lost with the connection), not offered again.
- **dnsqps: DNS over TCP** (#396): `+tcp` / `+vc` send the queries over TCP (RFC 7766, RFC 1035 4.2.2): a connection per query, or with `+keepopen` connections that stay, `--pipeline N` queries outstanding on each; connect time is reported apart from the latency, with the connects, failures, resets and server closes; a lost server ends the run after one timeout; `--reflect ADDR:PORT +tcp` (`--reflect-close-after N`) and `--null-target +tcp` for the tests and the ceiling; the kernel-bypass paths stay UDP only and refuse `+tcp`; a libFuzzer harness for the stream assembler.
- **dnsqps: any number of sockets per thread** (#395): `-c` is no longer limited to 64 per thread; it is bound by the open-file limit (checked at the start, the error names the limit and the largest `-c` that fits) and, on the raw paths, by the source ports. A thread with more than 4 sockets finds the answers through epoll / kqueue / poll instead of trying every socket, the query-ID slots of a channel shrink with their number, and the expiry of lost queries runs once per millisecond: 1 to 4096 sockets per thread cost the same sending speed (Raspberry Pi 4B, `-T 1`: 94 to 97 kqps with 1 to 1024 sockets, 0.29 to 0.33 core at 15 kqps).
- **Coverage: no "mismatched data" warning** (#394): the SipHash self-test of the server cookie code moved from `main()` of `dns_server_core.c` into `init_server_cookie_secret()`, so the helpers of `dns_siphash.h` are used in every binary that links `dns_server_core.c` (llvm-cov reported 6 functions with mismatched data: `dns_server_core.c:dns_siphash_load_le64` in the unit-test binaries that have no `main()`); `docs/dnsqps.md` explains `net.core.rmem_max` on Linux.
- **dag on Windows: refused connections and socket errors** (#399): a refused TCP connect was waited for the whole timeout (Winsock reports a failed non-blocking connect in the except set of `select()`, not the write set); the reason of a socket failure was `strerror(errno)`, which Winsock does not set (the Winsock message is used); a refused UDP query (WSAECONNRESET) and a TCP read timeout (WSAETIMEDOUT) were not recognised.
- **dnsqps installed** (#368): `make install` puts `dnsqps`, `dnsqps(1)` and `docs/dnsqps.md` where `dag` goes (`install-dag`, `install-man-dag`, `install-docs-dag`), so the FreeBSD package and the dag packages of Linux (deb, rpm, tar.gz), macOS (dmg, tar.gz), Windows (zip) and Homebrew ship it; the Linux packages are built without the AF_XDP path (no libxdp or libbpf dependency).
- **Windows builds on MSYS2 UCRT64** (CI and the release workflow): `dag.exe` and `dnsqps.exe` are built with the `mingw-w64-ucrt-x86_64-*` packages, as the MINGW64 environment of MSYS2 is deprecated (#377).

### Bug fixes

- **Loader: `signer-wait no` releases the zones that wait for the signer at once** (review of 2026-12-11, R1-1): after `karictl reconfig` changed only
  `signer-wait yes` to `no`, the loader saw no change of the database sources and made no pass, so the zones it held for the signer stayed on the list of waiting zones
  and the Backend went on serving their old signed versions until something in the database changed again (`karictl dbstatus` still said they wait, and the
  "stuck" warning followed an hour later). Operators now see `signer-wait is no now: reading the N zone(s) that waited for karidns-signer` in the log, the held zones are read as
  they are in the database, and the list is empty. The other settings that `cfg_load_equal()` leaves out (`auto-reload`, `poll-interval`, `coalesce`, the server id, the thread
  count, `bulk-threshold`, directory-only mode) are read from the current configuration by every pass and hold no state of the old value; `signer-wait no` to `yes` needs no pass
  (zones that change afterwards are held as a change arrives).
- **One rule for the signer's metadata, the apex SOA and the end of the change log in every copy** (review of 2026-12-11, R1-9, R1-10, R5-1, R5-2):
  - R1-10: a zone is the signer's when it has the metadata `X-KARIDNS-SIGNER` with the kind in any case and the value exactly `1`. The loader also took ` 1 ` (blanks around
    the value), which the signer, the WebAdmin and `karidns-zone` never read as the signer's, so the loader held such a zone for the signer for ever; the SQLite3 side of
    the signer and the view `karidns_signer_monitor` (both databases) took only the kind in upper case. A zone that has a value with blanks is no longer held. **Schema:** the view
    `karidns_signer_monitor` is made again by `db/karidns_ext.sqlite3.sql` / `db/karidns_ext.pgsql.sql` (apply it again; without it the view keeps the old kind rule and the
    other parts work).
  - R1-9: the WebAdmin read the serial of a zone (`serial` of the zone list and of `GET .../zones/{zone}`, and so `waiting_for_signer`) from the first SOA row by id, disabled or not and
    of any name. It is now the enabled SOA at the apex, as the loader and the signer read it; a zone without one has no serial.
  - R5-1, R5-2: the SQLite3 `changes_since()` of the loader and `changesSince()` of the signer reported no gap when nothing followed the cursor and the log had been emptied (or
    belonged to another database), so the zones changed meanwhile were not looked at before the next change. They report the gap as `changes_page()` did (the signer scans all
    zones once, and its cursor goes down to the end of the log). PostgreSQL keeps its documented heuristic (a pruned log is seen by its first seq; an emptied log is not).
- **Loader: releasing many held zones is linear** (review of 2026-12-11, R1-2): the list of the zones that wait for the signer is an array in the order of the domain ids, and
  the loader moved its tail for every zone it let go. A mass release (a reload of everything, `signer-wait no`, or a signer that finished 100,000 zones) in the order of the ids moved about
  160 GB on the thread of the loader, which serves no reload meanwhile. A zone let go is now marked and the list is compacted once (at the latest when half of it is marked, and
  before anything reads the list), so the cost is linear (100,000 zones: milliseconds).
- **A DB secondary that queries asked for stopped refreshing under `memory-limit`** (#460): the flag that put a zone in the control
  thread's tick list had the bit of the flag that marks a zone a background fetch brought (`BGLOAD`). The cache manager drops that mark when queries ask for the
  zone, and for a database secondary this dropped the tick: the next full rebuild of the list (a primary of the view replaced by a new version) left it out, and the
  zone had no refresh, retry, EXPIRE (RFC 1035 section 3.3.13) or NOTIFY handling until the loader committed it again. A primary marked `BGLOAD` entered the list
  instead, and a secondary read as `BGLOAD` was offered to the eviction first. The list is now made from the kind of the zone (a secondary or a catalog member), the
  tick flag is gone, and a build-time check makes sure no two flags of an element share a bit. A primary that was out of memory and comes back as a secondary (its
  type changed in the database meanwhile) now enters the list at the next delta; before, it waited for some later full rebuild.
- **A database primary that was not in memory stopped answering when it became a secondary** (#462): with the zone store, a zone whose `domains.type` changed from
  NATIVE / MASTER to SLAVE while it was only in the store was REFUSED (or got the NXDOMAIN of a zone above it) until the loader had sent its new settings, and was not
  answered after that until its first transfer; with the masters down that had no end, also after a restart. The zone now goes on answering with its data as a primary until the
  secondary has a copy of it, and the secondary answers with that copy until its first transfer, also after a restart, and also when a write of the zone store failed on the way.
  Settings that cannot be used (no masters, an unknown key) leave the zone the primary it was; they are asked for again when the configuration or the zone changes, not all the
  time. With the change log, settings that arrive after the type was changed back, or after the zone was deleted, no longer make a secondary (without it the loader's next pass
  puts that right).
- **A database secondary that became a primary had no data after a restart without the database** (#462): with the zone store, a zone whose `domains.type` changed from SLAVE
  to NATIVE / MASTER lost its stored copy at a restart that came before the new records were read, and the new records were kept in memory only, so a restart with the database
  down had no data either. The copy now answers until the primary's records are in the store, and they are stored like those of any other primary.
- **A new version of a database zone that the zone store could not write was never written again** (#462): after a write error or on a full store the version was served from
  memory, but it got into the store only when the zone changed again or after a restart, and a restart before that answered with the older data. It is written again now from memory,
  without the loader, after 1 to 60 seconds and as soon as a full store has room. At most 4096 zones wait so; any more are read from the database again once a write works. A zone that
  waits and has an older version in the store is not taken out of memory, whatever `memory-limit` says. Until then one WARNING a minute at most says how many zones wait and why, and a NOTICE says when none
  does any more. The stored copy of a secondary that became a primary is kept until the primary is in the store, also when a transfer of the old secondary ends after the change (it
  was deleted then). When there was no memory to register the new primary after the store had taken it, the old secondary went on answering until a restart; it is replaced a second later.
- **A changed database zone could keep its old data until it changed again** (#462): a zone was not asked for again when the loader was too busy or did not answer in time after
  the Backend had gone through all changed zones, when the zone changed once more while its settings as a secondary were on their way, or when its settings were refused and the
  configuration was put right afterwards. Failed reads are now made again after one second and then at longer intervals up to a minute; refused settings are asked for again when the
  configuration or the zone changes, and so is, with the zone store, a version that was over a limit of the configuration (`max-records`, `max-zone-records`, ...); before, a higher limit had no
  effect on it until the zone changed. It is asked for once more when the loader has read the new configuration, which it does after the load in hand. A secondary that was deleted from the database while its settings were on their way no longer comes back, the root zone included.
- **An answer of the loader could be used for a zone that is of the other kind by now** (#462): with the zone store, the records of a primary that were on their way when the zone became a
  secondary (or the other way round) were taken when the version stamp was the same, as it always is in a database without version stamps. An answer is now used only while the zone is still of the
  kind, and of the version, that it was asked for.
- **A new version of a database zone could be installed into a zone that was deleted at that moment** (#462): the memory of the zone could be freed while it was still written to. It is held now.
- **A full zone store threw away the stored version of a zone that changed** (#462): when there was no room for the new version, the old one was released, and after a restart without the
  database the zone had no data. The stored version is kept now until the new one is stored. Until there is room, a zone that is in memory answers with the new version and stays in
  memory, also above `memory-limit`; a zone that is not in memory answers with the stored version (before, it was read from the database).
- **With a full zone store the secondary zones of the database were never served, and changes could be lost** (#462): the rule is now: while the zone store has no room, changes of the
  database are not taken, every zone goes on answering with what it has, and when there is room again the server catches up by itself. `SLAVE` and `CONSUMER` zones, which live in memory
  and need no room, are served meanwhile, also after a restart (before, every query for them was REFUSED). A zone whose record could not be changed (its kind, a new or a deleted zone)
  stays as it is until there is room, and the loader sends the change again; before, it went past it, and the change was not seen before the next reload or restart.
- **A full zone store is seen in syslog all the time** (#462): an ERROR when it begins and every ten minutes while it lasts, also when nothing is refused, and a NOTICE when there is room
  again. The lines about single entries and batches that could not be recorded come at most every ten minutes meanwhile.
- **A record of the zone store could go on saying that its data is old** (#462): when the new version of a zone was the one that is stored already and the write that says so failed,
  it was taken for done and not made again before a restart. A first fill also looked for an old copy of every new zone in a store that has no copies.
- **An old stored copy of a database zone could come back** (#462): when a zone had been a secondary, then a primary, and became a secondary again, and the stored copy of its first time as
  a secondary had not been deleted (the delete had failed, or had not been made yet), a restart, or a primary over the limits of a secondary, could bring that older data back. The
  copy is now deleted before the change is made, and a delete that failed is made again. When no copies of secondaries can be stored at all, the record of the zone keeps the data it had
  as a primary, and a restart answers with it.
- **The store's errors hid each other in the log** (#462): one line a minute was said for all kinds of failed writes together, and it ended with "the zone is served from memory" also for
  deletes and cursors. Images, records, and deletes with cursors now have a line a minute each.
- **A database that could not be read for a moment left zones refused for good** (#462): with the zone store, a restart of PostgreSQL or a locked SQLite3 file during a first
  fill or a mass change marked every zone that was being read as refused by the database, on disk: it was not asked for again when the database was back, nor after a
  restart, until the zone changed or was reloaded by name. An error of the database is now told apart from what the database says of a zone (`KDB1`: HELLO feature 0x80,
  `CONFIG` tag 12, `ZONE_FAILED` tag 6). Such zones are asked for again by themselves; while the database of a view is away its wanted zones are not tried one after the
  other, and the log has one WARNING and one NOTICE when it is back. The loader logs one line in ten seconds for the errors of its fetch workers.
  A database that gives no answer at all (a PostgreSQL host that lost its power) counts as away too, after two minutes in which nothing came from the loader,
  or ten in which the loader answered for other views only.
  A row with a cell that is no value (SQLite3: a text in `ttl`, a NUL byte) refuses its own zone only: before, it could keep the zones that were read together with it from being read.
- **One bad cell in the database stopped every change of a view** (#462): the tables that the loader reads for many zones at once (`domains`, `domainmetadata`, `karidns_zone_state`,
  `karidns_domain_views`, `karidns_changes`, and with `store none` and `--dump` all of them) were given up at the first cell that is no value (a NUL byte, a text in an integer column). No
  zone of the view got its changes until that cell was repaired, and no command said so. Such a cell now costs its own zone: it is refused with the table, the row and the column and goes on
  with the data it had, and the others are changed, added and deleted as ever. No zone is taken for deleted because its row cannot be read: while a zone has a name that cannot be read, a
  listing of every zone deletes nothing. The same holds for `karictl reload <zone>`: a zone whose name cannot be read was deleted by a reload of it by name when the loader had not met that name
  before. The log names the view, the table, the row and the column of each refused zone once (at most 20 in ten seconds, and the number of the others); before, one line in ten seconds was written for all.
  The same holds for a zone that is refused for anything else (no SOA, a limit, a profile that cannot be used): it had a line at every read.
- **A database zone with more than 32 rows in `karidns_domain_views` was refused** (#462): the loader asks for the whole mapping now.
- **A reload request for a zone that is refused kept the requests after it waiting** (#462): with PostgreSQL, a row of `karidns_reload_requests` for a zone that the loader refuses counted as a
  database that cannot be read, and was made again at every poll. The refusal is the answer now.
- **`karictl reload <zone>` said `unchanged` for a database zone that was refused** (#462): with the zone store, a zone whose version the server had refused (a bad row, no SOA, a limit, the
  settings of a secondary) was not read when it was reloaded by name without `force` and had not changed in the database, and the answer was `OK ... unchanged` or `not in the database`. It
  is read again now: the answer gives the reason, and a version that is good by now is taken. A zone that the loader has been reading for longer than 30 seconds is answered at once.
  A secondary whose settings the loader refuses is counted in `store.zones.rejected` like any other refused zone now.
- **The zone store could stay without its journal after a first fill** (#462): the first fill of an empty store keeps no journal until every view has been listed completely. When a listing
  was not complete (the database failed in the middle and stayed away, or the name of a zone cannot be read) the store went on without one for as long as that lasted, and a crash lost what
  had come since the last bulk checkpoint (it was read from the database again). Now the fill ends a minute after such a listing, or when the zones that it listed are stored.
  The same with two views when the database of one cannot be opened at all.
  The same for a small database with a zone that is refused: its first fill did not end before something else changed.
- **A database zone that takes longer than 30 seconds to read was never served** (#462): the server gave the request up, threw the zone away when it came and asked for it again, for
  ever, and a first fill did not end. A body is waited for now as long as the loader works on it, for 20 minutes at the most; the queries keep their own time (`park-timeout`).
- **A new zone that the store could not take stayed in memory whatever `memory-limit` said** (#462): with a disk that fails, or one so full that not even the record of a zone can be written, every
  zone that was read stayed in memory, and once they filled `memory-limit` a query for any other zone waited until its time was over. Only a zone of which the store has an older version stays
  until its version is written; any other can leave as a stored one does, and is read from the database again: by its next query, when the database changes it, or once the store can write. That
  version is written to the store when it comes, and is not kept in memory for a later write. While no write works only one of these zones is tried, after 1, 2, 4 and then every 5 minutes: a
  database larger than `memory-limit` is not read in full again and again for a bad disk.
- **Queries for zones out of memory could wait in vain when pinned zones had changed** (#462): the zones that have to stay in memory (`cache pin`, a dynamic update, a new version that the store
  could not take) move the line up above which no zone is read for a query, but their differences for IXFR, which stay with them and can be larger than a small zone, were not counted, nor were
  the zones that a failing store had never had in memory before. With enough of them no other zone was read any more.
- **Queries for zones out of memory waited in vain when the secondary zones of the database filled `memory-limit`** (#462), with and without the zone store: secondary and catalog zones of the database
  never leave memory, but were not among the zones that move that line up; nor were zones that a zone of `karidns.conf` or a catalog member hides, and, without the store, zones of a view that the
  configuration has no more and the IXFR differences of zones that a dynamic update changed. All of them are counted now, at every transfer. The warning about zones that alone exceed `memory-limit` says
  how much is secondary zones, and the `cache:` line of `karictl dbstatus` has `secondary=` (a part of `pinned=`).
- **NOTIFY for a zone while the zone store cannot write** (#462): when the disk took not even the record of a changed zone, each time the zone was read from the database again its secondaries were sent a
  NOTIFY for the same version; they are told once for each version now (with more than 32,768 such zones at a time a version can be announced again). A changed zone that was out of memory and whose new version could not be stored sent none at all; it does now.
- **The zone store could stay without its journal long after a first fill whose listing is never complete** (#462; a zone whose name cannot be read, in a database that is written all the time): the store
  looked once a second whether the fill was over, and when the listings followed each other in step with that, each look found one running. It looks ten times a second in that state now.
- **A NOTIFY was sent for a zone that had not changed** (#462): with the zone store, a zone whose first read was made for a query, before the first fill had brought it, was taken for one that
  had changed when the listing of the database did not tell its serial.
- **A database zone could stay without an answer after a reconfiguration that stopped hiding it** (#462): a `zone { }` of `karidns.conf` hides the database zone of the same
  name. Whether it does was looked up before the lock of the zone directory was taken, so a zone whose new version, or whose read from the zone store, came in while
  `karictl reconfig` removed the block was registered as hidden by a block that was gone: it was in memory, and no query found it until the zone changed again or the zone
  directory was built anew. The other way round, a zone of the store was counted as served although the block hid it. From the moment a new configuration is in force to the end of
  the reading of its zone files a database zone that it hides is now served as before, also when that work fails; before, a version that came in then took it out of service.
- **A query could find no zone at the moment a database primary became a secondary** (#461): with the zone store, a primary that is in memory and whose type changes in
  the database (`MASTER` to `SLAVE`, or to a catalog consumer) is replaced by a new element. A lookup asks the index of the heap zones first and the zones of the store after it,
  and the old element left the second place right after the new one was published in the first. A query between the two steps found the zone in neither, and got no answer or
  REFUSED (once per change, for a query that was under way at that instant; a reconfiguration at the same time had the same gap). The old element now stays until the queries
  that were under way are over. A zone that is deleted meanwhile still goes at once. The lookup itself is unchanged.
- **The ERROR line of a quarantined store could be missing** (#460): when the store of the secondaries' copies is damaged at the start (it is moved aside and
  made again), the server logs how many secondary zones start without their copy. The count was read after the restore thread had started, and that thread
  could clear the marks first (on an empty store it takes a millisecond): the line said nothing. It is counted before the thread starts.
- **Siblings of the 0.7 review round 3 (PRs 448 to 453)**:
  - The singleton rule (one CNAME, DNAME or RESINFO RR for a name) compared the `$LOCATION-TAG` / `$ECS-SUBNET-TAG` names of two RRs with `strcmp()`, while a query,
    the zone image and the lint match a tag without regard to case: `foo` and `FOO` are one tag there, so two different CNAMEs under them were two classes and the zone was
    accepted. They are one class here too and the zone is refused (RFC 1034 section 3.6.2, RFC 6672 section 2.4). The rule now asks `dns_record_same_visibility()`, as the
    lint and the zone text do: two CNAMEs that differ only in the tinydns countdown (`Cwww.example:old.example.:0:<ttd>` and `Cwww.example:new.example.::<ttd>`, the
    cutover of one time stamp) are two classes and stay allowed; a zone that had them was refused before.
  - `dbreg_store_image_lost()` read the name of the zone for its log line after the detach had retired the element, which frees it at once when no retire node can be made
    (the same defect as PR 453 B1 in `store_unhide_locked()`); the name is copied first. Every other caller of the detach, drop and retire functions of
    `dns_snapshot_rcu.c` was read for a use of the element after the call: no other one.
  - A control client that writes `AUTH ...` and its command and then closes its sending side (`shutdown(SHUT_WR)`) is answered: kqueue reports `EV_EOF` together with
    the bytes that are still in the receive buffer, and the control thread closed the connection at once without reading them (the same defect as the TCP worker of
    PR 451, RFC 9293 section 3.6). The buffer is read and its lines are handled, then the connection is closed; a reset still closes at once. A client that waits
    for a `reload <zone>` of a database zone (parked until the loader answers) is still cancelled when its peer closes, a half-close included: `karictl` waits for the
    answer and never half-closes. A client whose challenge, `OK` or refusal cannot be sent within the reply time is dropped, so one that never reads cannot hold the control thread for
    that time with each line it writes.
  - WebAdmin: an entry of `X-Forwarded-For` with a port (`203.0.113.5:54321`, `[2001:db8::1]:54321`, `[2001:db8::1%eth0]:443`) is the address without it, for the
    proxies that are skipped and for the client. Before, such an entry was compared as text: a proxy written with its port was taken for the client, and a client that
    came with a new source port each time had a new rate-limit bucket each time. A bare IPv6 address is never cut at its last group; a port that is no number from 1 to
    65535 leaves the entry as it was written (it is no address and equals no proxy), and so do brackets around an IPv4 address (`[192.0.2.1]:80`) and a zone id that is not at
    the end of the address (`2001:db8::1%x:99999`); a zone id at the end (`2001:db8::1%eth0`, bare or in brackets) is dropped.
  - `docs/karidns-zone.md` described the privileges of the PostgreSQL writer role as before 0.7 (`INSERT, DELETE` on `karidns_changes` and `karidns_reload_requests`); the
    role has `SELECT` only on the change log, `INSERT (zone, force)` on `karidns_reload_requests`, the zone version tables and `MAINTAIN` on `records` (PostgreSQL 17+).
  - Tests: `test_dag_format` no longer leaks 196,704 bytes (three arena blocks of `g_dag_arena`) under LeakSanitizer on Linux; the test used the arena that `dag`'s
    `main()` initialises once for a process.

- **Server core, query engine, secondary store and database drivers (0.7 review round 3)**:
  - A TCP query to a program or forward zone no longer allocates a 64 KiB buffer for each query: the buffers of the asynchronous threads are taken once,
    by `init_async_io_pool()` before the threads start. When one cannot be allocated the start fails like a thread that cannot start (the Backend
    exits with a log line): no thread is left that closes every TCP query it gets.
  - A client that sends its queries and then closes its sending side (`shutdown(SHUT_WR)`) gets its answers: the worker closed the connection on
    `EV_EOF` before it had read the queries already in the receive buffer (RFC 1035 section 4.2.2, RFC 7766 section 6.2.1.1). A reset still closes at once.
  - An answer that reads another zone of the view (the target of a CNAME, a DNAME or a wildcard CNAME, and the glue of a delegation, an MX, an SRV or an
    NS target) from a secondary whose SOA EXPIRE has passed no longer serves it (RFC 1034 section 4.3.5, RFC 1035 section 3.3.13), and no glue comes
    from it. A chain into it stops at the expired zone and gives, as BIND 9.20.31 does (measured with a primary's CNAME, CNAME chain, DNAME and CNAME to a
    missing name, `recursion yes` and `no`), the chain up to there with NOERROR and no EDE to a query with RD=0 (a resolver asking an authoritative server: the
    live CNAME is not hidden by another zone's expiry, RFC 1034 section 4.3.2 step 3a), and SERVFAIL to a query with RD=1 (here with EDE 24, RFC 8914 section 4.25,
    as a query for that zone gets; carrying nothing of the routed zone's stale answer: no EDE 3, no count). With `serve-stale yes` (until
    `secondary-stale-max`) its data is used as before and the answer carries EDE 3 (RFC 8767 section 4, RFC 8914 section 4.4), which the routed zone's own stale
    answer had and these did not (also when only part of the glue fitted: the address that is in the answer is stale data), and it does not stay on a SERVFAIL.
  - The RRL slip response of a relayed answer (forward or program zone) whose question section is malformed is the 12-octet header with TC=1 and no
    counts; the whole relayed payload used to go out after the counts.
  - A question for NSEC or RRSIG at a name a wildcard CNAME expands is answered with the wildcard's own NSEC / RRSIG RRset (owner: the QNAME) and the CNAME is not
    followed, as at an existing name and as BIND 9.20 answers (RFC 4592 section 3.3.3, RFC 4035 section 2.5, RFC 2181 section 10.1). The answer used to depend
    on the order of the records (the CNAME followed, or the NSEC and the CNAME's target mixed).
  - The garbage collection of the secondaries' copies in the zone store, put off for a catalog consumer when the snapshot was rebuilt while its pass ran, is
    asked again (paced: 100 ms for eight tries, then once a second) for as long as rebuilds keep coming; it gave up after eight tries, and copies of zones that
    were gone stayed in the store until the next reload. A snapshot that is not a rebuild (a database delta, which cannot change a catalog's members) no
    longer puts it off: under a stream of database changes every pass found another snapshot and the GC never ran (`g_zone_db_rebuild_gen`).
  - A `records.disabled` that is NULL is a disabled row in the signer's wait rule too (`karidns-dbloader` and the zone joins read it so): a second SOA row
    of another serial with a NULL `disabled` made the zone wait for the signer for good. `dns_db_sqlite3.c`, `dns_db_pgsql.c`, `signer/lib/db_sqlite.js` and
    `signer/lib/db_pg.js`.
- **Configuration, zone parsing and import (0.7 review round 3, PR 3)**:
  - `match-clients`, `allow-transfer` and `allow-update`: a negated element inside a nested list or a named `acl` that is followed by another element
    (`match-clients { lan; any; }` with `!192.0.2.9` in `lan`) makes the list `flat_narrower`, so the view is chosen by the list itself
    (`aml_match()`: a negative match in a nested list is no match, `lib/dns/acl.c`) and not by the flat list, which denied the address first. A nested
    list with nothing after it is the same in both and keeps the flat list. The flat list of such a list only denies more than BIND does, so it is
    not `flat_inexact`: `allow-transfer` keeps it in the settings a secondary gets (no `none`), the settings text of a database zone is accepted, and an
    `acl` like that can be used in `ecs-trusted-resolvers` and `acl-ceiling`. Only what the flat list would allow too much (a negated key, an `any` or a
    negated element inside a negated list) is `flat_inexact`, as before.
  - A second `rate-limit { }` block in a scope starts from the defaults for every field (`early-drop` stayed from the first block).
  - `karicheck`: a SOA in the RFC 3597 `\#` form that gives the default TTL is no longer counted as a record without a TTL (`no_ttl_count`); the catalog
    zone check reads the `version` TXT of a `\#` record from its octets; the NSEC type bitmap check holds every type of an owner (it cut them at 256).
  - `karidns-zone import --signer`: the message of a concurrent change found by the COMMIT or the read of the zone generation names the zone (it was `Zone ''`).
  - The singleton check (CNAME, DNAME, RESINFO) of `zone_image_check_policy()` and `validate_zone_singletons()` compares each RR once with the first of
    its class instead of every pair: 1024 RRs of one owner whose RDATA overlap in the image made 3e10 octet comparisons, and an inbound transfer of any
    number of identical CNAMEs n(n-1)/2 comparisons of two canonical RDATAs. The table is sized for the RRs of the owner (an owner with two CNAMEs does not
    clear 4 KiB), and its hash starts from a number drawn once per process, so a loader cannot choose RRs that collide.
- **WebAdmin server and signer (0.7 review round 3, PR 5)**:
  - `GET /audit` on PostgreSQL: the page after the first was a 500 (the cursor's time was bound to a parameter that no part of the statement uses, and PostgreSQL
    gives such a parameter no type: 42P18). The test that fixed the statement with the gap in it is corrected, and the integration run follows `next_cursor`.
  - SQLite3: a write that finds the write lock taken by another process (`karidns-zone apply` holds one for a whole zone) no longer stops the process for up
    to 5 s: SQLite waits 50 ms at most, and the transaction tries again every 5 to 100 ms from a timer until `busyMs` (5 s) is over. The waiting write gives up its
    place in the queue of the connection between the tries, so the reads (the authentication of every request, the health check) and the timers go on. A COMMIT
    that finds a reader of another process (the auth file keeps the rollback journal) is tried again the same way, with the transaction kept open.
  - Bad credentials: a client (an IPv4 address, an IPv6 /64) that has used the tokens of `rate-login` is refused with 429 before the database is asked; good
    credentials take no token, and a session or token that worked in the last minute (1024 are remembered) still goes on to the database, so a flood of made-up
    cookies from a shared address does not lock out the users of that address. The database still decides: a refusal there takes a token.
  - A session is judged against `require-totp` and the principal's grants at every request by what that session did (`sessions.mfa_ok`: see the upgrade notes), not by
    what the account has now; a password change replaces the session and keeps its `mfa_ok`; a TOTP confirmation ends the user's other sessions.
  - `trusted-proxy`: canonical addresses at the start and in the comparison (`2001:DB8::1`, leading zeros, `::ffff:192.0.2.1`), so a proxy written in another
    form than the kernel shows no longer makes every client the proxy's address. A new `scrypt-ln` at SIGHUP gives a new dummy hash, as a restart does. The hashes
    that are stored keep the cost they were made with until the password is changed, so for a while the time of an unknown name differs from that of a known one
    (as it does after a restart); this is not made equal.
  - Metadata writes and DNSSEC key requests read the zone and write in one transaction under the zone's lock (a zone deleted meanwhile is a 404, not a 500 or
    a row of a zone that is gone). The list of versions reads one row more than it judges (2000) and says so when the window was longer: a window whose first
    2000 rows are the signer's serial updates is a marker (`basis: "generation"`), no longer "nothing happened". The GUI shows a count that was cut as `2000+`.
  - `countUnder` (max_rr) and the DNSKEY/DS listing take `disabled = false` (`= 0` on SQLite), as the loader does: a record with `disabled` NULL is not served,
    so it is neither counted nor shown as a key.
  - Signer: every file of the work directory but the zone files of a run (`export.zone`, `in.zone`, `out.zone`) and the DS sets (`dsset-*`) is overwritten before
    it is unlinked (the zone files were zeroed and flushed too, hundreds of MB for a big zone), so the temporary key file of a `dnssec-keygen` killed by the
    timeout is wiped too; the work directory of a dead signer whose pid a live process has got is wiped at the start when it is our own pid or nothing was written
    in it for twice `timeout` and an hour; a changed `log` at SIGHUP is kept as it is with the usual warning (the logger is made once); the key text is not
    zeroed in memory on purpose (see the note in `signer/lib/keys.js`).
- **WebAdmin screens and API preconditions (0.7 review round 3, PR 6)**:
  - Rollback, `apply-template` and `import` take an optional `expect_version` (the newest version of the zone that the preview saw; the dry run answers it as
    `head_version`, 0 for a zone with no version). A version made between the preview and the commit is a 409 `version-changed` and nothing is written: the commit used to
    fold whatever was the head at that moment, so it undid a version nobody had looked at. The check runs in every round under the zone's lock, after the history was read;
    the head is read with the zone's generation in one statement and the round starts again when the check run saw another generation (a writer of another process that
    committed between the two reads: the lock covers one process only). The GUI always sends it for a commit that follows a preview; a client that leaves it out gets the old behaviour.
  - `apply-template` and the creation of a zone from a template answer `template_revision` in the dry run and take an optional `expect_template_revision`: a template saved
    since the preview is a 409 `revision-changed` and nothing is written (the template used to be read again at the commit, so records the preview never showed were written).
  - `PATCH /templates/{id}` takes an optional `expect_revision`: a template saved by somebody else since it was read is a 409 `revision-changed` (checked before the
    karicheck run and again by the `UPDATE` itself), so two editors no longer overwrite each other unseen. The form sends the revision it read. No schema change (the column
    `revision` was there).
  - Sign-in dialog: a sign-in of the same person in another tab now closes an open dialog of a 401 as a sign-in (the read that got the 401 is made again; its "Cancel"
    used to sign this tab out); a 401 that comes after this tab
    signed out, after "Cancel", or after another tab signed out no longer opens a sign-in dialog over the sign-in screen (the reload poll, `/version`, the IDN hint).
  - A zone file read into the box of an import or of a new zone makes a preview that was asked for, or was in flight, stale (Commit used to import text the preview never
    saw); a file that is read after the screen was left, or after another file was chosen, changes nothing; choosing a file makes the preview stale at once, so a slow or
    refused file leaves no Commit for the old text. The kind of a new zone makes the preview stale too. A commit refused as out of date (`version-changed`,
    `revision-changed`) clears the diff of the old preview.
  - Lists without a pager (the grants of a zone and of a principal, record policies, tokens, the templates of the selects) read every page, up to 5000 items, and say
    so when they are cut (also the selects of templates and of policies): the 101st grant used to be neither shown nor removable. A list that is not a list, or that
    repeats its cursor, is a `bad-response`, and a screen that was left stops paging. Texts for the new codes and the notice are in English and Japanese.
- **dag, dnsqps and karidns-zone fixes (0.7 review round 3)**:
  - `dag --hex`: the packet is sent as given, and what dag expects of the answer now follows it: the dig defaults (EDNS, a random client
    COOKIE) and `+cookie` no longer apply, so an answer that echoes the COOKIE of the packet is taken (over UDP it was dropped as a
    "Client COOKIE mismatch" until the timeout; over TCP it was marked `(bad)`), `+qr` shows the packet's own OPT record (none without
    one), and a BADCOOKIE or BADVERS answer is shown instead of retried with a query built from the name (`. NS`) (RFC 7873 section 5.3).
    With `+trace` / `+nssearch` only the `--hex` exchange takes its expectations from the packet: the queries built from
    names (the priming query of `+trace`, the NS query of `+nssearch`) keep EDNS and the client COOKIE. The header flags and `-y` still apply to the packet.
  - `dag`: text fields of an answer are escaped as dig 9.20 escapes them in every style (`+short`, `+multiline`, `+yaml`): the URI target
    and the DOA media type as character-strings (they were printed raw, or with `?`), the SVCB / HTTPS `alpn` ids with `\\,`, `\\\\`,
    `\"` and `\DDD`; a CAA tag that is not letters and digits (RFC 8659 section 4.1, refused by dig) is shown in the generic `\#` form.
    The EDE EXTRA-TEXT prints control bytes and a NUL as `.` (as dig) and the whole text (a NUL ended it), in text and YAML. A control
    byte that reaches a YAML single-quoted scalar is written `\DDD` (it broke the document). In YAML a C1 control character (U+0080..U+009F)
    of the EDE text is written `\uXXXX` and a surrogate or U+FFFE / U+FFFF as `.` per octet (YAML 1.2 c-printable: a raw one made the
    document invalid); the text mode prints them as dig does. A response that cannot be kept (out of memory) is now said once.
  - `dag`: a zone transfer keeps one copy of each message of its own length, not a 64 KiB array per message (4096 messages took 270 MB;
    2000 messages: maxrss 282 MB before, 10 MB after).
  - `dag --replay`: a UDP answer larger than the 4096-octet buffer counts as failed with a warning, as over TCP and TLS (POSIX: MSG_TRUNC);
    it was compared cut.
  - `dnsqps --agents`: the sums of nanoseconds and octets of an agent's progress and result (latency, connect time, bytes) take any 64-bit
    value and are added up saturating; a long run (2 Mqps at 2 ms passes 2^58 ns in about 20 hours) failed the agent and the run (exit 3).
    The I/O path name of a result must be `[a-z0-9_-]`, and the reason of an agent's `ERR` is printed with every byte other than printable
    ASCII as `?` (an agent could send escape sequences to the controller's terminal).
  - `karidns-zone`: an input of exactly 64 MiB (`render`, `apply`, standard input) is read; it was refused as too large.
- **WebAdmin server and UI fixes (0.7 review round 2)**:
  - `webadmin/lib/app.js`: `App.dummyHash()` now clears `this.dummy` if the scrypt hash promise rejects instead of caching a rejected 503 promise forever.
  - `webadmin/lib/config.js`: `parseConfig()` checks `Object.hasOwn(table, key)` so inherited prototype property names (e.g. `constructor = x`) are rejected as unknown options; `rate-login`, `rate-api` and `rate-write` now require a positive integer (`>= 1`) instead of accepting `0` (`Retry-After: Infinity`).
  - `webadmin/ui/js/views/change.js`: `changeFlow` tracks an invalidation generation counter so a dry-run preview in flight when input changes cannot enable Commit for never-previewed content.
  - `webadmin/ui/js/views/draftpanel.js`: `onCommitted` removes only the entries snapshot-sent in the commit (and unmodified since), preserving entries added or edited while the commit was in flight.
  - `webadmin/ui/js/views/editor.js`: adding an RRset that already exists in the draft preserves its existing `expect` precondition and `before` state instead of replacing it with an empty-precondition `addEntry`.
  - `webadmin/ui/js/views/totp.js`: OIDC TOTP `verify()` now runs `finish(done)` (`session.replaced(done)` with a retry button) outside the `POST /auth/totp` try/catch block, matching `enroll()`.
  - `webadmin/ui/js/adminlib.js`: `datasetOfRow()` returns `null` unless the schema uniquely matches exactly one dataset.
  - `webadmin/ui/js/session.js`: BroadcastChannel `login` messages are now handled even when the tab is already `'in'`, reloading `/auth/me` and clearing drafts (`logout` + `other-tab-login`) if another tab signed in as a different user.
- **FreeBSD rc.d scripts and signer sample config fixes (0.7 review round 2)**:
  - `packaging/freebsd/rc.d/karidns_signer`: `karidns_signer_mounted()` now normalizes trailing and repeated slashes in `work-dir` before matching `mount -p` so tmpfs mounts are always detected and unmounted cleanly.
  - `packaging/freebsd/rc.d/karidns`: `karidns_reload()` now falls back to the hardened SIGHUP path when `karictl reload` fails (e.g. when `control-channel` is not configured).
  - `karidns-signer.conf.sample`: updated the commented `karictl-socket` path to `/var/run/karidns/control.sock` to match the server's default control socket.
- **Zone store, RCU registry and diagnostic sink (0.7 review round 2)**:
  - Replacing a resident stored zone (`ZDIR_K_STORED`) with a new entry when `ops->put()` fails now keeps it as a pinned stored element instead of queuing it into the heap directory while it remains in the attach table (preventing an RCU use-after-free on later detach/eviction), and a concurrent attach racing with `-2` re-enters the store path; `dplan_db()` also skips `ZDIR_K_STORED` elements.
  - `dns_store.c` now clamps `hwm` and all cell-table bounds (`rebuild_locked`, `store_check_locked`, `store_iter`, `store_stats`, `regrow_locked`, `rg_start_locked`, `cleaner`, `nx_reclaim_locked`, `put_locked` free-list, `delete_locked`, `store_set_flags`/`store_set_stamp`, `store_zone_get`, `store_image_read`) against `st_cell_cap(s) = min(st_zt_cap(s), st_zc_cap(s))` (and `v_value_ok` against `min(zt.reserve, zc.reserve)`), preventing a SIGSEGV in `zc`'s `PROT_NONE` range when `zt` grew and `zc` failed to grow before a rebuild.
  - `dns_vdiag_detail()` in JSON mode now checks `m->text != NULL` before appending, preventing a NULL dereference after an OOM in `text_dup()`.
- **Query engine, NOTIFY router ACL, plugin table bounds and signer-wait SOA filter (0.7 review round 2)**:
  - `dns_query_engine.c`: copies non-resident `not_ready_zone` names (`el == NULL`, e.g. stack-local `own_pel`) into `t_query_rrl_info.zone_buf` so `t_query_rrl_info.zone` never dangles after `process_dns_query_impl_cap_routed()` returns; truncated oversized plugin replies now use `question_end_strict()` so malformed/cut plugin questions fall back to the request's question (or 12-byte header with `QDCOUNT=0`) instead of sending stale bytes.
  - `dns_server_core.c`: checks `config_xfr_source_allowed()` on Backend-supplied NOTIFY source addresses before falling back to a wildcard UDP socket (closing the wildcard `IP_SENDSRCADDR`/`IPV6_PKTINFO` bypass).
  - `dns_plugin_sup.c`: enforces `t->count < PLUG_MAX_ZONES` on single-zone (`only_zone`) reconfigure so appending a zone when `PLUG_MAX_ZONES` other plugins are already running cannot write past `t->p[PLUG_MAX_ZONES]`.
  - `dns_db_pgsql.c`, `dns_db_sqlite3.c`, `signer/lib/db_pg.js`, `signer/lib/db_sqlite.js`: signer-wait / catch-up SOA serial checks now filter enabled apex SOA rows only (`NOT disabled`, `lower(r.name) = lower(d.name)`) and require a 1–10 digit decimal third word consistently on both PostgreSQL and SQLite3.
- **Config parser, zone parser/lint and XFR store/limits fixes (0.7 review round 2)**:
  - `dns_config_parser.c`: `zone_settings_render()` now renders `allow-transfer { none; };` when `x->acl.transfer->flat_inexact` is set; `match-clients` now preserves `flat_inexact` and evaluates via `aml_match()` instead of expanding lossy flat lists (`acl_expand_field` called with `flat_only = true`); `expand_targets()` and `servers_check_keys()` now reject placeholder TSIG secrets via `key_placeholder_used()`; `db_settings_parse()` rejects embedded NUL bytes and checks `ctx.error_occurred` after the trailing-token probe (catching unterminated `/*` comments); `parse_acl_list()` tracks `neg_depth` instead of clearing `in_negated_block` only at `brace_depth == 1` and rejects nested `!{ !{ ... }; }`.
  - `dns_zone_parser.c`, `dns_zone_lint.c`: RFC 3597 `\#` SOA records skip text SOA serial/timer checks before `zone_generic_soa_to_text()` and inherit SOA minimum as default TTL after conversion; `build_zone_index()`, `build_nsec3_index()`, `nsec3_chain_complete()`, `zone_find_nsec3_chain()` and `select_nsec3_params()` now index NSEC, NSEC3 and NSEC3PARAM records written in `\#` / tinydns `:` wire form; `dns_zone_lint.c` (`lint_check_names`, `lint_mx_address`, `lint_nsec`, `lint_nsec3`, `lint_catalog_member`) skips `r->generic_data` records instead of reading `\#` tokens as text RDATA.
  - `dns_xfr_store.c`, `dns_axfr_ixfr.c`: `pass_run()` now limits snapshot-race GC deferral to passes with catalog consumers and `restore_thread()` caps and paces retries (100 ms backoff, max 8) to prevent busy-looping and GC starvation under snapshot churn; `zone_limits_gate()` always rebuilds the zone index before checking per-type/per-name limits so IXFR cannot reuse a stale thawed index.
- **CLI tools (`dag`, `dnsqps`) fixes (0.7 review round 2)**:
  - `dag` (`tools/dag.c`): text-mode IXFR RR counting now passes `axfr_state` only for ANSWER section RRs (excluding AUTHORITY/ADDITIONAL RRs such as TSIG), preventing premature incremental IXFR termination.
  - `dag` (`tools/dag_transport.c`): DoH `+keepopen` now retries once on a fresh connection when a reused connection fails before receiving any response bytes, matching its TCP and DoT siblings.
  - `dag --replay` (`tools/dag_replay.c`): stops parsing subsequent DNS sections when an earlier section fails to parse (instead of restarting from offset 0), and evicts the oldest entry round-robin with a one-time warning when the `--compare-recorded` pair table fills instead of silently dropping all later messages.
  - `dnsqps` (`tools/dnsqps.c`, `tools/dnsqps_io.c`): `free_worker()` guards against a NULL `w->chan` on out-of-memory cleanup, and UDP `scan_sock()` detects datagrams truncated above `DQ_RXMAX` via `MSG_TRUNC` so `dq_rx_t.wire` is set and large UDP answers are not miscounted as malformed.

- **DB store, ingest stream and dbloader fixes (0.7 review round 2)**:
  - `dns_db_store.c`: clears `RC.force_fetch` bits on every `store_delete()` path (`dir_del_locked()`, `dir_put_img_locked()`, `purge_view()`, `recon_decide_locked()`), on non-forced `DBR_NEW`, and in `rg_flush()` (which also preserves `e->force` for batched new entries), preventing recycled `zid`s from inheriting stale forced-fetch bits; `attach_fallback()` now skips `KDB_FETCH_PRIO_QUERY` requests and `PARK_ATT_ALL` broadcasts when `nowait` (`ATTF_BG`/`ATTF_QUIET`) has no waiting query claim (`ws == PARK_ATT_ALL`), and `attach_zone_x()` respects `ATTF_QUIET`.
  - `dns_db_ingest.c`: guards `STORE_F_REJECTED_NEW` marking in `fetch_complete()` with `db_store_commit_begin(..., &want)` so a stale loader failure cannot mark a newer version stamp refused; matches `g->reqs[g->cur_req]` by `view_name` (`strcasecmp`) instead of wire view ID across all five request-matching sites so view renumbering after reload cannot misattribute outcomes.
  - `karidns_dbloader.c`: `ids_are_signers()` and `signer_state_of()` now return `SIGW_OOM` (`-100`) instead of `-1` on out-of-memory so driver errors (`-1`) are never misclassified as OOM; `ids_are_signers()` and `zones_are_signers()` now sort `s.v` before binary search so unsorted caller lists (such as `cand` in `signer_state_of()`) and multi-chunk `DB_IN_MAX` scans always match accurately.

- **Zone store, RCU registry, ingest and dbloader fixes (0.7 review round 3: rcu-log#1, rcu-log#2, store#1, store#2, store#3, db-store#1, ingest-stream#1, loader#1, loader#2)**:
  - With the zone store a batch summary is refused (the store is the directory; the loader sends a zone whole), and `dbreg_commit_cold()` records nothing for a zone of the store or while the store is
    on: an element of the store (`ZDIR_K_STORED`) is never queued for the heap index, where the end of its fetch, a delete, a rejected body or a commit freed it while queued (use after free at the
    next delta).  The heap path of a commit refuses an element of the store too (two failed puts of the store with an attach in each window: the version is not registered, the zone keeps its own).
  - `dns_store.c`: the delta's Bloom filter at its bound takes the keys of a new run instead of being made again at every spill; the scrub does not count a zone deleted or given another source
    while it looked at it as a broken index (no `store_repair()`); the address space reserved for the tables is whole pages, so a `store-max-zones` that is not a multiple of 64 refuses the
    write of a full table with its log and counter (`store.reserve.refused`) instead of an `mmap()` of 0 bytes (`EINVAL`); `store.reserve.zones` reports the zones the rounded reserve holds.
  - `dns_db_store.c`: an attach whose zone id was read earlier (the retry after STALE, an attach by name with a given id) compares the name of the record, not only its length: a cell reused by
    another zone is no "damaged" image of this one.
  - `dns_db_ingest.c`: the takes from the warm list (hot list, pinned zones) are amortized O(1) (was a move of the whole list per take).
  - `karidns-dbloader`: `signer-wait no` holds nothing under the store protocol (the zones of the signer were still put off and sent with `KDB_EF_HOLD`); a summary fetch refuses what the body
    refuses (cryptokeys without `PRESIGNED=1`, a metadata the conversion refuses such as `ENABLE-LUA-RECORDS=1`, an unknown or unusable `X-KARIDNS-PROFILE`).
  - Registry, warm list, scrub: a primary of the store that is in memory and turns secondary (or another kind the store does not keep) leaves the attach table and the
    registry as a delete of the store takes it, and the new entry is a new element of the heap directory (before: the element of the store was queued for the heap index while it was still in
    the attach table, and a delete or a detach freed it there); the warm list is two queues in the order of the list, the hot items and the others, so a take is O(1) and nothing scans the hot
    items that wait at the gate (before: every take behind them and every pass of the ingest thread looked at all of them); the batch summary that the store refuses is no verdict on the zone
    (the fetch on its way, the record and the last result stay as they are); a version the store could not take while the zone is in memory from the store is answered without "out of memory"
    and leaves the zone's last result alone (`DBREG_COMMIT_KEPT`); the scrub looks at an index slot again holding the writer mutex, so a second writer is no false broken index and no repair;
    the log line of the reserve says the zones of the rounded reserve; a summary fetch that runs out of memory reading the profiles says so in the log.
  - The element of the store that the new heap element replaces stays in the attach table, out of the registry, until the delta (or full rebuild)
    that publishes the new element, and is retired right after it (at once when the zone is deleted, its view leaves or the registry is reset): the zone answers with its old data in that
    window instead of "no such zone", no detach, eviction or image-loss path takes the waiting element, and an UPDATE of the old entry in the window is told to try again; the test counter of
    the warm list counts what the queue compaction and the drop at the high water mark look at or move (the O(1) checks could not fail before); the scrub test's first writer keeps its change
    until the scrub waits for the writer mutex (a handshake, not a fixed 150 ms); the drop of the hot items merges the kept ones into the other queue in place (no copy of the queue).
  - A database primary that becomes a secondary (`domains.type` NATIVE/MASTER -> SLAVE): the new secondary starts with a copy of the data the primary served (its SOA's
    serial and timers, the expire clock from the change, a refresh at once), so the zone is answered throughout (before: an empty secondary, no answer until the first transfer, and with
    the store not even a refresh); the old entry is closed to UPDATEs first (an UPDATE that holds it or comes after the copy puts the commit off and the copy is made again).  Its first
    refresh asks for the whole zone and takes it whatever its serial: the masters' serial may be smaller than the primary's (RFC 1982 compares serials of one history only; before, an AXFR
    of a smaller serial was refused as "behind" for ever).  With the store the copy is kept as the secondary's (key and identity of the SLAVE, state flag `XFR_SF_ANY_SERIAL`), so a restart
    before the first transfer answers from it and still takes the masters' smaller serial; the flag goes with that transfer.  `store none`: the same in memory.  A catalog consumer gets no copy.
  - A zone of the store that a zone of karidns.conf or a catalog member hid and that is shown again goes back into the attach table (before: in memory, found by no query, every query
    parked for an attach the registry answered "resident"); no room: it leaves memory and is attached from its record when asked.  A zone of the store that a catalog member hid is never put
    in the index of the heap directory when the member goes (it was reachable there after a delete freed it).  The drops of the store defer an element that a bug queued for the heap index
    (logged, counted) instead of freeing it under the queue.  `karidns-dbloader` stream: a MANIFEST or CHANGES entry whose source id is not above 0 is refused.
  - Hardening of the same changes: a ZONE_BEGIN or ZONE_HOLD whose source id is not above 0 is refused too (and a negative id in ZONE_FAILED or ZONE_DELETE), and the loader does not offer
    such a zone; the zones it skips for that are counted in the `skipped` of MANIFEST_END and in the line of the pass.  The commit of a secondary that has a copy of its primary's data
    compares the publication order of the version that was copied, not its address (a freed version's address can come back); the copy is held to the same rules and limits as a stored
    copy at a restart, and one that fails them is not kept (the zone answers when the first transfer is done).  The write of that copy to the store is made as the one writer of the
    entry (a write put off for a transfer that runs waits for it, one second apart) and is skipped when a transfer has replaced the copy meanwhile.  A zone that was hidden and is shown
    again no longer reads its registry chain after the element may be freed (out of memory), room in the attach table for such zones is best effort (no room: the zone leaves memory, and
    the delta is published all the same), and an element of the store that the index queue holds is not set aside for a replacement (it was retired twice).

- **Database SQL hardening and migrations (0.7 review round 2)**:
  - PostgreSQL `db/karidns_ext.pgsql.sql`: all `SECURITY DEFINER` change-log, reload-request and version-prune trigger/helper functions in the data schema now schema-qualify their own tables and calls and pin `SET search_path = pg_catalog, pg_temp` (removing the data schema from `search_path` so a role with `CREATE` there cannot shadow `unnest()`/`upper()` under `SECURITY DEFINER`).
  - PostgreSQL `db/karidns_ext_v1_to_v2.pgsql.sql`: re-applying on a version 2/3 database now skips `SECURITY DEFINER` functions and functions that already pin `search_path` (instead of overwriting them with `SET search_path FROM CURRENT`), and pins `pg_catalog, <schema>, pg_temp` on version 1 functions.
  - SQLite3 `db/karidns_audit.sqlite3.sql`: creates `karidns_key_requests` and `karidns_signer_state` with `IF NOT EXISTS` so applying it to a schema version 2 database succeeds without failing on the signer audit triggers.
  - SQLite3 `db/karidns_ext_v1_to_v2.sqlite3.sql`: preserves `karidns_zone_tagdefs.id` (`SELECT rowid`) when re-applied instead of renumbering rows from 1, and documents re-applying `karidns_audit.sqlite3.sql` if audit triggers were installed.

- **Zone store stamp: sub-second resolution in `karidns_zone_state.changed_at`** (#434): PostgreSQL (`clock_timestamp()`, microsecond resolution) and
  SQLite3 (`julianday('now')`, microsecond unit with millisecond resolution) now write sub-second timestamps to `karidns_zone_state.changed_at` instead of whole
  seconds so a crash-lost commit followed by a new commit to the same zone within the same second cannot collide on
  `(generation, changed_at)` (`karidns_changes.changed_at` stays Unix seconds; no KDB1 format change).
- **Cold-page hand-off: exact cancel/hand-over on release, depth admission and 14-bit stamp wrap guard** (#432, flake 137):
  - Expired or cancelled cold-page queries (`PARK_ATT_COLD`) used to leave their hand-off entries at the tail of the worker's attach ring because only claimed zone-attach entries were dropped on release; under bursts, store threads taking newest-first left dead cold requests at the tail, keeping `att_ring_behind()` true into the calm phase after the burst and shedding fresh cold queries at admission. `park_release()` now CAS-clears a still-queued cold slot directly, hands it over to the remaining same-key waiter with the latest deadline (`cold_pass()`, `store.cold_page.rejoin`, rewriting its slot with that waiter's own name), or counts it dead unwalked (`store.cold_page.dead`). `pend_abandon()` likewise passes a pending cold request on with the receiver's own name.
  - Added two-class Little's-Law depth admission (`att_depth_behind()`, separate service-time EWMAs for cold walks vs other foreground attaches, outlier-clamped, `fg <= store_threads` always admitted) alongside the 300 ms tail-age rule, catching sub-300 ms cold bursts that arrive right after a reply-admission pause.
  - Guarded `att_stamp_age_ms()` against 14-bit unsigned timestamp underflow (`ATT_FUTURE_TICKS = 1024`, ~4.1 s): `park_attach_next()` reads `att_now_ms()` once before scanning rings, so a push stamped 1+ 4 ms ticks ahead previously wrapped to 65,532 ms (on `main`, this flipped one take out of order to newest-first; with a dead-request drop it could drop a brand-new request).

- **A `\` as the last byte of a zone file is an error; the zone-file writer refuses a name without its final dot** (#428, nightly fuzz_zone_text): the
  zone-file lexer ended a field at a `\` that escaped nothing (RFC 1035 section 5.1: `\X` quotes the character X), and the '.' appended with the
  `$ORIGIN` was then escaped by it: `a\` at the end of a file without a final newline read as `a\.example.test.` (two labels instead of three), and
  under `$ORIGIN .` as the one label `a.` without the final dot, which the exporter wrote back as a relative name, so the file it wrote read as
  another zone. The line is an error now (`a '\' at the end of the file escapes nothing`), as in BIND. The writer (BIND format and tinydns data
  file) refuses a name that does not end in an unescaped '.', and a SIG / RRSIG signer, NSEC next name or DSYNC target that ends in an escaped
  '.' (`a\.`) gets its final dot when written.

- **Zone parser: BIND parity 2, dohpath, DNSSEC mnemonics, CSYNC, check-svcb, ech** (#431; named-compilezone / named-checkzone 9.20.31
  checked on each case):
  - `dohpath=` (RFC 9461 5) was refused as an unknown key; it is read by name, and a `dohpath` / `key7` value (also from `\#` and the wire) is
    checked as BIND checks it: a URI template that begins with `/`, UTF-8 (no overlong form, nothing above U+10FFFF), `%` with two hex
    digits, expressions with the operators `+ # . / ? &`, variable names of letters, digits, `_` and `%XX`, `*` or a prefix of 1-9999, and
    the variable `dns`. KariDNS takes `{?x:3,dns}` and refuses `{?x:3,}`, as RFC 6570 does (BIND 9.20 the other way round).
  - The KEY / DNSKEY / CDNSKEY flags in hexadecimal (`KEY 0xC000 3 0`, `1f`) or as mnemonics (`NOAUTH|NOCONF`, `ZONE|KSK`, BIND's
    abbreviations such as `Z`), the protocol mnemonics (`DNSSEC`, `ALL`), the algorithm mnemonics of KEY, DNSKEY, CDNSKEY, DS, CDS, TA, DLV,
    RRSIG, SIG and CERT (`RSASHA256`, `ECDSA256`, ...) and the DS digest types (`SHA-256`, ...) were refused (RFC 2535 7.1, RFC 4034 2.2,
    3.2, 5.3, A.1, A.2), as were the CERT algorithm mnemonics (RFC 4398 2.2). They are read as BIND 9.20 reads them and kept as numbers:
    the zone-file writer and the PowerDNS content write numbers, CERT type and algorithm by name as BIND writes them. dag prints the CERT
    algorithm by name, a generic SvcParam without a value as the key alone and no blank before an empty type bit map (CSYNC, NSEC, NSEC3), as dig does.
  - `CSYNC 1 0` (no type) was refused; RFC 7477 2.1.1 lets the bit map be empty, and BIND reads it.
  - A tab inside `ech="..."` was refused (and the encoder's skip of a tab never ran); BIND skips space, tab and CR in the base64, and so does
    KariDNS now; the writer leaves them out (`ech=AEAB`).
  - `ohttp` (RFC 9540 4, key 8) and `tls-supported-groups` (draft-ietf-tls-key-share-prediction-05 3.1, key 9, validated as a non-empty list of
    unique 2-octet group numbers in zone files and on the wire), which PowerDNS 5.1 writes by name, are accepted in zone files and PowerDNS rows;
    canonical BIND text writes `key8` and `key9="<wire>"` (as BIND 9.20 reads), and PowerDNS rows keep the names (`ohttp`,
    `tls-supported-groups=<list>`).
  - `check-svcb no;` in `options`, `view` or `zone` switches off the two BIND `check-svcb` rules in both `karidns` and `karicheck`;
    `karidns-zone export` (and `import` / `apply`) verifies exported PowerDNS database zones with `no_check_svcb` so valid PowerDNS SVCB rows
    round-trip.
  - `dag` formats `KEY` records with the "no key" flags (`(flags & 0xC000) == 0xC000`, `rdlen == 4`) as `flags protocol algorithm` without a
    trailing space or key comment across all output modes (`+multiline`, `+short`, `+yaml`, `+nocrypto`, `+rrcomments`), matching `dig 9.20`.

- **Zone parser: BIND parity of names and lines** (#429, found in the review of #428; named-checkzone 9.20 checked on each case):
  - Outside quotes a `\` followed by LF or CR escaped the line break: it became an octet of the field and the next line was read into the same
    record, so `x CNAME a\` + `b A 192.0.2.2` loaded the CNAME target `a\010b.example.test.` and lost the A record of `b` (an owner `a\` gave
    `a\010b`, with CR LF `a\013`). The line is an error now (RFC 1035 5.1: an entry continues on the next line only inside `( )`; BIND: unexpected
    end of input). Inside quotes `\` + LF stays the octet LF, as in BIND.
  - The SIG / RRSIG signer, the NSEC next name and the DSYNC target were unescaped like text and then read again as a name: `x NSEC a\.b. A` had
    the next name `a.b.` (two labels, BIND one), the signer `a\046b.` two labels, `a\\.` the label `a.` instead of `a\`, and a relative name got
    the root (`x NSEC a A` gave `a.`, BIND `a.<origin>`). An NSEC zone signed by dnssec-signzone whose owner names have escapes served next
    names that were other names, so its NSEC records validate as bogus (dnssec-verify refuses its AXFR), and with some names the zone did not
    load at all: every query of it was SERVFAIL (found in the review of #429). Such zones load and pass dnssec-verify after an AXFR now
    (NSEC and NSEC3). They
    are names like the others now (RFC 4034 3.2, 4.2; RFC 9859 2.2): escapes kept and the `$ORIGIN` appended. The PowerDNS reader reads its
    rows through the same parser, so a database zone gets the same names. The zone-file writer writes them as names (relative inside the zone);
    it used to quote one with an escape (`"a\\."`), which named-checkzone refuses.
  - Fields after the last one of a type with a fixed number of fields (`x CNAME a b c`, `x MX 10 a b`) were dropped without a word; they are an
    error now (`extra input text`, as BIND). So is text after the value of `$TTL`, `$ORIGIN` (and `$LOCATION`, `$ECS-SUBNET`) and after the
    origin of `$INCLUDE` (`$TTL 60 x` set the TTL 60); a comment is no text. `$GENERATE` already refused it.
  - A quoted string where the type takes a name, a number or an address (`x CNAME "a"`, `x MX 10 "a"`, `x MX "10" a`, `x A "192.0.2.1"`) lost
    its quotes and was read as the bare token; it is an error now, as in BIND (unexpected token). Quoted values stay where the type has a
    `<character-string>` (TXT and the like, HINFO, X25, ISDN, GPOS, the NAPTR strings, the URI target, the CAA value, the DOA media type) and in
    SVCB / HTTPS. The zone-file writer writes such a field bare with `\` escapes (it quoted one with a blank or a byte above 0x7E).
  - An SSHFP without a fingerprint (`x SSHFP 1 0`) was refused; BIND takes it for fingerprint type 0 and the types it does not know (the
    sizes of SHA-1 and SHA-256 are still checked). It is read and written so now (a tinydns `_` line could make one, which the writer
    gave as `1 0 ""`), and `karicheck` no longer reports it as `zone.sshfp.fields`.
  - A SIG whose type covered is not a type (`x SIG BOGUS ...`) was written with type 0; it is an error now, as for RRSIG and in BIND.
  - An AMTRELAY of relay type 0 loaded without its relay field or with a name there (`10 0 0`, `10 0 0 a`); the relay is `.` for type 0
    (RFC 8777 4.3.1), as BIND requires.
  - An RRSIG whose Signer's Name has more labels than its Labels field (`x RRSIG A 8 2 ... sub` under `z.example.`: the signer
    `sub.z.example.` has three) is refused, as BIND does ("out of range"): the signer is the zone of the RRset, and the owner has at least
    Labels labels (RFC 4035 5.3.1). SIG is not held to it, as in BIND.
  - A trailing dot after an escaped backslash (`a\\.`, the label `a\` and the root) was taken for an escaped dot, and an escaped dot (`a\.`) for
    the root, where names lose or get their final dot: the event log's names, the transfer state keys, the store's zone names, `karictl status`,
    `karidns-zone apply`, the zone loader's `$ORIGIN` of a file zone, the SVCB target warning of `karicheck`, the name comparisons of
    `karidns-zone` and `karidns-dbloader`, and in dag the `+trace` / iterative names, the search list's absolute test, root hints and TSIG key
    names. They count the escapes now (`dns_name_len_no_root()`).
  - SVCB / HTTPS SvcParams (found in the confirmation review of #429): the parser kept `alpn="h2,h3"` unescaped with its quotes, and the
    zone-file writer (also `karidns-zone export`) wrote it as `alpn=\"h2,h3\"`, which BIND reads as the alpn-id `"h2,h3"` with the quotes in
    it, so every SVCB / HTTPS zone written by named-compilezone came back as another ALPN for BIND; `key65000="a b"` likewise. A SvcParam
    is now kept in a canonical text form and decoded by the encoder as RFC 9460 2.1 and Appendix A say: the value is a char-string, then
    for alpn a comma-separated list in which `\,` and `\\` are a comma and a backslash (`alpn="f\\\\oo\\,bar,h2"` is `f\oo,bar` and `h2`,
    Figure 10; it was cut at the escaped comma). The writers give `key`, `key=value` or BIND's `key="value"` with `\"`, `\\` and `\DDD`.
    A `\000` octet in a value and an empty `ech` are taken, as in BIND; `keyNNNNN=` is the wire form of the value also for a key with a
    name (`key3=ab` is port 24930, `key1=h2` an error, RFC 9460 2.1), where it was read as the named key's text. Refused as in BIND: a
    SvcParam or SvcPriority quoted as a whole, an upper-case key, a `keyNNNNN` with leading zeros (also in `mandatory`), a bad escape
    (`\1a`, `\256`), an escape in the value of `mandatory`, `port`, `ipv4hint`, `ipv6hint` or `ech` (RFC 9460 7.3), an empty item
    (`alpn=h2,`, `ipv4hint=192.0.2.1,`), a lone `\` at the end of an alpn-id, a `"` inside a value. `ech` skips blanks in its base64, as BIND.
  - The lexer let a quote open after a `=` in any field (`x TXT a="b"` was one string with the quotes in it; BIND reads the strings `a=` and
    `b`); outside a SvcParam that is an error now, as `ab"c"` is.
  - `KEY 49152 3 0` (both "no key" bits of the flags set) was refused; the RDATA stops after the algorithm then (RFC 2535 3.1.2, 7.1), and
    BIND reads it and refuses a key after it. Both are so now. DNSKEY and CDNSKEY still need their key.
  - DOA: the data `-` (empty, draft-durand-doa-over-dns-03 3.3) was refused, and a DOA without the data field loaded; now as in BIND.
  - The 32-bit numbers of DOA (enterprise, type), CSYNC and ZONEMD (serial) and the RRSIG / SIG Original TTL were read with strtoul without a
    check: `abc` was 0, `1h` was 1 and `4294967296` wrapped. They are decimal numbers 0-4294967295 now, as in BIND.

- **WebAdmin: what a screen leaves behind when it is left, and smaller defects of the interface** (#423, follow-up audit of 0.7: F-74, F-76 to F-79, F-82 to F-91; the page only, no change of the API):
  - The reload poll of a zone page kept running when the page was left while the reload (or a commit with "update the servers") was still being answered, two authenticated requests every 5 seconds for ever: the tab never reached the idle end of the session. It stops with the page now.
  - The RRset editor stayed open over the sign-in screen after a sign-out (here, in another tab, or as another person) and then wrote its entry into the drafts the next person finds; and a person who signed in as another one (at the form after a session that merely ended, or in another tab) found the first one's drafts. The drafts and the flash now go with the person on every way another person comes in. The editor is closed with the view, and an entry cancelled while its name was being converted is not put into the draft. The "session ended" dialog stays no longer when another tab signs in or out (Cancel signed this tab out although the session was valid).
  - A TOTP secret that arrived after the screen was left was written into the detached screen; and a confirmation whose `GET /auth/me` failed left a blank card (now the failure and a retry). A token made after the account page was left was shown to nobody: it is revoked at once and the person is told. A user, a template, a zone or a deleted zone no longer takes the person back (or leaves a flash for another screen) after the page was left; the About page no longer writes a late version; the IDN hint timer stops with its field.
  - Emptying a TTL bound of a record policy now removes the bound (it was left out of the `PATCH`, so the old bound stayed and the page said "saved"); a principal that is not on the first page of its prefix (more than 100 older names begin with it) is found; the versions link of an audit row on a database with more than one dataset uses the dataset's schema, not its name; a domain master with two grants on a zone is offered the policies of either and sees the span of their TTL ranges; the audit filter takes a zone as a U-label; a new zone typed with the dots of UTS #46 (`例え。テスト`) names its records like the ASCII one (an owner that is absolute was given the zone twice); the provider select of an identity link no longer sends an empty issuer; the attributes of a zone are drawn again after they were saved; a double click on the metadata form is one request; a commit refused for a precondition whose entry was undone meanwhile shows the refusal; the page of a new zone gives a person who is not a global master a notice; policy and template names in a select are drawn as plain text.

- **A change committed around a signature of karidns-signer is no longer taken for signed** (#420, DNSSEC safety): the signer's catch-up scan and the loader's signer-wait
  (at a start, in a pass, and for the zones a drain reads) decided "changed since the signature" by time, `changed_at` after `signed_at`. PostgreSQL stamps `changed_at`
  with the writer's `now()`, the start of its transaction, so a writer that began before a signature and committed after it with the SOA serial unchanged looked older
  than the signature; on both databases so did a change written between the commit of the signature and the time the signer recorded. A signer that did not see such a
  change in the change log (stopped or restarting then, or a pruned log) never signed it, and a start of the server or the loader served it unsigned (store: instead
  of the signed image) until the signer signed the zone again, maybe days later. `karidns-zone import --signer` now reports the zone generation its transaction left
  (`"generation"` in the `signer` JSON), the signer stores it in the new column `karidns_signer_state.signed_generation`, and a zone waits while its generation is
  another (the generation grows under the row lock with every later change, whenever the writer began; a writer that commits after the snapshot of the signature and
  reached the zone's generation row before it makes the signature fail and run again, one that reaches the row after it waits for its COMMIT). No time is compared any more. A state row without the generation (written by 0.6) waits: every signer
  zone is signed once after the upgrade. The SOA serial rule is unchanged. Upgrade (no compatibility path): apply the SQL before 0.7 starts (PostgreSQL:
  `db/karidns_ext.pgsql.sql` again; SQLite3: `db/karidns_ext_signed_generation.sqlite3.sql` once; docs/UPGRADING.md); without the column the signer refuses to
  start and the loader fails the load, both naming the file to apply.
- **A full pass of the database no longer serves a zone that waits for karidns-signer unsigned** (#417): the Backend dropped the signer-wait mark (KDB_EF_HOLD) of the entries of a
  manifest pass (a first fill, a change-log gap, a replaced database file): after a start whose first load had to list every zone, a zone the signer had not signed yet was
  fetched and served as it was although its signed version was in the store. And a pass of a running server (an auto batch that found a change-log gap) held no zone at
  all: the loader marked only the zones of a start. A pass now holds the zones the signer's state says still wait, at a start and while running, the zones on the loader's list
  of waiting zones that still have the metadata (at a start and after overflowed requests only those the signer never signed), and a zone written while the pass runs,
  whatever the age of the writer's transaction (the state of the zones of each page is read again in a new snapshot). More one-zone reload requests at once than the
  loader queues (64, or a gap in `karidns_reload_requests`) made a diff of every zone that released every waiting zone; it now keeps them held. A body the Backend fetched
  after somebody edited a zone the signer had just signed replaced the signed version with the unsigned edit; such a body is now marked by the loader and does not (a
  forced reload, `karictl reload <zone> force`, still reads the version as it is).
- **Database zones and the zone store: smaller fixes from the 0.7 external audit** (#417): the count of the attach table and the highest settings id were plain variables read
  without their lock (a data race; now atomics), the release of a stored image counted its segment reference down without release ordering (the cleaner could unmap a
  segment before the last read through it on a weakly ordered CPU such as arm64), `store.recon.queued` could show a wrapped number, the key of a parked query folded more
  than A-Z (two zones whose names differed in `_` / DEL or `@` / `` ` `` woke or failed each other's waiting queries), and the NS list of a zone summary was walked with a
  pointer one past its end.
- **karidns-signer** (#413): an SOA whose third word is a number too big for 64 bits (a disabled row too) made the PostgreSQL catch-up scan fail with
  "out of range for type bigint", and that scan ran first in every pass and at the start: the daemon stopped signing and daemon(8) restarted it
  every 10 s. The scan skips disabled SOA rows and words of more than 10 digits, and a failing scan is tried again after a backoff while the rest
  goes on. A `[zone]` section applies to the zone when the database writes its name in upper case or with a final dot. A failed `enable` request
  keeps the note of the keys an earlier step stored (the next request signed with them; a later "the zone kept changing" overwrote it). An `add`
  request is answered by the statement that stores its key (a crash in between added a second key), a retry after a lost commit reply inserts
  nothing again, and a new key never takes the algorithm and
  key tag of a key of the zone. The advisory lock names the schema the server resolves (`schema` unset and `public` were two locks); zones that
  changed while the database could not be written are no longer dropped until the hourly scan; zones that wait in memory no longer keep the
  workers idle; `signed_at` comes from the PostgreSQL server's clock; the PostgreSQL change log is read 10,000 rows at a time and a pruned log is
  noticed. A SIGHUP whose file does not fit the settings that need a restart is refused; `timeout` is at most 7 days; `NSEC3PARAM` with more than
  65535 iterations is refused; `--check` wants Node 22.13, not 22.0; a zone name too long for BIND's key file names fails with a message.

- **PostgreSQL 16 and later: the documented install by an owner with `CREATEROLE`** (#413): the owner becomes an ADMIN-only member of the roles the
  role scripts create, and that membership made it the check role (every write of its own refused at `COMMIT`: "the check role never commits"),
  the signer (its SOA inserts refused) and the API (its grants refused, no summary mode). On 16 and later a membership counts only when it inherits
  the role or allows `SET ROLE`; apply `db/karidns_ext.pgsql.sql` again (it remakes the never-commit triggers).
- **A wildcard CNAME whose chain stops early carries its DNSSEC proof** (#411): with DO=1 an answer that went through a wildcard CNAME and then stopped
  (the target in no zone served here, in a zone not in memory or not permitted to the client, a CNAME loop, a referral, a name too long after a DNAME,
  the 16-step limit) had no NSEC (RFC 4035 section 3.1.3.3) or NSEC3 (RFC 5155 section 7.2.6) proving that no closer name exists, so validators
  found the common `*.zone CNAME <outside name>` answer bogus. The proof is in the Authority section now (before the referral's glue; a record that
  proves both the wildcard and an insecure delegation is written once), and an answer it does not fit is truncated (TC) as for every other proof.
- **NOTIFY is answered as BIND 9.20 answers it** (#411): a NOTIFY whose QNAME is not exactly a zone of the client's view (no zone, a name below a
  zone's apex, which was taken as a NOTIFY of the enclosing zone with NOERROR, AA and a refresh, or a forward or program zone, which was NOTIMP with
  EDE 21) is NOTAUTH with AA=0; a NOTIFY to a primary zone (also one out of memory) is NOERROR with AA and changes nothing (it was REFUSED). A
  secondary still takes a NOTIFY only from its primaries or `allow-notify` (else REFUSED), and a client no view matches is REFUSED. AA is set on
  NOERROR only. (BIND `lib/ns/notify.c`, `lib/dns/zone.c`; RFC 1996 gives no answer for these cases.)
- **A zone transfer request over TCP with a malformed EDNS option is a FORMERR, as a query** (#421): the AXFR / IXFR dispatch of the TCP
  worker checked only the EDNS version (BADVERS) and MQTYPE (#416) and went on to `allow-transfer` and the transfer with a COOKIE option of a wrong length
  (RFC 7873 section 5.2.2), an ECS option with a bad family, prefix or address bits (RFC 7871 sections 6 and 7.2.1, with `ecs-enable yes`),
  an edns-tcp-keepalive option with a length (RFC 7828 section 3.2.1),
  two OPT records or an option that overruns the OPT RDATA: a client allowed to transfer got the zone, any other client a REFUSED. These
  requests now get the FORMERR a query gets, from the same checks in the same order (before `allow-transfer`; with the OPT, or without it
  when the OPT itself cannot be used, RFC 6891 sections 6.1.1, 6.1.2 and 7), signed when the TSIG verifies, and logged in `xfer-out`
  ("bad zone transfer request: ... (FORMERR)"); the MQTYPE errors of #416 are checked after these, as in the query path. BIND 9.20 fails these options while it parses the message, before the transfer is looked at.
- **PostgreSQL: the residuals of the follow-up audit of #413** (#424): `bump_serial()` refused the `public` schema of PostgreSQL 15 and later
  (owned by `pg_database_owner`) when a superuser owned the database, the common install where the owner of the tables gets `CREATE` on the
  database and on `public`, so the WebAdmin's change sets that raise the serial failed there; that schema is accepted now (it is in a
  superuser's hands), a database owned by another role is still refused, and the API and check role scripts refuse such a layout when they are
  run (by the owner or a superuser: the schema is compared with the owner of the KariDNS functions), with a hint. The counts of an audit summary row were kept in a setting of the session, which it could set back before its `COMMIT`
  (or make the counting trigger run early with `SET CONSTRAINTS ... IMMEDIATE`), so the row understated the rows and statements; they are kept
  in the owner's table `karidns_auth.audit_counts` now. With `createrole_self_grant = 'set, inherit'` (PostgreSQL 16 and later) the owner got
  full memberships in the roles the scripts create and was the API, the signer and the check role again; the scripts take them back (one
  another role granted stops the script). While a long transaction held the xmin, every drain of the loader and every look of the signer read
  every change-log row since it again; they read only the rows they have not delivered yet. (A drain on a hot standby keeps nothing: a snapshot taken in recovery does not list the running transactions.) The same for the loads of `store none` (the legacy protocol), and a kept position names its server (system identifier, start time and last checkpoint, read with the snapshot): after a restart, crash recovery or a failover it is dropped. A cursor is kept with the life of the server (system identifier, start time, `stats_reset` of `pg_stat_bgwriter`): after a restart, crash recovery or a failover, which can give the xids of lost commits out again below it, the loader makes a full pass and the signer its catch-up scan. The writer role script no longer grants writes on `karidns_changes` (its triggers run as the owner) nor `DELETE` on `karidns_reload_requests`, and takes them back from a role that had them: a writer could fake or hide a change. Apply `db/karidns_ext.pgsql.sql` and the role
  scripts again (docs/UPGRADING.md).
- **Every answer after the request's OPT is read carries a server cookie of this server** (#411): NOTIFY, UPDATE, the answers for a zone not in
  memory and the error answers (FORMERR, NOTIMP, NOTAUTH, the NOTAUTH of a TSIG error, and the REFUSED / NOTAUTH / FORMERR / SERVFAIL of a
  zone transfer request over TCP) echoed the request's COOKIE option as it came (a client cookie alone got no server cookie, a forged server
  cookie was sent back); RFC 7873 section 5.2.3 asks for a server cookie the server makes, as the answers to queries had. BADVERS carries one
  too (BIND 9.20 reads the COOKIE also for an EDNS version it does not know). The FORMERR for a TSIG record that does not parse (not the last
  record, several, RDATA cut short) has no OPT at all (it had one), as BIND 9.20's, whose parse of the message fails there; a MAC size outside
  RFC 8945 section 5.2.2.1 is still a FORMERR with the OPT and a server cookie, as BIND's.
- **Extended AXFR (version 3) sends the definition of every configuration tag the zone uses** (#411): a tag first used after 256 RRs of other
  tags lost its `location-tags` / `ecs-tags` definition in the transfer, so a KariDNS secondary never matched the RRs of that tag.
- **A standard IXFR whose differences hold a tagged RR is answered with the whole zone** (#411): a standard (not Extended) IXFR leaves out the RRs
  with `$LOCATION` / `$ECS-SUBNET` tags or tinydns locations and time stamps, so the deletion of such an RR was lost and a secondary that had it
  from an AXFR kept it. Such a history is now answered AXFR-style (RFC 1995 section 4); an Extended IXFR is unchanged.
- **A secondary's stored copy is not given up for want of memory at a restart** (#411): an out-of-memory or read error (other than a wrong
  checksum) while the copy was read or checked marked the copy damaged, and the zone had no data until a transfer came. Now the zone starts
  without it that time and the copy stays for the next start; only a copy that is wrong is given up.
- **A NOTIFY sent over TCP wipes its copy of the TSIG secret** (#411) before its memory is freed, as every other holder of it does.

- **A restart during the first fill of a zone store no longer refuses the zones the fill has not listed yet** (#412): after a stop before the first pass
  was complete, the next start did not mark the view's list of zones incomplete, so a query for a zone not listed yet was REFUSED until the pass ended,
  instead of being looked up in the database. The same for a view added by a reload.
- **Zone store, Backend side: smaller fixes from the 0.7 review** (#412): `karictl store` read the attach table outside a read section (a freed table could be
  read); the store applied `memory-limit` only from the ticker's first round, a second after the start or a reload (until then the index delta and
  builds were sized from `tables_private_max`); the table of shed names used one eighth of its slots; a busy background or hot-list attach sent a retry wake-up to every worker; the ticker's one-second wait used the wall clock (a clock step back stalled
  commits and checkpoints for that long).
- **Database ingest: fetch stream fixes** (#412): the fetch stream's output buffer kept its sent head and could grow behind a reader that never drained it;
  its profile table lived as long as the stream, so more than 4096 distinct profiles (or 16 MiB of them) closed the stream again and again, and a zone could
  take a stale profile text of the same name (the profiles now hold for the zone that follows them); a reload that renumbered the views could run two
  builds of one zone at once, or send a `karictl reload <zone>` fetch with an old view number; after the control socket closed, a new kqueue for the ingest
  thread could never be made; the builder threads triggered the ingest thread on a kqueue descriptor that a rebuild could replace (a data race).
- **A zone fetched while the store could not take it (disk full) stays reachable** (#412): it reused the store's element of the fetch and the next full
  rebuild of the index left it out while the registry still called it resident; and the rejection text of the zone is cleared after the registry lock.
- **Zone store files** (#412): when `zt` grew and `zc` could not (disk full), the next checkpoint wrote a capacity `zc` did not hold and the next open moved the
  store aside; the cleaner took a record it could not read for lack of memory or an I/O error for a damaged one and dropped the zone's image (now it tries the
  segment again later); a delta run whose buffers could not be allocated removed the file of run 0.
- **Out of memory while checking a zone image is no longer taken for a bad zone** (#412): an attach whose image check ran out of memory marked the stored
  image damaged (the zone lost it and was read from the database for good), the scrub did the same, and a fetched body refused for lack of memory
  marked the version refused so it was not asked for again. Now these are transient: the zone is read from the database this time, its image and
  record stay, and the version is asked for again.
- **A stop during the first fill of a zone store is a clean stop** (#412): when a bulk checkpoint was due at the stop, the checkpoint thread could write
  the superblock again after the clean checkpoint (the store stays open until the Backend exits), and the next start took the fill for one a crash had cut
  off (back to the last bulk checkpoint, every zone listed again).
- **A root zone (`zone "."`) answers its wildcard and its NSEC3 proofs** (#416): a wildcard `*.` was never tried (the walk up the name stopped
  before the root), so `anything.` was NXDOMAIN where BIND answers the wildcard (RFC 4592); an NSEC3-signed root zone sent no NSEC3 RR at
  all in its NXDOMAIN and NODATA answers (its NSEC3 owners `HASH.` were not indexed), so validators found them bogus (RFC 5155 section 7.2);
  and the wildcard name of the proofs at the root was written `*..` (NSEC and NSEC3, RFC 4035 section 3.1.3). In an Opt-Out NSEC3 root the
  closest provable encloser can be the root itself (RFC 5155 section 7.2.1), which the walk did not reach. A DNAME at the apex of the root
  zone is followed as well.
- **A DNAME whose target is the root synthesizes its CNAME** (#416): `sub.example.test. DNAME .` answered `foo.sub.example.test` with YXDOMAIN and the
  DNAME alone (the new name was built as `foo..`); it is NOERROR with `foo.sub.example.test. CNAME foo.`, as BIND (RFC 6672 sections 2.2, 3.1).
- **Forward zones: a forwarder's answer with the OPT record before other additional records is relayed intact** (#416): when this server took out the
  forwarder's cookie (or the whole OPT record), the records after it moved but the compression pointers to them did not (RFC 1035 section
  4.1.4), so the client got a corrupt answer; the pointers are moved with them now (the same for a client query whose OPT record is not last),
  and a message with a pointer whose name runs into the OPT record is not relayed.
- **A zone not in memory: an ANY over UDP with a server cookie that is not valid is BADCOOKIE** (#416), as for a zone in memory (RFC 7873 section
  5.2.3), not the empty TC=1 answer, and that answer is signed within the client's size limit (the TSIG RR was added past it).
- **`rfc10029-mqtype`: more of the request checks of RFC 10029 section 3.3** (#416): BADVERS is answered before an MQTYPE error (RFC 6891 section
  6.1.3, as for the other options); an UPDATE with an MQTYPE-Query option for a zone not in memory is FORMERR (as a NOTIFY and a zone in memory
  were), and so is an AXFR or IXFR over TCP with one (it was streamed as usual); every QTx is checked, also those past `max-mqtypes` and past
  the 16 that are kept: an invalid or repeated one is FORMERR (they were ignored), and every type that is not data counts as invalid (0,
  128-255 and 65535, RFC 6895 section 3.1; only a few meta-types were). The list is checked with the rest of the message, before the zone,
  the cookie policy and the TC answer to ANY over UDP. The limit still bounds how many are answered (section 4).
- **A secondary restarted after the clock went back retries a failed transfer after `retry`** (#416), not at SOA EXPIRE: a failed attempt time more
  than 300 s in the future is taken as now, as the last successful transfer already was.
- **The error answer to a zone transfer request is built for TCP** (#416): it was made in 512 octets, so a long zone name, an EDE text and cookie and a
  TSIG RR with a long key name and a 64-octet MAC did not fit and nothing was sent (RFC 5936 section 2.2, RFC 8945 section 5.3).
- **A name of more than 255 octets in RDATA kept as octets is refused** (#416) (IPSECKEY, HIP, SVCB / HTTPS, DSYNC, AMTRELAY, TALINK, RRSIG / NSEC as
  RFC 3597 generic data): only the 63-octet label limit was checked (RFC 1035 section 3.1).
- **Extended AXFR in: ECS_TRUSTED and TINYDNS_LOCDEF records are bounded and linear** (#416): at most 4096 trusted resolvers and 4096 tinydns
  locations (more ends the transfer, as for the tag definitions), the arrays grow geometrically, and the trusted resolvers are parsed once
  when the zone is made instead of the whole list again for every record (N records cost O(N^2)).
- **A secondary catalog's members keep their stored copies when the catalog refreshes** (#416): the restore pass judged the copies against
  the snapshot it started with while it read the catalogs' refresh state live, so a pass that began just before a catalog published its new
  members could find every catalog refreshed and the members unknown, and deleted the members' kept copies (they then transferred again). A
  pass whose snapshot was replaced meanwhile now deletes nothing and is run again.
- **Server core** (review, 0.7 batch, #414): with one worker (`cpuset -l 0`, `worker-threads 1`) the control socket can be descriptor 15,
  and the control thread took SIGTERM for a connection to it: the Backend ignored the manager's SIGTERM and was killed after 10 s
  (the event's filter is checked now, not only its ident). `karictl` observatory pages (`obspage`) no longer end the listing when the
  zones of the views fill a page exactly (the zones of the store in memory and the zones that left memory were skipped). A reconfig
  skips an unchanged zone file only when it is the same file (device and inode) with the same size and mtime to the nanosecond: a file
  rewritten in the same second, or another file of the same size and mtime that the zone names now, was not read. The hot list orders
  zones of equal counts by view and zone name (the zone name was not compared). The cache manager, room on demand and the damaged-image
  path read a zone's version in a read section of their own (a dynamic UPDATE could free it under them). PostgreSQL: a REPEATABLE READ
  write transaction (the signer, `karidns-zone apply`) takes the zone's lock before its snapshot, so a second writer waits and sees the
  first one's rows instead of failing with a serialization error or working on rows it did not see (a session-level lock: not
  through PgBouncer in transaction pooling mode, see docs/karidns-zone.md).
- **dag** (#410): `--replay --stop-after N` no longer hangs on a query file longer than the replay queue (the reading thread was blocked on the full queue and never
  woken when the workers stopped). An incremental IXFR answer ends at the second repeat of the new SOA (RFC 1995 section 4), as dig does, instead of at the
  first (the records of the addition blocks after the first one were never read; a whole zone answered to an IXFR still ends at the first repeat). The TCP retry
  of a truncated answer (`+trace`, `+iterative`) no longer leaks its socket when the send fails. A DoH answer that is delimited by the close of the connection
  (no Content-Length, not chunked) is decoded when the body has come (in `dag` and in `--replay`), not as an empty body when the header was in. An `--update-del`
  after a very large `--update-add` no longer writes 10 octets past the packet buffer (the room is checked after the name). As in dig a BADCOOKIE is retried only when the query is not in TCP mode: a zone transfer, `+tcp`, DoT and DoH are not retried (a transfer ends as a failed transfer). `--hex` queries no longer warn "ID mismatch" on every answer. An IXFR is "up to date" when the serial of its first SOA is not newer than the serial asked for (RFC 1982, as dig), not when the first message has one record; `+yaml` finds the end of a zone transfer like the other output modes; the messages of a transfer after the first no longer get the warning "missing question section" (dig does not warn). A DoH body without Content-Length and not chunked is complete only on a clean close of the connection. A prerequisite that does not fit the packet leaves nothing of its name in it.
- **dnsqps** (#410): a controller that is interrupted (SIGINT, SIGTERM) sends ABORT to its agents and exits with status 3 (2 when the interrupt comes before GO, without waiting for the agents) (the agents went on sending until their `-l`);
  the words of `~/.dnsqpsrc` are sent to the agents ahead of the command line (an agent reads no rc file, so the options of the file were lost for it).
- **karicheck** (#410): the conninfo TLS warning reads a libpq connection string as libpq does: blanks around the `=` of `keyword = value`, quoted values, the last value of a
  repeated keyword, and the `host`, `hostaddr` and `sslmode` parameters of a `postgresql://` URI. `exempt-clients` of `rate-limit` (addresses and prefixes only) reports an entry that is no address or
  prefix (`192.0.2.0/33`). Records in the RFC 3597 generic form (`A \# 4 c0000201`, a tinydns `:` line) are no longer reported by the text-field checks of the lint.
- **karidns-zone** (#410): an input of more than 64 MiB gives the one message `io.stdin.too-large`, not an extra `internal.oom`. A zone file without `$ORIGIN` is imported
  relative to the zone it is imported for (its relative names were dropped as outside the zone). `apply` writes an RRset whose database row is disabled when the
  change has the RRset as it is (the row stayed disabled and the change said it was unchanged). A NSEC3PARAM salt of up to 255 octets reaches the metadata of a
  presigned zone whole (it was cut at about 140 octets).
- **Zone files** (#410): an owner that starts with `$` (written `\$name`) is a name also on a line that takes it over from the line before (it was refused as an unknown
  directive); the prefix name of an A6 record with a prefix length of 128 is expanded against `$ORIGIN` and keeps its escapes; the error "Missing record type" on
  a line without an owner of its own names that line, not an offset into other memory.
- **Configuration** (#410): `acl-ceiling` refuses a `key`, an `any` or a negated element inside a negated list (`!{ ... }`; `!{ !X; }` is not X) and a named `acl` with a negated key or a negated `any` is refused
  where only a flat list is evaluated (`acl-ceiling`, `ecs-trusted-resolvers`): they were flattened to an allowed key or dropped, which widened the list. A zone listed
  in `catalog-zones` is a catalog zone before the `in-view` check, so an `in-view` of it is refused as for `catalog-zone yes;`. The settings text of a database zone has
  the `also-notify` cap of 256 addresses of the file zones, and does not echo a bad `alias-resolver` value. A `match-clients` that the flat address list cannot say (a negated key, an `any` or a negated element inside a negated list: `!{ 10.0.0.0/8; any; }; 192.0.2.0/24;` matches nobody) selects its view by the list itself, as one with a `key` does; it selected the flat list's clients.
- **The database loader bounds every MANIFEST and CHANGES message by size, not only by rows** (#409): at a start the loader says again which zones
  wait for `karidns-signer`, one CHANGES entry each, all in one message; with about 14,000 such zones the message was over the 1 MiB limit of
  the stream, the loader ended and was started again the same way, and no change of the database reached the Backend until the signer caught up.
  A manifest page of 2048 very long (escaped) names was over the limit too, and the pass ended without a word on every start. A message now ends
  at 2048 entries or about 900 KiB, wherever its entries come from, and a message the encoder refuses is logged.
- **Two views with a profile of the same name: a zone fetched for one view no longer takes the other view's profile text** (#409; `database { }`
  with two sources): on the fetch stream a loader worker sent a PROFILE only in front of the first zone of a batch that used it, and the Backend
  keeps the latest text of a name from any worker, so a zone of a batch read while another worker served the other view could get that view's
  `allow-transfer` / `allow-update` (within `acl-ceiling`) until it was fetched again. The profile now goes with every zone, under the same lock.
- **Database loader, fetch stream** (#409): two lookups of names in one batch that found the same zone each get its body (the second one was
  answered ZONE_FAILED, and its queries had to look the name up again); the summary of a zone says PRESIGNED as its body does (only the first
  `PRESIGNED` row counts, blanks around `1` ignored: rows `0`, `1` gave a presigned summary and an unsigned body, `1 ` the opposite).
- **Signer-wait: out of memory while the loader reads `X-KARIDNS-SIGNER` is an error** (#409): it was taken for "none of these zones is the
  signer's", so they went to the Backend without the hold, and a version the signer had not signed could be served. The load fails and is made
  again instead (the store protocol and the diff loader; in the diff loader also when that read fails with a database error). With
  loader-threads above 1 a zone that cannot be written ends the load at once, as with one thread.
- **A worker, the control thread or a router whose `kevent(2)` wait fails no longer stops without a word** (#407; `udp-receive backend`): a kevent() error
  other than EINTR ended the worker's loop silently, and its UDP sockets (and TCP listener) stayed open in their `SO_REUSEPORT_LB` groups, so the
  kernel went on giving them that worker's share of the clients, unanswered until a restart. Now the worker logs the error (with errno, at most once
  a second) and makes a new kqueue that watches its UDP sockets, IPC queues, TCP listeners, open TCP connections and wake-ups again, after a short
  back-off (nothing that waited in its sockets is lost). After 5 failures in a row with 2 or more workers it gives up, logged: its addresses are marked
  behind for good so the other workers read its sockets (work stealing), and its TCP listeners and connections are closed. With one worker it keeps
  trying once a second (the Manager does not restart a Backend). The same for the control thread (it stopped silently: karictl, SIGHUP / SIGTERM and
  the 1 s housekeeping were gone; now a new kqueue, it keeps trying) and a Frontend router (it ended with status 0 and the server with it; now a new
  kqueue, and after 5 failures a `LOG_CRIT` line with errno and router id and status 1) and the ingest thread of `database { }` (it stopped with
  one line and no zone came from the database any more; now a new kqueue, it keeps trying). The Manager's line of a child that ended names it
  (`Frontend router <n>`, `the Backend`, `the connect broker`) and the signal's name. Test switches `KARIDNS_TEST_WORKER_KEVENT_FAIL`,
  `KARIDNS_TEST_CTRL_KEVENT_FAIL`, `KARIDNS_TEST_ROUTER_KEVENT_FAIL`, `KARIDNS_TEST_INGEST_KEVENT_FAIL` (test build only).

- **WebAdmin: a late `GET /version` no longer redraws the screen over input, and About shows the "service updated" banner** (#404, re-audit R-I9): when the version came after `VERSION_WAIT_MS`, the whole view was drawn again, so text typed meanwhile was lost and the focus jumped to the page; it is now drawn again only when nothing was typed on it, otherwise only the banner of the frame is updated. The About page set the version without redrawing the frame, so its own banner was missing; it now updates the banner only.
- **`karictl ipcstats` shows the reply-admission counters per worker** (#403; `udp-receive backend`): `ipcworker.<n>.admit_paused`, `admit_paused_ms`, `admit_dropped_stale`, `async_dropped` (late plus behind; TCP queries of program and forward zones have no worker and are not counted) and `reply_dropped_full`, next to `ipcworker.<n>.queries` / `stolen` / `lent`, so the worker that pauses or drops is no longer found by patching the server. They add up to the `ipc.worker.*` totals, which are unchanged; they move only on a pause or a drop (no cost on the open path). The reply of `ipcstats` can reach about 47 KB with 128 workers (the buffers of the server and karictl are 64 KB).
- **A worker paused by the reply admission is no longer left alone with its socket, and the admission also bounds how much waits for the router** (#402, re-audit R-I6 and R-I7; `udp-receive backend`):
  - The work-stealing mark of a worker that was behind was cleared when an admission pause ended its read loop, so the other workers stopped reading
    its socket exactly while it could not, and a worker paused before it had read two full batches was never marked at all. A pause now marks the
    socket busy and paused until the worker reads it again. A paused socket is read only by workers whose replies go to another router (one of the
    same router would only add to the router that is behind), only while their own replies would wait at most 50 ms with one more batch, and what
    waited in it 500 ms or more is read without an answer, as its own worker would (`worker.admit.dropped_stale`), by one of them only and never
    after its worker started reading it again; their empty reads count for the paused worker, so its queries are not dropped as stale when it
    opens again.
  - The admission looked only at the age of the oldest reply that waits for the router, so a worker with a backlog to read could put seconds of its
    router's work into its queue within one 200 ms window, and those answers left after the client's 1 s. Each reply now carries a number, the
    router hands back the last one it took, and the worker also stops reading when what waits would take the router 200 ms or more at the rate it
    has been taking them, whatever the age of the oldest (a rate not measured for 2 s is forgotten, so a low rate of an earlier load does not stop
    it after the load changed).
  - On a VM whose clock ticks every 10 ms (kern.hz=100) a burst of replies carries one time stamp, and the router's "taken up to this time" made the
    whole burst look taken after its first reply: the worker read on while ~930 of 1000 replies waited and answered late (flake 124 of
    run_reply_admission_test.sh: 10-1409 late answers in 3 of 10 runs). Replies the router's number says still wait now count as waiting, and the
    depth rule applies at any age (it was judged only from 20 ms on, which a 10 ms tick kept a waiting burst below): 0 late in 10 of 10 runs.
  - (#418) Until the worker had measured the rate at which its router takes the queue, the depth rule judged nothing, and only the age of the oldest
    reply held. On a host short of CPU the worker's checks came about 11 ms apart, so the rate was never measured (a measurement needs checks at
    most 10 ms apart for 50 ms), and a worker read up to ~1900 replies into its queue before the oldest was 200 ms old: they were answered after
    1 s (flake 128 of run_reply_admission_test.sh: part B failed in 11 of 20 runs on a starved test VM). While no rate is known and replies
    wait, the router is now taken to take 500 a second, so at most 100 replies (200 ms of it) are admitted before the first measurement: 0 of
    20 failed. The rate is now also measured when the worker runs only in short slots (its CPU starved): a window goes on across a gap
    while a reply sent before it still waits (the queue never emptied), the busy parts of windows cut short add up to a sample, ending at
    the router's own time of its last number (the router stores it with the number), and such samples are never below the start rate.
    On bare metal under starvation: the late answers went from ~7100 per run to 0 with the router and the worker starved (2.8 k in time,
    against 2.6 k with the start rate alone and 3.5-3.9 k + 7.1 k late before), and with only the worker starved 8.8-9.1 k in time
    (5.8 k with the start rate alone; 16.1 k before, with 0-1 k late). No change at normal load.
  - (#418) Two ways a worker's admission could close for good: a reply tail the worker -> router queue refused for its own reason (EMSGSIZE, with
    `net.local.dgram.maxdgram` lowered below a reply) kept its frame numbers, and a burst that ended on frame number 0 at the 24-bit wrap was
    never handed back (the router skips 0); either left a depth of 1, the admission closed after 200 ms, and a closed worker sends nothing that
    could open it again. A failed tail now gives its numbers back and no frame is numbered 0 (review core#2, external audit F-54).
  - **A parked query for a database zone is answered within 800 ms of its park or not at all** (any load phase: answer within 1 s or stay silent).
    `park-timeout` defaults to 800 (was 1500) and a larger value acts as 800 for the query (the database read it asked for may still wait up to
    `park-timeout`, for the client's next try), also for the new wait a query got when the attach of its zone did not
    work (that wait restarted the park-timeout) and for a query parked again after a wake-up. With a loader slower than the demand, 82 % of the
    parked answers came after 1 s with 1500; with 800 none, and as many were answered.
    With every router behind, a cold burst still had answers after 1 s (up to 1.3 s in 2 of 10 runs): a worker read on while its queue to the
    router was short, because the queries it read parked and left nothing in it, and when their zones came tens of ms later the answers joined the
    queue together (up to 640 frames, 1.14 s of the router's work); and a query read after an admission pause had already waited up to 490 ms in
    the socket before its 800 ms began. The admission now counts the parked UDP queries as answers the worker owes that queue (it stops reading
    when what waits and what is owed would take the router 200 ms), and a query read from a socket the admission had left unread, by its own
    worker or by another that reads it, parks only for what is left of the 800 ms after the time it may have waited there (by the socket's stale
    clock; nothing left: dropped and counted as `store.park.drop.timeout`). Measured: 0 late in 3 of 3 runs (max 566 ms, 8.5 k of 12 k answered
    against 8.6-8.8 k with 0-254 late before).
  - **Behaviour change: `forward-timeout` and `program-timeout` default to 3000 ms (was 2000) and count from when the worker read the query**: the time
    it waited in the queue of the asynchronous threads comes off what the forwarders or the plugin get. With the routers behind, 36-44 % of the
    forward answers left 1-3.5 s late while the admission never closed (it counted only the workers' own replies). A program or forward query is
    now dropped without an answer when it cannot be answered within its budget (the queue predicts too long a wait, or less than 100 ms is left
    when a thread takes it: `ipc.worker.async.dropped_late`) and when the program and forward replies already waiting for the router are 200 ms
    old (they have their own account in that shared queue, so they cannot hold the other zones' answers behind them:
    `ipc.worker.async.dropped_behind`); a WARNING is logged at most once a second while drops go on. A time-out at the forwarders or the plugin is
    still answered SERVFAIL.
  - A router read one worker's queue of replies until it was empty, so a worker that kept it fed held the router while the replies of its other
    workers aged; it now reads at most 4 batches from one queue (or one of its sockets) and serves the others before it comes back.
  - A pause that begins right after the socket was read empty counts the age of what waits from its start; it counted from the last empty read, so
    the first pause after more than 500 ms of idle dropped every query that came in as stale when the worker read again, fresh ones too. After full
    batches the socket may hold queries of any age (a receive time per query would be exact but cost 4 to 10 % more worker CPU per query), so the
    count starts at the last empty read, but at most 200 ms before the pause: a worker reading at its capacity may not read its socket empty for
    seconds while it holds a moment of queries, and its first pause would have dropped those.
  - The router handed back the time of the last reply frame it took; a worker's queue also carries the replies of program and forward zones, sent by
    an asynchronous thread and stamped a little earlier, so an older time could follow a newer one and keep the worker paused for good. The router
    now keeps the latest time, however far behind it is (only an entry idle for 24.8 days or more, which looks later than any new time, takes any).
  - A worker whose own replies wait for its router, or that finds only paused sockets it may not read, looks at the others' sockets every 1 ms
    instead of every 100 µs, and a worker that ends clears its marks.
  - With several listen addresses marked busy (IPv4 and IPv6), the thieves read the address that they read longest ago (one never read first)
    instead of always the lowest, so neither an empty address nor a flooded one holds them while the other one is left unread until its queries are
    stale.
- **Text RDATA that was accepted although it is invalid is an error of its line** (#383, re-audit L-2, follow-up of #381): an X25 address that is not at least 4 decimal
  digits (RFC 1183 §3.1, as BIND), a GPOS value that is not a decimal number (RFC 1712 §3), a type name in an RRSIG, NSEC,
  NSEC3 or CSYNC that is neither a mnemonic nor `TYPEnnn` (it was skipped, so the bit map lost the type; RFC 4034 §3.2, §4.2, RFC 3597 §5), and an A6 without
  its address suffix or prefix name (RFC 2874 §3.1.1) were served as they were; `karicheck zone` and the server now refuse them (`zone.x25.address`,
  `zone.gpos.coordinate`, `zone.rdata.type-name`, `zone.a6.fields`). An A6 with a prefix length of 128 was also served with the prefix name `.` instead of the
  name written in the line.
- **`dnsqps` with `-Q` no longer spins a CPU per thread at moderate rates** (#387): a worker with a send slot of 50 microseconds or more (up to 20 kqps per
  thread, 60 kqps with the default 3 threads) waits for the next slot in `ppoll()` (Linux, FreeBSD; `poll()` in milliseconds elsewhere, which keeps the old limit of 200
  microseconds) instead of spinning on the clock. On a Raspberry Pi 4B (FreeBSD 15.1, sender on 2 CPUs, server on the other 2, -T 3): -Q 20k used 1.99 CPUs and
  reached 17.9 kqps, now 0.65 CPU and 20.0 kqps; -Q 50k used 1.96 CPUs and reached 42 kqps, now 1.04 CPUs and 50.0 kqps; at 50k the p99 of the latency 1.0 ms -> 0.1 ms. At 200 kqps
  (slots of 15 microseconds) it spins as before and the figures are the same.
- **A malformed APL in the text of a zone file is an error of its line** (#381, re-audit L-2): a text item that is not `[!]family:address/prefix`
  with family 1 or 2 and a prefix in range (RFC 3123 §5), such as a prefix of 33 for IPv4, family 3 or an address of the other family, was accepted and the record
  dropped later with a warning, while the wire, `\#` and tinydns `:` forms refused it. `karicheck zone` and the server now refuse the line (`zone.apl.item`); an APL with
  no items stays valid (RFC 3123 §4).
- **`karictl evict` (test builds) and the SQLite3 loader say why** (#380): `karictl evict` answered "no such zone in memory" for every refusal; it now names what holds the
  zone (a zone transfer, a pin / dynamic UPDATE / signer wait, a queued NOTIFY, a reader), says why a view cannot be used (no database block, no such view, several views and
  none named), and keeps the old text for a zone that is not in memory. `karidns-dbloader` on a SQLite3 database in a directory its user cannot write (no `-wal` / `-shm`
  yet) printed only "PRAGMA journal_mode: attempt to write a readonly database"; it now names the two files, the directory and `loader-user`.
- **A binary installed by hand ran without the zone store, and a large database then took the server down** (audit L12): the
  default store `/var/db/karidns/store` was used only when `/var/db/karidns` existed (the package and `make install` make it), and
  otherwise the store was off with a NOTICE. Without the store and without `memory-limit` every database zone stays in memory: on a
  1 GB host 1,000,000 SQLite3 zones made the kernel kill the Backend and the server stopped (with the store the same zones ran at
  209 MB). A start as root now makes `/var/db/karidns` (root, 0755, as the package does; one level, in the Frontend before the
  privileges are dropped) and the store is on by default; when it cannot be made (not root, an error) or the default directory
  cannot be used, the line is a WARNING with the path and the fix. Without the store and without `memory-limit` the server also logs
  at CRIT, naming `store "<directory>";` or `memory-limit`, when its estimate of the Backend is above the RAM (after the load), or,
  during the first load, when the zones read so far need more than three quarters of the RAM. A log only: the start goes on.
- **The run-time memory warning said "0 zones were read from the database" while zones were attached from the store** (audit
  L13): the warning `memory-limit ... is too small for the traffic` counted only the loader's installs. With the store it now says
  `N zones (N/s) were attached from the store`, and the reads of the database only when there were any.
- **The memory advice ignored the page cache a zone store in `map` mode needs, and asked for a higher `memory-limit` even above
  the RAM** (audit L18, #382): queries read the store's tables and their zones' image pages whether the zone is attached or not, so
  the RAM must hold those pages beside the Backend's heap, and a higher limit only takes page cache for heap (a 10 GB VM with
  1,000,000 zones paged in 1.4-2.1 million pages per 120 s once a memory hog left about 2.2 GB). The `map` estimate now counts
  what was measured (image + 440 B a zone, 0.9 KB of heap) and charges the tables only up to `store.tables.private_max`; when the
  store's pages, the heap, the loader and the system need more than the RAM the start says so at WARNING (`karicheck db`:
  `db.memory.ram-small`; `karictl dbstatus` `memory:` `| ram: ... status=short`; `store.memory.ram_*`), and at run time a Backend
  that keeps faulting pages in from the disk (64 faults a second or more) is told that a higher `memory-limit` does not help. The default formula is
  unchanged (karidns(8) "The RAM for the store's pages" has the sizing rule).
- **A malformed Extended AXFR `TINYDNS_WRAP` record was stored without RDATA** (#345): a secondary that received a 65406 record whose
  wrapped RR did not parse, or did not fit 4096 octets, stored an RR of the wrapped type with no RDATA and served it (octets after the
  wrapped RDATA were ignored). The transfer is now refused and the zone keeps its copy, as for any other malformed RR (log: `rejecting transfer: ... TINYDNS_WRAP ...`).
- **The summary of a fetch carried no NOTIFY addresses** (`memory-limit` without the zone store): `karidns-dbloader`
  answered a summary request (`FETCH_REQ` mode 1) with the apex of the zone (`ZONE_BEGIN` tags 15 to 21) but not
  with tag 22, the addresses of the NS targets outside the zone that it had looked up in the database; the
  summaries of a batch carried them. The Backend asks for such summaries after a reload that makes zones out of
  memory keep an apex (`notify no` to `yes`, an `allow-transfer` added). When such a summary brought a new serial
  (the zone had changed in the database and was not reloaded yet), the NOTIFY sent from it reached none of the
  name servers whose address is in another zone that is out of memory too, and the batch of the same serial
  that followed sent none either: those secondaries found the change at their next refresh. Both kinds of
  summary now go through one encoder of tags 15 to 22 (`kdb_enc_apex()`). Tests: `test_batches_07` in
  `test_db_sqlite3` (the summary on the wire), `run_db_batch_reads_test.sh` (`naddr=18`, both drivers),
  `run_db_notify_test.sh` (`notify no` to `yes` with a serial that was not reloaded).
- **`karictl notify` refused a database zone that is out of memory** (`memory-limit` without the zone store): it
  answered `ERROR zone is not served from the database (hidden by another zone of the same name)` and sent no
  NOTIFY. It now sends from the apex the server keeps for the zone (`OK (the zone is not in memory: sent from its
  apex)`), as when the zone changes there; a hidden zone keeps the old answer and a zone with no version loaded
  gets `ERROR the zone has no version loaded from the database ...`. The siblings: `zonestatus` said `(no version
  loaded)` for such a zone and now says `(not in memory: memory-limit; a query reads it)`; `rollback` tells a
  hidden zone from one taken out of memory. Test: `run_db_notify_test.sh`.
- **NOTIFY missed name servers whose address is in a zone that is out of memory** (`memory-limit` without the zone
  store): a zone in memory found such an address only in the glue of that zone's apex, so a host that is not an NS
  host of its own zone (`ns2.provider.test` when `provider.test` is served by `ns1.provider.test`) got no NOTIFY;
  a zone taken out of memory kept an apex made from its image, which has no address of a host outside the zone,
  so its NOTIFY (`karictl notify`) reached none of them until the next change; and a zone out of memory with no
  apex (more than 8 NS names) notified the `also-notify` list only. The zone that holds the address (or the zone
  itself, when it has no apex) is now read as a query reads a sibling for its glue, and the NOTIFY waits for it
  in the control thread's table of waiting NOTIFYs (at most about 8 seconds, one NOTIFY per host), as it did
  already for the zones of the store. Behaviour note: a zone read for a NOTIFY stays in memory
  afterwards and leaves it under `memory-limit` like any other, as with the zone store. Test:
  `run_db_notify_test.sh` (with `karidns-evict`), `test_dynamic_update_engine`.
- **`make karidns-dbloader-asan` failed on FreeBSD with the SQLite3 driver only**: the sanitizer flags lacked the
  `/usr/local/include` the normal build has, so `sqlite3.h` was not found (CI built it with libpq, whose include
  directory is the same). `ASAN_CFLAGS` and `TSAN_CFLAGS` now carry the search paths of `CFLAGS` (every ASan /
  TSan build, `karidns-zone-asan` too).
- **karicheck named a refused tinydns field `zone.syntax`** (#333): the parser refuses a `3` / `6` line whose `ip6`
  field is not 32 hexadecimal digits, a `%` prefix above `/32`, and SRV / NAPTR / SSHFP numbers or an SSHFP
  fingerprint that are not valid, before the zone checks that have a code for them run, so `zone.tinydns.ipv6-hex`
  and `zone.location.prefix` were never printed for a real data file. The error now carries that code
  (`zone.tinydns.ipv6-hex`, `zone.location.prefix`, `zone.srv.port-range`, ..., also in `karidns-zone import`); the
  line is still refused. The zone checks of the raw lines that could no longer fire are gone, and a tinydns SSHFP
  record gets its algorithm / fingerprint finding once, not twice. Behaviour note: an empty `ip6` field of a `3` / `6`
  line is accepted (no address, no record: docs/karidns.md and the parser); `karicheck` no longer reports it as a
  `zone.tinydns.ipv6-hex` error.
- **A tinydns `:` line took an NID, L32, L64, EUI48 or EUI64 of the wrong size** (#334): `:x.example:104:` (an NID
  without RDATA) was loaded, and the zone file it was exported to (`NID \# 0`) did not load. The `:` line now follows the
  one rule of `\# <length> <hex>` in a zone file, the type's RFC wire format (RFC 6742 §2.1-2.3, RFC 7043 §3.1, §4.1).
- **An AXFR, IXFR, UPDATE or loader zone image took an NID, L32, L64, EUI48 or EUI64 of the wrong size** (#335): the
  wire decoder kept them as octets of any length, and a zone image was not checked for the size of any fixed-size type
  (A and AAAA included). Now the one table of fixed sizes refuses them on every path: the transfer is rejected and the
  old zone kept, an UPDATE gets FORMERR, a loader image fails its zone. `karicheck zone` and `karidns-dbloader --check`
  warn about an LP whose FQDN is its owner name (`zone.lp.fqdn-owner`, RFC 6742 §2.4.1.2).
- **The structure of the RDATA is one rule for every path** (#338): a DS digest, an SSHFP fingerprint or TLSA data of
  the wrong size for a known digest / fingerprint / matching type, a ZONEMD digest of the wrong size, a CAA tag that is
  not 1-255 letters and digits, an HINFO that is not two strings, and the other rules of karidns(8) "The structure of
  the RDATA" were served from a zone file (`karicheck` reported some) and kept from a transfer, so the zone failed when
  it was written out and read again. Now such a record is an error of its line (with the karicheck code of the rule) and
  the zone file or database zone is not loaded, a transfer is
  rejected and an UPDATE gets FORMERR, as BIND does (BIND does not check the TLSA sizes). A malformed RRSIG, NSEC, NSEC3,
  DNSKEY or DS from a transfer is refused too (it was kept as octets). A third HINFO string is a syntax error (it was dropped), and so is a tinydns `_` line whose
  SHA-1 / SHA-256 fingerprint has another size. New `karicheck` code
  `zone.tlsa.data-length`.
- **A TXT with RDLENGTH 0 from a transfer or an UPDATE is refused** (#338): it is not TXT RDATA (RFC 1035 §3.3.14: one or
  more strings). The transfer is rejected and the old zone kept, the UPDATE gets FORMERR, as in BIND; before, the record
  was dropped and the rest applied.
- **APL, IPSECKEY, HIP, SVCB / HTTPS, AMTRELAY, DSYNC and TALINK are held to their structure too** (#339): APL items
  (RFC 3123 §4), the IPSECKEY gateway (RFC 4025 §2), the HIP HIT, key and rendezvous servers (RFC 8005 §5), the AMTRELAY
  relay (RFC 8777 §4.2), the DSYNC target (RFC 9859 §2.1), the two TALINK names, and the SVCB / HTTPS SvcParams: key order,
  `mandatory`, `alpn`, `no-default-alpn`, `port`, the address hints, `ohttp` (RFC 9460 §2.2, §7, §8, RFC 9540 §4; unknown
  keys stay opaque). New `karicheck` code `zone.svcb.params`. SIG and NXT from the wire with compressed names are kept
  with the names written out (RFC 3597 §4); they used to keep the pointers.
- **Zones kept without an image stayed so after a full disk had room again**: when the zone store's file system was
  full, the first fill (or the fetch of changed zones) kept zones without an image and ended; when room came back the
  store only logged it, and those zones were read from the database for every query until `karictl reload`. The end of
  the degraded state now starts the fetch of those zones again (no reload), the fill does not go through the store
  again while it is full, the state no longer flips back to `ok` while images are still refused (the journal's band is
  counted), the free space is read once a second while the store is low or degraded (`store.space.level` goes back to
  `ok`), and the log says how many zones are fetched again (`store.space.room_again`).
- **karicheck looked at the default store directory when `zone-store` named another** (#320): with
  `options { zone-store "<dir>"; }` and no `store` in the database block, `karicheck db` took the file system of
  `/var/db/karidns/store`: the "memory on ZFS" line (ARC + Backend heap) and the COPY / MAP mode of its estimate
  followed the wrong directory, and `karicheck conf` skipped the start's existence and owner checks of the store
  directory. Both now resolve the directory with the server's own function (`db_store_dir_cfg()`, moved to the
  configuration code). The server's "the zone store was created" line named the default directory in the same case.
- **Database zones that a reader accepted and the loader could not encode** (#264, found by `fuzz_pdns_content`): an
  NSEC3 next hashed owner name that decodes to no octet was encoded with hash length 0 (RFC 5155 section 3.1.6: 1 to
  255), and the zone serial was read from the reference SOA serial cut to 40 characters (a serial with many leading
  zeros read 0). The encoder refuses the empty hash (the row fails with its record id; zone files too), and one reader
  takes the serial, the timers and the reference serial with all their digits. No memory-safety issue: the image
  self-check caught both.
- **WebAdmin: a screen that needs `GET /version` is drawn once** (#285): after a sign-in it was drawn twice (the
  forced two-step screen sent `enroll` twice), after a TOTP confirmation or a sign-in in another tab it stayed without
  the version. It is drawn when the version has come or failed, or after 5 s without it and again when it comes.
- **karidns-tapstat: a second connection of a throttled sender was starved** (#298; `-l`): the connections of one sender
  share its byte bucket, and the one read first in every round took every refill, so a second connection was not
  read until the first had finished and its handshake went unanswered for seconds (the sender gave up waiting for
  `ACCEPT`; the flake of run_tapstat_test under the -j 4 suite). Each refill now goes to the connection after the one
  that read data last. A handshake is read while the sender is paused, exactly the rest of its current control frame
  and never a data frame behind START. A data frame header before START is refused at the header, before anything is
  allocated for it.
- **Out of memory while a zone element is retired** (#295): when the retire queue could not take an element (database
  zones: a zone taken out of memory, a staged attach), the element was freed after a wait of 60 seconds whether or
  not the readers had left. It is now freed only when they have; a reader that stays past the wait leaves it in
  memory (leaked), with one `[EpochRCU] out of memory retiring ...` error line.
- **Replies seconds late on FreeBSD 14 under memory pressure** (#297): FreeBSD 14 swaps out a whole process that has
  slept longer than `vm.swap_idle_threshold1` (2 s) when memory is short, and an idle UDP router was swapped out:
  the replies of its workers waited until it was read back from swap (3 to 12 s on the loaded 14.4 CI runners, the
  flake of run_webadmin_versions_test). The routers, the connect broker and the manager now wake once a second. FreeBSD 15 does
  not swap processes out.
- **NXNAME questions** (#293; RFC 9824 §3.5): a query for type NXNAME is answered FORMERR with EDE 30 from this server's own
  data, and an MQTYPE-Query option that lists NXNAME is FORMERR (RFC 10029 §3.3); before, it was answered NODATA.
  Forward and program zones relay it as before. `KariDNS_RFC_GUIDELINE.md` was checked against the
  RFC texts: titles, section numbers and moved source files corrected.
- **Zone store tables in private memory** (#262): a first fill of 100M zones was killed after 8.6 min (13.5 GB of private
  table pages, swap full). A fuzzy checkpoint now gives the written private pages back to their file, and a checkpoint is due
  when the private pages grew by `tables_private_max` (default RAM/32, 64 MiB .. 1 GiB); new `store.tables.private_*` stats.
- **Zone store indexes in a first fill** (#263): the ix / sx indexes no longer grow in anonymous memory during the
  listing pass of a first fill (about 165 B a name, never given back; 100M zones x 10 went to swap on a 16 GB host).
  New names go to a bounded index delta, and after the pass the indexes are built once, in files, within an eighth
  of `memory-limit` (`store.index.delta.*`, `store.index.build.*`). 1M zones x 10 at `memory-limit 256M`: peak private
  index memory 42.7 MB to 16 KiB, fill time 37-41 s to 40-43 s. No format change.
- **Zone store tables and swap** (#263): above `store-table-memory` (new, restart-only; default the RAM less
  `memory-limit` and a quarter of the RAM) the server deactivates the clean file pages of the store's tables, index
  and first-fill runs a slice at a time, so the kernel frees them before it swaps other memory (100M zones on 16 GB
  swapped before).
- **Stop with a zone store** (#263): the manager gives a backend that is writing the clean checkpoint of its zone store up
  to 120 seconds (it logs at 10 seconds that it waits; a second SIGTERM still kills at once). Before, a kill at 10
  seconds while the fsync() calls waited for the disk made the next start go back to the last bulk checkpoint of a
  first fill, at worst to an empty store.
- **NSEC3 Opt-Out**: below an empty non-terminal that exists only above an insecure delegation the server now uses
  the closest provable encloser (RFC 5155 section 7.2.1); NXDOMAIN and DS answers validate (#180).
- **Cookies**: the server cookie checks now come before the forward / program dispatch and before every
  REFUSED / SERVFAIL, and no answer carries BADCOOKIE's upper RCODE bits on another RCODE (wire RCODE 21 / 18) (#243).
- **Router**: a refused batch is spilled to the next worker instead of dropped, and the socket buffer size is set
  correctly under a low `kern.ipc.maxsockbuf` (#224).
- **Transfers and reload**: an outbound transfer no longer holds an RCU read section for its whole duration, so
  reloads, UPDATEs and database batches no longer wait for it; a reload no longer stalls up to 60 s behind a long
  reader (#183).
- **Store**: `ENOMEM` on open is not damage and no longer moves the store aside (#209); a power cut on UFS no longer
  loses the superblock or the journal tail (#209); a zone id reused by another zone, `adopt_job()` without a view and
  a fetch-stream buffer shared by two streams ("bad magic" under load) are fixed (#191); a quarantine reopens the
  store (#203).
- **signer-wait with the store**: PostgreSQL scans outside a snapshot, SQLite3 holding zones the Backend did not have,
  and the missing version stamp of a one-zone reload (#237).
- **Memory accounting**: `memory-limit` counts the per-zone fixed cost and the allocator's real block sizes (it used to
  count about 1.2 of about 3.1 KB per zone) (#184).
- **Start-up**: a refused start cleans up what it made (#179); the Backend's virtual size is no longer 5.9 GB on a
  small host (#211).
- **dag**: `+idnin` follows dig 9.20 (#197, #200).
- **karidns-zone**: an import reports a record that cannot be encoded as an error instead of dropping it; RRSIG times are
  read by the parser's reader (no 31 February); `export --force` keeps the permission bits (#247).
- **Zone parser**, external audit of 2026-12 (#415): a `\<newline>` inside the quoted right-hand side of `$GENERATE` is an error (it made more lines, records and
  directives than the caps and `max-records` counted), and the text may make no more than twice the `max-records` of the zone and 64 Ki records while it is read (a line, `$GENERATE`, `$INCLUDE`; `too many records (limit N)`; a memory backstop: the exact limit is still checked after the records that are left out, as BIND counts); a parenthesis in a `$GENERATE` line is "unbalanced parentheses" as in BIND, and a `$$ORIGIN` owner is a name (`\$ORIGIN`), not a directive; `\#` with no length is an error (BIND refuses it; it was read as text RDATA); an error in a relative RDATA name
  points at the name; a `(` left open by a `;` comment at the very end of the text is an error (the record was dropped and the zone was valid); an SOA in the `\#` form is read into its seven text fields (serial, timers, lint, UPDATE and transfers see the same record as for the text form), and a ZONEMD in the `\#` form is read from its octets (`karicheck zone` verified the text form only).
- **Configuration**, external audit of 2026-12 (#415): a `key { }` or `control-channel { }` secret of white space only is an error (it decoded to a key of no octets, and
  `karictl` and the TSIG check used it); a sample placeholder secret with white space round it is still the placeholder; the placeholder as the `tsig-key` of a zone is an
  error like in an ACL; an `alerts { interval }` outside the range of a 32-bit number is an error without undefined behaviour.
- **karicheck / karictl**, external audit of 2026-12 (#415): `karicheck zone` and `zones` skip a zone that has no file (forward, or a master without `file`) instead of opening
  a file named `(null)`; `karictl stats <zone> [<view>]` refuses a name with white space or a control character (a newline made a second command) and a name too long for the
  line, and prints no stack garbage when the server closes the connection; `karictl status` accepts the exact reply length only.
- **dag / dnsqps**, external audit of 2026-12 (#415): `dag --replay` copies an NS target of 255 characters or more with its NUL and escapes the capture path in the JSON
  summary (and a byte that is no UTF-8 as `\u00XX`); the CA files and client certificate of one line of a `dag -f` batch no longer carry over to the next line (a TLS context for each set of settings; a `+keepopen` connection is reused only for the same CA file, certificate, host name and kind: TCP, DoT, DoH); `dnsqps` frees a
  lost query behind a young slot at the timeout, as it did before the IDs skipped busy slots.
- **dag `+ldnsz` with one response prints `https://ldns.jp/#dnsz=...`** (#468), not `/?dnsz=`: the web server refused the URL of a large response as too long, and a fragment is not sent to it. The payload is the same; a
  script that reads the URL has to expect `/#dnsz=`.
- **tinydns data / PowerDNS rows**, external audit of 2026-12 (#415): a tinydns record is never made with a NULL string when the arena is full (the parse fails); numbers
  are read over their length; an escaped dot (`a\.b`) is no label border in the occlusion, empty-non-terminal and NSEC `ordername` code of a presigned zone, and a NUL octet in a
  LUA string is `\000` in its row, not the end of the code.
- **A NOTIFY that came during a transfer of the zone was lost** (#464): the secondary answered it, and forgot it when it saw that a transfer was running. When the primary had changed
  again after that transfer began, the secondary served the older version until the next refresh time (hours, or a day). The request is now kept and served right after the
  transfer, as BIND does. The same holds for `karictl retransfer` and for `karictl reload <zone>` of a secondary: the command was lost when the running transfer installed
  its version, or it kept that version out of the stored copy. It now starts from the beginning when the transfer is over. (#467) Both were also lost when the thread of the transfer could
  not be started (no memory, too many threads); the server tries again now.
- **TCP clients that do not read their answers held the server up** (#464): the thread that had made an answer waited up to `tcp-idle-timeout` for the client to take it, and served nobody
  else meanwhile: not its other TCP connections, not its UDP queries. The threads of the forward and program zones waited the same way. No thread waits for a client now: the
  part of an answer that the client does not take at once stays with its connection, which is not read meanwhile, and goes out when the client reads again. The limit is as before,
  `tcp-idle-timeout` for each answer, then the connection is reset. An answer that is taken at once (nearly all of them) is sent as before. Zone transfers have a thread each and are not changed.
- **A message with thousands of questions was read to its end before it was refused** (#464, #467): more than one question is a FORMERR (RFC 9619), but all of them were read and compared first.
  With more than 64 questions KariDNS now answers FORMERR at once, without the questions, whatever the opcode. Up to 64 it answers as BIND does, as before.
- **An answer could hold a name that points to itself** (#464): when the RRset of an extra type (MQTYPE) or a referral did not fit and was taken out of the answer, the table of the name
  compression kept the names of that part, and what was written there next could point to one of them, for example the SOA of a NODATA answer. Only names that are part of the
  answer are pointed to now.
- **A secondary that came back during a pass over the stored copies lost its copy** (#465): a secondary zone of `karidns.conf` that was removed and configured again (or added, with a copy
  in the store) while the server looked for copies of zones that are gone had its copy deleted; it had no data until the next refresh, and none after a restart without
  a primary. Any rebuild of the configuration now puts the deletion off to the next pass; it did so only when the configuration had a catalog zone, and (#466) only when the rebuild came before
  the first deletion of the pass.
- **The end of an old transfer deleted the stored copy of its zone** (#465): when a secondary zone was removed and came back (a reconfiguration, a change of its catalog) while a transfer
  of it ran, the end of that transfer wrote the older version over the copy of the new zone and then deleted it: no copy until the next refresh. A transfer whose zone has been replaced
  writes no copy any more, for zones of `karidns.conf`, catalog zones and their members as for zones of a database; also (#466) when the zone is replaced at the moment of the write.
- **A zone read while memory was short could be loaded with wrong data** (#467): a record for some clients (`$LOCATION`, `$ECS-SUBNET`) became one for all, in a zone file and in an Extended AXFR, or a
  relative name stayed without its origin. Such a load or transfer fails now, and the version before stays.
- **A database zone that changed from secondary to primary sent no NOTIFY** (#467), although its serial was newer than the one its own secondaries had; they saw the change at their next refresh.
- **karicheck accepted a catalog zone with two `version` records** (#467); the server does not process such a zone (RFC 9432, section 4.2.1), and karicheck says so now.
- **WebAdmin on PostgreSQL answered 500 for a record that is too long for the database** (#468; more than 65535 characters as it is stored, e.g. a very long TXT): it is a 422 that says so now.
- **WebAdmin: the update button could ask for the reload of a zone that was given to the signer a moment before** (#468): the check and the request are one transaction now.
- **The signer waited without an end for a PostgreSQL server that did not answer** (#467): nothing was signed until somebody started it again. Statements and the wait for a lock have a limit now,
  and after 16 minutes without an answer the signer stops, and its service starts it again with a new connection.
- **A view with `database none;` answered from the database** (#466): after a `reconfig` that gave a view this line, the zones of the database it had in memory were served until the restart, and with
  the zone store what the store still had of the view was served after a restart too, for every name that no `zone` and no catalog member had. Now such a view serves no zone of the database from the
  `reconfig` on: a query for one is REFUSED, or answered from the catalog member of the name. The zones stay in the store, and are served again when the line is removed.
- **The store's zones of a view were dropped at a start after a `reconfig` of its database** (#466): when a `reconfig` removed `database none;` from a view that had it at the start, or gave a view another
  `database-file` or `database-schema`, the next start took the zones that the store had of this view for those of another database and deleted them. They were read from the database again; while it
  could not be reached, the view had none. They are kept now once the server has read the whole list of zones of the new database; a restart before that still drops them.
- **A view that got its former database back kept answering from the other one** (#466): after a `reconfig` from one `database-file` or `database-schema` to another and a second one back, the server went on
  from the place in the change log where it had left the first database: zones that had not changed since were missing, and those of the other database were still answered, until `karictl reload -force`.
  After a change of the database the server reads the whole list of zones again now, in both directions.
- **TCP clients got no answer for seconds while more UDP queries came than the server could answer** (#467): a worker read its UDP queries until none was left before it looked at its TCP
  connections. It looks at them after at most 1,024 queries of each listen address now.
- **Zones of the database that were not in memory could get no answer for seconds while a `reconfig` read a big file of a new zone** (#467):
  the files are read before the zone tables are locked now.
- **After a `reconfig` that changed the order of the views or the database of a view, clients could get the data of another view** (#467), when the loader was reading from the database at that moment;
  when views were removed, the loader could start again and again, and zones that were not in memory got no answer.
- **Dynamic Update: a SOA in the message changed one of several SOA records** (#465): in a zone with a SOA for each group of clients (locations, tags) the other SOA records kept the old serial, so
  some secondaries did not see the change. Every SOA record of the zone gets the new serial now, as with an UPDATE without a SOA.
- **Dynamic Update: a CNAME, DNAME, SOA or WKS could replace the record of one group of clients** (#465): in a zone with tagged records (`$LOCATION`, `$ECS-SUBNET`, tinydns locations) the first record of
  the type was replaced, whoever it was for. A record of an update has no tag, so it replaces the one without a tag now and leaves the others; when there is none without a tag, a CNAME,
  DNAME or WKS is added, and a SOA replaces the first one as before. (#467) Deleting an RRset, or everything at a name, deleted the tagged records too, and the last NS without a tag could
  be deleted when there was one with a tag; a prerequisite with the records of an RRset never held when there was a tagged one. Tagged records are left alone and do not count now (#468: also for the other prerequisites and for `update-policy`).
- **A large IXFR kept a secondary busy for a very long time** (#465): each deleted record was compared with every record of the zone. The record is looked up by its name now: 40,000 deletions in a
  zone of 80,000 records take 0.1 s of CPU time instead of 22 s. The result is the same, also the order of the records. (#468) The same when the records are all of one name, and for the
  primary, which compared every record of a name in one version with every one in the other.
- **An IXFR that deletes a record the secondary does not have was applied without a word** (#465): the new option `ixfr-missing-record ignore|axfr;` (`options`, `view`, `zone`, `server`) says what happens.
  `ignore`, the default, does what BIND 9.20 does: a WARNING, one for the transfer, and the rest is applied. `axfr`: a WARNING, and the whole zone is asked for at once.
- **Names chosen to collide made the load of a zone very slow** (#465): 100,000 names with one value of the hash kept a start, a reload, a transfer or an UPDATE of that zone busy for minutes, as did
  records of one name with chosen tinydns time stamps. The tables of a build and of its checks use a hash with a random key of the process now, and the difference of two versions that is kept for IXFR
  is found along the sorted names of both. A reload of such a zone takes 0.5 seconds instead of 227, as long as of any zone of this size. A normal zone of 1,000,000 records: the first load takes 1 to 3 %
  longer, a reload is about 7 % faster and an UPDATE about 3 %.
- Test-timing flakes fixed on the way (#189, #190, #207, #231, #232, #235 and the `tests:` pull requests) change no
  behaviour.

### Performance

Numbers are from the pull request bodies. They are measurements on the project's lab hosts (FreeBSD 15.1; the
server on the 8-CPU Xeon test server with 8 CPUs and a one-queue em0, or on a VM; the client on another host), not guarantees.

- **A name that does not exist costs the same however many labels it has** (#464): the search for a wildcard, a DNAME and the closest encloser went up the name one label at a time
  and searched the zone at each, once more for each type of an MQTYPE query. Now the search that shows that the name does not exist also gives the closest ancestor that can exist, and
  the walks begin there. The answers are the same (9 million questions to 30,000 random zones, octet by octet). 200,000 names with a wildcard, one CPU: a name of 120 labels 109 -> 1.6 us, one
  of 5 labels 2.7 -> 0.8 us, one of 1 label 0.68 -> 0.73 us; a name that exists 0.21 us as before.
- **Routers and workers** (#226, #227, #230; the 8-CPU Xeon test server, 8 CPUs, 20,000 zone-file domains, loss at most 0.1 %):
  - routers = half the CPUs: 550k qps (2:6, netmap) to a client-limited 650k offered with 4:4; sockets 475-480k to
    600k (`-T 3`) and 625k (`-T 4`) (#226);
  - one CPU (cpuset), 2 routers + 6 workers gave 90k qps against 175k with 1 + 1 (#220);
  - workers reading their own sockets (#227) and reply packing (#230): worker CPU at 550k 72 % to 55 %, router CPU
    46 % to 36 %, `memset` of `edns_info_t` 9.5 % to 1.2 % of the worker; 1 CPU 120k to at least 210k, 2 CPUs 225k to
    300k. Known: with packing the routers lose 0.13-0.23 % at 650k and above on the one-queue NIC (#230).
- **Work stealing between workers** (#283; `udp-receive backend`, 2 or more workers, no option): an idle worker reads
  a batch at a time from the socket of a worker that is behind, so a few client flows no longer fill one worker's
  socket while the others wait; `karictl ipcstats` shows `ipcworker.<w>.stolen` and `.lent`. the 8-CPU Xeon test server, default 4R+4W,
  20,000 zone-file zones, `minimal-responses yes`, dnsqps from the client host, at most 0.1 % loss: 24 flows 800k to 1.0M qps;
  192 flows unchanged at 1.0M, about the 1 GbE wire for these answers. 4R+8W at 24 flows: 825k.
- **No per-query lookup of the zone's configuration** (#275): the entry remembers its `zone { }` block for the
  configuration in force. Same setup as above: 192 flows 900k to 1.0M qps, 24 flows 775k to 800k.
- **Database fetch path** (#184): 500 to 2,638 zones/s with defaults, average latency 8 to 1.5 ms, maximum 0.65 s to
  22 ms.
- **The view mapping of a fetch batch in one statement** (#324): `karidns_domain_views` was read zone by zone
  (PostgreSQL: three round trips a zone, also with an empty table). First fill of 100,000 zones x 10 records on
  PostgreSQL 17 (a FreeBSD VM, tmpfs, `loader-threads 4`, 3 runs): 322k statements to 26k, PostgreSQL server CPU 6.9 to
  2.1 s, loader CPU 4.7 to 3.9 s, wall 5.1 to 4.1 s; the store the same.
- **The other per-zone reads of the loader in one statement per 128 zones** (#324 follow-ups): the lookups of a batch
  (the view mapping of every candidate and the stamps of the answers), the names a batch of bodies misses (PostgreSQL:
  one scan of `domains` with `lower()` instead of one per name), the apex of summaries (a summary fetch no longer reads
  the apex rows and the tags of every zone of the source); and on PostgreSQL the scans of `domainmetadata`,
  `cryptokeys` and the three extension tables are skipped in a snapshot where the table has no row (one statement asks
  per snapshot; exact, a row written later is seen by the next snapshot). a FreeBSD VM, PostgreSQL 17, tmpfs, 100,000 zones x
  10 records, 3 runs: first fill 26k statements to 14k, PostgreSQL server CPU 2.0 to 1.5 s; 4,000 lookups in rounds of
  32 with two views 17.7k statements to 2.6k, PostgreSQL CPU 0.94 to 0.15 s; the answers and the store the same.
- **Cold start of 10M zones on ZFS COPY** (#193, #194; 8 vCPU VM): 95 % of the steady rate after 4-5 s instead of
  7-17 s; with a 3 GiB ARC 239-340k qps against 129-182k.
- **First fill** (#194, #195, #204, #206): the manifest pass under 400k qps load 110-125 s (was 287 s) at 10M zones on
  UFS; no REFUSED in the first second (180-273 before); writer hold maximum 1919 ms to 9.3 ms (#204); the unlogged
  bulk fill writes 4.27 GiB to the device instead of 23.3 GiB for 10M zones on ZFS, fill 410 s against 454 s (#206).
- **Attaching zones from a ZFS store** (#259; the 8-CPU Xeon test server, SATA SSD, 10M zones x 100 records, memory-limit 2G, uniform
  load of new names): images aligned to the record read 1.00 records per attach instead of 1.61 and the store
  attaches 26-27k zones/s instead of 20.6-21.9k (25k qps answered without loss, about 16k before); the eviction
  rounds no longer hold the registry lock for up to 2048 detaches: at 14k qps the client p99 29-46 ms to 7 ms.
- **Stored zones that leave memory are attached again by the worker** (#376; MAP mode). The worker's check that a
  zone's image is in the page cache now reads a residency bit per page of the segments (seeded and swept by the
  residency thread, set by the store threads' reads), trusted while its chunk of 64 pages was looked at within 2 s and
  kept fresh by the workers' own asks; before, the knowledge of an image page lasted a second from the last read of
  that page, so under `memory-limit` evictions a zone asked again later parked although its pages were mapped. 100k
  zones, `memory-limit 80m` (a quarter of the zones fit), 50k qps uniform on a 6-vCPU VM: parked 11,059 to 17 a
  second, p99 0.43 to 0.08 ms, p99.9 0.92 to 0.22 ms; a burst of first queries after a restart parks about 1.3 %
  instead of about 25 % (66 % on a Raspberry Pi 4). New counters `store.cold_page.res_swept`, `.res_found`, `.res_cpu_us`,
  `.res_pressed_s`, `.res_ask_looks`, `.res_ask_skipped`, `.res_trusted_set`, `.res_trusted_gone`; `.res_stale` now
  counts set bits whose chunk was not looked at within 2 s, and the misses while page reclaim withdraws the trust.
  FreeBSD's `mincore(2)` reports a mapped page as not resident when another thread changes the process's map during the
  call (kern_mincore() restarts its scan and zeroes what it had written): such a page is asked about again alone, up to
  four times, before its bit is cleared (`.res_mincore_retry`); this lowers the odds of a false "gone" and does not rule it out.
- **Clean open** of the store: 9 ms at 1M zones, 23 ms at 10M (#185).
- **Backend heap**: a small attached zone 739 B (was 1128 B) (#185); `zone_db_entry_t` 1032 to 584 bytes (#184); the
  Backend's virtual size on a 512 MB host 5.9 GB to 1.0 GB (#211).
- **Small hosts: about 6 MB less resident memory**: the Backend no longer clears its async I/O queue (4096 entries,
  about 6 MB of BSS that is zero already) at start-up, which made all of it resident; Backend RSS on a minimal
  configuration 31.9 to 25.8 MB, anonymous resident memory 21.4 to 15.4 MB (a FreeBSD VM).
- **WebAdmin / karidns-zone**: the RRset page right after a bulk load 124-678 ms to 3-4 ms after the automatic
  `ANALYZE` (PostgreSQL 18, 100k records) (#187).

### Documentation / tools

- **make**: `dag`, `dnsqps`, `dnsqps-asan`, `dnsqps-tsan`, `karidns-zone`, `karidns-dbloader` (and their `-asan` / `-tsan` / `-evict`
  builds), `karicheck-codelog`, `karidns-tapstat-asan`, `tests/db/zone2kdb`, `tests/db/zone2sql` and the fuzz harnesses are file targets:
  a second `make` with no change links nothing (the `fuzz_*` names stay as aliases). A change of `DB_DRIVERS` still relinks the loader
  and `karidns-zone` (a stamp file per driver list, docs/building.md) (#345).
- `karictl store` shows the time the fill's limit was below its maximum (`store.ingest.fill_throttled_ms`), the part of it
  with a checkpoint as the only reason (`.fill_throttled_ck_ms`) and the limit used last (`.fill_limit`); docs: the
  fill's share while held is a quarter of `fetch-concurrency` (4 by default), not 32 bodies (#323).
- dag prints type 128 as `NXNAME` (RFC 9824), also in NSEC type bit maps; dig 9.20 prints `TYPE128` (an intentional
  difference, docs/dag.md) (#293).
- `karicheck zone` and `karidns-dbloader --check` (`dns_zone_lint.c`) warn about the NSEC chain (a duplicate NSEC, one
  below a delegation or outside the zone, the canonical order, closure at the apex, gaps, the type bitmap; RFC 4034
  4.1, RFC 4035 2.3) and the SOA timers (RFC 1912 2.2, RFC 2308 5): 9 new codes, warnings only (#280).
- docs/karidns.md: when `worker-threads` at twice the routers pays (many client flows) and why the default stays 4+4
  on 8 CPUs (#268); outbound transfers are bounded by the server-wide `transfers-out`, there is no limit of 4 per zone
  (#289); the 0.7 sweep of stale statements in the manuals, docs/UPGRADING.md and the program-zone and ECS guides
  (#292); the WebAdmin browser tests run firefox or firefox-esr (#273).
- docs/karidns-dbloader.md: one section "Migrating from PowerDNS" (a plain PowerDNS 5.1 database as it is, the SQL files and role scripts in order for PostgreSQL and SQLite3, the checks, PowerDNS and KariDNS on one database, going back); docs/karidns.md says that auto reload without `karidns_changes` exists on SQLite3 only (#425).
- New manuals: `docs/dnsqps.md`, `docs/UPGRADING.md`; manual pages for every tool (`man/`, generated by `make man`,
  #181); the dnstap consumer stream, the store, secondary zones and the memory limit in `docs/karidns.md`.
- `karicheck`: new codes (`conf.zone.primary-settings-unsigned`, `conf.alias-max-refresh-time`, `io.nul-byte`,
  `zone.record.wire`, `internal.oom`); `karicheck db` warns on non-integer PowerDNS columns (#180, #234, #247, #250).
- Reserved example names and addresses in tests, fixtures, fuzz seeds and documents; the package maintainer address
  is the GitHub no-reply address (#182).
- CI: sharded FreeBSD suite with merged coverage (#186), FreeBSD built once per release (#208).
- CI: `make fuzz_dag_all` builds `fuzz_dnsqps_tcp` (#396 added the harness to `tests/fuzz/targets.sh` only, so shard 2/4 of the nightly
  fuzzing failed with "not built"), and `fuzz_targets_check` (the fuzz and sanitizer smoke tests, the nightly run) now also fails when a listed
  harness is missing from its aggregate make target (`fuzz_karidns` or `fuzz_dag_all`) (#407).
- CI: the coverage shards are balanced again: `tests/suite_durations.tsv` is refreshed from three green main runs (a 473 s test it did not list had made part 4 take 22 minutes against 12 for the others),
  `tests/suite_durations_from_logs.sh` makes it from the job logs, and `--shard` warns about selected tests the file does not list (#408).
- Tests: `run_db_firstfill_latency_test.sh` removes phase 6's copy of the database and the store when the phase is over, checks the free space of `$TMPDIR` before the fill phases and prints the store's state and space when a fill stops short (on a 1 GiB `/tmp` the store went degraded and phase 3 never ended); `make unit-tests-asan` gives the store tests the 900 s of `run_all_suite.sh --asan` (`tests/ut_limit.sh`) and `tests/run_unit_with_watchdog.sh` kills the whole process group of a test that hangs; the suite's cleanup is scoped to its own run (`KARIDNS_SUITE_ID`, no host-wide `pkill` or `rm /tmp/*.sock`), and `run_ci_dag_smoke.sh` and `run_ci_dnsqps.sh` keep their logs out of the tree (#422).
- CI: the release workflow is split into a reusable build (`release-build.yml`), the tag release (`release.yml`, the publish job only on a `v*` tag push) and a manual test build
  that publishes nothing (`release-test.yml`, `workflow_dispatch`); the GitHub actions are upgraded to their Node 24 versions (checkout, cache, upload-/download-artifact,
  setup-node, the Pages actions, softprops/action-gh-release); `docs/RELEASING.md` and `docs/distribution.md` describe it (#378).

## 0.6.x and earlier

Earlier releases are tagged `v0.6.2` (2026-11-13), `v0.6.1` (2026-11-12), `v0.6.0` (2026-11-11), `v0.5.0`
(2026-10-08) and before (`git tag`). Their pull requests are #133 to #177 for 0.6.0 to 0.6.2; this file does not
list them. The 0.6.0 database layer, the auth schema and the signer are described in `docs/karidns-dbloader.md`,
`docs/karidns-signer.md` and `docs/karidns-webadmin.md`; 0.6.x behaviour that still matters is marked "(0.6.x)" in
`docs/`.

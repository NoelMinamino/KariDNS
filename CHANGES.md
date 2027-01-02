# Changes

Release notes of KariDNS, newest first. Every entry names the pull request that made the change (`#N`, in
[NoelMinamino/KariDNS](https://github.com/NoelMinamino/KariDNS)); the detailed behaviour is in the manuals under
`docs/`. Operators who upgrade from 0.7 or 0.6 follow the steps in [docs/UPGRADING.md](docs/UPGRADING.md).

A pull request that changes behaviour adds its line here (docs/RELEASING.md).

## 0.8.0 (unreleased)

Differences from 0.7.2.

- **Security:** a local user in the group of `control-channel { allow-group }` could stop the control channel for up to about 18 hours without knowing a key (`karictl`, SIGHUP, the refresh of secondary zones); a compromised `karidns-dbloader` could stop the reading of the database, a compromised `dnstap` collector the start of the server or its outgoing connections. DNS queries were still answered. Affected: 0.6.0 to 0.7.2, with `dnstap` also earlier versions; without `allow-group` only root and the user of the server can open the control socket. Until the upgrade, remove `allow-group` and restart the server.
- Program zones (`type program`) are no longer test-only: `program-zone-mode guarded;` (the default) runs each plugin hardened as a dedicated `program-user` and kills every process of that user when it stops (0.7.x: `options { user }`; `program-zone-mode free;` keeps that); a non-root start is refused.
- `program-max-waiting <n>;` (default 4, also in `free` mode) drops the queries past that many waiting for one plugin, counted in `ipc.worker.async.dropped_cap`; `karictl plugins` and `karidns_plugin_*` in `karictl stats` show each plugin.
- The response cache also answers queries with the DO bit, which most resolvers set (0.7.x: only those without it); its size and `response-cache-size` stay as they were (docs/karidns.md).
- A cached answer with a CNAME or DNAME whose target gets a zone on this server later (database, catalog, `karictl reconfig`) is made again with that zone; 0.7.x served the old, shorter chain until its own zone or the configuration changed, also between views that share a zone (`in-view`, `additional-from-auth no`). The same for the address of an NS, MX or SRV target when `additional-from-auth` had become `yes` by `karictl reconfig`, or past the first 256 targets of a zone.
- `additional-from-auth no` and `in-domain` also end a CNAME or DNAME chain where it leaves the zone of the question, as BIND does with `recursion no;`: the CNAME alone, NOERROR. 0.7.x always followed it into the other zones of the server; `yes` (the default) still does.
- A database zone that is refused for its data and has no older version to serve is answered SERVFAIL, as a zone whose file could not be loaded (0.7.x: no answer, or REFUSED with `store none;`).
- A CNAME or DNAME chain into a zone whose file could not be loaded is answered as by BIND: NOERROR with the chain up to there, or SERVFAIL when the query asks for recursion (0.7.x: always SERVFAIL, with AA=1).
- An answer whose CNAME or DNAME chain ends in a delegation has the AA bit, as from BIND: it stands for the first name of the answer (RFC 1035 §4.1.1; 0.7.x: AA=0). A delegation without a chain has AA=0 as before.
- Of two delegations of a zone, one below the other, the one nearest to the apex answers, as with BIND (RFC 1034 §4.3.2; 0.7.x: the lower one, which the zone has already given away).
- With `rfc10029-mqtype yes`, a DS question for a delegated name no longer brings other types of that name along: they belong to the child zone (RFC 10029 §3.4).
- New record types `DELEG` and `DELEGPARAM` (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14; docs/karidns.md "DELEG: extensible delegations"): a client that sets the EDNS flag DE gets a referral with `DELEG` in place of `NS`. Every other client, and every zone without such records, gets the answers of before.
  A name that is delegated with `DELEG` alone gives a client without DE NXDOMAIN or no data with EDE 34. `karidns-signzone` and `karidns-signer` sign such zones, `keygen -f ADT` and `adt = yes` set the new DNSKEY flag, `karicheck` has six new codes `zone.deleg.*`, `dag` has `+deflag`, and `dag +trace +deflag` follows `DELEG`.
- The DE flag of a query is copied into every answer with an OPT record.
- An `rr_policy` of the WebAdmin without `allow_delegation` also refuses `DELEG` and `TYPE61440` to `TYPE61951` below the apex; on PostgreSQL apply `db/karidns_ext.pgsql.sql` again.
- A loop of CNAMEs or DNAMEs is answered SERVFAIL with its records, as by BIND (RFC 1034 §5.2.2; 0.7.x: NOERROR), and a DNAME that redirects several names of one answer is in it once (0.7.x: up to 16 times). `dag +trace2` still names such a loop.
- A query, NOTIFY, UPDATE or transfer request of class 0, NONE or ANY is a FORMERR, of class HS REFUSED with EDE 18 and of an unknown class NOTIMP, as BIND 9.20 answers them, before the views and the ACLs (0.7.x: REFUSED or NOTIMP, and a query of class ANY was answered from the IN data). Other opcodes of class HS, NONE or ANY are answered the same way (0.7.x: NOTIMP).
- A question for a meta-type (OPT, TKEY, TSIG, 129-248) is a FORMERR and one for MAILB or MAILA NOTIMP, as BIND 9.20, also for a name in a forward or program zone, as is one for NXNAME: none of them is relayed (0.7.x: answered as any other type).
- A FORMERR for several questions no longer repeats a question whose compressed name points into the header or behind the questions: in the answer it was another name, or none (0.7.x).
- New `karictl support-report [-o FILE] [-c CONFIG] [--names]`: one local file (mode 0600) for a bug report; secrets are always redacted, names, addresses and paths are pseudonyms unless `--names`, and nothing is sent.
- Log messages an operator has to act on have an error code after the prefix, `[Zone] (zone.load.parse) ...`: 63 codes, with causes and actions in docs/errors.md; a log rule that matches `[Prefix] text` of such a line, also `[Zone] secondary-expired:`, must allow for the code.
- When the Backend is killed or crashes, the log names it and the signal as the end of the server (`proc.died`, critical); 0.7.x often said only, as a notice, that the connect broker had exited with status 0. `pkill karidns` (a SIGTERM to every process) is an ordinary stop with exit status 0 (0.7.x: often a critical line and 143).
- New docs/monitoring.md: which codes deserve an alarm, and tested recipes (probes with `dag`, FreeBSD `syslogd`, Prometheus and Alertmanager, Fluent Bit), with their scripts in `share/karidns/monitoring/`.
- After a restart the zones of the zone store are answered at once, also when the disk is slow: the checkpoint of the start is made behind the first answers (0.7.x: nobody was answered before its `fsync()`s were over, 8 and more). A WARNING says when it takes longer than 10 s.
- A power loss a moment after a server that was killed (`kill -9`, a crash) had started again could take zones out of the zone store; they came back with the next read of the database, or transfer.
- A zone store that is made anew is a WARNING (`store.new`) when secondary zones or a named store directory rely on it, with their number (0.7.x: a NOTICE): normal at a first start, else its file system may not be mounted.
  `karictl store`, `dbstatus`, `status` and `stats` say while the first fill of the store is not on disk, since when and what a crash goes back to; a last checkpoint of the fill that cannot be written is logged every 10 minutes with what is missing (0.7.x: once).
  A start that was killed while it made the store no longer leaves one that the next start calls damaged and moves to `aside.N`: it is made again when nothing was ever in it.
  A store directory whose superblock files are gone but whose other files hold data is moved to `aside.N` (0.7.x: overwritten).
- The Backend's requests about the plugins come to the manager on a pipe, which carries nothing but octets (0.7.x: a unix socket): a Backend that misbehaves cannot hold it up.
- A failed authentication on the control channel is logged as an error, as `named` does, with the user ID of the client and a limit on the lines a second (0.7.x: at `debug 1`), and a refused start names the configuration file it cannot read (0.7.x: no message).
- `SECURITY.md` and a bug report form: vulnerabilities are reported only through GitHub private vulnerability reporting.
- DNSSEC key reading, signing and the NSEC3 hash are now one shared library (`dns_dnssec_key`, `dns_dnssec_alg`, `dns_zone_canon`) used by `dag` SIG(0), `karicheck` and the zone loader, groundwork for the own signer; `karicheck` names RFC 9904 Table 3 (RFC 8624 is obsolete) in its DS digest type warnings.
  `dag` SIG(0) now parses the private-key file strictly (`Private-key-format` v1.2 / v1.3, strict base64, malformed lines refused, RSA keys under 512 bits refused; 0.7.x: lenient).
- A Dynamic Update of a primary catalog zone changes its members within a second, as with BIND (0.7.x: only at the next reload).
- New `publish-feed` (docs/karidns.md "Giving zones to other servers"; off by default): primary zones, also those of a database, and their settings, that enrolled servers can fetch over the remote control channel, each named by its content id.
  New `replicate` (docs/karidns.md "Taking zones from other servers"; off by default) is the other end: a view takes every zone of such a feed, answers it as a secondary, and follows what is new, changed or gone there. A server can give on what it takes (a relay), and also its secondary zones and the members of its catalog zones. `karictl replstatus` and `karictl remote feeds` say how all of it stands.
- New `karidns-signzone` (docs/karidns-signzone.md): KariDNS's own DNSSEC signer without BIND tools: `keygen`, `key import` / `export`, `dsfromkey`, `sign` (algorithms 8, 10, 13-16 and 18 ML-DSA-44 on OpenSSL 3.5, NSEC, NSEC3, opt-out, optional ZONEMD, smart signing `-S`), `verify`; sandboxed with Capsicum on FreeBSD. Its options and defaults follow BIND 9.20 `dnssec-keygen` / `-signzone` / `-verify` / `-dsfromkey`, and the signed zone is the zone BIND writes (the intended differences are listed in the manual). `verify` accepts and refuses what BIND's `dnssec-verify` does, `--strict` adds the RFC checks BIND does not make.
- `karidns-signer` runs no BIND tool: it makes keys and signs with `karidns-signzone` (the keys reach it on a descriptor; no key file is written), its package no longer depends on `bind-tools`, and the setting `bind-tools` is ignored with a warning; new RSA keys are 2048 to 4096 bits (0.7.x: 1024 to 8192), and `zonemd = sha384|sha512` per zone adds a ZONEMD (RFC 8976; off by default).
  Key requests, the API and the WebAdmin take algorithm 18 (`MLDSA44`, signed where `karidns-signzone` has OpenSSL 3.5; elsewhere the request fails with that reason): PostgreSQL gets the new constraint from `karidns_ext.pgsql.sql`, a SQLite3 database from `db/karidns_ext_key_algorithms.sqlite3.sql` (docs/UPGRADING.md); `karidns_ext.pgsql.sql` also gives existing signer roles the policies that write ZONEMD, and `karidns-signer --check` reports roles without them and a `karidns-signzone` without `key dnskey`.
  Rollovers to another algorithm: while one of the two has a KSK or CSK and no active ZSK every key signs every RRset (0.7.x: signing failed as soon as a name was added); an algorithm goes on signing until its keys are deleted, with a warning that the WebAdmin and the API show (`last_warning`: PostgreSQL `karidns_ext.pgsql.sql`, SQLite3 `karidns_ext_last_warning.sqlite3.sql`).
  ZSK rollover: the old key's signatures that no longer verify or are due are taken out (0.7.x: they stayed until the key was deleted, and BIND 9.20 resolvers answered SERVFAIL for NXDOMAIN and NODATA in a changed NSEC3 zone; 0.7.x users: delete the old ZSK when the wait of step 4 of the manual is over, not later, and change the zone as little as possible until then).
  A CSK that gets a ZSK of its algorithm goes on signing new names until the DNSKEY TTL has passed (0.7.x: SERVFAIL for them in every validating resolver that had the old DNSKEY RRset in its cache).
  Two keys with the same algorithm and key tag are taken (0.7.x: refused); a run over a zone with NSEC3 and empty non-terminals no longer writes their signatures again.
- A member that left its catalog and came back a moment later (also a database secondary whose row was deleted, with the same id again) answered with its data of before until its transfer had ended (0.7.x); it now starts without it.
- The stored copy of a secondary zone that is over a limit (`max-records`), or that another version of KariDNS wrote and this one cannot read, stays on the disk until the zone is stored again: after the limit is raised, the next start (not a reload) uses it. `karictl zonestatus` names it (0.7.x: destroyed at the start).
- A zone that a query loaded from the zone store while a new version of it was stored could lose that version (`store.damaged` for an intact disk), and had no answer while the database was away.
- With SQLite3 and the zone store (the default), a zone that was changed or signed again by `karidns-signer` was not served until a further `karictl reload` or a restart, and its old signatures could expire (0.7.0 to 0.7.2; PostgreSQL was not affected); update the signer with the server.
  A reload that fails is repeated without a new signature (0.7.x: not before the next signing), and shown as the zone's warning.
- After a restart with `memory-limit` the Backend no longer keeps the memory of the zones of the hot list for good when others take their place (0.7.x: up to 240 MB more than before the restart, with 220,000 zones in memory and `store-mode copy`).
- A server with many secondary zones keeps less memory after their transfers (253 zones, 8 CPUs, after 6,200 transfers: 111 MB, 0.7.2: 172 MB; the fewer the CPUs, the smaller the difference).
- `karictl reload` and `karictl reload <zone>` hold a version that `karidns-signer` has not signed yet and say so; `reload -force` and `reload <zone> force` serve it as it is (0.7.x: served with the old signatures, except `reload <zone>` with SQLite3 and the zone store). `karidns_server_status` names such zones as `held: <zone>`.
- The WARNING `db.signer.stuck` also comes for a zone that is signed but changes again each time before the server has read it, so that an old version is served for an hour.
- A row of one zone in `karidns_reload_requests` is done at once (0.7.x: after `coalesce`), and `karidns_server_status` says `ok` when the server has the zones that were asked for, `pending: <zone>` until then
  (0.7.x: `ok` when it had taken note of them, so also for a zone that it refused a moment later).
- A PostgreSQL database that is restored from a dump while the server runs is noticed, and every zone is compared (0.7.x: the reload requests made after the restore were passed over until their number was above the old one).
- The WebAdmin API sends webhooks (docs/karidns-api.md, "WEBHOOKS"): signed HTTPS requests when a zone is made, changed, deleted or changed outside the API; made by global masters in a session, private addresses only with `webhook-allow`. Apply the 0.8 schema files (PostgreSQL: the API role script too) before the start.
- `karidns-webadmin` with `mode = stateless` (or `--stateless`) watches and commands several servers without a database: the browser keeps the sealed list of servers, the host only its keys (docs/karidns-api.md, "STATELESS MODE"); servers are enrolled in the page, and asked through `karidns-ctrl`.
- The web interface shows times in the language and the time zone of the browser. It showed UTC in ISO 8601.
- An RRSIG written in the generic form (`TYPE46 \# ...`) gets the TTL of the RRset it covers (RFC 4034 section 3), as one in the usual form does (0.7.x: it kept its own).
- New `karicheck zone --content-id`: a SHA-384 name of what a zone serves, to compare the zone of two servers whatever its serial says (docs/karicheck.md "Content id"; the format is docs/krs1-spec.md).
- A secondary that is started with a broken catalog zone (no version record, or two) keeps the stored copies of its members: they answer again as soon as the catalog is mended. 0.7.x deleted them at the next `karictl reconfig` or change of a catalog zone, and the members had no data until they were transferred again.
- A zone of `karidns.conf` with the name of a catalog zone (`CONSUMER`) of the database hides its members too, as `database none;` does, and they are back when it is taken out (0.7.x: they answered on, and were REFUSED, their stored copies deleted, once it was taken out, until `karictl retransfer` of the catalog).
- FreeBSD: the first `service karidns start` of a new installation, the one that makes `/var/log/named`, failed with `Cannot create pid file` (0.7.x; the second one worked).
- New FreeBSD package `karidns-tools` (`packaging/freebsd/build_tools_pkg.sh`): `karidns-zone` and `karicheck` alone, for a WebAdmin host without the server; it cannot be installed beside any server package.
- The WebAdmin runs on Debian 13, Ubuntu 24.04 and Ubuntu 26.04 (amd64, arm64): new `.deb` packages `karidns-tools` and `karidns-webadmin` with a systemd unit, for a host apart from the DNS servers, which stay on FreeBSD; Node.js 22.13 or newer is installed separately (Ubuntu 26.04's own will do; docs/karidns-webadmin.md, "DEBIAN AND UBUNTU").
- **Security:** the files of the macOS tarball of `dag` belong to root (0.7.x: to uid 501 of the build machine, which counts where root unpacks it and uses the files in place).
- The WebAdmin API ends a request at once when its client has gone while the database was asked who it is (0.7.x: it stayed for 30 seconds, an import for 300, and was logged as a 408).
- The API and the WebAdmin write no ZONEMD (also `TYPE63`) into any zone and no policy lists it (0.7.x: a change set could); the 0.8 schema files take it out of existing policies (`all-types` had it), and a rollback or a version diff against the zone leaves it out (`skipped`). ZONEMD comes from `karidns-signer` or a zone-file import.
- `dag` SIG(0) now signs with `ECDSAP384SHA384` (algorithm 14, RFC 6605 §4) and checks the exact EC curve NID for algorithms 13 and 14 (0.7.x: algorithm 14 failed with key tag 0); `karicheck` and `karidns-signer` follow RFC 9904 / RFC 9905 and the IANA DNS Security Algorithm Numbers registry (algorithm 19 `MTLMLDSA44` is known, algorithms 5 and 7 are `MUST NOT`).
- Answers to queries pipelined on one TCP connection (`tcp-connection-reuse yes`) no longer wait for the client's delayed ACK, about 40 ms for every answer after the first when the client has nothing more to send; the answers of one turn share a segment.
- Dynamic updates are done in threads of their own, so that queries do not wait while a large zone is updated (200,000 records beside 120,000 queries a second on one CPU: 12 to 26 % of them lost in 0.7.x, now hardly one). Updates and incoming IXFRs no longer sort all the names of the zone, so such an update takes about half the time on a quiet server. BIND's `update-quota` (default 100, ignored in 0.7.x) drops what is over it; `karictl stats` has `karidns_updates_*`. With `update-policy` the policy decides before the prerequisites, as in BIND.
- A reload of a large zone, an incoming transfer and a zone from the database give way to the queries as well (a reload of a million records beside 200,000 queries a second on one CPU: 28 % of the queries of that time lost in 0.7.x, now hardly one); on a busy server such a reload takes up to about twice as long, with one CPU up to five times.
- A reload applies the rules and the zones of the new configuration together.
- `karictl` ends with status 1 when the reply to a `reload` or another command does not come in time (`-t`), as the manual says (0.7.x: 0), and says that the server goes on with the reload.
- DNS over TLS (RFC 7858): `tls <name> { cert-file ...; key-file ...; };` and `listen-on ... tls <name>` with BIND's syntax, answered by a sandboxed process of its own, `karidns-tls` (docs/karidns.md, "DNS over TLS"); a reload serves a new certificate without a restart, padded queries get padded answers (RFC 8467), dynamic updates work, `karictl status`, `stats` and `tlsstats` show it (0.7.x: `tls` was a configuration error).
  New options `tls-port`, `tls-clients`, `tls-handshake-share`, `tls-idle-timeout`, `tls-proxy-path`. New handshakes get at most 25 % of one CPU by default, so that a flood of them does not take it from plain DNS (BIND has no limit: `tls-handshake-share unlimited`). `allow-transfer` takes BIND's `port <n>` and `transport tcp|tls` (0.7.x: configuration errors); over a list with `transport tls` every client signs or shows a certificate that the `ca-file` of the listener accepts (BIND: not the addresses in it). BIND's `response-padding` is ignored with a warning (0.7.x: at `debug 1`).
- Zone transfers to secondaries over TLS (XoT, RFC 9103), up to 32 at the same time, several and queries mixed on one connection; they need TLS 1.3 and ALPN `dot`.
- A refresh takes its share of `serial-query-rate` only when one of the primaries of the zone can be asked (0.7.x: the zones of a slow primary at its `transfers-per-ns` used it up, and those of the other primaries waited).
- Zone transfers from primaries and NOTIFY over TLS (RFC 9103): `tls <name>` in `primaries`, `also-notify` and the lists they name, with BIND's syntax; `ca-file` and `remote-hostname` of the `tls` statement say what is verified, and nothing goes out in clear text instead. The first `tls` of a primary or NOTIFY target needs a restart (docs/karidns.md, "Primaries and NOTIFY targets over TLS").
- Zone transfers to secondaries: SERVFAIL, as BIND, for a request over `transfers-out` or without a thread or memory for it (0.7.x: REFUSED); an OPT in every message of a transfer whose request had one, with its DO bit (0.7.x: in the first only, without it); `karictl stats` counts them (`karidns_transfers_out_total`).
- The members of a catalog zone are given to the clients that the `allow-transfer` of their view, else of `options`, admits, as in BIND (0.7.x: only an `allow-transfer` that a KariDNS primary had sent with the member counted; it still decides first).
- `karictl zonestatus`, `notify`, `retransfer` and `reload` (also over the remote control channel) take the members of a catalog zone, as `rndc` does (0.7.x: `zone not found`). A name that is a member in one view and a zone in another now needs the view (0.7.x: the zone was meant).
- After a view was changed to `database none;`, `karictl reload <zone>` and the other commands for a zone of the database (also those of `karidns-signer`) no longer ask for a view when only one view still serves it (0.7.x, with a zone store: `zone exists in multiple views`).
- `karictl observatory <zone>` and `dbstatus <zone>` look the zone up (0.7.x: they walked every zone, 0.1 s with a million, while the control thread did nothing else).
- `karictl dbstatus <zone>` lists every view that knows the zone, or says how many more there are (0.7.x, with a zone store: the views that had it in memory, or else the first 8), and calls a hidden zone `shadowed` when it is not in memory too (0.7.x: `applied`).
  Of a zone that the store holds without a body it says why it was refused (`last error:`; 0.7.x: only that it was).
- `karidns-zone import` and `apply` (also for the WebAdmin) take out an RRset of disabled records only (0.7.x: the whole change failed with `CHECK constraint failed`).
- `karicheck db` and `karidns-zone` no longer warn that no interface has the addresses of a right `listen-on`, or that the server would listen nowhere (0.7.x: for every list but `any`).
- A second `allow-transfer` or `allow-update` in one `zone` is a configuration error, as in BIND (0.7.x: the later one silently replaced the first).
- `transfers-out 0;` means no limit, as in BIND (0.7.x: refused every transfer; to forbid transfers write `allow-transfer { none; };`).
- In a server with a DNS-over-TLS listener the UDP socket of a `notify-source` takes the answers to its NOTIFYs and no queries, as with BIND; without such a listener a query sent to its port is answered, as in 0.7.x.
- `rate-limit` works in a `view` as in BIND 9.20 (0.7.x: ignored with a warning), and every view counts apart, also under the block of `options`: a flood in one view does not limit another.
- `rate-limit` treats DNS cookies as BIND 9.20: a client with a valid server cookie is not limited by the rates of the kinds of answers, one with a client cookie alone gets BADCOOKIE instead of TC=1 (0.7.x: cookies changed nothing); errors are never slipped (0.7.x: TC=1). `all-per-second` limits every client, with a cookie or without. NOTIFY and UPDATE are not limited, as in BIND (0.7.x: they were).
- `rate-limit` counts all answers through one DNAME together, and every answer that begins with a CNAME or DNAME by `responses-per-second`, as BIND 9.20 (0.7.x: each name below a DNAME apart, which was no limit; NXDOMAIN and YXDOMAIN behind one by `nxdomains-per-second` and `errors-per-second`).
- The response log says `BADCOOKIE` and `BADVERS` (0.7.x: `YXRRSET`, `NOERROR`), and for a slipped answer what was sent.
- BIND's `plugin`, `dlz` and `dyndb` statements and every option that BIND 9.20.32 reads in `options`, `view` or `zone` are taken; what KariDNS does not do is ignored with a warning or at `debug 1` (0.7.x: some stopped the start as `unknown option`); `managed-keys`, `trusted-keys`, `dnssec-must-be-secure`, `max-validations-per-fetch` and `max-validation-failures-per-fetch`, which BIND itself warns about, are warnings (0.7.1: `debug 1`).
- FreeBSD 15 `aarch64` packages (`karidns`, `-sqlite3`, `-postgresql`, `-db`, `-signer`, `-webadmin`) can be built on an arm64 host with the same scripts and attached to a release by hand; the package scripts name the ABI `aarch64`, not `arm64` (docs/RELEASING.md, docs/distribution.md).
- New tool `dnsswarm` (docs/dnsswarm.md): simulates many DNS clients that retry, change servers, fall back from EDNS and UDP, use cookies and cache, and reports the queries they make of each lookup (amplification), from several source addresses and hosts; it is installed where `dnsqps` is.
- `dnsqps --tls` measures DNS over TLS (RFC 7858): verified certificates, full and resumed handshakes, padded queries (RFC 8467), pipelines; `--queries-per-conn N` limits the queries of a connection, also over TCP.
- `dnsqps` over TCP: the report says when threads gave up for want of a connection (`Stopped early`, JSON `gave_up`), and a controller names the sender (0.7.x: one line in that sender's own log); a lack of source ports is named as this host's trouble, with a warning before they run out and the rate that can be kept up (docs/dnsqps.md).
- `dag` ends its TLS connections in order (`+tls`, `+https`, `-f`, `--replay`): it reset each of them, and on FreeBSD, which limits resets, a batch then stalled for seconds (2500 queries: 2.2 s, 0.7.x: 16.6 s).
- `dnsqps --agent`: a SIGINT or SIGTERM that comes as a run starts is no longer lost, nor is one that comes to a controller (`--agents`) as it connects (0.7.x: it could wait for all of `--agent-timeout`); a controller sees its time limits also while an agent sends without a pause.
- `dag` writes the length and the message of a query over TCP, TLS and DoH in one piece (RFC 7766 §8) and sets `TCP_NODELAY` as dig does: every such query, also in `dag -f` and `--replay`, took about 40 ms too long (Nagle and the delayed ACK of the server).
- The TCP reflector of `dnsqps` (`--reflect` and `--null-target` with `+tcp`) writes the answers to pipelined queries together: a burst was held back for about 40 ms after its first answer.
- `dag` reads the `+` options as `dig` 9.20 does: abbreviations and aliases (`+shor`, `+ti=5`, `+co`, `+do`), `+NOshort`, and a value on an option without one (`+short=1`).
  `+http` is `+https` (TLS) as in `dig`; plain HTTP is `+http-plain` (0.7.x: `+http` was plain HTTP).
- `dag --replay` never sends an UPDATE, NOTIFY or other opcode of a capture (counted), compares the question and every record (0.7.x: the first 128 of a section), and no longer calls two missing or two unreadable answers a match: a pair that cannot be compared makes the exit status 1.
  Known differences between BIND 9 and KariDNS defaults (`minimal-responses`, ANY, EDNS) and TTL-only differences are named and counted apart; they stay in the mismatches (docs/dag_replay.md).
- A UDP listener bound to one address (an explicit `listen-on` / `listen-on-v6` address) is answered with `sendto()` and, under the default `udp-receive backend`, read with `recvfrom()`, which costs less CPU per query than the `recvmsg()` / `sendmsg()` of a wildcard listener (0.7.x: both used `recvmsg()` / `sendmsg()`); the replies of the backend to the router are read with `recv()`.
- The worker query path parses the question section once across transport and engine, defers compression-table registration until a response-cache miss, skips the TSIG scan when a request provably carries no TSIG (no RR after the question or a sole root OPT in the additional section), and settles idle dnstap / error-log / no-cookie checks inline, cutting worker CPU per query with no change to answers.
- The worker enters its read-side (RCU) section once for a batch of up to 16 UDP requests, not once per request, and leaves it before it sends the replies; a full queue to the router, which a worker waits for up to 50 ms, no longer holds up the grace period of a zone change meanwhile (0.7.x: the 16th reply of a batch was sent inside the section).
- An async I/O thread (program and forward zones over UDP) now leaves its RCU read section before flushing the reply to the router, so a full router queue (up to 50 ms) no longer holds up configuration and zone swaps.
- With program or forward zones over UDP a reply that met another one on its way to the router no longer counts as refused by a full queue: it waited 1 ms, or was dropped while the queue was full before (`ipc.worker.reply.retried`, `.dropped_full`).
- The database has a start state: `starting` until the loader's first load is done and the zone store has listed every zone, then `ready` (a zone store that already holds every view is `ready` at once; `karictl status`, `dbstatus`, `stats`: `karidns_db_starting`, `karidns_db_start_seconds`, `karidns_db_zones_unread`, `karidns_db_start_dropped_total`). Two NOTICE lines, `[DB] starting: ...` and `[DB] starting ended after N s: ...`, and one WARNING after 60 s; `[DB] initial load complete` is unchanged. `karictl` and `karidns` must be the same build (the status reply grew).
- Without the zone store (`store none;`), a name that no zone covers is not answered while the database is starting (0.7.x: REFUSED with EDE 20): the zone may be one the loader has not sent yet; `not-ready-answer servfail` answers SERVFAIL + EDE 14. After the start it is REFUSED as before. The gate is per view: a view whose database cannot be read does not silence the others.
- A PowerDNS `PRODUCER` zone is a catalog zone (RFC 9432) made from the database (0.7.1: refused): one node per `MASTER` / `PRODUCER` zone whose `domains.catalog` names it, PowerDNS 5.1.4 node names, NOTIFY and IXFR as for any primary zone; `karicheck db` reports members not listed (`domains.catalog` is matched in lower case; a catalog of 1000 members or more is made at most once in 5 s in an auto reload batch). A `PRODUCER` zone with `PRESIGNED` or `cryptokeys` is refused (it would be served unsigned).
- A zone line that starts with a blank takes the owner of the line before also when that owner has a quote, a parenthesis, a semicolon, an `@` or a `$` in a label (`q\"x IN A ...` then `<TAB>IN TXT ...`; 0.7.x: `a '"' inside a field`, `karicheck zone` failed the zone).
- A KEY, DNSKEY, CDNSKEY, RKEY, RRSIG or SIG whose key or signature of algorithm 253 does not start with an uncompressed name or of 254 with a length octet and an OID (RFC 4034 appendix A.1.1) is refused, as BIND 9.20 does: in zone files, `#`, tinydns `:` lines, the database, zone transfers and UPDATE, and so are an empty key or signature, a KEY of no key with a key, an RKEY with flags and an RRSIG signer of more labels than its Labels field (0.7.x: loaded).
- `dag` writes the key comments as `dig` 9.20 does: the key id of algorithm 1 (RFC 4034 appendix B, 0.7.x: B.1), BIND's algorithm names, the name or OID of algorithms 253 / 254, `revoked KSK`, `+nocrypto` with `+multiline`; a response with such a malformed key or signature is `Got bad packet` / malformed as in `dig` (0.7.x: printed).
- A primary zone whose apex CDS or CDNSKEY has an algorithm no DNSKEY of the apex has, or whose delete signal (RFC 8078 section 4) is not alone in its RRset, is not loaded, as BIND 9.20 refuses it (`CDS/CDNSKEY consistency checks failed`): zone files, the database (SQLite3, PostgreSQL), `karicheck zone` / `db` (`zone.cds.inconsistent`) and `karidns-zone import`; a secondary and an UPDATE are not checked, as in BIND (0.7.x: loaded).
- A zone transfer and an UPDATE read compressed names in the RDATA of every type, as BIND 9.20 reads a message (RFC 3597 section 4): the RRSIG signer, the NSEC next name, SVCB / HTTPS, HIP, IPSECKEY, AMTRELAY, TALINK, DSYNC, A6 and NAPTR names are taken and kept written out (0.7.x: the transfer or the UPDATE was refused).
- NSEC, NSEC3 and CSYNC type bit maps, NSEC3 / NSEC3PARAM and A6 RDATA are held to BIND 9.20's rules in zone files, `\#`, transfers, UPDATE and the database: an empty NSEC bit map, a window ending in a zero octet, a SHA-1 NSEC3 hash that is not 20 octets, A6 bits inside the prefix are refused (0.7.x: loaded); an A6 in text has those bits cleared, as BIND does.
- `dag` reports RDATA that BIND 9.20 refuses as `dig` 9.20.30 does (`Got bad packet: extra input data`, `FORMERR`, `out of range`, `not implemented`, `bad bitmap`, `syntax error`, `bad owner name (check-names)`, or a malformed message) for DS / CDS digest sizes, SSHFP, ZONEMD, NSEC3, NSEC, CAA, HIP, IPSECKEY, AMTRELAY, APL, LOC, WKS, NAPTR regexps, SVCB / HTTPS parameters and the other types; it writes SVCB `ech=` without quotes, an AMTRELAY of an unknown relay type as `\#` and an RRSIG covering type 0 as `TYPE0`, as `dig` does.
- RDATA is taken and refused as BIND 9.20 decodes it in zone files, `\#`, tinydns `:` lines, the database, zone transfers and UPDATE: a TLSA / SMIMEA hash of another size, any `ohttp` / `tls-supported-groups` (key8 / key9) value (PowerDNS data keeps their rules) and `key65535` load, `karicheck` warns (`zone.tlsa.data-length`, `zone.svcb.param-value`); a CERT of 5 octets, a URI of 4, an IPSECKEY without a key or of gateway type 4 and up, an X25 of fewer than 4 digits, short ATMA, SINK and DOA, an empty NSAP / EID / NIMLOC / DHCID / OPENPGPKEY / HHIT / BRID, WKS, LOC and NXT bit maps or values out of range, a SHA384 / SHA512 ZONEMD of another size whatever its scheme and a NAPTR regexp BIND refuses are refused (0.7.x: the other way round).
- An NSEC3 whose owner is not a base32hex hash is refused, as BIND does (`zone.nsec3.owner`; a transfer is rejected, an UPDATE gets SERVFAIL as from named; 0.7.x: loaded).
- A record that a zone has twice (zone file, transfer, UPDATE, database) is answered and transferred once, as by BIND 9.20 (RFC 2181 §5; 0.7.x: every copy); the lowest TTL counts (of an RRSIG that covers no RRset at its name, the first).
  A catalog zone in which a member's `PTR` comes twice works (0.7.x: `catalog.broken`), and `karicheck` takes the same SOA twice, as `named-checkzone`; `max-records` counts such a record once.
  A secondary of 0.7 that holds such a record twice needs `karictl retransfer` after its primary is upgraded, or is upgraded first (docs/UPGRADING.md).
- An empty `$INCLUDE` file is taken, as by BIND (0.7.x: the zone was not loaded), and `karicheck` and `karidns-zone` say that an empty zone file has no records (0.7.x: `Reason: (null)` and `parse error`; `--json`: `zone.empty`, was `zone.syntax`).
- Zone files: base64 after the `=` padding, an EUI48 / EUI64 written with `:`, an odd number of hex digits in an NSEC3 salt or a HIP HIT, an unquoted URI target, an unknown NXT type or one above 127, and the SvcParamKey names `ohttp` / `tls-supported-groups` (written `key8` / `key9`; PowerDNS data keeps the names) are errors, a DSYNC RRtype may be a number or `TYPEnnn`, as in BIND (0.7.x: the other way round).
- `karicheck` warns instead of failing for what BIND loads: a GPOS value that is not a number, NAPTR flags that are not alphanumeric, a NAPTR with a regexp and a replacement, an unknown CAA tag with the critical flag, a CAA tag over 15 characters (`zone.caa.tag-length`), a GOST DS digest that is not 32 octets.
- NSEC3 / NSEC3PARAM RRs of more than 150 iterations load, as in BIND 9.20 (0.7.x: the zone was refused); the server does not use such an NSEC3PARAM for its denial proofs (RFC 9276 §3.2). A zone whose apex NSEC3PARAM RRs have no hash algorithm 1 is not loaded from any source, as BIND 9.20 refuses it (`no supported nsec3 hash algorithm`).
- `karicheck` warns instead of failing, as named-checkzone 9.20: NSEC3PARAM Flags other than 0, NSEC3 / NSEC3PARAM iterations above 100, a ZONEMD that does not verify (`zone.zonemd.mismatch`, `.duplicate`, `.serial-mismatch`) and a delegation without glue (`zone.glue.missing`); an apex NS target in the zone without an address stays an error, also with `check-integrity no` (`zone.ns.no-address`).
- `karicheck zone` and `zones` take the options of BIND 9.20 `named-checkzone` `-k -m -M -n -r -S -T -W -i -l -q` (docs/karicheck.md, "ZONE CHECK OPTIONS"); `karicheck zone <domain> <file>` now warns by default where `named-checkzone` does (0.7.x: host names, address targets, inner wildcards and SPF records without a TXT record were not reported) and no longer looks at the targets of MX and SRV records at or below a delegation, so that a zone that exited with 1 for one of them can exit with 0. NS, MX and SRV targets written as `\#` are checked like those in text form (also in `karidns-zone import` and `karidns-dbloader --check`).
- `options { restart-on-crash yes; }` (default `no`) starts the server again with the same PID when one of its processes crashes, after 1 to 16 s and at most 5 times in 10 minutes. A crash now leaves a record, `karidns.crash` (mode 0600), with the signal, thread, place, registers and code addresses of the stack (docs/karidns.md, "Crashes: restart and crash record").
- `pkill karidns` and Ctrl-C let the server finish its stop, with the clean checkpoint of the zone store (0.7.x: the second signal that reached the Backend or the manager in that way ended it at once, at times with exit status 137).
- `dag +tls +tls-ca` looks for the name in the certificate's subjectAltName only (RFC 8310 §8.1), as `dig` 9.20 does (0.7.x: also in the Common Name of the Subject); `+https` still takes the Common Name, as `dig`. Neither takes a partial wildcard (`w*.example.test`).
- The JSON of `karictl stats` / `store` and `dnsqps` is valid whatever octets a view name or an argument has: one that is no UTF-8 is U+FFFD (0.7.x: written raw), and `\DDD` in the labels of the Prometheus format of `karictl stats`. `karidns-tapstat -z` / `-Z` read the escapes `\.` and `\DDD`, and its numbers and those of `karidns-dbloader` are digits only.
- Secondaries are told of a change of a database zone also when a query or `memory-limit` comes in between (0.7.0 to 0.7.2: no NOTIFY was sent when a query loaded the zone while its new version was being stored, or when `memory-limit` took the zone out of memory before its NOTIFY had gone; the secondary then kept the old version until its next refresh). `notify-delay` also applies to zones that are out of memory.
- With a small `memory-limit` and steady queries, the new versions of changed database zones are served, and secondaries told, within seconds (0.7: only when the queries stopped); `notify-rate` is kept also when very many zones change, and a log line says when NOTIFYs wait for it for long.
- With `store none`, a database zone that changed while it was being read for a query is served in its last version within seconds (0.6.0 to 0.7.2: the older version could stay until the zone changed again or left memory, also after `karictl reload`).
- With the zone store on a slow disk, changed and new database zones are served, and secondaries told, before the disk has the records (on UFS they may wait for one `fsync()`; 0.7: with an `fsync()` of 2 s a new zone was answered after 6 s). `karictl reload` still answers when the change is on the disk, and the changes that come in that time are read after it.
- With the zone store and queries for more zones than `memory-limit` holds, the Backend needs less memory: the zones that left memory are freed at once, not once a second (4,000 zones, `memory-limit 4m`, 20,000 queries a second: 155 MB, 0.7.x: 200 MB).
- A secondary that does not answer no longer takes the NOTIFY exchanges over TCP from the others (0.7.x: one silent secondary could hold all 64); what waits for it is sent when it answers again.
- `karictl stats` counts the NOTIFYs that were acknowledged, also those over TCP (0.7.x: always 0).
- A postponed `karictl reload -force` stays one when another reload comes before it is applied (0.7.x: it became an ordinary reload).
- With a high `notify-rate`, a NOTIFY is no longer sent twice because the server lost the answer to it (about 100 answers at a time fitted); `karictl ipcstats` counts answers and NOTIFYs that were lost inside (`ipc.worker.notify.answer_dropped`, `ipc.router.notify.dropped`).
- A server whose disk held a write up for 2 minutes no longer says that the database cannot be read, or closes the loader's stream, although the loader had answered (0.7.0 to 0.7.2).
- The query log counts every query that it is missing: `[QueryLog] Dropped N queries` left out those that came while the log was suspended (0.7.x: dozens reported of hundreds of thousands); the response log reports its drops too, and the queries over `query-log-max-qps` have a line of their own, once a minute.
- `dag +tls-ca`, `+tls-hostname`, `+tls-certfile` and `+tls-keyfile` use TLS by themselves and verify the certificate, in any order with `+notls`, `+https` and `+tcp`, as `dig` 9.20 (0.7.x: without `+tls` a plain UDP query, unverified and without a word; also `--replay`); `-p 53 +tls` keeps port 53, and `+tls` names the ALPN `dot`.
- **`dag` queries that were encrypted in 0.7.x and are plain UDP now, as in `dig`:** `+tls` or `+https` together with `+notcp` or `+udp` (in any order), and `+tls` or `+https` followed by `+notls-ca`, `+notls-hostname`, `+notls-certfile` or `+notls-keyfile` (`+https` also by `+notls`). This holds for `IXFR` with `+notcp` or `+udp` too; an `AXFR` stays encrypted.
- `dag +tls-hostname=` without a name is an error, as in `dig`, also with `--replay` (0.7.x: the certificate was accepted whatever name it had); so are `+tls-certfile=` and `+tls-keyfile=`.
- `dag +trace` at an `@server` without recursion finds the addresses of the name servers with `getaddrinfo()`, as `dig` (0.7.x: a query of its own with the options of the command line, so with `+tls` the resolver had to speak TLS on port 53).
- `dag` says when a zone transfer (AXFR, IXFR) is cut before its last SOA (`communications error to ...: end of file`, `no servers could be reached`) and ends with status 9, as `dig` 9.20; `--replay` counts it as failed (0.7.x: status 0, as if the zone were whole). With `+yaml` a transfer that ends at an unreadable message, and a TSIG that does not verify, are said on standard error.
  A transfer of more than 100,000 messages is no longer ended there; `+noall` and `+noanswer` hide its records, `+onesoa` leaves the SOAs of an IXFR, `+comments` and `+question` show header and question of its messages, and `+short +noall` prints nothing, as `dig`.
- `dag` waits as `dig` 9.20: `+time` for each message as a whole over TCP, TLS and HTTPS (0.7.x: started again with every part that came), 10 s without it there (0.7.x: 5 s), 30 s for a TLS handshake.
- `dag +keepopen`: a kept connection that says nothing in time is not opened again (0.7.x: `end of file` and a second wait), as `dig`.
- `dag` refuses a value that is no number or too large (`+time=x`, `+tries=-1`, `-p 65536`, `+ednsopt=65536`, ...) as `dig`: exit status 10, or 1, and no query (0.7.x: the option was passed over). `+ednsopt=NSID` is option 3 (0.7.x: 0).
- With several queries (a command line, `-f`) `dag` exits as `dig`: with 9 only when the last one got no server or a cut answer (0.7.x: when any did).
- As `dig`: `-p`, `-4`, `-6`, `-b`, `-y`, `-k`, `+search`, `+ndots`, `+domain` hold for every query (also of later `-f` lines); a type or class before the first name too, after a name it is that one's; no name means `. NS`; `-f` keeps the command line's queries (0.7.x: each per query).
- **`dag` sends nothing where `dig` sends nothing:** `-y` without a secret (0.7.x: unsigned), `-b` that is no address, an unknown option after a name (0.7.x: the other names were asked).
  As `dig`: several `@` are one list, asked in turn (0.7.x: the last one only); `-6` passes over IPv4 servers; an unknown `-t` is ignored; `-c any` / `none`; `-x` of any string.
  As `dig`: `-b` turns the other family off, like `-4`/`-6` (0.7.x: an error per server); `IXFR` without a serial is no type, `A` is asked (0.7.x: serial 0);
  with `+search`, a name with `ndots` dots or more is asked only as given (0.7.x: then with the search domains).
  As `dig`: `-4` also passes over an IPv6 server given before it (0.7.x: asked over IPv6); `ANY` / `IXFR=N` keep TCP under another type or without a name; any number of queries on a line (0.7.x: 64).
- **After `-c` or `-t` a word is a name, as in `dig`:** `dag -c CH version.bind TXT` asks `version.bind` and then `TXT`; write `version.bind TXT -c CH` (0.7.x: `TXT` was the type).
- `~/.digrc`, as `dig`: a name or `-x` in it is passed over (0.7.x: asked), its `-t` sets the default type, so `-x` on the command line still asks `PTR`, and an option without a value at a line's end is refused (0.7.x: took the next word).
- `dag` asks a name again at most 64 times and then says `too many lookups`, as `dig`, so a huge `+tries` ends.
- `dag @name` asks the next address of the name when the first does not answer, with `+nofail` also after a SERVFAIL, as `dig` (0.7.x: only the first).
- `dag +short`, `+nocomments` and `+noall` with one server print no comparison summary, and after a truncated UDP answer the TCP answer alone, without `;; Truncated, retrying`, as `dig` (0.7.x: all of them; a list `@a,b` has the summary as before). `BADCOOKIE` / `BADVERS` remarks are hidden by `+short`, `+yaml`, `+nocomments` and `+noall`, as `dig`; `+yaml` has no headline for each server of a list.
- `dag` prints no comparison summary for a zone transfer from one server, however many messages it takes, as `dig` (0.7.x: a table of the messages).
- `dag @name` looks the name up once, as `dig`: with a system resolver that does not answer it gives up after 15 seconds on FreeBSD (0.7.x: 60).
  A name without an address ends `dag` with status 1 and `couldn't get address for ...`, as `dig`, and no query is sent; a line of a `-f` file is passed over (0.7.x: status 9, and the other queries were asked). In a list (`@a,b`) the other servers are asked, as before.
- The flags of a query log line are those of BIND 9.20: `T` over TCP, `C`, `S`, `V`, `-` without RD and the EDNS version are new, and `K` is a cookie (0.7.x: `K` for every EDNS query without DO, nothing without EDNS). The response log has lost the same wrong `K`.
- A database zone without `allow-transfer` / `allow-update` settings of its own refuses transfers and updates: the lists of `options` and `view` are no default for it, as the manual says (0.7.x: they were).
- An address match list without an element (`{ }`, or an `acl` that is empty) matches nobody, as in BIND 9.20, also in `match-clients`, in `allow-transfer` beside a `tsig-key` and in the `ecs-trusted-resolvers` of a zone (0.7.x: as if the statement were not there).
- `none` in an address match list is `!any`, as in BIND 9.20: what comes behind it does not count, and `!none` is `any` (0.7.x: `none` was passed over, and `{ none; any; }` let everybody in).
- **Behaviour change:** beside the `allow-transfer` of an in-view zone (`in-view-settings view`) the `tsig-key` of the zone is no way in by itself; over a database zone that list decides alone, as the manual says (docs/UPGRADING.md).
- Beside a `tsig-key` or with `transfer-acl-match` / `update-acl-match`, a key that the list refuses (`!key "k"` in front of it, also in a nested list) is not one of its keys (0.7.x: it could be). Address and key as BIND writes it, `{ !{ !key "k"; any; }; 192.0.2.0/24; }`, works as before.
- The `ecs-trusted-resolvers` that a secondary of 0.5 gets with a database zone are cut at `acl-ceiling`, as those for newer ones.
- The settings that a secondary gets with a database zone take the entries of `acl-ceiling` in their order: a `!` or `none` behind an entry that covers the whole prefix does not count (0.7.x: the prefix was left out).
- Whether the ECS option of a query counts is decided by the zone that answers, also behind a CNAME or DNAME from another zone (0.7.x: by the first zone).
- Records with a `$LOCATION` / `$ECS-SUBNET` tag, a tinydns location or a time stamp: an ALIAS, NS or RRSIG record that the client does not see has no effect on its answer, and a name with only such names below it does not exist for it, except in a signed zone (NXDOMAIN or the wildcard; 0.7.x: NOERROR without data).
- An answer from a wildcard that a client gets because a name with an `$ECS-SUBNET` tag is hidden from it has the SCOPE of the tags (RFC 7871 §7.2.1; 0.7.x: 0), and so has every answer of a zone whose SOA has such a tag.
- `blackhole` holds for open TCP connections too: they are closed at the next request, as in BIND 9.20 (0.7.x: only new connections).
- `version.bind`, `hostname.bind` and `id.server` follow the `allow-query` and `allow-query-on` of `options` alone, as in BIND 9.20 (0.7.x: those of the view, when it had them).
- `*` as the identity of an `update-policy` rule stands for every key, in a `deny` rule as well, as in BIND 9.20.
- A `karictl reload` or `reconfig` that takes out a zone holds to the `allow-query` of that zone until it is gone.
- After a change of `allow-transfer` a client gets no IXFR over versions from before the change, but the whole zone (BIND 9.20 sends the differences).
- The query log is written in batches to a file with `size` too (0.7.x: one system call for each line); the files are the same.
- Outgoing zone transfers need less CPU: what was found out about the names of the record before is used again for the next (a zone of 200,000 hosts: about a quarter less for a transfer over TCP or TLS; the messages are the same).
- Outgoing zone transfers (AXFR, IXFR) keep the letter case of every name (RFC 5936 §3.4), as BIND 9.20 does (0.7.x: a name got the letters of an equal one before it in the message); answers to queries are compressed as before.
- A KariDNS secondary of a zone whose tags are defined in the primary's `karidns.conf` (`location-tags`, `ecs-tags`) gives every client the records that the primary gives it (0.7.x: not all definitions that count were sent); update the primaries.
  After a start of the primary or a change of these definitions the next change of such a zone goes to the secondaries as the whole zone, not as an IXFR.
- The settings a secondary receives from its primary keep every condition of the primary's `allow-transfer`: the zone's `tsig-key`, `acl-ceiling`, the list of the view the transfer came through; what they cannot say is sent as `none`. Update every server that sends zones, also a secondary that other secondaries take zones from.
- **Behaviour change:** a secondary with the settings of its primary lets a client in by an address **or** by a key of an `allow-transfer { <address>; key ...; }`, as the primary does (0.7.x: it asked for both); an `allow-transfer` in its own `zone { }` still wins (docs/UPGRADING.md).
- **Behaviour change:** a secondary with a `tsig-key` and the `allow-transfer` of its primary decides as the primary does once the zone has come from a sender of 0.8; the key it fetches the zone with is then no longer a part of that list (docs/UPGRADING.md).
- A zone with a CNAME beside other data (RFC 1034 section 3.6.2) is refused from every source, as by BIND: files, databases, transfers, stored copies (0.7.x loaded it and only `karicheck` said so). **Check before the upgrade** (docs/UPGRADING.md, "What 0.8 refuses").
- As BIND 9.20.32 and the 9.20 after it: SIG and KEY beside a CNAME are refused (`karicheck`, `karidns-zone import`, dynamic update); BADCOOKIE and the TC=1 to ANY over UDP come before the SERVFAIL of an expired zone; `allow-query-on`, `allow-recursion-on`, `allow-query-cache-on`, `allow-proxy-on` and `inline-signing` are warned about as deprecated.

## 0.7.2

Differences from 0.7.1. Only the Linux `dag` packages change; the programs are those of 0.7.1 with the new number.

- **Security:** the files of the `dag` deb belong to root. In every earlier deb (amd64: all releases up to 0.7.1; arm64: 0.7.0 and 0.7.1) they belonged to
  uid 1001, the build machine's user, so a local user with that number could change `/usr/bin/dag` and `/usr/bin/dnsqps`, which root may run. Remove
  the old deb and install the new one; the steps are in [UPGRADING.md](docs/UPGRADING.md), "From 0.7.1 to 0.7.2".
  The Linux tarballs name root now as well (before: uid 1001, which counts where root unpacked one and uses the files in place). The rpm was not affected.
- The `dag` deb names the libraries it needs (before: none, so `dag` did not start on a system without libidn2); install it with `apt-get install ./dag_....deb`.

## 0.7.1

Differences from 0.7.0. An ordinary configuration starts without a warning, as with BIND.

- A message about the configuration is written once, by the `logging` statement of that configuration (0.7.0: up to twice on the terminal and
  in syslog, before `logging` was read). The reason of a refused start is always on the terminal and in syslog.
- `debug 1` instead of a warning, and nothing in `karicheck`: a secondary without TSIG that takes its primary's settings; `type hint` zones; BIND options
  whose missing effect changes neither the answers nor who may do what (`recursion no`, `dnssec-validation`, `tcp-clients`, `zone-statistics`, `fstrm-set-*`,
  `min-table-size` and `max-table-size` of `rate-limit`, ...).
- `debug 1` as well: a primary without Extended AXFR version 3, a socket buffer smaller than asked for, the ZFS record size advice.
- `[Zone] Reload successful` and `[AXFR] Successfully transferred zone` are `info` (were `notice`).
- A primary that is down is an `info` line with its port when another primary serves the zone; one `error` names all primaries when every one failed.
- `karidns.conf.sample` passes `karicheck` without a message: the blocks with a placeholder secret and the buffer sizes are comments.
- `view { match-destinations { ... }; }` works as in BIND 9.20 (0.7.0 ignored it with a warning, so the view matched more requests than written).
- `karicheck` does not warn about an `allow-transfer` that lets no address in without a key, such as `{ !{ !192.0.2.0/24; any; }; key "k"; }`.
- `rate-limit { exempt-clients { ... }; }` takes an address match list as in BIND 9.20: `acl` names, `!`, nested lists, `localhost`, `localnets`.
- The manuals and `karidns.conf.sample` use BIND's names only. The twelve earlier names of KariDNS stay accepted (docs/karidns.md, "Earlier spellings").
  Messages use BIND's names too, and the earlier one where the configuration wrote it.

## 0.7.0

Everything here is a difference from 0.6.2 (the last release). Every entry names the pull request (`#N`). Operators
upgrading from 0.6 follow [docs/UPGRADING.md](docs/UPGRADING.md); `karicheck conf`, `karicheck zones` and `karicheck db`
of 0.7 find most of the refusals below before the upgrade.

### Upgrade notes / incompatible changes

**The zone store and database zones**

- **The zone store is on by default** (#185, #203, #239). With a `database { }` block or secondary zones the server keeps
  its store in `/var/db/karidns/store` (it makes that directory, mode 0700; a start as root also makes a missing
  `/var/db/karidns`, root, 0755; `make install` and the packages create it). It needs disk (about 1.2-1.6 KB per small
  database zone) and a first fill after the first start. `store none;` (in `database { }`) or `zone-store none;` (in
  `options`) keep the 0.6 behaviour.
- **Secondary zones keep their copies in the store** (#203, #239, #240). A restart serves the last good copy at once and no
  longer resets the SOA expire clock. New `secondary-stale-max` (default 0, unlimited) limits how long an expired copy is
  served stale. `_karidns-xfr` is reserved as a view name.
- **Nothing to migrate, and what a later format change does**: 0.6 had no store, so the upgrade drops nothing. The store
  format is version 1; a later release that changes it says so, and its first start quarantines the old store instead of
  migrating it (docs/RELEASING.md).
- **ZFS: images are aligned to the record** (`store-align`, default yes, #259). Large zones need more disk (10M zones of
  100 records: 84 GB instead of 51 GB). `store-align no;` keeps the unaligned layout.
- **ZFS: two settings for a large store** (#318, #319). Set `logbias=throughput` on the store dataset, and cap the ARC
  (`vfs.zfs.arc_max`) on a host whose store tables (about 12 GB for 100 million zones) would not fit beside it; an uncapped ARC
  pushes the tables out during a first fill and queries are lost (docs/karidns.md).
- **Database zones are answered, not refused, and overload drops** (#184, #194, #195). `fetch-rate` defaults to `unlimited`
  (it was 200 zones/s); a query beyond `fetch-concurrency` waits (is parked) instead of being shed; under overload, or when a
  stored zone is not in memory and the store threads are behind, a query is dropped and counted, not answered REFUSED or
  SERVFAIL. `park-timeout` defaults to 800 ms (was 1500; a larger value acts as 800) and `park-max` to 16384 per worker
  (was 1024).
- **No SERVFAIL while data is being loaded** (#279). A query whose zone or name could not be read (database down, loader
  gone, first fill, `park-timeout` over, a secondary before its first transfer) is dropped and counted, not answered SERVFAIL
  with EDE 14; AXFR, IXFR and UPDATE keep SERVFAIL. New `not-ready-answer drop|servfail;` (options, reloadable, default
  `drop`) chooses; `servfail` answers as BIND. `store.lookup.servfail` is now `store.lookup.drop.failed`, and the
  `lookup of names` line of `karictl dbstatus` has `drop_failed` / `zone_drop_failed`. A zone whose file failed to load stays
  SERVFAIL.
- **`memory-limit` has a default and counts more** (#256, #184). With the store, a `database { }` block without
  `memory-limit` gets half of the RAM above 256 MB (at least `64M`); the coldest zones above it leave memory and are read
  again from the store. `memory-limit unlimited;` keeps the old behaviour; without the store an unset limit is still no limit.
  In a jail with memory limited below the host's, write the value. The limit now counts what a zone really takes (the fixed
  cost per zone and the allocator's block sizes), so with the same value fewer zones stay in memory.
- **A database zone wins over a catalog member of its name** (#465). A catalog member no longer takes the name of a zone of
  the server's own database (the producer of the catalog could replace it); the member is not made, with a WARNING. Database
  zones that a member hid until now are served after the upgrade: look for `hidden by catalog members` in
  `karictl dbstatus` first (docs/UPGRADING.md section 3).
- **`signer-wait` keeps the signed version** (#237, #244, #246, #420). A zone that waits for `karidns-signer` is no longer
  served unsigned after a restart or under `memory-limit`. The signer now records the zone generation of its signature
  (`karidns_signer_state.signed_generation`): **apply the SQL before 0.7 starts** (PostgreSQL `db/karidns_ext.pgsql.sql`; SQLite3
  `db/karidns_ext_signed_generation.sqlite3.sql`, once). Without the column the signer refuses to start and the loader fails the
  load; every signer zone is signed once after the upgrade.
- **The SQLite3 loader opens the database file read only** (#341). It needs read permission on the file and a writable
  directory (or `-wal` and `-shm`); `karicheck db` no longer reports a read-only file.
- **Database drivers read integers strictly** (#249, #250): a cell that is not exactly `-?digits` is an error naming the
  column, and `karicheck db` warns when an integer column of the PowerDNS tables is not int2, int4 or int8.
- **`karidns-dbloader --dump <file>`** replaces its target through a temporary file and follows a symbolic link (#249).
- **Database schema SQL must be applied again** (#187). The schema version stays 3. As the owner of the PowerDNS tables:
  PostgreSQL `db/karidns_ext.pgsql.sql`, `db/karidns_loader_role.pgsql.sql`, `db/karidns_api_role.pgsql.sql` and the writer, signer
  and check role scripts you use (run the signer script **for every signer role**); SQLite3 `db/karidns_ext.sqlite3.sql`,
  `db/karidns_audit.sqlite3.sql`, `db/karidns_auth.sqlite3.sql`. Until then `karidns-webadmin --check` and the start refuse
  (`missing tables: auth.preferences`, or the missing privileges). The WebAdmin session table also has a new column (see the
  WebAdmin notes). `REVOKE TEMPORARY ON DATABASE ... FROM PUBLIC` is recommended (docs/karidns-dbloader.md). On PostgreSQL 16
  and later the documented install by an owner with `CREATEROLE` needs the new scripts (#413).
- **PostgreSQL roles are narrower** (#413, #424 and earlier). The API, writer and signer roles may insert only `zone` and
  `force` into `karidns_reload_requests` and may not choose `id` or `at` of `karidns_zone_versions`; the writer role lost its
  write rights on `karidns_changes`. The role scripts take the old grants back when run again.

**Queries and answers**

- **Threads and sockets** (#220, #226, #227). Router and worker counts follow the CPUs the process may run on (`cpuset`,
  jails); from 4 CPUs half are routers. New restart-only `router-threads` (1..8) and `worker-threads` (1..128).
  `udp-receive backend` is the default (each worker reads its own `SO_REUSEPORT_LB` socket; the start is refused above 4096
  sockets or `RLIMIT_NOFILE`); `udp-receive frontend;` is the 0.6 behaviour. `store-threads` defaults to 8.
- **Socket buffers** (#224, #256). The kernel refuses a `SO_RCVBUF` / `SO_SNDBUF` above about 8/9 of `kern.ipc.maxsockbuf`, so
  the `4M` default of `udp-recvbuf-size` left the sockets at 16 KiB on a stock system. 0.7 asks for the most the kernel gives
  and logs the sysctl to raise (NOTICE for the default size, WARNING for a size you wrote).
- **ANY, RRSIG and NXNAME queries follow BIND's 2026 changes** (#266, #293; docs/karidns.md). They apply to answers from the
  server's own data; forward and program zones relay them as before.
  - ANY over UDP is answered empty with TC=1 unless the query has a valid server cookie; over TCP it is answered. No option
    turns this off (BIND 9.21.29 has none).
  - `minimal-any` defaults to `yes` (was `no`): ANY gets the RFC 8482 `HINFO "RFC8482" ""`. `minimal-any no;` keeps the 0.6
    answer; `hinfo` (= `yes`) and `rrset` (one RRset with its RRSIGs, as BIND) are new values; a wildcard ANY is minimized too.
  - A question for type RRSIG is FORMERR with EDE 30; `answer-rrsig-queries yes;` (new) keeps the 0.6 answer. A question for
    type NXNAME is FORMERR with EDE 30 (it was NODATA), and an MQTYPE option that lists NXNAME is FORMERR.
  - `nocookie-udp-size` (default 4096) is implemented: it was accepted and ignored. With the default `max-udp-size 1232`
    nothing changes.
  - dag sends ANY with RD=0 unless `+recurse` / `+rdflag` is given, as dig from BIND main.
- **NOTIFY is answered as BIND 9.20 answers it** (#411): a NOTIFY for a name that is not exactly a zone of the client's view is
  NOTAUTH, a NOTIFY to a primary zone is NOERROR (was REFUSED), and forward and program zones answer NOTAUTH (was NOTIMP).
- **Cookies** (#234, #238, #243). Forward zones and ALIAS resolvers use DNS Cookies (RFC 7873): a forwarder that never sent a
  server cookie is answered as before, once it did its UDP answers without one are discarded; the client's COOKIE is replaced
  on the hop and the forwarder's cookies never reach the client. `require-server-cookie` and BADCOOKIE now also apply to
  `type forward` and `type program` zones, before every REFUSED / SERVFAIL. `alias-max-refresh-time` (default 3600 s, range
  5 s to 1 day) caps how long an ALIAS answer is kept (a TTL of 86400 stayed up to about 16 hours).
- **Zone transfers out of an expired secondary follow the query rule** (#459). With
  `serve-stale no`, or past `secondary-stale-max`, a downstream secondary now gets SERVFAIL with EDE 24 instead of the expired
  zone; with `serve-stale yes` (the default) and no `secondary-stale-max` nothing changes.
- **`forward-timeout` and `program-timeout`** are 1 to 30000 ms (0 was the default, larger values up to 24 days were taken;
  both are errors now) and default to 3000 ms (was 2000), counted from the moment the worker read the query (#287).
- **Records of the wrong size or structure are refused on every path** (#333-#339, #381, #383, #416). A DS, SSHFP, TLSA or
  ZONEMD value of the wrong size, a CAA tag, a HINFO that is not two strings, an X25 address, an NID, L32, L64, EUI48 or EUI64
  of the wrong size, an APL, IPSECKEY, HIP, SVCB / HTTPS, AMTRELAY, DSYNC or TALINK that is malformed, a name above 255
  octets in RDATA, and a TXT with RDLENGTH 0 fail the line of a zone file or the zone of a database, are rejected in an
  AXFR / IXFR (the old zone stays) and give FORMERR in an UPDATE. The same holds for a DNS name that needs more than 128
  compression pointers or is longer than 255 octets (also in dag).

**Configuration**

- **Stricter configuration** (#248, #234, #211, #220, #287; `karicheck conf` finds them). `karidns` refuses to start on:
  an invalid `rate-limit` value (negative, above INT_MAX, not a number, `window 0`, prefix out of range) or an unknown option
  in `rate-limit { }` (only `qps-scale`, `min-table-size` and `max-table-size` are still accepted, with a warning); an
  `alias-max-refresh-time` outside 5 s .. 1 day; a `store-max-zones` outside 1024..2^31; `router-threads` or
  `worker-threads` out of range; `forward-timeout` / `program-timeout` as above; an option in `dnstap { }` that is not in the
  manual, a `dnstap { }` without `socket` (unless `dnstap-output unix` gives it), or a second `dnstap { }` block; more than
  8 addresses in `database { alias-resolver }`. A `key { }` or `control-channel { }` secret of white space only, an `alerts {
  interval }` outside a 32-bit number, and a negated key, `any` or nested negation in `acl-ceiling` or `ecs-trusted-resolvers`
  are errors too (#410, #415).
- **`check-svcb`** is now in force (it was accepted with no effect): see the SVCB item under zone files.

**Zone files** (`karicheck zones` finds them; each is an error at its line)

- **Stricter zone files** (#247, #386, #428, #429, #431). 0.7 refuses what 0.6 loaded wrongly or dropped silently:
  - a record that cannot be encoded (an MX without a name, a TXT without a string, a TLSA that is not hex, a number out of
    range, ...): the zone is not loaded at the first start (SERVFAIL until reloaded); at a reload the version served before
    stays and `karictl reload` answers `ERROR configuration applied, but N zone(s) failed to load`. tinydns data lines
    still leave such a record out;
  - a `\` at the end of a line outside quotes or at the end of the file (it joined the next line into the record), and fields
    after the last one of a type with a fixed number of fields (`x MX 10 a b`), after `$TTL`, `$ORIGIN` or `$INCLUDE`; a
    quoted name, number or address (`x CNAME "a"`); an AMTRELAY of type 0 without the relay `.`; an RRSIG whose signer has more
    labels than its Labels field; a SIG / RRSIG whose type covered is not a type; a KEY with both "no key" bits and a key
    after them; a DOA without its data field (`-` when empty); a 32-bit number that is no decimal number in DOA, CSYNC,
    ZONEMD or the RRSIG Original TTL (`1h`); a KEY / DNSKEY number of more than 12 characters;
  - in SVCB / HTTPS: a SvcParam quoted as a whole, an upper-case key, `keyNNNNN` with leading zeros, an escape in
    `mandatory`, `port`, `ipv4hint`, `ipv6hint` or `ech`, an empty alpn-id, a `"` inside a value; an SVCB in AliasMode with
    SvcParams, a `_dns` SVCB without `alpn` (or without `dohpath` when alpn names HTTP), and a `dohpath` / `key7` that is not
    a relative URI template with the variable `dns` (BIND's `check-svcb`, on by default; `check-svcb no;` in `options`,
    `view` or `zone` turns these two rules off). Rows of a PowerDNS database and `karidns-zone` export / import / apply are
    not held to the `check-svcb` rules;
  - a `key="value"` pair outside SVCB / HTTPS (`x TXT a="b"`, which BIND reads as two fields);
  - tinydns IPv4 that is not exactly four decimal octets, bad tinydns IPv6, location code, time stamp, NAPTR strings or SSHFP
    fingerprint; a NUL byte in a zone file, `$INCLUDE` file, tinydns file or configuration (`io.nul-byte`); a quoted string
    that is not a field of its own (`"abc"def`); tag names above 63 characters;
  - `$GENERATE` that makes more than 1,000,000 records or would pass `max-records`; a file above 256 MiB (also for
    `karidns-zone import`).
  `karicheck --json` has new diagnostic codes, and `zone.tinydns.skipped` is retired: scripts that match on codes must
  follow. The parse error now says `file:line`.
- **`karidns-zone export`** writes names in the same form BIND does (an escaped name no longer gets a quoted backslash); the
  file is read back the same.

**WebAdmin and signer**

- **WebAdmin API: tokens and credential actions** (#463). What clients must change:
  - **A token can no longer** make principals (`POST /principals`), set a password (`PUT /principals/{id}/password`), reset
    TOTP or unlock (`POST /principals/{id}/credentials`), link or unlink an identity (`PUT` / `DELETE
    /principals/{id}/oidc`), make a `global_master` grant (`POST /grants`) or add a member to a group that holds one,
    or enable again a disabled principal that holds one (`PATCH` with `"disabled": false`): 403 `session-only`. Use a login
    session of a global master.
  - `POST /tokens` and TOTP enrolment (`POST /auth/totp` with `enroll` / `confirm`) take `password` (400 without it, 403
    `wrong-password`). A user without a password needs a sign-in less than 10 minutes old, else 403 `reauth-required`
    (`GET /auth/me` says which). No token is made for a disabled user (409 `disabled`).
  - A password change revokes the user's tokens unless `"tokens": false` is sent (it defaults to `true`; it was `false`).
    One's own password is not set through `PUT /principals/{self}/password` (409 `self`): use `POST /auth/password`.
  - A user made a global master loses its tokens; TOTP reset and a changed or removed identity link also revoke them.
  - `POST /auth/password` replaces the session (the answer has the new `csrf` and `expires_at` and a `Set-Cookie`) and ends
    the person's other sessions unless `"all": false`.
  - `require-totp` is judged at every request of a session: after a SIGHUP that makes it stricter, or when a user is made a
    global master, a session that passed no second factor can do nothing but enrol or verify (API tokens are not affected).
- **WebAdmin API: what else a script may notice** (#463, #467). `GET .../rrsets` holds at most 10,000 records and 8 MiB a page,
  so it can have fewer RRsets than `limit`: follow `next_cursor` until it is `null` (a larger RRset has its first records,
  `cut: true` and `record_count`); `GET .../versions/{n}` holds at most 8 MiB a page. `GET /principals/{id}/members` comes in
  pages (`limit`, default 100). A `before` / `after` of `GET /audit` of more than 16384 characters is `{"cut": <length>}`; a
  difference or rollback over more than 64 MiB of records is refused (409 `too-large`). `GET .../export` is made one at a
  time: another request meanwhile is 503 `busy` with `Retry-After`. The answer to a change of a subdomain master has no
  `records`. An `expect` on the SOA is compared without its serial. Rollback, `apply-template`, import and the template editor
  take optional `expect_version` / `expect_revision` (409 `version-changed` / `revision-changed`). New setting
  `max-input-records` (default 20000) bounds the input of every `karidns-zone apply` run of the API; a larger import,
  rollback or diff gets a 422 naming it.
- **WebAdmin: session table and proxies.** `sessions` has a new column `mfa_ok`. PostgreSQL: apply `db/karidns_ext.pgsql.sql`
  again, then `db/karidns_api_role.pgsql.sql`. SQLite3: run `DROP TABLE sessions` in the auth file (everybody signs in
  again), then apply `db/karidns_auth.sqlite3.sql`; `karidns-webadmin --check` names the column when it is missing.
  `trusted-proxy` entries are kept in canonical form and a value that is no IP address is refused at the start and at SIGHUP.
  Behind a proxy without `trusted-proxy` the start and `--check` warn; the sample file has the line.
- **WebAdmin and signer file and connection checks** (#187, #253). The TOTP key file and the TLS key must be owned by the
  service user (opened with `O_NOFOLLOW`); `sslmode` `allow` / `prefer` to a host that is not local is refused; the service
  refuses to start while `totp.key.new` exists; `karidns-signer.conf` and `karidns-webadmin.conf` must be regular files of root
  or the service user that group and others cannot write; the signer's SQLite3 file must not be readable by others
  (`service karidns_signer configtest` names the fix). The unix socket is 0660; `--check` reports group API tokens.
- **rc scripts and packages** (#181, #413). The FreeBSD packages are staged through `make install` (root:wheel, 0555 for
  programs, 0444 for documents and SQL). The rc scripts never change an existing `/var/log/named`, signer work directory or
  WebAdmin key directory; a missing one is made for the configured user or the start is refused and says what to set
  (`karidns_log_owner`). Every directory above the signer's work directory must belong to root: the 0.7 package gives
  `/var/db/karidns-signer` back to root (0755); from source `chown root:wheel /var/db/karidns-signer; chmod 0755 ...`.
  The pid directories of `karidns-signer` and `karidns-webadmin` are root's (the WebAdmin's are in
  `/var/run/karidns_webadmin_pid/`). `karidns-signer` requires `karidns-zone`, and every signer of one database must be
  upgraded together. The package scripts work in `PKG_ROOTDIR`.

**Tools and logging**

- **`karictl` and `karidns` must be the same version** (#179, #180); `karictl ipcstats` is a separate command so an older
  server only shows nothing.
- **`karictl` refuses a `karictl.conf` that holds the secret and that group or others can read or write** (any file given
  with `-c`, `karidns.conf` included): exit status 2; `chmod 600` it. It was a warning (#257).
- **`dag`** (#257, #293, #468). `dag +trace`, `+nssearch` and `+trace2` with `-y` / `-k` stop at a response that fails TSIG
  verification (dig follows the referral: an intended difference, docs/dag.md); `dag --replay` refuses a pcapng file (convert
  with `editcap -F pcap`), verifies tls/doh servers with `+tls-ca[=file]`, and checks the ID of UDP answers; `+idnin`
  follows dig 9.20 and `karidns-zone` uses libidn2 when found (#196, #197, #200); type 128 is printed `NXNAME` (dig prints
  `TYPE128`); `+ldnsz` with one response prints `https://ldns.jp/#dnsz=...` (it was `/?dnsz=`).
- **`karidns-tapstat`** closes a sender that sends nothing for `-w` seconds after the handshake (default 600; `karidns`
  reconnects with its next message and about a second of messages is counted as lost); a sender whose credentials the socket
  mode does not allow is refused (#257).
- **`karicheck zone` run by root** reads the file as root and then drops to `nobody` (`-u user`; `-u root` keeps root): an
  `$INCLUDE` only root may read is an error. `karicheck zone` and `karidns-dbloader --check` warn about NSEC chains and SOA
  timers, so a check that counted warnings may see more (#280). dag and karicheck no longer write the shared parsers' lines
  to the host's syslog (#180).
- **Logging** (#179, #260). With `options { directory }` and the default routing `<directory>/karidns.run` is created. A
  refused start removes the pid file and control socket it made. Log lines of the query path pass a rate limit per call site
  (20 a second, with a `[Logging] N line(s) like "..." suppressed` line); forwarder warnings are rate-limited; a loader log
  line always carries `[DB] ` and is never above `LOG_ERR`.
- **The server refuses to start** when a start-up descriptor would keep wider rights than intended or the connect broker
  cannot be started (transfers, forward zones and dnstap failed quietly before) (#260).

### Not in 0.7

- **Program zones are TEST-ONLY** (`type program`, `allow-program-zones`): the plugin drops to `program-user` but runs
  outside the Capsicum sandbox. Do not use them in production; a confined mode is planned for 0.8.
- **XoT and DoT are not supported**: the server has no TLS listener (zone transfers over TLS, queries over TLS: planned for
  0.8). dag, the client, does speak TLS and HTTPS.

### Security

Fixes from the external reviews and audits of the 0.7 cycle.

- **WebAdmin credentials** (#463): a stolen API token could make users, set passwords, reset TOTP or link identities, and a
  stolen session cookie could turn TOTP on and lock the owner out or make a token without a second factor. These routes need
  a login session or the password now, a user made a global master or whose account was repaired loses its tokens, a session
  keeps no second-factor mark after TOTP is switched off, and concurrent credential changes are serialized (see the upgrade
  notes).
- **WebAdmin limits** (#463, #467): one page, one export, one rollback or one Unicode name list could use up the memory or the
  one event loop of the service; each is bounded now (see the upgrade notes). A first pruning of a long audit log or change
  log and a slow sort of a big zone's names no longer stop other requests, the signer's and WebAdmin's wait for a locked
  SQLite3 database lets timers and SIGTERM through, and a rollback of many RRsets is linear.
- **WebAdmin audit of 0.7** (#419): the API input of `karidns-zone apply` is bounded, a TOTP code is accepted once also by
  concurrent logins, failed password and code checks fail while a network is locked out, `POST /grants` and `GET /audit` no
  longer tell which ids or rows exist, the GUI does not repeat a write for another person after a stale CSRF token, and
  SIGHUP no longer applies settings that are read once at the start.
- **WebAdmin: forms and failed sign-ins** (#463): a form wrote back every field it held when opened, undoing another
  administrator's change; it sends only what changed now and the SOA change names the SOA it is based on. Failed sign-ins
  from one address no longer lock the owner out from another.
- **WebAdmin: a change waited and then used what it knew before** (#467): unsigned records could be published for a zone
  given to the signer meanwhile; the zone is looked at again after the wait. A subdomain master is no longer told of the
  rest of the zone.
- **PostgreSQL roles and history** (#413, #424): see the upgrade notes. `karidns_zone_versions` is append only and
  numbered by the database, the policies of two signer roles with long names no longer take over each other, and
  `bump_serial()` accepts only a schema of the owner (any principal of the API role could pass the caller's temporary schema
  before). The audit's summary counter cannot be set by a session to hide its row.
- **Zone checks were quadratic**: a zone with tens of thousands of records at one name (and DNAME,
  TTL, NSEC, catalog, ZONEMD and duplicate checks) took seconds to minutes to load, check or dry-run, and anybody who could
  write a zone could use that; the checks are linear now, with the same findings.
- **Server core** (#414, #411, #464, #467): the routers' NOTIFY socket takes only a destination of a configured NOTIFY
  source; a pid file or control socket in an unsafe directory refuses the start when started as root; a DNS message with very
  many questions or long compression chains, and TCP clients that do not read their answers, no longer hold a worker or
  thread (a query with more than one question is FORMERR at once, RFC 9619); a TCP client reading a few bytes at a time is
  bounded by `tcp-idle-timeout`.
- **Control socket and NOTIFY** (#459): at most 64 control connections are open; forged NOTIFY answers no longer keep
  the control thread busy.
- **Capsicum** (#260): every `cap_rights_limit()` is checked (see the upgrade notes).
- **Forwarders and ALIAS** (#234, #238, #243): DNS Cookies protect upstream answers against off-path forging.
- **Limits that reject hostile input**: program and forward timeouts, `$GENERATE` amplification, NUL bytes (see the upgrade notes).

### New features

- **The zone store** (#185, #191, #193-#195, #199, #201, #204, #206, #209, #211): database zones are answered from a mapped
  zone image store, so the memory of the Backend and the loader hardly depends on the number of zones. Redo journal, fuzzy
  checkpoints, cleaner and scrub (`store-scrub-interval`), a hot list for fast restarts, MAP mode on UFS and COPY mode on ZFS,
  an unlogged first fill. Options: `store`, `store-mode`, `store-threads`, `store-hot-list`, `store-segment-size`,
  `store-max-zones`, `store-scrub-interval`, `store-table-memory`. The loader sends each zone as a frozen image (the streaming
  mode is gone). `karictl store` shows it.
- **Secondary zones in the store**: `options { zone-store "<dir>" | none; }`, kept state and settings of the primaries,
  `[Zone] secondary-expired:` log lines. `signer-wait` works with the store (#237).
- **`memory-limit auto;` and `memory-limit <N>%;`** in `database { }` (#358): `auto` writes the default out and `<N>%`
  (1..100) is that share of the RAM the server sees; both are in force with or without the store.
- **`ixfr-missing-record ignore|axfr;`** (#465; options, view, zone, server; default `ignore`, as BIND 9.20): what a secondary
  does with an IXFR that deletes a record it does not have. `axfr` asks for the whole zone at once.
- **Observability**: `karictl ipcstats` and `ipc.*` in `karictl stats` count every IPC and UDP drop (#224, #225); dnstap loss
  counters (#180); the debug level in force (`karidns -d`, `karictl trace` / `notrace`); reclaim and long-reader counters
  (#183); store, memory-advice and park diagnostics (#184, #195). `karidns-tapstat -l` limits one sender and `-u` admits only
  named users.
- **WebAdmin** (#187, #188, #196): per-user idle sign-out (`PUT /auth/idle-timeout`), `--rotate-totp-key`, `rate-reload`
  (default 6 a minute), IDN names converted as dig does (`GET /idn`), a colour scheme choice (system / light / dark), links to
  ldns.jp.
- **Installation** (#181, #368): `make install` / `uninstall` (`PREFIX`, `SYSCONFDIR`, `LIBEXECDIR`, `DESTDIR`) and 12 manual
  pages generated from the Markdown manuals by `make man`; `dnsqps` is installed where `dag` goes, so the dag packages of
  Linux (deb, rpm, tar.gz; now also aarch64, #369), macOS, Windows (built with MSYS2 UCRT64, #377) and Homebrew ship it.
- **dnsqps** (#210, #228, #233, #236, #395, #396): a new multi-platform DNS load generator written for the project (sendto,
  mmsg, AF_XDP, netmap; open and closed loop; agent / controller mode; UDP and TCP with `+tcp`, `+keepopen`, `--pipeline`);
  manual `docs/dnsqps.md`.

### Bug fixes

Defects of 0.6.2 only. A defect that arose and was fixed inside 0.7 has no entry.

**Server**

- **`signer-wait no` takes effect at once**: after `karictl reconfig` the zones held for the signer are read as they are in the
  database; before, their old signed versions were served until something else changed.
- **A database secondary kept its refresh under `memory-limit`** (#460): once queries had asked for it, the zone could lose its
  refresh, retry, EXPIRE and NOTIFY handling until the loader sent it again.
- **A database zone that takes longer than 30 seconds to read was never served** (#462): the server dropped the body when it
  arrived and asked again. It now waits as long as the loader works on it, 20 minutes at most.
- **Under `memory-limit` queries for zones out of memory could wait for room that never came** (#462): secondary and catalog
  zones of the database, zones hidden by `karidns.conf` or a catalog member, and the IXFR history of pinned or updated zones
  were not counted as memory that cannot be freed; `karictl dbstatus` shows `secondary=`.
- **A database zone could stay unanswered after `karictl reconfig` removed the `zone { }` that hid it** (#462).
- **A bad cell in a PowerDNS table** (a NUL byte, text in a number column) failed the load of the whole view; now only its
  own zone is refused and the log names the table, row and column (#462).
- **A NOTIFY, `karictl retransfer` or `karictl reload <zone>` that came during a running transfer was lost** (#464, #467); it is
  kept and served right after the transfer.
- **TCP and control clients that close their sending side get their answer** (#448-#453): the connection was closed without
  reading what had arrived.
- **Answers no longer read data of an expired secondary through a CNAME, DNAME, wildcard or glue** (#448-#453):
  the chain stops at the expired zone (SERVFAIL with EDE 24 for RD=1); with `serve-stale yes` the data is used with EDE 3.
- **A reconfig skips an unchanged zone file only when the file, size and mtime to the nanosecond are the same** (#414); a
  file rewritten in the same second was not read.
- **A root zone (`zone "."`) answers its wildcard and its NSEC3 proofs** (#416): a wildcard `*.` was never tried, an
  NSEC3-signed root sent no NSEC3 records in NXDOMAIN / NODATA answers, the wildcard name of a proof was written `*..`, and a
  DNAME whose target is the root answered YXDOMAIN. Fixed.
- **A wildcard CNAME whose chain ends early carries its DNSSEC proof** (#411): validators found the common `*.zone CNAME
  <outside name>` answer bogus.
- **NSEC3 Opt-Out zones** (#180, #416): a name below an empty non-terminal that exists only above an insecure delegation gets
  the closest provable encloser proof (RFC 5155 section 7.2.1), so NXDOMAIN and DS answers validate.
- **Every answer after the request's OPT is read carries a server cookie of this server** (#411): NOTIFY, UPDATE, error
  answers and refused transfers echoed the client's cookie as it came. A REFUSED or SERVFAIL for a bad cookie no longer
  carries BADCOOKIE's extended RCODE bits (#243).
- **A zone transfer request over TCP with a malformed EDNS option is a FORMERR, as a query** (#421); the error answer to a
  refused transfer is built for TCP (#416), so a long zone name, EDE text and TSIG no longer give no answer at all.
- **Extended AXFR and IXFR** (#411, #416, #345): the definition of every `$LOCATION` / `$ECS-SUBNET` tag the zone uses is sent;
  a standard IXFR whose differences hold a tagged record is answered with the whole zone; more than 4096 trusted resolvers or
  tinydns locations are refused; a malformed `TINYDNS_WRAP` record (type 65406) refuses the transfer instead of being stored
  without RDATA.
- **`rfc10029-mqtype`** (#416): with `yes`, all QTx of an MQTYPE option are validated (also those past `max-mqtypes`); an UPDATE
  or zone transfer carrying the option is FORMERR; BADVERS comes before an MQTYPE error.
- **Dynamic Update in zones with tagged records** (#465): an UPDATE sets the new serial in every SOA of the zone; a CNAME,
  DNAME, SOA or WKS replaces the untagged record and leaves the tagged ones; deletes and prerequisites no longer touch tagged
  records.
- **A large IXFR kept a secondary busy for a very long time** (#465, #468): each deleted record was compared with every record
  of the zone; it is looked up by name now. An IXFR that deletes a record the secondary does not have was applied without a
  word: see `ixfr-missing-record`.
- **Names chosen to collide made the load of a zone very slow** (#465): a start, reload, transfer or UPDATE could be busy for
  minutes; hashes use a random key now.
- **An answer could hold a name that points to itself** (#464): when an extra MQTYPE or a referral did not fit.
- **A zone read while memory was short could be loaded with wrong data** (#467): a record for some clients became one for all;
  such a load fails now and the version before stays.
- **Replies seconds late on FreeBSD 14 under memory pressure** (#297): an idle router could be swapped out; routers, the
  connect broker and the manager wake once a second now.
- **A running outbound transfer no longer holds back reloads, UPDATEs and database batches** (#183): a reload could wait up
  to 60 s behind a long reader.
- **A failing `kevent()` wait** ended a router, the control thread or the database ingest thread without a word (#407); it
  logs and starts a new kqueue now.
- **The Backend could ignore the manager's SIGTERM** (#414) when its control socket happened to be descriptor 15.
- **Two views with a profile of the same name** (#409): a zone read for one view could get the other view's `allow-transfer` /
  `allow-update`; the profile goes with every zone now.
- **Loader and signer-wait** (#409, #417): out of memory or a database error while the loader reads `X-KARIDNS-SIGNER` took
  the zones for ordinary ones and sent them without the hold, so an unsigned version could be served; the load fails and is
  made again now. Several signer-wait and signer metadata rules are one rule in loader, signer and WebAdmin: a value with
  blanks, a disabled or foreign SOA row, and an emptied SQLite3 change log no longer hide zones changed meanwhile.
- **With NOTIFY and `memory-limit`** (#347, #348): NOTIFY for database zones out of memory was incomplete (name servers whose address is in
  another zone out of memory were missed, `karictl notify` for such a zone sent nothing); it works from the apex the server
  keeps.

**Zone files, import and tools**

- **Zone files that BIND accepts are read** (#429, #431): `dohpath`, KEY / DNSKEY flags and algorithm mnemonics, DS digest
  mnemonics, CERT algorithm names, `CSYNC` with an empty type list, a tab inside `ech="..."`, `ohttp`,
  `tls-supported-groups`, SVCB written by `named-compilezone` (`alpn="h2,h3"`).
- **A zone signed by `dnssec-signzone` whose names contain escapes** loads with the right NSEC next names and RRSIG signers (it
  served other names, so validators saw bogus NSEC records; some zones did not load) (#429).
- **The RFC 3597 `\#` form of SOA, NSEC, NSEC3 and NSEC3PARAM** is understood by `karicheck` and the loader (#247, #415).
- **Two CNAMEs (or DNAMEs, RESINFO) under location or ECS tags that differ only in case** were accepted as different tags; the
  zone is refused now (#448-#453).
- **A second `rate-limit { }` block** starts from the defaults for every field (`early-drop` stayed).
- **`karidns-zone`** (#410, #247): import of a file without `$ORIGIN` reads relative names relative to the zone; `apply` writes
  an RRset whose row is disabled; an NSEC3PARAM salt of up to 255 octets is no longer cut at about 140; RRSIG times are read as
  the zone parser reads them; `export --force` keeps the permission bits.
- **`karicheck`** (#410, #415, #467): no false TLS warning for a libpq connection string with blanks, quotes or a URI; records
  in RFC 3597 form are not reported for text-field problems; `zone` and `zones` skip a zone that has no file; a catalog zone
  with two `version` records is reported; `karictl stats <zone>` refuses a name with white space.
- **`dag`** (#410, #415, #448-#453): `--replay --stop-after` no longer hangs; an incremental IXFR ends at the second repeat of
  the new SOA and "up to date" is judged by serial as dig does; a DoH answer that ends with the connection close is decoded;
  a UDP answer above 4096 octets in `--replay` counts as failed with a warning; on Windows a refused TCP connect is no longer
  waited for the whole timeout (#399).
- **Zone parser and tinydns edge cases** (#410, #415): an owner written `\$name` is a name; the prefix name of an A6 record
  with prefix length 128 is expanded; a backslash-newline inside the quoted side of `$GENERATE`, a bare `\#` and an open `(`
  are errors; a NUL in a LUA record is kept as `\000`.
- **`service karidns reload`** sends SIGHUP when `karictl reload` fails (no `control-channel`); `karidns-signer.conf.sample`
  names the server's real control socket (`control.sock`).
- **The configuration** (#410): `acl-ceiling` refuses a `key`, an `any` or a negated element inside a negated list, and a
  `match-clients` the flat address list cannot express selects its view by the list itself.

**WebAdmin, signer and database**

- **WebAdmin `GET /audit` on PostgreSQL**: every page after the first was a 500.
- **A record too long for the database** is a 422 that says so, not a 500 (#468).
- **The update button could ask for the reload of a zone that was given to the signer a moment before** (#468).
- **The grants of a zone or principal, record policies and tokens** showed only the first page in the GUI; it reads every page
  now. An `X-Forwarded-For` entry with a port is taken as the address without it. The zone version list shows `2000+` instead
  of "nothing happened" when the newest 2000 audit rows are the signer's.
- **karidns-signer** (#413, #467): an SOA whose serial word does not fit 64 bits made the PostgreSQL catch-up scan fail on every
  pass, so the daemon stopped signing; `[zone]` sections match a name in upper case or with a final dot; a retry after a lost
  commit reply no longer adds a second key; the signer waited for ever for a PostgreSQL server that did not answer, so
  statements and lock waits have a limit now and after 16 minutes without an answer it stops so its service restarts it.
- **A change committed around a signature is no longer taken for signed** (#420): the catch-up scan compared times and could
  miss a writer whose transaction began before the signature; DNSSEC safety fix (see the upgrade notes for the SQL).
- **PostgreSQL REPEATABLE READ writes take the zone lock before the snapshot** (#414): a second signer or `karidns-zone apply`
  for the same zone failed with a serialization error or worked on stale rows; it is a session lock, not for PgBouncer in
  transaction mode.
- **PostgreSQL** (#424): `bump_serial()` accepts the `public` schema of PostgreSQL 15 and later when a superuser owns the
  database (WebAdmin change sets that raise the serial failed there); the role scripts take back memberships that
  `createrole_self_grant` gave the owner.
- **A record row with `disabled` NULL** is not served by the loader but WebAdmin counted and listed it and the signer's wait
  rule took it as an SOA; all treat it as disabled now.

### Performance

- **Measured figures** beside 0.6.2, NSD, Knot DNS, BIND and PowerDNS, with their conditions: docs/benchmarks.md.
- **A name that does not exist costs the same however many labels it has** (#464): the search for a wildcard, a DNAME and the
  closest encloser no longer goes up the name label by label.
- **UDP path** (#226, #227, #230, #275, #283): routers and workers use the CPUs better (workers read their own sockets, replies
  are packed, an idle worker reads from a busy worker's socket, no per-query lookup of the zone's configuration).
- **The loader reads the view mapping and the per-zone lookups of a batch in one statement** (#324): far fewer statements at a
  first fill and lower database CPU.
- **WebAdmin / karidns-zone**: planner statistics are made at once after a bulk import (PostgreSQL): the first RRset page
  after a bulk load of 100,000 records took 124-678 ms and takes 3-4 ms (PostgreSQL 18, #187).

### Documentation / tools

- New manuals: `docs/dnsqps.md`, `docs/UPGRADING.md`, manual pages for every tool (`man/`, #181); `docs/karidns-dbloader.md`
  has "Migrating from PowerDNS" (#425); `docs/karidns.md` describes the dnstap consumer stream, the store, secondary zones and
  the memory limit.
- `karicheck` has new codes and warnings (`conf.zone.primary-settings-unsigned`, `conf.alias-max-refresh-time`, `io.nul-byte`,
  `zone.record.wire`, NSEC chain and SOA timer checks, #180, #234, #247, #250, #280).
- `docs/karidns.md`: outbound transfers are bounded by the server-wide `transfers-out`, there is no limit of 4 per zone (#289).

## 0.6.x and earlier

Earlier releases are tagged `v0.6.2` (2026-11-13), `v0.6.1` (2026-11-12), `v0.6.0` (2026-11-11), `v0.5.0`
(2026-10-08) and before (`git tag`). Their pull requests are #133 to #177 for 0.6.0 to 0.6.2; this file does not
list them. The 0.6.0 database layer, the auth schema and the signer are described in `docs/karidns-dbloader.md`,
`docs/karidns-signer.md` and `docs/karidns-webadmin.md`; 0.6.x behaviour that still matters is marked "(0.6.x)" in
`docs/`.

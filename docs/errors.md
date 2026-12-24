# Error codes of the KariDNS log

Some lines of the log of `karidns` have an error code right after their `[Prefix]`:

```
[Zone] (zone.load.parse) Parse error reloading zone 'example.test.' from 'example.test.zone': ...
[AXFR] (xfr.failed) Failed to transfer zone example.test. from 192.0.2.1 port 53 (cannot connect)
```

The code names the problem. Use it in alert rules and to find the line in the tables below; the text after it may change between versions. A released code is not renamed and not used for another problem.

- **Only messages to act on have a code.** A warning without one is not in this list. A line that says that a problem is over has no code either.
- **Match the code after the prefix**, for example `\] \(zone\.load\.[a-z]+\) `, or all of them with `\] \([a-z]+(\.[a-z-]+)+\) `. Text that comes from outside, such as a file name, can stand later in a line.
- **Severity** is the one the line is logged with. See `logging { ... }` in [karidns(8)](karidns.md) for the channels and categories.
- **`[DB]` lines** come partly from `karidns-dbloader`, a process that is trusted less than the server; the server logs what it writes.
- `[Frontend]` stands for `[Frontend 0]`, `[Frontend 1]`, ... too: the number is the router.
- An error at the start is also printed on standard error, there without the code in some cases.

The messages of `karicheck` have codes of their own ([karicheck(8)](karicheck.md)). Codes for the network control channel will be added with that function.

## The start

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `start.config` | error; `[Config]`, `[Startup]` | the configuration file cannot be read, has an error, or asks for something this start cannot do | The file is missing or cannot be read, a mistake in it, or a setting that this start cannot use: a path that is too long, `options { directory }`, a `program-user`, the database loader, or more sockets than the limit of open files (`ulimit -n`) allows for the number of workers. | Read the line and the `[Config]` lines before it, run `karicheck conf`, correct the file and start again. |
| `start.bind` | critical, error; `[Startup]`, `[Backend]`, `[Frontend]` | an address of listen-on, or a source address of transfers or NOTIFY, cannot be bound | Another program uses the port; the address is not on this host; a port below 1024 without root. | Stop the other program (`sockstat -l -p 53`), correct `listen-on`, `port` or the source address, or start as root with `options { user }`. |
| `start.control-socket` | error; `[Startup]` | the control socket cannot be made or given to its group | The path is too long, the socket cannot be bound in its directory, or the group of `allow-group` cannot be given. | Correct `control-channel { socket ...; allow-group ...; }`; the line has the system error. |
| `start.running` | error; `[Startup]` | another server uses the same PID file or control socket | The server runs already, or an earlier one has not ended yet. | Use `karictl reload` or `service karidns restart`; for a second server give it its own PID file and control socket. |
| `start.identity` | error; `[Config]`, `[Broker]`, `[Frontend]`, `[Backend]` | the user or group to run as is missing, not usable, or could not be changed to | Started as root without `options { user }`, or the user or group does not exist; or a non-root start names another user. | Set `user` (and `group`) in `options { }` to an account that exists. |
| `start.directory` | error; `[Startup]` | the PID file cannot be opened, or its directory or that of the control socket is not writable or not safe to use as root | As root: the directory belongs to another user, others can write to it, or it is also a log directory. Not as root: the user cannot write to it. The PID file is a symbolic link. | Use a directory of root that only root can write to, such as `/var/run/karidns`, and another one for the log files; for a server not started by root, a directory of its user. |
| `start.sandbox` | critical, error; `[Backend]`, `[Sandbox]`, `[Store]`, `[DB]`, `[Plugin]`, `[dnstap]` | Capsicum is not available, or a descriptor or process could not be limited | A kernel without `CAPABILITY_MODE`, or a system limit. Critical in `[Backend]`: the server runs without the sandbox; in `[Store]` and `[Plugin]`: the start is refused. Error in `[DB]` and `[dnstap]`: the server runs without that connection. | Use a kernel with `options CAPABILITY_MODE` (GENERIC has it). With such a kernel, report it as a bug. |

## The configuration and the log

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `conf.reload.failed` | error; `[Config]` | a new configuration was refused; the one before stays in force | A syntax error, a file that cannot be read, a log file that cannot be opened, or no `user` in a server started by root. | Read the `[Config]` lines before it, run `karicheck conf`, correct the file and reload. |
| `conf.reload.restart-needed` | warning; `[Config]` | a reload changed settings that take effect only after a restart | The line names the settings, for example `port` or `logging` with a new directory. | Restart the server when it suits; everything else of the reload is in use. |
| `log.open` | error; `[Logging]`, `[Startup]` | a log file cannot be opened, at a start, a reload or after a rotation, or is not safe to use | The directory is missing, the run user cannot write to it, or the file is a link or of another user. | Correct the path or the owner. At the start the server does not run without it; at a reload the old configuration stays. After a rotation the server runs on, but the lines for that file are lost: correct it and `karictl reload`. |

## The processes

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `proc.died` | critical; `[Manager]` | a process of the server ended by itself or was killed; the server stops | A crash (`proc.crashed` follows or precedes), a kill from outside, or an error the process has logged before. | Read the lines before it. The server starts again by itself only with `restart-on-crash yes;` and only after a crash (`proc.restart.scheduled` follows). **After a SIGKILL, which is also how the kernel ends a process when memory runs out, it stays down in every case: start it by hand.** For lack of memory see `db.memory`. |
| `proc.crashed` | critical, warning; `[Manager]` | a process of the server crashed; the line says where its crash record is, or why there is none | A bug in the server, or a fault of the hardware. | Keep `karidns.crash` and report it (`karictl support-report`). When the record could not be written, make `options { directory }` writable for the user who starts the server. |
| `proc.thread-lost` | critical, error; `[Backend]`, `[Frontend]` | a worker, a router or the thread for DNS over TLS could no longer wait for its events and gave up | `kevent` fails again and again: a lack of kernel resources, or a bug. | Restart the server; the line has the system error. Report it if it comes back. |
| `proc.restart.scheduled` | warning; `[Manager]` | restart-on-crash starts the server again after a crash | See the `proc.crashed` or `proc.died` line before it. | Nothing at once: the server comes back by itself. Changes of dynamic updates (RFC 2136) are lost; find the cause of the crash. |
| `proc.restart.gave-up` | critical; `[Manager]` | restart-on-crash does not start the server again: it stays down | The line says which: 5 restarts within 10 minutes; a SIGKILL (`kill -9`, or the kernel when memory runs out), after which there is no restart; or the program cannot be run again. | The server is down: correct the cause (the crash records, the lines before), then start it by hand. |

## The zones

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `zone.load.failed` | error; `[Startup]`, `[Config]` | the summary of a start or a reload: some zones did not load | One of the `zone.load.*` errors below for each zone in the list. | Correct the files and `karictl reload`. Until then a zone that was loaded before goes on answering with its old version (a reload); a zone that was never loaded (`[Startup]`, or new in a reload) answers SERVFAIL. |
| `zone.load.read` | error; `[Zone]` | a zone file cannot be read | The file is missing, the run user cannot read it, or its directory was not known when the server started. | Correct the path or the permissions, then `karictl reload <zone>`. After a new directory, restart the server. |
| `zone.load.parse` | error; `[Zone]` | a zone file has an error in its syntax or data | A mistake in the zone file; most lines have the file and the line number. | Run `karicheck zone <zone> <file>`, correct the file, then `karictl reload <zone>`. |
| `zone.load.limit` | error; `[Zone]` | a zone is over max-records, max-records-per-type, max-types-per-name or max-zone-ttl | The zone grew, or the limit is too low. The line names the limit. Also for a zone that was transferred or changed by an UPDATE. | Raise the limit in `options`, `view` or `zone`, or make the zone smaller; then reload or `karictl retransfer <zone>`. |
| `zone.load.memory` | error; `[Zone]`, `[ZoneLoader]` | a zone could not be built, usually for want of memory | Not enough memory or a memory limit of the process; rarely data that no zone image can be made of. | Free or add memory, check the limits of the process, then reload the zone. |
| `zone.expired` | error, warning; `[Zone]` | a secondary zone is past its SOA EXPIRE; the word after secondary-expired: says what happened | No primary could be reached, or none gave a transfer, for the whole EXPIRE time of the SOA. `expired`: the time has passed; `still-expired`: every hour; `summary`: more than 20 zones; `stale-limit`: `secondary-stale-max` is reached. | Look for `xfr.failed` and `xfr.tsig` lines of the zone, correct the primary or the network, then `karictl retransfer <zone>`. The zone answers with old data or SERVFAIL (`serve-stale`); the line says which. `secondary-expired: refreshed`, without a code, says it is over. |
| `catalog.broken` | error; `[Catalog]` | a catalog zone breaks a rule of RFC 9432 and is not processed; the member zones stay as they were | The producer of the catalog wrote it wrong: no `version` TXT `"2"` or several, two PTR or `coo` records at one member, or one zone under two members. | Correct the catalog at its primary; the next transfer is processed. Until then zones are not added or removed. |

## The database

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `db.source.failed` | error, warning; `[DB]` | the database cannot be reached or read | The database server is down or refuses the login, the SQLite file is missing or locked, or a privilege or table is missing. | Correct it with the reason in the line; `karidns-dbloader --check` tests the connection. The zones that are loaded go on answering, and the loader tries again. |
| `db.starting` | warning; `[DB]` | the first load of the database has not ended after a minute | A large database, a slow one, or one that cannot be reached. | Look for `db.source.failed` and `db.loader.*`; `karictl dbstatus` shows the progress. Nothing to do while it advances. |
| `db.queries.dropped` | warning; `[DB]` | queries got no answer because their zones could not be read from the database in time | The database is slow or away, or the loader is not connected. | Check the database and `karictl dbstatus`; more memory (`memory-limit`) or the zone store keeps more zones at hand. |
| `db.zone.rejected` | error, warning; `[DB]` | a zone of the database is refused | Data that breaks a rule for zones, such as no SOA, a bad record or a limit. The line has the reason. | Correct the rows of the zone, then `karictl reload <zone>`. The last good version, if any, goes on answering. |
| `db.memory` | critical, error, warning; `[DB]` | the database zones do not fit in memory-limit or in the RAM | Too many or too large zones for `memory-limit` or for the RAM. | Follow the line: raise `memory-limit`, use the zone store, or add RAM. `karictl dbstatus` has the figures. |
| `db.signer.stuck` | warning; `[DB]` | zones have waited for karidns-signer too long; the version it signed last is served | `karidns-signer` does not run, cannot reach the database, or has an error for these zones. | Start or repair the signer soon: the signatures in service expire. See its log and `karictl dbstatus`; `signer-wait no;` serves changes unsigned. |
| `db.loader.stopped` | error; `[Manager]` | the database loader ended with an error or was killed; it is started again | A crash of the loader, a kill for lack of memory, or an error it has logged before (`[DB]` lines). | Nothing when it happens once: it is started again. If it repeats, read the `[DB]` lines before it. |
| `db.loader.unusable` | error; `[Manager]`, `[DB]` | the database loader cannot be started, or cannot be used by this server | The program is missing at `loader-path`, is of another version, lacks the driver, or `loader-user` cannot be used. | Install the package of the driver in the version of the server; check `loader-path` and `loader-user`. |

## The zone store

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `store.open` | critical, error, warning; `[Startup]`, `[Store]` | the zone store could not be opened: it was made again or is not used, or the start is refused | The files are damaged or of another version, or the directory cannot be used. | Nothing when it was made again: it is filled from the database and by transfers. When the line names a file that cannot be moved aside, move or remove it by hand and restart. Else correct the directory named in `zone-store` and restart. |
| `store.new` | warning; `[Store]` | the zone store was made anew, empty, although secondary zones or a named store directory rely on it | The first start with this store (then this is normal). Later: the file system of the store is not mounted, or the directory was removed, renamed or set to another path. | Nothing at the first start. If there was a store before: stop the server, mount the file system or correct `store` / `zone-store`, and start again; the stored copies are used then. Otherwise the secondaries are transferred and the zones of the database read again. |
| `store.write` | error, warning; `[Store]`, `[DB]` | a write to the zone store, or a delete in it, failed | An error of the disk or file system, or `store.full`. | Check the disk; `karictl store` has the state. After `the journal failed`, restart the server. After `the first fill is not on disk` a crash loses the fill until the disk takes its last checkpoint. |
| `store.full` | error, warning; `[Store]` | the zone store, or the file system it is on, is full or nearly full | Not enough free space, or more zones than `store-max-zones`. | Free space or enlarge the file system; for a full table raise `store-max-zones` and restart. `karictl store compact` gives back dead space. After `the first fill is not on disk` a crash loses the fill: free the bytes the line names, the store goes on by itself. |
| `store.damaged` | warning; `[Store]` | a stored zone is damaged; it is read from the database or transferred again | An error of the disk or memory. | Nothing for the zone: it is stored again. If it repeats, check the disk; `karictl store scrub start` reads every zone. |
| `store.delete-guard` | error; `[Store]` | the database suddenly lists far fewer zones; none was deleted | A wrong or half-filled database, a wrong `WHERE` in a DELETE, or a real mass delete. | Check the database. If the zones are really gone, `karictl reload -force` deletes them here too. |

## Transfers and NOTIFY

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `xfr.failed` | error, warning; `[AXFR]` | a secondary zone could not be transferred from its primaries | The primary is down, a firewall blocks TCP, it refuses the transfer, or the zone is not there. The line has the reason for each primary. | Check the primary and its `allow-transfer`; then `karictl retransfer <zone>`. The server tries again by itself. |
| `xfr.tsig` | error, warning; `[AXFR]` | an answer of a primary has no valid TSIG, or the primary refused ours | Another secret, name or algorithm of the key on the two sides, or clocks more than 5 minutes apart. | Compare the `key` statements and the clocks. |
| `xfr.limit` | error; `[AXFR]` | a transfer was given up: too slow, too many bytes or too many records | A slow or stalled primary, or a zone larger than expected. | Raise `max-transfer-time-in`, `max-transfer-idle-in`, `max-zone-bytes` or `max-zone-records`, or correct the primary. |
| `notify.failed` | error, warning; `[Notify]`, `[Frontend]` | a NOTIFY could not be sent or was refused by its receiver | `[Frontend]`: the source address (`notify-source`) is not on this host. Else the receiver is down, does not serve the zone, or does not allow NOTIFY from this address; or the key is wrong. | Check `also-notify` here and the zone and `allow-notify` there. The secondary still follows at its refresh time. |

## DNS over TLS

`karidns-tls` is the process that has the keys and speaks TLS with the clients. When it ends, UDP and TCP go on.

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `tls.cert.refused` | error; `[TLS]` | the certificate, the key or a setting of a tls statement cannot be used; what was in use stays | A file is missing or cannot be read, the key belongs to another certificate or has a passphrase, a file is damaged or half written, or OpenSSL does not know a cipher. The line names the `tls` statement and says what is wrong. | Correct the file, run `karicheck conf`, then `karictl reload`. The certificate from before goes on being used, but it is in memory only: **a restart with these files is refused**, so do not leave it so, and see its end date. |
| `tls.cert.none` | critical; `[TLS]` | a listener of DNS over TLS has no usable certificate: it closes every connection | `karidns-tls` was started again (or the server was) while the files were no good: a certificate without its key, a half-finished renewal. | Repair the files. They are tried again every minute; `karictl reload` does it at once. A line says when the listener has a certificate again. |
| `tls.listener.closed` | critical; `[TLS]` | after a crash an address of listen-on ... tls cannot be opened: the server runs without this listener and tries it again | `restart-on-crash` started the server again, and the address of the listener is not on the host any more, or another program has taken the port. The line has the address and the system error. UDP, TCP and the other listeners work. | Give the host its address back, or stop the other program (`sockstat -l -p 853`). The listener is tried again every 10 seconds; a line says when it is open. |
| `tls.off` | critical; `[TLS]` | after a crash DNS over TLS cannot be set up: the server runs without it until it is restarted | `restart-on-crash` started the server again, and there was no memory, no descriptor or no thread for DNS over TLS. The line says what. UDP and TCP work. | Look at the memory and the open files of the host (`kern.maxfiles`, `limits(1)`), then restart the server. |
| `tls.clients.limited` | warning; `[TLS]` | the limit on open files allows fewer clients over TLS than tls-clients says: the lower number is in force | `karidns-tls` needs `tls-clients` + 64 open files. The limit of the login class, of the service or `kern.maxfilesperproc` is lower. The line has all three numbers. | Raise the limit (`limits -n`, the login class, `karidns_limits` in `rc.conf`) and restart the server, or set `tls-clients` to the lower number. |
| `tls.link.broken` | error; `[TLS]` | karidns-tls broke the rules of its link to the server, or stood still; it is stopped and started again | `karidns-tls` got no CPU or memory for half a minute (`it stands still`), a program of another version was installed under the running server, or it was taken over by an attacker. The line says which rule. | Look at the load and the memory of the host at that time. After an update of the package restart the server. If neither explains it, treat the private keys of the TLS certificates as stolen: replace them, and report the line. |
| `tls.link.lost` | error; `[TLS]` | the server could not take its end of the link to a karidns-tls that was started: no DNS over TLS; it is started again and tried anew | The server process has no descriptor left (`Too many open files`: many TCP connections and a low limit), the host has none, or memory ran out. The line has the system error. UDP goes on. | Nothing if it happens once: it is tried again after 1 second, later up to 60. If it repeats, raise the limit on open files (`limits -n`, the login class) or close what uses the descriptors, `procstat -f` shows them. |
| `tls.proxy.stopped` | error; `[Manager]` | karidns-tls ended by itself, was killed or had to be stopped; it is started again | A crash, a kill for lack of memory, or an error it has logged before (`[TLS]` lines). `it was built for another version of this server`: the package was updated under the running server. | Nothing when it happens once: it is started again after 1 second, later up to 60. If it repeats, read the `[TLS]` lines before it. After an update of the package restart the server. |
| `tls.proxy.unusable` | error; `[Manager]` | karidns-tls cannot be started | The program is missing at `tls-proxy-path`, belongs to another user or can be written by others, or the system has no process or descriptor left. | Correct it with the reason in the line; the start is tried again by itself. |

## The remote control channel

`karidns-ctrl` and `karidns-ctrl-tx` answer remote peers (`remote-control` in `karidns.conf`). When they end, DNS and the local `karictl` go on.

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `ctrl.alert` | critical; `[CTRL]` | an enrollment code was used with a second or a wrong key, or it could not be stored that a peer is out | `a second key used the same code` or `the key is not the one that was announced`: somebody else knows the enrollment code, or the wrong fingerprint was given. `revoked in memory only`, `removed in memory only`: the state directory could not be written. | Enrollment: nothing was enrolled. Find out how the code was seen, open a new window (`karictl remote enroll`) and carry the new code over another path. A peer: it is out, but only the running process knows it. Repair the directory and repeat `karictl remote revoke NAME` or `remove NAME` **before** the next restart, which would bring the peer back. |
| `ctrl.flood` | warning; `[CTRL]` | the port of the remote control channel is flooded; peers can stay without an answer, DNS goes on | More than 20,000 datagrams a second come that are not of a peer. The program reads no more than that. The next line follows a minute later at the earliest and has the counts. | Put a packet filter in front of the port that lets only the peers through ([karidns-ctrl(8)](karidns-ctrl.md), "The firewall"); `allow-from` alone is checked after the reading. `karictl` on the server itself is not affected. |
| `ctrl.selftest` | critical; `[CTRL]` | this OpenSSL cannot do what the remote control channel needs: no remote control | OpenSSL before 3.5 has no ML-KEM and ML-DSA (FreeBSD 14 has 3.0 in its base system), or the library is damaged. | FreeBSD 14: install the package `karidns-ctrl`, which is linked to a newer OpenSSL. `karidns-ctrl --self-test` shows which library is used and what fails. |
| `ctrl.socket` | critical; `[CTRL]` | a UDP socket of the remote control channel was connected or lost its address; it is replaced | Only `karidns-ctrl-tx` can do this, and it never does: somebody has taken it over. | Keep the log, look for the way in, and update. The socket and both processes are replaced by themselves. |
| `ctrl.state` | critical, error; `[CTRL]` | a file in the state directory of the remote control channel cannot be used or written | `server.key` or `peers` is damaged, missing or of the format of another version of `karidns-ctrl` (the line says which), the directory has another owner or mode than `karidns-ctrl` and 0700, a file was restored as root and cannot be read by that user, or the disk is full or failing. | Do what the line says: restore the file, or empty the directory and enroll the peers again. After a restore look at `karictl remote peers`: a backup can bring back a peer that was revoked later. |

## The control channel, program zones, alerts

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `ctl.auth` | error; `[Control]` | a control connection did not authenticate | A wrong secret or key name in `karictl.conf`, or someone else trying. | Compare the key with `control-channel { }`; the line has the user ID of the client; check who may open the socket (`allow-group`). |
| `program.start` | critical, error; `[Plugin]` | the program of a program zone was not started | `allow-program-zones` is not `yes`, the program or its `program-user` is missing, or that user has other processes. | Correct it with the reason in the line and run `karicheck conf`. The zone answers SERVFAIL. |
| `program.ended` | critical, warning; `[Plugin]` | the program of a program zone ended or no longer answers; it is started again | A bug in the program, one of its limits, or answers slower than `program-timeout`. | Check the program and its log. It is started again after a pause; until then the zone answers SERVFAIL. |
| `alert.raised` | warning; `[Control]` | a limit of an alerts block was passed | The line names the value, the zone or server, and the limit. | Find the cause of the load or the errors; change the limit in `alerts { }` when it is normal. |

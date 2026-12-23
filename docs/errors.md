# Error codes of the KariDNS log

Some lines of the log of `karidns` have an error code right after their `[Prefix]`:

```
[Zone] (zone.load.parse) Parse error reloading zone 'example.test.' from 'example.test.zone': ...
[AXFR] (xfr.failed) Failed to transfer zone example.test. from 192.0.2.1 port 53 (cannot connect)
```

The code names the problem. Use it in alert rules and to find the line in the tables below; the text after it may change between versions. A released code is not renamed and not used for another problem.

- **Only messages to act on have a code.** A warning without one is not in this list. A line that says that a problem is over has no code either.
- **Match the code after the prefix**, for example `\] \(zone\.load\.[a-z]+\) `, or all of them with `\] \([a-z]+(\.[a-z-]+)+\) `. Text that comes from outside, such as a file name, can stand later in a line.
- **Severity** is the one the line is logged with; `debug 1` lines appear only at that debug level (`karictl trace 1`) or in a channel with `severity debug 1`. See `logging { ... }` in [karidns(8)](karidns.md).
- **`[DB]` lines** come partly from `karidns-dbloader`, a process that is trusted less than the server; the server logs what it writes.
- `[Frontend]` stands for `[Frontend 0]`, `[Frontend 1]`, ... too: the number is the router.
- An error at the start is also printed on standard error, there without the code in some cases.

An expired secondary zone has no code: its lines have the fixed text `[Zone] secondary-expired:` and an event word (karidns(8), "Secondary zones: the copies in the zone store"). The messages of `karicheck` have codes of their own ([karicheck(8)](karicheck.md)). Codes for DNS over TLS and for the network control channel will be added with those functions.

## The start

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `start.bind` | critical, error; `[Startup]`, `[Backend]`, `[Frontend]` | an address of listen-on, or a source address of transfers or NOTIFY, cannot be bound | Another program uses the port; the address is not on this host; a port below 1024 without root. | Stop the other program (`sockstat -l -p 53`), correct `listen-on`, `port` or the source address, or start as root with `options { user }`. |
| `start.control-socket` | error; `[Startup]` | the control socket cannot be made or given to its group | The socket cannot be bound in its directory, or the group of `allow-group` cannot be given. | Correct `control-channel { socket ...; allow-group ...; }`; the line has the system error. |
| `start.running` | error; `[Startup]` | another server uses the same PID file or control socket | The server runs already, or an earlier one has not ended yet. | Use `karictl reload` or `service karidns restart`; for a second server give it its own PID file and control socket. |
| `start.identity` | error; `[Config]`, `[Broker]`, `[Frontend]`, `[Backend]` | the user or group to run as is missing, not usable, or could not be changed to | Started as root without `options { user }`, or the user or group does not exist; or a non-root start names another user. | Set `user` (and `group`) in `options { }` to an account that exists. |
| `start.directory` | error; `[Startup]` | the directory of the PID file or of the control socket is not writable, or not safe to use as root | As root: the directory belongs to another user, others can write to it, or it is also a log directory. Not as root: the user cannot write to it. | Use a directory of root that only root can write to, such as `/var/run/karidns`, and another one for the log files; for a server not started by root, a directory of its user. |
| `start.sandbox` | critical, error; `[Backend]`, `[Sandbox]`, `[Store]` | Capsicum is not available, or a descriptor or process could not be limited | A kernel without `CAPABILITY_MODE`, or a system limit. Critical in `[Backend]`: the server runs without the sandbox; in `[Store]`: the start is refused. | Use a kernel with `options CAPABILITY_MODE` (GENERIC has it). With such a kernel, report it as a bug. |

## The configuration and the log

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `conf.reload.failed` | error; `[Config]` | a new configuration was refused; the one before stays in force | A syntax error, a file that cannot be read, a log file that cannot be opened, or no `user` in a server started by root. | Read the `[Config]` lines before it, run `karicheck conf`, correct the file and reload. |
| `conf.reload.restart-needed` | warning; `[Config]` | a reload changed settings that take effect only after a restart | The line names the settings, for example `port` or `logging` with a new directory. | Restart the server when it suits; everything else of the reload is in use. |
| `log.open` | error; `[Logging]`, `[Startup]` | a log file cannot be opened or is not safe to use | The directory is missing, the run user cannot write to it, or the file is a link or of another user. | Correct the path or the owner. At the start the server does not run without it; at a reload the old configuration stays. |

## The processes

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `proc.died` | critical; `[Manager]` | a process of the server ended by itself or was killed; the server stops | A crash (`proc.crashed` follows or precedes), a kill from outside, or an error the process has logged before. | Read the lines before it. With `restart-on-crash yes;` the server starts again; else start it. After a kill for lack of memory see `db.memory`. |
| `proc.crashed` | critical, warning; `[Manager]` | a process of the server crashed; the line says where its crash record is, or why there is none | A bug in the server, or a fault of the hardware. | Keep `karidns.crash` and report it (`karictl support-report`). When the record could not be written, make `options { directory }` writable for the user who starts the server. |
| `proc.thread-lost` | critical, error; `[Backend]`, `[Frontend]` | a worker or router could no longer wait for its events and gave up | `kevent` fails again and again: a lack of kernel resources, or a bug. | Restart the server; the line has the system error. Report it if it comes back. |
| `proc.restart.scheduled` | warning; `[Manager]` | restart-on-crash starts the server again after a crash | See the `proc.crashed` or `proc.died` line before it. | Nothing at once: the server comes back by itself. Changes of dynamic updates (RFC 2136) are lost; find the cause of the crash. |
| `proc.restart.gave-up` | critical; `[Manager]` | restart-on-crash does not start the server again; it stays down | 5 restarts within 10 minutes, or the program cannot be run again. | The server is down: correct the cause (the crash records, the lines before), then start it by hand. |

## The zones of the configuration

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `zone.load.failed` | error; `[Startup]`, `[Config]` | the summary of a start or a reload: some zones did not load | One of the `zone.load.*` errors below for each zone in the list. | Correct the files and `karictl reload`. The listed zones answer SERVFAIL. |
| `zone.load.read` | error; `[Zone]` | a zone file cannot be read | The file is missing, the run user cannot read it, or its directory was not known when the server started. | Correct the path or the permissions, then `karictl reload <zone>`. After a new directory, restart the server. |
| `zone.load.parse` | error; `[Zone]` | a zone file has an error in its syntax or data | A mistake in the zone file; most lines have the file and the line number. | Run `karicheck zone <zone> <file>`, correct the file, then `karictl reload <zone>`. |
| `zone.load.limit` | error; `[Zone]` | a zone is over max-records, max-records-per-type, max-types-per-name or max-zone-ttl | The zone grew, or the limit is too low. The line names the limit. Also for a zone that was transferred or changed by an UPDATE. | Raise the limit in `options`, `view` or `zone`, or make the zone smaller; then reload or `karictl retransfer <zone>`. |
| `zone.load.memory` | error; `[Zone]`, `[ZoneLoader]` | a zone could not be built, usually for want of memory | Not enough memory or a memory limit of the process; rarely data that no zone image can be made of. | Free or add memory, check the limits of the process, then reload the zone. |

## The database

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `db.source.failed` | error, warning; `[DB]` | the database cannot be reached or read | The database server is down or refuses the login, the SQLite file is missing or locked, or a privilege or table is missing. | Correct it with the reason in the line; `karidns-dbloader --check` tests the connection. The zones that are loaded go on answering, and the loader tries again. |
| `db.starting` | warning; `[DB]` | the first load of the database has not ended after a minute | A large database, a slow one, or one that cannot be reached. | Look for `db.source.failed` and `db.loader.*`; `karictl dbstatus` shows the progress. Nothing to do while it advances. |
| `db.queries.dropped` | warning; `[DB]` | queries got no answer because their zones could not be read from the database in time | The database is slow or away, or the loader is not connected. | Check the database and `karictl dbstatus`; more memory (`memory-limit`) or the zone store keeps more zones at hand. |
| `db.zone.rejected` | error, warning; `[DB]` | a zone of the database is refused | Data that breaks a rule for zones, such as no SOA, a bad record or a limit. The line has the reason. | Correct the rows of the zone, then `karictl reload <zone>`. The last good version, if any, goes on answering. |
| `db.memory` | critical, error, warning; `[DB]` | the database zones do not fit in memory-limit or in the RAM | Too many or too large zones for `memory-limit` or for the RAM. | Follow the line: raise `memory-limit`, use the zone store, or add RAM. `karictl dbstatus` has the figures. |
| `db.loader.stopped` | error; `[Manager]` | the database loader ended with an error or was killed; it is started again | A crash of the loader, a kill for lack of memory, or an error it has logged before (`[DB]` lines). | Nothing when it happens once: it is started again. If it repeats, read the `[DB]` lines before it. |
| `db.loader.unusable` | error; `[Manager]`, `[DB]` | the database loader cannot be started, or cannot be used by this server | The program is missing at `loader-path`, is of another version, lacks the driver, or `loader-user` cannot be used. | Install the package of the driver in the version of the server; check `loader-path` and `loader-user`. |

## The zone store

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `store.open` | critical, error, warning; `[Startup]`, `[Store]` | the zone store could not be opened: it was made again or is not used, or the start is refused | The files are damaged or of another version, or the directory cannot be used. | Nothing when it was made again: it is filled from the database and by transfers. Else correct the directory named in `zone-store` and restart. |
| `store.write` | error, warning; `[Store]` | a write to the zone store failed | An error of the disk or file system, or `store.full`. | Check the disk; `karictl store` has the state. After `the journal failed`, restart the server. |
| `store.full` | error, warning; `[Store]` | the zone store, or the file system it is on, is full or nearly full | Not enough free space, or more zones than `store-max-zones`. | Free space or enlarge the file system; for a full table raise `store-max-zones` and restart. `karictl store compact` gives back dead space. |
| `store.damaged` | warning; `[Store]` | a stored zone is damaged; it is read from the database or transferred again | An error of the disk or memory. | Nothing for the zone: it is stored again. If it repeats, check the disk; `karictl store scrub start` reads every zone. |
| `store.delete-guard` | error; `[Store]` | the database suddenly lists far fewer zones; none was deleted | A wrong or half-filled database, a wrong `WHERE` in a DELETE, or a real mass delete. | Check the database. If the zones are really gone, `karictl reload -force` deletes them here too. |

## Transfers and NOTIFY

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `xfr.failed` | error, warning; `[AXFR]` | a secondary zone could not be transferred from its primaries | The primary is down, a firewall blocks TCP, it refuses the transfer, or the zone is not there. The line has the reason for each primary. | Check the primary and its `allow-transfer`; then `karictl retransfer <zone>`. The server tries again by itself. |
| `xfr.tsig` | error, warning; `[AXFR]` | an answer of a primary has no valid TSIG, or the primary refused ours | Another secret, name or algorithm of the key on the two sides, or clocks more than 5 minutes apart. | Compare the `key` statements and the clocks. |
| `xfr.limit` | error; `[AXFR]` | a transfer was given up: too slow, too many bytes or too many records | A slow or stalled primary, or a zone larger than expected. | Raise `max-transfer-time-in`, `max-transfer-idle-in`, `max-zone-bytes` or `max-zone-records`, or correct the primary. |
| `notify.failed` | error, warning; `[Notify]` | a NOTIFY could not be sent or was refused by its receiver | The receiver is down, does not serve the zone, or does not allow NOTIFY from this address; or the key is wrong. | Check `also-notify` here and the zone and `allow-notify` there. The secondary still follows at its refresh time. |

## The control channel, program zones, alerts

| Code | Lines | Meaning | Likely cause | What to do |
|---|---|---|---|---|
| `ctl.auth` | debug 1; `[Control]` | a control connection did not authenticate | A wrong secret or key name in `karictl.conf`, or someone else trying. | Compare the key with `control-channel { }`; check who may open the socket (`allow-group`). |
| `program.start` | critical, error; `[Plugin]` | the program of a program zone was not started | `allow-program-zones` is not `yes`, the program or its `program-user` is missing, or that user has other processes. | Correct it with the reason in the line and run `karicheck conf`. The zone answers SERVFAIL. |
| `program.ended` | critical, warning; `[Plugin]` | the program of a program zone ended or no longer answers; it is started again | A bug in the program, one of its limits, or answers slower than `program-timeout`. | Check the program and its log. It is started again after a pause; until then the zone answers SERVFAIL. |
| `alert.raised` | warning; `[Control]` | a limit of an alerts block was passed | The line names the value, the zone or server, and the limit. | Find the cause of the load or the errors; change the limit in `alerts { }` when it is normal. |

# Monitoring KariDNS: how an operator is told that something is wrong

KariDNS sends no mail and has no alerting of its own. It writes log lines, many of them with a stable [error code](errors.md), and it answers `karictl`. This page shows how to turn that into a message to a person with tools you may already run. The scripts and configurations are installed in `/usr/local/share/karidns/monitoring/` (`contrib/monitoring/` in the source tree).

Use more than one of the ways below. A server that is down writes no log line about it, so **probe from outside** too.

| Way | Sees | Does not see |
|---|---|---|
| [Probe from outside](#probing-from-outside) | what a client gets: no answer, old data, signatures and certificates about to end | why |
| [syslogd](#freebsd-syslogd) | every coded line, at once | a host or server that is gone |
| [Prometheus](#prometheus-and-alertmanager) | counters, serials, a server that is gone | most causes |
| [Fluent Bit](#fluent-bit) | the coded lines, as records for a log store | a host or server that is gone |

What was run for this page: FreeBSD 15.1 (`syslogd` of the base system, `node_exporter` 1.11.0, Fluent Bit 5.1.3) and Ubuntu 24.04 (Prometheus 2.45.3, Alertmanager 0.26.0). Other tools and versions were not tried.

## What to watch

The class says what the shipped [`karidns-alert.sh`](#freebsd-syslogd) does with a code. It is a proposal; change it to fit your service.

- **now**: the service, or a part of it, is down or about to be wrong for clients. Wake someone.
- **today**: something was refused or does not work, the server goes on. Act the same day.
- **repeat**: the server tries again by itself. Act when it comes again and again (by default 3 times in an hour).
- **none**: no action. Keep the line.

The severity is the one the line is logged with: C critical, E error, W warning. Meaning, causes and actions in full are in [errors.md](errors.md). "Ends with" is the line that says the problem is over; it has no code. A dash means the server writes none: look at the thing again, or wait for the code to stay away. The lines of the start, configuration, zone file, transfer, expiry, TLS and `alerts` rows were seen on a running server; those of the database, the store, the remote control and the program zones are from the source and were not provoked for this page.

### Start, configuration, processes

| Code | Severity | Class | Meaning, what to do | Ends with |
|---|---|---|---|---|
| `start.config` | E | now | the server did not start: configuration. Run `karicheck conf`, start again | - |
| `start.bind` | C E | now | an address or port cannot be bound. `sockstat -l -p 53`, correct `listen-on` | - |
| `start.control-socket` | E | now | the control socket cannot be made. Correct `control-channel` | - |
| `start.running` | E | now | another server uses the PID file or socket. Use `karictl reload` | - |
| `start.identity` | E | now | `user` / `group` missing or not usable. Correct `options` | - |
| `start.directory` | E | now | PID file or socket directory not usable. Correct owner and mode | - |
| `start.sandbox` | C E | now | Capsicum not available, or a descriptor could not be limited. Use a kernel with `CAPABILITY_MODE` (GENERIC has it) | - |
| `conf.reload.failed` | E | today | the new configuration was refused, the old one runs. Correct, reload | `Configuration and zones reloaded successfully.` |
| `conf.reload.restart-needed` | W | none | some settings wait for a restart | - |
| `log.open` | E | today | a log file cannot be opened: lines are lost. Correct it, reload | - |
| `proc.died` | C | now | a process ended or was killed, the server stops. Read the lines around it; start it, unless `proc.restart.scheduled` follows | - |
| `proc.crashed` | C W | today | a crash; keep the crash record, `karictl support-report` | - |
| `proc.thread-lost` | C E | now | a worker or router gave up. Restart, report | - |
| `proc.restart.scheduled` | W | none | `restart-on-crash` is starting the server again. Find the cause | `[Startup] Restarted after a crash (...)` |
| `proc.restart.gave-up` | C | now | the server stays down. Correct the cause, start it by hand | - |

When the manager process itself is killed, nobody is left to write `proc.died`: the server stops without a code. Probe from outside, or use the `KaridnsDown` rule.

### Zones, database, store

| Code | Severity | Class | Meaning, what to do | Ends with |
|---|---|---|---|---|
| `zone.load.failed` | E | now | some zones did not load: one that was never loaded answers SERVFAIL. See the `zone.load.*` lines | `Configuration and zones reloaded successfully.` or `[Control] Targeted reload successful for ...` |
| `zone.load.read` | E | today | zone file cannot be read. Permissions, path, reload | the same |
| `zone.load.parse` | E | today | error in a zone file or in the data of a transfer. `karicheck zone`, reload; `karictl retransfer` | the same |
| `zone.load.limit` | E | today | a zone is over a `max-*` limit | the same |
| `zone.load.memory` | E | today | no memory to build a zone. Memory, limits | the same |
| `zone.expired` | E W | now | a secondary zone is past SOA EXPIRE. Look for `xfr.*`, then `karictl retransfer` | `[Zone] secondary-expired: refreshed zone ...` |
| `catalog.broken` | E | today | a catalog zone is not processed. Correct it at its primary | - |
| `db.source.failed` | E W | today | the database cannot be read. `karidns-dbloader --check` | `[DB] the database of view '...' can be read again` |
| `db.starting` | W | none | the first load is slow. `karictl dbstatus` | `[DB] starting ended after ...` |
| `db.queries.dropped` | W | now | queries got no answer. Database, memory | `[DB] the database is read again (...)` |
| `db.zone.rejected` | E W | today | a zone of the database is refused. Correct its rows | - |
| `db.memory` | C E W | today | zones do not fit in `memory-limit` or RAM | - |
| `db.signer.stuck` | W | now | `karidns-signer` does not sign, or zones change faster than the server can read them: signatures will run out | - |
| `db.loader.stopped` | E | repeat | the loader ended and is started again | `[Manager] Database loader ... started (pid N, restart)` |
| `db.loader.unusable` | E | today | the loader cannot be started. `loader-path`, `loader-user`, packages | `[Manager] Database loader ... started` |
| `store.open` | C E W | today | the zone store was made again or is not used | - |
| `store.new` | W | today | the store is empty. Fine at the first start; else check its file system | - |
| `store.write` | E W | today | a write to the store failed. Disk, `karictl store` | - |
| `store.full` | E W | today | the store or its file system is (nearly) full | `[Store] the store takes zone images again` (only at `debug 1`, and when zone images were refused) |
| `store.damaged` | W | repeat | a stored zone was damaged and is made again. If it repeats, check the disk | - |
| `store.delete-guard` | E | now | the database suddenly lists far fewer zones. Check it before anything | - |

### Transfers, DNS over TLS, remote control, others

| Code | Severity | Class | Meaning, what to do | Ends with |
|---|---|---|---|---|
| `xfr.failed` | E W | repeat | a transfer failed; tried again. `zone.expired` is the backstop | `[AXFR] Successfully transferred zone ...` (none when the zone was already current) |
| `xfr.tsig` | E W | today | TSIG of a primary is wrong. Keys, clocks | the same |
| `xfr.tls` | W | today | a primary or NOTIFY target is not used because of TLS: an expired certificate, say. `zone.expired` is the backstop | `[AXFR] Successfully transferred zone ... over TLS` |
| `xfr.limit` | E | today | a transfer was given up. `max-transfer-*`, `max-zone-*` | the same |
| `notify.failed` | E W | repeat | a NOTIFY failed; the secondary follows at its refresh | - |
| `tls.cert.refused` | E | today | a certificate or key was refused, the old one is in memory only. Correct before a restart | `[TLS] tls '...': certificate loaded: ...` |
| `tls.cert.none` | C E | now | a TLS listener closes every connection (C), or no zone comes from the primaries that name this `tls` statement (E). Repair the files | `[TLS] the listener ... has a certificate again` |
| `tls.listener.closed` | C | now | a TLS address cannot be opened after a crash | `[TLS] the listener ... is open again` |
| `tls.off` | C | now | no DNS over TLS until a restart | - |
| `tls.clients.limited` | W | none | fewer TLS clients than `tls-clients`: open-file limit | - |
| `tls.transfers.limited` | W | none | fewer than 32 zone transfers at a time over TLS: open-file limit | - |
| `tls.link.broken` | E | now | `karidns-tls` broke the rules of its link; see errors.md before trusting the keys | `[Manager] .../karidns-tls started (pid N, restart)` |
| `tls.link.lost` | E | repeat | no descriptor or memory for the link; tried again | the same |
| `tls.proxy.stopped` | E | repeat | `karidns-tls` ended, is started again | the same |
| `tls.proxy.unusable` | E | today | `karidns-tls` cannot be started. Read the line | the same |
| `ctrl.alert` | C | now | an enrollment code used by another key, or a revocation not stored | - |
| `ctrl.feed.down` | W | today | nothing comes from an upstream of a `replicate`. Its zones are answered until they expire: `karictl zonestatus` says when. Look at the upstream and the way to it | `[CTRL] feeds of other servers have an upstream in use: ...` |
| `ctrl.feed.incomplete` | W | today | a feed has had no complete set of zones for a minute; the line has the reason. DNS is not affected | - |
| `ctrl.feed.refused` | W | today | a zone of a feed is over a limit here, or something else has its name. Raise the limit, or take one of the two out | - |
| `ctrl.feed.room` | E | today | the zones of a feed stay as they are: no memory, or more than 1,000,000 zones. Memory, a smaller feed | - |
| `ctrl.feed.serial` | W | today | a zone changed at the upstream without a greater serial: the secondaries of this server do not see it. Raise the serial there | - |
| `ctrl.feed.unavailable` | W | today | zones of a feed are answered here, and the upstream has no version of them any more: they end when they expire. `karictl replstatus` has the first one. Repair the zone at the upstream | - |
| `ctrl.feed.wrong` | W | today | what came for a feed was not what its id says, and was not used. If it repeats, take the upstream out and look at it | - |
| `ctrl.flood` | W | repeat | the remote control port is flooded. Packet filter | - |
| `ctrl.selftest` | C | today | OpenSSL too old or damaged: no remote control | - |
| `ctrl.socket` | C | now | a control socket was tampered with. Look for the way in | - |
| `ctrl.state` | C E | today | a file of the state directory cannot be used | - |
| `ctrl.stopped` | E | repeat | the remote control processes ended, are started again | `[Manager] .../karidns-ctrl started (pid N, restart)` |
| `ctrl.link.broken` | E | repeat | the connection between the server and `karidns-ctrl` was ended, and is made again. DNS is not affected | `[Manager] .../karidns-ctrl started (pid N, restart)` |
| `ctrl.link.lost` | E | repeat | the server has no descriptor or no memory for that connection | the same |
| `ctrl.unusable` | E | today | they cannot be started. Read the line | the same |
| `ctl.auth` | E | repeat | a `karictl` connection with a wrong key | - |
| `program.start` | C E | now | a program zone's program was not started: SERVFAIL. Read the line | `[Plugin] zone '...' ...: the plugin is up` |
| `program.ended` | C W | repeat | it ended, is started again | the same |
| `alert.raised` | W | today | a limit of your [`alerts { }`](karidns.md) block is passed | `[Control] alert cleared: ...` |

### What needs no alarm

- The four codes of class **none**.
- **Lines without a code**, apart from a few rare critical ones, such as no memory or no process at the start: a probe finds that server down. The log also has refused queries and transfers, rate limiting, NOTIFY and reload reports: they are for reading, not for paging.
- One `xfr.failed` or `notify.failed`: a primary that restarts causes them.

A code that these tables do not list is from a newer version: treat it as **today**.

## Probing from outside

[`karidns-probe.sh`](../contrib/monitoring/karidns-probe.sh) asks the servers with [`dag`](dag.md), from another host (FreeBSD or Linux). It prints one line and exits with 0 (OK), 1 (warning), 2 (critical) or 3 (usage or a missing program). `cert` also needs `openssl`, for the dates.

```sh
S=/usr/local/share/karidns/monitoring/karidns-probe.sh

# every server answers, authoritatively, with this address
$S answer -e 192.0.2.10 www.example.test A 192.0.2.1 192.0.2.2
# every server has the same SOA serial (asked again after 60 s: a change takes a moment to arrive)
$S serial -w 60 example.test 192.0.2.1 192.0.2.2
# the SOA signature of a signed zone is valid now and does not end within 7 days (warning) or 3 days (critical)
$S rrsig -W 7 -C 3 example.test SOA 192.0.2.1
# DNS over TLS answers with a certificate that is valid for the name and does not end soon
$S cert -W 21 -C 7 -n ns.example.test -z example.test 192.0.2.1
```

`SERVER` is an address or `address#port`. `cert -a CAFILE` trusts a private CA. `DAG=/path/dag` names `dag`. Set the days for `rrsig` below the time your signatures still have when the signer makes new ones, or it warns in normal operation.

From cron, mail only what fails. Ask at long intervals: a few minutes for answers and serials, hours for signatures and certificates. Never every second.

```sh
# /etc/cron.d/karidns-probe  (FreeBSD: the sixth field is the user)
MAILTO=ops@example.test
*/5 * * * *  nobody  out=$(/usr/local/share/karidns/monitoring/karidns-probe.sh serial -w 60 example.test 192.0.2.1 192.0.2.2) || echo "$out"
17  */6 * * *  nobody  out=$(/usr/local/share/karidns/monitoring/karidns-probe.sh rrsig example.test SOA 192.0.2.1) || echo "$out"
```

The scripts add `/usr/local/bin` to cron's `PATH`; set `DAG` when `dag` is elsewhere.

## FreeBSD syslogd

With no `logging { }` statement `karidns` logs to syslog, facility `daemon`, as `KariDNS` (the loader as `karidns-dbloader`). If your configuration has its own `logging`, give the categories a channel with `syslog daemon;` and `severity info;` as well.

[`karidns-syslog.conf`](../contrib/monitoring/karidns-syslog.conf) takes the lines with a code, writes them to `/var/log/karidns-alerts.log`, and pipes them to [`karidns-alert.sh`](../contrib/monitoring/karidns-alert.sh), which mails them by class.

```sh
mkdir -p /usr/local/etc/syslog.d
cp /usr/local/share/karidns/monitoring/karidns-syslog.conf /usr/local/etc/syslog.d/karidns.conf
# edit: the address after -t
touch /var/log/karidns-alerts.log
service syslogd reload
logger -t KariDNS -p daemon.err -i '[Zone] (zone.load.parse) test of the alert rule'   # a mail must come
```

The script's options:

| Option | Meaning |
|---|---|
| `-t ADDRESS` | who is mailed with `mail(1)` (default `root`) |
| `-x PROGRAM` | run `PROGRAM CLASS CODE` with the line on standard input instead of `mail` (a chat or SMS hook) |
| `-w SECONDS` | one message per code in this time (default 3600) |
| `-n COUNT` | how often a `repeat` code must come within `-w` (default 3) |

Things to know:

- **One message per code and hour.** A second zone with the same code within the hour is in the file, not in the mail. The counts are forgotten when `syslogd` restarts the script.
- `syslogd` writes "last message repeated N times" for equal lines; the script does not see the repeats.
- Every local user can write lines with `logger`: the rule is not proof that `karidns` wrote them.
- Mail needs a working `mail(1)` on the host (`dma` of the base system needs a smart host for remote addresses).
- Add `newsyslog` rotation for the file, for example `/var/log/karidns-alerts.log 600 5 1000 * JC` in `/usr/local/etc/newsyslog.conf.d/karidns.conf`.

## Prometheus and Alertmanager

The server has no HTTP listener. `karictl stats` already writes the Prometheus text format; [`karidns-textfile.sh`](../contrib/monitoring/karidns-textfile.sh) writes it, with `karidns_up`, into a file for the textfile collector of `node_exporter` on the DNS host.

Give the script a key that can only read ([restricted control keys](karidns.md#control-channel--)):

```
key "monitor" { algorithm hmac-sha256; secret "<openssl rand -base64 32>"; };
control-channel { keys { "karictl"; "monitor" read-only yes; }; };
```

and a `karictl.conf` with that secret, mode 0600, owned by the user of the cron job. That user also needs to reach the socket (`control-channel { allow-group }`), or run the job as root.

```sh
pkg install node_exporter
mkdir -p /var/tmp/node_exporter
# rc.conf: node_exporter_enable="YES", node_exporter_args="--collector.textfile.directory=/var/tmp/node_exporter"
# root's crontab (`crontab -e`), every minute:
* * * * * /usr/local/share/karidns/monitoring/karidns-textfile.sh /var/tmp/node_exporter/karidns.prom -c /usr/local/etc/karidns/monitor-karictl.conf
```

On a server with very many zones, `KARIDNS_STATS_ARGS="--limit 1000"` or `"--zones ..."` bounds the per-zone series.

On the Prometheus host, scrape the DNS hosts in a job called `karidns` and load [`karidns-rules.yml`](../contrib/monitoring/karidns-rules.yml):

```yaml
rule_files: [ karidns-rules.yml ]
alerting: { alertmanagers: [ { static_configs: [ { targets: ['127.0.0.1:9093'] } ] } ] }
scrape_configs:
  - job_name: karidns
    static_configs: [ { targets: ['ns1.example.test:9100', 'ns2.example.test:9100'] } ]
```

Route `severity: now` and `severity: today` in Alertmanager to the receivers you want. Check with `promtool check rules karidns-rules.yml`, then fire one on purpose (`service karidns stop` for a few minutes gives `KaridnsDown`).

| Alert | Fires when |
|---|---|
| `KaridnsDown` | `karictl` gets no answer, the host cannot be scraped, or `karidns_up` is missing, for 2 minutes |
| `KaridnsTextfileStale` | the file is older than 5 minutes |
| `KaridnsSecondaryExpired` | a secondary zone is past EXPIRE |
| `KaridnsTransferFailures` | more than 3 failed refreshes in an hour |
| `KaridnsReloadFailed` | a reload failed or left zones unloaded |
| `KaridnsTlsDown` | `karidns-tls` does not run for 2 minutes |
| `KaridnsTlsListener` | a TLS listener has no certificate or is closed |
| `KaridnsSerialDiffers` | the servers have different serials of a zone for 15 minutes |
| `KaridnsServfail` | more than 5% SERVFAIL for 5 minutes, above 1 answer a second |
| `KaridnsQueriesLost` | more than 100 queries or replies lost inside the server in 5 minutes |
| `KaridnsLimitPassed` | a limit of an `alerts { }` block is passed |
| `KaridnsStoreFillBlocked` | the first fill of the zone store cannot be written |

`KaridnsSerialDiffers` compares all hosts of the job: split the job when they do not serve the same zones. The counters do not have the signature expiry of the zones, the end date of a TLS certificate, or a count of the error codes: probe for the first two, and use a log way for the last.

## Fluent Bit

[`fluent-bit.conf`](../contrib/monitoring/fluent-bit.conf) with [`fluent-bit-parsers.conf`](../contrib/monitoring/fluent-bit-parsers.conf) tails `/var/log/daemon.log` on the DNS host, splits each line into `host`, `program`, `pid`, `component`, `code` and `message`, keeps the lines with a code and drops the class **none**. It prints JSON; put your own `[OUTPUT]` there (a log store, a chat hook).

```sh
pkg install fluent-bit
mkdir -p /var/db/fluent-bit
fluent-bit -c /usr/local/share/karidns/monitoring/fluent-bit.conf
```

A record:

```json
{"date":1798234872.0,"host":"ns1","program":"KariDNS","pid":"63146","component":"AXFR","code":"xfr.failed","message":"Failed to transfer zone example.test. from 192.0.2.1 port 53 (cannot connect)"}
```

- `inotify_watcher false` is needed on FreeBSD: without it Fluent Bit 5.1.3 cannot watch the file and reads nothing.
- The default line format of `syslogd` has no severity and no year, so the record has no severity: decide by `code`.
- Alert on `code` in the store you send to; the classes above say which.

## The WebAdmin

The WebAdmin's [webhooks](karidns-webadmin.md#webhooks) tell another program that zones changed. They are not about the health of the DNS server; for that use `GET /api/v1/health` and [What to watch](karidns-webadmin.md#what-to-watch) there, and the signer's [monitoring view](karidns-signer.md#monitoring) for signatures that will run out.

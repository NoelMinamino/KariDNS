# tests/perf

Measurement scripts. They are not part of the test suite: they take time, print numbers and judge little. All are POSIX `sh`; run them from the top of the source tree, on machines and servers you run yourself.

| Script | Measures |
|---|---|
| [`auth_rls_bench.sh`](auth_rls_bench.sh) | what PostgreSQL row level security and the audit log cost |
| [`t3_xfr_convergence.sh`](t3_xfr_convergence.sh) | how AXFR / IXFR bring secondaries up to date, and where they do not |
| [`t3_long_run.sh`](t3_long_run.sh) | whether `publish-feed` / `replicate` keep every server right for hours of edits, kills, cut ways, full disks and clocks that jump; how long 10,000 changed zones take |
| [`t4_long_run.sh`](t4_long_run.sh) | a server under a steady load for a long time: loss, latency, RSS, counters |

## auth_rls_bench.sh

Builds a private database, fills it, measures selects, change sets, grant lookups and `karidns-zone` import, and drops it again.

Prerequisites: a PostgreSQL server of your own on which the user may create databases and roles (the usual `PGHOST` / `PGPORT` / `PGUSER`), `psql`; for the import part `./karidns-zone` built with the PostgreSQL driver.

It takes environment variables instead of flags: `ZONE`, `RECORDS` (100000), `ZONES` (100000), `GRANTS` (10000), `RUNS` (3), `KEEP=1`. Output is text on standard output.

```sh
PGPORT=5432 RECORDS=10000 ZONES=1000 sh tests/perf/auth_rls_bench.sh
```

## t3_xfr_convergence.sh

One KariDNS primary and M KariDNS secondaries on 127.0.0.1 (ports chosen at run time, everything in a temporary directory that is removed at the end). Each change pattern is applied to the primary:

| pattern | change | what to look for |
|---|---|---|
| `bump` | one record of every zone, serial + 1, reload | time until every secondary has it (IXFR) |
| `same-serial` | one record of every zone, serial unchanged, reload and NOTIFY | the secondaries keep the old content: AXFR / IXFR go by the serial |
| `journal-cut` | serial + 1000 across a restart of the primary | the IXFR history is gone: full transfers |
| `mass-delete` | `--delete` zones removed from the primary's configuration | the secondaries keep serving them until SOA EXPIRE (86400 s in this harness) |

Content is compared zone by zone between the primary and each secondary: the records of an AXFR, owner, class and type in lower case, sorted. Before a pattern, a secondary that differs from the primary is made to transfer again (`karictl retransfer`).

Prerequisites: `make karidns karictl dag`; `pgrep`; `sha256sum`, `sha256` or `openssl`. Millisecond times need a `date` with `%N`. BIND (`--bind-named`) and NSD (`--nsd`) secondaries are optional; a program that is not there is skipped with a note. **The BIND and NSD secondary adapters are untested**: they have not been run in CI or in the lab.

The primary runs with `-d 1`, which raises its log rate limit from 50 to 1000 lines a second, because the transfer counts come from its `xfer-out` log. This adds a little debug-logging CPU to the primary's figures. Above that rate the counts are still too low: they are then written as `>=N` and the note says "lower bound".

Flags: `--zones N` (10; `1e3`, `1e5` are accepted), `--records R` (20), `--secondaries M` (2), `--patterns LIST`, `--delete D` (half of the zones), `--out DIR` (`./t3_out`), `--timeout SEC` (120), `--window SEC` (10), `--options 'STMTS'`, `--transfers-out N`, `--karidns`, `--karictl`, `--dag`, `--bind-named`, `--nsd`.

```sh
sh tests/perf/t3_xfr_convergence.sh
sh tests/perf/t3_xfr_convergence.sh --zones 1000 --secondaries 3 --patterns bump,journal-cut --timeout 600
sh tests/perf/t3_xfr_convergence.sh --zones 1000 --options 'serial-query-rate 1000; transfers-per-ns 10;'
```

With many zones the defaults of the server (BIND's: `serial-query-rate`, `notify-rate`, `transfers-in`, `transfers-per-ns`) set the pace; that is part of what is measured. Raise `--timeout` with them. The primary's `transfers-out` follows the `transfers-in` / `transfers-per-ns` in `--options` (twice what all KariDNS secondaries may ask for at a time, plus 4, at least 10; the ones of `--bind-named` and `--nsd` are not counted, and NSD knows no limit per primary: give `--transfers-out` with them); `--transfers-out N` sets it. A transfer over it is refused and its zone waits for the SOA retry time (600 s in this harness): the pattern then runs into `--timeout`. `same-serial` and `journal-cut` run `karictl notify` once per zone.

`same-serial` looks for divergence after a fixed `--window`. For many zones give a window longer than `zones * secondaries / notify-rate + notify-delay` seconds (at the default 20/s and 5 s delay, `zones * secondaries / 20 + 5`), or the secondaries may not yet have asked for the SOA; the note says so when the window is shorter. In `mass-delete` the note counts, per secondary, the removed zones still served, answered without SOA (REFUSED and the like) and not answered at all.

Exit status: 0; 1 when `bump` or `journal-cut` did not end in identical content; 2 for a usage or set-up error. After any non-zero exit the logs and configurations are copied to `OUT/logs`.

Output in `--out`:

- `t3_summary.md`: the table and the notes of each pattern.
- `t3_results.tsv`: `pattern`, `zones`, `secondaries`, `converged_pairs`, `pairs` (secondary x zone), `p50_ms`, `p95_ms`, `max_ms`, `agreed_zones`, `diverged_zones` (in `mass-delete`, a removed zone that a secondary still serves counts as diverged), `xfr_bytes`, `full_xfrs`, `incremental_xfrs` (from the primary's `xfer-out` log), `primary_rss_kb`, `primary_cpu_s`, `secondary_rss_kb` (the largest), `secondary_cpu_s` (the sum), `note`.
- `t3_convergence.tsv`: `pattern`, `secondary`, `zone`, `ms`. A time is taken when a poll of at most 100 SOA queries came back, so it is an upper bound.
- `t3_digests.tsv`: `pattern`, `server`, `sha256` of its canonical records, `records`.

## t3_long_run.sh

The long form of the distribution test of the suite (`tests/run_t3_*_test.sh`, `tests/t3/t3_run.pl`): real servers on 127.0.0.1, with a proxy of the test between each two of them. Edits and faults come at random from a seed: `kill -9` of every process, ways that are cut, slow or lose datagrams, full disks (a tmpfs for each), a database that is away, clocks that jump (`tests/t3/t3_clock.c`, for the server alone; the clock of the host is never touched). Every server is asked for every zone all the time, and a model (`tests/t3/T3Model.pm`) knows from the history of the edits which answers may be: no zone that is missing, no older version than before, nobody who answers longer than the EXPIRE of the origin allows. After every `--round` everything rests, and all servers have to have the same records.

Prerequisites: root, FreeBSD, `make karidns karictl dag karidns-ctrl karidns-ctrl-tx karidns-ctrl-test karidns-dbloader`; `sqlite3` for the set-ups with a database, `named` for the one with BIND, `cc` for the clocks. It mounts and unmounts its tmpfs itself.

```sh
sh tests/perf/t3_long_run.sh --hours 24 --out /var/tmp/t3_long
sh tests/perf/t3_long_run.sh --hours 0 --zones 100,1000,10000
```

Output: a line for each run, and in `--out` a log of each with every edit and fault. After a failure the log has the short history of the zone, the seed to do it once more, and where the directories of the servers are, which stay. When it happens is up to the host, so a seed gives the same plan and not always the same result; `T3_PLAN` (see `tests/t3/t3_run.pl`) gives the steps that lead to it by hand.

## t4_long_run.sh

Sends a steady load with `dnsqps` or `dnsswarm`, one run of the client per interval, and after each run records loss, latency, the server's RSS and its `karictl` counters. `--start-karidns CONF` starts and stops the server (with the default zone store, if `CONF` has a `database { }` block without `store`); otherwise it uses one that runs already. When that server, or the one of `--pid`, ends during the run, the run stops, the summary says when, and the exit status is 1. `--pressure-mb` holds memory on the host the script runs on, so it presses on the server only when both are on one host.

Prerequisites: `make dnsqps dag` (and `dnsswarm` for `--client dnsswarm`, `karictl` for counters, `karidns` for `--start-karidns`); a C compiler for `--pressure-mb` (without one the pressure is skipped with a note).

Flags: `--server HOST:PORT` (127.0.0.1:53), `--start-karidns CONF`, `--ctl-sock PATH`, `--ctl-conf PATH`, `--client dnsqps|dnsswarm`, `--qps N` (1000), `--duration SEC` (60), `--interval SEC` (60), `--zones-file PATH` or `--query-file PATH`, `--pressure-mb MB` (0), `--pid PID` (whose RSS to take), `--out DIR` (`./t4_out`), `--karidns`, `--karictl`, `--dnsqps`, `--dnsswarm`, `--dag`.

```sh
# 10 seconds, to see that it works
sh tests/perf/t4_long_run.sh --server 127.0.0.1:10053 --zones-file names.txt --qps 200 --duration 10 --interval 2
# 4 hours against a server started here, with counters and 256 MB of memory pressure
sh tests/perf/t4_long_run.sh --server 127.0.0.1:10053 --start-karidns karidns.conf --ctl-sock /var/run/karidns/control.sock \
    --ctl-conf karictl.conf --query-file queries.txt --duration 14400 --pressure-mb 256 --out soak1
```

Exit status: 0; 1 when the server ended during the run; 2 for a usage or set-up error or a server that did not start.

Output in `--out`:

- `t4_summary.md`: totals, loss, latency, RSS first / last / peak, and the counters before and after.
- `t4_samples.tsv`, one line per interval: `time` (UTC), `elapsed_s`, `sent`, `answered`, `lost`, `loss_pct` (with `dnsswarm`: lookups, not queries), `p50_ms`, `p99_ms`, `max_ms`, `rss_karidns_kb`, `rss_dbloader_kb`, `park_drop` (sum of `store.park.drop.*`), `lookup_drop` (`store.lookup.drop.*`), `cold_shed_admit` (`store.cold_page.shed_admit`), `hog` (`off`, `alive` or `dead`: the `--pressure-mb` process), `counters` (`key=value;...`, cumulative). `-` means the server does not have it, or it could not be read.
- `karidns.log` when the server was started here.

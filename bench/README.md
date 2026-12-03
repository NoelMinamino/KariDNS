# KariDNS benchmark kit

The scripts, templates and method of the KariDNS 0.7 benchmarks, so that you can repeat them on your own hardware. The raw data of our runs is **not published** and is not part of this directory: only the scripts, the configuration templates and this description are. Summaries of results (with their conditions) are in the documentation and the release notes, not here.

This directory is **not part of the build or of CI**: no Makefile target uses it, `tests/run_all_suite.sh` does not run it, and the coverage gate does not count it. Nothing here runs by itself.

All names and addresses in this directory are placeholders (`*.test`, `*.example`, RFC 5737 and RFC 3849 addresses). Put your own in `bench.conf`.

## What is measured

For every server, domain count and CPU form, with the same zone data and the same query file:

* **The knee**: the highest query rate the server answers with at most 0.1 % lost queries. A rate passes when 2 of 3 runs of 30 s lose at most 0.1 %. The search walks a fixed rate ladder (gallop up from a start rate set by a 10 s probe, then bisect).
* **Latency**: p50 and p99 in one 30 s run at 50 % of the knee (`dnsqps` reports them; for `dnsperf` they are read from its latency histogram, the upper edge of the bucket that holds the quantile).
* **Server resources**: RSS right after the zones are loaded, the peak RSS in every run, CPU mean and peak (100 = one CPU, sampled every second over the whole process tree, PostgreSQL's tree as its own columns), the time from start to "answering", and the ZFS ARC size where there is one.
* **Sender resources**: CPU mean and peak and RSS of `dnsqps` or `dnsperf`, sampled every second as their own columns (a row you cannot trust shows a busy sender).
* **Both load generators on every row**, with the same query file and the same thread count: `dnsqps` (built from this repository, `make dnsqps`) and `dnsperf` 2.x. Two tools that agree show the number is the server's; two that disagree show a limit of a tool.

Servers: KariDNS (zone files, `minimal-responses`, SQLite3, PostgreSQL), NSD (also with `minimal-responses`), Knot DNS, BIND 9, PowerDNS Authoritative (zone files through its BIND backend, SQLite3 `gsqlite3`, PostgreSQL `gpgsql`). Each runs in a plain configuration (templates below), logging off, no DNSSEC, with every zone loaded.

Data: `gen.pl N` makes N domains `zK.test`, each SOA + 2 NS + 7 A (10 records), one zone file per domain, and 300 000 random `www.zK.test A` queries (fixed seed). The ladder of sizes is yours: the history of the 0.7 runs used 20 000, 100 and 1 domain; the small-VPS runs used 10 to 100 000.

## Hardware and software assumptions

* **Two machines on one link**: a server host and a client host, 1 GbE or faster, nothing else on the link, no router or firewall in between. A 1 GbE link carries on the order of a million small answers per second, so with enough CPUs the wire, not the server, is the limit: form B below is then "wire-bound", and form A (CPU-limited) is where servers differ.
* **Server host**: FreeBSD 14 or 15, at least 8 CPUs for the two forms below, `sudo` without a password for the bench user, `daemon(8)`, `cpuset(1)`, `jail(8)` (only for old builds, see "Method"). Installed: the servers you compare (`nsd`, `knotd`, `named`, `pdns_server`), `perl`, `sqlite3`, and PostgreSQL (`initdb`, `pg_ctl`, `psql`) for the database rows. The 0.7 runs used **PowerDNS Authoritative 5.1.5** (FreeBSD port `dns/powerdns`, with the bind, gsqlite3 and gpgsql backends); the quarterly package repository of FreeBSD may not carry the authoritative server, in which case build it from the ports tree. The bench makes its **own private PostgreSQL cluster** under `SERVER_DIR` (UNIX socket only, no TCP, trust) and never touches an existing one.
* **Client host**: FreeBSD (for the netmap path) or Linux with `dnsqps` and `dnsperf`; its CPUs must be able to out-send the server (see the client-bound rule). A tmpfs for `CLIENT_DIR` keeps the disk out of it.
* **Login shell** of the bench user on both hosts: `sh`-compatible (the driver sends `VAR=value cmd` and `2>/dev/null`).
* **Driver**: your workstation, any POSIX `sh` with `ssh`, `tar`, `awk`, `sed`, `perl`. It only drives the hosts; it does no load itself.
* **Nothing else runs on the server host** during a run. The driver refuses to measure while a compiler, a load generator, a VM or a database dump is running there (`BUSY_PATTERN`, exit 3).

## Method rules

1. **Knee rule.** 30 s runs; a rate passes when 2 of 3 runs lose at most 0.1 % of the queries sent. The best passing rate on the ladder is the knee.
2. **Client-bound rule** (one criterion for both tools). A run at a rate of at least `CB_MIN_RATE` (50 000 qps) whose sender sent less than `CB_FLAG_PCT` (99 %) of the asked rate is flagged: the load generator, not the server, was the limit. A knee is reported as sender-bound when any knee run at or above it is flagged. A run whose sender sent less than `CB_STOP_PCT` (93 %) counts as a client-bound failure at once and stops the search upward. Sender CPU is **not** a criterion; it is its own column. Below 50 kqps `dnsperf` under-sends by a few percent at any server, which is a note, not a flag. A reported knee must be server-bound: a flagged cell is run again with more sender threads (`chain.sh retry-cb`, `-T 6`), both tools; the first value stays as the sender limit at the original thread count.
3. **CPU forms.** Form A holds the server to 4 CPUs with `cpuset -l` (the CPU, not the wire, decides; close to a small VPS); form B gives it all 8 (the wire decides). The CPU counts are variables (`FORM_A_CPUS`, `FORM_B_CPUS`). Servers with a worker-count setting get `FORM_x_NCPU` workers (`server-count`, `udp-workers`, `-n`, `receiver-threads`). KariDNS is started with the defaults.
4. **A jail for servers that pin their own threads.** An old KariDNS build (tags listed in `PINNING_TAGS`) pins each worker to a CPU 0..7 itself, which escapes `cpuset -l`; a form A row of such a build would silently be a form B row. In a form that is not the full set these builds start inside a jail whose cpuset is the hard limit (`jail -c ... persist`, `cpuset -l CPUS -j NAME`), created at start and removed at stop (times in `SERVER_DIR/jail.log`).
5. **Pre-flight.** After every start, before the first run, `server.sh check` looks at `cpuset -g -t` of **every thread** of the server's process tree; a thread outside the form's CPU list aborts the cell (exit 7). Do not measure a form you have not verified.
6. **Sender threads.** `SENDER_THREADS=3` for both tools by default (`dnsqps -T`, `dnsperf -T`); the flows are sockets (`dnsqps -c FLOWS/T` per thread, `dnsperf -c FLOWS`). KariDNS itself is measured with the sender at 6 threads where 3 are client-bound.
7. **One server at a time**, each started fresh for a cell (a cell = server x domain count x form; the four or more knees of its flows and tools run against the same process).
8. **Same data, same queries, same tools** for every server and every row; the settings of every server are in `templates/` and are printed into `SERVER_DIR/run/<name>_<size>/` on every start (keep those files with your results).
9. **The server must answer, and must not restart.** The probe offers at most `PROBE_MAX` qps (default 400 000, well below the line rate; for a slow server set it much lower, for example 50 000): a flood made PowerDNS overflow its distributor queue and respawn, and it then re-read 20 000 zones for about 80 s, so every following knee run measured a server that did not answer (a false knee of 0). Before **every** run (probe, knee, latency) the driver sends the server a few `dag` queries (the ready check) and waits up to `PRE_WAIT` seconds (120) for answers, saying how long it waited; with no answer it aborts with a clear message (exit 4). It also notes the server's process tree before and after each run; a change is flagged (`restart` = 1, last column of `runs.tsv`) and aborts the cell (exit 4): rerun it, with a lower `PROBE_MAX` if the probe did it.
10. **Answer size.** Read the knee rows together with the size of the answer. The servers do not answer the same bytes: PowerDNS and BIND answer about 46 octets for the bench's `A` query, KariDNS by default about 90, with the authority section. Compare KariDNS with its `minimal-responses` rows (`k_<tag>min`; `nsdmin` for NSD) before you compare it with a server that answers minimal responses by default; the wire rate (and so the knee at the line rate) depends on it.
11. **Source-address spread** (optional rows; see below).

## Layout

| Path | Runs on | What |
|---|---|---|
| `bench.conf.example` | | all variables, documented; copy to `bench.conf` (git-ignored) |
| `lib.sh` | driver | sourced: configuration, ssh helpers |
| `deploy.sh` | driver | copies scripts and templates to both hosts, makes zones and query files |
| `chain.sh` | driver | walks servers x sizes x forms (`run`), repeats client-bound cells (`retry-cb`) |
| `cell.sh` | driver | one cell: start, ready, pre-flight, all knees, stop |
| `knee.sh` | driver | one knee search (probe, gallop, bisect, latency run); appends `runs.tsv` |
| `flags.pl`, `summ.pl` | driver | client-bound flags from `runs.tsv`; markdown summary table |
| `sender.sh`, `sender_summ.pl` | driver | sender-capacity mode and its summary table ("Sender capacity") |
| `server/reflect.sh` | server | the sink of the sender mode (`dnsqps --reflect`, socket or raw) |
| `server/server.sh` | server | start / stop / check / pids / ready of every server |
| `server/samp.pl` | server | per-second RSS and CPU of a process tree |
| `server/gen.pl`, `server/gendb.sh` | server | zone files and query file; the same data as SQLite3 files and PostgreSQL databases |
| `client/client.sh` | client | one `dnsqps` or `dnsperf` run, with the sender's own RSS/CPU sampled |
| `templates/` | server | the configuration of every server (`@NAME@` placeholders) |

## Step by step

Run the driver commands from this directory (`bench/`). If you interrupt a chain, the server of the running cell stays up; the next `cell.sh` stops it first (or run `sh server/server.sh stop` on the server host).

1. **Prepare the hosts.** Create the bench user on both, with ssh key login (`SSH_KEY`) and passwordless `sudo` on the server host. Create `SERVER_DIR` and `CLIENT_DIR` owned by it. Install the servers you compare (packages are fine; BIND may also run from an extracted package if you set `BIND_LIBDIR`).
2. **Build.** On the server host, build each KariDNS you want to measure in `SERVER_DIR/<tag>/src` (for example a checkout of the tag, then `./configure --with-db-drivers="sqlite3 postgresql" && make karidns karidns-dbloader`; see `docs/building.md`). The DB rows need the SQLite3 and PostgreSQL drivers and the `db/` and `tests/db/` schema files of that same tree. `dag` (the "is it up" client, no `dig` or bind-tools needed) is built by `deploy.sh` from the same tree (`make dag`). On the client host build `dnsqps` (`make dnsqps`) and install it as `DNSQPS_BIN`; install the `dnsperf` package.
3. **Configure.** `cp bench.conf.example bench.conf` and edit: hosts, addresses, directories, `CHAIN_*`. Nothing in the scripts names a host.
4. **Deploy.** `sh deploy.sh` copies the scripts and templates and makes `data<N>/zones` and `q<N>.txt`.
5. **Try one cell** before the chain: `sh cell.sh k_v07 100 A`. Watch the log in `results/raw/` (one file per knee). The cell stops the server at the end. To check the set-up in a few minutes (a smoke test, never a result): `KNEE_SECS=8 KNEE_LADDER="20 50 100 200 400" sh cell.sh k_v07 100 A` (8 s runs on a short ladder; a knee equal to the top of the ladder is only "at least").
6. **Run the chain.** `sh chain.sh` (resumable: run it again after an interruption). It makes the databases for the DB rows once (`gendb.sh`). A full chain of the default list takes about a day; shorten `CHAIN_SERVERS`, `CHAIN_SIZES`, `CHAIN_FLOWS` or `CHAIN_TOOLS` to what you need.
7. **Retry client-bound cells.** `sh chain.sh retry-cb`.
8. **Summarise.** `perl flags.pl results/raw && perl summ.pl results/raw > summary.md`.
9. **Clean up** on the hosts: `SERVER_DIR` (zones, databases, the PostgreSQL cluster, run state), `CLIENT_DIR`, any package you installed for the bench, any route you added.

Exit codes of `cell.sh`: 3 the server host is busy, 5 not ready within 10 minutes, 6 a knee failed (including exit 4 of `knee.sh`: the server stopped answering or restarted during a run), 7 pre-flight failed. `chain.sh` stops on 3 and 7 and goes on after 5 and 6.

## Reading the output

`results/raw/` (all local):

* `runs.tsv`, one line per run: `label tool flows size name form phase rate run sent completed lost lostpct sent_qps p50_ms p99_ms rss_max_kib cpu_mean cpu_peak pg_rss_kib pg_cpu_mean pg_cpu_peak arc_bytes snd_rss_kib snd_cpu_mean snd_cpu_peak client_bound_run restart`. `phase` is `probe` (10 s, high rate, sets the start), `knee` (the 30 s runs of the search) or `lat` (50 % of the knee). Percent columns are of one CPU (400 = four CPUs busy).
* `knees.txt`: `label knee_qps client_bound_flag`; a knee of 0 means the server did not pass the lowest rate. `knees_cb.tsv`: the same, recomputed by `flags.pl` (authoritative).
* `starts.tsv`: per cell, the pre-flight line (`CPUSET-OK n threads within CPUS`) and start time, RSS after the load.
* `<label>.log` the log of each knee search; `runs/` the raw output of each run; `chain.log`.

The label is `tool_server_size_form_fFLOWS[_T<threads>][_b<prefixlen>]`. `summ.pl` prints one markdown row per label: the knee in kqps (marked `sender-bound` when flagged), p50/p99 at half the knee, server CPU mean/peak, server RSS peak and after start, sender CPU and RSS, what the sender managed at the probe (a ceiling of the tool at that thread count) and what the server served of it, the start time and the ARC size.

Read a row like this: if the two tools give the same knee and neither is flagged, it is the server's. If they differ or a flag is set, say so in the table and repeat with more sender threads before you quote it. Quote no figure without its conditions: server and version, form and CPU list, domain count, flows, tool and sender threads, host and link.

## Source-address spread

Many source addresses stress the server's per-client paths (RRL, cookies, per-source tables, flow hashing). `dnsqps` on netmap can send from a whole prefix (`docs/dnsqps.md`, "Many source addresses"); `dnsperf` has no source range, so these rows are `dnsqps` only.

1. Give the client a NIC that is used for nothing else (netmap takes it over; never the one you ssh through), set `CLIENT_IFACE`, and `DNSQPS_EXTRA` (for example `--next-hop-mac`) if the ARP exchange needs help. A one-queue NIC needs `-T 1`: run with `SENDER_THREADS=1`.
2. On the server host add a **temporary** route that sends the range to the client: `route add -net 198.18.0.0/15 <CLIENT_IP>`; delete it afterwards and note the times. The range must lie inside 198.18.0.0/15 (RFC 2544) or `dnsqps` refuses it.
3. First measure the sender's own ceiling with the one-address row (`SRC_PREFIX=<CLIENT_IP>/32`) and the `dnsqps --null-target` mode, so that no row is client-bound.
4. `SRC_PREFIX=198.18.0.0/20 sh chain.sh` (4096 addresses) and `SRC_PREFIX=<CLIENT_IP>/32 sh chain.sh` (1 address). The label gets `_b20` / `_b32`. Set `CHAIN_SIZES` and `CHAIN_FORMS` to the rows you want.

## Sender capacity

`sender.sh` measures the other side: how many queries per second a load generator can **send**, so that the figures of `dnsqps` can be put next to those of `dnsperf` on the same hardware. No DNS server runs: the sink is `dnsqps --reflect` on the server host (`server/reflect.sh`), which answers every datagram, so no server's limit is in the figure.

* **Sink.** One reflector for every group, started once: `raw` = a netmap reflector on `SINK_IFACE` (with `SINK_MAC`), which answers on the wire whatever sent the frame (socket senders and `dnsperf` too) and answers ARP, so no group is capped by the one thread of a socket reflector. netmap takes the NIC away from the host's stack, so give it a NIC you do not log in through. Without `SINK_IFACE` (or with `SENDER_SINK=sock`) the sink is the socket reflector on `SINK_IP:53`: a fallback, one thread, and the summary then shows its limit. The sink's CPU and RSS are sampled every second; the table flags a row **sink-limited** when the sink CPU is at least 90 % (`SINK_CPU_PCT`) or the completed rate is below 99 % of the sent rate (`SINK_COMPLETED_PCT`): read such a sent rate as a lower bound.
* **Points** (groups of `sender.sh GROUP...`; the default is `dnsperf sendto mmsg netmap spread opts agents`): `dnsperf` (sockets) and `dnsqps --io=sendto` and `--io=mmsg` with `-T` 1, 2, 4, 6, 8; `netmap` raw frames with `-T` 1, 2, 4 (one queue: say where the ring is the limit); `spread`, netmap with a source range `-b` (the raw sink answers every source, so `completed` counts; with a socket sink it would need the route of "Source-address spread"); `opts`, the cost of per-query work: `+edns`, `+cookie=random` on mmsg and on netmap, and a 0x20 option if your `dnsqps` has one (`SENDER_0X20_OPT`; this one has none, so the row is not run); `agents`, a controller on the client host and an agent on `AGENT_SSH` (`--agents`; the merged report is the sum, the agent host needs `dnsqps` and `perl` and the same paths; its CPU and RSS are sampled over ssh like the controller's); `xdp` on a Linux client (`--io=xdp`, `-T` of `SENDER_XDP_T`; with a one-queue NIC only 1). TCP mode: not in this `dnsqps`; the output says so.
* **Run** each point `SENDER_SECS` (20) seconds, up to `SENDER_RUNS` (3) times, breadth first (run 1 of every point, then run 2, then run 3; run 3 of a point is skipped when its runs 1 and 2 agree within `SENDER_AGREE_PCT`, 2 %), after printing the estimate (points x runs x seconds), without `-Q` (as fast as the tool goes), `SENDER_FLOWS` (192) flows. For a Linux client use its own configuration file: `BENCH_CONF=/path/linux.conf sh deploy.sh`, then `BENCH_CONF=... SENDER_GROUPS="dnsperf sendto mmsg xdp" sh sender.sh`. `SENDER_DRYRUN=1` prints every command and runs nothing.
* **What is recorded** per run (`results/sender/sender.tsv`): sent, completed, lost, loss %, sent qps, completed qps, the request size, the wire rate in Mbit/s (payload + 66 octets per frame: UDP, IP, Ethernet, FCS, preamble, gap; at least 84), the link's line rate in packets per second for that frame size (`LINK_MBIT`, 1000 for 1 GbE) and the sent rate as a share of it, and the sender's own RSS and CPU (mean and peak, sampled every second; on Linux from `/proc`). `perl sender_summ.pl results/sender` prints the table: one row per point, the median of its runs (the range of the sent rate in brackets).
* **The interface of a raw path (`CLIENT_IFACE` for netmap or `--io=xdp`, `SINK_IFACE` for the raw sink) must not be the one that carries your ssh session**: the raw path takes over the queues of that NIC (netmap takes the whole interface from the host's stack, XDP redirects the frames of its queues), and the session would hang. Use a second NIC with an address of its own. If the next hop does not answer ARP (for example when sender and sink are the same machine), give `DNSQPS_EXTRA="--next-hop-mac MAC"`. A single-machine test of XDP only shows that frames go out: the answers to the NIC's own address stay inside the kernel, so `completed` is 0 and the closed loop stops at its window; use two machines for rates.
* A sent rate close to the line rate is the wire's limit, not the tool's. A VM's virtio path has its own ceiling; compare modes on the same machine only.

## A small VPS

To see what a small host does, run the same scripts against a guest: a bhyve (or any) virtual machine with 1 vCPU, 512 MB or 1 GB of RAM and a UFS root, reachable from the client over a bridged virtio network (say so in the conditions: the virtio path is part of the measurement). Make the guest the "server host": `SERVER_SSH`, `SERVER_IP`, `SERVER_DIR`, and

```
FORM_A_CPUS=0; FORM_A_NCPU=1; CHAIN_FORMS=A
CHAIN_SIZES="10 100 1000 10000 100000"     # the domain ladder: go up until the server no longer fits
```

Per step also record what the guest shows: RSS of the server, its loader and PostgreSQL together, the start and first-load time, swap use and out-of-memory kills. The ladder ends where start, load or the run fails (a failed start is exit 5, and is itself a result: record it and stop). Keep the server host's other work off the VM's host while it runs. Build the guest's KariDNS and databases inside it; its UFS needs room for the zones.

## Configuration templates

`templates/*.in` are the configurations the 0.7 runs used, as `@NAME@` templates that `server.sh` fills (addresses, directories, worker counts) and extends with one zone line per domain (`zone-master.in`, `zone-primary.in`, `nsd.zone.in`, `knot.zone.in`):

| Server | Files | Source |
|---|---|---|
| KariDNS | `karidns.conf.in`, `karidns-db.conf.in`, `karidns-db-*.src.in`, `zone-master.in` | the configuration measured |
| NSD | `nsd.conf.in`, `nsd.zone.in` | the configuration measured |
| Knot DNS | `knot.conf.in`, `knot.zone.in` | the configuration measured |
| BIND | `bind.conf.in`, `zone-primary.in` | the configuration measured |
| PowerDNS | `pdns.conf.in`, `pdns-backend-{bind,gsqlite3,gpgsql}.in`, `zone-master.in` | the configuration measured |

All of them are the text the benchmark scripts generated for the measured runs, moved out of the shell code into files; none is a hand-written approximation. They are plain "usual" configurations, not tuned for any server. (If an older KariDNS build rejects `minimal-responses` or the `database` block, drop that row.) Tune a server only if you do so for all of them and say so.

## Server and load generator on one host

Two machines are the method (above). If you only have one (a smoke test), keep two things in mind; they were measured with `knotd`, 20 000 domains, 192 flows, 15 s per point, on an 8-CPU FreeBSD host, the sender reaching the server over the loopback path:

* **Separate the CPUs.** Pin the server and the sender to disjoint CPU sets (`cpuset -l 0-3 ...` for the server, `cpuset -l 4-7 ...` for the sender). Without it `dnsqps` (3 sender threads) lost 25-27 % of its queries at 150, 300 and 450 kqps although the host was far from out of CPU (the server used 53-141 %, the sender about 290 %); every lost query was a "dropped due to full socket buffers" of the server's UDP sockets (the loss and the counter agree to the packet). With the CPUs separated the same points lost nothing up to 450 kqps. `dnsperf` lost about 1.2 % at 450 kqps in both cases and needed more CPUs than `dnsqps` to reach the same rate. The cause is scheduling: the loopback delivers the datagram inside the sender's context, and the woken server thread has to wait for a CPU that a busy sender thread holds, while a receive buffer of the default size is small.
* **The load generator is not free.** `dnsqps` keeps its sender threads busy-polling: about 3 CPUs at 50 kqps with `-T 3`. Count them against the CPUs you give the server, and never read a one-host figure as the server's own knee. The scripts of this kit assume two hosts (the "nothing else runs on the server host" check would also stop on it); for a one-host test run the cells by hand with disjoint `cpuset` lists, and check `netstat -s -p udp` ("dropped due to full socket buffers") before and after: a rise means the figure is the host's, not the server's.

## Known limits

* `server.sh` expects FreeBSD (`daemon`, `cpuset`, `jail`, `ps -H` and `cpuset -g -t` output). The ZFS ARC column is 0 elsewhere.
* `gendb.sh` skips the PostgreSQL databases (and says so) when `initdb` is not installed; the SQLite3 rows still work.
* The data of `gendb.sh` duplicates the records of `gen.pl`; change both together.
* `ready` checks that `www.z1.test`, the middle and the last domain answer an `A` in `192.0.2.0/24`; a server that answers early for part of the zones (a database zone that is still filling) is waited for by that check only for those three names, not for all zones.
* The PostgreSQL rows need a build with the PostgreSQL driver and the loader role file `db/karidns_loader_role.pgsql.sql` of the same tree.

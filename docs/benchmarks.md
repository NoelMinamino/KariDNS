# Benchmarks

How the KariDNS 0.7 figures are measured, and the tables they go into. This page holds the method and the empty
tables. A figure is added only with its conditions (the row and column headings and the notes of its table); a
figure without them is not quoted anywhere. Load generators: [dnsqps](dnsqps.md) (written for this project) and
`dnsperf`. Every row is measured with both.

## 1. Method

### Hosts

| Role | Hardware | Notes |
|---|---|---|
| server | Intel Xeon E3-1225 v3 (Haswell, 8 logical CPUs as FreeBSD counts them), about 16 GB RAM, one SATA SSD (ZFS or UFS as the row says), 1 GbE NIC with one queue | FreeBSD 15.1; nothing else runs on it during a measurement |
| client | Intel Core i7-4770 (4 cores, 8 threads), 32 GB RAM, 1 GbE NIC with one queue | the load generator only; its CPU and RAM are recorded for every run |
| network | 1 GbE, switched, no other traffic | the wire (about 1.0M minimal answers a second) bounds the highest rows |

The old versions are built from their release tags and run in a jail of the server host, each with its own default
settings (they do not know today's options). The other servers use the same host, the same zone data and the same
query list, each in its usual configuration for the query path. Their settings are written down with the results.

### Offered load

- **Flows**: every cell is measured with 24 and with 192 flows (client sockets, each with its own source port;
  [dnsqps](dnsqps.md)). 24 flows show the server when few flows reach few sockets; 192 flows when the load is spread.
- **Open loop**: the rate is offered; the answers are counted per second.
- **Queries**: one query list per size, made by one generator; the zone content is the same for every server
  (SOA, NS and A records, 10 records per domain). Names are drawn uniformly unless the row says otherwise. Cold rows use
  names never asked before the run.
- **Tools**: each cell is measured with `dnsperf` and with `dnsqps`, with the same query list and timeout. The highest
  rate each tool sends without loss is recorded as well.

### The knee rule

The *knee* of a row is the highest offered rate the server still answers within the timeout.

- A step lasts 30 s; the rate rises step by step.
- A step passes when at most 0.1 % of the queries sent are lost (no answer within the timeout).
- The knee is the highest step that passed in at least 2 of 3 runs.
- Reported with it: p50 and p99 latency (at a moderate rate, for example half the knee), server CPU and RSS, and the
  sender's CPU and RSS.

### The sender-bound rule

A run measures the server only when the client was not the limit.

- At an offered rate of 50 kqps or more, the packets sent must be at least 99 % of the rate asked for; a run below
  that is `sender-bound` and is not used for a knee. The one criterion is the same for every tool.
- The client's CPU (mean and peak) is a column of every row.

### CPU restriction (cpuset forms)

The server is restricted with `cpuset` to the forms below. The form is a column of the table; before a chain of runs
it is checked on the live server (`cpuset -g` for every process and thread), and the server CPU columns are those of the
restricted set.

| Form | Server CPUs | Purpose |
|---|---|---|
| A | 4 (cpuset) | close to a 4-vCPU VM or a small VPS; the CPU, not the wire, decides |
| B | all 8 | wire-bound for the fastest servers (reported as `wire-bound`) |
| C | 2 (cpuset) | a smaller host (release comparison only) |

### Sampling

CPU (mean and peak over each 30 s run) and memory (RSS after the start and the peak) of the server processes
(Frontend, Backend, loader, database) and of the sender, sampled every second. For database rows also the start time,
the first-fill time and the restart time. `karictl stats` and `karictl ipcstats` before and after each run.

## 2. Release comparison

KariDNS 0.7, NSD, Knot DNS, BIND 9.20 and PowerDNS Authoritative on the same data. KariDNS and NSD are also run with
minimal responses. `-` = not measured yet, `n/a` = the server cannot serve this source.

Knee in qps (p99 in ms); sender CPU in the notes of each run.

| Server | Zone files | Form | 24 flows, dnsperf | 24 flows, dnsqps | 192 flows, dnsperf | 192 flows, dnsqps |
|---|---|---|---|---|---|---|
| KariDNS 0.7 | 1 | A | - | - | - | - |
| KariDNS 0.7 | 100 | A | - | - | - | - |
| KariDNS 0.7 | 20,000 | A | - | - | - | - |
| KariDNS 0.7 | 20,000 | B | - | - | - | - |
| KariDNS 0.7 | 20,000 | C | - | - | - | - |
| NSD | 20,000 | A | - | - | - | - |
| Knot DNS | 20,000 | A | - | - | - | - |
| BIND 9.20 | 20,000 | A | - | - | - | - |
| PowerDNS Authoritative | 20,000 | A | - | - | - | - |

Database zones (the same data in every database):

| Server | Source | Domains | Form | Knee, dnsperf | Knee, dnsqps | Start / first fill | RSS (server, loader, database) |
|---|---|---|---|---|---|---|---|
| KariDNS 0.7 | SQLite3 | 20,000 | A | - | - | - | - |
| KariDNS 0.7 | PostgreSQL | 20,000 | A | - | - | - | - |
| PowerDNS Authoritative | its SQL backend | 20,000 | A | - | - | - | - |
| KariDNS 0.7 | SQLite3 | 10M | A | - | - | - | - |
| KariDNS 0.7 | PostgreSQL | 10M | A | - | - | - | - |
| PowerDNS Authoritative | its SQL backend | 10M | A | - | - | - | - |

Scale (KariDNS only, store larger than memory; `memory-limit` and the file system in the notes):

| Source | Domains x records | Warm knee | Cold knee (1 s timeout) | First fill | RSS | Notes |
|---|---|---|---|---|---|---|
| SQLite3 | 100M x 10 | - | - | - | - | - |
| SQLite3 | 1B records | - | - | - | - | - |

## 3. Source-address rows

Whether the rate depends on how many client addresses the queries come from. The addresses of the client come from a
range of the RFC 2544 benchmark block (198.18.0.0/15), by `dnsqps` only (`dnsperf` has no source range, so those rows
have one tool); first the sender's own ceiling is measured so that no row is sender-bound. All five servers, 20,000
zone files.

| Server | Source addresses | Form | Flows | Knee (p99), dnsqps | Server CPU | Sender CPU |
|---|---|---|---|---|---|---|
| each of the five | 1 | A, B | 24, 192 | - | - | - |
| each of the five | 4096 | A, B | 24, 192 | - | - | - |

## 4. Small VPS

A virtual machine with 1 vCPU on UFS, 512 MB and 1 GB RAM, behind the same 1 GbE path of the server host (the
overhead of the virtual NIC is part of the result and is stated). The values of section 2 are measured here too.

| Server | RAM | Source | Domains | Knee (p99), dnsperf | Knee (p99), dnsqps | Server CPU / RSS | Sender CPU / RSS |
|---|---|---|---|---|---|---|---|
| KariDNS 0.7 | 512 MB | zone files | 10 | - | - | - | - |
| KariDNS 0.7 | 512 MB | zone files | 100 | - | - | - | - |
| KariDNS 0.7 | 512 MB | zone files | 1,000 | - | - | - | - |
| KariDNS 0.7 | 1 GB | zone files | 1,000 | - | - | - | - |
| other servers | 512 MB | zone files | 1,000 | - | - | - | - |

**Domain ladder**: 10, 100, 1,000, 10,000, 100,000 domains and on, for zone files, SQLite3 and PostgreSQL, KariDNS and
the other servers, until the start or the load fails or the host swaps or runs out of memory. One row per step:

| Server / source | RAM | Domains | RSS (server + loader + database) | Start | First fill | Restart | Knee (p99) | Server CPU | Sender CPU | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| KariDNS 0.7 / zone files | 512 MB | 10 | - | - | n/a | - | - | - | - | - |
| KariDNS 0.7 / SQLite3 | 512 MB | 10 | - | - | - | - | - | - | - | - |
| KariDNS 0.7 / PostgreSQL | 512 MB | 10 | - | - | - | - | - | - | - | - |

The aim for a small installation is a default that stays under 200 MB of resident memory (server and helpers).

## 5. History bench

Earlier versions of KariDNS and BIND on the same hosts, each with its defaults, to show the course of the speed:

| Version | Note |
|---|---|
| commit 919252d (13 August 2026) | the oldest state that is measured |
| v0.0.5 | |
| v0.4.2 | |
| v0.5.0 | |
| v0.6.2 | |
| 0.7.0 | |
| BIND (current package) | |

A version that does not build, start or read the zone is shown with that fact and with the result at a size it can
read. Sizes: 1, 100 and 20,000 domains (zone files; the early versions were made for one domain, so that row shows
each version against its own goal); versions with a database layer also with SQLite3 and PostgreSQL.

| Version | Domains | Form | 24 flows, dnsperf | 24 flows, dnsqps | 192 flows, dnsperf | 192 flows, dnsqps | Server CPU / RSS | Sender CPU / RSS |
|---|---|---|---|---|---|---|---|---|
| v0.0.5 | 1 | A | - | - | - | - | - | - |
| v0.6.2 | 100 | A | - | - | - | - | - | - |
| 0.7.0 | 20,000 | A | - | - | - | - | - | - |

## 6. Reading the numbers

- A number is the knee of its row: the highest step with at most 0.1 % loss in 2 of 3 runs, not the largest rate the
  server answered under overload.
- A `sender-bound` run is marked and not compared.
- The hosts are one server model and one client model on 1 GbE; other hardware gives other numbers. The pull requests
  listed in [CHANGES.md](../CHANGES.md) report smaller measurements, each with its own host and load.

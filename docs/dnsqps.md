# dnsqps - a DNS query load generator

`dnsqps` sends DNS queries at a server as fast as the machine it runs on can, or at a rate you set, and reports what came back: queries sent, completed and lost, the queries per second, the latency (average, median, 99th and 99.9th percentile, maximum) and the response codes. It is a tool of its own (it is not a mode of [`dag`](dag.md), and its options need not be dig-compatible), built from this repository's sources on FreeBSD, Linux, macOS and Windows (MSYS2 UCRT64). It was written for the benchmarks of KariDNS: a client that tops out at a few hundred thousand queries per second cannot show where a server tops out, so dnsqps has kernel-bypass paths (AF_XDP on Linux, netmap on FreeBSD) next to the portable ones, and a way to measure its own ceiling.

`dnsqps` takes the behaviour and the report format of `dnsperf` and `resperf` as a model only; none of their code is used.

## BUILDING

`make dnsqps` (also part of `make all`). The AF_XDP path is built when `pkg-config` finds `libxdp` and `libbpf` (Debian and Ubuntu: `libxdp-dev libbpf-dev`); without them `--io=xdp` says so and `--io=auto` uses sockets. The netmap path is built on FreeBSD (`net/netmap_user.h` is in the base system). `dnsqps --version` lists the I/O paths of the build.

## SYNOPSIS

```
dnsqps [@server] [options] [+query-options]
dnsqps --reflect [ADDR:]PORT
dnsqps --agent ADDR:PORT [--agent-key FILE | --agent-no-key] [options]
dnsqps --agents HOST:PORT[,HOST:PORT...] [options]
```

Examples:

```
dnsqps @192.0.2.53 -d queries.txt -l 10              # 10 seconds from a query file, as fast as the server answers
dnsqps -s 192.0.2.53 -d queries.txt -n 1 -Q 50k --json   # one pass over the file at 50 000 queries per second, JSON report
dnsqps -z names.txt --miss 0.1 --qtypes A:80,AAAA:15,MX:5 -N 2000000 -S 5
dnsqps -d queries.txt +dnssec +bufsize=1232 +nsid -n 3   # EDNS with DO, the buffer size and an NSID request
dnsqps -z names.txt --null-target -l 5 -T 2          # the ceiling of this machine, no server
dnsqps --reflect 127.0.0.1:15300 -l 2                # a reflector, for ceiling runs and tests
```

## QUERIES

**A query file** (`-d FILE`): one query per line, `name [type] [+option ...]`. The type defaults to `A`; `TYPEnnn` is accepted; a line that starts with `#` or `;` is a comment. The options on a line (the dig-style `+options` below) override the command line's for that line only. Every line is checked when the file is read, and a bad one is named (`line 17: ...`). The file is read once into memory; the wire form of every name is kept once and a query is put together from it, so nothing is allocated per query. With several threads the entries of a pass are shared by stride (thread *k* of *n* takes entries *k*, *k+n*, ...); `-n N` is the number of passes over the whole file, without `-n` the file is used again and again until the time or count limit.

**Generated queries** (`-z FILE`): the file lists names (the first field of each line, so a zone file's owner column or a plain list both work). Each query draws a name with a Zipf-like popularity (`--zipf S`, default 1.0; 0 is uniform; the most popular name is the first of the list, the others are spread over the list), a type from `--qtypes A:70,AAAA:20,MX:10` (weights, default `A`) and, with probability `--miss F`, a name that does not exist instead: `nx<i>.<a name of the list>` for one of `--miss-pool N` (default 65 536) different `i`, so the answer is NXDOMAIN from a zone that is served (a name of the list must therefore be under a zone of the server for the share of NXDOMAIN to be what you set). `--seed N` makes a run repeatable (the same seed, the same queries, thread by thread).

**Query options**, in dig's spelling; the default is a query without EDNS and with RD set, as `dig +noedns` (and `dnsperf`):

| Option | Effect |
|---|---|
| `+edns`, `+noedns` | send or do not send an OPT record (RFC 6891) |
| `+bufsize=N` | the UDP payload size announced (default 1232); asks for EDNS |
| `+dnssec` | the DO bit (RFC 3225); asks for EDNS |
| `+nsid` | an NSID request (RFC 5001); asks for EDNS |
| `+cookie` | a client cookie (RFC 7873 4.1, 8 octets, no server cookie), the same for the whole run; asks for EDNS |
| `+cookie=random` | a new random client cookie in every query (dnsqps's own spelling: dig's `+cookie=VALUE` takes hex digits, so there is no clash); the cookie is part of the query, so each one is a client the server has not seen: it measures the COOKIE path without a valid cookie |
| `+cookie=HEX16` | this client cookie, 16 hex digits (dig's `+cookie=VALUE` for a client cookie) |
| `+padding=N` | pad the message to a multiple of N octets (RFC 7830, RFC 8467); 1-512 |
| `+subnet=ADDR[/LEN]` | EDNS Client Subnet (RFC 7871); the address is cut to the prefix |
| `+rd`, `+nord` | the RD flag (default on) |
| `+cd`, `+ad`, `+aa` | the CD, AD and AA flags (off by default) |
| `+opcode=N` | the opcode, 0-15 (for tests) |
| `+tcp`, `+vc`, `+notcp` | DNS over TCP (RFC 7766), a connection per query (dig's `+tcp`); for the whole run, not a query-file line; see DNS OVER TCP |
| `+tls`, `+notls` | the same as `--tls` (dig's spelling): DNS over TLS for the whole run; see DNS OVER TLS |
| `+keepopen`, `+nokeepopen` | with `+tcp` or `--tls`: the connections stay open and carry many queries (dig's `+keepopen`). KariDNS closes a connection after one answer unless `tcp-connection-reuse yes;` is set: against a default KariDNS half of the queries of a `+keepopen` run are lost |
| `+class=IN`/`CH`/`HS`/N | the query class (dnsqps's own option) |

`+no` forms exist for each (`+nocd`, `+noedns`, `+nosubnet`, ...). A line of the query file may use all of them; at most 32 different option sets are kept per file.

## LOAD

| Option | Meaning |
|---|---|
| `-s ADDR`, `@ADDR` | the server (default 127.0.0.1); `-p N` the port (default 53; with `--tls` 853) |
| `-b ADDR` | the source address (needed on a host with several addresses; required by the kernel-bypass paths) |
| `-b ADDR/LEN` | a source prefix, raw paths only: the source address of every query is drawn from the range (see "Many source addresses") |
| `--frame-mem MB` | memory for the pre-built frames of the raw paths (default 1024) |
| `--agent ADDR:PORT`, `--agents H:P,H:P` | several client hosts in one run (see "SEVERAL CLIENT HOSTS") |
| `-l SEC` | run time; without `-l`, `-n` and `-N` the default is 30 seconds |
| `-n N`, `-N N` | passes over the query file, total number of queries; the run ends at whichever limit is reached first |
| `-Q N` | **open loop**: N queries per second in all (suffixes `k`, `M`, `G`), a token bucket in every thread |
| `-q N` | **closed loop**: N queries in flight in all, shared by the threads (default 256 per thread); with `-Q` it caps the queries in flight |
| `-T N` | worker threads (default: the CPUs, at most 4); each pins itself to a CPU where the OS allows it (`--no-pin`, `--cpu-base N`) |
| `-c N` | channels per thread: sockets (source ports) on the socket paths, UDP source ports on the raw paths (default 1; 1 to 60000 per thread, `-T 3 -c 64` is 192 in all) |
| `-t SEC` | a query without an answer after this is counted lost (default 5; fractions allowed) |
| `-B N` | datagrams per system call or ring pass (default 64) |
| `--proto udp`, `tcp`, `tls` | the transport: the same as `+notcp`, `+tcp` and `--tls` |
| `--pipeline N` | with `+tcp +keepopen` or `--tls +keepopen`: up to N queries outstanding on each connection (default 1; RFC 7766 6.2.1.1) |
| `--queries-per-conn N` | with `+tcp +keepopen` or `--tls +keepopen`: a connection is closed after N queries and their answers, and made again (default 0: it stays for the whole run) |
| `--tls`, `--tls-*` | DNS over TLS and its options (see DNS OVER TLS) |

**How many channels.** One channel is enough for the rate a thread can send: the default 1 and `-c 16` both sent the full 90 kqps for 12 s on one thread of a Raspberry Pi 4B. More channels spread the answers over more sockets and, with a server that balances by source port or a NIC with several queues, over more of its queues (more client flows for its `SO_REUSEPORT_LB` or RSS hash), not more sending speed: on a Raspberry Pi 4B, `-T 1` sent 94 to 97 kqps (asked 150 kqps) with 1, 16, 64, 256 or 1024 sockets alike, and at 60 kqps with 1 to 4096 sockets every query was sent and answered (loss 0); at 15 kqps the thread used 0.29 core with 1 socket and 0.33 with 4096. The number of sockets is bound by the open-file limit (`ulimit -n`; dnsqps raises the soft limit to the hard one; the error names the limit and the largest `-c` that fits) and, on the raw paths, by the source ports above `--sport-base`. With more than 4 sockets a thread asks the kernel which are ready (epoll on Linux, kqueue on FreeBSD and macOS, `poll` elsewhere), so the cost of a wait follows the sockets that have an answer, not all of them; the outstanding-query slots of a channel (a 16-bit ID each) shrink from 65536 to 4096 at 1024 channels and 1024 at 4096 and more: a thread's slots are 32 MiB at most up to 4096 channels, and above that every channel keeps 1024 slots (8 KiB), so `-c 60000` is about 470 MiB per thread.

How the engine matches answers: every thread owns its channels and, per channel, 65 536 outstanding-query slots; the 16-bit ID of a query is its slot, handed out in order of sending, skipping a slot a query is still holding (a query whose answer is lost holds its ID until the timeout, 5 s by default, and the sender goes on with the IDs around it), and a timeout is found by walking the slots in the order they were handed out, without a scan of all of them. An answer counts when it is an answer (QR set), comes on the channel (the connected socket, or the source address, port and destination port on a raw path) and its ID is outstanding; a second answer to the same ID, or an answer after the timeout, is counted as *unmatched*; a datagram that is too short or has QR clear is counted *malformed*, and so is an answer whose records are cut. The answer is read with every offset checked (RFC 1035 4.1; the extended RCODE comes from the OPT record, RFC 6891 6.1.3).

The run time in the report is the time from the first send to the last send or last answer, so the seconds spent waiting for the timeout of lost queries do not lower the rate.

**Socket buffers (Linux).** dnsqps asks for a 4 MiB receive and send buffer on every socket, the sender's and the `--reflect` reflector's. Linux caps the request at `net.core.rmem_max` / `net.core.wmem_max` (default 212992, 208 KiB), so with the default a sender or a reflector on Linux loses datagrams at a rate far below what the CPUs could do: a `--reflect -T 2` reflector on a 4 vCPU VM, fed by a bare-metal sender, was clean (loss 0.1 % or less) up to 100 to 150 kqps with the default, and up to 250 kqps after `sysctl -w net.core.rmem_max=8388608` (the receive CPU was 0.6 to 0.85 core in both). Raise it on the host that sends or reflects (`sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608`, runtime; `/etc/sysctl.d/` to keep it). FreeBSD grants the 4 MiB up to `kern.ipc.maxsockbuf` (8 MiB by default), so there the same reflector was clean up to 300 kqps with no change. The server under test has its own buffers to size (`SO_RCVBUF` of its listeners).

**CPU use of an open loop run.** With `-Q` a worker that has nothing to send yet waits for the next send slot in its receive call (`ppoll()` on Linux and FreeBSD, so an answer wakes it at once), when the next send slot is 50 microseconds or more away (a rate of up to 20 kqps per thread, 60 kqps with the default 3 threads); a nearer slot is spun for, as before, because a wait that short wakes late under load and the queries that pile up are sent as one burst. The rate asked for is kept (the queries earned while the thread waits go out at the next wake-up) and the latency of the answers is not changed. Before this a slot shorter than 200 microseconds (above about 5 kqps per thread) was waited for by spinning, which used a whole CPU per thread even at 50 kqps. **Over TCP** (`+tcp`) the same: on Linux and FreeBSD a wait of 50 microseconds or more is a `ppoll()` in nanoseconds (in all three modes: a query per connection, kept connections, pipelined), so 10 kqps on two threads uses about 0.15 core, not two. On macOS and Windows the wait is `poll()` in milliseconds and only a wait of 200 microseconds or more is taken, as before (over TCP only one of 1 millisecond or more): there a run above that rate still uses the CPUs it is given. On a host that also runs the server, give the sender its own CPUs (`cpuset`, `taskset`, `--no-pin` with them) or lower `-T`. The kernel-bypass paths (`--io=xdp|netmap`) poll for their rings as before. Above about 20 kqps per thread dnsqps spins on purpose, for the precision of the send times (a wait that short wakes late under load and the queries that pile up go out as one burst: on a Raspberry Pi 4B with the server on 2 CPUs and 3 threads on the other 2, 200 kqps sent 117 kqps and lost 2-3 % of the queries when the threads waited, and 160 kqps with none lost when they spun). So on one host give the server and dnsqps separate CPUs (`cpuset` on FreeBSD, `taskset` on Linux, with `--no-pin`), or the sender takes the CPUs the server needs.

## I/O PATHS

One small interface (send a batch of datagrams on a channel, receive a batch) sits between the engine and the network; `--io` chooses the path:

| `--io` | OS | How |
|---|---|---|
| `sendto` | all | one connected UDP socket per channel, `send` and `recv`, poll when idle |
| `mmsg` | Linux, FreeBSD | the same sockets with `sendmmsg` / `recvmmsg` in batches |
| `xdp` | Linux | AF_XDP (libxdp), one XDP socket per thread on a NIC queue |
| `netmap` | FreeBSD | netmap, one descriptor per thread on a ring pair of the NIC |
| `auto` (default) | all | `xdp` (Linux) or `netmap` (FreeBSD) when `--iface` is given and the path is available, else `mmsg`, else `sendto`; the choice is printed on the first line |

When a path is not available (not built, not this OS, no privileges, the interface does not open) an explicit `--io` stops with a message (exit 2); `auto` says why and falls back to sockets. The Windows Registered I/O path and a kqueue path for macOS are not there yet; Windows and macOS use `sendto`.

### The kernel-bypass paths

They build the Ethernet, IPv4 or IPv6 and UDP headers themselves, with the checksums (RFC 1071, RFC 768, RFC 8200 8.1), and read the answers from the receive ring, so they need:

* **root** (or `CAP_NET_RAW` and `CAP_BPF`);
* `-b ADDR`, the source address (of the server's family), and the interface: `--iface NAME`, or, on Linux and FreeBSD, the interface that holds `-b`;
* the next hop's MAC: `--next-hop-mac M`, or, by default, resolved by an ARP request (RFC 826) or a neighbor solicitation (RFC 4861) that dnsqps sends and reads through the path itself; `--next-hop IP` names the gateway to ask for when the server is not on the interface's network;
* a source MAC read from the interface, or `--src-mac M`;
* `--queue N`: the first NIC queue; thread *k* uses queue *N + k*; `--sport-base N` (default 40000): the first UDP source port, thread *k*'s channel *c* uses `N + k * channels + c`.

The traffic of a NIC queue that a kernel-bypass thread has opened does not reach the host's own stack: use a NIC (or a port or VF) the machine does not need for anything else, never the one you are logged in on. The answers have to arrive on the queue of the thread that sent the query: on a NIC with several queues steer them (`ethtool -N IFACE flow-type udp4 dst-port P action Q`, or set the number of queues to the number of threads and let RSS spread, and check `foreign`/`unmatched` in the report; one thread on one queue needs nothing).

**AF_XDP** (Linux, libxdp): the default XDP program of libxdp redirects every frame of the queue to the socket. `--xdp-mode skb` forces generic (skb) mode for a NIC or virtual device without native XDP (veth: the test of this repository), `drv` the driver mode, `auto` lets the kernel choose; copy or zero-copy is the kernel's choice. A status line shows what the kernel gave: `[Status] xdp drv, zero-copy` (the attach mode of the interface's XDP program: `drv`, `skb` or `hw`, and whether the first thread's socket is `zero-copy` or `copy`). With `--xdp-mode drv` and a program in another mode, the line is a warning: generic mode and copy mode send far fewer frames than the driver can. Frames are 2 KiB in a UMEM of 4 096 frames per thread; `XDP_USE_NEED_WAKEUP` is on.

**netmap** (FreeBSD): `--iface em1` opens the ring pair `netmap:em1-N` per thread; a name with a colon (`vale0:c`) is used as it is, which is how the test of this repository runs on a VALE switch without taking a NIC over. The rings are bound exclusively (the `x` flag, `NR_EXCLUSIVE`; the names become `netmap:em1-N/x`, `vale0:c/x`): while one dnsqps (sender or `--reflect`) holds a ring pair or a switch port, a second one is refused with `EBUSY` and a message instead of sharing the receive ring, where both would read the same slots and answers would come back corrupted. If that message appears, stop the leftover process of an earlier run. On a NIC the open waits, up to 15 s, for the link to be up again (`SIOCGIFMEDIA`): the driver resets the NIC when it goes into netmap mode and the link drops for a few seconds (2.5 s on an em(4)), and the run clock must not count that time (a 20 s run at `-Q 100000` sent 87.4 % of the queries before, at 200000 the same share). Load the module first if needed (`kldload netmap`; it is in GENERIC). A status line shows the rings thread 0 got: `[Status] netmap netmap:em1-0/x: tx ring 0-0 of 4 (1024 slots), rx rings 4`. A NIC with one queue (em(4) on many boards) has one ring pair, so one thread (`-T 1`; ring 1 does not open). The ring depth is the driver's: on iflib drivers the loader tunables `dev.em.0.iflib.override_ntxds` / `override_nrxds`, not an option of dnsqps.

`dnsqps --reflect [ADDR:]PORT` answers every datagram with QR set (on sockets); with `--io=netmap --iface NAME --src-mac M` it is a raw reflector on a netmap port that also answers ARP; these are what the tests use as a peer.

### Pre-built frames

On the raw paths every query of the table is built once, at start-up, as the whole Ethernet / IP / UDP / DNS frame (a query file: one frame per line; generated mode: one per name and type of the mix, the misses included). A send copies the frame into the transmit ring (netmap) or the UMEM frame (AF_XDP) and patches only what differs between queries: the DNS ID, the UDP source port (the channel), with `-b ADDR/LEN` the source address, and with `+cookie=random` the 8 cookie bytes. The IPv4 header checksum and the UDP checksum are updated from the patched words, not computed again (RFC 1624 3, eqn. 3: HC' = ~(~HC + ~m + m')); IPv6 has no header checksum, its UDP checksum is mandatory (RFC 8200 8.1), and a computed UDP checksum of zero goes out as 0xFFFF (RFC 768). Nothing is allocated per query; the unit tests compare every patched frame with a full recomputation, the zero case included.

*Memory.* The table is shared by the threads and read only. A frame costs 12 octets of bookkeeping (the offset and a 4-octet header) plus the headers (42 octets over IPv4, 62 over IPv6) plus the DNS message (12 + the name + 4 + the OPT record and padding the options ask for): about 90 octets for an `A` query without EDNS and a 20-octet name, so a million names cost about 90 MB, a generated table with three types about 270 MB. `--frame-mem MB` (default 1024) is the limit: a table that needs more is not pre-built, and every query is composed and framed when it is sent (the status line says so: "frames built per query"); the patching is the same. A very large name list with several types is therefore slower on the raw path, not refused.

### Many source addresses

`-b 198.18.0.0/16` (or `-b 2001:db8::/48`) makes the source address of every query a uniformly random address of the range (the network bits kept, the host bits drawn by the same fast generator as the cookies, one or two 64-bit draws per query). A given address, `-b 198.18.0.7/32`, is one address; the host bits of the address you write are cleared. Any prefix length is accepted, `/0` to `/32` (`/128`), but a range that is not wholly inside **198.18.0.0/15** (RFC 2544, the benchmark range), **240.0.0.0/4** or **2001:db8::/32** (RFC 3849) is refused unless `--allow-any-source` is given: the server answers each of those addresses, and answers to real addresses would leave through the router as backscatter and reach hosts that never asked. A prefix needs `--io=netmap|xdp` and `--iface`; sockets cannot send from addresses the host does not have.

The answers to those addresses have to come back to this host. The client's NIC is taken over by the raw path, so the server needs a route that sends the range to the client's own address on the shared link, never through the default gateway (a static route on the server; the address of the client must resolve by ARP, which dnsqps's first request teaches the server, or by a static ARP entry):

```
# on the server, FreeBSD (the Xeon test server -> the client host in the benchmarks)
route add -net 198.18.0.0/15 198.51.100.41
route delete -net 198.18.0.0/15            # afterwards
```

The receive side takes a UDP datagram addressed to any address of the prefix, on one of the thread's source ports, from the server's address and port; those answers are counted like any other (the ID decides, the destination address does not). The sender address of the ARP or neighbor request that resolves the next hop is the interface's own address (`getifaddrs`), or the first address of the prefix when the interface has none (a VALE port).

## DNS OVER TCP

`+tcp` (or `+vc`) sends the queries over TCP (RFC 7766; each message is a two-octet length and that many octets, RFC 1035 4.2.2). The queries are the same; `-c` is the number of connections per thread (`-T` times `-c` in all, bound by the open-file limit as for sockets); `-Q`, `-q`, `-N`, `-l` and the rest mean what they mean for UDP. It is a setting of the whole run: `+tcp` in a line of a query file is refused. The kernel-bypass paths send UDP only: `+tcp` with `--io=xdp|netmap`, `--iface` or `-b ADDR/LEN` is refused (exit 2).

Two modes, as in dig:

* `+tcp`: **a connection per query**. Each connection is made, carries one query and is closed after its answer (RFC 7766 6.2.3 lets the server close it first: the close is counted, not an error). The rate is bounded by how fast connections are made, and by the source ports of this host (see "How many connections a second" below). The connection counts in the report are this mode's figures.
* `+tcp +keepopen`: **connections that stay**, made before the run starts and used for the whole of it. `--pipeline N` sends up to N queries on a connection without waiting for the answers (RFC 7766 6.2.1.1; the answers may come in any order, the ID matches them); the default 1 is one query at a time per connection. `--pipeline` without `+tcp +keepopen` is refused. A server that closes a connection (an idle timeout, a limit of queries per connection) is not an error: the connection is made again, with a wait that doubles after each failure up to 1.3 s, and the queries that were outstanding on it are lost: dnsqps counts them lost at once (when the connection ends: the worker is told) and does not send them again (a client may resend, RFC 7766 6.2.1; a load generator that did would hide the loss). A server that accepts and closes without answering, or resets, gets the wait of a failure too (5 ms, doubling, 1.3 s at most; it starts again after the first answer), not a new connection at once.

What is counted: the latency is from the write of a query to the complete answer, the connect time is **not** in it (the report has its own line, average and maximum, per connection made during the run; the connections made before the run starts are not counted). The rate of `-Q` is the rate of queries written, as for UDP. The report adds `connections made`, `failed` (refused, reset at connect, timed out), `reset` (an RST while the connection was in use), `closed by the server` and `closed in an answer` (the server closed the connection in the middle of an answer): in the JSON a `"tcp"` object with `keepopen`, `pipeline`, `connects`, `connect_failures`, `resets`, `server_closes`, `short_reads`, `gave_up`, `local_errors`, `ports_short`, `port_rate` and `connect_s`. A message shorter than a DNS header is counted malformed and skipped; the framing is not lost. Of an answer longer than 4096 octets the first 4096 are read (the header, the RCODE, the first records): the bytes it had are counted in full, and the records beyond are not looked at and not called malformed. If no connection can be made for a whole `-t` timeout the run gives up (`no TCP connection to the server for N s`, with the last error) and exits 1 when nothing was answered. Each thread decides this for its own connections: the report then has a line `Stopped early` with the number of threads that gave up (`gave_up` in the JSON, 0 in a complete run), and the exit status stays 0 when some answer came.

**How many connections a second.** A client that closes first keeps the port of the closed connection in TIME_WAIT: 60 s on FreeBSD (2 x `net.inet.tcp.msl`) and Linux, 30 s on macOS. So a run with a connection per query (or `--queries-per-conn`), over TCP and over TLS alike, can keep up only about *source ports / that time* new connections a second to one server, from one source address:

| Client | Source ports (default) | For long |
|---|---|---|
| FreeBSD | 55536 (`net.inet.ip.portrange.first`, `.last`) | about 925 connections/s |
| Linux | 28232 (`net.ipv4.ip_local_port_range`) | about 470/s; it is slower from half of the ports on, without an error, as the kernel looks for a free one |
| macOS | 16384 | about 546/s |

A short run may go much faster until the ports are used up: at 3500 connections a second that takes FreeBSD 16 s. dnsqps warns once when a thread has used half of its share of the ports, and the report has a line `Source ports`; a connection that this host cannot start (no free port, no descriptor, no buffer, or a packet filter of the host that forbids it) is named as such once, and counted under `Errors of this host`, beside `failed`. In the JSON: `ports_short` (the threads that were warned), `local_errors`, and `port_rate`, the connections a second that the settings of the host allow (the sum for several senders; left out where it is not known, as on Windows, or has no limit). To go faster: more queries per connection, more client hosts (`--agents`), a wider port range, or on Linux `net.ipv4.tcp_tw_reuse=1`. To an address of the same host there is hardly a limit (Linux: a port is free again after 1 s).

`dnsqps --reflect ADDR:PORT +tcp` is a TCP reflector (one thread, an answer per message with QR set); `--reflect-close-after N` makes it close a connection after N answers, to try a client against a server that does. `--null-target +tcp` runs one in the process on loopback.

## DNS OVER TLS

`--tls` (or `--proto tls`, or dig's `+tls`) sends the queries over TLS (DoT, RFC 7858) on port 853. Everything of DNS OVER TCP holds, with a TLS handshake after each connect: `--tls` alone is a connection and a handshake per query, `--tls +keepopen` keeps the connections, `--pipeline N` and `--queries-per-conn N` say how many queries wait on one and how many it carries in all. The ALPN protocol `dot` is offered. Port 53 is refused (RFC 7858 3.1).

| Option | Meaning |
|---|---|
| `--tls-ca FILE` | trust the certificates in FILE (PEM), not the system's. An agent reads the file on its own host |
| `--tls-sni NAME` | the name sent in the SNI and looked for in the certificate (default: the server as it was given; an address is looked for as an address, without the zone of `fe80::1%em0`, and never sent as SNI). Only the subjectAltName of the certificate is looked at, not its Subject (RFC 8310 8.1) |
| `--tls-insecure` | do not verify the certificate; not with `--tls-ca` |
| `--tls-resume`, `--no-tls-resume` | use saved sessions when a connection is made again (the default), or make every handshake a full one |
| `--tls-min 1.2`, `1.3` | the oldest TLS version taken (default 1.2) |

```
dnsqps @192.0.2.53 --tls --tls-ca ca.pem --tls-sni dns.example.net -d queries.txt -c 50 -l 10       # a handshake per query, resumed where the server allows it
dnsqps @192.0.2.53 --tls --tls-ca ca.pem --tls-sni dns.example.net -d queries.txt --no-tls-resume -c 50 -l 10   # full handshakes: what a new client costs
dnsqps @192.0.2.53 --tls --tls-insecure -d queries.txt +keepopen --pipeline 8 -c 100 -l 10          # kept connections: what the encryption costs
dnsqps @192.0.2.53 --tls --tls-insecure -d queries.txt +keepopen --queries-per-conn 20 -c 100 -l 10 # 20 queries for each handshake
dnsqps @192.0.2.53 --tls --tls-insecure -d queries.txt +keepopen -T 1 -c 5000 -Q 100 -l 60          # 5000 connections that are nearly idle, beside another run
```

* **Verification** is on: a certificate that is not signed by a trusted CA, is out of date or does not carry the name stops the run before a query is sent (exit 2, with the reason).
* **Padding** is on: every query is padded to a multiple of 128 octets (RFC 7830, RFC 8467 4.1), which adds an OPT record to a query that had none. `+padding=N` takes another block, `+nopadding` and `+noedns` turn it off; a line of the query file may do so for its query.
* **Resumption.** Each thread keeps the sessions of its own connections: a TLS 1.3 ticket is used once, the newest first; a TLS 1.2 session until the server gives a new one. The connections made before the run have full handshakes and leave the tickets for the first ones in it. Early data (0-RTT) is not sent.
* **The end of a connection.** dnsqps sends its close_notify and closes its direction; the socket is kept for a while, so that the close_notify the server answers with (RFC 8446 6.1) is taken and not reset. A thread keeps as many of these sockets as it has connections (`-c`), and 64 more; they count for the open-file limit. At the end of a run every open connection is ended in the same way, also with `+keepopen` and after an interrupt, and the server's closes are waited for, a second at most in all; this is not in the run time. As over TCP, the client closes first and has the TIME_WAIT sockets: see "How many connections a second" above.
* **What is counted.** The latency is from the write of a query to its answer; the connect and the handshake have lines of their own. The report adds the handshakes made during the run (full and resumed), the errors (a handshake that failed or was not finished within `-t`, a connection that broke in TLS) and the time of a full and of a resumed handshake, from the end of the connect. In the JSON this is a `"tls"` object beside `"tcp"`: `resumption`, `tls_handshakes`, `tls_resumed`, `tls_errors` and `handshake_s` with `full_avg`, `resumed_avg` and `max`. A `[Status]` line names the version, the cipher suite, the ALPN and what was verified.
* **The cost is on both sides.** A handshake costs the client about as much CPU as the server, and up to 1 millisecond of handshake work is done at a time between the answers of a thread's other connections. When the CPUs of the client are busy the rate is the client's: use more threads or more hosts. dnsqps has no TLS reflector: `--null-target` and `--reflect` are refused with `--tls`, and so are the options of the datagram paths.

## SEVERAL CLIENT HOSTS

One client host may not be enough (`foreign` and `unmatched` stay at zero and the server is still not saturated). One dnsqps can drive others over TCP:

```
host2$ dnsqps --agent 192.0.2.42:5301 --agent-key /etc/dnsqps.key
host1$ dnsqps --agents 192.0.2.42:5301,192.0.2.43:5301 --agent-key /etc/dnsqps.key \
         -s 192.0.2.53 -d queries.txt -Q 600k -l 20 -b 198.18.0.0/16 --io=netmap --iface em1
```

* An **agent** (`--agent ADDR:PORT`) listens on that one address of its host (a wildcard address is refused: it must not listen on every interface); off loopback it needs `--agent-key FILE`, or `--agent-no-key` on a private network where every host may control it, serves one controller at a time and, after each run, waits for the next. It takes the controller's options, except `--agent`, `--agents`, `--agent-key`, `--agent-no-key`, `--no-local`, `--reflect`, `-h` and `-V`; no option of dnsqps writes a file or runs a command, but a controller can make an agent send a load wherever it likes and read the query files the agent can read, so only a controller you trust should be able to connect (see the key below). Files named by `-d` and `-z` are read **on the agent**: put them on every host.
* The **controller** is an ordinary dnsqps run with `--agents HOST:PORT,...` (at most 16). It connects to every agent, sends it the command line (without the controller-only options and without the rc file, which is not sent), and does its own set-up at the same time; it then waits until every agent says READY (the query table loaded, the frames built, the NIC open), sends GO to all, and the senders start within the round trip of the network, which on a LAN is well under a millisecond. The controller is a sender too, unless `--no-local` is given.
* The load is **shared**: `-Q`, `-N` and `-q` are divided evenly among the senders (the remainder to the first), a `-b` prefix is cut into disjoint equal sub-prefixes (a `/16` among three senders becomes three `/18`, one left unused), and every sender gets its own seed. `-l`, the query options and the query-file paths are the same on all of them, so the hosts need the same paths. **The sending path is each host's own**: an agent ignores the controller's `--io`, `--iface`, `--src-mac`, `--next-hop-mac`, `--next-hop`, `--xdp-mode`, `-b ADDR` (an address, not a prefix), `-T`, `-c`, `-B`, `--queue`, `--sport-base`, `--cpu-base`, `--no-pin` and `--frame-mem` and uses those of its own command line (and its rc file), so a netmap controller can drive an agent on the socket paths and the hosts may name their NICs differently. netmap takes its interface from the host stack while it runs (netmap(4)), so a sender with netmap on the interface that carries the control connection is refused on both sides (exit 2): give the control connection another interface, or loopback when both ends are on one host.
* While it runs each agent sends its totals once a second; the controller adds them to its own for the `-S` lines. At the end each agent sends its result, the counters and the **latency histogram** (the same 976 log buckets everywhere), which the controller adds to its own: the sums and the percentiles of the merged report are exact for the histogram's resolution. The text (or `--json`) report is the usual one for the whole run, with the sender count in the server field and one `[Agent HOST:PORT]` line each (and `[Local]`) before it (a second one, `stopped early`, for a sender with threads that gave up for want of a TCP or TLS connection: the report is then not that of a complete run; an agent of 0.7 does not tell, it is seen only in that agent's own output); the run time is the longest of the senders.
* **Failures stop the run.** An agent that cannot connect, does not answer HELLO, refuses the run (a bad option, a missing query file, a NIC that does not open), is not READY within `--agent-timeout` seconds (default 60), sends a malformed or inconsistent message, or whose connection drops during the run makes the controller send ABORT to the others (so does an interrupted controller, SIGINT or SIGTERM: it sends ABORT and exits with status 3), stop its own load, print the reason and exit with status 2 (before GO) or 3 (after it); no merged report is printed, because a partial one would pass for the whole. An agent whose controller goes away stops its load too.
* **Trust.** Every message is untrusted on both sides: a length prefix of at most 256 KiB, at most 600 `key=value` lines, keys of `[a-z0-9_.-]`, numbers of decimal digits only (a count below 2^58, so that the counts of the senders add up without an overflow; a sum of nanoseconds or octets, which a long run takes past that, any 64-bit value, added up saturating), the histogram buckets in rising order, an I/O path name of `[a-z0-9_-]` only, and a result whose counts do not add up (completed above sent, response codes that do not sum to completed, ...) is refused. The reason an agent gives in an `ERR` is printed with every byte other than printable ASCII as `?`. With `--agent-key FILE` (16 to 255 characters, the same file on both sides) each side sends a random nonce (the agent in its HELLO, the controller in its RUN) and every later message, in both directions, ends with an HMAC-SHA256 (RFC 2104, OpenSSL's `HMAC`) over the message, bound to the other side's nonce, the direction and a sequence number: the options of the RUN cannot be changed on the path, the agent's READY, progress and RESULT cannot be forged, and no message can be replayed, dropped or sent back. An agent with a key refuses a controller without it, and a controller with a key refuses an agent without one. The agent takes several connections at once while it waits for a RUN, each for 5 s at most, so a peer that connects and says nothing cannot keep the controller out. Nothing is encrypted: an attacker on the path still sees the options and the results. **Keep the control port on a private network** and bind the agent to the LAN address.

The time the senders wait for each other is the set-up of the slowest one, so give `--agent-timeout` room when the query table is big. The merge is exact only when every sender ran with the same options; the controller does not check that the agents' I/O paths are the same (it prints `mixed` when they are not).

## MEASURING THE CEILING

`--null-target` sends to a reflector inside the process, on loopback (`--null-target=reflect`, the default: one reflector thread per worker thread, using the same batch system calls), or to a socket that is never read (`--null-target=sink`: nothing is answered, nothing is tracked, and the report shows the send rate only). The reflector costs about what the client does, so the figure of the reflect mode is a bound on the machine and the path (client plus reflector), the sink figure the cost of sending alone. For a client-only figure with the reflector on another machine, start `dnsqps --reflect ADDR:PORT` there (or any discard service) and run dnsqps against it. A run against the real server is meaningful when its figure is clearly below the ceiling; say "client ceiling X, server reached Y" with both numbers from the same host, path and thread count.

## COMPARED WITH DNSPERF

Measured on the same hardware, with the same query file (five names: A, MX, AAAA, NS, A), UDP, no EDNS for both tools, 20 seconds a point, one run each (so the very top of a ladder is plus or minus one point). dnsperf is 2.14.0 from the package. "Clean" is a loss of 0.1 % or less.

**A low-spec sender.** A Raspberry Pi 4B (4 cores, FreeBSD 15.1 arm64, 1 Gb/s) sent to a `dnsqps --reflect` receiver (a virtual machine with 4 vCPUs, `-T 2`, answering every datagram) on the same switch:

| tool | best clean point | cores used | queries a second per core |
|---|---:|---:|---:|
| dnsqps `-T 1 -c 16` | 99 kqps | 1.0 | 99 k |
| dnsqps `-T 2 -c 16` | 120 kqps | 2.0 | 60 k |
| dnsqps `-T 3 -c 16` | **137 kqps** | 2.4 | 57 k |
| dnsqps `-T 4 -c 16` | 109 kqps | 3.1 | 36 k |
| dnsperf `-T 1 -c 4` | 80 kqps | 1.6 | 49 k |
| dnsperf `-T 2 -c 32` | **104 kqps** | 2.9 | 36 k |
| dnsperf `-T 4 -c 64` | 97 kqps | 3.1 | 32 k |

So on this sender dnsqps reached about 137 kqps and dnsperf about 104 kqps: the sender's CPU is what stops dnsperf, and dnsqps gets more out of each core. Use three threads on four cores: a fourth thread competes with the kernel's network work and does worse. The default `-T 1 -c 1` is one socket and stays at 50-60 kqps, so raise `-c`. dnsperf lost no query at any point (it stops short of the rate asked for); dnsqps lost 0.03-0.1 % near its top, which may be the receiver's. At equal load (50 and 68 kqps) the cheapest sender was `dnsqps -T 1 -c 16` (1.0 core), then `dnsperf -T 1` (1.7-1.8 cores); dnsqps takes a whole core per thread above 20 kqps per thread by design (see "CPU use of an open loop run"), so its CPU figure is the number of threads, not the load.

**The receiving side.** The same `dnsqps --reflect` (`-T 2`) on two receivers, each given 4 vCPUs of the same virtual machine host, under `dnsqps -T 4 -c 16` on a bare-metal 4-core, 8-thread i7-4770 with a 1 Gb/s link (the link carried at most 183 Mb/s up to the 300 kqps point, so it was not the limit):

| receiver | socket buffer limit | highest clean point |
|---|---|---:|
| Linux (Ubuntu 24.04, kernel 6.8), defaults | `net.core.rmem_max` 208 KiB | 100 kqps; at 150 kqps 0.03-0.3 % were lost |
| Linux, `net.core.rmem_max` raised to 8 MiB | 8 MiB | 150-200 kqps; at 250 kqps 0.005-0.6 % were lost, at 300 kqps 15 % |
| FreeBSD 15.1, defaults | `kern.ipc.maxsockbuf` 8 MiB | 250 kqps; at 300 kqps 0.05-0.14 % were lost |

At 400 kqps the FreeBSD receiver lost 16-19 % and answered about 325-337 kqps, the same with `-T 2` and `-T 4`. A reflector at these rates is limited by its receive buffer first: on Linux raise `net.core.rmem_max` before judging a receiver, and look at the loss of the point, not only the rate reached. The same point varied by a few tenths of a percent of loss between runs, so treat the ceilings as plus or minus one step of 50 kqps.

## OUTPUT

The text report is modelled on `dnsperf`'s:

```
[Status] dnsqps 0.7.0: 192.0.2.53 port 53, I/O path mmsg (auto), 4 thread(s) x 1 socket(s), closed loop

Statistics:

  Queries sent:         3181200
  Queries completed:    3181200 (100.00%)
  Queries lost:         0 (0.00%)

  Response codes:       NOERROR 2863080 (90.00%), NXDOMAIN 318120 (10.00%)
  Average packet size:  request 41, response 97
  Run time (s):         10.002
  Queries per second:   318056.5 (sent 318056.5)

  Average Latency (s):  0.000812 (min 0.000041, max 0.012339)
  Latency percentiles (s): p50 0.000720, p90 0.001240, p99 0.003100, p99.9 0.007900

  I/O path: mmsg, 4 thread(s) x 1 socket(s), server 192.0.2.53:53
```

A line `Truncated (TC=1): N (P%)` follows the response codes when answers had TC set (an answer too big for UDP without EDNS, or a slip of response rate limiting: RRL answers a share of the limited queries with an empty TC=1 answer); such an answer still counts as completed and under its RCODE, and `"truncated"` in the JSON always holds the number. dnsqps does not ask again over TCP.

The percentiles come from a log histogram (16 steps per power of two, about 6 % wide): they are the upper edge of the bucket, never above the maximum. `-S SEC` prints a line `[Interval] t=... sent=... completed=... lost=... qps=... avg_latency=...` every SEC seconds. `--json` prints one JSON object instead of the text report (the status and interval lines then go to standard error):

```
{"tool":"dnsqps","io":"mmsg","server":"192.0.2.53:53","threads":4,"sockets":1,"null_sink":false,"run_s":10.002,"sent":3181200,"completed":3181200,"lost":0,"qps":318056.5,"sent_qps":318056.5,"malformed":0,"unmatched":0,"foreign":0,"send_errors":0,"recv_errors":0,"truncated":0,"sent_bytes":130429200,"recv_bytes":308576400,"latency_s":{"avg":0.000812,"min":0.000041,"p50":0.00072,"p90":0.00124,"p99":0.0031,"p999":0.0079,"max":0.012339},"rcodes":{"NOERROR":2863080,"NXDOMAIN":318120}}
```

Exit status: 0 when the run was done and at least one answer came, 1 when queries were sent and none was answered, 2 for a usage or setup error (a controller: also an agent that failed before GO), 3 an agent lost during the run, or a controller interrupted after GO (it sends ABORT to the agents and prints no merged report; before GO an interrupt is 2). Interrupt (Ctrl-C) of a run on one host stops the sending, waits for the outstanding queries (at most the timeout) and reports; the exit status is the one of any run (0, or 1 when no answer came).

## THE RC FILE

`~/.dnsqpsrc` (`%USERPROFILE%` on Windows) holds default options, the same words as the command line, one or more per line; `#` starts a comment, a word may be quoted with `'` or `"`. It is read first, the command line after it. `-r` (`--ignore-rc`) does not read it. A controller (`--agents`) sends its words to the agents ahead of the command line (an agent reads no rc file of its own). A bad file is an error that names the file and says so.

## TESTS

`tests/test_dnsqps.c` (unit: encoder, options, table, generator, parser, histogram, reports, frames, socket paths, the TCP stream assembler and connections, the TLS options and the padding), `tests/run_dnsqps_test.sh` (every platform: the engine against the reflector, every example of `--help`), `tests/run_dnsqps_karidns_test.sh` (against karidns), `tests/run_dnsqps_xdp_test.sh` (AF_XDP on a veth pair in generic mode), `tests/run_dnsqps_netmap_test.sh` (netmap on a VALE switch, with pre-built frames, a source prefix and a cookie per query), `tests/run_dnsqps_cookie_test.sh` (the cookies a server sees: random, fixed, per-line), `tests/run_dnsqps_tls_test.sh` (DNS over TLS against `tests/dns_tls_mock.c`, which counts what it sees: verification, TLS 1.2 and 1.3, resumption, padding, ALPN and SNI, pipelines, servers that close, stall or break the stream, an agent), `tests/run_dnsqps_agent_test.sh` (a controller and two agents on loopback, against karidns where there is one: the merge, an agent killed in the run, an agent that is not ready, a wrong key, bad messages); the libFuzzer harnesses `fuzz_dnsqps_resp` (answers and frames from the network), `fuzz_dnsqps_tcp` (a TCP stream cut in chunks of any size, the answers in it, and the same below a TLS layer) and `fuzz_dnsqps_args` (options, rc file, query-file lines). The veth and VALE tests check correctness; they say nothing about the rate of a NIC.

## SEE ALSO

[`dnsswarm(1)`](dnsswarm.md), [`dag(1)`](dag.md), [`karidns(8)`](karidns.md), `dnsperf(1)`, `resperf(1)`.

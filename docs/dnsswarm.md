# dnsswarm - a swarm of DNS clients that behave as real ones do

`dnsswarm` simulates a population of DNS clients: stub resolvers and forwarders that wait, retry, move to another server, fall back from EDNS and from UDP to TCP, answer from a cache and remember a server's cookie. A load generator such as [`dnsqps`](dnsqps.md) sends one query for each query it wants to send; a real client that gets no answer, or a truncated one, sends more. The headline of a `dnsswarm` report is therefore the **amplification factor**: the queries on the wire for each lookup a user wanted. It is near 1 while the servers answer, and it shows how much worse the clients make it when they do not.

Use it to see what a restart, a dead secondary, a rate limit, a broken middlebox or a full link does to the servers *with the clients' reaction to it*. For the highest rate a server can answer, use `dnsqps`.

> **Test your own servers only.** `dnsswarm` sends real load. Point it at servers that you run, or whose operator gave you permission, over networks where the load does no harm. Do not send it to public resolvers or to the servers of others. The addresses and names below are the documentation ones (RFC 5737, RFC 3849, RFC 6761): put your own in their place.

`dnsswarm` does not recurse: a client asks the servers it was given and takes their answers as they are. It runs on FreeBSD, Linux, macOS and Windows, over UDP and TCP sockets; it needs no root except for `-b` on FreeBSD.

## BUILDING

`make dnsswarm` (also part of `make all`). `dnsswarm --version` names the version and the event loop of the build: `kqueue` (FreeBSD, macOS), `epoll` (Linux) or `poll` (`WSAPoll` on Windows). On Windows it is built as `dnsswarm.exe` with MSYS2 (MinGW-w64 UCRT64), and the Windows zip of the releases holds it. There every wait looks at all the sockets, so use a `--max-outstanding` of a few thousand per thread and more threads (`-T`).

## SYNOPSIS

```
dnsswarm -s SERVER[:PORT][,...] {-d FILE | -n NAME} [options]
dnsswarm --agent ADDR:PORT [--agent-key FILE | --agent-no-key] [source options] [-T N]
dnsswarm --agents HOST:PORT[,...] [--no-local] -s SERVER ... [options]
```

Examples:

```sh
dnsswarm -s 192.0.2.53 -n www.example.test -c 50 -Q 200 -l 5                          # 50 stubs, 200 lookups a second for one name
dnsswarm -s 192.0.2.53,192.0.2.54 -d names.txt -q A:70,AAAA:30 --do 0.3 -l 5 --json   # two servers, names from a file, JSON report
dnsswarm -s 192.0.2.53 -d names.txt --forwarders 0.4 --miss 0.05 -Q 500 -l 5 -S 1     # 40 % of the clients have a cache; a line every second
dnsswarm -s 192.0.2.53 -d names.txt -Q 100 --flash 2:1:10 -l 5                        # a flash crowd for the first name in the third second
dnsswarm -s 192.0.2.53 -n www.example.test -Q 0 --sync 2 -c 200 -l 5                  # every client at once, every two seconds
```

## WHAT IS ASKED

| Option | Effect |
|---|---|
| `-s`, `--server A[:P],...` | the servers, the same for every client; at most 16; also `@A`; an IPv6 address with a port is `[A]:P` |
| `-p`, `--port N` | the port of a server given without one (53) |
| `-d`, `--file FILE` | the names, one `name [type]` per line, the most popular first; `#` and `;` start a comment line |
| `-n`, `--name NAME` | a name; may be given again; may be combined with `-d` (the `-n` names come first) |
| `-q`, `--qtypes A:70,MX:30` | the types and their weights for names without one (`A`) |
| `--zipf S` | the popularity: name number k is drawn with the weight 1/k^S (1); 0: all alike |
| `--miss F` | the share of lookups for a random name below the one drawn (0), which no cache holds |
| `--do F`, `--cd F` | the share of lookups with the DO bit (RFC 3225) and with the CD bit (0) |
| `--no-rd` | do not set RD, for authoritative servers that look at it |

## WHO ASKS, AND WHEN

| Option | Effect |
|---|---|
| `-c`, `--clients N` | the clients (100); each has its own view of the servers |
| `--forwarders F` | the share of the clients that have a cache (0); the others are stubs, which ask each time |
| `--cache-size N` | the entries of one cache (1000); the least recently used one goes first |
| `-Q`, `--rate N` | lookups per second of all clients together (100); the times between them are exponential (Poisson arrivals) |
| `--burst ON:OFF` | arrivals only in the first ON seconds of every ON + OFF; the average stays at `-Q` |
| `--flash AT:LEN:X` | a flash crowd: for LEN seconds from second AT on, X times the rate; the extra lookups are all for the first name |
| `--sync SEC` | every SEC seconds each client asks for the first name at the same moment, on top of `-Q` (which may be 0) |
| `-l`, `--time SEC` | for how long lookups are started (10 when `-N` is not given) |
| `-N`, `--count N` | how many lookups are started |
| `--seed N` | the same names, clients and times again |

The load is an open loop: a lookup starts when its time has come, however slow the servers are. After the last start the run waits for the lookups under way, which can take all their tries. When more than `--max-outstanding` are under way (10000, less if the open-file limit is lower) a lookup is not started and is counted as `Lookups not started`: the host was too small, and the run says less about the servers than it seems to.

The query IDs and the client cookies come from the same generator as the names, so `--seed` repeats them too. They are not meant to withstand an attacker.

## HOW A CLIENT BEHAVES

**Tries.** A lookup has `--tries` tries (3) over all servers. The first waits `-t` seconds (1), each next one `--backoff` times longer (2), at most `--max-timeout` (10). A timeout, SERVFAIL, REFUSED or another error goes on to the next server; an error does so at once. Every try is a new socket with a new source port and a new ID, and an answer that comes after its try has ended finds nobody, as with a real client.

**Which server.** `--select rtt` (the default) takes the server with the lowest smoothed round-trip time and now and then another one, so a server that has become fast is found again; `rr` takes them in turn, `random` any. After `--dead-after` timeouts in a row (5) a client leaves a server alone for `--reprobe` seconds (30, at most 300: RFC 2308 section 7.2), then asks it with one lookup. When all are dead, the one whose time is up first is asked.

**EDNS** (RFC 6891). Queries announce `--bufsize` octets (1232). A server that answers FORMERR or NOTIMP without an OPT record, or `--edns-timeouts` timeouts in a row (2), takes the client one step down: the size given, then 512, then no EDNS. The step is remembered for the server for `--edns-hold` seconds (300). BADVERS leads to a query without EDNS. `--no-edns` starts without.

**TCP.** A truncated answer is asked again over TCP at the same server. `--tcp` uses TCP only.

**Cookies** (RFC 7873). Each client has a client cookie for each server, keeps the server cookie it is given and sends both. A client that has seen a server's cookie takes no answer from it without one. BADCOOKIE is asked again with the new server cookie, then over TCP. `--no-cookie` turns them off.

**A forwarder's cache.** Positive answers live as long as their TTL (at most 7 days, RFC 8767 section 4), NXDOMAIN and NODATA for the smaller of the SOA record's TTL and its MINIMUM field (at most 3 hours, RFC 2308 section 5) and not at all without a SOA record. Each CNAME of a chain is kept for its own time. Lookups with and without the DO bit are kept apart. Two lookups of one forwarder for the same name at the same time are two queries: they are not joined.

Asking again after a truncated answer, an EDNS step or BADCOOKIE uses no try, but counts as a query.

## WHERE IT IS SENT FROM

Without an option the system chooses the source address, one for all clients. Rate limits, access lists and load balancers look at the address, so a test of these needs more than one.

**Interface aliases (the usual way).** Give the host more addresses and name them; the clients are spread over them. This works for UDP and TCP, IPv4 and IPv6, without root for `dnsswarm` itself.

| Option | Effect |
|---|---|
| `--bind-addr A` | a source address; may be given again |
| `--bind-addrs A,B,...` | several |
| `--bind-iface IF` | all addresses of an interface (link-local ones excepted); not on Windows |

On FreeBSD an alias is made with `ifconfig em0 inet 198.18.0.2/32 alias`, on Linux with `ip address add 198.18.0.2/32 dev eth0`, on macOS with `ifconfig en0 alias 198.18.0.2/32`, on Windows (as administrator) with `netsh interface ipv4 add address "Ethernet" 198.18.0.2 255.255.255.255`. Windows spreads the clients over the aliases that `--bind-addr` or `--bind-addrs` names. On FreeBSD each address of 127.0.0.0/8 other than 127.0.0.1 needs an alias of its own on `lo0`; on Linux all of them are there.

**A range (`-b A/LEN`).** For more sources than one wants to configure: each client takes an address of the range, whether or not the host has it (`IP_BINDANY` on FreeBSD, which needs root; `IP_FREEBIND` on Linux, which does not; macOS and Windows have no such option, and `-b` is an error there). The option only *sends* from these addresses. **The answers must be brought back to the host and to the socket, and that is the operator's work**: `dnsswarm` changes no route, firewall rule or sysctl.

- The server (or its router) needs a route for the range to the host that runs `dnsswarm`.
- Linux: the range must be local, for example `ip route add local 198.18.0.0/16 dev lo`.
- FreeBSD: binding is enough to send, but answers to an address the host does not have are not given to the socket. They need a rule such as `ipfw add fwd 127.0.0.1 udp from 192.0.2.53 53 to 198.18.0.0/16 in` (and one for `tcp`), on a kernel with `ipfw`. `ipfw` refuses all traffic by default when it is loaded: do this on a test host with a console. Aliases need none of this.

`-b` takes ranges for tests only (198.18.0.0/15 of RFC 2544, 240.0.0.0/4, 127.0.0.0/8 and 2001:db8::/32 of RFC 3849). `--allow-any-source` lifts that, for a range of your own; sending from the addresses of others is address spoofing.

`-b` cannot be combined with the `--bind-` options. If an address cannot be used, the run does not start and says which.

| Option | Effect |
|---|---|
| `-T`, `--threads N` | threads (1, at most the number of clients); the clients are divided among them |
| `--max-outstanding N` | lookups under way at a time (10000), divided among the threads; each needs a descriptor. A thread takes at most 60,000: for more, raise `-T`; a line on the standard error says so when N is cut |

One source address has about 28 000 to 64 000 ephemeral ports for a server; `Errors of this host` in the report counts the sockets, ports and buffers that ran out.

## OUTPUT

```
dnsswarm: 50 clients (30 stubs, 20 forwarders), 1 threads

  Amplification:          0.803 queries per lookup (803 queries, 1000 lookups)
    without cache hits:   1.250
  Lookups that succeeded: 995 (99.50%)
  Lookups that failed:    5 (0.50%)
```

- **Amplification**: queries sent (UDP and TCP) / lookups started. With forwarders the caches lower it, so the second line leaves the lookups that a cache answered out.
- **Lookup latency**: from the moment the lookup was due to its answer, over all its tries; lookups answered by a cache and lookups that failed are not in it.
- **Stray answers** are answers that do not belong to the query of the socket they came to, or lack the cookie. **Malformed answers** could not be read; the client goes on as after an error.
- A NOERROR or NXDOMAIN answer is a success. Each lookup ends in one way: ok, failed, cut off (the run was stopped), a cache hit or a negative cache hit.

`-S SEC` prints a line every SEC seconds with the lookups started, the queries and the amplification of that interval alone: the way to watch a server go away and come back. `-j` prints the report as one JSON object on the standard output and everything else on the standard error; its times are in seconds.

Exit status: 0; 1 when no lookup succeeded; 2 for a usage or set-up error; 3 when a run with several senders was aborted.

## SEVERAL SENDERS

One host runs out of ports and CPU before a large server does. Start an agent on each other sending host, then the controller:

```
dnsswarm --agent 198.51.100.11:5301 --agent-key /etc/dnsswarm.key --bind-iface em1 -T 4
dnsswarm --agents 198.51.100.11:5301,198.51.100.12:5301 --agent-key dnsswarm.key -s 192.0.2.53 -d names.txt -c 10000 -Q 20000 -l 60 -S 5
```

The clients (`-c`), the rate (`-Q`), the count (`-N`) and the seed are divided among the senders; the controller sends its share too unless `--no-local` is given. The senders start together, `-S` shows the sum of all, and the report is that of all: the counters are added and the latency histograms merged. `-d FILE` is read by each agent on its own host.

The source addresses, `-T` and `--max-outstanding` are the agent's own, given where it is started; the controller cannot set them and an agent refuses a run that tries. The load is the controller's: `--agent` with an option that describes it (`-s`, `-Q`, `--no-edns`, ...) is a usage error, and what the controller does not set has its default. An agent serves one run at a time and stays until it is interrupted. When an agent is lost, the run is aborted everywhere (exit status 3).

An agent sends load for whoever may connect to it. An address other than loopback therefore needs `--agent-key FILE` (a shared secret of at least 16 characters; every message is authenticated with HMAC-SHA256, nothing is encrypted) or, on a closed network, `--agent-no-key`. `--agent-timeout SEC` (60) bounds the wait for the other side. The agents of `dnsqps` and of `dnsswarm` do not work with each other's controllers.

## WHAT IT DOES NOT DO

No recursion, no DNSSEC validation, no DNS over TLS, HTTPS or QUIC, no connection reuse over TCP (each TCP query has its own connection), and no kernel-bypass path. A client's behaviour is a model with common defaults, not a copy of one implementation: set the timers to those of the clients you have.

## TESTS

`tests/test_dnsswarm.c` tests the client, the cache and the arrivals on a virtual clock; `tests/run_dnsswarm_test.sh` runs the program against scripted servers; `tests/fuzz/fuzz_dnsswarm_resp.c` feeds the answers, `fuzz_dnsswarm_msg.c` the messages between agent and controller, `fuzz_dnsswarm_args.c` the command line and the names file.

## SEE ALSO

[`dnsqps(1)`](dnsqps.md), [`dag(1)`](dag.md)

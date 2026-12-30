# DAG(1) — KariDNS Reference Manual

```text
DAG(1)                         KariDNS Manual                         DAG(1)
```

---

## NAME

**dag** — DNS Anomaly Generator, Protocol Inspector, and Multi-Server Verification Utility

---

## SYNOPSIS

```sh
dag [@server[:port][,...]] [-p port] [-b address[#port]] [-c class] [-f filename]
    [-k keyfile] [-m] [-q name] [-t type] [-u] [-v] [-x addr]
    [-y [hmac:]name:secret] [-4 | -6] [name] [type] [class] [queryopt...]

dag [-h | --help]

dag [--break-help]

dag --replay <traffic_file> --server1 <host[:port]> [replay-opts...]

dag [global-queryopt...] [query...]
```

---

## DESCRIPTION

`dag` (**DNS Anomaly Generator**) is a DNS test client, protocol inspector, multi-server consistency checker, and packet fuzzer developed for the **KariDNS** project.

`dag` provides dig-compatible command-line syntax and output formatting, while offering additional testing capabilities:

1. **Protocol Mutation & Fuzzing (`--break`)**:
   `dag` can craft malformed, edge-case, or boundary-testing DNS packets (such as compression pointer loops, oversized labels, invalid header counts, or TCP stream anomalies) to evaluate the robustness of DNS server implementations.
2. **Multi-Server Consistency Comparison (`+allcompare`)**:
   Users can supply a comma-separated list of nameservers (e.g., `@192.0.2.1,198.51.100.1,203.0.113.1:5353`). `dag` queries each server and can output a matrix comparing response equivalence (`MATCH_EXACT`, `MATCH_SEMANTIC`, or `[DIFF]`).
3. **Web Wire-Format Inspection (`+ldnsz`)**:
   Encodes the raw wire-format query and response using zlib compression and Base64URL encoding, generating inspection URLs for [ldns.jp](https://ldns.jp/) or multi-server binary diff URLs.
4. **Transports & Protocol Extensions**:
   Support for **DNS over TLS (DoT)**, **DNS over HTTPS (DoH)**, **Plain HTTP DNS**, **HAProxy PROXYv2**, **EDNS Client Subnet (ECS)**, **DNS Cookies**, **Extended DNS Errors (EDE)**, **Multiple QTYPE (RFC 10029)**, **Dynamic Updates (RFC 2136)**, and **Transaction Security (TSIG / SIG(0))**.
5. **Traffic Replay & Differential Engine (`--replay`)**:
   Asynchronously replays recorded DNS queries from PCAP traces, dnstap Frame Streams, or text query lists against target nameservers, providing order-independent semantic differential testing across dual servers and automatic protocol preservation (TCP/UDP). Only ordinary queries are sent: an UPDATE, NOTIFY or other opcode of a capture is counted, never sent. The exit status is 1 when a pair differs or could not be compared (no answer from either side, an answer that cannot be read) and 0 otherwise, also when there was nothing to compare (e.g. a capture without recorded responses; a warning on `stderr` says so); known differences between the defaults of BIND 9 and KariDNS are counted apart but stay differences. The queries come from the address of the host that runs `dag`, so the view a server chooses by the client address can differ from the capture. See [`dag-replay(1)`](dag_replay.md) for full reference.
6. **Memory Arenas**:
   Uses bump-allocated memory arenas (`zone_arena_t`) for scratch allocations during query processing.

### Default Lookup Behavior

- Unless `@server` is explicitly provided, `dag` reads nameserver addresses from `/etc/resolv.conf` (on Windows, from the system's DNS server list). If no server is found, it queries `127.0.0.1` (on Windows: `1.1.1.1`).
- The addresses of a name after `@` are asked for once, with `getaddrinfo()` and for the address families that this host has, as `dig` does. How long that takes when the resolver of the system does not answer is the system's setting (FreeBSD: 15 seconds by default), not `+time`. When such a name has no address, no query is sent, `dag: couldn't get address for 'NAME': not found` (or `failure`) goes to standard error and the exit status is 1, as in `dig`. A line of a batch file (`-f`) with such a name is passed over (`couldn't get address for 'NAME': not found: skipping lookup`) and the next lines are read, as in `dig`; it counts as a failed line with status 1 (`dig` does not count it). `+trace2` finds the name by itself from the root and ends with 9. In a list of servers (`@a,b,c`, which `dig` does not have) a name without an address is only a server that cannot be reached: the reason goes to standard error, it has its row in the comparison, and the other servers are asked. When no name of the list has an address, it is as with one name: status 1.
- A name after `@` with several addresses is one server, as in `dig`: the first address (in the order of the system) is asked `+tries` times, and only when it gives no answer (refused connection, timeout, a connection that ends before a record of a transfer has come) each next one is asked once. An error answer such as `SERVFAIL` is an answer, but with `+nofail` the next address is asked after a `SERVFAIL`.
- Several `@server` arguments make one list, as in `dig`: the servers are asked in the order given, the next one only when the one before gives no answer (the first one `+tries` times, each later one once; an error answer is an answer, but with `+nofail` the next is asked after a `SERVFAIL`). Before the first name they are the servers of every query; after a name they are added to that query's, as an `@` of a batch line or of `~/.digrc` is added to those of the command line. The forms only `dag` has, a list to compare (`@a,b`) or a port (`@host:port`, `@[2001:db8::1]:port`), take the place of the servers before them.
- A `-4`, `-6` or `-b` of a later batch line, and a `-b` behind the `@` on a line, hold for a server given before it too: one of the other family is passed over; when an IPv4 run has no server left, nothing is asked, `;; no servers could be reached` is printed and the exit status is 9, as in `dig`.
- With `-6`, or a `-b` with an IPv6 address, an IPv4 address after `@` is passed over (`;; Skipping mapped address '::ffff:192.0.2.1'`, said for those before the first server that is left; in a list `@a,b` every IPv4 entry is passed over and named). When no server is left nothing is asked, `;; No acceptable nameservers` is printed and the exit status is 0. With `-4`, or an IPv4 `-b`, an IPv6 address is refused (`address family not supported`, status 1). All as in `dig`. Without `@`, `-4`, `-6` and `-b` take the first resolver of their family in `/etc/resolv.conf`, else `127.0.0.1` or `::1`; only an IPv6 `-b` where IPv4 resolvers alone are listed passes them over and asks nothing, as in `dig`.
- When no domain name is supplied, `dag` queries the root zone (`.`) for `NS` records. If a domain name is supplied without a type, it defaults to `A` (or `PTR` if `-x` is specified). The name, type and class may be given in any order.
- The query has the RD and AD bits set, like `dig`.
- Like `dig`, queries carry an EDNS0 OPT record (version 0, UDP payload size 1232) with a random 8-byte client cookie by default; `+noedns` and `+nocookie` turn them off. Dynamic UPDATE and NOTIFY messages (`--update-*`, `--prereq-*`, `+opcode=UPDATE`, `+opcode=NOTIFY`) get no OPT record unless an EDNS option is given explicitly, like `nsupdate`.
- In the normal output format, a hex dump of the query (`Query (N bytes):`) and of the response is printed in addition to the dig-style sections. Use `+nohexdump` to turn this off; the dumps are not printed with `+short` or `+yaml` (and the response dump not with `+nocomments`). `+noall` turns them off too, so `+noall +answer` prints only the answer like `dig`; `+hexdump` after `+noall` brings them back.
- A response that `dag` receives and then discards (a message shorter than the 12-octet header, a transaction ID, question or opcode mismatch, or a mismatching client COOKIE; RFC 5452 section 9.1) is dumped as well, right after its warning line: `;; Discarded response (N bytes, UDP from 192.0.2.1#53):` followed by the hex dump of the received octets (`TCP` over TCP). `dig` shows only the warning. The message is still discarded, so the exit code and the retry behaviour are the same as in `dig`. This dump follows the response dump: it is turned off by `+nohexdump`, `+nohexdump-response`, `+nocomments`, `+noall`, `+short` and `+yaml`.
- Unlike `dig`, a truncated UDP response (`TC=1`) is printed like any other response before `;; Truncated, retrying in TCP mode.` and the TCP retry to the same server (not without comments, that is with `+short`, `+nocomments` or `+noall`: then the TCP answer alone is printed, as by `dig`); both responses are recorded for the comparison summary and `+ldnsz` (see [Note on TC (Truncation) Retries](#response-equivalence-comparison-allcompare)). `+ignore` keeps the UDP response and does not retry.
- Per-user defaults can be configured via `${HOME}/.digrc`. This file is read and its options applied before command-line arguments, unless the `-r` option is supplied. As in `dig`, each of its lines is read on its own (`-t` / `-c` on one line say nothing about the next or about the command line), a name in it is passed over, and `-t` there sets the default type only (`-x` still asks `PTR`, a type given later is no extra one), except `IXFR=serial`. Unlike `dig` 9.20, a line that starts with `#` or `;` is a comment, `+[no]tcp` / `+[no]vc` in it apply, and `-x` in it is passed over with its address (`dig` asks that `PTR` question at the system's resolver).
- The `+` options are spelled as in `dig` 9.20 (see [`+` option spelling](#-option-spelling)).
- A command line takes any number of queries, as in `dig`; a line of a batch file is split into at most 62 words (see [MULTIPLE QUERIES & BATCH PROCESSING](#multiple-queries--batch-processing)).

---

## OPTIONS

### `+` option spelling

Like `dig` 9.20, `dag` accepts a `+keyword` option in any unambiguous abbreviation that `dig` accepts, and its aliases: `+shor` is `+short`, `+ti=5` is `+timeout=5`, `+com` is `+comments`, `+stat` is `+stats`, `+co` is `+coflag`, `+ad` is `+adflag`, `+cd` is `+cdflag`, `+cl` is `+class`, `+ttl` is `+ttlid`, `+v` is `+vc`, `+do` is `+dnssec`, `+ret=2` and `+retries=2` are `+retry=2`, and `+http` is `+https`. Rules, as `dig` measures them (BIND 9.20.31):

- A leading `no` may be in any case (`+NOshort`); the first letters of the keyword (those `dig` tells the options apart by) must be lower case, the rest may be in any case (`+sHort` is invalid, `+shorT` is valid).
- The shortest accepted abbreviation is the one `dig` accepts: `+sh` and `+tr` are invalid (`+shor` and `+tra` are the shortest), `+cookies` is invalid.
- A value given to an option that takes none is ignored (`+short=1`, `+tcp=1`, `+nocmd=1`). An option that needs a value (`+domain=`, `+ndots=`, `+timeout=`, `+tries=`, `+retry=`, `+qid=`, `+opcode=`, `+subnet=`, `+tls-certfile=`, `+tls-keyfile=`, `+tls-hostname=`) is invalid without it, and `+nodomain`, `+nondots`, `+notimeout`, `+notries`, `+noretry` and `+nobufsize` do not exist; `+noqid`, `+noopcode`, `+nosubnet` and `+notls-certfile`, `+notls-keyfile`, `+notls-hostname` do. `dag` also takes `+padding` and `+nopadding` without a value (dag extension: `dig` needs `+padding=N`).
- A value `dig` reads as a number is read the same way: the whole value, without sign or space, up to `dig`'s limit (`+timeout`, `+ndots`, `+bufsize`, `+qid` 65535; `+tries` 4294967295, `+retry` one less; `+edns` 255; `+ednsflags` 65535, also `0x...`; `+padding` 512; `+split` 1023; `+opcode` 15 or `dig`'s name; `+fuzztime` 4294967295). Any other value ends `dag` before any query, with `dig`'s words (`invalid timeout 'x': not a valid number` or `out of range`, then `dag: Couldn't parse timeout`) and exit status 10, also `+ednsopt` without a code; for a port (`-p`, `-b addr#port`), an IXFR serial and the code or the hexadecimal payload of `+ednsopt` the status is 1. In a batch file (`-f`) the lines before it have run. `+bufsize=`, `+edns=`, `+ednsflags=`, `+split=` and `+fuzztime=` with nothing after the `=` are the option without a value.
- Options only `dag` has take their exact spelling: `+allcompare`, `+ldnsz`, `+glue`, `+qmin`, `+roothints=`, `+trace2`, `+trace2-maxqueries=`, `+mqtype=`, `+tcp-mss=`, `+tcp-window=`, `+tsig=`, `+sig0`, `+sig0-*`, `+hexdump`, `+hexdump-query`, `+hexdump-response`, `+udp`, `+http-get`, `+http-post`. `+u` and `+ud` are invalid (`dig` ignores them silently; `+udp` forces UDP in `dag`).
- Prefixes where `dig` reads past its keyword table (`+htt`, `+http-p`, `+http-pla`, `+pro`) are not accepted; `+http-plain*` take their full spelling, while `+https-get` / `+https-post` accept abbreviations from `+https-g` / `+https-p` and `+proxy-plain` from `+proxy-p`.

The same rules apply on the command line, in `~/.digrc`, in `-f` batch lines and in the `+dnssec` / `+tls-ca` options of `--replay`.

### Query Target & General Options

`-4`
: Force query transport over IPv4 only. Holds for [every query](#options-that-hold-for-every-query); `-4` with `-6` is refused.

`-6`
: Force query transport over IPv6 only. Holds for every query.

`-b address[#port]`
: Set the source IP address and optional source port for the queries (every query). `address` must be a valid interface address on the local host. It is an IPv4 or IPv6 address, of the family `-4` or `-6` leaves: anything else ends `dag` before any query (`dag: invalid address X`, status 1), as in `dig`. Only its family is used then, as with `-4` or `-6`.

`-c class`
: Set the query class. The default is `IN` (Internet). Other supported classes include `CH` / `CHAOS`, `HS` / `HESIOD`, or numeric `CLASSnn` syntax (e.g., `CLASS3`). Before the first name it holds for every query, after a name for that one; after `-c` (or `-t`) a later word of the command line or batch line is a name, never a type or class, as in `dig`: `version.bind TXT -c CH`, not `-c CH version.bind TXT`. `ANY`, `NONE` and `RESERVED0` are classes too (a bare word `any` is the type). After `-c`, a word that is no class is ignored with `;; Warning, ignoring invalid class X`.

`-f filename`
: Batch mode. Reads a list of query requests from `filename` line by line. Blank lines and lines beginning with `#` or `;` are ignored. Each line is processed as an independent set of query arguments. The queries of the command line are asked first.

`-h`, `--help`
: Print a comprehensive usage summary and exit.

`--break-help`
: Print the list of all available `--break` mutation and fuzzing options and exit.

`-k keyfile`
: Sign queries using TSIG with credentials read from a BIND-compatible key file, or with SIG(0) when the file is a BIND `.private` key (see [TSIG TRANSACTION SECURITY](#tsig-transaction-security)).

`-m`
: Enable memory usage debugging. Upon completion, `dag` prints process maximum resident set size (`ru_maxrss`) via `getrusage(2)`. *(Not available on Windows)*

`-p port`
: Send queries to the specified port instead of the default port 53 (or 853 for DoT, 443 for DoH, 80 for Plain HTTP). Holds for every query, those before it on the line too; the last `-p` wins (a port in `@server` still holds for that server).

`-q name`
: Explicitly specify the domain name to query. Useful to distinguish domain names that overlap with record types or options.

`-r`
: Do not read options from `${HOME}/.digrc`.

`-t type`
: Explicitly specify the resource record type. Supports standard mnemonics (`A`, `AAAA`, `NS`, `SOA`, `MX`, `TXT`, `SRV`, `HTTPS`, `SVCB`, `DS`, `DNSKEY`, `ANY`, `AXFR`, `IXFR=serial`, etc.) as well as generic `TYPEnn` syntax (RFC 3597). `RESINFO` (RFC 9606) and `WALLET` are printed like `TXT` (quoted character-strings), `EID` and `NIMLOC` as one hex string, and `NULL`, `UINFO`, `UID`, `GID` and `UNSPEC` in the RFC 3597 `\# <length> <hex>` form, as dig 9.20 does. Before the first name it holds for every query, after a name for that one. Without any name the query is `. NS`, whatever type is given, as in `dig`. After `-t`, a word that is no type is ignored with `;; Warning, ignoring invalid type X` and the type stays, as in `dig`. `IXFR` needs its serial: without one (also as `TYPE251`) it is no type, as in `dig` — before or after a name it is passed over with `;; Warning, ixfr requires a serial number`, after `-t` with `;; Warning, ignoring invalid type X`, and the type stays (`A` when none is given).

`-u`
: Display query elapsed times in microseconds (µs) instead of milliseconds (ms).

`-v`, `--version`
: Display the version string (`KariDNS dag v...`) and exit.

`-x addr`
: Simplified reverse DNS lookup for IPv4 and IPv6 addresses. Automatically converts dotted-decimal IPv4 addresses into `in-addr.arpa` and colon-delimited IPv6 addresses into `ip6.arpa` (nibble format), setting the query type to `PTR` and class to `IN` (a type or class given before the first name stays, as in `dig`). What is no IPv6 address is reversed label by label into `in-addr.arpa`, whatever it is (`-x 1.2` asks `2.1.in-addr.arpa`), as in `dig`; the name is not looked up with the search list.

`-y [hmac:]name:secret`
: Sign queries using TSIG with the provided base64-encoded shared secret. The algorithm prefix can be `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256` (default), `hmac-sha384`, or `hmac-sha512`. `-y` and `-k` hold for every query: the last of each wins, `-k` over `-y` wherever it stands.

`--hex <hex>`, `--hex=<hex>`
: Transmit an arbitrary raw DNS wire-format packet provided as a hexadecimal string (up to 65,535 bytes). Allows direct crafting and replay of custom or malformed DNS messages. The EDNS/OPT record is sent as the packet has it: the dig defaults (EDNS, a random client COOKIE), `+cookie` and the other EDNS options do not change it. The header flags `+norecurse`, `+adflag`, `+cdflag`, `+aaflag`, `+tcflag` and `+zflag` are still applied to the packet header, and `-y` / `-k` still sign it with TSIG. With `+trace` or `+nssearch` only the `--hex` exchange follows the packet: the queries `dag` builds from names (the priming query of `+trace`, the NS query of `+nssearch`) keep the dig defaults. What `dag` expects of the answer follows the packet: the client cookie an answer must echo is the COOKIE in the packet (none without one), `+qr` shows its OPT record, and a BADCOOKIE or BADVERS answer is shown as it is, not retried (a retry would be a query built from the name and type, not the packet; RFC 7873 section 5.3).

---

## TRANSPORT & PROTOCOL OPTIONS

`+[no]tcp`, `+[no]vc`
: Use TCP transport instead of UDP. `+vc` ("virtual circuit") and `--tcp` are synonyms for `+tcp`. `+novc` / `+notcp` force UDP. `IXFR=serial` and `ANY` ask for TCP where they are read, as in `dig`: also when a later type takes their place (`ANY MX name`), and for `. NS` when no name is given. `AXFR`, `IXFR=serial` and `ANY` queries (also as `TYPE252`, `TYPE255`) automatically elevate to TCP unless `+udp` is explicitly forced, as `dig` does (RFC 8482 section 4.4: servers may answer ANY over UDP with an empty truncated response).

`+udp`
: Force UDP transport.

`+tcp-mss=N`
: Set the TCP maximum segment size (`TCP_MAXSEG`) of the query connection to `N` bytes. Implies `+tcp`. Corresponds to the server's `tcp-mss` (see [karidns(8)](karidns.md#transport-tuning-tcp-mss--window-udp-payload-size)).

`+tcp-window=N`
: Set the TCP receive and send buffer sizes (`SO_RCVBUF` / `SO_SNDBUF`) of the query connection to `N` bytes before connecting. Implies `+tcp`.

`+[no]tls`
: Use **DNS over TLS (DoT)** (RFC 7858), on port 853 unless `-p` gives another.

  Every `+tls-*` option below asks for a verified certificate and so means DoT by itself, `+tls` is not needed; with `+https` it is DNS over HTTPS, verified. The options go together as in `dig` 9.20: the last `+[no]tls`, `+[no]tls-*` or `+https` decides between a stream and UDP, so `+tls-ca +notls` and `+tls +notls-ca` are plain UDP queries, not encrypted; `+notcp` (`+udp`) before or after any of them, `+tls` or `+https` is plain UDP too. That holds for `IXFR` and `ANY` too. An `AXFR` for which TLS or HTTPS was asked keeps it with `+notcp`; `AXFR`, `IXFR` and `ANY` go over a stream by themselves, so `+tls +notls-ca` with one of them is still DoT. `+tls` goes before `+https`. Another difference: after `+http-plain` a later `+https` is HTTPS in `dag`; `dig` keeps to plain HTTP.

`+tls-ca[=file]`
: Verify the certificate of the TLS server (and use TLS: see `+tls`). If a PEM `file` is specified, certificate authorities are loaded from it (`+tls-ca=` without a file is `+tls-ca`: a file that was given before stays); otherwise, the system default trust store is used. `+notls-ca` disables certificate validation. The certificate must carry the name of the server (`+tls-hostname`) or its address: with `+tls` in its subjectAltName (RFC 8310 §8.1; the Subject is not looked at), with `+https` the Common Name of the Subject counts when it has no DNS name there, both as in `dig` 9.20. Without `+tls-hostname` the address of the server must be in the certificate; `dig` 9.20 compares neither a name nor the address then, so it accepts any certificate of a trusted CA.

`+tls-certfile=file`, `+tls-keyfile=file`
: Set client certificate chain and private key in PEM format for mutual TLS (mTLS) authentication. Both options must be provided together: with one of them, or with a file that cannot be used, no query is sent, as in `dig` (exit status 9; `dig` ends with 0).

`+tls-hostname=hostname`
: Specify the expected Server Name Indication (SNI) and hostname for TLS certificate verification. Without a name (`+tls-hostname`, `+tls-hostname=`) it is an error, as in `dig`: exit status 1 and no query (0.7.x took an empty name and then compared no name at all), also when it comes after another query of the line. A name that begins with a dot (`.example.net`) matches every name below it (OpenSSL; `dig` does the same). The same holds for `+tls-certfile=` and `+tls-keyfile=`.

`+[no]https[=endpoint]`
: Use **DNS over HTTPS (DoH)** (RFC 8484) over TLS. Default port is 443; default endpoint URI path is `/dns-query`. Request method defaults to HTTP POST. As in `dig` 9.20, `+http` is an abbreviation of `+https` (TLS), not plain HTTP.

`+[no]https-get[=endpoint]`
: Use DoH with HTTP GET method (transmitting wire query as Base64URL in `?dns=` query parameter).

`+[no]https-post[=endpoint]`
: Use DoH with HTTP POST method (transmitting wire query in HTTP payload body).

DoH notes: like `dig`, the DNS message ID is random (RFC 8484 §4.1 recommends 0 for cache friendliness; `dig` 9.20 does not use 0 either). `dag` speaks HTTP/1.1, whereas `dig` uses HTTP/2 (RFC 8484 §5.2 recommends HTTP/2).

`+[no]http-plain[=endpoint]`, `+[no]http-plain-get[=endpoint]`, `+[no]http-plain-post[=endpoint]`
: Send DNS queries over unencrypted plain HTTP (RFC 8484 message format). Default port is 80; default endpoint is `/dns-query`; the default method is POST. `+http-get` and `+http-post` are aliases (`dag` only); `+http` is an abbreviation of `+https` (TLS).

`+[no]proxy[=spec]`
: Prepend a **HAProxy PROXYv2** binary header before the DNS packet.
  - If `spec` is omitted (`+proxy`), sends a PROXYv2 header with `LOCAL` command.
  - If `spec` is provided in `src_addr[#src_port]-dst_addr[#dst_port]` format (e.g., `+proxy=192.0.2.1#1234-192.0.2.2#53`), sends a PROXYv2 `PROXY` command reflecting the specified connection endpoints.
  - On TCP-based transports the header is sent right after the TCP connection is established, **before** any TLS handshake (DoT/DoH). On UDP it is prepended to each datagram.

`+[no]proxy-plain[=spec]`
: Alias for `+proxy`, kept for `dig`/`kdig` compatibility; behaves identically.

`+[no]keepopen`
: Keep the TCP, TLS or HTTPS connection open between consecutive queries to the same server (RFC 7766 connection reuse), e.g. when several queries are given on the command line or in a batch file. KariDNS closes a connection after one answer unless it has `tcp-connection-reuse yes;`: the second query on the same connection then fails with `end of file`.

`+[no]dns64prefix`
: Automatically query `ipv4only.arpa` for `AAAA` records to discover local DNS64 prefixes (RFC 7050). Known difference: `dig +dns64prefix` ignores `+noedns` and `+qr` for its lookups; `dag` applies them.

`+timeout=N`, `+time=N`
: How long to wait, in seconds, as `dig` 9.20: without it 5 seconds over UDP and 10 over TCP, TLS and HTTPS; `+time=0` is 1. It holds for each attempt: over TCP, TLS and HTTPS for the connection, and then for each message as a whole, however slowly it comes (the later messages of a zone transfer have no more). A TLS handshake has 30 seconds whatever `+time` says. `+time=N` functions as a synonym/alias.

`+tries=N`
: Set the total number of transmission attempts to `N` (default: 1 attempt). An intentional difference from `dig`, whose default is 3: `dag` sends one query and shows what became of it. `+tries=3` does as `dig`. As in `dig`, a name is asked again at most 64 times (a repeat over TCP, TLS or HTTPS or after a connection that was not made, a retry after an answer, the next name of the search list; a UDP query that timed out is not counted): then `dag: too many lookups` ends the run, with status 9 when there was no connection and 1 otherwise.

`+retry=N`
: Set the number of transmission retries to `N` (total attempts will be `N + 1`).

---

## DNS HEADER & QUERY FLAGS

`+[no]rec`, `+[no]recurse`, `+[no]rdflag`
: Set or clear the **RD (Recursion Desired)** header bit. Recursion is enabled by default, except for `ANY` (also written `TYPE255`): like `dig` from BIND main (commit fce5bf80 of 2026-11-24, which ISC announced for its January 2027 releases; `dig` 9.20.31 and earlier still set RD), an `ANY` query is sent with RD=0 unless `+[no]rec` / `+[no]recurse` / `+[no]rdflag` is given, before or after the type, on the command line or in `~/.digrc`; `dag +recurse example.com ANY` sets RD. Resolvers that follow BIND refuse a recursive ANY (REFUSED with EDE 21). Automatically disabled when `+trace` or `+nssearch` is active.

`+[no]adflag`
: Set or clear the **AD (Authenticated Data)** bit in the query header.

`+[no]cdflag`
: Set or clear the **CD (Checking Disabled)** bit in the query header, requesting the upstream server not to perform DNSSEC validation.

`+[no]aaflag`, `+[no]aaonly`
: Set or clear the **AA (Authoritative Answer)** bit in the query header.

`+[no]tcflag`
: Set or clear the **TC (Truncation)** bit in the query header.

`+[no]raflag`
: Set or clear the **RA (Recursion Available)** bit in the query header.

`+[no]zflag`
: Set or clear the reserved **Z** bit in the DNS header.

`+opcode=N`
: Override the DNS header **OPCODE**. Accepts numeric values (0–15) or standard mnemonic strings (`QUERY`, `IQUERY`, `STATUS`, `NOTIFY`, `UPDATE`). Example: `+opcode=UPDATE` or `+opcode=5`. `+noopcode` restores the default (`QUERY`).

`+qid=N`
: Override the 16-bit DNS Query ID (0–65535). If omitted, a cryptographically secure random ID is generated via `arc4random(3)` (or platform CSPRNG / OpenSSL `RAND_bytes` on non-BSD platforms).

`+[no]header-only`
: Send a query containing only the 12-byte DNS header with `QDCOUNT=0` (no QUESTION section).

`+[no]ignore`
: Ignore truncation (`TC=1`) in UDP responses instead of automatically retrying over TCP.

`+[no]fail`
: When querying multiple nameservers or using failover lists, controls whether to try the next nameserver when receiving a `SERVFAIL` response.

`+[no]trace`
: Trace the DNS delegation path iteratively starting from the root nameservers (`.`). By default (`+noglue`, matching BIND 9.20+ `dig` behavior), `dag +trace` ignores the `ADDITIONAL` section of referral responses and resolves the delegated nameserver names (A/AAAA) to follow delegation paths down to authoritative servers, displaying each intermediate answer. Nameserver names are resolved through `@server` when it offers recursion (`RA=1` in its root `NS` response); when `@server` is authoritative-only (e.g. a root server address such as `@192.0.2.1`), they are resolved by the system, as BIND `dig` does (`getaddrinfo()`: `/etc/hosts` and the resolver of `/etc/resolv.conf`, in plain DNS, without the options of the command line, `+tls` and `+https` included; `+time` and `+timeout` do not apply to it either: how long it waits for a resolver that is silent is a setting of the system), and names that cannot be resolved are reported as `;; couldn't get address for '<name>'`. Specify `+glue` to restore the previous behavior of using in-bailiwick Glue records from the `ADDITIONAL` section (falling back to resolver lookups only when no glue is present). Honors `+tcp` and automatically falls back to TCP when receiving truncated (`TC=1`) responses. Like BIND `dig`, `+trace` implies `+noadditional`, so the `ADDITIONAL` section of each hop is not displayed; give `+additional` after `+trace` to show it again. `+trace` also implies `+dnssec` (every hop is sent with DO=1, so RRSIG, DS and NSEC records are shown) and `+authority` (so `+noall +answer +trace` still shows the referrals), as `dig` 9.20 does; options are applied in order, so `+trace +nodnssec` or `+trace +noauthority` turns them off again. The output starts with the same banner as a normal lookup (`; <<>> dag <<>> ...`, `;; global options: +cmd`). A response whose Authority section has no NS records (an authoritative NODATA answer, or an RFC 9824 compact denial with RCODE NOERROR) ends the trace like an answer. With a TSIG key, see "TSIG with `+trace`" in [TSIG TRANSACTION SECURITY](#tsig-transaction-security): a hop whose response does not verify ends the trace. The NS addresses looked up through `@server` are only those of the NS name itself (or of the target of its CNAME in that answer), not every address record of the answer. Each hop ends with `;; Received N bytes from ADDR#PORT(name) in T ms`, where `name` is the `@server` text (or the system resolver address) for the first query and the nameserver name the address belongs to for the later ones, as in BIND `dig`. Like BIND `dig` 9.20, the trace ends at the authoritative answer: a `CNAME` (or `DNAME`) in the final answer is displayed but not followed; use `+trace2` to follow CNAME/DNAME chains across zones.

`+[no]trace2[=brief|normal|verbose]`
: Resolve the name the way a full iterative resolver (BIND `named`, Unbound) does, **without relying on any local or system resolver**. Unlike `+trace`, which asks `@server` / `/etc/resolv.conf` for the root NS set and for nameserver addresses, `+trace2` primes from built-in root hints (IANA `named.root`; or `@server` / `+roothints=FILE` when given) with a `. NS` query (RFC 8109), follows referrals with RD=0, and resolves nameserver names that come without glue (e.g. `example.jp. NS ns1.example.net.`) itself, starting from the closest zone cut it has already learned. Referral data outside the queried zone's bailiwick is discarded (RFC 2181 §5.4.1). CNAME and DNAME chains are followed across zones; DS queries are sent to the parent side of the zone cut. Lame servers (REFUSED, upward/sideways referrals, non-authoritative empty answers), SERVFAIL and timeouts make it try the next server; FORMERR/NOTIMP to an EDNS query is retried without EDNS. CNAME loops, nameserver dependency loops (`a.test NS ns.b.alt` / `b.alt NS ns.a.test`), recursion depth (8) and the total query budget (`+trace2-maxqueries`, default 200) all end the resolution with `;; resolution failed: <reason>` instead of looping. Every hop on the main delegation path is displayed like `+trace` (`;; Received N bytes from ADDR#PORT(ns-name) in T ms`). The mode selects how nameserver-name sub-resolutions are shown: `normal` (default) prints one line per sub-resolution (`;; [sub] ns1.example.net -> 192.0.2.53 (4 queries)`), `verbose` prints every sub query and response prefixed with `;; [sub N] name/type @addr(ns) for zone`, and `brief` hides them. A final summary line reports the status, total/sub-resolution query counts, lame servers, timeouts and elapsed time. Query IDs are randomized per query. `-p` applies to every hop (useful for test hierarchies); `-4`/`-6`, `+tcp`, `+time`, `+tries`, `+edns`/`+bufsize`/`+dnssec` apply to every query. Glue: by default (and with `+glue`/`+glue=all`) any glue within the bailiwick of the referring zone is used; `+glue=indomain` or an explicit `+noglue` uses only in-domain glue (which a delegation cannot work without, RFC 9471) and resolves the rest. Glue outside the bailiwick of the referring zone (e.g. an `A` record for `ns.other.example.` returned in a referral from the `zone.example.` servers) is never trusted, not even with `+glue=all`, because those servers are not authoritative for it; it is reported as `;; ignoring out-of-bailiwick glue for '<ns>' (not under <zone>)` and the nameserver name is resolved from its own authoritative servers instead. Implies `+noadditional`. Cannot be combined with `+trace` or `+nssearch`. `+trace2` does not validate DNSSEC. Like `dig +trace`, the exit status is 0 whenever the trace ran, including when resolution fails (`;; resolution failed: ...` / `;; trace2: SERVFAIL`); it is 9 only when priming fails (no root server could be reached). When given on the command line with `-f`, `+trace2` and its options apply to every line of the batch file.

`+[no]qmin`, `+qmin=a|ns|off`
: QNAME minimisation (RFC 9156) for `+trace2`. Off by default. When enabled, each zone is asked only for the next label below it (`+qmin` / `+qmin=a` probes with type A as RFC 9156 recommends; `+qmin=ns` probes with type NS as in RFC 7816) until the delegation for the full name is reached, then the real question is sent. If a server answers a minimised probe with NXDOMAIN or an error, `dag` falls back to the full name (relaxed mode, like Unbound). At most 10 minimised queries are sent per resolution.

`+roothints=FILE`
: Use root hints from `FILE` (named.root format: `. NS name` and `name A/AAAA address` lines, TTL and class optional; plain `name address` lines are also accepted) instead of the built-in hints for `+trace2` priming. `@server` takes precedence.

`+trace2-maxqueries=N`
: Abort `+trace2` after `N` queries in total (1-100000, default 200), counting priming and nameserver-name sub-resolutions.

`+[no]nssearch`
: Look up authoritative nameservers for the zone containing the query name and display the SOA record from each responding nameserver. Honors `+tcp` and automatically falls back to TCP when receiving truncated (`TC=1`) responses. By default, `dag +nssearch` resolves nameserver addresses using the system resolver (matching BIND 9 `dig` behavior, `+noglue`). You can also specify `+glue` to query nameservers directly using in-bailiwick A/AAAA records from the `ADDITIONAL` section without consulting `/etc/resolv.conf` (useful in isolated or test network environments).

`+[no]glue`
: Control whether in-bailiwick Glue records (A/AAAA) present in the `ADDITIONAL` section are prioritized over system resolver lookups (`/etc/resolv.conf`). For `+trace`, `+noglue` is the default (matching BIND 9.20+ `dig`, which no longer trusts `ADDITIONAL` section data while tracing); `+glue` restores the legacy behavior of following referral chains via attached glue records. For `+nssearch`, `+noglue` is the default (matching BIND 9 `dig`), and enabling `+glue` allows `dag` to query authoritative nameservers directly using attached glue records from NS responses without relying on the system resolver.

`+glue=all|indomain`
: Select which glue records `+glue` trusts. `all` is the same as plain `+glue` (any A/AAAA in `ADDITIONAL` whose owner matches an NS target). `indomain` reproduces the stricter glue checking introduced in BIND `named` 9.18.41 / 9.20.15 / 9.21.14 ([ISC KB: Impact of Stricter Glue Checking](https://kb.isc.org/docs/strict-glue)): glue is trusted only when the NS target (right side) is a subdomain of the NS owner (left side), e.g. `example.org. NS ns1.example.org.`. Sibling or unrelated glue (e.g. `a.example. NS ns1.b.example.`) is ignored and reported as `;; ignoring out-of-domain glue for '<ns>' (NS of '<zone>')`, and those NS names are resolved instead. This is useful for checking whether a delegation that relied on out-of-domain glue still resolves on updated BIND resolvers. Applies to both `+trace` and `+nssearch`.

`+[no]search`, `+[no]defname`
: Enable or disable domain search list processing as defined in `/etc/resolv.conf`. As in `dig`, a name with fewer dots than `ndots` is tried with each search domain first and then as given; a name with `ndots` dots or more is asked only as given (but one with an escaped dot, which ends no label, is still tried with the search domains after that); the next candidate is tried only after `NXDOMAIN`. Only the final lookup is printed (use `+showsearch` to see the others), the server cookie learned from one candidate is sent with the next, and no comparison table is printed for the candidates.

`+search`, `+defname`, `+showsearch`, `+ndots` and `+domain` are of the whole run, as in `dig`: the last one wins, also for the queries before it, and on a batch line it stays for the later lines. `+domain` counts on the command line and on the first line of a batch file only, and the list it sets is searched even with a `+nosearch` there.

`+domain=name`
: Set the search list to contain the single domain `name` and enable search processing.

`+ndots=N`
: Set the threshold for the number of dots that must appear in a domain name for it to be considered absolute before search domain appending takes place.

`+[no]idn`
: Toggle Internationalized Domain Names (IDN) processing for both input and output simultaneously.

`+[no]idnin`, `+[no]idnout`
: Independently control IDN conversion for input query domain names (Punycode encoding via `libidn2`) and output response domain names (Unicode decoding).
  The conversion is dig 9.20's, byte for byte: a name that is all ASCII is sent as typed (its case and its `xn--` labels are kept); otherwise IDNA2008 with the UTS #46 non-transitional mapping, and when the first problem libidn2 finds is a code point IDNA2008 does not allow (RFC 5892), the whole name again with the transitional mapping (`☃.example` → `xn--n3h.example`, `straße.☃.example` → `strasse.xn--n3h.example`, while `straße.example` → `xn--strae-oqa.example`). A name with no IDNA2008 form (a misplaced hyphen or joiner, the bidi rule of RFC 5893, a label over 63 octets) is sent as its UTF-8 octets, with `;; IDN conversion failed: <reason>` on standard error.  On Windows `dag` reads its arguments as UTF-8 (from the UTF-16 command line), as dig reads them in a UTF-8 locale, and a name is converted from UTF-8 only (no second try in the ANSI code page).

---

## EDNS0 EXTENSIONS

Queries carry an EDNS0 OPT record and a client cookie by default (like `dig`). UPDATE and NOTIFY messages get an OPT record only when one of the options in this section is given.

`+[no]edns[=N]`
: Send an OPT pseudo-RR (on by default); `+edns=N` sets the EDNS version to `N` (default: 0). `+noedns` sends no OPT record.

`+bufsize=N`
: Set the advertised EDNS0 UDP buffer size, 0–65535 (default: 1232 bytes, compliant with DNS Flag Day recommendations). Enables EDNS.

`+[no]dnssec`, `+[no]do`
: Set the **DO (DNSSEC OK)** bit in the EDNS0 OPT record, requesting DNSSEC RRs (RRSIG, NSEC, NSEC3, DS) from the authoritative server.

`+[no]keepalive`
: Send the **EDNS TCP Keepalive (RFC 7828)** option (Option Code 11) in the OPT pseudo-RR. Like `dig` 9.20, the option is also sent over UDP, although RFC 7828 §3.2.1 says clients MUST NOT include it in UDP queries (`dag` follows `dig` here). A received value is printed as `; TCP-KEEPALIVE: 10.0 secs` (units of 100 ms).

`+[no]expire`
: Send the **EDNS EXPIRE (RFC 7314)** option (Option Code 9) in the query. A returned value is printed like `dig`: `; EXPIRE: 1209600 (2 weeks)` (in YAML `EXPIRE: 1209600 # 2 weeks`).

`+[no]cookie[=hex]`
: Send the **DNS Cookie (RFC 7873 / RFC 9018)** option. Sent by default with a random 8-byte client cookie (like `dig`); `+nocookie` turns it off. If `hex` is supplied, sets the client (8 bytes) or client+server cookie value.

`+[no]badcookie`
: When a cookie was sent and the server returns `BADCOOKIE`, retry with the returned Server Cookie (`;; BADCOOKIE, retrying.`) and, if that is answered with `BADCOOKIE` again, over TCP (`;; BADCOOKIE, retrying in TCP mode.`), as RFC 7873 §5.3 and `dig` do. Enabled by default.

`+[no]showbadcookie`
: Print the `BADCOOKIE` answer (banner, message and statistics, like `dig`) before retrying.

`+subnet=addr[/prefix]`
: Send the **EDNS Client Subnet (ECS)** option (RFC 7871) with the specified IPv4 or IPv6 network prefix (e.g., `+subnet=192.0.2.0/24` or `+subnet=2001:db8::/56`). Specifying `+subnet=0` (or `0/0`, `0.0.0.0/0`, `::/0`) sends an empty source address with prefix length 0 to signal privacy preference. `+nosubnet` removes the option.

`+[no]nsid`
: Request the **Name Server Identifier (NSID)** option (RFC 5001).

`+padding[=N]`, `+nopadding`
: Add the EDNS(0) Padding option (RFC 7830) so that the query size becomes a multiple of the block size `N` (default: 468, the RFC 8467 recommendation). The expected TSIG record is taken into account when TSIG is used. Like `dig`, `+qr` shows this option as `; PADDING:` without its length; a padding option received from the server is shown as `; PADDING: (N bytes)`.

`+[no]mqtype=TYPE[,TYPE...]`
: Send the **Multiple QTYPE (RFC 10029)** EDNS option (Option Code 20), requesting multiple resource record types (e.g., `+mqtype=A,AAAA,HTTPS`) in a single query transaction. Up to 16 types; `+nomqtype` removes the option.

`+ednsopt=code[:hex]`
: Specify a custom EDNS option code (0–65535, or one of `dig`'s names: `NSID`, `DAU`, `DHU`, `N3U`, `ECS`, `EXPIRE`, `COOKIE`, `KEEPALIVE`, `PADDING`, `CHAIN`, `KEY-TAG`, `EDE`, ...) and optional payload encoded in hexadecimal string. Up to 8 `+ednsopt` parameters can be supplied.

`+noednsopt`
: Clear all configured custom EDNS options.

`+ednsflags=N`, `+[no]ednsflags`
: Set or reset the raw 16-bit EDNS Z-flags in the OPT record. `+ednsflags=N` sets the flag bits to `N`, while `+ednsflags` (without `=`) or `+noednsflags` resets the flags to `0`.

`+[no]coflag`, `+[no]co`
: Set the **Compact Answers OK (CO)** flag in the OPT record to signal support for Compact Denial of Existence.

`+[no]deflag`
: Set the **Delegation Extensions (DE)** flag in the OPT record (draft-ietf-dnsop-delext): the client knows the Delegation Types, of which `DELEG` is the first. A server that knows them then refers with `DELEG` records instead of `NS`, and answers a question for `DELEG` itself at a delegation. `dig` 9.20 has no such option, and its `+de` is `+defname`: the shortest form here is `+defl`. With `+trace`, `dag` follows the `DELEG` records of each referral (draft-ietf-deleg section 5.1.2): the addresses in them, the names of `server-name`, and the `DELEGPARAM` records of `include-delegparam`, at most 12 names for one referral; without `+deflag`, `+trace` follows `NS` as before. `+trace2` always follows `NS`.

`+[no]ednsnegotiation`
: Enable EDNS version negotiation fallback if a server returns `BADVERS`.

`+[no]showbadvers`
: Display diagnostic output when EDNS version negotiation is triggered.

---

## TSIG TRANSACTION SECURITY

`dag` supports TSIG (RFC 8945) transaction signatures to authenticate requests (such as AXFR, IXFR, Dynamic Updates, and NOTIFY) against authoritative servers.

`-y [hmac:]name:secret`
: Set TSIG key inline. `hmac` specifies the HMAC algorithm:
  - `hmac-md5`
  - `hmac-sha1`
  - `hmac-sha224`
  - `hmac-sha256` (default)
  - `hmac-sha384`
  - `hmac-sha512`
  `name` is the TSIG key identity; `secret` is the base64-encoded secret. Without a name and a secret (`-y x`) `dag` prints its usage and ends with status 1 before any query, as in `dig`.

`+tsig=[hmac:]name:secret`
: Query-option equivalent of `-y`.

`-k keyfile`
: Read TSIG key definition or BIND SIG(0) private key from file. `dag` automatically determines the key type:
  - **TSIG (Shared Secret)**: Standard BIND-style key file (e.g., generated by `tsig-keygen`):
    ```
    key "tsig-key.example.com" {
        algorithm hmac-sha256;
        secret "6p9y...==";
    };
    ```
  - **SIG(0) (Public-Key / DNSSEC Private Key)**: BIND `dnssec-keygen` generated `.private` file (e.g., `Kexample.com.+013+12345.private`). When a file starting with `Private-key-format:` is passed, `dag` automatically switches to SIG(0) signing, deriving the signer domain name, algorithm, and key tag from the file and filename without needing extra flags, matching BIND `dig` behavior. An RSA key (algorithm 8) of more than 4096 bits is refused with `error: the RSA modulus is longer than 4096 bits`; it is never cut to 4096 bits (a cut modulus is another key).

**TSIG with `+trace`, `+nssearch` and `+trace2` (intentional difference from `dig`).** Every response to a signed query is verified (RFC 8945 §5.3.2) and a failure is reported with the `dig` line (`;; Couldn't verify signature: ...`). `dig` 9.20 then goes on and follows the referral of that response. `dag` shows the response but takes nothing from it: `+trace` stops with `;; TSIG verification failed, not following the referral; stopping trace.`, `+nssearch` with `;; TSIG verification failed, not using the NS records of <name>` (exit status 1), the NS address lookups of `+trace` through `@server` drop the addresses of a reply that does not verify, and the `+trace2` priming query to `@server` fails (`;; priming query to <addr> failed: TSIG verification failed`). A path traced through a response that does not verify would be only the claim of whoever could send it. With every response verified the output is the same as `dig`'s.

`+fuzztime[=timestamp]`
: Manually override the TSIG or SIG(0) signing time (seconds since Unix epoch) to test clock skew tolerances and replay attack defenses. Default timestamp if `+fuzztime` is passed without argument is `1646972129`. `+nofuzztime` restores current system clock.

---

## SIG(0) TRANSACTION SECURITY (RFC 2931 / RFC 3007)

`dag` supports client-side SIG(0) asymmetric key transaction signatures (RFC 2931 / RFC 3007) for authenticating Dynamic DNS UPDATE and query requests using public-key cryptography (RSA, ECDSA P-256/P-384, Ed25519, ML-DSA-44). Server-side verification in KariDNS is out of scope.

`+sig0-pkey=file`
: Specify the private key file in PKCS#8 / traditional PEM format (`.key` or `.pem`) or BIND DNSSEC private key format (`.private`). The key algorithm is auto-detected (supporting RSA, ECDSA P-256, ECDSA P-384, Ed25519, and ML-DSA-44). Setting this option automatically enables SIG(0) signing.

`+sig0-name=name`
: Specify the signer's domain name (identity of the KEY RR), e.g., `update-key.example.com.`. Required when using PEM keys; automatically extracted when using BIND `-k` / `.private` keys.

`+sig0-alg=N`
: Override the algorithm number (e.g., 8 for RSASHA256, 13 for ECDSAP256SHA256, 14 for ECDSAP384SHA384, 15 for ED25519, 18 for MLDSA44). If omitted, `dag` automatically determines the algorithm from the loaded private key.

> **ML-DSA-44 (algorithm 18, `MLDSA44`)** follows [draft-westerbaan-dnssec-mldsa](https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/): the KEY/DNSKEY public key is the bare 1312-octet FIPS 204 encoding and the signature the bare 2420-octet pure ML-DSA signature with an empty context string. It needs `dag` built against OpenSSL 3.5 or later. A BIND `.private` file carries the key in `PrivateKey:` as either the 32-octet seed or the 2560-octet expanded private key; a PEM file is read as is (e.g. `openssl genpkey -algorithm ML-DSA-44`). A message with a 2.4 KB signature exceeds the usual UDP payload sizes, so use `+tcp` for signed UPDATEs. The draft defines the use of ML-DSA-44 in DNSSEC (DS, DNSKEY, RRSIG) only; its IANA entry says "no determination" for transaction security. SIG(0) here reuses the DNSSEC algorithm number 18, as it does for every other algorithm.

> **ECDSA P-384 (algorithm 14, `ECDSAP384SHA384`)** follows RFC 6605 §4: the KEY public key is the 96 octets `X | Y` (48 octets each, big-endian, zero-padded) and the signature is the 96 octets `r | s` (48 octets each, zero-padded) over a SHA-384 digest. A P-384 key labelled with another algorithm number, or another EC key labelled 13 or 14, is refused.

`+sig0-keytag=N`
: Override the 16-bit key tag (0–65535). If omitted, `dag` automatically computes the key tag from the public key using RFC 4034 Appendix B and standard KEY RR wire formatting.

`+[no]sig0`
: Toggle SIG(0) transaction signing. Automatically enabled when `+sig0-pkey` or a BIND `.private` key via `-k` is provided. `+nosig0` disables SIG(0) signing.

> [!NOTE]
> TSIG (`-y`, `+tsig`, or `-k <tsig_file>`) and SIG(0) (`+sig0-pkey`, `+sig0`, or `-k <private_file>`) are mutually exclusive per transaction. `+fuzztime` controls the signature inception and expiration timestamps for testing.

---

## DYNAMIC DNS UPDATE (RFC 2136)

`dag` can formulate and send Dynamic DNS UPDATE requests (`OPCODE=5`), supporting record additions, deletions, and prerequisite evaluations. The query name is used as the zone name. Up to 16 update operations and 16 prerequisites can be given per message. The header bits between Opcode and RCODE are Z in an UPDATE message (RFC 2136 §2.2), so RD and AD are sent as 0 unless `+rec` or `+adflag` is given explicitly.

### Update Operations

`--update-add <RR>`
: Add a resource record to the zone. Format: `"<name> <ttl> [class] <type> <rdata>"`
  ```sh
  dag example.com @127.0.0.1 -k update.key --update-add "web.example.com 300 IN A 192.0.2.10"
  ```

`--update-del <name> [type]`
: Delete all records for `<name>`, or delete all records of `<type>` on `<name>`.
  ```sh
  dag example.com @127.0.0.1 -k update.key --update-del "oldhost.example.com A"
  ```

`--update-del-exact <RR>`
: Delete a specific resource record matching full RDATA.
  ```sh
  dag example.com @127.0.0.1 -k update.key --update-del-exact "web.example.com 0 IN A 192.0.2.10"
  ```

The RDATA of `--update-add`, `--update-del-exact` and `--prereq-yxrrset` may be written in the generic form of RFC 3597 §5, `\# <length> <hex>`, for unknown types and for known ones (the length must equal the number of octets, and for a known type the octets must be valid RDATA for it). The hex digits may be split into blank-separated tokens; an operand may have up to 65543 tokens, and a larger one is an error (nothing is truncated silently). This is how a record that the presentation format cannot show is sent, for example a zero-length unknown-type RR or a `TXT` string with a NUL octet:
```sh
dag example.com @127.0.0.1 -k update.key --update-add 'x.example.com 300 IN TYPE65534 \# 0'
dag example.com @127.0.0.1 -k update.key --update-add 'x.example.com 300 IN TXT \# 4 03610062'
```

### Prerequisites

`--prereq-yxdomain <name>`
: Prerequisite: Domain `<name>` must exist (at least one RR of any type).

`--prereq-nxdomain <name>`
: Prerequisite: Domain `<name>` must NOT exist.

`--prereq-yxrrset <name> <type> [rdata]`
: Prerequisite: RRset of `<type>` on `<name>` must exist (optionally matching exact `<rdata>`).

`--prereq-nxrrset <name> <type>`
: Prerequisite: RRset of `<type>` on `<name>` must NOT exist.

`--prereq=<kind:name[:type][:rdata]>`
: Alternative colon-delimited format for specifying prerequisites (e.g., `--prereq=nxdomain:host.example.com` or `--prereq=yxrrset:host.example.com:A:192.0.2.1`).

---

## PROTOCOL ANOMALY GENERATOR & FUZZING (`--break`)

> [!WARNING]
> **Intended for Local Testing & Security Audits Only**
> Do not execute `--break` anomaly tests against external or production public DNS servers without explicit authorization.

> [!NOTE]
> Only one *structural* `--break` mutation (e.g. `compression-loop`, `compression-forward`, `label-too-long`, `reserved-length-bits`, `oversized-qname`, `truncated-question`, `notify-no-question`) can be active per query. If multiple structural breaks are specified, only the first one is applied and subsequent ones are ignored with a warning. Transport/header flags can be combined freely.

`dag` provides built-in packet mutators to test server resilience against protocol edge cases, malformed wire formats, and parser exploits.

### Mutation Kinds (`--break <kind>[=<param>]`)

| Mutation Kind | Description | Tested Vulnerability / Spec |
| :--- | :--- | :--- |
| `compression-loop` | Generates a self-referencing DNS compression pointer (`0xC00C -> 0xC00C`). | Infinite pointer recursion / CPU DoS |
| `compression-forward` | Compression pointer targeting an unread forward offset in the packet. | Out-of-bounds read / illegal pointer |
| `label-too-long[=N]` | Sets a domain label length byte to `N` (`63 < N < 192`, default: 100). | Buffer overflow (> 63 octet RFC limit) |
| `reserved-length-bits` | Sets label length byte to `0x40` (unallocated RFC 1035 bit pattern). | Parser crash on unassigned label types |
| `oversized-qname` | Builds a QNAME exceeding 255 total octets using chained subdomains. | Domain name buffer overflow |
| `qdcount=N` | Overrides header `QDCOUNT` with `N` (e.g., `qdcount=2` without second question). | Question section out-of-bounds reading |
| `truncated-question` | Truncates the wire packet abruptly in the middle of a label or type field. | Premature EOF parsing panic |
| `opt-rdlen=N` | Overstates OPT record `RDLENGTH` (e.g., 500 bytes when actual payload is small). | EDNS0 RDATA boundary overrun |
| `arcount=N` | Overrides header `ARCOUNT` to indicate non-existent additional records. | Additional record array indexing errors |
| `opcode=N` | Overrides the header `OPCODE` with `N` (e.g. an unassigned value such as 15). | Unhandled Opcode crash / state machine |
| `qr-bit` | Sets the `QR` bit to 1 on an outgoing query (sending a response as a query). | Server reflection / loop amplification |
| `notify-no-question` | Sends `OPCODE=4` (NOTIFY) with `QDCOUNT=0`. | RFC 1996 missing zone question panic |
| `too-short[=N]` | Sends only the first `N` bytes of the message (default: 3). | Short packet header read violation |
| `short-header[=N]` | Alias for `too-short[=N]`. | (same as `too-short`) |
| `tcp-length-overclaim[=N]` | (*TCP only*) Prefixes a 2-byte TCP length `N` bytes larger than sent data (default: `N=10`). | TCP frame starvation / hanging worker |
| `tcp-zero-length` | (*TCP only*) Sends a 2-byte TCP length prefix of `0`. | Zero-length packet hang or memory leak |
| `tcp-idle-hold[=SEC]` | (*TCP only*) Sends only the length prefix, holds the connection for up to `SEC` seconds (default: `SEC=20`) and reports when/if the server disconnects. | Slowloris / connection pool exhaustion |
| `update-meta-type[=N]` | (*UPDATE only*) Injects a meta-type RR of type `N` (default: 41 = OPT) into the Update Section. | Meta-RR validation in dynamic updates |

The TCP-only kinds require `+tcp` (or `--tcp`).

### Automated Batch Fuzzing

`--break all`, `--test-all`
: Sequentially executes the predefined set of built-in anomaly test cases against the target server (each with a 1-second timeout and a single try), printing the response status or timeout for each test case.

`--hex=<hexstring>`
: Directly transmits the raw hexadecimal byte stream as a DNS packet without validation or reconstruction.

---

## MULTI-SERVER QUERY & CONSISTENCY COMPARISON (`+allcompare`, `+ldnsz`)

`dag` allows querying multiple nameservers in parallel or sequentially within a single invocation.

### Multi-Server Target Syntax

Multiple servers are specified via a comma-separated list after `@`:
```sh
dag example.com A @192.0.2.1,198.51.100.1,203.0.113.1:5353,[2001:db8::53]
```

### Response Equivalence Comparison (`+allcompare`)

When more than one response to the same question is collected (several servers, or a UDP answer followed by a TCP retry), `dag` prints a comparison summary after the individual answers. Each response is compared with the base response, the first complete (non-truncated) response to the same question (QNAME, QTYPE, QCLASS) and, for zone transfers, the same message number. The summary is not printed for `+trace`, `+trace2` and `+nssearch`, whose responses answer different questions (BIND `dig` prints no such table either), nor with `+yaml`; `+ldnsz` still produces the trace viewer URL for them. For one server `+short`, `+nocomments` and `+noall` (without a later `+comments`) leave it out, as `dig` prints none: `+short` and `+noall +answer` print the data and nothing else, also after a TCP retry. After the answers of a list of servers (`@a,b`) it follows with these options too, since the list is asked for to be compared. The messages of a zone transfer are one response: an AXFR or IXFR from one server has no summary, however many messages it takes (`dig` prints none either).

- `[BASE]`: The reference response.
- `MATCH_EXACT`: Binary byte-for-byte match (excluding the 16-bit Query ID).
- `MATCH_SEMANTIC`: Same RCODE, and the same set of resource records in the answer, authority and additional sections, regardless of record order. By default TTLs are ignored.
- `[DIFF]`: Different RCODE or a different record set.

`+allcompare` makes the semantic comparison stricter: TTLs are included in the record hash (column `SEM_HASH(+TTL)`), so records that differ only in their TTL are reported as `[DIFF]`.

```text
;; === MULTI-SERVER COMPARISON SUMMARY ===
SERVER             | PROTO | RCODE   | ANS | AUT | ADD | SEM_HASH   | TIME   | MATCH STATUS
-------------------+-------+---------+-----+-----+-----+------------+--------+------------------------
192.0.2.1          | UDP   | NOERROR |   1 |   0 |   1 | 0x5A3C19E2 |   12ms | [BASE]
198.51.100.1       | UDP   | NOERROR |   1 |   0 |   1 | 0x5A3C19E2 |   18ms | MATCH_SEMANTIC
203.0.113.1#5353   | UDP   | NOERROR |   1 |   0 |   1 | 0x5A3C19E2 |   15ms | MATCH_EXACT
-------------------+-------+---------+-----+-----+-----+------------+--------+------------------------
```

> **Note on TC (Truncation) Retries:**
> When a query triggers automatic TCP retry due to a truncated UDP response (`TC=1`), `dag` intentionally displays both the UDP response and the TCP retry, and records them as separate rows (`UDP`, then `TCP`) in the summary table. This allows users to explicitly observe and diagnose the transport fallback process (`dig` prints only the TCP answer). Without comments (`+short`, `+nocomments`, `+noall`) the truncated answer is not printed, as in `dig`, since nothing would set its records apart from those of the TCP answer; the line `;; Truncated, retrying in TCP mode.` is left out too. With `+short`, when the TCP retry fails too, the error is printed and the exit status is 9 (`+ignore` prints the UDP answer and does not retry). The truncated response is never the base: the TCP answer is `[BASE]` and the UDP row is compared with it. With `+ldnsz`, the diff URL carries both messages (UDP first), so the truncated and the complete response can be compared side by side.

### LDNSZ Web Inspection URLs (`+ldnsz`)

When `+ldnsz` is supplied:
- **Single Server**: Generates a web inspector URL on `https://ldns.jp/#dnsz=<payload>`, allowing detailed GUI analysis of wire-format packets.
- **Multiple Servers**: Generates a diff URL on `https://ldns.jp/diff/#c=<payload1>,<payload2>`, allowing visual side-by-side binary comparison.
- **`+trace`**: Generates a trace viewer URL on `https://ldns.jp/trace/#c=<payload1>,<payload2>,...` (one payload per delegation hop, same encoding as the diff URL), allowing the delegation path to be inspected step by step.

---

## DISPLAY & FORMATTING OPTIONS

`+[no]short`
: Provide a terse, machine-readable answer containing only the RDATA of the ANSWER section.

`+[no]multiline`, `+[no]multi`
: Print records (such as SOA, DNSKEY, RRSIG, and HTTPS) in human-readable multi-line format with field descriptions and structured comments. Short form (`+[no]multi`) is also supported.

`+[no]yaml`
: Output the parsed DNS messages in the YAML format of `dig +yaml`. The display options apply as in `dig`: `+noall`, `+[no]question`, `+[no]answer`, ... select the sections, `+nocomments` drops `OPT_PSEUDOSECTION`, `+qr` prints the query as `RECURSIVE_QUERY` (or `AUTH_QUERY` with `+norec`), and `query_time`/`response_time` carry the real send and receive times (milliseconds). A TSIG or SIG(0) record is shown as `TSIG_PSEUDOSECTION` / `SIG0_PSEUDOSECTION`.

`+[no]ttlunits`
: Display TTL values using human-friendly time unit suffixes (`s`, `m`, `h`, `d`, `w`). Implies `+ttlid`.

`+[no]class`
: Toggle display of the CLASS field in record listings.

`+[no]ttlid`
: Toggle display of the TTL field in record listings.

`+[no]unknownformat`
: Format all record RDATA using RFC 3597 unknown record presentation format (`\# <length> <hex>`).

`+[no]crypto`
: Toggle display of raw cryptographic key data in DNSKEY, DS, and RRSIG records. When disabled, keys are displayed as `[ key id = ... ]` or `[omitted]`.

`+[no]rrcomments`
: Display explanatory inline comments for DNSSEC records (e.g., Key Tag, algorithm name). As in `dig`, `+multiline` turns them on unless `+norrcomments` is given: `) ; KSK; alg = ECDSAP256SHA256 ; key id = 23534` for DNSKEY/CDNSKEY, `); alg = ... ; key id = N` for KEY/RKEY, and the SOA field comments. The algorithm is BIND's name of it (`NSEC3DSA`, `ECCGOST`, `INDIRECT`, else the number), for 253 the name at the start of the key and for 254 its OID (RFC 4034 appendix A.1.1; OpenSSL's name of a known OID); a revoked KSK is `; revoked KSK;`; the key id is the one `dig` prints, the sum of RFC 4034 appendix B for every algorithm (also for 1, RSAMD5, whose key tag is computed by appendix B.1). With `+nocrypto` the key is replaced by `[key id = N]` at its place (in `+multiline` too, followed by the comment).

`+[no]comments`
: Toggle display of comment banners (;; ->>HEADER<<-, opcode, status, flags).

`+[no]cmd`
: Toggle printing of the initial command-line version banner.

`+[no]stats`
: Toggle printing of query statistics (query time, server IP, timestamp, message size).

`+[no]question`, `+[no]answer`, `+[no]authority`, `+[no]additional`
: Individually toggle display of the respective DNS packet sections.

`+[no]all`
: Turn all display flags (sections, comments, statistics, command banner and the hex dumps) on (`+all`) or off (`+noall`).

`+[no]qr`
: Print the outgoing query before transmitting. As in `dig`, the display options apply to it, a TSIG record is shown as `;; TSIG PSEUDOSECTION:`, `;; QUERY SIZE` belongs to `+stats`, and zone transfer queries are shown as plain records.

`+[no]identify`
: When `+short` is enabled, display the responding server IP and port alongside the answer.

`+[no]idn`
: Enable or disable Internationalized Domain Name (IDN) Punycode conversion.

`+[no]onesoa`
: Print only the initial SOA record during AXFR transfers instead of both starting and ending SOAs.

`+[no]expandaaaa`
: Display IPv6 AAAA record addresses in fully expanded 8-group notation (e.g. `2001:0db8:0000:0000:...`) instead of compressed notation.

`+[no]split=N`
: Split long base64 and hex strings into chunks of `N` characters, rounded up to a multiple of 4 (default: 56; 44 in multiline mode). `+nosplit` or `+split=0` disables splitting.

`+[no]besteffort`
: Accepted for `dig` compatibility. Like `dig` 9.20, `dag` prints malformed responses with or without it (see [Malformed Responses](#malformed-responses)).

`+[no]showsearch`
: Print every lookup of search list processing, including the `NXDOMAIN` answers that make `dag` try the next candidate (implies `+search`).

`+[no]hexdump`
: Show (default) or suppress the hex dumps of both the outgoing query and the incoming response.

`+[no]hexdump-query`
: Show or suppress the hex dump of the outgoing query only.

`+[no]hexdump-response`
: Show or suppress the hex dump of the incoming response only. It also controls the dump of a discarded response (see "Default Lookup Behavior").

---

### dig-compatible message presentation

- Records and question lines are laid out like `dig` 9.20: each field starts at a fixed column and is reached with tabs (tab width 8) and spaces, or a single space when the previous field already passed the column (BIND `masterdump.c`). The columns of TTL, class, type and RDATA are 24/32/40/48, 24/24/32/40 with `+nottlid` or `+noclass`, and 24/24/24/32 with `+multiline` or with both `+nottlid` and `+noclass`; the question line has no TTL and always shows the class. Continuation lines of `+multiline` RDATA are indented to the RDATA column (four tabs). Scripts that split the output should split on white space, not on single spaces.
- Type 128 (RFC 9824 `NXNAME`) is printed as `NXNAME` (also in NSEC type bit maps); `dig` 9.20 has no mnemonic for it and prints `TYPE128`, which is still accepted as input. An intentional difference from `dig`.
- Names are printed in presentation format like `dig`: besides `.` and `\`, the characters `"` `(` `)` `;` `@` `$` are escaped (`c\(p.example.`), and octets outside 0x21-0x7E as `\DDD`, in every format (normal, `+short`, `+yaml`).
- EDNS options appear in the order received: `NSID: 6b 61 ("ka")`, `CLIENT-SUBNET: 192.0.2.0/24/0`, `COOKIE: ... (good|bad|echoed)` (no status when no cookie was sent), `EXPIRE: N (duration)`, `TCP-KEEPALIVE: 10.0 secs`, `PADDING: (N bytes)`, `EDE: 18 (Prohibited): (text)` (codes above 24 by number only), and unknown options as `OPT=65001: de ad ("..")`. `dag` sends its own options in `dig`'s order (NSID, CLIENT-SUBNET, COOKIE, EXPIRE, TCP-KEEPALIVE, `+ednsopt`, PADDING).
- RCODE names follow `dig`: the extended RCODE 16 is `BADVERS`, 11-15 are `RESERVEDn`, other unnamed values `?N`; the TSIG Error field uses `BADSIG`, `BADKEY`, `BADTIME`, ... An unassigned opcode is `RESERVEDn`.
- Signature verification failures read like `dig`: `;; Couldn't verify signature: tsig indicates error` (the server set the TSIG Error), `tsig verify failure` (MAC or key mismatch), `clocks are unsynchronized`, `expected a TSIG or SIG(0)`.
- Zone transfers are printed as records only, without the header and the question of each message; `+comments` and `+question` show these, before the first name or behind the type, and `+all` behind the type, as in `dig`; an error answer prints its records (for example the TSIG) and `; Transfer failed.` without statistics. AXFR/IXFR queries are sent with RD=0, as `dig` does.
- A zone transfer is whole only with its last SOA. One that is cut before (the connection ends or is reset, half a message, nothing more within the time limit) prints the records that came, then `;; communications error to ADDR#PORT: end of file` (`connection reset`, `timed out`) and `;; no servers could be reached`, and the exit status is 9 (`+yaml`: a `- type: DIG_ERROR` document), as in `dig`. With `+tries=N` the transfer is asked for again from its beginning, up to N times, and the records are printed again. Once records have come, a transfer that is cut is not looked for at the next address of a name with several (`dig` 9.20.31 asks it): two transfers in one output, perhaps of two versions of the zone, are no zone. Each message has `+time` for itself (see `+timeout`); there is no limit on the messages or on the whole transfer. Over DNS over HTTPS the one answer has to hold the whole zone. A transfer that the server refuses or ends with an answer without records (`; Transfer failed.`), or that does not begin with an SOA (`; Transfer failed.  Didn't start with SOA answer.`), or that ends at a message that cannot be read (`;; Got bad packet: ...`), is too short or has another question, has the exit status 0, and so has one whose TSIG is wrong or missing (`;; Couldn't verify signature: ...`, `;; WARNING -- Some TSIG could not be validated`), as in `dig`: a script has to look at these lines. With `+yaml` `dig` says nothing in the last cases; `dag` says it on standard error.
- An empty line precedes the command banner, the first section after the OPT pseudosection has no empty line before it, and an empty line follows the statistics, as in `dig`. `;; WHEN:` uses a zero-padded day (`Tue Oct 06 ...`).

### Malformed Responses

`dag` parses responses with the same outcome as `dig` 9.20 (BIND `dns_message_parse()`), whether or not `+besteffort` is given:

- An answer shorter than the 12-octet header, with the wrong ID or opcode, or whose question differs from the one sent is reported (`;; Warning: short (< header size) message received`, `;; Warning: ID mismatch: expected ID N, got M`, `;; Warning: Opcode mismatch: expected QUERY, got STATUS`, `;; ;; Question section mismatch: got NAME/TYPE/CLASS`) and ignored; `dag` keeps waiting for the right answer until the timeout (RFC 5452 §9.1). Each timed-out attempt prints `;; communications error to ADDR#PORT: timed out`. An answer without the QR bit is accepted with `;; Warning: query response not set`.
- Over TCP `dag` does not wait for another answer, like `dig`: an answer shorter than the header or with the wrong ID ends the lookup with `;; ERROR: short (< header size) message` or `;; ERROR: ID mismatch: expected ID N, got M`, and a question mismatch ends it after the warning; nothing else is printed and the exit code is 0. An answer with another opcode is reported and `dag` reads the next message on the same connection; if the server closes it, `;; communications error to ADDR#PORT: end of file` counts as a failed attempt.
- With `+short` the same parse warnings and "Got bad packet" dumps are printed, followed by the records that parsed. With `+yaml` no `;;` line is printed to standard output (`;; Couldn't verify signature: ...` and what ended a zone transfer early go to standard error; `dig` leaves them out): a message that cannot be parsed prints nothing, a malformed message shows only the records (and the OPT pseudo-RR) that parsed, and a lookup that gets no usable answer prints a `- type: DIG_ERROR` document. The YAML `type` is `RECURSIVE_RESPONSE` only when both RD and RA are set, a set Z bit is shown as `MBZ: 0x4`, and an unnamed RCODE as its number.
- A name whose compression pointer does not point backwards (loops, forward pointers; RFC 1035 §4.1.4), a name that needs more compression pointers than BIND 9.20.30 follows (CVE-2026-19630: more than 2 in a row that point at pointers, more than 128 for one name, more than 4 per octet of the message over all its names), a label of type 01 or 10, or a name longer than 255 octets makes the message unusable: `dag` prints `;; Got bad packet: bad compression pointer` (`bad label type`, `name too long`), the size and a dump in `dig`'s format, and nothing else.
- Running out of data, or RDATA that does not fit its type (A/AAAA length, names in NS/CNAME/MX/SOA/SRV/..., TXT strings, SVCB parameters, OPT options), ends the parse at that record: `;; Warning: Message parser reports malformed message packet.`, the records before it, and `;; WARNING: Message has N extra bytes at end` counted from the start of the bad RDATA.
- KEY, DNSKEY, CDNSKEY, RKEY, RRSIG and SIG are read as BIND 9.20 reads them: a key or signature of algorithm 253 that does not start with an uncompressed name is `;; Got bad packet: bad label type` (`disallowed (by application policy)` for a compression pointer, `name too long`), of 254 that does not start with a length octet and an OID of that length (RFC 4034 appendix A.1.1) is `;; Got bad packet: FORMERR`, and so are an RRSIG without a signature, an RRSIG whose signer has more labels than its Labels field (a compressed signer is followed, as every name of a message), an RKEY with flags; a KEY of the no-key flags with a key is `extra input data`; a name of such an area that does not end, a DNSKEY / KEY without a key and a SIG without a signature are malformed (as above).
- The RDATA of the other types is read as BIND 9.20 `dns_rdata_fromwire()` reads it, with its outcome: running out of data is malformed (a DS, CDS, TA or DLV digest shorter than its SHA-1 / SHA-256 / SHA-384 size, a ZONEMD shorter than 18 octets or than its SHA-384 / SHA-512 digest, a TLSA shorter than 4 octets, an IPSECKEY without its key, an empty OPENPGPKEY, DHCID, NSAP, ...); octets after what the type reads are `;; Got bad packet: extra input data` (a digest longer than its size, an A of 5 octets, an octet after the name of an NS or the numbers of an SOA, a third HINFO string); `FORMERR` for an SSHFP fingerprint of the wrong size, NSEC3 / NSEC3PARAM fields (SHA-1 hash not 20 octets, another hash not 1-39 octets) and NSEC, NSEC3 and CSYNC type bit maps (order, 1-32 octets, no zero last octet, NSEC not empty), CAA, HIP, AMTRELAY, A6, X25, ATMA, WKS, EUI48 / EUI64 / NID / L32 / L64 of another size and SVCB / HTTPS parameters (key order, `mandatory`, `alpn`, `no-default-alpn`, `port`, the hints, `dohpath`); `out of range` for APL, LOC and A6 values, `not implemented` for an IPSECKEY gateway type above 3, `bad bitmap` for NXT, `syntax error` for a NAPTR regexp that BIND's `txt_valid_regex()` refuses, and `bad owner name (check-names)` for an NSEC3 whose owner does not start with a base32hex label. An RRSIG that covers type 0 or a meta type makes the message malformed. Names in the RDATA may be compressed (BIND reads every name of a message so).
- A second OPT record, an OPT outside the ADDITIONAL section, more than one question, or a record whose class differs from the question's is reported as malformed, and the message is still shown (stray OPT records as `. 0 CLASS4096 OPT`). A response without a question prints `;; missing question section`.
- Data after the last record only produces the "extra bytes" warning.

## MULTIPLE QUERIES & BATCH PROCESSING

`dag` allows specifying multiple query tuples on a single command line:

```sh
dag +qr example.com A @192.0.2.53 +subnet=192.0.2.0/24 -x 192.0.2.1 @198.51.100.53 +noqr
```

In this mode:
- The whole command line is read before anything is sent, and so is a line of a batch file, as in `dig`: when one argument cannot be read (an unknown option, a `-b` that is no address), none of its queries goes out.
- Only a name (also `-q`, `-x`, `--hex`) starts a query. A type, class, `+option` or `@server` belongs to the name before it.
- What precedes the first name acts as **global defaults**.
- Query-specific options override the global options for that particular query.
- Options like `+cmd` and `+short` maintain global effect across all queries.
- As in `dig`, the `; <<>> dag <<>>` banner is printed once, for the first query.

### Options that hold for every query

`-4`, `-6`, `-b`, `-p`, `-y`, `-k` and `-f` are not options of one query, wherever they stand (they are global variables in `dig`): the last one wins, also for the queries before it (`-k` wins over `-y`; `-4` with `-6` is refused). In a batch file:

- `-p`, `-4`, `-6` and `-b` of a line hold for that line and every later one. A line that asks for the other address family ends the run (`can't find IPv4/IPv6 networking`).
- Those of the **first** line hold for the queries of the command line too, and so do its `-y` and `-k`: `dig` reads that line before it asks anything.
- `-y` and `-k` on a later line have no effect (`dag` says so on standard error).
- When the command line has a query and the first line has no name, that line gives its run options and nothing is asked for it (without a query on the command line it asks `. NS`), as in `dig`.

`-f <file>` reads queries from a file, one line at a time, exactly as `dig` 9.20 does: lines starting with `#` or
`;` and empty lines are skipped only before the first query; every later line is parsed as a query line (a later
`; note` line queries `;.` and `note.`, a later empty line queries `. NS`, the default query). A line may hold
several queries, split as on the command line. Every line starts from all the
options given on the command line (transport, display, EDNS, TSIG, `@server`, ...) and the options on the
line override them (`-p`, `-4`, `-6`, `-b`, `-y`, `-k`: see above; a type or class before the first name of a line, with the TCP that `ANY` / `IXFR=N` ask for,
is that name's only), except `+[no]tcp` and `+[no]vc`, which `dig` 9.20 ignores on batch lines (the transport is the
one given on the command line); the lines run in one process, so `+keepopen` keeps the TCP/TLS/HTTPS connection open across
lines. A line with an invalid option is not sent, and the next lines are (`dig` ends there, and so does `dag` when it is the first line and the command line has a query). A value that is no number ends the run at its line, as in `dig`. The first query prints the full banner, later lines only the `; <<>> dag <<>> ...` line.
The exit status of several queries (of a batch file, and of a command line) is as in `dig`: 9 when the last one could not reach a server or its answer was cut, 0 when it did, whatever came before; any other failure (1, 10) stays.

```sh
dag @192.0.2.53 +tcp +keepopen +nohexdump -f queries.txt
```

---

## EXIT STATUS

`0`
: Successful transaction. A valid DNS response was received from the server (including `NXDOMAIN`, `REFUSED`, or other standard DNS error RCODEs).

`1`
: Usage error, invalid command-line options, DNS query formulation failure, or a name after `@` that has no address.

`8`
: Could not open batch file specified via `-f`.

`9`
: Network error or timeout. No reply was received from any target nameserver, or a zone transfer was cut before its last SOA.

`10`
: Internal execution error or out of memory.

---

## FILES

`/etc/resolv.conf`
: Default system nameserver configuration and search domains.

`${HOME}/.digrc`
: User default options applied automatically on every invocation unless `-r` is provided.

---

## EXAMPLES

### Basic Lookups
```sh
# Query A record using system resolver
dag example.com A

# Query specific nameserver on custom port
dag example.com AAAA @127.0.0.1 -p 5353

# Reverse DNS lookup
dag -x 192.0.2.53 @127.0.0.1
```

### DNSSEC & Extended Protocol Testing
```sh
# Query with DO bit, NSID, and EDNS Client Subnet
dag example.com A @127.0.0.1 +dnssec +nsid +subnet=203.0.113.0/24

# Output structured YAML with microsecond resolution
dag example.com ANY @127.0.0.1 +yaml -u

# Trace delegation hierarchy from root
dag example.com A +trace

# Resolve like a full resolver, without any local resolver
dag example.jp A +trace2

# Same, showing every query made to resolve glueless nameservers, with QNAME minimisation
dag example.jp A +trace2=verbose +qmin
```

### Multi-Server Comparison & LDNSZ Integration
```sh
# Compare answers across three servers (TTLs included)
dag example.com A @192.0.2.1,198.51.100.1,203.0.113.1 +allcompare

# Generate visual online diff URL
dag example.com A @192.0.2.1,198.51.100.1 +ldnsz
```

### Modern Transports (DoT / DoH / PROXYv2)
```sh
# Query via DNS over TLS (DoT)
dag example.com A @127.0.0.1 +tls +tls-ca=/etc/ssl/cert.pem

# Query via DNS over HTTPS (DoH) using GET
dag example.com A @doh.example.net +https-get

# Query via HAProxy PROXYv2 encapsulation
dag example.com A @127.0.0.1 +proxy=192.0.2.10#45000-192.0.2.1#53
```

### Zone Transfers & Updates
```sh
# Full zone transfer over TCP with TSIG
dag example.com AXFR @127.0.0.1 -k /etc/rndc.key

# Incremental zone transfer from serial 2026082301
dag example.com IXFR=2026082301 @127.0.0.1

# Dynamic DNS Update (add record with prerequisite)
dag example.com @127.0.0.1 -k /etc/rndc.key \
    --prereq-nxdomain newhost.example.com \
    --update-add "newhost.example.com 300 IN A 192.0.2.99"

# Dynamic DNS Update with SIG(0) transaction signature (RFC 3007 / RFC 2931)
dag example.com @127.0.0.1 +sig0-pkey=key.pem +sig0-name=update-key.example.com. \
    --update-add "newhost.example.com 300 IN A 192.0.2.99"
```

### Protocol Fuzzing & Anomaly Testing
```sh
# Test server compression loop handling
dag example.com A @127.0.0.1 --break compression-loop

# Test oversized label handling
dag example.com A @127.0.0.1 --break label-too-long=120

# Run complete automated anomaly fuzzing suite
dag example.com A @127.0.0.1 --test-all
```

---

## STANDARDS & RFC COMPLIANCE

`dag` strictly adheres to IETF RFC standards:

- **RFC 1034 / RFC 1035**: Domain Names — Concepts and Implementation
- **RFC 1995**: Incremental Zone Transfer in DNS (IXFR)
- **RFC 1996**: Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)
- **RFC 2136**: Dynamic Updates in the Domain Name System (DNS UPDATE)
- **RFC 2931**: DNS Request and Transaction Signatures ( SIG(0)s ) (client-side transaction signing in `dag`; server-side verification is out of scope)
- **RFC 3007**: Secure Domain Name System (DNS) Dynamic Update (client-side SIG(0) transaction signing in `dag`; server-side verification is out of scope)
- **RFC 3597**: Handling of Unknown DNS Resource Record Types
- **RFC 4033 / RFC 4034 / RFC 4035**: Resource Records for the DNS Security Extensions (DNSSEC)
- **RFC 5001**: DNS Name Server Identifier (NSID) Option
- **RFC 5936**: DNS Zone Transfer Protocol (AXFR)
- **RFC 7050**: Discovery of the IPv6 Prefix Used for IPv6 Address Synthesis (DNS64)
- **RFC 7314**: Extension Mechanisms for DNS (EDNS) EXPIRE Option
- **RFC 7766**: DNS Transport over TCP - Implementation Requirements
- **RFC 7828**: The edns-tcp-keepalive EDNS0 Option
- **RFC 7830 / RFC 8467**: The EDNS(0) Padding Option & Padding Policies
- **RFC 7858**: Specification for DNS over Transport Layer Security (DoT)
- **RFC 7871**: Client Subnet in DNS Queries (ECS)
- **RFC 7873 / RFC 9018**: Domain Name System (DNS) Cookies
- **RFC 8484**: DNS Queries over HTTPS (DoH)
- **RFC 8914**: Extended DNS Errors (EDE)
- **RFC 8945**: Secret Key Transaction Authentication for DNS (TSIG)
- **RFC 9460**: Service Binding and Parameter Specification via the DNS (SVCB / HTTPS RRs)
- **RFC 10029**: Multiple Question Types in DNS Queries (MQTYPE)

---

## SEE ALSO

- [`karidns(8)`](karidns.md) — KariDNS authoritative DNS server daemon
- [`karictl(8)`](karictl.md) — KariDNS server management and control utility
- [`karicheck(8)`](karicheck.md) — Configuration and zone file validation utility
- [`dag-replay(1)`](dag_replay.md) — Traffic replay and differential testing (`dag --replay`)
- [`dag.c`](../tools/dag/dag.c) — Source implementation of the DNS Anomaly Generator
- [`KariDNS RFC Guideline`](../KariDNS_RFC_GUIDELINE.md) — Detailed RFC compliance and design boundary document

---

## SECURITY & FUZZING

### Historical Vulnerability Fixes

- **APL (TYPE 42) afdlength Stack Buffer Overflow (CWE-121 / CWE-787)**:
  `format_rdata_for_display()` (used during `+yaml` formatting and `+allcompare` record hash calculation) copied `afdlength` bytes into a fixed `uint8_t addr[16]` buffer without upper-bound clamping. Fixed by clamping copy length: `copy_len = (afdlength > sizeof(addr)) ? sizeof(addr) : afdlength;` and emitting a diagnostic indicator `[APL afdlength=%u invalid for AFI=%u]`.
  Regression testing is automated via `tests/run_dag_apl_afdlength_overflow_test.sh` and continuous fuzzer `tests/fuzz/fuzz_dag_hash`.

- **`+trace` CNAME Tracking Stack Exhaustion via Deep Recursion (CWE-674 / CWE-789)**:
  `run_trace_query_impl()` recursively invoked itself up to `TRACE_MAX_CNAME_DEPTH` (16) times when traversing CNAME delegation chains. Each recursive frame allocated ~270 KB of stack buffers (`root_qbuf`, `root_resp`, `qbuf`, `resp` at 65,535 bytes each plus local arrays), consuming up to 4.3 MB of stack under unoptimized (`-O0`) or instrumented (ASan/TSan) builds where Tail Call Optimization (TCO) is inhibited. Fixed by converting the CNAME resolution into an iterative loop (`cname_depth` loop) and allocating the four 65 KB I/O buffers on the heap with guaranteed cleanup, reducing per-call stack usage to a single ~16 KB frame. Since then `+trace` no longer follows CNAMEs at all (it stops at the CNAME answer like BIND `dig` 9.20; chains are followed by `+trace2`, which bounds them at 16 links and detects loops).
  Regression testing is automated via `tests/run_dag_trace_deep_cname_stack_test.sh`.

### Fuzzing & Differential Test Harnesses

`make fuzz_dag_all` builds the following libFuzzer harnesses (`sh tests/run_fuzz_smoke_test.sh dag` runs a short smoke test of them):

| Target | Description | Scope |
|---|---|---|
| `fuzz_dag` (`fuzz_dag_response`) | Response parser and display | Response decoding and dig-style formatting |
| `fuzz_dag_hash` | Packet semantic hash & RDATA formatting | `calculate_packet_hashes()` → `format_rdata_for_display()` |
| `fuzz_dag_iter_classify` | `+trace2` response classification | `dag_iter_classify()`: CNAME/DNAME chains, referral and glue extraction with bailiwick checks, SOA detection |
| `fuzz_dag_replay_pcap_reader` | `--replay` PCAP frame decoder | Link-layer (Ethernet, Linux SLL / SLL2, raw, NULL, LOOP) / IP / UDP / TCP decoding |
| `fuzz_dag_replay_diff` | `--replay` differential engine | `diff_dns_responses()` |
| `fuzz_dag_tcp_reassembly` | TCP stream reassembly for PCAP replay | Segment ordering and DNS-over-TCP framing |
| `fuzz_dag_chunked_http` | DoH HTTP/1.1 chunked transfer decoder | `decode_http_response_body()` boundary values |
| `fuzz_dag_rdata_yaml` | Direct RDATA parser & display formatter | `format_rdata_for_display()` with `dopt=NULL` and `+yaml` |
| `fuzz_dag_axfr_stream` | Multi-message AXFR streaming state machine | Stateful multi-packet `axfr_state_t` sequence transitions |
| `fuzz_dag_cli_args` | Command-line option & malformation parser | `parse_arg_slice()`, `parse_break_arg()` |
| `fuzz_dag_batch_file` | Batch query file (`-f`) tokenizer & parser | Line tokenizer and token boundary validation |
| `rr_differential_test.pl`| Structured RR semantic oracle / diff test | NAPTR, SRV, SOA, CAA, MX field transpositions |

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

```text
KariDNS                         September 2026                        DAG(1)
```

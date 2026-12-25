# DAG-REPLAY(1) — KariDNS Reference Manual

```text
DAG-REPLAY(1)                  KariDNS Manual                  DAG-REPLAY(1)
```

---

## NAME

**dag --replay** — High-Performance DNS Traffic Replay and Differential Testing Engine

---

## SYNOPSIS

```sh
dag --replay <traffic_file> --server1 <host[:port]> [--server2 <host[:port]>]
    [--compare-recorded] [--diff] [--ignore-ttl] [--output-diff <file>]
    [--rate <qps>] [--workers <N>] [--timeout-ms <ms>]
    [--stop-after <N>] [--max-queries <N>]
    [--transport <udp|tcp|tls|doh>] [--server1-transport <transport>] [--server2-transport <transport>]
    [--output <text|json>] [+dnssec | +do] [+nodnssec | +nodo]
    [+tls-ca[=file]] [+tls-hostname=name]
```

---

## DESCRIPTION

`dag --replay` is an asynchronous, multi-threaded traffic replay and differential testing utility built into the [`dag(1)`](dag.md) diagnostic suite.

It reads DNS queries from live traffic capture files (**PCAP**, **dnstap / Frame Streams**) or plain text query lists, transmits them concurrently across one or two target DNS nameservers, and evaluates response consistency.

When dual servers are specified (`--server1` and `--server2`), or when single server with recorded responses is specified (`--compare-recorded`), `dag --replay` performs **semantic, order-independent differential comparison** of the responses across every DNS section (Header, Question, Answer, Authority, and Additional). It categorizes differences into granular bitmask flags, detects subtle protocol inconsistencies (such as glue record omissions, DNSSEC RRSIG/NSEC differences, and CNAME chain discrepancies), and outputs structured statistics in human-readable or JSON format.

The main use is to try a server with the traffic of the server it replaces: capture queries and responses there, then replay them against the new server with `--compare-recorded`. `--server2` compares two live servers instead. Differences that come from the different defaults of BIND 9 and KariDNS are named and counted apart (see KNOWN BIND 9 / KARIDNS DIFFERENCES), but they stay in the mismatches.

Only ordinary queries (opcode QUERY) are sent. An UPDATE, a NOTIFY or any other opcode in a capture is never sent, because it could change the server under test; such messages are counted and reported, and there is no option to send them.

---

## OPTIONS

### Server Target Specifications

`--server1 <host[:port]>`
: Address and optional port of the primary target nameserver. Without a port, the default of the server's transport is used: `53` (udp/tcp), `853` (tls), `443` (doh). Accepted forms: `host`, `host:port`, `host#port`, `[IPv6]`, `[IPv6]:port`, `[IPv6]#port` and `IPv6#port` (e.g. `192.0.2.1:5353`, `[2001:db8::1]:5353`, `2001:db8::1#5353`). A bare IPv6 address without brackets or `#` is taken as an address without a port. `%` is not accepted as a port separator because it is the IPv6 zone ID delimiter (RFC 6874). An invalid value or a port outside 1-65535 is a usage error (exit 1). IPv6 targets are shown as `[addr]:port` in the reports.

`--server2 <host[:port]>`
: Address and optional port of the secondary comparison nameserver (default port as for `--server1`). Specifying `--server2` automatically enables differential testing mode (`--diff`). Mutually exclusive with `--compare-recorded`.

`--compare-recorded`
: Compare live responses from `--server1` against the original recorded responses stored within the capture file (`.pcap` or `.dnstap`). Does not require a secondary live server. Mutually exclusive with `--server2`. Not supported for text query files (`queries.txt`). It is strongly recommended to specify `--ignore-ttl` with this option to avoid false differences caused by normal cache/TTL aging. A query without a recorded response is not sent; such queries are counted (`queries_without_response`) and warned about, and do not change the exit status.

### Replay & Engine Control

`--replay <traffic_file>`
: Path to the input traffic source. Automatically detects format:
  - **PCAP file** (magic `0xa1b2c3d4`, or `0xa1b23c4d` for nanosecond time stamps, in either byte order; the time stamps are not used)
  - **dnstap Frame Streams file** (initial escape word `0x00000000`)
  - **Text query file** (line-by-line domain name and type)
  - A **pcapng** file (first block type `0x0a0d0d0a`) is refused with an error (exit status 1) before anything is sent; convert it first, e.g. `editcap -F pcap in.pcapng out.pcap`.

`--rate <qps>`, `--rate-limit <qps>`
: Limit the maximum query transmission rate to the specified queries-per-second (QPS). Replay pacing applies microsecond sleeps between task generation. When omitted or set to `0`, queries are dispatched as fast as the workers and targets permit.

`--workers <N>`, `--concurrency <N>`
: Number of concurrent worker threads processing the replay queue (default: `1`, maximum: `64`). Each worker thread independently handles network exchanges and response comparisons.

`--max-queries <N>`
: Stop replay processing after dispatching `N` queries.

`--timeout-ms <ms>`
: Network socket I/O timeout in milliseconds for each query-response exchange (default: `2000` ms; `0` or a negative value means the default).

### Differential Testing Options

`--diff`
: Explicitly enable differential response comparison. Automatically activated when `--server2` or `--compare-recorded` is provided.

`--ignore-ttl`
: Ignore TTL differences when comparing resource records across servers or against recorded responses. When enabled, two identical record sets with differing TTL values (e.g., due to caching state, TTL countdown, or differing zone minimum TTL configurations) are treated as identical. Strongly recommended when using `--compare-recorded`.

`--stop-after <N>`
: Early termination threshold. Stops reading the input and discards the queued queries once `N` mismatched responses have been found (between `--server1` and `--server2`, or against the recorded responses). Pairs that could not be compared do not count here. Queries already being processed by the workers are still completed.

`--output-diff <file>`
: Write one line per mismatched query and per query that could not be compared to `<file>`. Use `-` to stream the lines to `stdout`. Without this option, the first mismatches (while at most 10 responses have been compared) are printed to `stderr` in text output mode.

### Transport Control

`--transport <udp|tcp|tls|doh>`
: Explicitly force the global transport protocol for all replayed queries, overriding any transport recorded in the input capture file. `tls` (alias `dot`) is DNS over TLS (RFC 7858, ALPN `dot`) and `doh` (alias `https`) is DNS over HTTPS (RFC 8484, `POST /dns-query` over HTTP/1.1). Each DoT/DoH query uses its own TLS connection, and SNI is sent when the server is given by name. As with `dag +tls` / `+https`, the server certificate is verified only with `+tls-ca` (below); without it a warning is printed once, because an answer that is not verified can be replaced on the path and would change the comparison. Any other value is an error (exit status 1).

`+tls-ca`, `+tls-ca=<file>`
: Without a `--transport` this option and `+tls-hostname` mean `tls` (0.7.x: the queries went out over UDP, unverified); with another transport a warning says that there is nothing to verify. Verify the certificate of the `tls` / `doh` servers against the system CA store (`+tls-ca`) or the CA certificates in `<file>`, and check that it carries the server's name or address (RFC 8310 §8.1), as `dag +tls-ca` does. A server whose certificate does not verify gets no answer counted (an error is printed once). `+notls-ca` turns it off again. A `<file>` that cannot be loaded is an error (exit status 1).

`+tls-hostname=<name>`
: The name the certificate must carry (and the SNI) instead of the `--server1` / `--server2` host, e.g. when the server is given by address. Without a name it is an error (exit status 1).

UDP answers are read on a connected socket (only from the server's address and port) and must carry the query's ID (RFC 5452 §9.1); another datagram is not taken for the answer. A UDP, TCP or DoT answer larger than the 4096-byte replay buffer, or cut short, counts as failed (a warning is printed once); it is never compared cut (UDP: a datagram cut by the receive is seen by its MSG_TRUNC flag; on Windows the receive fails).

An AXFR over TCP, DoT or DoH is read up to its last SOA; one that ends before counts as failed (a warning is printed once), and so does one without a last SOA after 60 times `--timeout-ms` or 1024 MiB (another warning, also once): give a longer `--timeout-ms` for a zone that takes longer. Only its first message is compared.

`--server1-transport <udp|tcp|tls|doh>`
: Force the transport protocol specifically for queries sent to `--server1`. Allows cross-transport differential testing (e.g., UDP vs. TCP validation on the same server).

`--server2-transport <udp|tcp|tls|doh>`
: Force the transport protocol specifically for queries sent to `--server2`.

### Query Options & Output Format

`+dnssec`, `+do`
: Set the DNSSEC OK (DO) bit (0x8000) in the EDNS0 OPT record for synthetic queries generated from text query lists.

`+nodnssec`, `+nodo`
: Clear the DO bit in EDNS0 OPT records for synthetic text queries (default).

`--output <text|json>`, `--output-format <text|json>`
: Select report output format. `text` (default) prints a formatted console summary. `json` emits a machine-readable JSON document containing latency histograms, RCODE breakdowns, and differential counters.

---

## INPUT FORMATS & PROTOCOL PRESERVATION

`dag --replay` supports three distinct traffic input sources:

### 1. dnstap Frame Streams (`.fstrm` / `.dnstap`)

Standard binary log format specified by Farsight Security and widely implemented in KariDNS, BIND 9, Unbound, NSD, and Knot DNS.

- **Handshake & Frame Handling**: Parses the bidirectional Frame Streams container, safely skipping control frames (`START`, `STOP`, `READY`, `ACCEPT`, `FINISH`).
- **Protobuf Deserialization**: Decodes Google Protocol Buffers `dnstap.Dnstap` wrapper and extracts `dnstap.Message` content.
- **Query Extraction**: Extracts `query_message` (field 10) wire payloads. Verifies `QR == 0`, opcode QUERY and `QDCOUNT >= 1`, automatically ignoring server response frames (`response_message`, field 14).
- **Transport Fidelity**: Extracts `socket_protocol` (field 3: `1 = UDP`, `2 = TCP`). Replayed queries faithfully reproduce the recorded transport protocol without requiring command-line flags.

### 2. PCAP Live Captures (`.pcap`)

Standard packet capture format generated by `tcpdump`, `wireshark`, or switch port mirrors.

- **Link Layer Decoding**: Supports Ethernet (`LINKTYPE_ETHERNET`, 1), Linux cooked capture (`LINKTYPE_LINUX_SLL`, 113, and `LINKTYPE_LINUX_SLL2`, 276, as written by `tcpdump -i any` on current Linux), Raw IP (`LINKTYPE_RAW`, 12 / 101), BSD loopback (`LINKTYPE_NULL`, 0: 4-byte address family in the capturing host's byte order) and OpenBSD loopback (`LINKTYPE_LOOP`, 108: the same in network byte order). Other link types are auto-detected as raw IP or Ethernet.
- **VLAN Support**: Transparently unpacks 802.1Q tagged Ethernet frames (Ethertype `0x8100`).
- **Network & Transport Layer**: Inspects IPv4 and IPv6 headers. Correctly handles variable-length IP options and TCP header extensions.
- **Protocol Fidelity**: Distinguishes between UDP (`IPPROTO_UDP`, 17) and TCP (`IPPROTO_TCP`, 6). For TCP captures, the 2-byte DNS length prefix is stripped and parsed into wire-format queries. Original transport is retained for each replayed packet.
- **TCP Reassembly (`--compare-recorded`)**: The streams are put back together from their segments (RFC 7766 §8 framing). Once a stream is in step, a frame whose length is below a DNS header (12 octets) is skipped by its length. An out-of-order segment larger than 1500 octets, or one that finds all 8 waiting slots taken, is not kept, and a direction that holds more than 256 KiB is given up. Each of these is counted and reported in one warning at the end, since the messages in them are not compared.
- **Query Filtering**: Validates that the packet is a query (`QR == 0`, opcode QUERY) with at least one question. Requests of another opcode are counted, whatever their number of questions, not sent. Non-DNS or response packets are ignored.

### 3. Plain Text Query Lists (`.txt`)

Convenient human-readable query list format with one entry per line:

```text
# Domain Name               QTYPE   [Options]
example.com                 A
www.example.com             AAAA
sec.example.com             DNSKEY  +dnssec
mail.example.com            MX      +tcp
corp.example.com            AXFR    +tcp
```

- **Comment & Empty Line Skipping**: Lines beginning with `#` or `;` and blank lines are ignored.
- **Transport Flags**: Adding `+tcp` or `+udp` on a line sets the transport for that individual query.
- **DNSSEC Flags**: Adding `+dnssec` or `+do` sets the DO bit in EDNS0 OPT for that query.
- **Packet Construction**: Automatically generates RFC 1035 compliant DNS wire packets with randomized Transaction IDs and standard RD flags.
- **Name Check**: A name with an empty label (`a..b`, `.a`), a label longer than 63 octets or more than 255 octets in all (RFC 1035 §2.3.4) is not sent: the line is skipped with a warning that names the file and the line. `.` alone is the root.

---

## TRANSPORT RESOLUTION HIERARCHY

When dispatching queries to target servers, `dag --replay` determines the transport protocol using the following strict priority:

1. **Per-Server Transport Option (`--server1-transport` / `--server2-transport`)**  
   If set on the CLI, this overrides all other settings for the corresponding server.
2. **Global Transport Option (`--transport`)**  
   If explicitly specified on the CLI (e.g., `--transport tcp`), forces all replayed queries across both servers to use the given transport.
3. **Capture Transport (`task.transport`)**  
   If no CLI transport override is provided, the engine uses the original transport recorded in the input:
   - dnstap: `Message.socket_protocol` (`UDP` or `TCP`)
   - PCAP: L4 IP header protocol (`UDP` or `TCP`)
   - Text files: Per-line `+tcp` or `+udp` directive
4. **Default Transport**  
   If none of the above apply, defaults to `"udp"`.

---

## DIFFERENTIAL COMPARISON ENGINE

When comparing responses from `--server1` and `--server2`, `dag --replay` employs an order-independent RRset comparison algorithm. DNS servers are permitted by RFC 1035 and RFC 2181 to return resource records within an RRset in any order (round-robin rotation) and use varying compression pointer schemes.

Every record of every section is compared, whatever their number, with its whole RDATA. The order of the records, name compression and the case of owner names (RFC 4343) are not differences. The case of a name inside the RDATA is none either in the types whose canonical form has it in lower case (RFC 4034 §6.2 as corrected by RFC 6840 §5.1: the RFC 1035 types, SRV, DNAME, the signer's name of an RRSIG and others); in NSEC, LP and NSAP-PTR it is a difference, as in a signature. Responses that match but are not the same octets are counted as `identical_other_form`.

The comparison engine normalizes and evaluates differences across 14 distinct categories:

| Flag Name | Bitmask | Description |
|---|---|---|
| **`DIFF_RCODE`** | `0x0001` | Response RCODE mismatch (e.g., `NOERROR` vs. `NXDOMAIN` or `SERVFAIL`). |
| **`DIFF_FLAGS`** | `0x0002` | Header flags mismatch (`AA` or `TC`). |
| **`DIFF_ANCOUNT`** | `0x0004` | Record count mismatch in the Answer section. |
| **`DIFF_NSCOUNT`** | `0x0008` | Record count mismatch in the Authority section. |
| **`DIFF_ARCOUNT`** | `0x0010` | Record count mismatch in the Additional section. |
| **`DIFF_ANSWER_RRSET`** | `0x0020` | Semantic mismatch in Answer RRset data (owner name, type, class, or RDATA). |
| **`DIFF_AUTH_RRSET`** | `0x0040` | Semantic mismatch in Authority RRset data. |
| **`DIFF_ADD_RRSET`** | `0x0080` | Semantic mismatch in Additional RRset data. |
| **`DIFF_GLUE_MISSING`** | `0x0100` | In-bailiwick glue record missing or mismatched in referral responses. |
| **`DIFF_EDNS`** | `0x0200` | EDNS0 presence, UDP payload size, extended RCODE, version, DO bit, COOKIE presence, or option mismatch. |
| **`DIFF_DNSSEC_RRSIG`**| `0x0400` | DNSSEC RRSIG signature presence, type covered, or validity difference. |
| **`DIFF_DNSSEC_NSEC`** | `0x0800` | DNSSEC NSEC / NSEC3 denial of existence record difference. |
| **`DIFF_CNAME_CHAIN`** | `0x1000` | CNAME redirection alias chain length or target mismatch. |
| **`DIFF_QUESTION`** | `0x2000` | Question section mismatch: the number of questions, or the name (without regard to case), type or class of one. |

A query that only one side answered is a mismatch (`DIFF_RCODE`, also counted in `one_side_no_answer`).

### Pairs That Cannot Be Compared

A pair is **incomparable** when there is nothing to compare, and is then neither identical nor mismatched, nor part of `compared`:

- `no_answer`: neither side answered (timeout, send error, refused connection, failed TLS handshake, or an answer larger than the replay buffer);
- `malformed`: an answer cannot be read: shorter than a DNS header, a section that ends before its last record, a bad name (also inside the RDATA of the types above), octets after the last record, EDNS options that do not fill the OPT record exactly, an OPT record that is not at the root, or more than one OPT record (RFC 6891 §6.1.1, §6.1.2). This holds for two answers of the same octets as well: they are not identical, they are unreadable. Other RDATA is compared octet by octet and not checked.
- `out_of_memory`: `dag` had no memory for the comparison (an error is printed); this says nothing about the answers.

An incomparable pair makes the exit status 1: a replay in which both servers were down is no proof that they agree.

---

## KNOWN BIND 9 / KARIDNS DIFFERENCES

A default configuration of BIND 9 and one of KariDNS answer some queries differently although both answers are right. The report puts every mismatched pair into exactly one class:

| Class | JSON | Meaning |
|---|---|---|
| `known-bind` | `known_bind_only` | Every difference of the pair is one of the table below. |
| `ttl-only` | `ttl_only` | The records are the same, only TTLs differ. `--ignore-ttl` makes these pairs identical. |
| `unexplained` | `unexplained` | At least one difference is neither. These are the pairs to look at first. |

`mismatched_queries` is the sum of the three. **Nothing is taken out**: the pairs of the first two classes stay in `mismatched_queries` and in the counters of the flags, and they make the exit status 1.

| Name | JSON | The difference | Where it comes from |
|---|---|---|---|
| `MINIMAL_AUTHORITY` | `minimal_authority` | The NS records (and their RRSIG) in the Authority section of an answer that is not empty are on one side only. | `minimal-responses`: BIND 9 `no-auth-recursive`, KariDNS `no`. |
| `MINIMAL_ADDITIONAL` | `minimal_additional` | The A and AAAA records (and their RRSIG) in the Additional section of an answer that is not empty are on one side only: all of them, or all those of the name servers whose NS records that side left out too. | The same. |
| `MINIMAL_ANY` | `minimal_any` | For an ANY query, one side sends all RRsets, the other the `RFC8482` HINFO record at the name asked for, one of the RRsets, or an empty UDP answer with TC=1. The HINFO and the empty answer may have AA=0. | RFC 8482; `minimal-any`. |
| `EDNS_DEFAULTS` | `edns_defaults` | The UDP payload size, the Extended DNS Errors (RFC 8914), or a COOKIE on one side only. | The advertised payload size, the EDE codes and texts, and the cookie settings of the servers. |

These counters count the responses in which the difference was seen, also those of the class `unexplained`; one response can count in several. They do not say which side is BIND 9, nor that the configuration is the reason: read them as "explained by a default, if the servers have the defaults". A missing or different glue record in a referral, also in one after a CNAME (an answer that ends in a CNAME without a record of the type asked for), an address missing beside others of the same name, another question, a missing SOA of a negative answer, another RCODE, records that are on both sides with other data, and NSID, DO or extended RCODE differences are never known differences. Setting `minimal-responses` and `minimal-any` to the same value on both servers makes most of them go away (see [MIGRATING.md](MIGRATING.md)).

---

## LIMITATIONS

**Views and the source address.** The replayed queries come from the address of the host that runs `dag`, not from the client in the capture. Everything a server decides by the client address can therefore differ from the recorded response: the view chosen by `match-clients` (or by `match-destinations`, by the address the query is sent to), `allow-query` and other access lists, response rate limiting, and the server cookie (RFC 7873) in a recorded query. With views, capture or filter the traffic of one view at a time and run `dag` from an address that the server under test puts into that view. `dag --replay` in 0.8 does not sort the queries by view and does not send from another source address.

**Buffer.** An answer larger than 4096 octets counts as failed (see Transport Control).

**Nothing compared.** A capture that holds no usable query (or no recorded response) compares nothing and ends with status 0, `compared` 0 and a warning on `stderr`: a script should check `compared` as well.

**Pairing.** With `--compare-recorded` at most 4096 queries wait for their response at a time. When more do, waiting queries are given up (a warning is printed once) and counted in `queries_without_response`.

---

## OUTPUT FORMATS

### 1. Standard Text Report (Default)

Printed to standard output upon completion. The server 2 and differential blocks appear only with `--server2` or `--compare-recorded` (with `--compare-recorded` the second block is titled `Recorded (from capture)` and shows the capture file instead of an address, without an RTT):

```text
================ DNS Replay Summary ================
Total Queries Replayed: 1000
Skipped (not a query):  3 (UPDATE=1 NOTIFY=2 other=0)
Transport:              udp
Workers:                1

--- Server 1 (127.0.0.1:53) ---
  Server 1: 999 responses
  Sent:     1000
  Received: 999
  Timeouts: 1
  Avg RTT:  0.42 ms
  RCODEs:   NOERROR=949 NXDOMAIN=50 SERVFAIL=0 REFUSED=0

--- Server 2 (127.0.0.1:5353) ---
  Responses: 999
  Sent/Pairs: 1000
  Received:  999
  Timeouts:  1
  Avg RTT:   0.38 ms
  RCODEs:    NOERROR=949 NXDOMAIN=50 SERVFAIL=0 REFUSED=0

--- Differential Comparison ---
  Compared:           999
  Identical responses: 996 (99.7%)
  Mismatched responses: 3
  Question Mismatches: 0
  RCODE Mismatches:   0
  Flags Mismatches:   0
  ANCOUNT Mismatches: 2
  RRset Mismatches:   3
  Glue Missing:       0
  EDNS Diffs:         0
  DNSSEC RRSIG Diffs: 0
  DNSSEC NSEC Diffs:  0
  CNAME Chain Diffs:  0
  One Side Silent:    0
  Incomparable pairs: 1 (no answer from either side=1, malformed answer=0, out of memory=0)

--- Classification of the mismatches (all of them are counted above) ---
  Known BIND/KariDNS default differences only: 2
  TTL only:           0
  Unexplained:        1
  Responses with a known difference: minimal authority=2, minimal additional=0, minimal ANY=0, EDNS defaults=0
  Responses with a TTL difference: 0
  Identical in another form (order, compression, case): 12
====================================================
```

`Transport` shows the `--transport` value (default `udp`), not the per-query transport taken from the capture.

### 2. JSON Report (`--output json`)

Structured document suitable for CI/CD assertions and telemetry ingestion. With `--compare-recorded`, the second object is named `recorded` and has a `source` (the capture file) and `queries_without_response` instead of `target`; without a second server or `--compare-recorded`, only `total_queries`, `skipped_non_query` and `server1` are printed.

```json
{
  "total_queries": 1000,
  "skipped_non_query": { "total": 3, "update": 1, "notify": 2, "other": 0 },
  "server1": {
    "target": "127.0.0.1:53",
    "sent": 1000,
    "received": 999,
    "timeouts": 1,
    "avg_rtt_ms": 0.42,
    "noerror": 949,
    "nxdomain": 50,
    "servfail": 0
  },
  "server2": {
    "target": "127.0.0.1:5353",
    "sent": 1000,
    "received": 999,
    "timeouts": 1,
    "avg_rtt_ms": 0.38,
    "noerror": 949,
    "nxdomain": 50,
    "servfail": 0
  },
  "diff": {
    "compared": 999,
    "identical": 996,
    "identical_queries": 996,
    "mismatched_queries": 3,
    "question_mismatches": 0,
    "rcode_mismatches": 0,
    "flags_mismatches": 0,
    "ancount_mismatches": 2,
    "rrset_mismatches": 3,
    "glue_missing_diffs": 0,
    "edns_diffs": 0,
    "dnssec_rrsig_diffs": 0,
    "dnssec_nsec_diffs": 0,
    "cname_chain_diffs": 0,
    "one_side_no_answer": 0,
    "identical_other_form": 12,
    "incomparable": { "total": 1, "no_answer": 1, "malformed": 0, "out_of_memory": 0 },
    "classification": {
      "known_bind_only": 2,
      "ttl_only": 0,
      "unexplained": 1,
      "minimal_authority": 2,
      "minimal_additional": 0,
      "minimal_any": 0,
      "edns_defaults": 0,
      "ttl_diffs": 0
    }
  }
}
```

### 3. Difference Stream (`--output-diff <file>`)

Each mismatch records the query sequence number, the names of the differing categories, the hexadecimal bitmask, the class and the known differences seen; a pair that could not be compared has a line of its own:

```text
[DIFF #42] Reachability mismatch: Live=OK Recorded/S2=TIMEOUT (flags=0x0001) class=unexplained
[DIFF #108] Diff: [NSCOUNT] [AUTH]  (flags=0x0048) class=known-bind [MINIMAL_AUTHORITY]
[INCOMPARABLE #300] No answer from either server
[DIFF #512] Diff: [ANCOUNT] [ANSWER]  (flags=0x0024) class=unexplained
```

---

## EXIT STATUS

`0`
: The replay ran to completion (or was stopped by `--max-queries` / `--stop-after`) and, when responses were compared (`--server2` or `--compare-recorded`), every compared pair matched and there was no incomparable pair. This includes a run that compared nothing (`compared` 0, e.g. a capture without recorded responses): a warning on `stderr` says so. A single-server replay without comparison exits with 0 whatever the server answered. Skipped messages (UPDATE, NOTIFY, other opcodes) and queries without a recorded response do not change the status.

`1`
: Responses were compared and at least one mismatch was found (`mismatched_queries > 0`, including one server not answering, and including known BIND 9 differences and TTL differences) or at least one pair could not be compared (`incomparable.total > 0`: no answer from either side, an answer that cannot be read, or no memory to compare them); or a usage error (missing `--replay` / `--server1`, unknown transport), `--compare-recorded` combined with `--server2` or with a text query file, the input file cannot be opened, TLS could not be initialized, or a memory allocation failure.

---

## EXAMPLES

### 1. Replay dnstap Traffic to a Target Nameserver

Replay a live dnstap log captured via `fstrm_capture` or KariDNS against a local server:

```sh
dag --replay /var/log/dnstap.fstrm --server1 127.0.0.1:53
```

*Note: Queries that were originally received over TCP will automatically be replayed over TCP; queries received over UDP will be replayed over UDP.*

### 2. Differential Regression Testing Across Implementations

Verify consistency between BIND 9 and KariDNS using a captured PCAP trace:

```sh
dag --replay traffic.pcap \
    --server1 127.0.0.1:53 \
    --server2 127.0.0.1:5353 \
    --diff --ignore-ttl \
    --output-diff /tmp/differences.log
```

### 3. High-Concurrency Stress & Benchmarking

Replay a 100,000 query text list at 10,000 QPS across 16 worker threads:

```sh
dag --replay queries.txt \
    --server1 192.0.2.1:53 \
    --rate 10000 \
    --workers 16
```

### 4. Continuous Integration Early Abort

In automated CI pipelines, stop at the first response mismatch; the exit status is 1 when a mismatch was found or a query could not be compared:

```sh
dag --replay regression_suite.txt \
    --server1 127.0.0.1:53 \
    --server2 127.0.0.1:1053 \
    --diff --stop-after 1 \
    --output json
```

### 5. Cross-Protocol Validation (UDP vs. TCP)

Verify that a server produces identical answers whether queried over UDP or TCP:

```sh
dag --replay queries.txt \
    --server1 127.0.0.1:53 --server1-transport udp \
    --server2 127.0.0.1:53 --server2-transport tcp \
    --diff
```

Compare a server's DNS over TLS (port 853) and DNS over HTTPS (port 443) front ends with its plain TCP answers:

```sh
dag --replay queries.txt \
    --server1 dns.example.net --server1-transport tls \
    --server2 dns.example.net --server2-transport tcp --diff

dag --replay queries.txt \
    --server1 dns.example.net --server1-transport doh \
    --server2 dns.example.net --server2-transport tcp --diff
```

### 6. Single-Server Recorded Response Comparison

Verify live server behavior against baseline responses recorded in a PCAP or dnstap capture without spinning up a second server:

```sh
dag --replay traffic.dnstap \
    --server1 127.0.0.1:53 \
    --compare-recorded \
    --ignore-ttl
```

```sh
dag --replay traffic.pcap \
    --server1 127.0.0.1:53 \
    --compare-recorded \
    --ignore-ttl \
    --output json
```

---

## SEE ALSO

[`dag(1)`](dag.md), [`karidns(8)`](karidns.md), [`karicheck(8)`](karicheck.md), [`karictl(8)`](karictl.md)

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)


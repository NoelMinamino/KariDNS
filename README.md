# KariDNS
**(Kqueue Arena-based RCU Immoral DNS)**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: FreeBSD](https://img.shields.io/badge/Platform-FreeBSD-red.svg)](https://www.freebsd.org/)
[![Build CI](https://github.com/NoelMinamino/KariDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/NoelMinamino/KariDNS/actions/workflows/ci.yml)

KariDNS is an authoritative DNS server designed for FreeBSD, developed in collaboration with AI (Google Gemini, Anthropic Claude). It utilizes FreeBSD kernel features—including `kqueue` for event handling and `Capsicum` for sandboxing—together with an RCU-based data model and pre-allocated memory arenas.

---

## Architecture & Design

- **Privilege-Separated Processes & Capsicum Sandboxing:**
  - **Frontend:** Creates every UDP socket before the processes are forked and sends all UDP replies; the Backend workers receive the UDP queries on receive-only sockets (Capsicum `CAP_RECV`) handed over before the fork (`udp-receive backend`, the default; `udp-receive frontend` lets the routers read them) (one router process up to 3 CPUs, from 4 CPUs on half of the CPUs the server may run on, at most 8; `router-threads` / `worker-threads` set them).
  - **Backend:** Enters Capsicum capability mode (`cap_enter()`) to parse DNS queries and generate responses without direct filesystem or network socket creation privileges. Zone and configuration files are reloaded using pre-opened directory descriptors (`openat`/`renameat`).
  - A supervisor process starts and monitors the others, and a small connect broker opens the outbound connections the sandboxed backend needs (zone transfers from a primary, forward zones, dnstap reconnection).
- **Memory Arenas:**
  - Zone data is loaded into memory arenas (`zone_arena_t`), avoiding `malloc`/`free` allocations during query processing over UDP and TCP (TCP connection state comes from a pool allocated at startup). Exceptions: Dynamic Update, `forward`/`program` zones and outgoing zone transfers (see `docs/karidns.md`).
- **Lock-Free Read-Copy-Update (RCU):**
  - Thread synchronization uses C11 atomic operations (`stdatomic.h`) to swap zone and configuration pointers without blocking worker threads during reloads.
- **Kqueue-based Event Loop:**
  - Network I/O is managed using FreeBSD's native `kqueue` subsystem for TCP and UDP connections.

---

## Features

- **Authoritative Zone Roles & Formats:**
  - **Master (Primary) & Slave (Secondary):** Supports standard BIND-style zone files and djbdns/tinydns-style plain-text `data` files (`file-format tinydns;`). Supports AXFR (RFC 5936) and IXFR (RFC 1995) zone transfers, inbound and outbound NOTIFY (RFC 1996) with TSIG authentication.
  - **Forward Zones (`type forward`):** Transparent query forwarding to multiple upstream nameservers with per-zone timeouts, shared deadline budgeting, automatic failover, transaction ID randomization, and response verification.
  - **Program Zone Plugins (`type program`):** Dynamic external process-backed zones communicating over stdin/stdout pipes. By default (`program-zone-mode guarded;`) each plugin runs as a user of its own, in its own session, with no new privileges and resource limits, and what it started is killed when it stops; a per-plugin cap (`program-max-waiting`) keeps a hung plugin from taking the threads of the other zones; no file system or network confinement. Automatic circuit-breaker failure isolation, restarts by the manager process (with backoff, and on reload when the settings change), `karictl plugins`. For IPC protocol specifications and multi-language implementation examples (Perl, Python, C, Rust, Go), see **[KariDNS: 'type program' Zone Guide](docs/KariDNS_how_to_use_type_program_zone.md)**.
- **Dynamic DNS Update:** Ephemeral DNS UPDATE handling (RFC 2136 / RFC 3007) with prerequisite evaluation and TSIG verification.
- **DNSSEC Support (Static):** Serves pre-signed DNSSEC records (DNSKEY, RRSIG, NSEC, NSEC3, DS, CDS, CDNSKEY, CSYNC, etc.), with NSEC and NSEC3 denial-of-existence proofs. ZONEMD (RFC 8976) records are served like any other record; the server does not verify them, neither at load time nor after a zone transfer. `karicheck` verifies ZONEMD digests before a zone is published.
- **Security & Rate Limiting:**
  - **Response Rate Limiting (RRL):** token-bucket rate limiting keyed like BIND 9 (client prefix with `ipv4-prefix-length`/`ipv6-prefix-length`, response kind, QNAME/zone/delegation point), `all-per-second`, and `slip` truncation. Differences from BIND are listed in `docs/karidns.md`.
  - **DNS Cookies (RFC 7873 / RFC 9018):** Interoperable SipHash-2-4 Server Cookies with configurable, rotatable `cookie-secret`; BADCOOKIE and 30-minute refresh handling.
  - **TSIG (RFC 8945):** Transaction authentication supporting HMAC-MD5, SHA1, SHA224, SHA256, SHA384, and SHA512.
  - **Extended DNS Errors (EDE, RFC 8914):** Returns diagnostic error codes when queries cannot be fulfilled normally.
- **Protocol Extensions:**
  - **SVCB / HTTPS Records (RFC 9460):** Serialization of structured SvcParams (`alpn`, `port`, `ipv4hint`, `ipv6hint`, `ech`, `mandatory`, and generic `keyNNN`).
  - **Multiple QTYPEs (MQTYPE, RFC 10029):** Resolving multiple record types in a single query (configurable via `rfc10029-mqtype`).
  - **Delegation Synchronization (DSYNC, RFC 9859):** Full support for DSYNC record formatting, parsing, and wire-format serialization.
  - **TCP Connection Reuse & Keepalive (RFC 7766, RFC 9210, RFC 7828):** Configurable TCP connection reuse and idle timeout parameters.
  - **Minimal ANY & Minimal Responses (RFC 8482):** Prevents ANY query response amplification.
  - **NSID (RFC 5001):** Server identifier transmission via EDNS.
  - **EDNS EXPIRE (RFC 7314):** Returns the SOA EXPIRE (primary) or the remaining expire timer (secondary); secondaries request it on transfers so that chained secondaries expire with their source.
- **Views:** Split-horizon configuration using `view` blocks and `match-clients` IP matching.
- **Client Geolocation & Subnet Steering (ECS & Location Tags):**
  - **BIND Zone Steering:** Granular record-level split-horizon steering based on immediate client IP (`$LOCATION` / `$LOCATION-TAG`, or `location-tags` in `karidns.conf`) and EDNS0 Client Subnet (`$ECS-SUBNET` / `$ECS-SUBNET-TAG`, or `ecs-tags`; RFC 7871), accepted only from trusted resolvers (`ecs-enable yes;` and `ecs-trusted-resolvers`).
  - **tinydns `%` Location Steering:** Native djbdns-compatible IPv4 longest-prefix matching and record steering.
  - **KariDNS Extended AXFR:** Primary-to-Secondary zone replication preserving location and ECS directives via EDNS Option 65153 negotiation, with automatic fallback (Plan B) to standard AXFR for non-KariDNS secondaries.
  - For detailed configuration, usage, and examples, see **[KariDNS: Client Geolocation & Subnet Steering Guide](docs/KariDNS_How_to_use_ECS_and_location.md)**.
- **Logging:** BIND 9.20 `logging { channel ...; category ...; }`: the operational messages (transfers, NOTIFY, updates, TSIG errors, configuration, ...) go to the categories of BIND and from there to files, syslog, stderr or nowhere, with severities and `print-time` formats; `querylog` switches the query log. Query and response logs are written through per-worker ring buffers by a separate logger thread (rate-limited with `query-log-max-qps`), with size- and date-based rotation. **dnstap** output (Frame Streams over a UNIX socket) is also available.
- **Catalog Zones (RFC 9432):** Member zones listed in a catalog zone are served as secondary zones automatically.
- **Database Zones & the Zone Store:** `options { database { ... }; }` serves zones from a PowerDNS 5.1 database (SQLite3 or PostgreSQL; ALIAS records are expanded through `alias-resolver`) that `karidns-dbloader` reads. The server keeps the zones as images in a zone store on disk (`/var/db/karidns/store`, on by default), so that its memory hardly depends on the number of zones (`memory-limit`), a restart serves at once, and secondary zones keep their last good copy across restarts. A query for data that is still being loaded is dropped, not answered SERVFAIL (`not-ready-answer`). See [karidns(8)](docs/karidns.md), [karidns-dbloader(8)](docs/karidns-dbloader.md) and the first fill of the store in [docs/UPGRADING.md](docs/UPGRADING.md).
- **Not supported:** DNS over HTTPS (DoH), and transferring a zone in over TLS; the server answers over UDP, TCP and TLS (DoT, 0.8), zone transfers to secondaries included (XoT, RFC 9103). A `type program` plugin runs outside the Capsicum sandbox, as a user of its own, without file system or network confinement (see `program-zone-mode`).

---

## Standards & RFC Compliance

KariDNS implements specifications according to official IETF RFC standards. For a detailed list of supported RFCs, implementation notes, and design boundaries, please consult:

- **[KariDNS RFC Compliance Guideline](KariDNS_RFC_GUIDELINE.md)**
- **[Client Geolocation & Subnet Steering Guide (ECS & Location)](docs/KariDNS_How_to_use_ECS_and_location.md)**
- **['type program' Zone Plugin Guide](docs/KariDNS_how_to_use_type_program_zone.md)**
- **[Installation & Multi-Platform Distribution Guide (FreeBSD, Linux, macOS, Homebrew)](docs/distribution.md)**
- **[Release notes (CHANGES.md)](CHANGES.md)** and **[Upgrading from 0.6.2 to 0.7](docs/UPGRADING.md)**
- **[Moving to KariDNS from BIND, PowerDNS, tinydns, NSD or Knot DNS](docs/MIGRATING.md)**

---

## Supported Record Types & Zone Directives

### Supported Resource Record (RR) Types
KariDNS natively parses, validates, and serializes the following standard and experimental DNS record types, as well as RFC 3597 unknown record syntax (`TYPE<n>` / `\#`):

- **Core & Routing:** `A`, `AAAA`, `NS`, `CNAME`, `DNAME`, `PTR`, `MX`, `SOA`, `TXT`, `SPF`, `SRV`, `LOC`, `APL`, `CAA`, `URI`, `HINFO`, `MINFO`, `RP`, `AFSDB`, `RT`, `KX`, `LP`, `PX`, `WKS`, `X25`, `ISDN`, `NSAP`, `NSAP-PTR`, `GPOS`, `NULL`, `MD`, `MF`, `MB`, `MG`, `MR`, `NXT`, `EID`, `NIMLOC`, `ATMA`, `A6`, `SINK`, `NINFO`, `RESINFO`, `WALLET`, `UINFO`, `UID`, `GID`, `UNSPEC` (the last four, like `NULL`, only in the `\#` form)
- **DNSSEC & Cryptographic Identities:** `DS`, `CDS`, `DNSKEY`, `CDNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `SSHFP`, `TLSA`, `SMIMEA`, `CERT`, `OPENPGPKEY`, `IPSECKEY`, `HIP`, `TA`, `DLV`, `SIG`, `KEY`, `RKEY`, `TALINK`
- **Modern Web, Discovery & Service Bindings:** `HTTPS`, `SVCB`, `NAPTR`, `DSYNC`, `ZONEMD`, `CSYNC`, `DHCID`, `EUI48`, `EUI64`, `NID`, `L32`, `L64`, `AVC`, `DOA`, `AMTRELAY`, `HHIT`, `BRID`
- **Pseudo & Meta Types:** `OPT` (EDNS0), `TSIG`, `TKEY`, `AXFR`, `IXFR`, `ANY` (RFC 8482), `MAILB`, `MAILA`, `NXNAME` (RFC 9824; synthesized only, not accepted as zone data), `TYPE<n>` (RFC 3597)

### Zone File Formats & Directives
- **Standard BIND Format (Default):**
  - Directives: `$ORIGIN`, `$TTL`, `$INCLUDE` (supports up to 32 files and 16 nesting levels within Capsicum constraints), `$GENERATE` (BIND syntax, any RR type; see `docs/karidns.md` "ZONE FILE FORMAT"), `$LOCATION`, `$LOCATION-TAG`, `$ECS-SUBNET`, `$ECS-SUBNET-TAG`.
- **djbdns/tinydns Plain-Text Format (`file-format tinydns;`):**
  - Loads zone data directly from djbdns/tinydns plain-text `data` files (not compiled `data.cdb`).
  - Supports record markers `.` (SOA+NS+A), `&` (NS+A), `+` (A), `=` (A+PTR), `-` (disabled/comment), `@` (MX+A), `'` (TXT, 127-byte chunking), `^` (PTR), `C` (CNAME), `Z` (complete SOA), `:` (generic RR), and the common extensions `3` (AAAA), `6` (AAAA+PTR), `S` (SRV), `N` (NAPTR) and `_` (SSHFP).
  - Handles client geolocation steering with `%` location prefixes and trailing `:loc` record tags, parent/child zone delegation with longest-suffix matching, and TAI64 `timestamp` fields evaluated on every query, as `tinydns` does (a record that becomes active at the timestamp, or with `ttl` 0 one that expires there with a countdown TTL).

---

## Included Tools

### 1. `karidns`
The main authoritative DNS server daemon. For detailed architecture and configuration options, see the **[karidns(8) Manual](docs/karidns.md)**. The error codes of its log, with causes and what to do: **[docs/errors.md](docs/errors.md)**. How an operator is told that something is wrong (probes, syslogd, Prometheus, Fluent Bit): **[docs/monitoring.md](docs/monitoring.md)**.

### 2. `karictl`
An authenticated management tool (RNDC-style) that communicates with the server over a UNIX domain socket using an HMAC challenge-response (HMAC-SHA256 by default). Besides the commands below it provides `reconfig`, `zonestatus`, `observatory` (per-zone statistics), `stats` and `ipcstats` (counters), `dbstatus` (database zones), `store` (the zone store: state, `compact`, `checkpoint`, `scrub`), `rollback`, `trace` / `notrace` and `tsig-keygen`. For command reference and configuration details, see the **[karictl(8) Manual](docs/karictl.md)**.

```sh
# Check server status
./karictl status

# Reload configuration and all zone files without restart
./karictl reload

# Send NOTIFY to slave servers for a specific zone
./karictl notify example.com

# Request a new zone transfer from the master for a slave zone
./karictl retransfer example.com

# Stop the server
./karictl stop
```

### 3. `karicheck`
A zone file syntax and configuration validation utility. It performs pre-flight checks and validates RFC 8976 ZONEMD message digests. For command options and verification details, see the **[karicheck(8) Manual](docs/karicheck.md)**.

```sh
# Validate configuration syntax
./karicheck conf /usr/local/etc/karidns/karidns.conf

# Validate all zones referenced in the configuration
./karicheck zones /usr/local/etc/karidns/karidns.conf

# Validate a specific zone file and verify ZONEMD digest
./karicheck zone example.com /path/to/example.com.zone
```

### 3a. `karidns-tapstat`
Query analytics outside the server: it receives the dnstap stream of `karidns` on a UNIX socket (or reads a Frame Streams file) and every few seconds writes a summary per zone, query name, query type, response code and client prefix (text, JSON or a Prometheus textfile), in fixed-size tables. Files and standard output only. See the **[karidns-tapstat(1) Manual](docs/karidns-tapstat.md)**.

```sh
./karidns-tapstat -s /var/run/karidns/tapstat.sock -z example.com -i 60 -f prom -o /var/tmp/karidns_tapstat.prom
```

### 3a1. `karidns-dbloader` (database packages)
The process the server starts for `database { }`: it reads the PowerDNS 5.1 tables (SQLite3 or PostgreSQL) and sends the zones to the server; `--check` and `--dump` are for the administrator, and `karicheck db` runs the check. Normally you do not start it yourself. See the **[karidns-dbloader(8) Manual](docs/karidns-dbloader.md)**.

### 3b. `karidns-zone` (database packages)
The importer and exporter for zones in a PowerDNS 5.1 database (SQLite3 or PostgreSQL): `import` writes a zone file or a tinydns data file into the database in one transaction (with the checks of `karicheck`, the `check-*` options and size limits of the configuration, and a read-back through the loader's reader before the commit), `export` writes a zone, or every zone (`--all --dir`, a backup), as a zone file in canonical order. It runs as an ordinary user. See the **[karidns-zone(8) Manual](docs/karidns-zone.md)**.

```sh
./karidns-zone import -c /usr/local/etc/karidns/karidns.conf example.com /path/to/example.com.zone
./karidns-zone export -c /usr/local/etc/karidns/karidns.conf example.com > example.com.zone
./karidns-zone export --all --dir /var/backups/zones -c /usr/local/etc/karidns/karidns.conf
```

### 3c. `karidns-signer` (database packages)
A Node.js daemon that keeps the zones of a PowerDNS 5.1 database signed (static DNSSEC): it generates keys on request and signs with BIND's `dnssec-keygen` / `dnssec-signzone`, reads and writes the zones through `karidns-zone`, signs again before the signatures run out and when a zone changes, and asks the server to reload; the server serves a changed signed zone only after it is signed. PostgreSQL (the signer role with row level security) and SQLite3. See the **[karidns-signer(8) Manual](docs/karidns-signer.md)**.

```sh
karidns-signer --check -c /usr/local/etc/karidns/karidns-signer.conf
service karidns_signer start
```

### 3d. `karidns-webadmin` (database packages)
A Node.js service, the HTTP API of a KariDNS database (PostgreSQL or SQLite3) under `/api/v1/` and a web interface for it (plain JavaScript served by the service itself, English and Japanese, sign-in with TOTP or an OpenID Connect provider): password and TOTP logins, sessions and API tokens, users, groups and grants (global, domain and subdomain masters, with record policies and no escalation), the zones a principal may see, their RRsets (paged), the export of a zone, the audit log, change sets (with a dry run, preconditions and one grant for the whole diff), the history of a zone (versions, diffs, rollback to a version) and zone templates. On PostgreSQL every statement runs as the role `karidns_api` with row level security as the second check; on SQLite3 the API's checks are the only ones. The shared Node code is in `node/lib/` (with the signer). See the **[user manual of the web interface](docs/karidns-webadmin-gui.md)** (the screens by role, messages, glossary; its [accessibility and browser checklist](docs/karidns-webadmin-gui-checklist.md)) and the **[service manual](docs/karidns-webadmin.md)** (packages, database roles, the first administrator, TLS and the reverse proxy, backups, upgrades) and the **[karidns-webadmin(8) / API reference](docs/karidns-api.md)** (every endpoint, error code and setting). On FreeBSD it is the package `karidns-webadmin` (`service karidns_webadmin start`).

```sh
karidns-webadmin --create-admin admin --bootstrap-conninfo-file /usr/local/etc/karidns/owner.conninfo   # PostgreSQL; SQLite3 needs no option
karidns-webadmin --check -c /usr/local/etc/karidns/karidns-webadmin.conf
```

### 3e. `dnsqps` and `dnsswarm`
A DNS load generator (UDP and TCP, open and closed loop; sendto, `mmsg`, AF_XDP and netmap back ends; agents and a controller to drive several hosts), for measuring a server you operate. See the **[dnsqps(1) Manual](docs/dnsqps.md)**.

`dnsswarm` simulates many DNS clients that behave as real ones do (retries, server selection, EDNS and TCP fallback, cookies, a forwarder's cache) and reports how many queries they make of each lookup, for a restart, a dead secondary or a flash crowd on servers you operate. See the **[dnsswarm(1) Manual](docs/dnsswarm.md)**.

Measured figures of KariDNS beside NSD, Knot DNS, BIND and PowerDNS, with their conditions: **[docs/benchmarks.md](docs/benchmarks.md)**.

### 4. `dag` (DNS Anomaly Generator)
A test client, protocol debugger, and packet fuzzer for DNS servers. For full option specifications and fuzzing modes, see the **[dag(1) Manual](docs/dag.md)**.

`dag` can construct custom queries (including EDNS options, Cookie, EDNS Client Subnet, IXFR, Dynamic Updates, etc.), output formatted responses (`+short`, `+yaml`, `+multiline`), resolve iteratively without any local resolver (`+trace2`), replay captured traffic against servers (`--replay`), generate web links (`+ldnsz`) for online wire-format analysis, and intentionally generate malformed or boundary-testing packets using the `--break` option. Its defaults follow `dig` (EDNS0 with a 1232-byte UDP payload size and a client cookie); unlike `dig`, it also prints hex dumps of the query and response by default (`+nohexdump` turns them off).

> [!WARNING]
> **Intended for Local Testing Only**
> Do not use this tool (especially the `--break` fuzzing options) against external or public DNS servers that you do not own or operate.

#### Common `dag` Usage Examples:
```sh
# Standard query
./dag example.com A @127.0.0.1 -p 53

# Query with DNSSEC (DO bit), NSID, and EDNS Client Subnet
./dag example.com AAAA @127.0.0.1 +dnssec +nsid +subnet=192.0.2.0/24

# Perform an IXFR query over TCP (automatically appends SOA)
./dag example.com IXFR=2026082201 @127.0.0.1

# Send a Dynamic Update (RFC 2136)
./dag example.com @127.0.0.1 --update-add "host.example.com 300 IN A 192.0.2.50"

# Output response as YAML
./dag example.com ANY @127.0.0.1 +yaml

# Trace delegation hierarchy (+trace)
./dag example.com A @127.0.0.1 +trace
```

#### Protocol Robustness & Fuzzing (`--break`):
`dag` supports various packet modification modes to evaluate how DNS servers handle malformed or edge-case wire formats:
```sh
# Test compression pointer loop handling
./dag example.com A @127.0.0.1 --break compression-loop

# Test oversized domain label handling (> 63 octets)
./dag example.com A @127.0.0.1 --break label-too-long

# Test invalid QDCOUNT handling
./dag example.com A @127.0.0.1 --break qdcount=2

# Test malformed OPT RDLEN
./dag example.com A @127.0.0.1 --break opt-rdlen=500

# Test TCP length overclaim
./dag example.com A @127.0.0.1 +tcp --break tcp-length-overclaim=50

# Run all built-in anomaly tests sequentially
./dag example.com A @127.0.0.1 --break all

# View full list of available --break options
./dag --break-help
```

For complete command-line options, advanced transport modes (DoT/DoH/PROXYv2), multi-server consistency checking (`+allcompare`), and protocol anomaly generator specifications, please consult the dedicated manuals:

- **[KariDNS `dag(1)` Reference Manual](docs/dag.md)**
- **[`dag --replay` Traffic Replay & Differential Testing](docs/dag_replay.md)**

---

## Installation & Distribution

KariDNS and its tools are distributed as pre-built packages for FreeBSD, Linux, macOS and Windows.

> [!IMPORTANT]
> **Platform Support Scope:**
> - **FreeBSD (Full Suite):** Includes the authoritative server daemon (`karidns`), management tool (`karictl`), syntax validator (`karicheck`), `karidns-tapstat`, and the DNS tools `dag`, `dnsqps` and `dnsswarm`, along with sample configs and `rc.d` service scripts. Packages with the database loader (`karidns-sqlite3`, `karidns-postgresql`, `karidns-db`) and the daemons `karidns-signer` and `karidns-webadmin` are described in the [Distribution Guide](docs/distribution.md).
> - **Debian 13, Ubuntu 24.04 and 26.04 (the WebAdmin, from 0.8):** `karidns-webadmin` with `karidns-zone` and `karicheck` as `.deb` packages for amd64 and arm64, for a WebAdmin host apart from the DNS servers on FreeBSD (it needs Node.js 22.13 or newer; [docs/distribution.md](docs/distribution.md#34-the-webadmin-on-debian-and-ubuntu)).
> - **Debian 13 and Ubuntu 26.04 (remote control, from 0.8):** `karidns-ctrl`, the client that controls KariDNS servers on FreeBSD from another host, as a `.deb` for amd64 and arm64. It needs OpenSSL 3.5, which Ubuntu 24.04 does not have ([docs/distribution.md](docs/distribution.md#35-the-client-of-the-remote-control-channel-on-debian-and-ubuntu)).
> - **Linux, macOS & Windows (Client Tools Only):** Since `karidns` relies on FreeBSD-native kernel features (`kqueue`, `Capsicum`), non-FreeBSD platforms distribute the client tools **`dag`** (an ultra-fast, feature-rich DNS query tool and fuzzer alternative to `dig`), **`dnsqps`** (the load generator) and **`dnsswarm`** (many simulated DNS clients). Linux packages exist for x86_64 and aarch64. macOS packages are built for Apple Silicon (arm64) only; on Intel Macs use Homebrew or build from source.

### 1. FreeBSD Installation (`karidns` Full Suite)

Download the `.pkg` file matching your FreeBSD version from [GitHub Releases](https://github.com/NoelMinamino/KariDNS/releases) and install as root (`su -`):

```sh
# Switch to root
su -

# Runtime dependency (pkg add of a downloaded package does not fetch it)
pkg install -y libidn2

# For FreeBSD 14.x (amd64)
pkg add https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-?.?.?-FreeBSD-14-amd64.pkg

# For FreeBSD 15.x (amd64)
pkg add https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/karidns-?.?.?-FreeBSD-15-amd64.pkg

# Or install locally downloaded package
pkg add karidns-?.?.?-FreeBSD-14-amd64.pkg
```

**Starting the service (as root):**
```sh
# Copy sample configuration
cp /usr/local/etc/karidns/karidns.conf.sample /usr/local/etc/karidns/karidns.conf
cp /usr/local/etc/karidns/zones/example.test.zone.sample /usr/local/etc/karidns/zones/example.test.zone

# Enable and start daemon
sysrc karidns_enable="YES"
service karidns start
```

---

### 2. macOS Installation (`dag`, `dnsqps` and `dnsswarm`)

#### Option A: Generic Tarball (.tar.gz) [Apple Silicon]
```sh
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-macos-arm64.tar.gz
tar -xzf dag-?.?.?-macos-arm64.tar.gz
sudo cp dag-?.?.?/dag dag-?.?.?/dnsqps dag-?.?.?/dnsswarm /usr/local/bin/
```

#### Option B: Standalone DMG (.dmg) [Apple Silicon]
1. Download `dag-?.?.?-macos-arm64.dmg` from GitHub Releases.
2. Double-click the DMG and copy `bin/dag`, `bin/dnsqps` and `bin/dnsswarm` to `/usr/local/bin` (or your preferred `$PATH`).

#### Option C: Homebrew Tap (Apple Silicon and Intel; builds from source)
```sh
brew install NoelMinamino/tap/dag
```

---

### 3. Linux Installation (`dag`, `dnsqps` and `dnsswarm`)

#### RPM-based (RHEL 9, Rocky Linux 9, AlmaLinux 9, Fedora)
```sh
# Download and install with DNF / RPM
sudo dnf install https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-1.el9.x86_64.rpm

# Or via rpm command
sudo rpm -ivh dag-?.?.?-1.el9.x86_64.rpm
```

#### DEB-based (Ubuntu, Debian)
```sh
# Download and install with APT (it brings the libraries the package needs)
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag_?.?.?_amd64.deb
sudo apt-get install ./dag_?.?.?_amd64.deb
```

#### Generic Linux Tarball (.tar.gz)
```sh
curl -LO https://github.com/NoelMinamino/KariDNS/releases/download/v?.?.?/dag-?.?.?-linux-x86_64.tar.gz
tar -xzf dag-?.?.?-linux-x86_64.tar.gz
sudo cp dag-?.?.?/dag dag-?.?.?/dnsqps dag-?.?.?/dnsswarm /usr/local/bin/
```

On aarch64 use the files with `aarch64` (`dag-?.?.?-1.el9.aarch64.rpm`, `dag_?.?.?_arm64.deb`, `dag-?.?.?-linux-aarch64.tar.gz`).

---

### 4. Windows Installation (`dag.exe`, `dnsqps.exe` and `dnsswarm.exe`)

Download `dag-?.?.?-windows-x86_64.zip` from [GitHub Releases](https://github.com/NoelMinamino/KariDNS/releases).

1. Extract the ZIP archive.
2. Keep the programs together with the DLLs next to them, and add that folder to your `%PATH%` (or copy them all into a directory that is already in `%PATH%`).
3. Open Command Prompt or PowerShell:
   ```cmd
   dag.exe example.com A @192.0.2.53
   ```

For complete packaging details and checksum verification, see the **[Distribution Guide](docs/distribution.md)**.

---

## Building from Source

### Prerequisites
- **Operating System:** FreeBSD (for full suite), Linux / macOS / Windows (MSYS2 UCRT64) (for the `dag`, `dnsqps` and `dnsswarm` clients)
- **Compiler:** Clang or GCC (C11 support required)
- **Libraries:** OpenSSL (`libcrypto`, `libssl`), `zlib`, `libidn2` (optional, for IDN support), `pthread`

### Compilation
`./configure` finds the compiler and the libraries and writes `config.mk`, which `make` reads (details, options and what `make` does without it: [docs/building.md](docs/building.md)):
```sh
./configure                                  # --prefix, --sysconfdir, --with-db-drivers, --with-idn2, --with-openssl, --march, CC, CFLAGS, LDFLAGS; --help lists them
make all
```
`make` alone still works on FreeBSD and Linux (BSD make and GNU make 4), as it always did; GNU make 3.81 (macOS) needs `./configure` first.

To compile all utilities on FreeBSD (`karidns`, `dag`, `karictl`, `karicheck`, `karidns-tapstat`, `dnsqps`, `dnsswarm`):
```sh
make all
```
The database tools (`karidns-dbloader`, the loader the server starts, and `karidns-zone`, the zone importer and exporter) link a database library and are built on request, with the drivers you want (`sqlite3`, `postgresql`):
```sh
make karidns-dbloader karidns-zone DB_DRIVERS="sqlite3 postgresql"
```

`karidns-signer` (the signer daemon, [manual](docs/karidns-signer.md)) is Node.js and is not built: `cd signer && npm ci --ignore-scripts`, then `node signer/bin/karidns-signer.js --check -c <config>`; it needs Node 22.13 or newer and BIND 9.20's `dnssec-keygen` and `dnssec-signzone`. `karidns-webadmin` (the API, [manual](docs/karidns-api.md)) is the same: `cd webadmin && npm ci --ignore-scripts`, then `node webadmin/bin/karidns-webadmin.js --check -c <config>`; Node 22.13 or newer, `karidns-zone` and `karicheck`.

To compile only the client tools (on Linux, macOS, Windows MSYS2, or FreeBSD):
```sh
make dag dnsqps dnsswarm
```

The default build uses `-march=native`; use `./configure --march=none` (or `make MARCH_FLAGS= ...`) for a binary that runs on other CPUs of the same architecture.

### Tests
```sh
# Unit tests
make unit-tests

# AddressSanitizer / UndefinedBehaviorSanitizer builds
make karidns-asan dag-asan

# ThreadSanitizer builds of the server and of the database loader (the loader with loader-threads > 1)
make karidns-tsan karidns-dbloader-tsan

# Full test suite, one test per CPU at a time (-j N to change, -j 1 for one at a time; integration tests that need loopback aliases run only as root)
sh tests/run_all_suite.sh
# The browser tests of the web interface (Firefox, geckodriver) are left out unless asked for: --with-gui, or --only-gui
sh tests/run_all_suite.sh --with-gui

# Coverage report (clang source-based coverage; tiers, thresholds and the latest figures: tests/TEST_MATRIX.md section 4.3)
make coverage
```

The test index is [tests/TEST_MATRIX.md](tests/TEST_MATRIX.md).

### Running the Server
Start KariDNS by providing the configuration file path (`-f` keeps it in the foreground):
```sh
./karidns /usr/local/etc/karidns/karidns.conf
```

KariDNS can also run as an unprivileged user: omit `user` (or set it to that user itself), use a port >= 1024 (e.g. `port 10053;` or `-p 10053`; `-p` with a decimal number sets the port; use `-P` for a PID file), and point log files, `pid-file` and the `control-channel` `socket` at directories that user can write to. If a port cannot be bound or a log file / PID file / control socket cannot be created, KariDNS refuses to start with an error. See [karidns(8)](docs/karidns.md#running-as-a-non-root-user).

---

## Configuration Example

### Server Configuration (`karidns.conf`)

A representative example. Every configuration statement and option is listed in the [CONFIGURATION REFERENCE of karidns(8)](docs/karidns.md#configuration-reference).

```
options {
    port 53;
    listen-on { 127.0.0.1; 192.0.2.1; };
    listen-on-v6 { none; }; # without it IPv6 is open on all addresses, as in BIND
    user "bind";
    group "bind";

    allow-program-zones yes; # Required if using type program zones
    program-zone-mode guarded; # the default: each plugin needs its own program-user; free = the unconfined 0.7 behaviour
    tcp-connection-reuse yes;
    tcp-idle-timeout 100; # units of 100 ms, as in BIND (10 s); "10000ms" is also accepted
    minimal-any yes;
    server-id "karidns-node-01"; # NSID and id.server

    # RFC 9018 DNS Server Cookies (SipHash-2-4). Use the SAME secret on every server of an anycast set.
    # 128-bit = 32 hex digits, e.g. from: openssl rand -hex 16
    # Up to 4 entries: the first generates cookies, all of them verify (secret rollover, RFC 9018 s.5).
    # Without it a random per-process secret is used (valid, but not interoperable across servers).
    # cookie-secret "<32 hex digits>";
    # cookie-algorithm siphash24;   # the only supported (and RFC 9018-mandatory) algorithm

    rate-limit {
        responses-per-second 50;
        nodata-per-second 50;
        nxdomains-per-second 20;
        errors-per-second 10;
        window 15;
        slip 2;
        exempt-clients { 127.0.0.1/32; 192.168.0.0/16; };
    };
};

key "tsig-key-primary" {
    algorithm hmac-sha256;
    secret "c2VjcmV0LWtleS1leGFtcGxlCg==";
};

key "karictl" {
    algorithm hmac-sha256;
    secret "Y29udHJvbC1zZWNyZXQta2V5Cg==";
};

control-channel {
    keys { "karictl"; };
};

logging {
    channel query_log {
        file "/var/log/karidns/queries.log" versions 5 size 100m;
        print-time yes;
        print-category yes;
    };
    category queries { query_log; };
};

# Standard BIND-format master zone
zone "example.com" {
    type master;
    file "master/example.com.zone";
    also-notify { 198.51.100.2 port 53; };
    allow-transfer { key "tsig-key-primary"; };
};

# djbdns/tinydns plain-text data format master zone
zone "tinydns.example.com" {
    type master;
    file "data/tinydns.example.com.data";
    file-format tinydns; # loads djbdns plain-text data file (not .cdb)
};

zone "slave.example.net" {
    type slave;
    file "slave/slave.example.net.zone";
    primaries { 192.0.2.100 port 53 key "tsig-key-primary"; };
};

# Transparent forward zone
zone "corp.example.org" {
    type forward;
    forwarders { 192.0.2.53; 198.51.100.53 port 5353; };
    forward-timeout 2000; # total time budget in milliseconds
};

# Dynamic external program plugin zone (guarded: a user of its own, hardened start; free: testing/anomaly fuzzing)
# For IPC specifications and runnable examples, see docs/KariDNS_how_to_use_type_program_zone.md
zone "anomaly.test" {
    type program;
    program "/usr/local/bin/mock_dns_server.pl";
    program-args { "--verbose"; };
    program-timeout 2000; # timeout in milliseconds
    program-user "karidns-anomaly"; # required in guarded mode: a user no other plugin, nor the server, uses
    program-max-waiting 4; # queries that may wait for the plugin at once (default 4)
};
```

---

## Reporting Problems

- **Bugs**: open an [issue](https://github.com/NoelMinamino/KariDNS/issues/new/choose). `karictl support-report` writes a local file for it, with secrets redacted and names replaced ([karictl(8)](docs/karictl.md)).
- **Vulnerabilities**: only through the private form named in [SECURITY.md](SECURITY.md), never in a public issue.
- KariDNS sends no telemetry.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---
*Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)*

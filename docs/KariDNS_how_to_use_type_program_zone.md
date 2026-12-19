# KariDNS: Complete Guide to 'type program' Zones (Plugin Zone Architecture & Implementation)

> [!IMPORTANT]
> **Trust contract (0.8, `program-zone-mode guarded;`, the default).** A plugin is a separate process that the manager starts outside the Capsicum sandbox, under a **dedicated user** (`program-user`, required, used by no other plugin, nor by the server or the database loader, and by **nothing else on the host**: see the cleanup below), in its own session, with **no new privileges**, `RLIMIT_NOFILE` 64, `RLIMIT_NPROC` 32, `RLIMIT_CORE` 0 and `RLIMIT_AS` 2 GiB, an empty environment and `closefrom(3)`; when it stops, ends or is killed, its process group and **every process of that uid on the host** are killed (the cleanup cannot tell a descendant of the plugin from any other process of the user, so the user must be one that runs nothing else: create it for the plugin, `pw useradd -n karidns-plugin1 -s /usr/sbin/nologin -d /nonexistent`, and never use `nobody`, `www`, `daemon` or another account that other programs run as; the manager refuses to start a plugin for a user that has a process it did not start, naming the uid and the pid, and `karicheck conf` warns for the well-known system accounts); at most `program-max-waiting` queries hold or wait for it; every reply is checked against its query. A descendant started less than 0.1 s before `karictl reload <zone>` replaces the plugin, or while the old plugin runs beside the replacement, that left the process group is spared by that cleanup (a replacement of the same user runs beside the old plugin, so only processes that started more than 0.1 s before it are killed) and survives until the replacement stops. `program-max-waiting` does not protect the pool: each plugin may have up to its cap of the 16 pool threads, the caps of all plugins together can exceed 16 (a cap of 16 gives no protection from that plugin), and while a plugin is replaced the old and the new one can hold up to twice the cap for a short time. It is **not** confined in the file system or the network (no `jail(2)`): it can read what its user can read and open any socket. `allow-program-zones yes;` is the explicit opt-in. `program-zone-mode free;` keeps the unconfined 0.7 behaviour (the plugin runs as `options { user }` by default and can signal the server; replies are passed on as written) for testing and anomaly fuzzing. See [karidns(8)](karidns.md), "PROGRAM ZONE PLUGINS".

The `type program` zone feature in KariDNS delegates authoritative DNS queries for specific zones to an external program or script over standard input and output pipes. This mechanism lets developers **generate dynamic, context-aware DNS wire-format responses** with minimal overhead.

What it is used for:
- Generating crafted malformed packets, protocol edge-case testing, and mock servers (`program-zone-mode free;`).
- Database-driven name resolution (MySQL, PostgreSQL, Redis).
- GeoDNS and client-IP-based traffic steering.
- Load balancing and health-check failover.

---

## Table of Contents

1. [Architecture & Execution Mechanism](#1-architecture--execution-mechanism)
2. [KariDNS ⇄ Plugin IPC Protocol Specification](#2-karidns--plugin-ipc-protocol-specification)
3. [Configuration Reference (karidns.conf)](#3-configuration-reference-karidnsconf)
4. [Language-Specific Implementation Examples](#4-language-specific-implementation-examples)
   - [Perl Implementation](#perl-implementation)
   - [Python Implementation](#python-implementation)
   - [C Implementation](#c-implementation)
   - [Rust Implementation](#rust-implementation)
   - [Go Implementation](#go-implementation)
5. [Troubleshooting & Best Practices](#5-troubleshooting--best-practices)

---

## 1. Architecture & Execution Mechanism

Unlike traditional CGI-like designs, KariDNS **does not fork or execute a new process for every query**.

```text
+------------------+         Unix Pipes (STDIN / STDOUT)        +----------------------+
|  KariDNS Server  | =========================================> | External Plugin Proc |
|                  |   "QUERY <proto> <client_ip>\n"            | (Perl, Python, C,    |
|  - Worker Thread |   + [2-byte len] + [Raw DNS Query Packet]  |  Rust, Go, etc.)     |
|  - Timeout Watch | <========================================= |                      |
|  - RRL Limiter   |   [2-byte len] + [Raw DNS Response Packet] | - Long-running       |
+------------------+                                            +----------------------+
```

### Key Architectural Characteristics

1. **Persistent Process Model**
   - One plugin process runs per program zone. Since 0.6.2 it is started by the **manager process** of KariDNS (the parent of the backend, outside the Capsicum sandbox), which hands the backend the plugin's STDIN, its STDOUT and its process descriptor. The plugin runs as `program-user`, in `/`, with an empty environment (only `TZ` is kept); it inherits standard error, all other descriptors are closed. It is never run as root: a missing `program-user` while KariDNS runs as root, or a `program-user` that is uid 0 or in group 0, is refused. In `program-zone-mode guarded;` (the default) the plugin also starts in its own session (`setsid(2)`), with no new privileges (`procctl(2)` `PROC_NO_NEW_PRIVS_CTL`) and with `RLIMIT_NOFILE` 64, `RLIMIT_NPROC` 32, `RLIMIT_CORE` 0 and `RLIMIT_AS` 2 GiB (a plugin runtime that needs more address space, or more than 32 processes of its user, has to be run in `free` mode, or its limits raised in a later version); when it stops, ends or is killed (`program-max-failures`, a reload that replaces it) the manager kills its process group and then every other process of its user, so a child that called `setsid()` or forked twice does not outlive it. This is sound because the user is the plugin's own: `program-user` is required, must not be root, the user of `options { user }` or of `database { loader-user }`, nor the `program-user` of another program zone (also not for the same program in two views), and its primary group must not be the group karidns keeps after the privilege drop (`options { group }`, else the primary group of `options { user }`) nor that of the database loader (`database { loader-group }`, else the primary group of `loader-user`); karidns must be started by root. The manager compares with the user, group and loader the running server was started with (a reload cannot change them: they take a restart), and refuses a user that has a process the manager did not start (a login, a daemon: the cleanup would kill it). `karicheck conf`, the start and the manager give the same verdict (the process check is the manager's: it needs the host).
   - The plugin runs as a persistent daemon process that blocks on STDIN and loops over incoming queries, eliminating per-query process instantiation overhead.
   - **Restarts (0.6.2).** A plugin that exits, or that KariDNS kills because it reached `program-max-failures` (below), is started again after 1, 2, 4, ... 60 seconds (the wait doubles at every start and goes back to 1 second once a plugin has run for 10 minutes). The zone answers `SERVFAIL` meanwhile. The manager starts at most 4 plugins per second once a burst of 256 is used, so a plugin that exits at once cannot keep it forking.
   - **Reload (0.6.2)**, with `karictl reload` / `reconfig` / `SIGHUP`:
     - a program zone that the reload adds gets its plugin;
     - a zone whose `program`, `program-args`, `program-user`, `program-timeout`, `program-max-failures`, `program-max-waiting`, `disable-auto-tc-flag` or `program-reload-line` changed (or a change of `program-zone-mode`) gets a new plugin; the old one keeps answering until the new one runs, and is then stopped;
     - the plugin of a zone that the reload removes is stopped;
     - a plugin whose settings did not change is left as it is (with `program-reload-line yes;` it gets the `RELOAD` line, see the protocol section).
     The manager reads `karidns.conf` again for a zone, or settings, that it has not seen yet, and starts only what that file says: the path, the arguments and the user never come from the sandboxed backend. It reads the file at most once a second. A start the manager refuses (a file that changed again between the reload and that read, a half-written file, a `program-user` it cannot look up, no memory) is asked for again after 1, 2, 4, ... 60 seconds, and at once by the next reload; meanwhile a new zone answers `SERVFAIL`, and a zone whose replacement is refused keeps its running plugin. The old plugin of a changed or removed zone is stopped once no query in progress can still use it.
   - **`karictl reload <zone>` (0.6.2)** is for one program zone (with its view name when the zone is in several views); the plugins of the other zones are not touched. An operator who names the zone asks for its data to be read again, so, unlike the full reload, it never leaves the plugin alone: (1) when the zone's settings in the active configuration are not those of its running plugin, a new plugin is started and the old one is stopped once the new one is up; (2) when the settings are the same and the zone has `program-reload-line yes;`, the plugin gets the `RELOAD` line; (3) when the settings are the same and there is no `program-reload-line` (or `no`), a new plugin with the same settings is started and replaces the old one the same way (queries are answered throughout), because a plugin without the `RELOAD` line can read its data again only by starting again. It does not read `karidns.conf` again: `karictl reconfig` (or a full `reload`) applies an edit first and already replaces a changed plugin. The reply says which of the three happened.
   - At most 256 zones of type `program` can be configured; more is a configuration error.

2. **Asynchronous I/O Pool with Serialized Plugin Access**
   - The worker thread that receives a query for a `type program` (or `type forward`) zone does not wait for the plugin: it hands the query to KariDNS's asynchronous I/O pool (16 threads, queue of 4096 queries), and a pool thread writes the request to the plugin and waits for the reply. When the queue is full, the query is dropped.
   - Access to each plugin's STDIN and STDOUT is serialized with a per-plugin mutex, ensuring request and response stream order integrity across concurrent pool threads. A plugin therefore handles one query at a time; a slow plugin ties up pool threads, not the query workers. **`program-max-waiting <n>;`** (zone, default 4, 1 to 16, also in `free` mode) caps the pool threads that hold or wait for one plugin: a query that would be one more is dropped at once, unanswered (a TCP connection is closed), so a hung plugin cannot take all 16 threads from the other program and forward zones. The cap is per plugin: the caps of several plugins can add up to more than the 16 threads (and a cap of 16 gives no protection at all from that plugin), and a plugin that is being replaced can hold up to twice its cap for a short time. The drops are counted (`karictl plugins`, `karidns_plugin_dropped_cap_total`, `ipc.worker.async.dropped_cap`) and logged as one WARNING a minute for the zone.

3. **Fault Tolerance and Deadline Monitoring**
   - Each query is assigned a single deadline based on `program-timeout` (default: 3000 ms was 2000; counted from when KariDNS read the query, so the time the query waited in KariDNS's queue of asynchronous threads comes off the plugin's share, and a query with less than 100 ms of it left is dropped without an answer), shared by all reads and writes of that exchange. If the plugin does not respond within this deadline, KariDNS stops waiting and synthesizes a `SERVFAIL` response to the client.
   - Every failed exchange (timeout, broken pipe, a declared response length above 65,535) increments a counter of consecutive failures, and a successful exchange resets it. When the counter reaches `program-max-failures` (default: 5), KariDNS kills the process (`SIGKILL`) and marks the zone dead: it answers `SERVFAIL` until the manager has started the plugin again, with the same waits as for a plugin that exited (see Restarts above).

4. **Transparent Binary Wire Passthrough & Truncation**
   - KariDNS passes the raw DNS query packet directly to the plugin and returns the plugin's response bytes directly to the client.
   - If the plugin's response exceeds the maximum allowed transmission size (e.g., 512 bytes for standard UDP or the client's EDNS buffer limit), KariDNS reads and discards the rest of it and sends a reply with `TC=1` that contains only the header and the question, to trigger TCP fallback.
   - With `disable-auto-tc-flag yes;` on the zone, this truncation is skipped and the plugin's response (up to 65,535 bytes) is sent as-is, even over UDP. The plugin must then set `TC=1` itself when a UDP reply is too large (see [Troubleshooting §4](#4-oversized-udp-replies-with-disable-auto-tc-flag-yes)).

---

## 2. KariDNS ⇄ Plugin IPC Protocol Specification

Communication between KariDNS and the plugin process occurs over standard Unix pipes (`STDIN` and `STDOUT`) in binary mode.

### 1. Request Stream (KariDNS → Plugin STDIN)

For each query, KariDNS writes three elements sequentially to the plugin's standard input:

```text
+-------------------------------------------------------------+
| 1. Text Header Line: "QUERY <proto> <client_ip>\n"          |
+-------------------------------------------------------------+
| 2. Query Length: 2 bytes uint16_t (Big-Endian)              |
+-------------------------------------------------------------+
| 3. Raw DNS Query Packet: <Query Length> bytes               |
+-------------------------------------------------------------+
```

1. **Text Header Line**:
   - Format: `QUERY <proto> <client_ip>\n`
   - `<proto>`: Transport protocol string, either `udp` or `tcp`.
   - `<client_ip>`: Client IP address string (e.g., `192.0.2.1` or `2001:db8::1`).
2. **Query Length**:
   - 16-bit unsigned integer in network byte order (Big-Endian).
3. **Raw DNS Query Packet**:
   - The exact binary DNS query payload as received from the client.

#### The `RELOAD` line (0.6.2, only with `program-reload-line yes;`)

When the zone has `program-reload-line yes;`, a configuration reload (`karictl reload`, `karictl reload <zone>` for that zone only (below), `karictl reconfig`, `SIGHUP` to the server) also writes one line to the plugin:

```text
RELOAD\n
```

- No length and no packet follow it, and KariDNS waits for no answer: the plugin must not write anything for it. The next `QUERY` comes as usual.
- It tells the plugin to read its own data again (a table, a file, a database).
- It is written between two exchanges, never inside one: when a query is in progress, the line follows right after its reply.
- Without `program-reload-line yes;` (the default) the line is never sent, so a plugin written for 0.6.1, or one that exits on a line it does not know, keeps working. (The examples below skip a line that is not `QUERY`, so they read past `RELOAD` but do not reload anything.)

A plugin that uses it reads its data again when the line comes, and goes on reading the next line. In the Perl example below:

```perl
my %table = load_table();                 # your own data: a file, a database, ...

while (my $line = <STDIN>) {
    chomp($line);
    if ($line eq 'RELOAD') {              # no length, no packet, no answer
        %table = load_table();
        next;
    }
    my ($cmd, $proto, $client_ip) = split(/\s+/, $line);
    next unless $cmd && $cmd eq 'QUERY';
    ...
```

Without the line, `karictl reload <zone>` starts the plugin again instead (section 1), which also makes it read its data.

---

### 2. Response Stream (Plugin STDOUT → KariDNS)

After generating the response, the plugin writes to standard output:

```text
+---------------------------------------------------------------+
| 1. Response Length: 2 bytes uint16_t (Big-Endian)             |
+---------------------------------------------------------------+
| 2. Raw DNS Response Packet: <Response Length> bytes           |
|    (Omitted if Response Length is 0)                          |
+---------------------------------------------------------------+
```

1. **Response Length**:
   - `> 0`: Length in bytes of the accompanying DNS response packet.
   - `== 0`: **Silent Drop / Query Discard**. KariDNS will silently discard the query and return nothing to the client (useful for blackholing or testing client timeout handling).
2. **Raw DNS Response Packet**:
   - Complete wire-format DNS packet to be delivered to the client.

> [!IMPORTANT]
> The plugin's standard output **must be unbuffered or explicitly flushed** immediately after writing each response. If output is buffered in user space, KariDNS will time out waiting for the response.

---

## 3. Configuration Reference (karidns.conf)

To enable `type program` zones, configure the `options` block and define the zone in `karidns.conf`.

### Modes
`program-zone-mode guarded;` is the default (see the trust contract above): every plugin needs a `program-user` of its own and karidns must be started by root; a configuration that breaks that is refused by `karicheck conf` and at start, with the reason and `program-zone-mode free;` as the way out. `program-zone-mode free;` is the 0.7 behaviour for testing and anomaly fuzzing: `program-user` defaults to `options { user }`, the same user may serve several plugins, a start by another user than root is possible (the plugin runs as that user), nothing is limited or swept, replies are passed on as written, and a WARNING is logged once at start. Both modes are watched with `karictl plugins`.

### Safety Requirement
Because executing external binaries involves system-level privileges, `allow-program-zones yes;` must be explicitly declared in the global `options` block. If this option is omitted or set to `no`, KariDNS will refuse to start (a reload that removes it stops the plugins, and the program zones answer `SERVFAIL`).

```text
options {
    port 53;
    listen-on { any; };
    listen-on-v6 { any; };

    # Mandatory security guard: enable program zones
    allow-program-zones yes;
    program-zone-mode guarded;    # the default; free = the unconfined 0.7 behaviour

    user "nobody";
    group "nobody";
};

zone "dynamic.example.com." {
    type program;

    # Absolute path to the plugin executable or script
    program "/usr/local/libexec/karidns/my_dns_plugin.py";

    # OS user under which the plugin process runs: required in guarded mode, and a dedicated user (not options.user, not the database
    # loader's, not another plugin's, not root, not a system account such as nobody or www, no other process of the host runs as it:
    # when the plugin stops every process of this uid is killed); free mode: optional, defaults to options.user
    program-user "karidns-plugin1";

    # Queries that may hold or wait for this plugin at once, 1..16 (default: 4); a query past it is dropped at once
    program-max-waiting 4;

    # Plugin response timeout in milliseconds, 1..30000 (default: 3000; 0 or above 30000 is a configuration error)
    program-timeout 1500;

    # Maximum consecutive communication failures before isolation (default: 5)
    program-max-failures 50;

    # yes: send oversized UDP replies as-is instead of truncating them to TC=1 (default: no)
    disable-auto-tc-flag no;

    # yes: a reload writes the line "RELOAD" to the plugin (default: no; see the protocol section)
    program-reload-line no;
};
```

---

## 4. Language-Specific Implementation Examples

The following complete, runnable examples listen on STDIN, parse the incoming DNS query, echo back the Question section, and attach an authoritative `A` record (`192.0.2.1`) with a 300-second TTL.

---

### Perl Implementation

Perl is lightweight, ubiquitous on UNIX systems, and requires no external CPAN dependencies.

```perl
#!/usr/bin/env perl
use strict;
use warnings;

# Enforce raw binary mode
binmode(STDIN,  ':raw');
binmode(STDOUT, ':raw');

# Enable autoflush on STDOUT (crucial)
$| = 1;

while (my $line = <STDIN>) {
    chomp($line);
    my ($cmd, $proto, $client_ip) = split(/\s+/, $line);
    next unless $cmd && $cmd eq 'QUERY';

    # 1. Read 2-byte query length
    my $len_buf;
    read(STDIN, $len_buf, 2) or last;
    my $req_len = unpack('n', $len_buf);

    # 2. Read raw DNS query packet
    my $req;
    read(STDIN, $req, $req_len) or last;
    next if $req_len < 12;

    # Extract Transaction ID
    my $id = unpack('n', substr($req, 0, 2));

    # Find the end of the Question section
    my $offset = 12;
    while ($offset < $req_len) {
        my $len = ord(substr($req, $offset, 1));
        if ($len == 0) { $offset++; last; }
        if (($len & 0xC0) == 0xC0) { $offset += 2; last; }
        $offset += 1 + $len;
    }
    $offset += 4; # QTYPE (2) + QCLASS (2)
    my $question = substr($req, 12, $offset - 12);

    # 3. Assemble response
    # Header: ID, Flags (QR=1, AA=1, NOERROR -> 0x8400), QD=1, AN=1, NS=0, AR=0
    my $resp_header = pack('n6', $id, 0x8400, 1, 1, 0, 0);

    # Answer RR: Pointer 0xC00C (points to Question name), TYPE=A (1), CLASS=IN (1), TTL=300, RDLEN=4, IP=192.0.2.1
    my $answer = "\xc0\x0c" . pack('nnNnC4', 1, 1, 300, 4, 192, 0, 2, 1);
    my $resp = $resp_header . $question . $answer;

    # 4. Write 2-byte length prefix and response packet
    print STDOUT pack('n', length($resp)) . $resp;
}
```

---

### Python Implementation

Python 3 using `sys.stdin.buffer` and `struct` provides robust binary wire manipulation.

```python
#!/usr/bin/env python3
import sys
import struct

def main():
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    while True:
        # 1. Read text header line
        line = stdin.readline()
        if not line:
            break
        parts = line.decode('ascii', errors='ignore').strip().split()
        if not parts or parts[0] != 'QUERY':
            continue
        proto, client_ip = parts[1], parts[2]

        # 2. Read 2-byte query length prefix
        len_buf = stdin.read(2)
        if len(len_buf) < 2:
            break
        req_len = struct.unpack('!H', len_buf)[0]

        # 3. Read raw query packet
        req = stdin.read(req_len)
        if len(req) < req_len or req_len < 12:
            continue

        id = struct.unpack('!H', req[:2])[0]

        # Find the end of the Question section
        off = 12
        while off < req_len:
            label_len = req[off]
            if label_len == 0:
                off += 1
                break
            if (label_len & 0xC0) == 0xC0:
                off += 2
                break
            off += 1 + label_len
        off += 4  # QTYPE (2) + QCLASS (2)
        question = req[12:min(off, req_len)]

        # 4. Assemble response: QR=1, AA=1, NOERROR (0x8400), QD=1, AN=1
        header = struct.pack('!HHHHHH', id, 0x8400, 1, 1, 0, 0)
        # Answer RR: Pointer 0xC00C, TYPE=A, CLASS=IN, TTL=300, 192.0.2.1
        answer = b'\xc0\x0c' + struct.pack('!HHIH4B', 1, 1, 300, 4, 192, 0, 2, 1)
        resp = header + question + answer

        # 5. Write response and flush immediately
        stdout.write(struct.pack('!H', len(resp)) + resp)
        stdout.flush()

if __name__ == '__main__':
    main()
```

---

### C Implementation

A high-performance implementation with zero dynamic memory allocation on the request path.

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static ssize_t read_exact(int fd, void *buf, size_t count) {
    size_t got = 0;
    while (got < count) {
        ssize_t n = read(fd, (char *)buf + got, count - got);
        if (n <= 0) return -1;
        got += n;
    }
    return (ssize_t)got;
}

/* Read the text header line with read(2) as well: stdio (fgets) would buffer
 * the binary length prefix and query that follow the line. */
static int read_line(int fd, char *buf, size_t cap) {
    size_t n = 0;
    for (;;) {
        char c;
        if (read(fd, &c, 1) != 1) return -1;
        if (c == '\n') break;
        if (n + 1 < cap) buf[n++] = c;
    }
    buf[n] = '\0';
    return 0;
}

int main(void) {
    char line[128];
    while (read_line(STDIN_FILENO, line, sizeof(line)) == 0) {
        char cmd[16], proto[16], ip[64];
        if (sscanf(line, "%15s %15s %63s", cmd, proto, ip) != 3 || strcmp(cmd, "QUERY") != 0) {
            continue;
        }

        uint8_t len_buf[2];
        if (read_exact(STDIN_FILENO, len_buf, 2) != 2) break;
        uint16_t req_len = (len_buf[0] << 8) | len_buf[1];

        uint8_t req[4096];
        if (req_len > sizeof(req) || read_exact(STDIN_FILENO, req, req_len) != req_len) break;
        if (req_len < 12) continue;

        uint16_t id = (req[0] << 8) | req[1];

        // Locate end of Question section
        size_t off = 12;
        while (off < req_len) {
            uint8_t l = req[off];
            if (l == 0) { off++; break; }
            if ((l & 0xC0) == 0xC0) { off += 2; break; }
            off += 1 + l;
        }
        off += 4; // QTYPE + QCLASS
        if (off > req_len) off = req_len;
        size_t qlen = off - 12;

        uint8_t resp[4096];
        // DNS Header (QR=1, AA=1, QD=1, AN=1)
        resp[0] = id >> 8; resp[1] = id & 0xFF;
        resp[2] = 0x84;    resp[3] = 0x00;
        resp[4] = 0x00;    resp[5] = 0x01; // QDCOUNT = 1
        resp[6] = 0x00;    resp[7] = 0x01; // ANCOUNT = 1
        resp[8] = 0x00;    resp[9] = 0x00;
        resp[10] = 0x00;   resp[11] = 0x00;
        size_t rlen = 12;

        // Question section
        memcpy(resp + rlen, req + 12, qlen);
        rlen += qlen;

        // Answer RR: Pointer 0xC00C, TYPE=A, CLASS=IN, TTL=300, 192.0.2.1
        resp[rlen++] = 0xC0; resp[rlen++] = 0x0C;
        resp[rlen++] = 0x00; resp[rlen++] = 0x01;
        resp[rlen++] = 0x00; resp[rlen++] = 0x01;
        resp[rlen++] = 0x00; resp[rlen++] = 0x00; resp[rlen++] = 0x01; resp[rlen++] = 0x2C; // 300
        resp[rlen++] = 0x00; resp[rlen++] = 0x04;
        resp[rlen++] = 192;  resp[rlen++] = 0;    resp[rlen++] = 2;    resp[rlen++] = 1;

        uint8_t out_len[2] = { (uint8_t)(rlen >> 8), (uint8_t)(rlen & 0xFF) };
        write(STDOUT_FILENO, out_len, 2);
        write(STDOUT_FILENO, resp, rlen);
    }
    return 0;
}
```

---

### Rust Implementation

Combining memory safety with zero-cost abstractions, for a plugin that keeps up with high query rates in load tests.

```rust
use std::io::{self, BufRead, Read, Write};

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();

    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let parts: Vec<&str> = line.trim().split_whitespace().collect();
        if parts.is_empty() || parts[0] != "QUERY" {
            line.clear();
            continue;
        }

        // 1. Read 2-byte query length
        let mut len_buf = [0u8; 2];
        reader.read_exact(&mut len_buf)?;
        let req_len = u16::from_be_bytes(len_buf) as usize;

        // 2. Read raw query packet
        let mut req = vec![0u8; req_len];
        reader.read_exact(&mut req)?;
        if req_len < 12 {
            line.clear();
            continue;
        }

        let id = [req[0], req[1]];

        // Locate end of Question section
        let mut off = 12;
        while off < req_len {
            let l = req[off];
            if l == 0 { off += 1; break; }
            if (l & 0xC0) == 0xC0 { off += 2; break; }
            off += 1 + (l as usize);
        }
        off += 4; // QTYPE + QCLASS
        let question = &req[12..off.min(req_len)];

        // 3. Assemble response
        let mut resp = Vec::with_capacity(512);
        resp.extend_from_slice(&id);
        resp.extend_from_slice(&[0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        resp.extend_from_slice(question);
        // Answer RR: Pointer 0xC00C, TYPE=A, CLASS=IN, TTL=300, 192.0.2.1
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x01, 0x2C,
            0x00, 0x04,
            192, 0, 2, 1,
        ]);

        // 4. Write length prefix and packet, then flush
        let out_len = (resp.len() as u16).to_be_bytes();
        writer.write_all(&out_len)?;
        writer.write_all(&resp)?;
        writer.flush()?;

        line.clear();
    }
    Ok(())
}
```

---

### Go Implementation

Using `bufio` and `encoding/binary` for clean, idiomatic, and concurrent server programming.

```go
package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"strings"
)

func main() {
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) < 3 || parts[0] != "QUERY" {
			continue
		}

		var reqLen uint16
		if err := binary.Read(reader, binary.BigEndian, &reqLen); err != nil {
			break
		}

		req := make([]byte, reqLen)
		if _, err := io.ReadFull(reader, req); err != nil {
			break
		}
		if reqLen < 12 {
			continue
		}

		id := binary.BigEndian.Uint16(req[:2])

		// Locate end of Question section
		off := 12
		for off < int(reqLen) {
			l := req[off]
			if l == 0 {
				off++
				break
			}
			if (l & 0xC0) == 0xC0 {
				off += 2
				break
			}
			off += 1 + int(l)
		}
		off += 4 // QTYPE + QCLASS
		if off > int(reqLen) {
			off = int(reqLen)
		}
		question := req[12:off]

		// Assemble response
		resp := make([]byte, 0, 512)
		hdr := make([]byte, 12)
		binary.BigEndian.PutUint16(hdr[0:2], id)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1, NOERROR
		binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
		binary.BigEndian.PutUint16(hdr[6:8], 1)      // ANCOUNT=1
		resp = append(resp, hdr...)
		resp = append(resp, question...)

		// Answer RR: Pointer 0xC00C, TYPE=A, CLASS=IN, TTL=300, 192.0.2.1
		ans := []byte{
			0xC0, 0x0C,
			0x00, 0x01, 0x00, 0x01,
			0x00, 0x00, 0x01, 0x2C, // TTL=300
			0x00, 0x04,
			192, 0, 2, 1,
		}
		resp = append(resp, ans...)

		// Write length prefix and packet, then flush
		binary.Write(writer, binary.BigEndian, uint16(len(resp)))
		writer.Write(resp)
		writer.Flush()
	}
}
```

---

## 5. Troubleshooting & Best Practices

### 1. KariDNS Returns `SERVFAIL` / Query Timeouts
- **Missing Output Flush**: By default, standard libraries buffer stdout when connected to a pipe. Ensure that `flush()` or equivalent unbuffered mode is enabled.
- **External Network or Database Latency**: If your plugin performs external network requests or database queries synchronously, slow queries can exceed `program-timeout` (default: 3000 ms). Utilize in-memory caching (e.g., Redis or local shared memory) to keep response times under 10 ms.
- **A Plugin That Is Not Started (guarded mode)**: the log shows `the plugin is not started: <reason>` for the zone, and `karictl plugins <zone>` says `state=refused`: the zone answers `SERVFAIL` (a replacement that is refused leaves the running plugin serving). The reason is one of the rules of `program-zone-mode guarded;`: no `program-user`, a user that is root, the user of `options { user }` or of `database { loader-user }`, a user that another program zone has, the group karidns runs as (`options { group }`, else the primary group of `options { user }`) or the loader's group, or a user that has another process on the host (`state=refused`, the log names the pid); `karicheck conf` reports the same, except the processes, before the start. A start of karidns by a user that is not root is refused with `program-zone-mode free;` as the way out.
- **Queries Dropped Without an Answer**: `karictl plugins <zone>` shows `dropped_cap` going up and `waiting` at `max_waiting`: more queries than `program-max-waiting` wait for a plugin that answers one at a time (a slow or hung plugin). They are dropped at once so that the other zones keep their threads; make the plugin faster, or raise `program-max-waiting` (at most 16) when it can answer several queries in the time of one.
- **A Plugin That Fails to Start Under the Limits (guarded mode)**: the plugin runs with `RLIMIT_NOFILE` 64, `RLIMIT_NPROC` 32 and `RLIMIT_AS` 2 GiB. A runtime that reserves more than 2 GiB of address space, or starts more than 32 processes of its user, ends at once (`karictl plugins` shows `last_exit` and a growing `starts`); run such a plugin in `program-zone-mode free;`. The Perl plugin of `tests/plugins/supervised_plugin.pl` and the C probe of `tests/plugins/guard_probe.c` run under these limits.
- **A Plugin That Keeps Exiting**: the log shows `the plugin (pid N) exited with status S` and `starting the plugin again in N s` for the zone, with growing waits. Run the plugin by hand (see below) to see why it ends; an exit status of 127 means that `program` could not be executed.

### 2. Standalone CLI Testing (Piping Without KariDNS)
You can test your plugin independently from the command line without launching KariDNS.

On FreeBSD `/bin/sh` or `/bin/csh` / `/bin/tcsh`, use `printf` with octal escapes (`\NNN`) to construct the IPC header and wire-format query. The `printf` of FreeBSD `sh` and `tcsh` does not support hexadecimal `\xHH` escapes (they are printed literally), and bash-specific `<(...)` process substitution is not needed:

```sh
# FreeBSD sh / tcsh compatible:
# Transmits "QUERY udp 127.0.0.1\n" + 2-byte length (29 bytes) + query for "example.com A"
printf 'QUERY udp 127.0.0.1\n\000\035\022\064\001\000\000\001\000\000\000\000\000\000\007example\003com\000\000\001\000\001' | ./my_plugin.py | hd
```

Alternatively, you can use a portable Perl one-liner to generate the test query stream:

```sh
perl -e '
  my $hdr = "QUERY udp 127.0.0.1\n";
  my $qname = "\x07example\x03com\x00";
  my $pkt = pack("n6", 0x1234, 0x0100, 1, 0, 0, 0) . $qname . pack("n2", 1, 1);
  print $hdr . pack("n", length($pkt)) . $pkt;
' | ./my_plugin.py | hd
```

### 3. Intentional Silent Drop (Blackholing)
To drop queries silently without sending any reply to the client (for rate limiting, DDoS mitigation, or simulating network loss), write a 2-byte length of `0` (`\x00\x00`):

```python
# Python example of dropping a query silently
stdout.write(b'\x00\x00')
stdout.flush()
```
KariDNS sends no response for that query (the exchange still counts as successful).

### 4. Oversized UDP Replies with `disable-auto-tc-flag yes`
With `disable-auto-tc-flag yes;`, KariDNS forwards whatever the plugin returns. A UDP reply larger than the client's advertised buffer may be discarded or cut off by the client or the network, and one larger than the UDP maximum (65,507 bytes over IPv4) cannot be sent at all. In both cases the client times out instead of retrying over TCP. The plugin receives the transport in the `QUERY <proto> ...` line and should truncate UDP replies itself:

- Find the OPT RR (TYPE 41) in the query's additional section; its CLASS field is the client's UDP payload size (RFC 6891 §6.1.2). Treat values below 512 as 512 (RFC 6891 §6.2.5).
- If the reply exceeds the limit, return the header with `TC=1` (RFC 1035 §4.1.1) plus the question, with ANCOUNT/NSCOUNT set to 0. If the query had EDNS, include an OPT RR in the truncated reply (RFC 6891 §7).

The test plugin [`tests/mock_anomalous_dns_server.pl`](../tests/mock_anomalous_dns_server.pl) implements this in `apply_udp_tc_policy()`, for both plugin mode and its standalone mode (`--port`):

| Query over UDP | Limit / behavior |
|---|---|
| With EDNS | The EDNS UDP payload size (minimum 512) |
| Without EDNS | 1232 bytes (a deliberate choice for this test mock; RFC 1035 §4.2.1 specifies 512) |
| Truncated reply | `TC=1`, question only; OPT RR with UDP payload size 1232 when the query had EDNS |
| `tcp-size-<N>`, `packet-size-<N>`, `tcp-max-65535`, other scenarios | Truncated when over the limit |
| `udp-size-<N>` | Never truncated: exactly N bytes (up to 65,535), even over UDP. Replies above the UDP maximum fail to send, and the client times out |
| `edns-bufsize-exceeded` | Never truncated (the scenario deliberately exceeds the buffer with `TC=0`) |

TCP replies are never truncated. The behavior is covered by `tests/run_mock_anomalous_tc_test.sh`.

#### Size limits for large UDP replies
Large UDP replies sent as-is can hit these limits along the way:

| Limit | Where | Default (FreeBSD) | Largest reply that passes |
|---|---|---|---|
| `net.local.dgram.maxdgram` | Server: KariDNS Backend → Frontend IPC (80-byte header + reply) | 8192 | 8112 bytes. Set it to 65616 or more for 65,535 |
| `net.inet.udp.recvspace` | Client: default UDP receive buffer (reply + source address, 16 bytes for IPv4) | 42080 | 42064 bytes over IPv4 |
| IPv4 / IPv6 datagram size | Protocol (RFC 791, RFC 768, RFC 8200) | — | 65,507 bytes (IPv4), 65,527 bytes (IPv6) |

A reply KariDNS cannot send is logged instead of being dropped silently, for example `[Backend->Frontend IPC] dropped 1 UDP message(s): Message too long; reply exceeds net.local.dgram.maxdgram - IPC header`. A failed reply never causes the other replies in the same send batch to be dropped.

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)


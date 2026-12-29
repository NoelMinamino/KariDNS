# KARIDNS-CTRL(8) — KariDNS Reference Manual

```text
KARIDNS-CTRL(8)                KariDNS Manual                KARIDNS-CTRL(8)
```

---

## NAME

**karidns-ctrl** — the remote control channel of KariDNS: the client, and the process that a server runs for it

---

## SYNOPSIS

```sh
karidns-ctrl call    --server NAME [--state-dir DIR] [--timeout SEC]
karidns-ctrl call    --profile-fd N [--profile-out-fd M] [--state-dir DIR] [--timeout SEC]
karidns-ctrl enroll  --server ADDR[:PORT] --name NAME [--profile-out-fd M] [--state-dir DIR] [--timeout SEC]
karidns-ctrl keygen  --name NAME [--pubkey-out FILE] [--state-dir DIR]
karidns-ctrl rotate  --server NAME [--state-dir DIR] [--timeout SEC]
karidns-ctrl reset-clock --server NAME | --profile-fd N [--state-dir DIR]
karidns-ctrl --self-test | --version | --help
```

---

## DESCRIPTION

`karidns-ctrl` controls a [`karidns(8)`](karidns.md) server from another host, over UDP. It is for programs (the web administration, scripts) and for a management host. On the server itself use [`karictl(8)`](karictl.md), which needs none of this.

A host that may control a server is a **peer** of it. Root on the server lets each peer in once (*enrollment*), with rights of its own, and can throw it out at any time. The keys are post-quantum: ML-DSA-87 signatures, and a key exchange that is ML-KEM-1024 and P-384 together. The protocol, KDCTL/1, is described in [kdctl1-spec.md](kdctl1-spec.md). **The port answers nobody else**: a datagram that does not come from a peer gets no answer, not even an error, and what a peer is told is encrypted.

It needs OpenSSL 3.5 or later at run time, because older ones have no ML-KEM and ML-DSA. `karidns-ctrl --self-test` says whether the OpenSSL of this host can do it. There is no fallback to other algorithms. There are packages for FreeBSD 14 and 15, and, with the client commands only, for Debian 13 and Ubuntu 26.04 ([distribution.md](distribution.md) 2.9 and 3.5).

---

## THE SERVER SIDE

The package `karidns-ctrl` has to be installed on the server too. The channel is configured in [`karidns.conf(5)`](karidns.md) and is off without this block:

```
options {
    remote-control {
        listen-on { 192.0.2.1; };                 // UDP port 954
        allow-from { 198.51.100.0/24; };
        permissions-ceiling { read; reload-zone; notify; };
        user "karidns-ctrl"; tx-user "karidns-ctrl-tx";
    };
};
```

`karicheck conf` checks all of it, the self-test of the program included. The manager of `karidns` starts two processes and starts them again when one ends; UDP and TCP are not affected by either:

- **`karidns-ctrl serve`** has the keys and speaks the protocol. It runs as `user`, in capability mode, and cannot send to an address by itself.
- **`karidns-ctrl-tx`** sends what the other one gives it. It has no key and no cryptography, runs as `tx-user` locked into `/var/empty`, and refuses everything that is not a datagram of this protocol to an allowed address, and more than `bulk-rate-limit`.

Neither is started by hand. The keys, peers and replay records are in `state-dir` (`/var/db/karidns/ctrl`), which belongs to `user` and has mode 0700. Peers are managed with `karictl remote`.

**The clocks of both hosts have to be right** (within 120 s): run `ntpd` on both, and let it set the clock before `karidns` starts. A server whose clock is wrong is silent to every peer.

**The way between the hosts** has to carry datagrams of 1,200 octets: an MTU of 1,228, or 1,248 with IPv6, which every IPv6 link has. They are never fragmented. Through a tunnel with a smaller MTU there is no answer. NAT on the client's side is no problem: a session belongs to one address and port, and the next `call` makes a new one. If the NAT gives the client another port in the middle of a `call`, the answers that are missing are `lost`. With `allow-from` it is the address of the NAT that has to be allowed. Lost datagrams make a `call` slower: with 5 % loss it takes 1 to 3 s now and then, with 20 % some fail after 35 s.

**Backup and virtual machines.**

- An old copy of `state-dir` brings back a peer that was revoked or removed after the copy was made. After a restore look at `karictl remote peers`, and do it again.
- After a snapshot of a virtual machine was restored or cloned, restart `karidns` before that machine gets its network back. Two running copies of one session would encrypt different data with the same key and number.
- A replay record that is damaged or missing makes the peers wait for 250 s after the start; nothing has to be done.

**The firewall.** `allow-from` is checked by the program. A packet filter in front of it keeps a flood away from the program too. With `pf(4)`:

```
pass in quick on em0 proto udp from 198.51.100.0/24 to 192.0.2.1 port 954 no state
block in quick on em0 proto udp to port 954
```

The first rule that matches decides (`quick`), so the hosts that are allowed come first. `no state` needs a rule for the answers when the ruleset blocks what goes out: `pass out quick on em0 proto udp from 192.0.2.1 port 954 to 198.51.100.0/24 no state`.

**A flood of the port.** DNS and the local `karictl` do not suffer from it: `karidns-ctrl` reads at most about 20,000 useless datagrams a second and then pauses, with a warning in the log (`ctrl.flood`). The peers do suffer:

- **From about 20,000 datagrams a second on a `call` can fail**, whoever sends them, because the buffer of the socket runs over. Only the packet filter above prevents that: `allow-from` alone is checked after the reading. A longer `--timeout` gives a call more attempts.
- **Somebody who sees the traffic of a peer and can send with its address needs about 1,000 datagrams a second to keep this one peer out**; the filter lets them through, because it goes by addresses. The other peers are not affected. Such an attacker is on the path between the two hosts: a tunnel (`wg(4)`) or another path takes the peer out of its sight.

While no process has the port open the kernel would say so with an ICMP message. The manager keeps the port bound for as long as it runs, also when `karidns-ctrl` ends. Before the server starts and after it ends anybody can see that the port is closed.

---

## ENROLLMENT

1. On the server, as root: `karictl remote enroll --name web1 --allow read,reload-zone`. It prints a code, which is good for one use within 10 minutes. Bring it to the other host on a way that nobody else can read.
2. On the other host: `karidns-ctrl enroll --server 192.0.2.1 --name ns1`, and type the code. (`--name` is what this host calls the server. The name of the peer is chosen on the server.)
3. Both hosts show the fingerprint of the key of the new peer. **Compare them**, then answer `y` on the server.

Whoever learns the code before step 2 could use it, and the comparison is what finds that out. When nobody can sit at both hosts, give the fingerprint in advance, and there is no question:

```sh
karidns-ctrl keygen --name web1
karictl remote enroll --name web1 --allow read --expect-fingerprint 0123456789abcdef0123456789abcdef
karidns-ctrl enroll --server 192.0.2.1 --name ns1
```

The first and the last command run on the client, the second one on the server. `keygen` prints the command for the server.

When the terminal of `karictl remote enroll` shows a note that the key of the client was revoked or belongs to a peer already, the code was right, but this key cannot be enrolled. The client is told nothing and waits. See **NEW KEY**.

---

## NEW KEY

A host has one key, and shows it to all of its servers. A server that has revoked it does not take it again, so the host needs another one there. A state directory of its own is the way to have a second key: the other servers go on with the first one.

```sh
karidns-ctrl enroll --server 192.0.2.1 --name ns1 --state-dir $HOME/.karidns-ctrl-ns1
karidns-ctrl call   --server ns1 --state-dir $HOME/.karidns-ctrl-ns1 < requests.jsonl
```

The first command makes the key, if there is none in that directory. Remove `servers/ns1` from the old directory: it is of no use any more. When the key was revoked on all servers, because somebody else may have it, remove the whole old directory instead and enroll everywhere again.

When the note says that the key belongs to a peer already, and that peer is this host (`servers/` was lost, for example), no new key is needed: `karictl remote remove NAME` on the server, then enroll again with the same key. Not when somebody else may have the key: then `karictl remote revoke`, and a new key.

---

## ZONES FROM OTHER SERVERS

A server that takes the zones of a feed from another one (`replicate` in [`karidns.conf(5)`](karidns.md)) is a peer of that server, its **upstream**, with the right `bulk-get`. `karidns-ctrl serve` makes the connection. Its key and the profiles of the upstreams are in the `state-dir` of `remote-control`, in the same files as those of a client, and this command puts them there. It has to run as `user`, to whom the directory belongs:

```sh
karictl remote enroll --name ns2 --allow bulk-get                   # on the upstream; then on this server:
su -m karidns-ctrl -c "karidns-ctrl enroll --server 192.0.2.1 --name ns1 --state-dir /var/db/karidns/ctrl"
```

- **The name** after `--name` is the one that `upstreams` has. Its address in the profile does not count: the connection goes to the one in the configuration.
- **Nothing has to be started again**: the files are read for every new connection, which is tried 1, 2, 4 ... 60 s after the last one. `rotate` and `reset-clock` work beside a running server in the same way, with `--state-dir`.
- **Several upstreams** of a feed are used in their order. The next one is used when nothing has come from the one before for 60 s, and also when that one gives its list of zones, but for two minutes nothing of the zones that are needed, for example because its disk is full: then it is left alone for ten minutes, and `karictl zonestatus` of a zone of the feed says until when, and why. The ones in front are asked once a minute, and are used again as soon as one of them gives its list of zones. **An upstream that got its zones from another server itself is only used when what it has is not older than what is here**, so a change never brings back an older state. When it has not heard of the server where the zones begin for two minutes, the others are asked, and one that has is used. An upstream where the zones are primary zones is always right, also with an older state: before an old backup goes into service there, take its `publish-feed` out. An upstream that is slow, or is busy now and then, stays in use. When all of them have the same trouble, the one in use stays, and is asked again and again.
- **A change** is here as soon as the upstream says so. Six feeds from the same upstream can wait for that at the same time. With more of them they take turns, and it can take longer until a change is seen: with *n* feeds 30 × (*n* − 5) / *n* seconds at most, that is 9 s with 7 feeds, 15 s with 10, 21 s with 16. When an upstream has been started again, the new connection comes within 30 s.
- **A transfer that breaks off goes on where it was**, also over a new connection, as long as neither of the two processes has been started again.
- `karictl zonestatus` says which upstream is in use, or why there is none:

| It says | |
|---|---|
| `there is no client.key ...`, `there is no profile of this name ...` | the server was not enrolled there, or not as `user`, or not into this `state-dir` |
| `the state directory ... must be owned by ...` | `servers/` or `seq/` was made by another user |
| `no answer: ...` | address, firewall, a clock that is wrong by more than 120 s, a key that is unknown or was revoked there, or the upstream is down. They all look the same |
| `the last timestamp sent to it is ... ahead of this clock` | the clock of this host was wrong, or is: `karidns-ctrl reset-clock` when it is right |
| `there is no way to its address` | this host has no route to it |
| `it has no feed of this name for this server` | `publish-feed` there has another name, or this server is not among its `peers` |
| `this server does not have the right bulk-get there` | the right was not given with `enroll`, or `permissions-ceiling` there does not have it |
| `it has no whole manifest of this feed yet` | the upstream has just started, and still reads its zones |
| `in use, and behind: ... changes are still to come` | its zones change faster than they come over the line. They come one step after the other, and are confirmed when the last one is here. When it stays like this the line, or one of the two servers, is too slow for that many changes |
| `it has an older state than this server` | it takes the feed from another server itself, and has not heard of the first one for longer than this server. The zones stay as they are, and their time runs. It is asked again every minute |
| `it has not heard of the server where the zones begin for 2 minutes or more, ...` | the upstream takes the feed from another server and has lost it, and so has every other upstream. The zones stay, and expire when it does not come back |
| `it gives its manifest, but not what is in it: ...` | its list of zones comes, and for two minutes nothing of the zones or of a part of the list; behind the colon is what it says. `busy`: it serves too many others, or less than 10 % of the file system with its `state-dir` is free (its log says that) |
| `this server did not take its manifest` | this server has no memory for the list, or cannot read it: see its log |

---

## COMMANDS

`call`
: Reads requests from standard input, sends them to the server in one session, and writes the answers to standard output. See **REQUESTS** and **ANSWERS**.

`enroll`
: Makes this host a peer of a server. The code is read from the terminal without echo, or from standard input. It waits for the approval on the server, 600 s unless `--timeout` says otherwise.

`keygen`
: Makes the key of this host, if there is none yet, and prints its fingerprint. `--pubkey-out` writes the public key to a file, for `karictl remote enroll --pubkey`.

`rotate`
: Gives this host a new key, for one server after the other: the old key goes when the last server that knows it has the new one. **If somebody else may know the key, do not rotate it**: whoever has it could rotate it first. Revoke the peer (`karictl remote revoke`) on every server that knows the key, and enroll again with a new one (**NEW KEY**).

`reset-clock`
: Forgets the time of the last connection. Only for the case that the clock of this host was far ahead when it connected and has been set back: `call` then says that the last time stamp is ahead of the clock. When the clock of the server was ahead as well, the server stays silent all the same: `karictl remote peers` there says until when, and `karictl remote remove` with a new enrollment ends it at once.

`serve`
: For the manager of `karidns` only.

`--self-test`
: Known-answer tests of every algorithm. 0: this OpenSSL can do it.

---

## OPTIONS

`--server NAME`
: The name that this host gave the server when it enrolled. For `enroll`: its address, `192.0.2.1`, `192.0.2.1:954` or `[2001:db8::1]:954`. Without a port: UDP 954. No host names: a name server under repair should not be needed to repair it.

`--name NAME`
: 1 to 63 characters of `A-Z a-z 0-9 . _ -`.

`--state-dir DIR`
: Where the key and the servers of this host are kept (default `$HOME/.karidns-ctrl`). It is made with mode 0700, and has to belong to the caller.

`--timeout SEC`
: 1 to 600: how long the whole run may take (15).

`--profile-fd N`, `--profile-out-fd M`
: The profile of the server is read from descriptor N, not from the state directory. One that has changed is written to descriptor M. See **PROFILES**. N and M are 3 or more.

---

## REQUESTS

One JSON object per line, at most 1,024 lines, 64 KiB each and 1 MiB together:

```
{"id":"1","op":"reload-zone","zone":"example.test","view":"internal"}
{"id":"2","op":"zonestatus","zone":"example.net"}
```

**All lines are checked before anything is sent.** One that is wrong ends the run with status 2 and `line N: reason`, and nothing was done. An unknown member, a member twice or one that the operation does not have is an error too.

| Member | Type | For |
|---|---|---|
| `id` | string of 1 to 64 characters, different on every line | all; the answer has it |
| `op` | string | all |
| `zone` | string | `zonestatus`, `observatory`, `reload-zone`, `notify`, `retransfer`, `rollback`; `stats`, `plugins` (optional) |
| `view` | string | the same, optional |
| `force` | true / false | `reload-zone` |
| `local` | true / false | `rollback` |
| `if_serial` | number | `reload-zone`, `notify`, `retransfer`, `rollback`: only if the zone has this serial |
| `pattern`, `limit`, `cursor` | string, number, string | `obspage`: which zones, how many, and where to go on (`next_cursor` of the last answer) |
| `all` | true / false | `obspage`: all pages that have rows, one after the other, up to `limit` rows (100,000) |
| `request_id`, `if_instance` | 32 hexadecimal digits each | to repeat an earlier request: both, from the line that came back |
| `query_request_id` | 32 hexadecimal digits | `result` |

| Operation | Right |
|---|---|
| `hello`, `result` | any peer |
| `status`, `zonestatus`, `observatory`, `stats`, `obspage`, `dbstatus`, `store`, `ipcstats`, `plugins` | `read` |
| `reload`, `reload-zone`, `reconfig`, `notify`, `retransfer`, `rollback` | the right of the same name |

They do what the commands of [`karictl(8)`](karictl.md) do. A peer needs the right, and `permissions-ceiling` of the server has to allow it. What is not in this list cannot be asked for from afar at all: `stop`, `trace`, changes of the store, `reload -force`, and everything about peers. (The right `bulk-get` is for servers that fetch zones over this channel. `call` has no operation for it.)

`result` asks what became of a request whose answer was lost (`query_request_id`).

---

## ANSWERS

One line per request, as soon as it is there, not in the order of the requests:

```
{"id":"2","op":"zonestatus","status":"not-found","request_id":"07...","instance":"41...","text":"zone not found"}
{"id":"1","op":"reload-zone","status":"ok","request_id":"9f...","instance":"41...","text":"reloaded"}
```

| Member | |
|---|---|
| `id`, `op` | those of the request |
| `status` | below. Programs decide on this one, and on `code` |
| `request_id` | names this request; for `result` and for a repetition |
| `instance` | names this run of `karidns-ctrl` on the server; missing when there was no session |
| `code` | the stable code of an error ([errors.md](errors.md)), when there is one |
| `text` | for people; may change in any version |
| `data` | what was asked for. Counters are numbers up to 2^64-1. Lists are in `data.rows`; `data.next_cursor` says that there is more |
| `more` | only with `all`: `true` on every page but the last. All pages have the same `id` |

| `status` | Was it done? |
|---|---|
| `ok` | yes |
| `denied`, `unknown-op`, `bad-request`, `not-found`, `ambiguous-view`, `precondition`, `too-large` | no |
| `failed` | no; **but with the `code` `zone.load.failed` or `tls.cert.refused` the new configuration is applied**: only the zones, or the certificates, that `text` counts were not taken, and the log names them |
| `busy` | no. `call` repeated it until the time was up |
| `instance-changed` | no. `karidns-ctrl` was started again on the server: look at the state first |
| `postponed` | accepted, and done later |
| `in-progress` | only as an answer to `result` |
| `backend-down` | no: the DNS process does not answer the control channel |
| `timeout`, `lost` | **not known**: `result`, or a look at the state, says more. `call` never repeats something that changes the server |
| `no-answer` | no: there was no session, and nothing was sent |

- `status` has the counters of `karictl status`, and behind them those of `karidns-ctrl` on the server (`ctrl_handshakes`, `ctrl_drop_...`, as in `karictl remote show`).
- Of DNS over TLS, `stats` has only the queries (`queries_dot`) and the zone transfers to others (`transfers_out_tls_done`, `_rejected`, `_aborted`). The other counters of `karidns-tls` (`karictl tlsstats`, and `tls` in `karictl stats -f json`) can only be read on the server.
- `zonestatus` of a secondary has `expired`. The lines that `karictl zonestatus` shows are in `text`. A secondary that never had its zone has `"expired":false` and serial 0.
- `observatory` answers `not-found` also for a zone that exists and is not in memory (zones of a database). Whether a zone exists is a question for `zonestatus`.
- `obspage` gives at most 128 zones at a time. `observatory` needs a `zone`; when that is in too many views for one answer (`too-large`), name a `view`.
- `stats` and `observatory` look at every zone, in the thread of the server that also answers `karictl`: with 100,000 zones about 40 ms and 26 ms each time, and more with more zones. A peer that asked for `stats` without a pause made `karictl` wait for about 0.12 s. DNS is answered by other threads.
- A `reload` whose `permissions-ceiling` takes a right away from the peer that asked for it ends the session of this peer. Its answer can be `lost` then; `result` has it.

Everything that comes from the server is escaped: no control character reaches a terminal or a log.

---

## PROFILES

What a host knows about a server is its profile, one JSON object: `servers/NAME` in the state directory, or `--profile-fd` for a program that keeps the profiles of its users somewhere else.

```
{"v":1,"name":"ns1","addr":"192.0.2.1:954","pk":"...","locator":"...","key_fpr":"...","approved":true}
```

- There is no private key in it, but **it is confidential**: whoever has it can disturb the connections of this peer.
- `key_fpr` names the key of this host that the server knows. The profile is of no use with another key.
- When the server gets a new key, the profile gets a member `next`. With `--profile-fd` that takes two runs: the first one writes the profile with `next` to `--profile-out-fd`, and the next run that is given this profile tells the server that the key has arrived. Until then the server says that this peer has not confirmed the new key.
- A profile that has changed is written as a whole, and more than one can come in a run: each is a line, and **the last line counts**. Without `--profile-out-fd` there is a warning.
- `enroll` writes the profile twice: with `"approved":false` before the question is asked on the server, and with `true` afterwards. A caller that has only the first one can use it: if the peer was approved after all, it works.

`client.key` and `seq/` stay in the state directory in any case. `seq/` has the time of the last connection to each server. One run at a time connects with the same key to the same server; others wait for it.

---

## EXIT STATUS

| Status | |
|---|---|
| 0 | done; `call`: every answer is `ok` |
| 1 | `call`: at least one answer is not `ok`; `enroll`: not approved |
| 2 | usage, a wrong request, or an error on this host. Nothing was sent, and standard output is empty |
| 9 | no answer from the server: a wrong address, a firewall, a clock that is wrong, a key that is not known or was revoked, or the server is down. They all look the same |

---

## SECURITY NOTES

- On FreeBSD the client enters capability mode before it reads the first datagram. **On Linux there is no such sandbox**: run it as a user of its own.
- No key, code or secret is in the arguments or in an output. `karidns-ctrl` sees to it that it leaves no core file.
- A peer with `reload` or `reconfig` makes the server read its own files again. It cannot change them.
- Revocation is immediate, also for a session that is open. A request that the DNS process has accepted before goes on, and `karictl remote revoke` names it. A revoked key is refused from then on, also with a new code. (The list has room for 16,384 keys; when it is full the oldest one is forgotten, with a warning.)

---

## FILES

`$HOME/.karidns-ctrl/`
: `client.key`, `servers/NAME`, `seq/`.

`/var/db/karidns/ctrl/`
: On the server: `server.key`, `peers`, `replay`, and `client.key`, `servers/NAME` and `seq/` for the servers that it takes zones from.

`/var/run/karidns/ctrl-admin.sock`
: On the server: the socket of `karictl remote`.

`/usr/local/libexec/karidns-ctrl-tx`
: The program that sends for `karidns-ctrl serve`.

---

## SEE ALSO

[`karidns(8)`](karidns.md), [`karictl(8)`](karictl.md), [`karicheck(8)`](karicheck.md), [kdctl1-spec.md](kdctl1-spec.md), [errors.md](errors.md)

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

```text
KariDNS                         December 2026               KARIDNS-CTRL(8)
```

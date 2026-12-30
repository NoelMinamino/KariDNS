# KARIDNS-SIGNER(8) — KariDNS Signer Daemon

## NAME

**karidns-signer** — keeps the zones of a KariDNS database (PostgreSQL or SQLite3) signed: static DNSSEC, signed again before the signatures run out and whenever a zone changes

## SYNOPSIS

```text
karidns-signer [-c <config>]
karidns-signer [-c <config>] --check
karidns-signer --version | -h | --help
```

## DESCRIPTION

`karidns-signer` is a Node.js daemon that **orchestrates** the signing of the zones in a PowerDNS 5.1 database that [`karidns(8)`](karidns.md) serves through [`karidns-dbloader(8)`](karidns-dbloader.md). It does no DNSSEC arithmetic and does not touch the zone data itself. **Since 0.8 it runs no BIND tool**: KariDNS's own [`karidns-signzone(8)`](karidns-signzone.md) makes the keys and the signatures, with the options and the behaviour of BIND 9.20 `dnssec-keygen` / `dnssec-signzone` that the signer used until 0.7 (BIND is a test oracle of the project, not a dependency):

| Task | Done by |
|---|---|
| generate keys | `karidns-signzone keygen --json` (the key text on standard output, no file) |
| the DNSKEY RR and the key tag of a key | `karidns-signzone key dnskey` |
| sign the zone (NSEC / NSEC3 chain, RRSIG, SOA serial, optional ZONEMD) | `karidns-signzone sign` (its own verification step unless `verify no`) |
| read the zone, write the DNSSEC records back | [`karidns-zone`](karidns-zone.md) (`export --signer`, `import --signer`) |
| check the signed zone | [`karicheck zone`](karicheck.md) |
| ask the server to read the zone | a row in `karidns_reload_requests` (PostgreSQL) or `karictl reload` (SQLite3) |

What Node does itself: the schedule (`karidns_signer_state`), the key requests (`karidns_key_requests`), the keys (the `cryptokeys` rows are handed to `karidns-signzone` on **descriptor 3**, `--keys-fd 3`: never in an argv word, the environment or a file), and the child processes. The only npm package is `pg` (exact version, `package-lock.json`, installed with `npm ci --ignore-scripts`); SQLite3 uses the `node:sqlite` of Node. Node 22.13 or newer is needed (the package uses Node 24).

The signer serves the model of the rest of KariDNS: **static** DNSSEC. The signed zone is data in the database, the server serves it as it is. There is no online signing, **no automated key rollover** (the procedure is the operator's, below), and no CDS / CDNSKEY publication; those belong to a later release.

A zone is the signer's when it has the domain metadata `X-KARIDNS-SIGNER` = `1`. The signer sets it itself: **a key request of kind `enable` is how a zone is put under the signer** (below), or `karidns-zone import --signer` of a zone you signed yourself.

## OPTIONS

`-c`, `--config` *file*
: The configuration file. Default `/usr/local/etc/karidns/karidns-signer.conf`.

`--check`
: Read the configuration, check the permissions of the work directory and of the `conninfo-file`, that the SQLite3 file can be opened for writing, the versions of `karidns-signzone`, `karidns-zone` (and that it has the driver of `database`), `karicheck` and, with SQLite3, `karictl`, and whether `karidns-signzone` can use algorithm 18 here (it reads the published example key of draft-westerbaan-dnssec-mldsa-04 and wants its key tag 59829: `ok: algorithm 18 (MLDSA44): karidns-signzone can sign with it`, else `warning: algorithm 18 (MLDSA44) cannot be used here, key requests for it fail: <why>`, for instance with an OpenSSL older than 3.5; a `karidns-signzone` that refuses `key dnskey` or does not answer it, such as one made before 0.8, is `problem: karidns-signzone (<file>) does not answer "key dnskey" (<why>): ...`, since the signer could read no key with it). With PostgreSQL it connects to the database (the `conninfo-file`, as the daemon does) and reads the row level security policies of the signer's role on `records` from `pg_policy`: an insert or delete policy of the signer that does not let it write ZONEMD (made before 0.8) is `problem: the row level security policies of the signer's role on records do not let it write ZONEMD (<names>; made before 0.8): apply db/karidns_ext.pgsql.sql again`; when no policy of the signer applies to the role there is nothing to check, and the line says so: `ok: ...: none to check, row level security does not bind this role` (the owner of the tables, for instance), or a warning when row level security does bind it or there is no table `records` on its search path (`db/karidns_signer_role.pgsql.sql` was not applied, or `schema` is wrong); a database that cannot be asked is a warning. Then it exits. Every line is `ok: ...`, `warning: ...` or `problem: ...`; an obsolete key of the file (`bind-tools`) is a warning. Exit status 0 when fine, 1 when there is a problem. It changes nothing; with SQLite3 it does not open the database.

`-v`, `--version`
: Print the version.

`-h`, `--help`
: Print the usage.

**Signals.** `SIGTERM` and `SIGINT` stop the daemon after the zones that are being signed are finished (their work directories are wiped), exit status 0; a second signal does not interrupt a zone. `SIGHUP` reads the configuration file again: a file with a mistake is refused and the old settings stay. `database`, `conninfo-file`, `sqlite-file`, `schema` and `work-dir` need a restart (SIGHUP logs a warning and keeps the old value; when the new file does not fit the kept values, for instance `database` changed from `sqlite3` to `pg` and the new file has no `karictl-config`, the whole new file is refused and the old settings stay); so do `log` and the paths of the tools (`karidns-signzone`, `karidns-zone`, `karicheck`, `karictl`), which are read at start only. Everything else (`workers`, the signature times, `verify`, `nsec3-opt-out`, `zonemd`, the per-zone sections, `timeout`, `debounce`, `karictl-config`, `karictl-socket`) is used from the next zone on.

**Exit status.** 0 after `SIGTERM` / `SIGINT`, or for `--help`, `--version` and a fine `--check`; 1 for a configuration or database problem, a fatal error while running (for instance the database ended the connection, below) or a `--check` problem; 2 for a usage error.

**When the database ends the connection** (PostgreSQL: the server is stopped or restarted, a failover, `pg_terminate_backend()`), the signer does not connect again in the same process. It logs `fatal: ...`, waits for the zones that are being signed (what of their work needs the database fails) and exits with status 1. The rc script starts it again 10 s later (also while the database is still away: the start fails with status 1, and it is tried again). Whoever runs the signer without the rc script needs a supervisor that does the same.

## CONFIGURATION FILE

Lines of `key = value`; `#` starts a comment (in a value, after white space); a value may be in double quotes; `[zone <name>]` starts the section of one zone. A key written twice in one place, an unknown key and a bad value are errors that name the line. Durations are a number with an optional unit `s`, `m`, `h`, `d` or `w` (a bare number is seconds). `karidns-signer.conf.sample` shows all of it.

**The file itself.** It holds no secret, but it decides which tools run and which database is written, so it is checked like the other files of the service when the signer starts, when `--check` runs and at every `SIGHUP`: a regular file (not a symbolic link; `-c` names the file itself), owned by root or by the signer's user, and not writable by the group or other users (read access is fine). Otherwise the start stops with the reason and the command that fixes it, for instance `... has mode 0664: the group or other users can change it; chmod go-w ...` or `... belongs to uid 1001, not to root or to the user running karidns-signer: chown root ...`; a SIGHUP that finds such a file keeps the old settings and logs the reason.

| Key | Default | Meaning |
|---|---|---|
| `database` | (required) | `pg` or `sqlite3`. |
| `conninfo-file` | | `pg`: the file with the connection string of the signer's role. A regular file (no link) owned by the user the signer runs as, mode `0600` or `0400` (checked like the loader checks its own). Keywords: `host`, `port`, `dbname`, `user`, `password`, `sslmode`, `connect_timeout`, `application_name`; another keyword is refused. The file is opened once without following a link, and its owner and mode are checked on what was opened (a file swapped in after the check is never read). The Node driver has no opportunistic TLS: `sslmode=disable`, `allow`, `prefer` and no `sslmode` all mean plain text. To a host that is not local (a Unix socket directory, `localhost`, `127.0.0.0/8` and `::1` are local) **`allow` and `prefer` are refused**: `--check` names the problem `conninfo-file FILE: conninfo: sslmode=prefer to HOST would be plain text (karidns-signer does not negotiate TLS): use sslmode=disable for plain text on purpose, or require / verify-full` and the signer does not start; write `disable` for plain text on purpose. With `disable` or no `sslmode` to such a host, `--check` prints `warning: the connection to the database at HOST is not encrypted (sslmode=X); use sslmode=verify-full (require encrypts but does not check the server)` and the start logs it; that is a warning, not a refusal. A file that does not parse is a problem of `--check` too. `require` encrypts but does not check the server's certificate; `verify-full` does. `sslrootcert` is not read: a certificate from your own CA needs that CA in the service's environment (`NODE_EXTRA_CA_CERTS=/path/to/ca.pem`). |
| `schema` | the role's `search_path` | `pg`: the schema of the PowerDNS and `karidns_*` tables. |
| `sqlite-file` | | `sqlite3`: the database file. The user needs write access to the file **and its directory** (`<file>.signer.lock` is created there, WAL files too). The file holds the private keys of the zones: when other users (not the owner, not the group) can read it, `--check` reports a problem and the start is refused (`sqlite-file ... has mode 0644: other users can read the signing keys in it; remove their access: chmod o-rwx ...`). Group access is fine (the loader reads the file through a group). |
| `karictl-config` | | `sqlite3`: the `karictl` configuration of the restricted key that asks the server to reload a zone (below). Required for `sqlite3`. |
| `karictl-socket` | from that file | `sqlite3`: the control socket (`karictl -s`). |
| `work-dir` | `/var/db/karidns-signer/work` | Where the work files of a zone (the zone text, no key: since 0.8 the keys go to `karidns-signzone` on a descriptor) live while it is signed: `<work-dir>/<zone>.<pid>.<n>/`, mode `0700`, files `0600`. It must be a directory of the signer's user with no access for group or others (checked at start). Put it on tmpfs (the rc script does). |
| `workers` | half of the CPUs, at least 1 | Zones signed at the same time (1 to 256). |
| `karidns-zone` | `/usr/local/bin/karidns-zone` | Must have the driver of `database` (`karidns-zone --version` lists them). |
| `karicheck` | `/usr/local/bin/karicheck` | |
| `karictl` | `/usr/local/bin/karictl` | `sqlite3` only. |
| `karidns-signzone` | `/usr/local/bin/karidns-signzone` | KariDNS's signer tool (0.8; it comes with `karidns-zone` in the database packages). |
| `bind-tools` | | **Obsolete since 0.8** (it was the directory of BIND's `dnssec-keygen` and `dnssec-signzone`): read and ignored, with a warning at the start, at every `SIGHUP` and in `--check` (`line N: bind-tools: karidns-signer runs no BIND tool since 0.8 ...: the setting is ignored, remove it`). Remove the line. |
| `validity` | `14d` | How long a signature is valid (`karidns-signzone sign -e now+validity`). At least 60 s. |
| `refresh` | `302400` (3.5 days) | A signature is made again when this much of its life is left. |
| `jitter` | `1d` | A random part of it, per run, is taken off the due time (and given to `sign -j`), so many zones do not all fall due at the same second. |
| `verify` | `yes` | `no` passes `-P` to `karidns-signzone sign`: no verification of the signed zone. |
| `nsec3-opt-out` | `no` | NSEC3 Opt-Out (RFC 5155 section 6) for the zone's chain; `-A`. It applies from the next run. |
| `zonemd` | `off` | `sha384` or `sha512`: a ZONEMD RR (RFC 8976, scheme 1 SIMPLE, hash 1 or 2) over the signed zone at the apex, signed, with the new SOA serial (`sign --zonemd`). Off by default (decision G1-D3): set it per zone. A ZONEMD of a signer zone is the signer's, like its RRSIGs: `export --signer` leaves it out, `import --signer` writes it or, with `off`, removes the one an earlier run made; a ZONEMD written into such a zone by another import is ignored. SIMPLE digests the whole zone on every run (RFC 8976 section 3.3.1: "probably not good for zones that are large and/or dynamic"). |
| `adt` | `no` | `yes`: the keys that a key request makes get the ADT flag (`keygen -f ADT`, flags 258 and 259; draft-ietf-dnsop-delext section 6.1), which tells a resolver that every referral of the zone proves which types the delegated name has. Set it for a zone with `DELEG` records, and only when **every** name server of the zone knows them: a referral of another server fails validation at resolvers that check the flag. Keys that exist keep their flags (another flag is another key tag, and another DS); one key with it is enough, so a new zone-signing key carries it into a zone that is signed already. |
| `debounce` | `5` | Seconds after the last change of a zone before it is signed again; a burst of changes waits at most 6 times as long (30 s). |
| `timeout` | `1800` | Seconds a child process may run (10 seconds to 7 days); then it is killed and the zone fails. |
| `log` | `stderr` | `stderr`, or a syslog facility (`daemon`, `local0` ... `local7`, ...): lines go to `logger(1)`, tag `karidns-signer`, priority `notice`. |

`validity`, `refresh`, `jitter`, `verify`, `nsec3-opt-out`, `zonemd` and `adt` can also be set per zone, in a `[zone <name>]` section; the zone name is plain LDH (letters, digits, hyphen, underscore; IDNs in their punycode form) and written once. A section applies to the zone however the database writes its name (`domains.name` in upper case or with a final dot: the names are compared in lower case, without the dot). The whole must satisfy `refresh > 0` and **`refresh + jitter < validity`** for the global values and for every zone (otherwise every signature would fall due at once); `--check` and `SIGHUP` say which one does not.

```text
database = pg
conninfo-file = /usr/local/etc/karidns/signer.conninfo
log = daemon
workers = 2
validity = 14d
refresh = 3d
jitter = 12h

[zone example.test]
validity = 30d
refresh = 7d
jitter = 2d

[zone optout.example.test]
nsec3-opt-out = yes

[zone digest.example.test]
zonemd = sha384
```

## SETUP

1. **The database** must be at schema version 3 with the signer's tables: apply `db/karidns_ext.pgsql.sql` or `db/karidns_ext.sqlite3.sql` ([`karidns-dbloader(8)`](karidns-dbloader.md), "The signer's tables"). PostgreSQL: `psql -v ON_ERROR_STOP=1 -v role=karidns_signer -v schema=public -f db/karidns_signer_role.pgsql.sql <db>` as the owner, then `GRANT karidns_signer TO <login role>` (or create the role with `LOGIN`). The script refuses a role that could bypass row level security.
2. **The signer's user.** The FreeBSD package `karidns-signer` (install one of `karidns-sqlite3`, `karidns-postgresql` or `karidns-db` first: it needs their `karidns-zone`) installs the program under `/usr/local/libexec/karidns-signer` with its `node_modules`, a wrapper `/usr/local/sbin/karidns-signer`, the rc script `karidns_signer`, `karidns-signer.conf.sample` and the user and group `karidns-signer`; it depends on `node24` only (0.8: no `bind-tools`; `karidns-signzone` comes with every server package, `karidns` too, and `karidns-zone` with the database packages only) ([Distribution Guide](distribution.md), 2.6). The signer must **not** run as root, as the server's user or as the database owner.
3. **The configuration file** and, for PostgreSQL, the conninfo file (`chown karidns-signer`, `chmod 0600`). Check it as the signer's user: `service karidns_signer configtest`, or `su -m karidns-signer -c 'karidns-signer --check -c /usr/local/etc/karidns/karidns-signer.conf'`. Before the first start the work directory does not exist yet: configtest says so (`work-dir ... does not exist yet: start makes it`) and `--check` reports it; configtest makes nothing.
4. **The server.** `database { signer-wait yes; }` is the default; see "The server waits for the signer". With SQLite3 add the restricted control key of the signer to the server (below).
5. **Start:** `sysrc karidns_signer_enable=YES; service karidns_signer start`. **The work directory.** An existing `work-dir` is never changed: it must be a directory of the signer's user with mode `0700` (what `--check` wants), else the start is refused. A missing one is made (the user's, `0700`) only in an existing parent, or in `/var/db/karidns-signer` (the home of the package's user, the parent of the default), which is made too, as root's with mode `0755`; any other missing parent, a relative path, a `.` or `..` component and a symbolic link in the path are refused (no chain of directories is made as root). **Every directory above the work directory must belong to root and be closed to others**: the work directory is the only one the user owns, so the user cannot rename a component of the path between the checks and what root does with it (`mount(8)` mounts on the target of a symbolic link, `install -d` changes the owner of what it finds there). A directory that others may write is accepted only with the sticky bit and when its next component is root's; so `/var/tmp/...` as the work-dir is refused. A `/var/db/karidns-signer` made by an earlier rc script belongs to the signer's user: the 0.7 package's post-install script gives it to root (that directory only); without the package the start and configtest are refused with the fix, `chown root:wheel /var/db/karidns-signer; chmod 0755 /var/db/karidns-signer` (the work directory below it stays the user's). The rc script mounts a tmpfs (`karidns_signer_tmpfs_size`, default 256m, mode `0700`) on the `work-dir` of the configuration file, starts the daemon with `daemon(8)` (restart after 10 s if it dies, for instance because the database was down at boot), sets `ulimit -c 0`, and unmounts the tmpfs on stop. Under the rc script standard error goes to /dev/null, so set `log = daemon` (or another facility) in the configuration file. `service karidns_signer reload` sends `SIGHUP`. `karidns_signer_cpuset="2-3"` starts it under `cpuset -l`.
6. **Put a zone under the signer** (next section).

**Upgrading from 0.7.** The signer needs `karidns-signzone` (every 0.8 server package installs it: `karidns`, `karidns-sqlite3`, `karidns-postgresql` and `karidns-db`; `karidns-zone` is in the database packages only) and no BIND: `pkg delete bind-tools` once nothing else uses it, and remove `bind-tools` from the configuration file (it is ignored with a warning). The keys in `cryptokeys` stay as they are. To ask for algorithm 18, a SQLite3 database made before 0.8 needs `db/karidns_ext_key_algorithms.sqlite3.sql` once (then `db/karidns_audit.sqlite3.sql` again); PostgreSQL gets the new constraint from `db/karidns_ext.pgsql.sql` applied again ([UPGRADING.md](UPGRADING.md)). Without it the `INSERT` of such a request fails on the table's `CHECK` constraint; nothing else changes. The warnings of the signer (MONITORING) are kept in a new column `last_warning`: SQLite3 gets it from `db/karidns_ext_last_warning.sqlite3.sql` (once), PostgreSQL from `db/karidns_ext.pgsql.sql`; without it they are in the log only, and `karidns-signer --check` says so. Restart the signer when the column was added.

**Upgrading from 0.6.** Two files that 0.6 accepted are refused (the start stops, `service karidns_signer configtest` names the file and the fix): a configuration file that is a symbolic link, belongs to another user than root or the signer's, or that the group or others can write (`chown root karidns-signer.conf; chmod go-w karidns-signer.conf`), and a SQLite3 `sqlite-file` that other users can read (`chmod o-rwx <file>`; 0.6 warned).

## KEY REQUESTS

A row in `karidns_key_requests` asks the signer for something. The WebAdmin files the rows (a global master or the zone's domain master); an operator can do it with SQL:

```sql
-- start signing example.test: a CSK, ECDSA P-256, NSEC3 without salt and with 0 iterations (RFC 9276)
INSERT INTO karidns_key_requests (domain_id, kind)
  SELECT id, 'enable' FROM domains WHERE name = 'example.test';
-- more of it: KSK + ZSK instead of a CSK, ECDSA P-384, NSEC instead of NSEC3
INSERT INTO karidns_key_requests (domain_id, kind, algorithm, key_type, nsec)
  SELECT id, 'enable', 14, 'ksk', 'nsec' FROM domains WHERE name = 'example.test';
-- the answer
SELECT r.id, d.name, r.kind, r.state, r.message FROM karidns_key_requests r JOIN domains d ON d.id = r.domain_id ORDER BY r.id DESC LIMIT 10;
```

| Column | |
|---|---|
| `kind` | `enable`: start signing the zone. The signer generates the first key (a `csk`) or keys (`key_type` `ksk` or `zsk` makes a KSK **and** a ZSK), signs the zone, stores the keys, and sets the metadata `X-KARIDNS-SIGNER`, `PRESIGNED` and (NSEC3) `NSEC3PARAM`. `add`: one more key (`ksk` or `zsk`; `csk` makes a key with the SEP bit, like `ksk`) for a zone the signer signs; the zone is signed again with it at once. The statement that stores the key answers an `add` request, so a crash in between never leaves it pending for a second key. A new key never has the algorithm and key tag of a key the zone has (RFC 4034 appendix B: the tag is 16 bits): the signer gives `karidns-signzone keygen --avoid` the pairs of the zone's keys (and of the key made before it in the same request), and `karidns-signzone` makes the key again itself (at most 64 times). |
| `algorithm` | 8 (RSASHA256), 10 (RSASHA512), 13 (ECDSAP256SHA256, the default), 14 (ECDSAP384SHA384), 15 (Ed25519), 16 (Ed448), **18 (MLDSA44, 0.8;** draft-westerbaan-dnssec-mldsa-04: pure ML-DSA-44, the key stored as `Private-key-format: v1.3` with its 32-octet seed). The table refuses every other number: 5 and 7 (SHA-1, MUST NOT for signing in the IANA registry; RFC 9904, which obsoletes RFC 8624), 12, 17, 19, 23. **Algorithm 18 needs OpenSSL 3.5 or later where the signer runs** (FreeBSD 15.1; not the base OpenSSL of FreeBSD 14.4, and no `openssl35` port is pulled in: decision G1-D4): elsewhere such a request fails with `karidns-signzone keygen (algorithm 18 (MLDSA44)): karidns-signzone: fatal: this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)`, and `--check` warns. An ML-DSA-44 key is 1312 octets and a signature 2420: the DNSKEY RRset of a KSK and a ZSK is about 5 KB, so DNSKEY answers go over TCP, and few validators know the algorithm yet. |
| `bits` | RSA only: 2048 to 4096 for a new key (0.8, decision G1-D6; default 2048). The table still takes 1024 to 8192 (a request of 0.7 can be one), and such a request fails with `RSA key size must be 2048 to 4096`. A 1024-bit key PowerDNS or an earlier release made stays usable. |
| `key_type` | `csk` (default; one key with the SEP bit signs everything), `ksk` (flags 257) or `zsk` (flags 256). |
| `nsec` | `enable` only: `nsec3` (default) or `nsec`. A zone that is signed already keeps its chain; the parameters are those of its `NSEC3PARAM` metadata. |
| `state`, `message`, `done_at` | `pending`, then `done` or `failed` with the reason. One pending request per zone: a second is refused until the first is answered. |

The requests are polled every 5 seconds, 50 at a time; when a batch is started in full, the next one is read at once, so a bulk of requests is not held to 10 zones per second. An `enable` request for a zone that has keys and the metadata `PRESIGNED` already (for instance a zone PowerDNS signed, keys in `cryptokeys`) generates **no** key: the signer takes over with the keys that are there. A zone with keys but without `PRESIGNED` is refused, because the server does not serve such a zone (no online signing).

**Where the keys go.** `karidns-signzone keygen --json` prints the new key as JSON (no key file is written anywhere): the key text without timing lines (Private-key-format v1.2 for 8 to 16, the form PowerDNS keeps in `cryptokeys.content`; v1.3 with the seed for 18), its algorithm, flags and key tag; `karidns-signzone key dnskey` reads the text back and must give the same key tag (RFC 4034 appendix B). The key is stored in `cryptokeys` (`flags` 257 or 256, `active` and `published` true) after the signed zone has passed `karicheck` and **before** the signed zone is imported (0.6 stored it after the import, and a crash in between left a served DNSKEY whose private key was lost), so a DNSKEY is never served without its private key in the database. If that `INSERT` fails (database failover, say) the signer tries again for about 10 minutes (15 times, from 1 s to 60 s) with the same key; if it cannot, nothing is written and the request is `failed` (`the new keys could not be stored ...: nothing was written, the zone is not signed; file the request again`). The same write puts `stored keys: cryptokeys <ids>` into the message of the pending request. A run that stops after the `INSERT` (the import fails, the zone changed while it was signed, the process dies) leaves the keys in `cryptokeys` and the zone unsigned; the loader refuses that version (keys without `PRESIGNED`) and the server keeps serving the last one. The next try of the request, or a new `enable` request of the zone, finds the rows by that note and signs with exactly those keys (`signing enabled with the keys an earlier try stored (cryptokeys <ids>)`); a failed request says so in its message (`the zone is not signed, the new keys are kept (stored keys: cryptokeys <ids>; ...): <the reason>`), whatever failed it: a failure recorded later (the zone kept changing, a database error before the note was read) keeps the note in front of its own reason. Keys the note does not name (a row added or removed by hand) make the zone refused as above.

## HOW A ZONE IS SIGNED

For each zone, in a work directory of its own (wiped on every path, also after an error and at start):

1. **Lock.** PostgreSQL: `pg_try_advisory_lock(hashtextextended('karidns-signer:' || current_schema() || ':<id>', 0))`, so several signer instances can share a database and a zone is signed by one of them (a zone that another instance holds is tried again after 30 s). The schema in the key is the one the server resolves: an instance without `schema` and one with `schema = public` take the same lock (an older instance without `schema` took another one: upgrade the instances together). SQLite3: one signer per database file. The lock is held by the kernel: `<file>.signer.lock` is a small SQLite file of its own that the signer locks with a `BEGIN EXCLUSIVE` transaction, switches to SQLite's exclusive locking mode inside it (`PRAGMA locking_mode = EXCLUSIVE`, one write, commit) and keeps open while it runs; SQLite keeps the file's lock (a `fcntl(2)` byte-range lock) until the file is closed, and the kernel drops it when the process ends, however it ends (`kill -9`, a crash, a reboot), so there is no stale lock to remove and no pid to trust. A second signer started on the same database waits one second for the lock (so that signers started at the same instant settle on exactly one) and then stops with `another karidns-signer (pid N) works on this database: <file>.signer.lock is locked` (the pid is the one the holder wrote into the file, for this message only). The lock file is left in place when the signer stops (removing it could let two signers lock two different files). Its path is not trusted, since the directory is writable and another account may write it too (a WebAdmin sharing the file): the signer creates a missing lock file itself (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600) and accepts an existing one only as a regular file owned by the signer's user with one link; a symbolic link, a directory, a FIFO or device, a file of another user (after a run as root, for a test: chown it to the service user or remove it while no signer runs) or a hard link stops the start with `cannot take the lock file <file>.signer.lock: it is ...` and is left as it is. After SQLite has opened and locked the file, the signer checks that the path still names the same inode and that the file has no tables before it writes to it. `node:sqlite` does not hand out SQLite's descriptor, so one window stays open: another account that can write the directory can swap the path between the check and SQLite's open and swap it back before the second look; the worst it gets is a short lock on the file it pointed to and a refused start, never a write to it unless that file is empty or a SQLite file without tables (then the pid goes into its header). Keep the database directory writable only by the signer's user (and the group of a WebAdmin you trust) to close it. A 0.6.x lock file (a pid as text) is not a database: the first 0.7 signer empties it and uses it, whatever pid it names, so stop the 0.6.x signer before you start 0.7 (a package upgrade restarts the service). The lock needs `fcntl` locks that work across processes, as on UFS and ZFS; a database on NFS is not supported.
2. **Keys.** The `cryptokeys` rows with `active` or `published` become the DNSKEY RRs of the zone: `karidns-signzone key dnskey --keys-fd 3` reads their text from descriptor 3 and gives each one's DNSKEY RR and key tag (a row it cannot read, such as algorithm 18 without OpenSSL 3.5, fails the run with the row named: `cryptokeys row N: <why>`). Two keys may have the same algorithm and key tag (RFC 4034 appendix B), and both sign; when one of them is withdrawn, its signatures go. Two rows with the same key are refused. The `active` ones sign. The zone needs an active key with the SEP bit (flags 257), because the DS record at the parent is made from one.
3. **Export.** `karidns-zone export --signer`: the zone as the input of `karidns-signzone sign`, without the NSEC / NSEC3 records (the database has none, and a zone that was changed since it was signed has no complete chain) and without the ZONEMD (0.8: the signer makes it again), but with all its other signatures, those over the chain too (0.6.1), so that the ones that still verify are kept. The DNSKEY lines are replaced by the ones of the keys.
4. **Sign.** `karidns-signzone sign -q -o <zone> -f <out> -O full -K <dir> -d <dir> -e now+<validity> -i <refresh+jitter> -j <jitter> -N increment -R -u [-3 - -H 0 [-A]] [-P] (-z | -x) [--no-reuse] [--zonemd sha384|sha512] --keys-fd 3 <in>`, the options of `dnssec-signzone` 9.20 with the same meaning; the keys come on descriptor 3 (keys named, as key files on the command line were), those that are published only marked as not active. A CSK or a lone key signs everything (`-z`); with a KSK and a ZSK only the KSK signs the DNSKEY RRset (`-x`), when every algorithm that has an active KSK has an active ZSK too; otherwise every key signs everything (a CSK that has just got a ZSK, an algorithm rollover from or to a CSK, KEY ROLLOVER below; `--no-reuse` once when it has ended). The SOA serial is increased by one (`-N increment`). Signatures that have more than `refresh + jitter` left are kept (`-i`), so a change does not re-sign the whole zone; a kept signature must verify (one that does not is made again: the signatures of the export come from a database other roles write). `-R` drops the signatures of keys that are no longer in the zone. `-u` (0.6.1) builds the chain again from the parameters above (a new salt, opt-out or NSEC <-> NSEC3 takes effect; without `-u` a chain with another salt is refused) and keeps every signature over it that still verifies. With `zonemd` the digest is made over the signed zone (RFC 8976 sections 3.1 to 3.4) and its RRset signed. The written zone is read back and verified unless `-P` (`verify no`).
5. **Check.** `karicheck zone <zone> <signed file>`.
6. **Write.** `karidns-zone import --signer --json` in one transaction: the DNSSEC rows are brought to the file's (0.6.1: only the rows that differ are deleted and inserted; rows that are the same stay, with their ids, and are not in the change log), the SOA serial updated, `ordername` / `auth` updated, the metadata set. If the zone changed since the export, nothing is written (exit status 3) and the signer starts again at once (up to 3 times in a row, then it counts as an error). The result carries the new serial, the **earliest RRSIG expiration**, the id of the write and the **zone generation** the write left (`karidns_zone_state.generation`, read in the transaction after its own writes; [karidns-zone.md](karidns-zone.md)).
7. **Reload.** PostgreSQL: a row in `karidns_reload_requests`, written in one statement with `signed_serial` and `signed_generation` of the state (step 8) right after the import (0.7: by `import --signer --reload`), so that no server sees the request without the state. SQLite3: `signed_serial` and `signed_generation` of the state (step 8) are written first, because the server compares them with the zone, then `karictl reload <zone>` with the signer's restricted key. A failed reload is a warning (the zone is signed; the server serves the old version until it reloads) and is repeated after 1 minute, doubling to 1 hour, without a new signature; until it works `last_warning` says so (`the server may still serve an older version of the zone: ...`), and a signer that is started again asks for these reloads at once. A zone that changed again between the signature and the reload is no failure: the next run signs the change and asks again. So is a reload the server did not confirm within its `db-reload-timeout` (a slow disk): the server goes on with it, and `karictl dbstatus` tells whether it failed after all.
8. **State.** `karidns_signer_state`: `signed_at`, `signed_serial`, `signed_generation`, `min_expire`, `next_due`, `attempts` = 0, `last_error` NULL, `last_warning` (0.8: what there is to say about the keys of the zone, else NULL). Keys of an `enable` request are stored now (see above) and the request is answered.

**Deviations from a plain `dnssec-signzone` run, and why.** `-i` is `refresh + jitter` (the run is placed up to `jitter` before the refresh point). No timing metadata is used (`-S` is not used) and `-Q` is not used (without timing metadata it would sign everything again on every run). The DNSKEY RRs of all active and published keys are appended to the input, because `sign` (as `dnssec-signzone` 9.20) takes the zone's DNSKEY RRset from the input. Since 0.6.1 the NSEC / NSEC3 chain is built again in every run, but the signatures over it that still verify are kept (the export carries them, `-u`), and `import --signer` writes only the DNSSEC rows that differ. Measured with BIND's `dnssec-signzone` (0.7) for one changed A record in a zone of 100,000 records (SQLite3, three runs each, median): the log of changed rows has 7 rows instead of 400,023, `dnssec-verify` accepts the result, and the run takes about 29 s instead of 31 s (CPU 37 s against 37 s; the importer needs 6 s instead of 12 s, the export 1.3 s and `dnssec-signzone` 3.5 s of CPU more, and the export 290 MB more memory). So the gain is mostly in what is written and what an IXFR and the audit log carry, not in time. A retired key (published, not active) keeps the signatures it made over RRsets that did not change until they are due (`refresh` + `jitter` before they expire); on a changed RRset its old signature goes. (0.7.x, and `dnssec-signzone` when it does not have the private key: the old signature stays also when it fails. BIND 9.20 as a resolver takes one failing signature for an answer and no more, `max-validation-failures-per-fetch`, and an NXDOMAIN answer has up to four signed RRsets: it answered SERVFAIL.)

**On error** nothing is written: the zone keeps its last good signed data. `attempts` is increased, `last_error` is set (cut to 1 KB, no key material), and `next_due` is now plus 1 minute, doubling to 1 hour. An operator who has fixed the cause resets it with `UPDATE karidns_signer_state SET next_due = <now>` (PostgreSQL: `now()`, SQLite3: `strftime('%s','now')`); the signer sees it within a few seconds. A zone whose `X-KARIDNS-SIGNER` metadata was removed is skipped and its state row dropped.

## SCHEDULING

* **Before expiry.** `next_due` = the earliest RRSIG expiration of the zone − `refresh` − a random part of `jitter`. (Not `signed_at + validity − refresh`: `-i` keeps older signatures that still have time, so some of them expire earlier than the new ones.) It is never sooner than one hour after a signing (or `validity` − `refresh` − `jitter`, when that is shorter): an earliest expiration that is already within `refresh` after a successful run (a wrong clock, for instance) is logged as a warning, and signing again at once would not change it. An expiration that is not a believable time (more than a year after the end of a fresh signature, or not a number) is logged and not stored; the zone is then looked at after `validity` − `refresh` − `jitter`. The due zones are read in `next_due` order with a limit (an index), so a million zones cost no full scan. A signer zone without a state row is due at once.
* **On change.** PostgreSQL: `LISTEN karidns_changes` (and a look at the change log every 30 s as a safety net); a look reads only the rows of the log it has not handed out yet: those above the highest `seq` it read and those of the transactions that were still open then (on a hot standby, and after a restart of the server, crash recovery, a failover or a checkpoint, every row again); after a restart, crash recovery or failover of the server (its system identifier, start time or `stats_reset` of `pg_stat_bgwriter` changed) the look is taken for a gap and the signer makes its catch-up scan of every zone, since commits whose WAL was lost may have their transaction ids given out again below its position; SQLite3: a poll of `karidns_changes` every 2 s. A change to a signer zone makes it due `debounce` seconds after the last change. The signer's own writes (the id the importer reports: the transaction id on PostgreSQL, the range of `seq` on SQLite3) are not changes; a record merged in without a serial bump is. A change that the signer had read when a run of the zone started (the signer reads the change log before it starts a run; a key request right after the zone was made) is covered by that run when it signs the zone: it is not signed a second time for it; a run that does not sign the zone (busy, locked, skipped, failed) leaves the change to make the zone due.
* **At start and every hour** a catch-up scan makes due the zones that have no state row, that changed after their last signature, or whose SOA serial is not the one the signer wrote (a disabled SOA row is not looked at, and a third word of more than 10 digits is no serial). A change log that was pruned beyond the signer's position triggers the same scan. A scan that fails is logged and tried again after 1 minute, doubling to 1 hour; the change log, the key requests and the due zones go on meanwhile. The change log is read 10,000 rows at a time on PostgreSQL.
* **"Changed after its last signature"** means: the zone's generation (`karidns_zone_state.generation`, which every writer grows once per transaction on PostgreSQL and once per changed row on SQLite3, under the lock of the row) is not `signed_generation`, the generation the signature left, or the state row has no `signed_generation` (written by 0.6: every signer zone is signed once after the upgrade). The same rule tells the loader which zones wait (below). A running signer still saw such a change in the change log, but one that was stopped or restarting then (or found the log pruned) never signed it, and a start of the server or the loader served it unsigned until the zone was signed again for another reason. The generation has no such gap: a writer that commits after the signature grows it past `signed_generation` whenever its transaction began, and on PostgreSQL any writer that commits after the snapshot of the signature and changes the zone before the signature has written to it makes the signature fail (a serialization failure, exit status 3: the zone is signed again); one that changes the zone after that waits for the signature's COMMIT and then grows the generation past it. Times are not compared any more (`signed_at` is shown, in the state and the monitor view, nothing else). A database without the column is refused: the signer does not start and names the SQL file to apply ([UPGRADING.md](UPGRADING.md), section 5); the loader fails the load the same way.
* **Workers.** `workers` zones are signed at a time. A database that is busy (exit status 4 of `karidns-zone`, or a PostgreSQL write that was rolled back for a concurrent update: `could not serialize access`, `deadlock detected`) is tried again after 5 s, doubling to 1 minute; nothing was written.
* **A database that does not answer** (PostgreSQL). A statement ends with an error after 15 minutes, and after 1 minute of waiting for a lock: what it was for is tried again, as after any error. When the server does not answer at all (it hangs, or the network is gone), the signer gives the connection up after 16 minutes at the latest, waits for the zones that are being signed, stops with exit status 1, and the rc script starts it again 10 s later. At the start it waits 1 minute for a connection (`connect_timeout` of the conninfo changes that). Before, it waited without an end and signed nothing.

## THE SERVER WAITS FOR THE SIGNER

A change to a signed zone (by the WebAdmin, a script, `karidns-zone import`) puts records into the database that have no valid signature yet. A validating resolver must never see a changed RRset with a stale signature, so with `database { signer-wait yes; }` (the default; [`karidns(8)`](karidns.md), "The signer's zones") the loader **does not reload a zone with `X-KARIDNS-SIGNER` = 1 because of the change log**. It reloads on a reload request, the signer's after it has written the signatures, when `karidns_signer_state` says that the zone is signed; a request for a zone that has changed since is held (0.8), and the loader looks at the state of the zones that wait every `poll-interval`. Until then the server serves the last signed version. Consequences:

* **Latency.** A change is served `debounce` + the signing time + the reload later. The signing time of a small zone is a fraction of a second; see the measurements.
* **A zone that changes faster than the server can read it** stays at its old, rightly signed version until the changes come more slowly ([`karidns(8)`](karidns.md), "The signer's zones"); a key rollover waits as long. After an hour the server logs the WARNING `db.signer.stuck`, every hour.
* **A stopped or failing signer** keeps changes from being served. `karictl dbstatus` shows `waiting for the signer: N zone(s): ...`; a count that does not go down means the signer is not working. `signer-wait no;` serves changes at once, unsigned.
* **Not held back:** a zone the server does not have yet, `karictl reload <zone> force`, `karictl reload -force` and a refused zone. In those moments an unsigned change can be served; the signer catches up within seconds. A comparison of every zone that the loader makes on its own (a gap in the change log, a replaced database file, a source without a change log, more one-zone reload requests at once than it queues) holds the zones this program's state says still wait, and a zone written while it runs; a body the server fetches later that turns out to be such a version does not replace the signed one.
* **Across restarts** (a change of behaviour: before, the start of the server or the loader released every hold): the loader reads from this program's state (`karidns_signer_state`: `signed_serial`, `signed_generation`, as under SCHEDULING) which zones wait, and the server keeps their signed version (the image in the zone store; without the store the version in memory when only the loader started again) until the signer has signed them. A zone whose metadata was removed meanwhile, or that the signer signed while the server was down, is read as it is. Without the store a restart of the server has no signed version: the zone is served as it is and that is said. A zone that waits more than an hour gets a WARNING every hour.
* **`memory-limit` without the store**: a zone that waits is kept in memory (as a pinned zone, counted against the limit, with a WARNING when the held zones keep the server above it); one whose data was already out of memory is read as it is when a query needs it, and that is said.
* **With the zone store** a change waits while any signed version is here: the image, or the version in memory when the store lost the image (a damaged image in `store-mode copy`, a degraded store), which is then held in memory; also when a newer body was asked for and has not come, or the last version was refused. When no signed version is here (a zone new to the server) the change is served as it is and the server says so: a WARNING in the log, `karictl dbstatus <zone>` "serving a version the signer has not signed yet", and `store.recon.signer.unsigned` in `karictl store` ([`karidns(8)`](karidns.md), "The signer's zones").
* **PowerDNS** on the same database reads it live and serves a change at once, signed or not. Keep it apart from the zones the signer signs.

## DATABASE ROLES, AND RELOADS WITH SQLITE3

**PostgreSQL.** The signer connects as the role of `db/karidns_signer_role.pgsql.sql` (row level security on). It reads the tables and `cryptokeys.content` and the change log; inserts and deletes the DNSSEC record types and ZONEMD (0.8; after an upgrade apply `db/karidns_ext.pgsql.sql` again: it makes the policies of the signer roles again; until then a zone with `zonemd` fails with a row level security error, and `--check` reports the policies); updates `ordername`, `auth` and the SOA serial (a trigger holds it to that); writes the three metadata kinds; **inserts** keys (no update, no delete); answers key requests (`state`, `message`, `done_at`); owns `karidns_signer_state`; inserts reload requests. It cannot write an A record, change a key or touch the users and grants. The WebAdmin's role files key requests and reads the state table; it cannot read `cryptokeys.content`. Details: [`karidns-dbloader(8)`](karidns-dbloader.md), "Roles and row level security". PostgreSQL 13 or newer.

**SQLite3.** There are no roles: the file is opened by the signer's user (and by the server's loader and the API), so keep the file and its directory in a group both can write, or run the loader's user and the signer under one account of your choosing. SQLite3 has no reload requests, so the signer asks the server over the control channel with `karictl`, with a key that can do **nothing but `reload-zone`**:

```text
# karidns.conf
key "signer" { algorithm hmac-sha256; secret "c2lnbmVyLXNlY3JldC0wMTIzNDU2Nzg5YWJjZGVmMDEyMw=="; };   # a secret of your own
control-channel {
    socket "/var/run/karidns/karidns.sock";
    keys { "signer" read-only yes allow-commands { reload-zone; }; };
};
```

```text
# /usr/local/etc/karidns/signer-karictl.conf (owner karidns-signer, mode 0600); karictl-config points here
socket "/var/run/karidns/karidns.sock";
key "signer" { algorithm hmac-sha256; secret "c2lnbmVyLXNlY3JldC0wMTIzNDU2Nzg5YWJjZGVmMDEyMw=="; };
```

The key may reload one named zone (`karictl reload <zone>`), never all, and can read nothing else of the server ([`karidns(8)`](karidns.md), "Restricted control keys"). The control socket must be reachable by the signer's user.

## SECURITY

* **No shell.** Every child process is `spawn(file, argv)` with absolute paths, a fixed environment (`PATH`, `LANG=C`, `LC_ALL=C`, `TZ=UTC`, `HOME`, and `LLVM_PROFILE_FILE` when it is set, which only a coverage build reads), a timeout and a cap of 1 MB on each output stream.
* **Zone names** are checked (canonical, plain LDH, no leading hyphen) before they reach a file name or an argv word.
* **Key material** exists only in the database, in the signer's memory and, for the time a key is made or a zone is signed, in the memory of `karidns-signzone`, which reads it from a pipe (descriptor 3), wipes every buffer that held it (`OPENSSL_cleanse()`), takes no core file and, on FreeBSD, signs in capability mode (Capsicum). **No key file is written** (0.8; until 0.7 BIND's tools needed `K*.private` files in the work directory), and no key is in an argv word (`ps` shows none) or in the environment. The work directory holds the zone text only; every file of it but the zone files (`export.zone`, `in.zone`, `out.zone`) and the DS sets (`dsset-*`) is still overwritten and unlinked after each zone and on every error path (the zone files of a run, which are public and can be hundreds of MB, are only unlinked); leftovers of a crash (`kill -9`) are wiped at the next start, also those of a pid that a live process has now, once nothing in the directory has been written for twice `timeout` and an hour (and always those of the signer's own pid). The key text is not zeroed in the signer's memory (JavaScript strings are immutable and small buffers share a pool, so a zeroing would give a false assurance). The rc script and the wrapper set `ulimit -c 0`. Keys and key text are never logged (a failure of `keygen` is reported from its standard error only); messages of the tools are cut to 1 KB.
* **Privilege.** Its own user, no root. The database role cannot write user data (above). The conninfo file is checked like the loader's; the configuration file must be a regular file of root or of the signer's user that nobody else can write, and the SQLite3 file must not be readable by other users (both are refused at the start).
* **The one npm dependency** is `pg` with an exact version and an integrity hash in `package-lock.json`; install scripts are off (`--ignore-scripts`), CI runs `npm audit --audit-level=high`.
* **The tools.** `karidns-signzone` parses the exported zone, which is data from your own database that other roles can write; it holds the keys while it does, so on FreeBSD the parsing, the signing and the check run in capability mode ([`karidns-signzone(8)`](karidns-signzone.md), "Sandbox"). It runs in the work directory as the signer's user.

## MONITORING

Look at `karidns_signer_monitor` (0.6.1; apply the new `db/karidns_ext.*.sql` again to get the view). It has one row per zone the signer keeps (`X-KARIDNS-SIGNER = 1`) with its `karidns_signer_state` columns and a `status`, the first that applies of `expired` (the earliest RRSIG expiration, `min_expire`, has passed: validating resolvers refuse the zone now), `failing` (`last_error` is set), `overdue` (`next_due` is more than an hour in the past: the signer is stuck or not running), `expiring` (the signatures end within two days; the signer re-signs long before that, so this and not `overdue` means it fails to sign), `unsigned` (no state row yet: never signed, or the signer is not running) and `ok`. `seconds_to_expiry` is `min_expire - now` (negative when expired). **A zone whose signatures run out is the failure to alert on**: the server serves signatures that validating resolvers reject once they expire (SERVFAIL for the whole zone). Alert on every `status` but `ok`.

```sql
SELECT zone, status, seconds_to_expiry, attempts, last_error, signed_at, min_expire, next_due FROM karidns_signer_monitor WHERE status <> 'ok' ORDER BY seconds_to_expiry;
```

A zone that was signed can have a **warning** (0.8): `last_warning` of `karidns_signer_state`, which the DNSSEC page of the WebAdmin and its API show too. It is no error (`last_error` stays NULL, the status `ok`): the keys of the zone are in a state that should not last (KEY ROLLOVER), the server has not taken the signed zone yet (SQLite3: the reload failed; it is repeated), or `karidns-signzone` had a warning in the run that signed it (for instance a line of a key in `cryptokeys` that BIND would refuse; its RFC 9276 advice on NSEC3 settings goes to the log only). `SELECT d.name, s.last_warning FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id WHERE s.last_warning IS NOT NULL;`

PostgreSQL: the view belongs to the owner; give a monitoring role `GRANT SELECT ON karidns_signer_monitor TO monitor;` and nothing else (the view does not apply the reader's row level security, so that role sees every signer zone, and it cannot read `cryptokeys`). SQLite3: the times are unix seconds, as in the table. The thresholds (one hour, two days) are fixed in the view; for others, query `karidns_signer_state` directly:

```sql
-- PostgreSQL: zones with an error, zones overdue, zones whose signatures end within two days
SELECT d.name, s.attempts, s.last_error, s.signed_at, s.min_expire, s.next_due
  FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
 WHERE s.last_error IS NOT NULL OR s.next_due < now() - interval '1 hour' OR s.min_expire < now() + interval '2 days';
-- SQLite3: the same with unix seconds
SELECT d.name, s.attempts, s.last_error, s.signed_at, s.min_expire, s.next_due
  FROM karidns_signer_state s JOIN domains d ON d.id = s.domain_id
 WHERE s.last_error IS NOT NULL OR s.next_due < strftime('%s','now') - 3600 OR s.min_expire < strftime('%s','now') + 172800;
-- signer zones that have no state row (not signed yet, or the signer is not running)
SELECT d.name FROM domains d JOIN domainmetadata m ON m.domain_id = d.id AND m.kind = 'X-KARIDNS-SIGNER' AND m.content = '1'
 WHERE NOT EXISTS (SELECT 1 FROM karidns_signer_state s WHERE s.domain_id = d.id);
```

Also watch: `karictl dbstatus` (zones waiting for the signer), the requests with `state = 'failed'` or `pending` for a long time, the daemon's log (`signed <zone>: serial N, M ms`; errors as `<zone>: ...`), and an external check of the served zone (`dag @server example.test SOA +dnssec` and `karidns-signzone verify` on an export). The signing time of the last run is in `last_duration_ms`.

## KEY ROLLOVER

The signer does not roll keys by itself; it follows the columns `active` and `published` of `cryptokeys`: the DNSKEY RRset is made of the rows with either set, and the `active` keys sign. The operator does the rollover with the timing of RFC 7583 (section 3 defines the intervals; section 4 the methods). Take the TTLs from your zone and the parent: **the DNSKEY TTL, the largest TTL of the signed RRsets, the DS TTL at the parent, the propagation delay between your servers, and the signature `validity`**. Use a database owner session; the signer's role cannot update or delete keys.

**A waiting time that follows a signature begins when every server serves it**, not at `signed_at`:

- SQLite3: `signed_at`, when `last_warning` does not say that the server may still serve an older version of the zone. Else the time of the line `<zone>: the server has the signed zone now` in the signer's log.
- PostgreSQL: the signer does not wait for the servers. Look at `SELECT server_id, generation, ok, applied_at, failed_zones FROM karidns_server_status;`: every server has a `generation` that is not smaller than `SELECT max(generation) FROM karidns_reload_requests;` was after the signature, and does not name the zone in `failed_zones`, neither as failed (`zone: reason`) nor as held (`held: zone`: it serves the version before still, because the zone was changed again) nor as not read yet (`pending: zone`). When a line ends in `... and N more`, the zone can be one of them: ask for it by name (`INSERT INTO karidns_reload_requests (zone) VALUES ('example.test');`) and look again. A server that is down keeps its older `generation`. Count from the latest `applied_at`.

**ZSK, pre-publish (RFC 7583 section 4).** The new key is published before it signs.

1. Make a key with `karidns-signzone keygen -a 13 --stdout example.test` (a ZSK; flags 256; the key text on standard output, no file). Insert it **published, not active**: `INSERT INTO cryptokeys (domain_id, flags, active, published, content) VALUES (<id>, 256, false, true, '<the key text>');`. A BIND key file is turned into that text by `karidns-signzone key import K<zone>.+013+<tag>.private K<zone>.+013+<tag>.key`. The insert is in the change log, the signer signs the zone again (the DNSKEY RRset now has the new key and is signed). *A request of kind `add` makes a key that is active at once; that is a double-signature rollover, also valid, but not this one: there the old key stays active until the largest TTL of the zone, that of the DNSKEY RRset included, has passed.*
2. Wait at least the DNSKEY TTL plus the propagation delay, counted from the time every server serves the zone with the new key (above), not from the `INSERT`: the signer may have been stopped.
3. Switch: `UPDATE cryptokeys SET active = true WHERE id = <new>; UPDATE cryptokeys SET active = false WHERE id = <old>;`. The zone is signed again: the new key signs every RRset at once, and the signatures of the old key stay next to them until they are due (every RRset but the SOA carries both for now; an RRset that changes later is signed by the new key only). The old key stays published.
4. Wait the largest TTL of the zone plus the propagation delay, so that every cache has seen the new signatures.
5. Retire: `DELETE FROM cryptokeys WHERE id = <old>;`. The signer drops the old DNSKEY RR and the signatures of the old key (`-R`) and nothing else changes.

Every step makes the signer sign the zone again (a few hundred milliseconds for a small zone); the zone verifies after each of them (checked with BIND's `dnssec-verify` on the build host with a KSK, two ZSKs and a small zone, 0.7).

**KSK, double-DS (RFC 7583 section 4).** With a CSK the same applies (a CSK is a KSK).

1. File a request `add` with `key_type` `ksk` (or insert a key with flags 257). The new KSK is active and published; both KSKs sign the DNSKEY RRset. (When the old key is a CSK, both keys sign the whole zone until the old one is retired, a double signature. Before step 4, wait also the longer of the DNSKEY TTL and the largest TTL of the zone, plus the propagation delay, counted from the time every server serves the zone signed with both keys (above): a cache that has the DNSKEY RRset without the new key cannot validate a name that only the new key has signed.)
2. Compute the DS of the new key (`dag @server example.test DNSKEY +short`, then `karidns-signzone dsfromkey -f <file> example.test`, or from the `.key` text; the WebAdmin's DNSSEC page shows it) and add it at the parent. Wait until the parent serves it and its TTL has passed.
3. Remove the old DS at the parent. Wait the DS TTL and the propagation delay.
4. Stop signing with the old key: `UPDATE cryptokeys SET active = false WHERE id = <old>`; wait the DNSKEY TTL; `DELETE FROM cryptokeys WHERE id = <old>`.

**Another algorithm.** RFC 6781 section 4.1.4 has two ways. This is its *liberal* one, a double signature: the DNSKEY records and the signatures of the new algorithm come in one run, and those of the old one go in one run. The *conservative* one, which publishes the signatures before the DNSKEY records and takes them out after them, is not possible with the signer (a key signs only when its DNSKEY is in the zone). Validators that want a signature of every algorithm also for the RRsets in a cache can take the zone for bogus until the caches have expired; the RFC knows of such implementations.

1. Add the keys of the new algorithm, active: requests of kind `add`, the KSK and then the ZSK (or a CSK). Do not add them as published only: the zone would publish an algorithm it has no signature of (the signer warns).
2. Wait the DNSKEY TTL or the largest TTL of the zone, whichever is longer, plus the propagation delay, from the time every server serves the zone with the new keys (above): every cache has the new DNSKEY RRset, and the RRsets with both signatures.
3. Now the DS at the parent may be changed: add the one of the new KSK and take out the old one, in one step. Not earlier: a DS of an algorithm that the DNSKEY RRset a resolver has is not signed with makes the zone bogus (so there is no double-DS for another algorithm).
4. Wait the TTL of the old DS at the parent, plus the time the parent needs to publish the change.
5. Now the old keys may be removed: `DELETE FROM cryptokeys WHERE id IN (<old ids>);`, all of them at once, without making them inactive first. Never delete a key whose DS is still at the parent or in a cache.

What the signer does meanwhile:

- Every RRset has a signature of each of the two algorithms (RFC 4035 section 2.2), also records and names that are added meanwhile.
- When one of the two algorithms has a KSK or a CSK and no active ZSK (from a CSK to a KSK and a ZSK, or the other way), **every active key signs every RRset**: two or three signatures for each, so the answers are larger, more of them are truncated over UDP and the zone transfer grows. The zone is valid all the time. (0.7.x: such a zone could no longer be signed once a name was added.)
- An algorithm that has signed the zone does so until its keys are deleted. When none of its keys is active any more, all that signed go on; when only its KSK was made inactive, that one goes on signing the DNSKEY RRset. Both give a warning, in the log and in `last_warning` (MONITORING).
- When every algorithm has a ZSK again, the KSKs have to sign the DNSKEY RRset only: one run signs the whole zone anew, so that each RRset has the signature of its own key. It waits until every ZSK has signed the zone and every server has had the DNSKEY RRset for its TTL, because until then a cache may need the signatures of the KSK; so until that run every active key goes on signing every RRset, also a new one; it is one of the next runs then (a change, or the one before the signatures expire). The time is counted from the reload that brought this DNSKEY RRset to the server (SQLite3), or from the moment `karidns_server_status` has shown the reload applied by every server that has a row there for 5 seconds (PostgreSQL; `last_warning` names the servers it waits for: delete the row of a server that is gone). The signer remembers it only while it runs: started again, it counts from its next reload of the zone, so with restarts between any two runs, or where no server ever confirms a reload, that run never comes, and the KSKs go on signing everything (larger answers, a valid zone). A ZSK that is stopped and activated again, or a CSK that gets a ZSK of its own algorithm, has the same effect. The signer does not know when the secondaries have the zone, and on PostgreSQL it looks at `karidns_server_status` every 5 seconds: a refusal that it sees there counts until the zone is signed again, but one that the report of the next reload replaces within these seconds is not seen. Do not lower the TTL of the DNSKEY RRset together with adding a ZSK, but at least the old TTL before it.

## LIMITS

* **Signing a big zone again is not always cheaper than the first time**; the NSEC / NSEC3 chain is rebuilt on every run (above), and the signatures that are still good are checked and kept: with ECDSA and Ed25519 that costs more than making new ones, with RSA and ML-DSA-44 it is cheaper (see the measurements).
* **Catch-up limit.** A change by someone else without a serial bump within about 1 to 2 seconds of the last signature is found only at the next change of the zone or at expiry, not by the change log (it cannot be told from the signer's own rows by time). The hourly scan compares the SOA serial and finds the usual cases.
* **Retired keys** keep their signatures that are still good until they are due (above).
* **SQLite3: a row per changed row.** Its triggers write one change-log row per changed row (PostgreSQL: a few per write), and the signer reads 20,000 rows at a time (a full batch is followed by the next read at once, 0.6.1; before that, one batch per 2-s poll). The rows of its own write for a zone of 100,000 records are skipped over in a few seconds; a change made by someone else in that time is seen after it. Memory: a run of `karidns-zone import --signer` for 100,000 records peaks at about 650 to 690 MiB (see the measurements); with big zones keep `workers` low.
* **Algorithms** 8, 10, 13, 14, 15, 16 and 18 (18 with OpenSSL 3.5 or later). Algorithms 5 and 7 are refused. A zone name must be plain LDH, and at most 248 octets long: `sign` writes the DS set as `dsset-<zone>.` into the work directory, and a longer name exceeds the 255 octets of a file name (`NAME_MAX`); such a zone fails at once with a message (0.7, with BIND's key files `K<zone>.+<alg>+<tag>.private`, the limit was 235). The `NSEC3PARAM` metadata of a signed zone must have at most 65535 iterations (RFC 5155: a 16-bit field).
* **Zone types.** Only primary zones (`NATIVE`, `MASTER`) with one SOA at the apex.
* **One signer per SQLite3 file**; several on PostgreSQL (advisory locks).
* **Not in this release:** automated rollover, CDS / CDNSKEY, online signing, DNSSEC validation, signing with an HSM.
* **NSEC or NSEC3** is chosen by the request that starts the signing; a signed zone keeps the setting in its `NSEC3PARAM` metadata (`nsec3-opt-out` is read at every run). There is no request to change it.

## RUNNING IT ELSEWHERE

The signer never competes with the server for CPU if you do not let it. Signing is CPU heavy for a short time (a big zone, many zones due together), `karidns-signzone sign` signs with as many threads as there are CPUs (as `dnssec-signzone`'s default `-n`), and `workers` multiplies it.

* **Same host:** give the signer CPUs of its own and keep `workers` no larger than their number, for example `karidns_signer_cpuset="3"` in `rc.conf` (`cpuset -l 3`) or `cpuset -l 3 -p <pid>`. `karidns` does not pin its threads (since 0.6.1), so it uses whatever CPUs are free; on a host with few CPUs, leave most of them to the server (on 4 CPUs at most one or two for the signer). `rtprio` / `nice` do not matter for a CPU set of its own.
* **Other host:** the signer needs only the database (and, with SQLite3, the file and the server's control socket, which is why PostgreSQL is the choice for this), `karidns-zone`, `karidns-signzone`, `karicheck` and Node. Install the same package on a host that runs no server, enable only `karidns_signer`, and use a conninfo file that names the database host (`sslmode=verify-full`). The signed data reaches the servers through the database; their loaders reload on the reload requests.
* **Several instances** on one PostgreSQL database share the zones (advisory locks). They need the same configuration.

## MEASUREMENTS

Measured with 0.8 (`karidns-signzone`; no BIND tool in the signer) on FreeBSD 15.1-RELEASE-p7 amd64, bare metal, Intel Xeon E3-1225 v3 (8 CPUs as FreeBSD reports them), 16 GiB, ZFS (compression on) on a SATA SSD, OpenSSL 3.5.9, Node.js 24.22.1, SQLite 3.54.1; BIND 9.20.30 `dnssec-signzone` only as a comparison. Memory is the peak resident set size (`/usr/bin/time -l`). The numbers are the host's, not a guarantee.

**The signed zone file must not be larger than 256 MiB.** `karicheck` and `karidns-zone import --signer` refuse a larger one, so the signer cannot sign such a zone. With the record mix below (SOA, 2 NS, A records, NSEC3) that is about 440,000 records with ECDSA P-256 or Ed25519, 230,000 with RSA-2048 and 38,000 with ML-DSA-44.

**`karidns-signzone sign` alone**, a zone of 100,000 records (SOA, 2 NS, 99,997 A), one combined signing key, NSEC3 without salt and with 0 iterations, the options the signer uses, the check of the written zone included. Wall-clock seconds with `-n 1` / `-n 2` / `-n 4` threads:

| Algorithm | First signing | `dnssec-signzone` | Signing again (one new A record) | `dnssec-signzone` |
|---|---|---|---|---|
| 13 ECDSAP256SHA256 | 30.9 / 27.2 / 25.6 | 33.4 / 28.4 / 26.1 | 45.0 / 35.4 / 31.4 | 47.2 / 36.2 / 32.9 |
| 15 ED25519 | 37.6 / 33.1 / 31.4 | 39.1 / 33.9 / 31.4 | 54.9 / 43.2 / 39.2 | 56.5 / 44.3 / 39.0 |
| 8 RSASHA256 2048 | 142 / 82 / 54 | 143 / 86 / 55 | 19.3 / 16.6 / 15.8 | 23.4 / 19.4 / 18.0 |
| 18 MLDSA44 | 182 / 113 / 84 | (not in BIND 9.20) | 77 / 63 / 58 | |

Peak memory at 100,000 records: about 470 to 560 MiB for ECDSA and Ed25519 (`dnssec-signzone`: 160 to 175 MiB), 730 to 770 MiB for RSA-2048, 3.2 to 3.9 GiB for ML-DSA-44.

The check of the written zone runs in one thread and is most of the time for the fast algorithms: with `-P` (no check) the first signing of the ECDSA zone takes 8.9 s with one thread and 3.6 s with four (120 MiB), and `karidns-signzone verify` alone takes 22 s. For ECDSA and Ed25519, keeping the signatures that are still good costs more than making new ones (`--no-reuse`: 27.4 s with four threads against 31.4 s).

**1,000,000 records** (algorithm 13, NSEC3; `sign` alone, one run each; the signed file is 608 MB, so the signer itself cannot import it):

| | `karidns-signzone` | `dnssec-signzone` |
|---|---|---|
| First signing, 4 threads | 260 s, 4.2 GiB | 271 s, 1.4 GiB |
| Signing again, 4 threads | 323 s, 5.0 GiB | 326 s, 1.5 GiB |
| First signing without the check (`-P`), 1 / 4 threads | 89 / 35 s, 1.0 GiB | 134 / 59 s, 1.3 GiB |

**One zone of 100,000 records through `karidns-signer`** (algorithm 13, NSEC3; SQLite3; `validity` 14d, `refresh` 3.5 days, `jitter` 1 day, `verify yes`; the work directory on disk; no server, so the `karictl reload` of each run fails; median of three runs):

| | First signing (key request) | Signing again after one new A record |
|---|---|---|
| The run of the signer (log: `signed <zone>: ... ms`) | 53.9 s | 51.0 s |
| `karidns-zone export --signer` | 1.2 s, 129 MiB | 4.6 s, 366 MiB |
| `karidns-signzone sign` (check included) | 25.5 s, 471 MiB | 30.5 s, 591 MiB |
| `karicheck` | 3.4 s, 355 MiB | 3.4 s, 355 MiB |
| `karidns-zone import --signer` | 23.5 s, 646 MiB | 11.9 s, 689 MiB |
| Peak RSS of the signer (Node) | 180 to 270 MiB | |

The database is 90 MB and the exported signed zone 45 MB.

**ML-DSA-44 and large zones.** A 100,000-record zone signed with algorithm 18 is 700 MB, above the limit: the run fails at `karicheck`. The largest size tried that passes, 35,000 records (245 MB), needs:

| | First signing | Signing again |
|---|---|---|
| `export --signer` | 0.4 s, 61 MiB | 6.5 s, 1.0 GiB |
| `sign` | 27.0 s, 1.1 GiB | 19.3 s, 1.2 GiB |
| `karicheck` | 3.7 s, 716 MiB | 3.7 s, 716 MiB |
| `import --signer` | 18.1 s, 1.3 GiB | 12.2 s, 1.5 GiB |

**Many small zones** (6 records each: SOA, 2 NS, 3 A; SQLite3; algorithm 13; the run is the whole pipeline of a zone):

| `workers` | zones | First signing (key requests) | Signing again (every zone due at once) | Peak RSS of Node |
|---|---|---|---|---|
| 1 | 2,000 | 216 s = 9.3 zones/s (104 ms per run) | 192 s = 10.4 zones/s (94 ms) | 258 MiB |
| 2 | 2,000 | 150 s = 13.3 zones/s (146 ms) | 135 s = 14.8 zones/s (133 ms) | 251 MiB |
| 4 (default here) | 2,000 | 152 s = 13.1 zones/s (301 ms) | 132 s = 15.2 zones/s (260 ms) | 246 MiB |

More than two workers did not add throughput on this host. PostgreSQL and 10,000 zones were not measured with 0.8.

## FILES

`/usr/local/etc/karidns/karidns-signer.conf`
: The configuration file (`karidns-signer.conf.sample`).

`/usr/local/sbin/karidns-signer`
: The wrapper (`ulimit -c 0`, then `/usr/local/bin/node /usr/local/libexec/karidns-signer/signer/bin/karidns-signer.js`).

`/usr/local/libexec/karidns-signer/`
: The program (`signer/bin/`, `signer/lib/`), the Node code it shares with `karidns-webadmin` (`node/lib/`, imported as `../../node/lib`) and its `node_modules` (`pg`). `root:wheel`, not writable.

`/usr/local/etc/rc.d/karidns_signer`
: The rc script (`karidns_signer_enable`, `_config`, `_user`, `_tmpfs`, `_tmpfs_size`, `_cpuset`, `_flags`; commands `start`, `stop`, `restart`, `status`, `reload`, `configtest`).

`/var/db/karidns-signer/work`
: The default work directory (tmpfs, `0700`, owned by `karidns-signer`).

`/var/run/karidns_signer/`
: The pid files of `daemon(8)` (`supervisor.pid` for `service karidns_signer stop`, `child.pid` for `reload`); `daemon` runs as the signer's user (rc.subr does it with `su -m`, for `karidns_signer_user`) and writes the numbers into them, but the directory belongs to root and the rc script makes both files for that user at each start: the user can change what is in them, not remove or replace them, so a FIFO cannot be put in their place to hold the `read` of root (the rc script's own and that of `rc.subr`). The rc script, which runs as root, still trusts no more than a number from them: `reload` and `stop` signal the pid only when it is a decimal process id of a running process of the signer's user (never `-1`, which is every process, nor a process of somebody else), and a pid file that is not a regular file is "not running". A `supervisor.pid` that an exit of the rc script's own did not remove (a `kill`, a crash: the user's `daemon` cannot remove its file in the directory of root) is removed before `rc.subr` reads it when it names no process of the signer's user (another `daemon(8)` that got the number would make the service "already running" for good); the start makes a pid directory that is not root's (the user's) again, and removes a directory or a FIFO in the place of a pid file.

`<sqlite-file>.signer.lock`
: The lock file of a SQLite3 database: a SQLite file held locked by the running signer (the pid of the last holder inside, `PRAGMA user_version`). It stays when the signer stops.

`/usr/local/share/karidns/db/karidns_signer_role.pgsql.sql`
: The privileges of the PostgreSQL role (`db/` in a source tree).

## EXAMPLES

Check a configuration as the signer's user, then start the daemon in the foreground with the log on the terminal:

```sh
su -m karidns-signer -c 'karidns-signer --check -c /usr/local/etc/karidns/karidns-signer.conf'
su -m karidns-signer -c 'karidns-signer -c /usr/local/etc/karidns/karidns-signer.conf'      # log = stderr in that file
```

Sign a new zone and look at the answer:

```sh
karidns-zone import -c /usr/local/etc/karidns/karidns.conf example.test example.test.zone
psql -c "INSERT INTO karidns_key_requests (domain_id, kind) SELECT id, 'enable' FROM domains WHERE name = 'example.test'" pdns
psql -c "SELECT state, message FROM karidns_key_requests ORDER BY id DESC LIMIT 1" pdns
dag @192.0.2.53 example.test DNSKEY +dnssec +nohexdump
```

Check the signed zone of the database from outside:

```sh
karidns-zone export -c /usr/local/etc/karidns/karidns.conf example.test example.test.signed
karidns-signzone verify -z -o example.test example.test.signed      # -z: a CSK (one key with the SEP bit signs everything) is not a "missing ZSK"; leave -z out for a KSK and a ZSK
```

## SEE ALSO

- [`karidns-signzone(8)`](karidns-signzone.md) — the keys, the signing, the check
- [`karidns-zone(8)`](karidns-zone.md) — `import --signer`, `export --signer`
- [`karidns-dbloader(8)`](karidns-dbloader.md) — the schema, the signer's tables, roles and row level security
- [`karidns(8)`](karidns.md) — `database { signer-wait }`, "The signer's zones", restricted control keys
- [`karictl(8)`](karictl.md) — `reload`, `dbstatus`
- [`karicheck(8)`](karicheck.md) — `karicheck zone`
- [Distribution Guide](distribution.md) — the FreeBSD packages
- RFC 4034, RFC 4035 (DNSSEC), RFC 5155 (NSEC3), RFC 6781 and RFC 7583 (key rollover), RFC 8976 (ZONEMD), RFC 9904 and the IANA "DNS Security Algorithm Numbers" registry (algorithms), RFC 9276 (NSEC3 parameters), draft-westerbaan-dnssec-mldsa-04 (algorithm 18)

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

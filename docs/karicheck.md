# KARICHECK(8) — KariDNS Reference Manual

```text
KARICHECK(8)                   KariDNS Manual                   KARICHECK(8)
```

---

## NAME

**karicheck** — Configuration and Zone File Validation Utility for KariDNS

---

## SYNOPSIS

```sh
karicheck conf [config_path]

karicheck zones [check options] [config_path]

karicheck zone [check options] <domain> [config_path]

karicheck zone [check options] <domain> <zone_file_path>

karicheck zone [check options] <domain> -

karicheck db [view] [config_path]

karicheck --json conf|zones|zone|db ...

karicheck [--json] -u user conf|zones|zone|db ...

karicheck -v | --version

karicheck -h | --help
```

Check options: `-k` `-m` `-M` `-n` `-r` `-S` *fail*|*warn*|*ignore*, `-T` `-W` *warn*|*ignore*, `-i` *mode*, `-l` *ttl*, `-q`; for `zone` also `--content-id` (see [ZONE CHECK OPTIONS](#zone-check-options)).

---

## DESCRIPTION

`karicheck` is a static validation and syntax inspection tool for [`karidns(8)`](karidns.md) configuration files and zone files (BIND-style RFC 1035 master files and djbdns/tinydns `data` files). It is the KariDNS counterpart of BIND's `named-checkconf` / `named-checkzone`.

It validates configuration files and zone files for syntax errors, structural constraints, record-level field ranges, DNSSEC algorithm recommendations (RFC 9904 and the IANA "DNS Security Algorithm Numbers" registry), CDS/CDNSKEY delete signals (RFC 8078), and RFC 8976 ZONEMD message digests. The configuration file is parsed with the same parser as `karidns`.

When `config_path` is omitted, `/usr/local/etc/karidns/karidns.conf` is used (or `/usr/local/etc/karidns.conf` if only that file exists).

---

## COMMANDS

`conf [config_path]`
: Validate the configuration file (see [Configuration checks](#configuration-checks)).

`zones [config_path]`
: Validate the configuration file, then every `type master` / `type primary` zone declared in it (the type name is case-insensitive), using each zone's format. Secondary, forward and program zones are not checked and are reported as skipped. Prints the number of checked and skipped zones and the number of errors at the end (`Checked N zones (M skipped). Errors: E`).

`zone <domain> [config_path]`
: Look up `<domain>` in the configuration file and validate its zone file with the zone's settings (the format, a catalog zone, tags). If several views define the zone, each view's definition is checked; the exit status is 1 if any of them fails.

`zone <domain> <zone_file_path>`
: Standalone mode: parse and validate `<zone_file_path>` as a BIND-format zone for `<domain>` without a configuration file. The third argument is treated as a configuration file if it contains `.conf`, and as a zone file otherwise. A relative path is resolved against the current directory; the server resolves relative zone paths (also with `../`) against the directory it was started from. Run as root, `karicheck` reads the file (or standard input) as root and then drops to the user `nobody`, or to the user `-u` names, before it parses it: an `$INCLUDE` is opened with that user's rights (one only root may read is an error) and a fault in a parser has no root to give away. `-u root` keeps root. If the user does not exist the run stops (`io.privilege-drop`, or a usage error for `-u`). `conf`, `zones`, `zone <domain> [config]` and `db` keep root unless `-u` names a user: they read what `karidns` itself reads as root when it starts, before its own drop (the configuration, its includes, the TSIG key files and the zone files, often mode 0600 and root's), and the parsers open those files while they parse, so there is no set of files to open first; with `-u` they run as that user from the start (`db` then checks with that user's rights instead of dropping to `loader-user`).

`zone <domain> -`
: The zone text is read from standard input (BIND format, at most 64 MiB; a bigger input is refused with `io.stdin.too-large`, it is not cut). The messages and the JSON document call the file `<stdin>`. `$INCLUDE` is refused (`zone.include-stdin`): there is no directory to include from. This is for a caller that holds the zone in memory (a web interface that validates an edited zone before it writes it to the database) and wants no temporary file.

`--json` *command* ...
: Write the result as one JSON document on standard output (see [JSON OUTPUT](#json-output)) instead of the text lines. `--json` comes before the command. Standard output then carries nothing but the document, and standard error nothing at all (except when the document cannot be written). The exit status is the same as without `--json`. `-h` and `-v` are not commands with `--json`: they are usage errors.

`db [view] [config_path]`
: Read the PowerDNS tables of `options { database { } }` (read only, through `karidns-dbloader --check`) and check the schema, every zone (with the checks of `zone`), the settings texts, the views, and the zones of the configuration that hide a database zone. With `view`, only the zones that view gets are reported. A single argument is a view unless it contains a `/` or ends in `.conf`. See [Database checks](#database-checks-karicheck-db).

`-v`, `--version`
: Print the version and exit.

---

## ZONE CHECK OPTIONS

`zone` and `zones` take these options of BIND's `named-checkzone`, with its letters, values and meaning (compared with 9.20.31). They come after the command and before its other arguments; letters can be joined (`-qk fail`), a value can follow its letter directly (`-kfail`), `--` ends the options (for a domain that starts with `-`), and the last option of a kind counts. An option takes the place of the `check-*` option (or `max-zone-ttl`) of the configuration for this run, and changes its own check only: every other check stays as the configuration has it (except that `-m` also turns on the `named-checkzone` MX target traversal used by `-M`, so wildcard-CNAME / DNAME MX aliases are detected and MX records at or below a delegation are skipped).

*fail* reports an error (exit status 1), *warn* a warning, *ignore* nothing.

`-k` *fail*|*warn*|*ignore*
: `check-names`: the owners of A, AAAA, A6, MX and WKS records and the names in NS, MX, SRV, SVCB / HTTPS, AFSDB, RT, A6, DSYNC, SOA and reverse-tree PTR records must be host names; the owners of MB and MG records and the names in SOA (RNAME), RP and MINFO records must be mailbox names. (`check-names` of the configuration without `-k` looks at fewer: see [VALIDATION CHECKS](#validation-checks).)

`-m` *fail*|*warn*|*ignore*
: `check-mx`: an MX target that is an IP address, with or without the final dot. With *fail* an MX target of the zone that has no address is an error too.

`-M` *fail*|*warn*|*ignore*
: `check-mx-cname`: an MX target that is a CNAME (also of a wildcard) or below a DNAME. With `-M`, `-m` or `-i` the MX target traversal matches `named-checkzone`: wildcard-CNAME and DNAME aliases are also checked, and MX records of names at or below a delegation are not looked at.

`-n` *fail*|*warn*|*ignore*
: An NS target that is an IP address, with or without the final dot.

`-r` *fail*|*warn*|*ignore*
: Records of an RRset that are different for DNSSEC but the same for plain DNS: AMTRELAY, HIP, IPSECKEY, LP or NSEC records that differ only in the case of a name. The same record twice is one record and is not reported. The option also turns `check-dup-records` of the configuration off, which reports the same record twice.

`-S` *fail*|*warn*|*ignore*
: `check-srv-cname`: an SRV target that is a CNAME (also of a wildcard) or below a DNAME. With `-S` or `-i` the SRV records of names at or below a delegation are not looked at, as in `named-checkzone`.

`-T` *warn*|*ignore*
: A name with SPF records (type 99) but no TXT record that starts with `v=spf1` (`zone.spf.no-txt`).

`-W` *warn*|*ignore*
: `check-wildcard`: an owner name with a `*` label that is not the first one.

`-i` *full*|*full-sibling*|*local*|*local-sibling*|*none*
: The integrity checks: the glue of delegations, the addresses of MX and SRV targets, and DS records at a name that is no delegation (error). *local* looks at the zone only. *full* also asks the resolver of the host (`getaddrinfo(3)`) for the MX and SRV targets the zone does not answer for (an alias is reported as `-M` / `-S` say, no address is a warning) and compares the glue with the addresses it gives (warnings; `zone.glue.mismatch`, and `zone.lookup.failed` when a look-up fails); an NS target outside the zone is not asked for, as in the source of `named-checkzone` (`checkns()`). Each name is asked for once in a run, one after the other, so the time a run takes grows with the number of different names whose servers do not answer (each costs the time-out of the resolver), as with `named-checkzone`. *full-sibling* and *local-sibling* do not ask for glue that lies below another delegation of the zone. *none* leaves all of it out, and with it `-M`, `-S` and `-T`; a target of the apex NS records in the zone needs an address with every mode.

`-l` *ttl*
: The highest TTL allowed, in seconds: a zone with a higher one is refused (exit status 1). The TTL of an RRset is the one of its first record. `0` means no limit. As in `named-checkzone` the value is a plain number without units (`0x` hexadecimal, a leading `0` octal).

`-q`
: No output, only the exit status. A usage error is still reported. Not together with `--json`.

Defaults:

| Option | `named-checkzone` | `karicheck zone <domain> <file>` | `karicheck zones`, `zone <domain> [config_path]` |
|---|---|---|---|
| `-k` `-m` `-n` `-r` `-T` `-W` | warn | warn | the `check-*` option of the configuration; no finding without one |
| `-S` | warn | warn | `check-srv-cname`; warn without it |
| `-M` | warn | an MX target that is itself a CNAME: fail; an alias through a wildcard or a DNAME: warn | `check-mx-cname`; fail without it |
| `-i` | full | local, but a DS record at a name that is no delegation is not reported | the same, or `check-integrity` |
| `-l` | none | none | `max-zone-ttl` |

Differences from `named-checkzone`: `karicheck` asks the DNS only with `-i full` or `-i full-sibling`; a usage error exits with 2 (`named-checkzone`: 1); a value that `-W` does not have, and a negative, empty or too large `-l`, are usage errors (`named-checkzone` ignores them); an NS target that is a CNAME is an error with every mode of `-i`. An address written without the final dot (`-m`, `-n`) is recognized in the expanded name, not in the text of the file: `192.0.2.1.ex.test.` written in full in the zone `ex.test` is reported too, and `192.0.2.1` after `$ORIGIN 10.ex.test.` is not (the name is then `192.0.2.1.10.ex.test.`).

A target in the RFC 3597 form (`MX \# ...`, a tinydns `:` line) is followed as the same record in text form (`-M`, `-S`, `-i`); as in `named-checkzone`, `-k`, `-m` (the address) and `-n` do not look at the names in such RDATA.

### Content id

`--content-id`
: `zone` only. Also print the **content id** of the zone: 96 hexadecimal digits (SHA-384) that name what a server serves, whatever the SOA serial says. Two zones with the same id have the same records, with the same TTLs, for the same clients. The option changes no check and no exit status, but a zone that has no id is an error (`zone.content-id`, exit status 1): one that the server would not load, one without a zone file (a secondary zone that has no `file`), or one whose settings are longer than 32 KiB. A zone with other errors has an id all the same. Where several views of the configuration have a zone of the name, there is a line for each, with `view '<name>'` at its end. Not together with `-q`.

```text
[CONTENT-ID] ef883c8c...d9f599fa example.test. (zone data)
```

What the id covers depends on where the zone comes from, and the end of the line says it:

| Command | The line ends in | The id covers |
|---|---|---|
| `zone --content-id <domain> <zone_file_path>` or `-` | `(zone data)` | the records with their tags, and the tag definitions of the file |
| `zone --content-id <domain> [config_path]` | `(zone data and settings)` | also the settings that a secondary **receives** with the zone (`primary-settings`, karidns(8) "The settings of the primary"): `allow-transfer` with its `port` and `transport` and `transfer-acl-match`, `ecs-trusted-resolvers`, `additional-from-auth`, `zone-udp-bufsize`; and the tag definitions of the configuration that decide something for this zone |

A zone file says nothing about settings, so its id has none; no default is assumed. An id of one kind is never equal to one of the other kind.

The settings are those that travel, not a copy of the configuration. `ecs-trusted-resolvers`, `additional-from-auth` and `zone-udp-bufsize` have the value in force, whether it stands in the zone or in `options`. An `allow-transfer` that stands only in `options` or in the view does not travel (unless the zone has a `tsig-key`), so it is not in the id. An `allow-transfer` that the settings cannot say lets fewer clients in there than on the server itself, or nobody (`none`), so two zones with different lists can have one id; a warning (`zone.content-id-acl`) says so. These lists cannot be said:

- lists with a negated key (`{ !key "a"; any; }`), or with an `any` or a negated element inside a negated list: `none`;
- lists with addresses and keys, without `transfer-acl-match`, that have a negated element or stand beside a `tsig-key` of the zone: the settings ask for an address **and** a key where the server takes either, so `{ !192.0.2.7; key "a"; }` is `none`. `transfer-acl-match any;` or `all;` says which is meant;
- lists with a nested list that has a negated element, and more elements behind it (`{ { !192.0.2.7; 192.0.2.0/24; }; any; }`): the settings refuse 192.0.2.7 for the whole list.

What changes the id, and what does not:

- **No content:** the order of the lines and of the records of an RRset, a record that is written twice (also in other letters: the first one counts), the way a name, TTL, address or RDATA is written, comments, the format (BIND or tinydns), the order of the keys in an ACL, key secrets.
- **Content:** the letter case of names, TTLs, everything that restricts a record to some clients, and the order of the addresses in an ACL (the first match decides). At a name with several SOA, CNAME or DNAME records for different clients, with a CNAME beside other data, or with several NSEC3PARAM records, the order of its records too, because the server goes by the first one.

**To compare the zone of two servers,** compare ids of one kind that were made in one way:

- The data, as the servers give them out. Do the same on both; the last line of a transfer is the SOA again and is taken off:

  ```sh
  dag @192.0.2.1 example.test axfr +noall +answer +nohexdump | sed '$d' | karicheck zone --content-id example.test -
  dag @192.0.2.2 example.test axfr +noall +answer +nohexdump | sed '$d' | karicheck zone --content-id example.test -
  ```

  A transfer carries no tags and no settings, and only the records that this client may see. A KariDNS of 0.7 or earlier, unlike BIND 9.20, may also change the letter case of a name in it that the zone writes in two ways (name compression): then do not compare it with the zone file.
- The files of two primaries: `zone --content-id example.test <file>` on each. The serial of a tinydns file without one in its `Z` line is the time of the file, which is a part of the SOA record: two copies of such a file have different ids unless their times are equal.
- Data and settings: `zone --content-id example.test` with the configuration on each. Different `allow-transfer` lists give different ids, as they should; a primary and its secondary have different ones by nature, so compare their data.

The same content has the same id on every machine and in every version that knows the format KRS1 ([krs1-spec.md](krs1-spec.md)). It is not the ZONEMD digest (RFC 8976), which ignores letter case and leaves the ZONEMD record out. Two servers with the same id may still answer with the records of an RRset in another order: that order is no content (RFC 1034 section 3.6). Who knows most of a small zone can test guesses about the rest against its id, so show the id only to those who may see the zone.

---

## VALIDATION CHECKS

### Configuration checks

- Syntax of the whole file, including `include` files, with the same rules as `karidns` (undefined TSIG keys, duplicate zones/views/keys/acls, invalid option values, ...).
- Boolean values other than `yes`/`true`/`1`/`no`/`false`/`0` are errors.
- `also-notify` (in `options`, `view` and `zone`) and the top-level `remote-servers` / `primaries` / `masters` lists are checked with the BIND 9.20 grammar (see [`karidns(8)`](karidns.md), "`also-notify` and `remote-servers`"). A syntax error names the file, the line and the statement (`[ERROR] karidns.conf:12: zone 'example.test.' also-notify: expected ';' after '192.0.2.1' but found '}'`). These are errors: a list name that is not defined (or an address that is not an IP address), a list that includes itself or nests deeper than 8 levels, a list defined twice, a `key` that no `key { }` block defines, a `port` outside 1-65535 or on a list name, more than 256 addresses after the lists are expanded, and `tls` (not implemented). The same checks apply to `primaries` / `masters` of a zone (a list name is resolved through the same lists, a per-primary `key` must be defined) and `notify` takes `yes`, `no`, `explicit`, `primary-only` or `master-only` in `options`, `view` and `zone` (anything else is an error naming the line).
- An unknown statement inside `zone { }` or `view { }` is an error (`[ERROR] zone 'example.test.': unknown option 'alow-transfer' ...`): `karidns` used to skip such a statement without a word, so a typo silently left a zone open or closed. Options that BIND 9 documents for a `zone` or `view` statement but KariDNS does not implement (`inline-signing`, `dnssec-policy`, `auto-dnssec`, `key-directory`, `ixfr-from-differences`, ...) give a warning (`[WARNING] ... is a BIND option that KariDNS does not implement; it is ignored`) and are skipped; those whose missing effect changes neither the answers nor who may do what (`max-journal-size`, `zone-statistics`, ...) are skipped without a message (see below). BIND's `plugin`, `dlz` and `dyndb` statements (top level and `view`) are skipped with a warning that names the module. An unknown key inside `control-channel { }` is an error too (`[ERROR] control-channel: unknown option 'port' (supported: socket, secret, algorithm, allow-group, keys)`): `karidns` refuses to start with it, so `karicheck conf` does not call such a file valid. The same holds for `options { }` and `key { }`, with the file and line (`[ERROR] karidns.conf:12: options: unknown option 'lisen-on' ...`); BIND options of `options { }` that KariDNS does not implement (`response-policy`, `allow-new-zones`, ...) give a warning, and a `key` without `secret` or `algorithm` is an error. `logging { }` and `controls { }` are strict as well (an unknown statement or option, a channel with no or two destinations, an unknown category, an undefined channel, an invalid size or severity, a `unix` control, an unknown key or a duplicate address in `controls` are errors with the file and line); what KariDNS accepts but does not do (`buffered yes`, a `size` without `versions`, an `inet` control, `statistics-channels`) gives a warning.
- Address match lists (BIND 9.20 ARM "Address Match Lists"): `allow-query`, `allow-query-on`, `allow-transfer`, `allow-update` and `allow-notify` (in `options`, `view` and `zone`), `match-clients`, `match-destinations`, `exempt-clients` (in `rate-limit`), `ecs-trusted-resolvers` and `acl` take an address, a prefix, `any`, `none`, `localhost`, `localnets`, `key <name>` (not in `ecs-trusted-resolvers`; in `match-clients` and `match-destinations` it selects the view by the TSIG key of the request; in `exempt-clients` it never matches), a defined `acl` name, or a nested `{ ... }` list, each optionally negated with `!`; in `allow-update` the bare name of a defined key is accepted as well. Anything else is an error, and so is a statement written twice in the same block, `port` / `transport` in front of the braces of another statement than `allow-transfer`, an `acl` that contains itself, lists nested more than 8 deep, and `transfer-acl-match` / `update-acl-match` with an `allow-transfer` / `allow-update` that has a negated key (the flat evaluation they ask for cannot say that). Errors name the place of the element (`[ERROR] karidns.conf:12: zone 'example.test.' allow-query: entry 'internal' is not an address, prefix, any, none, localhost, localnets or a defined acl`, `... key 'k9' is not defined in any key {} block`, `... expected ';' after the element but found '}'`). `localhost` and `localnets` are expanded from the interfaces of the host `karicheck` runs on where the flat lists need them; the server evaluates them against its own start-up snapshot (see karidns(8) "Address match lists"). A view whose `match-clients` or `match-destinations` names a `key` and that follows a view which surely matches every client (`any`, `0.0.0.0/0` with `::/0`, no `match-clients`, and no `match-destinations` that restricts) gets a `[WARNING]` with `file:line` ("KariDNS warning (BIND does not check this) ... can never be chosen"); it is not an error.
- `port` and `transport` in front of the list of an `allow-transfer` (karidns(8) "Port and transport of a transfer"). Errors: a port above 65535, a transport other than `tcp` and `tls`, `transport` in front of `port`, and `transport tls` with addresses, no key and no listener that has a `ca-file` (RFC 9103 §7.5). Warnings: no listener has that port and transport (nobody could transfer); its listeners take TLS 1.2 only (a transfer needs TLS 1.3, RFC 9103 §7.2); addresses beside the keys of a `transport tls` list, which BIND lets transfer unsigned and `karidns` does not. Notes: a key and no address, so that the key can be used from everywhere; no key, so that a client certificate alone is enough.
- **Warnings when a list means something else since the first-match evaluation** (karidns(8) "Address match lists"): for a zone that writes its own `allow-transfer` with no `transfer-acl-match`, a list that has addresses and `key` elements now lets in a client from a listed address **or** signed with a listed key, where it used to need the address **and** the key (more permissive: `[WARNING] Zone 'example.test.': allow-transfer lists addresses and keys: it now lets in ...`); write `transfer-acl-match all;` to keep the old meaning, or `any` to say it on purpose. The list is evaluated for this: one that lets no address in without a key, such as `{ !{ !192.0.2.0/24; any; }; key "k"; }` (the address **and** the key) or `{ !192.0.2.9; key "k"; }`, gives no warning. For `allow-update` with keys and negated entries, the order now decides, so a negated entry before a key refuses that key's requests (stricter; `update-acl-match any;` keeps the old meaning). No warning is printed for a list of addresses only, for a list with an explicit `transfer-acl-match` / `update-acl-match`, or for a zone whose ACL comes from `options` or `view` (those statements did nothing before).
- `server <prefix> { ... }` and `key { }` in `view { }` (BIND 9.20; karidns(8) "`server`" and "`key`"). Errors with file and line: an unknown, ancient (`request-sit`, `support-ixfr`) or twice-written option, a bad value, bits beyond the prefix length (`'192.0.2.1/24' is an invalid prefix (extra bits specified)`), the same prefix twice in one list (`already exists, previous definition: file:line`), `transfer-source-v6` / `notify-source-v6` for an IPv4 server and `transfer-source` / `notify-source` for an IPv6 server (`... is not legal for an IPv4 server`), a `keys` name that is not defined for **every view that uses the statement** (`server '192.0.2.1': unknown key 'k' (in view 'v2')`: a view's own keys count only in that view), a view key with the name of a global key or a second key of one name in a view, and a key used in a zone of a view (`allow-transfer`, `allow-update`, a `primaries` / `also-notify` `key`) that is neither global nor in that view. Warnings (`accepted, no effect in KariDNS`): `bogus`, `tcp-keepalive`, `padding`, `send-cookie`, `require-cookie`, `query-source`, `query-source-v6`; `padding` above 512 says `lowered to 512`. `[NOTE]` for a view that has `server` statements of its own while the top level has some: the top-level ones do not apply in that view. The source addresses of `server` statements are in the `[INFO] Source addresses` line.
- A logging `category` may list several channels (up to 8; BIND writes to all of them). A `size` without `versions` on a log file gives a warning: the file stops at that size (BIND behaviour) instead of being truncated as earlier KariDNS versions did.
- BIND option values (karidns(8) "BIND option values"): `tcp-idle-timeout` and `tcp-initial-timeout` are in BIND's unit of 100 ms, a number written in the old KariDNS milliseconds needs the suffix `ms`, and a bare number above 1200 is an error with file and line (`options tcp-idle-timeout: 10000 is more than the maximum of 1200 (120 seconds) ... write 10000ms`); a value below BIND's minimum gives the BIND warning (`value is out of range: raising to 25`). `version`, `hostname` and `server-id` take a quoted string, `none` (and `hostname` for `server-id`). `minimal-responses` takes `yes`, `no`, `no-auth` or `no-auth-recursive` in `options` and in `view` (the view's value is the one its clients get). `max-records`, `max-records-per-type`, `max-types-per-name`, `max-zone-ttl`, `serial-update-method`, `rollback-window` (a number of seconds or a time with units; `0` keeps no previous version for `karictl rollback`; a bad value is an error with file and line), `masterfile-format` (`raw` is an error) and the `check-*` options are read in `options`, `view` and `zone`. A setting written under BIND's name and an earlier one of KariDNS with two values is an error (karidns(8) "Earlier spellings"). `dnstap` without `dnstap-output` and `dnstap-output file` are errors. `catalog-zones` marks the zones it names; a name that is no zone gives a warning. `update-policy` rules are checked (an unsupported `deny`, `local`, a count such as `A(3)`, and `allow-update` in the same zone are errors; an unsupported `grant` is dropped with a warning). What is accepted without effect gives a warning (`check-sibling`, `check-spf`, `tcp-keepalive-timeout`, `default-primaries`); `fstrm-set-*` gives none.
- `control-channel { keys { } }` (karidns(8) "Restricted control keys"): an `allow-group` that names no group (or a bad gid) is an error with file and line (the name is looked up on the host karicheck runs on); an unknown key name, a key listed twice, two keys with one secret, `allow-commands` without `read-only yes` and an unknown or test-only command name are errors with file and line. A key listed in `keys { }` that is also used for TSIG anywhere (`allow-transfer`, `allow-update`, `allow-notify`, `allow-query`, `match-clients`, `match-destinations`, `primaries` / `also-notify` entries, `server { keys }`, `update-policy`, an `acl { }` block, `acl-ceiling`) is a warning with the place of the use: whoever holds the key for DNS could also control the server.
- `type program` zones: `program` must be set and be an absolute path, and `program-args` may have at most 62 entries, and there may be at most 256 program zones (errors); a `program` that is not executable gives a warning. `allow-program-zones yes;` is required when any program zone exists. With `program-zone-mode guarded;` (the default, see karidns(8) "PROGRAM ZONE PLUGINS") each plugin needs a `program-user` of its own, and the same verdict as karidns' start and its manager is given (errors): `program-user` must be set (`conf.zone.program-user-unset`; `options { user }` is not taken in its place), exist on this host (a warning when it does not, `conf.zone.program-user-unknown`: its uid cannot be checked), not be root by another name, not be the user of `options { user }` or of `database { loader-user }` or of another program zone (by name or by uid; `conf.zone.program-user-same`), and not have the group the server (`options { group }`, else the primary group of `options { user }`) or the loader (`database { loader-group }`, else the primary group of `loader-user`) keeps (`conf.zone.program-user-gid`); a `program-user` that is a system account other programs run as (`nobody`, `www`, `daemon`, ...) gives a warning (`conf.zone.program-user-shared`): guarded kills every process of that user when the plugin stops, and karidns refuses to start the plugin while another process runs as it; `program-max-waiting` is 1 to 16. `karicheck` run by a user that is not root adds a note that guarded mode needs karidns started by root (`conf.program-zones.not-root`). With `program-zone-mode free;` the 0.7 rules apply: a `program-user` that differs from `options { user }` is a warning (`conf.zone.program-user-differs`).
- `alias-resolver { ... };` (in `options`, in a zone, and in `options { database { } }`): at most 8 entries, each an IP address (a host name is an error). `alias-max-refresh-time` (the same places, and the settings of a database zone): 5 seconds to 1 day, as seconds or with the units s, m, h, d, w (`conf.alias-max-refresh-time`, an error otherwise).
- `listen-on` / `listen-on-v6` / `blackhole` (BIND 9.20 ARM "Interfaces", "blackhole"; karidns(8) "Listening addresses"): the lists are evaluated against the interface addresses of the machine `karicheck` runs on, and `[INFO] Listening (UDP and TCP) on: ...` shows the addresses that result (IPv6 as `[addr]:port`). Errors with file and line: `tls`, `http` or `proxy` (not supported), an invalid or repeated `port`, an unknown acl name or a `key` element in the list, one address with two ports (`options listen-on: address 192.0.2.1 is listened on at port 53 (karidns.conf:2) and at port 5353`), more than 64 addresses. Warnings: an address in a `listen-on` list that no interface of this machine has (BIND does not listen on it either), an IPv6 address in `listen-on` (or IPv4 in `listen-on-v6`), and statements that select no address at all (`karidns` refuses to start then). A configuration written for another host therefore warns about its addresses when checked here.
- `type forward` zones must have `forwarders`; a forwarder equal to one of the addresses the server listens on (`listen-on`, `listen-on-v6`, with their ports) gives a self-loop warning. A note (`[INFO]`) reminds that in BIND `type forward` is a resolver-side zone type, so a BIND configuration that relies on it is not equivalent.
- BIND 9.20 compatibility of paths and syntax: `options { directory }` must exist and be a directory (errors; a relative one gives a warning, BIND recommends an absolute path), and the relative `file`, `include`, `pid-file` and log paths are resolved against it as `karidns` does. A class after a zone or view name is accepted when it is `IN` and an error with file and line otherwise (`zone 'x.test.': class 'CH' is not supported (only IN)`). The zone types `stub`, `static-stub`, `mirror`, `redirect` (and `delegation-only`) give a warning with file and line (`the zone is not loaded`) and the rest of their block is skipped; a `hint` zone, and the BIND options whose missing effect changes neither the answers nor who may do what (those of a resolver: `recursion no`, `allow-recursion`, `dnssec-validation`, `empty-zones-enable`, `max-cache-size`, `forwarders` in `options`, `dump-file`, ...; those that tune how BIND works: `tcp-clients`, `transfer-format`, `max-journal-size`, `zone-statistics`, `interface-interval`, ...), are skipped without a message (the server names them at `debug 1`, category `config`), so a stock BIND `named.conf` passes silently. `recursion yes` is a warning. `in-view` is checked as BIND does (`lib/isccfg/check.c`): the zone must exist in a view that is defined earlier -- as a `zone { }` of it, or, when that view takes zones from the database or has a catalog zone, as a name that is looked for in the database or the catalog at run time and so cannot be checked here (`'in-view' zone 'x.test.' does not exist in view 'v1', or view 'v1' is not yet defined`; a type that cannot be shared in KariDNS gives its own message), only `in-view`, `forward` and `forwarders` may be written with it (`zone 'x.test.': 'in-view' used with incompatible zone options`; `allow-query`, `allow-query-on`, `allow-transfer`, `allow-update` and `allow-notify` are accepted with the KariDNS `in-view-settings view`), and `in-view-settings` takes `owner` or `view`; every message has the file and line. `karicheck zones` and `karicheck zone` check a shared zone once, in the view that owns it. `max-records-per-type` or `max-types-per-name` above BIND's default of 100 gives a warning (the value is applied as written). A `port` that is not a number in 1-65535 is an error with file and line.
- Every CIDR in `ecs-tags` and `location-tags` (in `options` and in zones) must be valid (the server refuses to start with one that is not, too); `ecs-tags` without `ecs-enable yes;` gives a warning.
- The lexer reports a `/* comment` or a quoted string that is never closed, and a token longer than 4096 bytes, as syntax errors; an unknown top-level statement is a warning that names it and its line (`unknown statement 'zonee' is skipped`); an address-list element with host bits below the prefix length (`10.0.0.1/8`) is a warning with file and line.
- The placeholder secret of `karidns.conf.sample` is an error for a key that an ACL, a `grant` of an `update-policy` or `control-channel { keys }` uses (`conf.tsig.secret-placeholder-used`), and a warning for a key nobody uses. A database configuration whose CONFIG message for the loader would exceed 1 MiB is an error.
- `transfer-acl-match` and `update-acl-match` take `any` or `all` (anything else is an error). A warning says when an option has nothing to choose between: without `allow-transfer` / `allow-update` (the zone's, the view's or `options`' counts), or with an ACL that lists only addresses or only keys (see karidns(8) "Address match lists" and "Settings of database zones").
- `options { database { ... }; }` (no database connection is opened): the driver is built into `karidns-dbloader` (`--drivers`); `loader-user` / `loader-group` exist; `loader-path` is a regular executable owned by root (or by the user who runs `karicheck`, standing in for the user who runs `karidns`, when that is not root) and not writable by group or others (a loader that fails these checks is an error, is not executed, and the check is made on the open file that is then executed, as karidns does); a `loader-user` / `loader-group` / `user` / `group` / `program-user` that resolves to uid or gid 0, also under another name (`root`, `toor`, `wheel`), is an error (karidns refuses it); and not writable by group or others; a SQLite3 file exists, is a database in WAL mode and is not readable by everyone; a PostgreSQL `conninfo-file` has mode 0600 or 0400, belongs to the loader user and names a UNIX socket or `sslmode=verify-full` (warning otherwise); with PostgreSQL the `server-id` (the name of this server's row in `karidns_server_status`; 1 to 64 bytes, the parser enforces that) gives a warning when it has characters other than ASCII letters, digits and `. - _ :`, and so does a missing `server-id` when the host name (the default) is empty or longer than 64 bytes (then no status row can be written); a `server-id` together with an `alias-resolver` (in `options { database { } }` or in `options`) gives a warning that ALIAS answers can differ between the servers that share the database, because each server's resolver and the moment of its lookup decide them; `acl-ceiling` entries are valid and its keys are defined. `acl-ceiling-match` must be `any` or `all`; `all` gives a warning when the ceiling lists only addresses or only keys (that kind alone decides then). A database block **without `acl-ceiling`** gives a warning: the ACLs a database zone carries (transfers, dynamic updates) refuse every client until a ceiling is set.

### Zone checks

1. **Zone File Directives**:
   - `$ORIGIN`, `$TTL`, `$INCLUDE` (up to 16 nesting levels and 32 files per zone), `$GENERATE` (BIND syntax, any RR type, at most 100,000 records per directive and 1,000,000 generated records per zone, and not past the zone's `max-records`: an error at the statement; see karidns(8) "ZONE FILE FORMAT")
   - A NUL byte in a zone file, an `$INCLUDE` file, a tinydns data file, a configuration file or the zone text on standard input is an error (`io.nul-byte`; the server refuses such a file: the parsers stop at the NUL, so the rest of the file used to go unchecked); so is a file that cannot be read whole. A quoted string must be a field of its own (`"abc"def` and `ab"c d"` are errors, `key="value"` of SVCB and HTTPS is not), and a tag name has at most 63 characters.
   - `$INCLUDE` follows the rules of the server (karidns(8) "ZONE FILE FORMAT"): a relative name is read from `options { directory }` when `karicheck` knows one (a zone checked through a configuration), else from the directory of the zone file; an absolute path or one that leaves the base through `..` is accepted only inside the directory of the zone file or `directory`, and anything else is an error (`$INCLUDE '/etc/hosts' is outside the directories opened at startup (zone file dir, directory): ...`), so the verdict is the same as `karidns`' (standalone mode used to accept any absolute path).
   - TTLs: a `$TTL`, record TTL or `$GENERATE` TTL that is not digits with optional `s`/`m`/`h`/`d`/`w` units, or above 2147483647, is an error at its position; so are malformed SOA refresh, retry, expire and minimum fields and a SOA serial that is not a plain number 0-4294967295 (BIND 9.20 `fromtext_soa()`; the same in the `Z` line of a tinydns file); a number after a unit (`1h30`) is not a TTL. A zone in which some record has no TTL at all (no `$TTL`, no earlier TTL, no SOA to take the minimum from) gives a warning that names the file and line of the first such record (`zone.db:12: no TTL specified for 'www.example.test.' ...`, the path of the `$INCLUDE` file when it is in one) and how many records there are: BIND rejects it ("no TTL specified"), `karidns` serves those records with 3600.
   - Classes: a zone has the class of its first record; a record of another class is an error at its line (`class 'CH' != zone class 'IN'`, as BIND `lib/dns/master.c`).
   - `RESINFO` is a singleton type (RFC 9606 §3): two different RESINFO records at one name are an error (`multiple RRs of singleton type`, the server does not load the zone).
   - TXT-like types (`TXT`, `SPF`, `AVC`, `NINFO`, `RESINFO`, `WALLET`): a `<character-string>` of more than 255 octets gives a warning with file and line, `BIND rejects this`; `karidns` serves it split into 255-octet strings.
   - `\# <length> <hex>` RDATA may be written in any number of tokens (up to the 512 fields of a line) for every type.
   - KariDNS steering directives `$LOCATION`, `$LOCATION-TAG`, `$ECS-SUBNET`, `$ECS-SUBNET-TAG`: records that reference an undefined location or ECS tag are errors
   - tinydns `data` files (through a configuration file with `file-format tinydns;`): a malformed IPv4 or IPv6 address, location prefix, location code, time stamp, NAPTR string or SSHFP fingerprint is a `zone.syntax` error with its line (karidns(8) "TINYDNS ZONE FORMAT"; such lines used to be read loosely, as djbdns does, or left out). The line is refused all the same, but where a zone check has a code for the cause, the error carries that code instead of `zone.syntax`: an `ip6` field of a `3` / `6` line that is not 32 hexadecimal digits is `zone.tinydns.ipv6-hex`, a `%` prefix length above `/32` is `zone.location.prefix`, an SRV port, weight or priority or a NAPTR order or preference that is not a number 0-65535 is `zone.srv.port-range`, `zone.srv.weight-range`, `zone.srv.priority-range`, `zone.naptr.order-range` or `zone.naptr.preference-range`, an SSHFP algorithm or fingerprint type that is not a number 0-255 is `zone.sshfp.algorithm-range` or `zone.sshfp.fptype-range`, and an SSHFP fingerprint that is not an even number of hexadecimal digits is `zone.sshfp.fingerprint-hex` (also in the messages of `karidns-zone import` of a tinydns data file). Duplicate location codes are a warning, and the records of the lines that are kept get the record checks below (SSHFP algorithm and fingerprint, ...).
2. **Zone Integrity & Structural Invariants**:
   - Exactly one SOA record at the zone apex that every client sees, and at least one NS record at the apex. A tinydns zone (one `Z` line per location) and a zone with `$LOCATION` / `$ECS-SUBNET` tags may hold more SOA records when each of the others has a location, a time stamp or a tag; every SOA record of the zone must have the same serial (error, RFC 2181 §6.1), none may be restricted (or accompanied by another SOA) in a zone that holds DNSSEC records (RRSIG, DNSKEY, NSEC, NSEC3: error, the signature of the SOA RRset would not hold for every client), and a SOA restricted to a tinydns location the zone does not define, or whose countdown time stamp is over, is seen by nobody (warning). Several SOA records that every client sees are an error as before. The same SOA record twice is one record (RFC 2181 §5). See karidns(8) "Several SOA records".
   - CNAME exclusivity (CNAME must not co-exist with other record types at the same owner name, except DNSSEC RRs), CNAME loops, CNAME chains (warning), NS/MX targets that point to a CNAME (error, RFC 2181 §10.3) and SRV targets that point to a CNAME (warning, RFC 2782 "the name MUST NOT be an alias"; BIND's `check-srv-cname` default is also a warning)
   - Out-of-zone records (owner not at or below the zone name, e.g. address records for name servers outside the zone) give a warning and are left out of all further checks, because the server does not load them (RFC 1034 §4.2); the exit status is not affected
   - An in-zone target of the apex NS RRset must have an A/AAAA record in the zone (error `zone.ns.no-address`, also with `check-integrity no`, as named-checkzone 9.20: "has no address records", the zone is not loaded); an in-bailiwick NS target of a delegation without A/AAAA glue gives a warning (`zone.glue.missing`; named-checkzone 9.20 warns "has no REQUIRED GLUE address records" and loads the zone); in-bailiwick MX and SRV targets without A/AAAA give a warning only, because no RFC requires an address for them. Records occluded by a delegation give warnings
   - Inconsistent TTLs within one RRset (warning); RRs with a location, time stamp or tag are not harmonized with RRs that every client sees, and an unrestricted and a restricted RR of one name and type with different TTLs are reported as such (a client that sees both gets an RRset with differing TTLs; the TTLs are kept)
   - SOA MNAME pointing to a CNAME (warning)
   - SOA timers (warnings): a retry interval longer than the refresh interval (RFC 1912 §2.2: retry is a fraction of refresh), an expire time shorter than refresh + retry (a secondary that misses one refresh would expire the zone before it retries) or not greater than the minimum (RFC 1912 §2.2: expire "must be greater than the minimum and retry intervals"), and a TTL of negative answers, min(SOA TTL, minimum) (RFC 2308 §5), above 7 days (BIND truncates max-ncache-ttl to 7 days; RFC 1912 §2.2 calls a minimum of 1-5 days typical)
   - Meta-types (e.g. `OPT`, `TSIG`, `AXFR`) must not appear in zone data
   - PowerDNS ALIAS and LUA records (TYPE65401 / TYPE65402 of CLASS IN, see karidns(8) "POWERDNS ALIAS AND LUA RECORDS"): an ALIAS name that also owns an A or AAAA RRset, an ALIAS in a zone with DNSKEY, RRSIG, NSEC, NSEC3 or NSEC3PARAM records, and malformed ALIAS / LUA RDATA are errors (the server does not load such a zone); an `[INFO]` line counts the ALIAS records (A and AAAA at those names are NODATA unless an `alias-resolver` is configured), and a warning says that LUA records are kept for transfers and never answered
   - The `check-*` options of the zone's configuration set the severity of some of the findings above and add checks that report nothing without them (karidns(8) "BIND option values"; the options of [ZONE CHECK OPTIONS](#zone-check-options) replace them, and a zone file checked without a configuration has the defaults given there): `check-integrity` (the glue of delegations and the MX / SRV addresses; `no` skips them), `check-mx-cname` (an MX target that is a CNAME: error without the option), `check-srv-cname` (warning without the option), `check-wildcard` (a `*` label that is not the first), `check-dup-records` (the same RR twice), `check-mx` (an MX target that is an IP address) and `check-names` (host names of A, AAAA and MX owners and of NS, MX, SRV and SOA MNAME targets). The size limits `max-records`, `max-records-per-type`, `max-types-per-name` and `max-zone-ttl` (primary zones) are errors here because the server does not load such a zone. `karicheck db` passes the options-level severities to `karidns-dbloader --check --zone-checks`.
   - Every record must be serializable to wire format
   - A name with two different CNAME records, or two different DNAME records, is an error (`zone.pdns-types`; BIND: "multiple RRs of singleton type"); the same RR twice, and records that tinydns locations or `$LOCATION-TAG` / `$ECS-SUBNET-TAG` tags keep apart, are not
   - Zone file syntax that BIND also refuses: a `$` word that is not a directive, `$ORIGIN` without a name, a record line that starts with a blank before any record ("no current owner name"), a `\DDD` escape above 255, `\000` in a field that is not a TXT string, an entry of a `$LOCATION-TAG` / `$ECS-SUBNET-TAG` definition that is not an address or CIDR, a `\` before the end of a line outside quotes (it does not continue the entry: RFC 1035 §5.1), fields after the last one of a type with a fixed number of fields (`x MX 10 a b`: `extra input text`) or after the value of `$TTL` / `$ORIGIN` / `$INCLUDE`, a quoted string where a name, a number or an address is (`x CNAME "a"`), an AMTRELAY of type 0 without the relay `.`, an RRSIG signer with more labels than the Labels field; in tinydns data a TTL that is not decimal digits and more than 4096 `%` location lines
   - Catalog zones (named in `catalog-zones`): `version.<zone> TXT "2"` is required, exactly once, and group TXT records without a member PTR record give warnings
3. **Record Field Validation**:
   - A/AAAA addresses; SRV, NAPTR, CAA (RFC 8659 tags and flags), SSHFP, HIP, WKS, GPOS, X25, ISDN, EUI48/EUI64, CSYNC, DSYNC and SVCB/HTTPS target fields
   - The structure of the RDATA, as BIND 9.20 decodes it (errors of the record's line, as the parser reports them: the server does not load such a zone; karidns(8) "The structure of the RDATA"): DS / CDS digest sizes of the SHA-1, SHA-256 and SHA-384 types (`zone.ds.digest-length`), SSHFP fingerprint sizes (`zone.sshfp.fingerprint-length`), the CAA tag (`zone.caa.tag-syntax`), ZONEMD digest sizes (`zone.zonemd.digest-length`), the owner of an NSEC3, a base32hex hash (`zone.nsec3.owner`), the SVCB / HTTPS SvcParams (`zone.svcb.params`; also a `dohpath` that is not a relative URI template with the variable `dns`, RFC 9461 5), BIND's check-svcb rules (an SVCB in AliasMode with SvcParams, `zone.svcb.alias-params`; a `_dns` SVCB without `alpn`, or without `dohpath` when its alpn names HTTP, `zone.svcb.dns-params`; turned off by `check-svcb no;` in `options`, `view` or `zone`, not applied to HTTPS or `karicheck db`, as PowerDNS serves them), a text APL item that is not `[!]family:address/prefix` with family 1 or 2 and a prefix in range (RFC 3123 §5, `zone.apl.item`; an APL with no items is valid), an X25 address that is not at least 4 decimal digits (`zone.x25.address`), a type name in an RRSIG, NSEC, NSEC3 or CSYNC that is not a mnemonic or `TYPEnnn` (`zone.rdata.type-name`), an A6 without its suffix or prefix name (`zone.a6.fields`); a KEY, DNSKEY, CDNSKEY, RKEY, RRSIG or SIG without its key or signature, a KEY of the no-key flags with a key, an RKEY with flags, an RRSIG signer of more labels than its Labels field and a key or signature of algorithm 253 / 254 that does not start with an uncompressed name / a length octet and an OID (RFC 4034 appendix A.1.1, as BIND 9.20) are `zone.syntax`; a text form with another number of strings (HINFO two, X25 one, ISDN one or two, GPOS three) is a syntax error (`zone.syntax`), as in BIND. The same octets as `\#` or as a tinydns `:` line are refused by the parser (`zone.syntax`), and over the wire by the server. Warnings only, as BIND 9.20 loads the zone: TLSA / SMIMEA data of matching type 1 and 2 that does not have the hash size (`zone.tlsa.data-length`), a GPOS value that is not a decimal number (`zone.gpos.coordinate`), an SVCB / HTTPS `ohttp` (key8) that is not empty or `tls-supported-groups` (key9) that is not a non-empty list of unique groups (`zone.svcb.param-value`), NAPTR flags that are not alphanumeric (`zone.naptr.flags`) and a NAPTR with both a regexp and a replacement (`zone.naptr.regexp-replacement`), a CAA tag of more than 15 characters (`zone.caa.tag-length`) and an unknown CAA tag with the critical flag (`zone.caa.tag-critical`)
   - LP (warning `zone.lp.fqdn-owner`): the FQDN is the owner name itself, in the text form, as `\#` or as a tinydns `:` line (RFC 6742 §2.4.1.2: it "MUST NOT have the same value as the owner name"). A warning, not an error: the RFC sets no rule for a server that receives such an LP, so the server serves it and takes it in a transfer or an UPDATE as it is
   - WKS: the protocol is a number (0-255) or `TCP` / `UDP` (any case), as the server reads it; a port is a number (0-65535) or a service name from the server's built-in table (RFC 1035 §3.4.2; the IANA names of the common ports, e.g. `smtp`, `http`, `domain`); any other port gives a warning, and the record is reported as an error because the server cannot load it
   - NSEC3PARAM at the apex: Flags other than 0 (RFC 5155 §4.1.2: such an NSEC3PARAM MUST be ignored, and the server ignores it), a hash algorithm other than 1 (SHA-1), an iteration count other than 0 (RFC 9276 §3.1: MUST be 0), a non-empty salt (RFC 9276 §3.1: SHOULD NOT) and more than 100 iterations give warnings, as BIND 9.20 loads such a zone; above 150 iterations (RFC 9276 §3.2) the zone loads but the server does not use that NSEC3PARAM for denial of existence. When the apex has NSEC3PARAM RRs and none of them has hash algorithm 1, the zone is refused with `zone.pdns-types`, because the server does not load it from any source (a zone file, a transfer, a database), as BIND 9.20 does not ("no supported nsec3 hash algorithm"). A warning is also given when no NSEC3PARAM is usable, or when the one the server uses has no NSEC3 RRs
   - NSEC3 records are checked once per chain (RRs with the same hash algorithm, iterations and salt), not once per RR: hash algorithm, reserved flag bits, opt-out (RFC 9276 §3.1), iterations and salt as above, and a warning for a chain that matches no NSEC3PARAM with Flags 0 (the server does not use it)
   - The NSEC chain of a zone that has NSEC records (warnings): one NSEC per name with authoritative data and per delegation point, none below a delegation or a DNAME or outside the zone, and one per name (RFC 4035 §2.3); in canonical order (RFC 4034 §6.1) each NSEC names the next owner and the last names the apex (RFC 4034 §4.1.1); the type bitmap lists exactly the types at its owner, NSEC and RRSIG included, and at a delegation point only NS, DS, NSEC and RRSIG (RFC 4034 §4.1.2). The RFCs say MUST; these are warnings because the server serves such a zone as it is (its denials are wrong for the names concerned) and `named-checkzone` does not verify the chain (`dnssec-verify` does)
4. **DNSSEC Algorithm & Digest Verification (RFC 9904 / RFC 8078)**:
   - Evaluates DNSSEC algorithms in DNSKEY and RRSIG records against the "Use for DNSSEC Signing" column of the IANA registry, whose canonical status RFC 9904 (obsoleting RFC 8624) established (e.g., flagging MUST NOT algorithms such as MD5, DSA, GOST and SHA-1 RSA, and NOT RECOMMENDED RSASHA512)
   - Validates DS digest types (warning on deprecated digests) and, for the known types, the length of the DS / CDS digest (SHA-1 20, SHA-256 32, GOST 32, SHA-384 48 octets: RFC 4034 §5.1.4, RFC 4509 §2, RFC 6605 §5; an error, as BIND refuses it); SSHFP fingerprints are checked the same way (SHA-1 20, SHA-256 32 octets: RFC 4255 §3.1.2, RFC 6594 §5), in a zone file and in a tinydns `_` line
   - The algorithm numbers of the IANA registry are known: 17 (SM2SM3), 19 (MTLMLDSA44), 23 (ECC-GOST12) and the private 252-254 draw no "unknown algorithm" warning; SSHFP algorithm 6 (Ed448, RFC 8709) is assigned; CAA `issuemail` (RFC 9495) and `issuevmc` are known tags
   - The address records that another delegation of the zone names as an NS target (sibling glue, RFC 9471) are not reported as occluded; BIND does not report them either
   - Delegations with `DELEG` (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14; karidns(8) "DELEG: extensible delegations") are delegations for every check: records below them are occluded. Errors: a `DELEG` at the apex or at a wildcard, or a type that only goes with a delegation where there is none (`zone.deleg.place`); a record that resolvers do not use, for two kinds of server keys, a `mandatory` key that is missing or a server name at or below the delegated name (`zone.deleg.keys`); in a signed zone an RRset without RRSIG or missing in the NSEC3 record of its name (`zone.deleg.unsigned`: a tool that does not know the types has signed the zone). Warnings: a record that names no server (`zone.deleg.no-server`), a signed zone without the ADT flag in a DNSKEY (`zone.deleg.adt`). A child zone that only `DELEG` delegates may lack NS records at its apex by draft-ietf-deleg section 6.2; that stays an error here (`zone.ns.missing`), as in named-checkzone: BIND and other servers without DELEG do not load such a zone, while KariDNS does
   - ML-DSA-44 (algorithm 18, draft-westerbaan-dnssec-mldsa): warns when a DNSKEY/CDNSKEY public key is not 1312 octets or an RRSIG signature is not 2420 octets
   - Recognizes RFC 8078 CDS and CDNSKEY delete signals (Algorithm=0 / DigestType=0) without false-positive warnings
5. **RFC 8976 ZONEMD Message Digest Verification**:
   - The ZONEMD serial must match the SOA serial, and ZONEMD should be at the zone apex. A failed verification (serial, duplicate, digest mismatch) is a warning: the server loads the zone, and named-checkzone 9.20 does not verify ZONEMD (exit 0).
   - ZONEMD records with scheme 1 (SIMPLE) and hash algorithm 1 (SHA-384) or 2 (SHA-512) are verified by computing the zone digest of RFC 8976 §3.3: RRs in DNSSEC canonical form and order (RFC 4034 §6.2 and §6.3, with RFC 6840 §5.1: owner names and the domain names in the RDATA of the types listed there in lower case), duplicates digested once, occluded data and non-apex ZONEMD RRs included, the apex ZONEMD RRs and their RRSIG left out. Out-of-zone records are not part of the zone and therefore not part of the digest.
   - Other schemes and hash algorithms are reported as not verified (`[INFO]`). Two ZONEMD RRs with the same scheme and hash algorithm give a warning (RFC 8976 §4); a digest whose length does not match the hash algorithm is an error of the RDATA (BIND 9.20 does not load it either).
   - Every ZONEMD with a supported scheme and hash algorithm must match. This is stricter than the RFC 8976 §4 verifier rule (one matching ZONEMD is enough): karicheck checks the zone before it is published, and a recipient may support only one of the hash algorithms.
   - The digest is verified even when the zone has other errors.

Each zone check prints `[RESULT] Zone '<zone>': <n> error(s), <n> warning(s)` followed by `[OK]` or `[FAIL]`. The counts are the numbers of `[ERROR]` and `[WARNING]` lines printed for that zone, including the ZONEMD verification; `[INFO]` lines are not counted.

### Database checks (`karicheck db`)

`karicheck db [view] [config_path]` reads the PowerDNS tables that `options { database { } }` names, **read only**, and reports what the server would refuse or what looks wrong, before the data goes live. It links no database library: it runs `karidns-dbloader --check` (see [`karidns(8)`](karidns.md) "Settings of database zones") once per database the views read, and prints what the loader finds in the style of `karicheck zone`. The loader reads through the same driver calls and the same reader as the production load, so a zone that `--check` accepts is a zone the loader sends, and the other way round. Nothing is written to the database (the connection is `query_only` / `READ ONLY`, no status row is written, no `LISTEN`).

`[view]` limits the output to the zones that view gets: those of its own database, or, for a view on the shared database, those `karidns_domain_views` maps to it (or all, when a zone has no row). A single argument is a view unless it contains a `/` or ends in `.conf`, in which case it is the configuration file. `karicheck conf` still does the checks that need no connection; `karicheck db` assumes it was run. It needs a loader that can be executed and has the driver, and it checks the loader file the way `karidns` does before it runs it (a regular file owned by root, or by the user who runs `karicheck` when that is not root, and not writable by group or others; a violation is an error, as in `karicheck conf`); if `loader-path` does not exist, it says `DB support is not installed` (the package without `karidns-dbloader`). On Linux (the package `karidns-tools`) it always says so: the loader is part of the DNS server, which runs on FreeBSD only; run `karicheck db` on the DNS host.

**Rights.** The check should see the database the way the loader of `karidns` does:

- run by **root**, `karicheck` drops to `loader-user` / `loader-group` before it executes the loader (it refuses to run the loader as root, so `loader-user` must be set); so does `karicheck conf` for `--drivers`: the loader is never run as root, nor with a loader that failed the owner and mode checks; the child gets an empty environment, working directory `/` and no descriptor above 2;
- run by **another user**, it uses that user's rights.

The first `[INFO]` line of each database names the rights used. When the database file or the `conninfo-file` cannot be used with them, the message names the file and the missing permission (`is not readable by the user ...: it needs read permission`, `has no search (x) permission on the directory ...`, SQLite3: the directory of the file, or both `-wal` and `-shm`, must be writable by the user, because even a reader of a WAL database writes the `-shm` file; the database file itself is opened read only and needs no write permission), and no zone is read.

Every database gets a line `[RESULT] Database ...: N zone(s) read, E error(s), W warning(s)` followed by `[OK]` or `[FAIL]`, then one summary line. A zone the loader would refuse is reported with its first failing row, as the loader does (one bad row fails the zone): `zone 'example.test.' (domains.id 3): records.id 41: ...`. Everything that came from the database is escaped before it is printed. The exit status is 1 when any error was found or the check could not be run, else 0 (warnings do not change it). With `--json` each finding is a message of the document (code, place and zone), and the zones are the entries of `zones` (`"format": "database"`; `file` is null).

| Check | Level |
|---|---|
| **Schema** | |
| a PowerDNS table or column the loader reads is missing (`domains`, `records`, `domainmetadata`, `cryptokeys`; all missing columns are named) | error |
| none of the `karidns_*` tables exists (a plain PowerDNS database), or one is missing or incomplete (what it costs is said: no change log, no view mapping, no profiles, no tags) | warning |
| `karidns_schema_version` is newer than 3 / has no row | error / warning |
| `auto-reload yes` and `karidns_changes` is missing, or change log triggers are missing (named) | error |
| PostgreSQL: `karidns_changes` has no `xid` column (schema version 1: no change log) | warning |
| PostgreSQL: the role cannot `SELECT` a table the loader reads, or `cryptokeys.domain_id` | error |
| PostgreSQL: the role can read `cryptokeys.content` (the private keys) | warning |
| PostgreSQL: the role cannot `INSERT` / `UPDATE` `karidns_server_status`; only one of the multi-server tables exists; `server-id` is set but they are missing | warning |
| the schema named by `database-schema` does not exist | error |
| **Every zone** | |
| the reader's refusals, with `records.id`: a content the zone parser rejects, an unsupported type, an owner outside the zone, a name that is not a domain name, a prio that contradicts the content (MX / SRV), a TTL out of range, a row that is not safe as a line of text, no enabled apex SOA, a `SLAVE` / `CONSUMER` without usable `masters` | error |
| `ALIAS` in a `PRESIGNED` zone, `ENABLE-LUA-RECORDS=1`, malformed `ALIAS` / `LUA` data | error |
| `LUA` records (kept for transfers, never answered); `ALIAS` records (`[INFO]`, NODATA unless an `alias-resolver` is set) | warning / info |
| records with a NULL `ttl` (`default-ttl` is used); a `prio` on a type other than MX / SRV; metadata that is ignored | warning |
| the SOA serial is 0 | warning |
| every check of `karicheck zone` on the zone (the very same code): missing NS at the apex, CNAME with other data, glue and delegation rules, inconsistent TTLs in an RRset, field ranges of SRV / NAPTR / CAA / SSHFP / HIP / WKS ..., DNSSEC algorithm and digest recommendations, NSEC3 and NSEC3PARAM rules, ZONEMD verification | as in `karicheck zone` |
| a `PRODUCER` zone (a catalog zone made from the database, RFC 9432) without an enabled apex `SOA` record: no catalog can be made | error |
| a `PRODUCER` zone with `PRESIGNED` metadata or `cryptokeys` rows: the catalog is made from the database without signatures, so the zone is refused (not served unsigned): remove them, or serve a signed catalog zone as a `MASTER` zone | error |
| a `PRODUCER` zone that is also consumed by the same server (`catalog-zones { zone "..."; };` names it): a server cannot do both, the members of the two would clash (`db.catalog.consumed`) | error |
| a zone whose `domains.catalog` has upper-case letters (`Cat.Test.`): the catalog zone producer finds its members by the lower-case value (with the final dot or without it), so that the index of the column is used, and does not list this zone; write the value in lower case (`db.catalog.case`) | warning |
| a zone with `domains.catalog` set to a `PRODUCER` zone that is not listed in its catalog: its `type` is `NATIVE`, `SLAVE` or `CONSUMER` (PowerDNS lists `MASTER` and `PRODUCER` only: change the type to `MASTER` to list it; the first three are named, then a count), it has no enabled apex `SOA`, it names itself as its catalog, its name is no domain name, a `unique` id of `domains.options` is no label or is used by two members, or a cell of the row is no value. A catalog is never made broken: the zone is left out | warning |
| `domains.options` that is not a JSON object, or a property of it that is dropped (a `coo` that is empty or no name, a `group` that is no array of strings, a group over 255 octets); rows of the catalog zone itself other than its `SOA` and apex `NS` (ignored, as in PowerDNS) | warning |
| `domains.catalog` names a zone that is not a `PRODUCER` zone of the database (no catalog zone is made for it; the zone is served as it is) | warning |
| two `domains` rows of one source whose names are equal ignoring case (`Example.test` and `example.test`; both drivers; the message names both `domains.id`): not supported, PowerDNS stores names in lower case, and a full read and a one-zone read (reload request, auto reload) may pick different rows | warning |
| **Keys and presigned zones** | |
| `cryptokeys` rows without `PRESIGNED=1` (PowerDNS would sign online, KariDNS serves signed data only) | error |
| `NSEC3PARAM` metadata with a bad syntax; a presigned NSEC3 or NSEC chain that does not match the zone (a name without its `RRSIG(NSEC3)` owner, an `ordername` that is not the hash, parameters outside RFC 5155 §10.3) | error |
| NSEC3 iterations other than 0 (RFC 9276) | warning |
| a presigned NSEC3 zone without an `RRSIG(NSEC3PARAM)` at the apex: the TTL of the rebuilt `NSEC3PARAM` is the SOA MINIMUM, because the TTL the signer used is unknown | warning |
| **Settings (metadata and profiles)** | |
| the settings text of a zone or of its profile (`karidns_profiles`) does not parse in restricted mode, the profile is not defined | error |
| the settings name a TSIG key that `karidns.conf` does not define | error |
| an `allow-transfer` / `allow-update` / `ecs-trusted-resolvers` entry that lies outside `acl-ceiling`, a key that `acl-ceiling` does not list, or ACLs while no `acl-ceiling` is configured (a database ACL refuses every client then) | warning |
| `loader-state-file`: the directory does not exist or cannot be written by the loader user (the loader writes `<file>.tmp` there and renames it), the file cannot be read by it | error |
| `loader-state-file` that is not a valid hot list (empty, truncated, a bad count or checksum: the loader ignores it and the next list replaces it); a directory that everybody can write in; `loader-state-file` or `warm-before-serve` without a `memory-limit` in force (`memory-limit unlimited`, or no `memory-limit` and no zone store; with the store an unset `memory-limit` is the default from the RAM, 0.7) (`karicheck conf`) | warning |
| **Memory (only when the whole configuration is checked, not for `karicheck db VIEW`)** | |
| the zones and the records the loaders counted (`karidns-dbloader --check` prints an `M` line), what they need in memory (the Backend with every zone resident, the loader) and the `memory-limit` that keeps every zone, with the share of zones that fit under the `memory-limit` in force (the same figures and lines the server says in syslog at its start; `db.memory.estimate`); with the zone store and no `memory-limit`, the default the server will use, computed from the RAM of the host karicheck runs on (`memory-limit is not set: 384M is used ...`, see karidns(8) "Memory limit"); with `memory-limit unlimited` (or no limit without the store) the estimate is all it says | info |
| `memory-limit` is below what every zone needs (`db.memory.limit-below-all`) | note |
| `memory-limit` keeps less than half of the zones in memory (`db.memory.limit-low`): counted in the warnings | warning |
| with the zone store in `map` mode (0.7.x): the store's pages that queries for every zone read (its tables and every image), the Backend's heap, the loader and the system need more than the RAM of the host karicheck runs on (`db.memory.ram-small`): traffic spread over more zones than the RAM holds the pages of reads the store from the disk again and again, and a higher `memory-limit` does not help; the line says how many zones the RAM holds and the RAM every zone needs (see karidns(8) "The RAM for the store's pages"): counted in the warnings | warning |
| `memory-limit` cannot hold the zones of the reads in flight, 4 x `fetch-concurrency` (`db.memory.limit-tiny`): counted in the errors, exit status 1 | error |
| **Zones of `karidns.conf` and views** | |
| a zone of the same name in the view of the configuration hides the database zone: with `file` / `type master` (D-PRIO), `type program` / `type forward` (D-PROG) | warning |
| a `karidns_domain_views` row names a view that is not defined, or one that does not read the database through the shared source | warning |
| a zone that only such rows map is served by no view | warning |

Examples (the paths are those of a test installation; `example.test` and friends are test names):

```text
$ karicheck db /usr/local/etc/karidns/karidns.conf
[INFO] Loading config /usr/local/etc/karidns/karidns.conf...
[INFO] Checking Database file '/usr/local/etc/karidns/zones.sqlite3' (the default view) with the rights of the user dnsadmin (uid 1001)
[INFO] Database file '/usr/local/etc/karidns/zones.sqlite3': karidns_* schema version 3
[WARNING] Database file '/usr/local/etc/karidns/zones.sqlite3': zone 'example.test.' (domains.id 1): records.id 4: 1 record(s) have a NULL ttl; default-ttl 3600 used (first shown)
[WARNING] Database file '/usr/local/etc/karidns/zones.sqlite3': zone 'example.test.' (domains.id 1): allow-transfer entry '198.51.100.0/24' is outside acl-ceiling; a client there is refused
[ERROR] Database file '/usr/local/etc/karidns/zones.sqlite3': zone 'broken.test.' (domains.id 2): records.id 9: invalid IPv4 address literal in A record
[WARNING] Database file '/usr/local/etc/karidns/zones.sqlite3': zone 'shadow.test.' (domains.id 3): D-PRIO: the default view has a zone with this name in the configuration (file '/usr/local/etc/karidns/shadow.zone'); it hides the database zone
[RESULT] Database file '/usr/local/etc/karidns/zones.sqlite3': 3 zone(s) read, 1 error(s), 3 warning(s)
[FAIL] Database file '/usr/local/etc/karidns/zones.sqlite3' has errors.
[INFO] Checked 1 database (3 zones). Errors: 1, warnings: 3
```

Run by root, the same check says `with the rights of loader-user 'karidns-db' (karicheck was run by root and drops to it, as karidns does for the loader)`. A package without the loader, and a database file the user cannot read:

```text
$ karicheck db /usr/local/etc/karidns/noloader.conf
[ERROR] DB support is not installed: the database loader '/usr/local/etc/karidns/no-such-loader' does not exist (this installation has no karidns-dbloader; install the karidns-sqlite3, karidns-postgresql or karidns-db package, or set loader-path)

$ karicheck db /usr/local/etc/karidns/karidns.conf
[ERROR] Database file '/usr/local/etc/karidns/zones.sqlite3': database file '/usr/local/etc/karidns/zones.sqlite3' is not readable by the user dnsadmin (uid 1001): it needs read permission (mode 0000, owner uid 1002, group gid 0)
```


---

## JSON OUTPUT

`karicheck --json <command> ...` runs the same checks as the text mode and writes one JSON document (RFC 8259, UTF-8) on standard output when the run is over. A caller that always parses standard output gets an answer for every run, a usage error included. Nothing else is written to standard output, and nothing to standard error unless the document itself cannot be written (then the status is 1 and a line says so).

```json
{
  "karicheck": 1,
  "version": "0.7.1",
  "command": "zone",
  "result": "fail",
  "counts": { "error": 1, "warning": 2, "checked": 1, "skipped": 0, "dropped": 0 },
  "truncated": false,
  "messages": [
    { "severity": "error", "code": "zone.syntax", "text": "Syntax error in db/example.test.zone at line 12\nReason: invalid TTL", "file": "db/example.test.zone", "line": 12, "zone": "example.test.", "view": null }
  ],
  "zones": [
    { "zone": "example.test.", "view": null, "file": "db/example.test.zone", "format": "bind", "result": "fail", "errors": 1, "warnings": 2 }
  ]
}
```

| Field | Meaning |
|---|---|
| `karicheck` | The schema version, an integer. It is raised only when a field changes its meaning or goes away; a new field does not raise it. Read the fields you know and ignore the others. |
| `version` | The version of `karicheck`. |
| `command` | `conf`, `zones`, `zone` or `db` (`import` or `export` for `karidns-zone`); `null` when the command line named none that exists. |
| `result` | `ok` (exit status 0), `fail` (1: problems found) or `usage` (2: usage error). |
| `counts.error`, `counts.warning` | The messages of those severities, also the ones that did not fit into `messages`. |
| `counts.checked`, `counts.skipped` | Zones checked and zones skipped (a type that has no zone file); for `db`, `checked` is the number of zones read. 0 for `conf`. |
| `counts.dropped`, `truncated` | At most 10000 messages and 100000 `zones` entries are kept; the rest is only counted. `dropped` is the number of messages left out, `truncated` is true when anything was left out. |
| `messages[]` | Every finding in the order `karicheck` found it. |
| `messages[].severity` | `error`, `warning`, `note` or `info`. |
| `messages[].code` | The code of the problem (below); a string, in every message. |
| `messages[].text` | The text the text mode prints, without the `[ERROR]` tag and the final line feed. A continuation (`Reason: ...` of a syntax error, the expected and computed digest of a ZONEMD mismatch) follows after a line feed. May hold any characters (it quotes names from the files). |
| `messages[].file`, `.line` | Where the problem is: the file (`<stdin>` for standard input), and the line (a positive integer) or `null` when it is not known. For `db` both are `null`. |
| `messages[].zone`, `.view` | The zone (absolute name, as `karicheck` shows it) and the view the message is about, or `null`. The view of a configuration without `view { }` is `__default__`; `null` when there is no view (a standalone zone file, a message about the configuration as a whole). |
| `zones[]` | One entry per zone checked, in order: `zone`, `view` and `file` (`null` when unknown), `format` (`bind`, `tinydns` or `database`), `result` (`ok` or `fail`) and the numbers of `errors` and `warnings` found while it was checked. With `--content-id` also `content_id` (the 96 digits) and `content_settings` (`true`: it covers the settings too); both are missing when the zone has no id. |

`karidns-zone --json` ([`karidns-zone(8)`](karidns-zone.md)) writes the same document: the first key is `"karidns-zone": 1` instead of `"karicheck": 1`, `command` is `import` or `export`, `zones[]` has one entry per zone imported or exported (`file` is the input or output file), and the codes are the `db.import.*`, `db.export.*` and `db.zone.*` ones below (with `usage.*`, `io.*`, `conf.*` and `zone.*`).

All strings are valid JSON strings: `"` and `\` are escaped, every control character (below U+0020, and U+007F) is written as `\u00XX`, and a byte that is not part of valid UTF-8 (a zone file, a file name or the database can hold anything) is replaced by U+FFFD. A text longer than 4096 bytes is cut and ends with `...`.

**Stability.** A code is never renamed and never used for another problem once released. A code that is no longer printed stays in the list, marked retired. A code names the problem, not the text: the same code may come with several texts (they carry the details), and the text of a message may change without its code. New codes may appear in any release; treat a code you do not know by its `severity`. The codes of `karidns-dbloader` findings that carry none of their own are `db.finding`.

Examples:

```sh
karicheck --json zone example.test /etc/karidns/zones/example.test.zone
karicheck --json zone example.test - < edited.zone
karicheck --json zone --content-id example.test /etc/karidns/zones/example.test.zone
karicheck --json conf /usr/local/etc/karidns/karidns.conf
karicheck --json db /usr/local/etc/karidns/karidns.conf
```

### Message codes

Severity is the usual one of the code; a check whose severity the configuration sets (`check-*` options) prints the severity in force.

<!-- BEGIN CODES (generated by tests/check_diag_codes.pl --print-docs; do not edit) -->

| Code | Severity | Meaning |
|---|---|---|
| `usage.command.missing` | error | no command was given |
| `usage.command.unknown` | error | the command is not one the tool has (karicheck: conf, zones, zone, db; karidns-zone: import, export) |
| `usage.args` | error | a command got too few or too many arguments |
| `usage.option` | error | an option is unknown, lacks its value, has a value that is not valid, or cannot be used with another option |
| `io.open` | error | a file could not be opened |
| `io.not-regular` | error | a path that must be a regular file is not one |
| `io.read` | error | a file could not be read |
| `io.stat` | error | a file could not be examined with stat |
| `io.stdin.read` | error | reading standard input failed |
| `io.stdin.too-large` | error | the zone text on standard input is larger than 64 MiB |
| `io.nul-byte` | error | a configuration or zone file, or the zone text on standard input, contains a NUL byte |
| `io.file.too-large` | error | a configuration or zone file is larger than the server reads (256 MiB) |
| `io.pipe` | error | a pipe for the database loader could not be created |
| `io.fork` | error | the database loader could not be started |
| `io.privilege-drop` | error | karicheck, run by root, could not drop to the user it parses as (nobody, or -u user) |
| `internal.oom` | error | out of memory |
| `conf.syntax` | error | a syntax error in a configuration statement |
| `conf.value.invalid` | error | the value of an option is not one the option accepts |
| `conf.value.range` | error | a numeric option is outside its range |
| `conf.warning` | warning | an option is accepted but has no effect, or is written in a way KariDNS reads differently from BIND |
| `conf.acl.entry` | error | an entry of an ACL is not valid |
| `conf.acl.list` | error | an address match list cannot be resolved |
| `conf.acl.duplicate` | error | an acl is defined twice or has a built-in name |
| `conf.alias-resolver` | error | an alias-resolver entry is not an IP address, or the list is too long |
| `conf.alias-max-refresh-time` | error | alias-max-refresh-time is not a time of 5 to 86400 seconds |
| `conf.server.key-unknown` | error | a server statement names a TSIG key that is not defined |
| `conf.key.view-clash` | error | a key in a view has the name of a top-level key |
| `conf.key.duplicate` | error | a TSIG key is defined twice |
| `conf.view.key-duplicate` | error | a TSIG key is defined twice in a view |
| `conf.option.bind-unimplemented` | warning | a BIND option that KariDNS does not implement is ignored |
| `conf.option.unknown` | error | an option that is neither a KariDNS option nor a BIND option for the statement |
| `conf.tsig.algorithm` | error | a TSIG algorithm that KariDNS does not support |
| `conf.tsig.algorithm-deprecated` | warning | a TSIG algorithm that is deprecated and insecure (HMAC-MD5, HMAC-SHA1; RFC 8945) |
| `conf.tsig.secret-length` | error | a TSIG secret is too long for its algorithm |
| `conf.tsig.secret-base64` | error | a TSIG secret is not valid base64 |
| `conf.tsig.secret-placeholder` | warning | a secret is still the placeholder of the sample configuration |
| `conf.tsig.secret-placeholder-used` | error | the secret of the control channel, or of a key that an ACL or an update-policy rule uses, is the placeholder of the sample configuration |
| `conf.zone.name` | error | a zone name is not valid (bad escape, empty label, or too long) |
| `conf.zone.duplicate` | error | a zone is defined twice |
| `conf.zone.type-resolver` | warning | a BIND zone type for resolvers is not loaded |
| `conf.zone.type-unknown` | error | an unknown zone type |
| `conf.zone.file-format` | error | file-format is neither bind nor tinydns |
| `conf.zone.update-on-secondary` | warning | allow-update on a secondary zone is refused at run time |
| `conf.zone.tsig-key-undefined` | error | the tsig-key of a zone is not defined |
| `conf.zone.transfer-key-undefined` | error | an allow-transfer key of a zone is not defined |
| `conf.database` | error | an error in options { database { } } or in the database options of a view |
| `conf.notify` | error | an error in also-notify or in a remote-servers list |
| `conf.xfr-source.limit` | error | more distinct transfer or NOTIFY source addresses than KariDNS can bind |
| `conf.directory.changed` | warning | options { directory } differs from the directory the running server uses |
| `conf.cookie.secret` | error | cookie-secret is not 32 hexadecimal digits |
| `conf.cookie.secret-count` | error | more cookie-secret entries than the limit |
| `conf.cookie.algorithm` | error | a cookie-algorithm other than siphash24 |
| `conf.query-log.max-qps` | error | query-log-max-qps is not valid |
| `conf.query-log.buffer-size` | error | query-log-buffer-size is not a power of 2 in range |
| `conf.minimal-any-ttl` | error | minimal-any-ttl is not a non-negative integer |
| `conf.wire-cache.max-records` | error | wire-cache-max-records is not a non-negative integer |
| `conf.control-channel.placement` | error | control-channel is written inside options { } |
| `conf.control-channel.option` | error | an unknown option in control-channel { } |
| `conf.remote-control.placement` | error | remote-control is written outside options { } |
| `conf.view.name-length` | error | a view name is too long |
| `conf.view.name-reserved` | error | a view has the name the zone store keeps the secondaries' copies under (_karidns-xfr) |
| `conf.view.duplicate` | error | a view is defined twice |
| `conf.loading` | info | the configuration file that is being checked |
| `conf.parse-failed` | error | the configuration file could not be parsed (the reason is in the messages before it) |
| `conf.listen` | info | the addresses the server listens on |
| `conf.tls.file` | error | a certificate, key or CA file of a tls statement cannot be read, or holds nothing that can be used |
| `conf.tls.key-mismatch` | error | the private key of a tls statement does not belong to its certificate |
| `conf.tls.ciphers` | error | ciphers or cipher-suites of a tls statement is not a list that OpenSSL takes |
| `conf.tls.expired` | warning | the certificate of a tls statement has expired or is not valid yet |
| `conf.tls.tickets` | note | session-tickets yes in a tls statement with a ca-file: a listener gives no tickets then |
| `conf.tls.clients` | warning | tls-clients needs more open files than this process may have: under the same limit karidns takes fewer clients over TLS |
| `conf.tls.program` | error | karidns-tls, the program for DNS over TLS, is missing or fails the ownership, mode or execute checks |
| `conf.tls.peers-mixed` | warning | a secondary zone has primaries with tls and others without: it is transferred in clear text when one of those answers |
| `conf.tls.peers-unsigned` | note | a primary or NOTIFY target has a tls and no TSIG key: only TSIG protects the content of a zone from end to end |
| `conf.tls.notify-clear` | note | also-notify has a tls, and the NS hosts of the zone get their NOTIFY in clear text all the same: notify explicit leaves them out |
| `conf.transfers-in-tls` | note | transfers-in is above 32, and at most 32 transfers from primaries with tls run at the same time |
| `conf.remote-control.user` | error | user or tx-user of remote-control does not exist, is root, or is the user of something else |
| `conf.remote-control.program` | error | karidns-ctrl or karidns-ctrl-tx is missing or fails the ownership, mode or execute checks |
| `conf.remote-control.self-test` | error | karidns-ctrl does not pass its self-test: its OpenSSL has no ML-KEM and ML-DSA |
| `conf.remote-control.directory` | error | state-dir, the directory of admin-socket or /var/empty is missing, or has the wrong owner, mode or contents |
| `conf.remote-control.not-run` | note | a check of remote-control needs root or the user of karidns-ctrl, and was not made |
| `conf.remote-control.ceiling` | note | permissions-ceiling lets remote peers reload the configuration |
| `conf.remote-control.allow-from` | note | remote-control has no allow-from: its port takes datagrams from everywhere |
| `conf.remote-control.rate` | note | bulk-rate-limit is above 1G |
| `conf.xfr-source.list` | info | the transfer and NOTIFY source addresses |
| `conf.startup-notify-rate` | note | startup-notify-rate is accepted but has no effect |
| `conf.transfers-in-zero` | warning | transfers-in 0: no zone is transferred in |
| `conf.transfers-out-zero` | warning | transfers-out 0 refused every zone transfer (0.8: it is no limit, as in BIND) (retired: no longer printed) |
| `conf.transfers-out-tls` | note | transfers-out allows more than the 32 transfers that can run over TLS at the same time |
| `conf.transfers-per-ns-zero` | warning | transfers-per-ns 0: no zone is transferred in |
| `conf.view.servers-override` | note | a view with its own server statements does not use the top-level ones |
| `conf.zone.secondary-options-on-primary` | note | refresh and inbound-transfer options have no effect in a primary zone |
| `conf.zone.multi-master` | note | multi-master has no effect with fewer than two primaries |
| `conf.zone.refresh-range` | warning | min-refresh-time is larger than max-refresh-time |
| `conf.zone.retry-range` | warning | min-retry-time is larger than max-retry-time |
| `conf.zone.primary-settings-unsigned` | warning | a secondary takes the settings of its primary over a transfer without TSIG (0.7.1: an ordinary secondary; the server says it at debug 1) (retired: no longer printed) |
| `conf.control-key.tsig` | warning | a control-channel key is also used for TSIG |
| `conf.directory.access` | error | options { directory } cannot be accessed |
| `conf.directory.not-dir` | error | options { directory } is not a directory |
| `conf.directory.relative` | warning | options { directory } is a relative path |
| `conf.acl.transfer-match` | warning | transfer-acl-match has no effect |
| `conf.acl.transfer-order` | warning | allow-transfer with addresses and keys is evaluated in BIND's first-match order |
| `conf.acl.transfer-tls-open` | error | allow-transfer transport tls admits clients without a TSIG and without a certificate |
| `conf.acl.transfer-tls-members` | warning | the allow-transfer transport tls of the members of catalog zones names no key and no listener has a ca-file: no member can be transferred |
| `conf.acl.transfer-tls-unsigned` | warning | addresses in an allow-transfer transport tls with keys: BIND lets them transfer unsigned, karidns does not |
| `conf.acl.transfer-tls-anywhere` | note | allow-transfer transport tls names a key and no address: every address may ask with it |
| `conf.acl.transfer-listener` | warning | no listener has the port and the transport of an allow-transfer: nobody can transfer |
| `conf.acl.transfer-tls-cert` | note | allow-transfer transport tls names no key: a client certificate alone lets the client transfer |
| `conf.acl.transfer-tls12` | warning | the listeners of an allow-transfer transport tls take TLS 1.2 only, and a transfer needs TLS 1.3 |
| `conf.acl.update-match` | warning | update-acl-match has no effect |
| `conf.acl.update-order` | warning | allow-update with keys and negated entries is evaluated in BIND's first-match order |
| `conf.zone.program-path` | error | the program of a program zone is not an absolute path |
| `conf.zone.program-exec` | warning | the program of a program zone is not executable |
| `conf.zone.program-user-root` | error | program-user is root by another name |
| `conf.zone.program-user-differs` | warning | program-user differs from options user (program-zone-mode free) |
| `conf.zone.program-user-unset` | error | a program zone has no program-user (program-zone-mode guarded needs one) |
| `conf.zone.program-user-same` | error | program-user is the user of options, of the database loader or of another program zone |
| `conf.zone.program-user-gid` | error | program-user has the group of options (group, else the primary group of user) or of the database loader |
| `conf.zone.program-user-shared` | warning | program-user is a system account that other programs run as (guarded kills every process of that user) |
| `conf.zone.program-user-unknown` | warning | program-user does not exist on this host, so its uid and group cannot be checked |
| `conf.zone.program-args` | error | program-args has more entries than supported |
| `conf.zone.program-count` | error | more zones of type program than supported (256) |
| `conf.zone.program-missing` | error | a program zone has no program path |
| `conf.zone.forward` | info | type forward keeps its KariDNS meaning, which differs from BIND |
| `conf.zone.forward-missing` | error | a forward zone has no forwarders |
| `conf.zone.forward-loop` | warning | a forwarder points at this server itself |
| `conf.program-zones.disabled` | error | program zones are configured but allow-program-zones is not enabled |
| `conf.program-zones.not-root` | info | program-zone-mode guarded needs karidns started as root; this check runs as another user |
| `conf.tag.cidr` | error | a CIDR in ecs-tags or location-tags is not valid |
| `conf.ecs.disabled` | warning | ecs-tags are defined but ecs-enable is not set |
| `conf.identity.root` | error | options user or group is root by another name |
| `conf.database.no-driver` | error | options { database { } } has no driver |
| `conf.database.loader-user` | error | the loader-user does not exist |
| `conf.database.loader-user-missing` | warning | no loader-user is set |
| `conf.database.loader-group` | error | the loader-group does not exist |
| `conf.database.identity-root` | error | loader-user or loader-group is root by another name |
| `conf.database.loader-file` | error | the loader file fails the ownership, mode or execute checks |
| `conf.database.loader-answer` | error | the loader did not answer --drivers |
| `conf.database.driver` | error | the loader was not built with the configured driver |
| `conf.database.drivers-not-run` | warning | --drivers was not run because karicheck is run by root |
| `conf.database.state-file` | warning | loader-state-file has no effect without memory-limit |
| `conf.database.warm` | warning | warm-before-serve has no effect without memory-limit |
| `conf.database.memory-pct` | warning | memory-limit <N>% of the RAM of this host is below the minimum (64M): the server raises it |
| `conf.database.acl-ceiling` | warning | no acl-ceiling: the ACLs of database zones refuse every client |
| `conf.database.acl-ceiling-match` | warning | acl-ceiling-match all has no effect with one kind of entry |
| `conf.database.file` | error | the SQLite3 database file does not exist |
| `conf.database.file-type` | error | the SQLite3 database file is not a regular file |
| `conf.database.file-readable` | warning | the SQLite3 database file is readable by everyone |
| `conf.database.dir-writable` | warning | the directory of the SQLite3 database file is writable by everyone |
| `conf.database.file-unreadable` | warning | the SQLite3 database file cannot be read to check its journal mode |
| `conf.database.file-empty` | error | the SQLite3 database file is empty |
| `conf.database.file-format` | error | the file is not an SQLite3 database |
| `conf.database.wal` | error | the SQLite3 database is not in WAL mode |
| `conf.database.conninfo-file` | error | the conninfo-file cannot be examined |
| `conf.database.conninfo-mode` | error | the conninfo-file mode is not 0600 or 0400 |
| `conf.database.conninfo-owner` | error | the conninfo-file does not belong to the loader user |
| `conf.database.conninfo-tls` | warning | the connection has neither a UNIX socket host nor sslmode=verify-full |
| `conf.database.server-id-sqlite` | warning | server-id is ignored with sqlite3 |
| `conf.database.server-id-chars` | warning | server-id has characters other than letters, digits and . - _ : |
| `conf.database.server-id-host` | warning | server-id is not set and the host name does not fit |
| `conf.alerts.option` | error | an unknown statement in alerts { }, or interval / reload-failures-above in the alerts { } of a zone |
| `conf.alerts.range` | error | an alerts { } value is not a number, is negative, is above 100 for servfail-ratio-above, or is outside 10..3600 for interval |
| `conf.alerts.empty` | warning | an alerts { } block sets no limit, so nothing is checked |
| `conf.database.alias-resolver` | warning | an alias-resolver with server-id: servers sharing a database can answer ALIAS names differently |
| `zone.not-found` | error | the zone is not in the configuration |
| `zone.skipped` | info | a zone without a zone file is not checked |
| `zone.summary` | info | the number of zones checked and skipped, and the errors |
| `zone.syntax` | error | a syntax error in the zone file or a record that the zone parser or a zone validation refuses |
| `zone.include-stdin` | error | $INCLUDE is refused in a zone read from standard input |
| `zone.empty` | error | the zone has no records |
| `zone.out-of-zone` | warning | a record outside the zone is ignored |
| `zone.tinydns.out-of-zone` | warning | tinydns records that belong to no zone of the view are ignored |
| `zone.tinydns.skipped` | warning | tinydns lines with data that cannot be kept are left out (0.7: such a line is a zone.syntax error) (retired: no longer printed) |
| `zone.ttl.missing` | warning | records have no TTL and no $TTL |
| `zone.string.long` | warning | a character-string of more than 255 octets |
| `zone.limits` | error | the zone breaks a size limit of the configuration |
| `zone.pdns-types` | error | records the server does not accept: bad ALIAS or LUA, a second CNAME / DNAME / RESINFO at a name, apex NSEC3PARAM RRs none of which has hash algorithm 1 |
| `zone.program-skipped` | info | a program zone has no zone file to validate |
| `zone.dnssec.algorithm-deprecated` | warning | a DNSSEC algorithm that RFC 9904 and the IANA registry forbid or do not recommend for signing |
| `zone.dnssec.algorithm-unknown` | warning | an unknown DNSSEC algorithm number |
| `zone.dnssec.key-base64` | warning | a DNSSEC key or signature is not valid base64 |
| `zone.dnssec.mldsa-length` | warning | an ML-DSA key or signature has the wrong length |
| `zone.ds.digest-null` | warning | DS digest type 0 outside of the CDS delete signal |
| `zone.ds.digest-deprecated` | warning | a DS digest type that is deprecated |
| `zone.ds.digest-unknown` | warning | an unknown DS digest type |
| `zone.ds.digest-length` | error | a DS or CDS digest whose length does not fit its digest type |
| `zone.cds.delete-content` | warning | a CDS or CDNSKEY delete signal whose content is not the one RFC 8078 section 4 gives |
| `zone.cds.inconsistent` | error | a CDS or CDNSKEY record at the apex has an algorithm that no DNSKEY record has, or the delete signal is not alone in its RRset (BIND 9.20 dns_zone_cdscheck()) |
| `zone.dnskey.protocol` | warning | a DNSKEY or CDNSKEY whose protocol field is not 3 |
| `zone.zonemd.scheme-invalid` | warning | the ZONEMD scheme is not a number from 0 to 255 |
| `zone.zonemd.hash-invalid` | warning | the ZONEMD hash algorithm is not a number from 0 to 255 |
| `zone.zonemd.canonical` | error | a record cannot be put in canonical form, so the ZONEMD digest is not computed |
| `zone.zonemd.serial-mismatch` | warning | the ZONEMD serial differs from the SOA serial |
| `zone.zonemd.unsupported` | info | a ZONEMD with an unsupported scheme or hash algorithm is not verified |
| `zone.zonemd.duplicate` | warning | more than one ZONEMD with the same scheme and hash algorithm |
| `zone.zonemd.digest-length` | error | the ZONEMD digest has the wrong length |
| `zone.zonemd.compute-failed` | error | the ZONEMD digest could not be computed |
| `zone.zonemd.mismatch` | warning | the ZONEMD digest does not match the zone |
| `zone.zonemd.not-apex` | warning | a ZONEMD record is not at the zone apex |
| `zone.zonemd.fields` | warning | a ZONEMD record has fewer than four fields |
| `zone.glue.missing` | warning | an in-bailiwick NS target of a delegation has no A or AAAA record (glue) |
| `zone.glue.mismatch` | warning | the glue of a delegation and the addresses the DNS gives for the name server differ (-i full, full-sibling) |
| `zone.lookup.failed` | warning | the DNS look-up of an NS, MX or SRV target failed, so the target was not checked (-i full, full-sibling) |
| `zone.ns.address` | warning | an NS target is an IP address |
| `zone.ns.no-address` | error | an in-zone target of the apex NS RRset has no A or AAAA record |
| `zone.target.no-address` | warning | an in-bailiwick MX, SRV or similar target has no A or AAAA record |
| `zone.cname.coexists` | error | a CNAME shares its name with other record types that one client can see with it (the server does not load the zone) |
| `zone.cname.coexists-other` | warning | a CNAME co-exists with other records that one client can see with it (RFC 1912) |
| `zone.record.occluded` | warning | a record is hidden by a delegation above it |
| `zone.cut.data` | warning | a record other than NS, DS, DNSSEC or address data at a delegation point |
| `zone.cname.target` | error | an NS or MX record points to a CNAME |
| `zone.srv.cname` | warning | an SRV record points to a CNAME |
| `zone.cname.loop` | error | a CNAME points to itself |
| `zone.cname.chain` | warning | a CNAME points to another CNAME |
| `zone.wildcard.non-terminal` | warning | an owner name contains a wildcard that is not the leftmost label |
| `zone.dup-records` | warning | an RRset has duplicate records |
| `zone.mx.address` | warning | an MX target is an IP address |
| `zone.spf.no-txt` | warning | a name has SPF records (type 99) but no TXT record that starts with v=spf1 |
| `zone.names.owner` | error | an owner name is not a valid host name (check-names) |
| `zone.names.target` | error | a name in record data is not a valid host name (check-names) |
| `zone.nsec3param.not-apex` | warning | an NSEC3PARAM is not at the zone apex |
| `zone.nsec3param.hash-algorithm` | warning | an NSEC3PARAM with a hash algorithm other than 1 |
| `zone.nsec3param.flags` | warning | an NSEC3PARAM with Flags other than 0 |
| `zone.nsec3param.iterations-high` | warning | NSEC3PARAM iterations that are excessively high (above 150 the server does not use the NSEC3PARAM) |
| `zone.nsec3param.iterations` | warning | NSEC3PARAM iterations other than 0 (RFC 9276) |
| `zone.nsec3param.salt` | warning | an NSEC3PARAM that uses a salt (RFC 9276) |
| `zone.nsec3param.unusable` | warning | no NSEC3PARAM of the zone is usable |
| `zone.nsec3.chain-missing` | warning | no NSEC3 records with the parameters of the NSEC3PARAM |
| `zone.nsec3.hash-algorithm` | warning | an NSEC3 chain with a hash algorithm other than 1 |
| `zone.nsec3.flags-reserved` | warning | NSEC3 records with reserved Flags bits set |
| `zone.nsec3.owner` | error | the owner of an NSEC3 record does not start with a base32hex hash of at most 39 octets (RFC 5155 section 3; BIND: bad owner name) |
| `zone.nsec3.opt-out` | warning | NSEC3 opt-out is set |
| `zone.nsec3.iterations-high` | warning | NSEC3 iterations that are excessively high (above 150 the server does not use the chain) |
| `zone.nsec3.iterations` | warning | NSEC3 iterations other than 0 (RFC 9276) |
| `zone.nsec3.salt` | warning | an NSEC3 chain that uses a salt (RFC 9276) |
| `zone.nsec3.chain-orphan` | warning | an NSEC3 chain that matches no usable NSEC3PARAM |
| `zone.nsec.duplicate` | warning | a name has more than one NSEC record |
| `zone.nsec.not-authoritative` | warning | an NSEC record below a delegation or a DNAME, or outside the zone |
| `zone.nsec.next` | warning | an NSEC record does not name the next owner of the chain in canonical order |
| `zone.nsec.not-closed` | warning | the last NSEC record of the chain does not name the apex |
| `zone.nsec.missing` | warning | a name with authoritative data or a delegation has no NSEC record in a zone with an NSEC chain |
| `zone.nsec.bitmap` | warning | the type bitmap of an NSEC record does not match the types at its owner |
| `zone.content-id` | error | the content id of the zone cannot be computed (--content-id) |
| `zone.content-id-acl` | warning | the settings of the content id cannot say the allow-transfer of the zone: they let fewer clients in, or nobody (--content-id) |
| `zone.ttl.inconsistent` | warning | the records of an RRset have different TTLs (RFC 2181 section 5.2) |
| `zone.ttl.inconsistent-visibility` | warning | restricted and unrestricted records of an RRset have different TTLs |
| `zone.alias.present` | info | the zone has ALIAS records |
| `zone.lua.present` | warning | the zone has LUA records, which are never executed |
| `zone.location.prefix` | error | a tinydns location prefix longer than /32 (the parser refuses the % line) |
| `zone.location.duplicate` | warning | a tinydns location code is defined twice |
| `zone.location.tag-undefined` | error | a record names a location tag that is not defined |
| `zone.ecs.tag-undefined` | error | a record names an ECS subnet tag that is not defined |
| `zone.tinydns.ipv6-hex` | error | the ip6 field of a tinydns 3 or 6 line is not 32 hexadecimal digits (the parser refuses the line) |
| `zone.tinydns.ip6int` | info | a tinydns type 6 line generates a PTR in the deprecated ip6.int |
| `zone.a.fields` | error | an A record without exactly one field |
| `zone.a.address` | error | an A record with an invalid IPv4 address |
| `zone.aaaa.fields` | error | an AAAA record without exactly one field |
| `zone.aaaa.address` | error | an AAAA record with an invalid IPv6 address |
| `zone.csync.type-unknown` | warning | a CSYNC record names an unknown type |
| `zone.svcb.target-dot` | warning | an SVCB or HTTPS TargetName does not end with a dot |
| `zone.hip.fields` | warning | a HIP record has fewer than three fields |
| `zone.hip.key-base64` | error | the public key of a HIP record is not valid base64 |
| `zone.wks.protocol` | warning | the protocol of a WKS record is neither a number nor TCP or UDP |
| `zone.wks.port` | warning | a port of a WKS record is neither a number nor a known service |
| `zone.gpos.fields` | warning | a GPOS record does not have exactly three fields |
| `zone.x25.fields` | warning | an X25 record has no field |
| `zone.isdn.fields` | warning | an ISDN record does not have one or two fields |
| `zone.eui48` | warning | an EUI48 record is not six octets |
| `zone.eui64` | warning | an EUI64 record is not eight octets |
| `zone.srv.fields` | error | an SRV record without four fields |
| `zone.srv.priority-range` | error | the priority of an SRV record is out of range |
| `zone.srv.weight-range` | error | the weight of an SRV record is out of range |
| `zone.srv.port-range` | error | the port of an SRV record is out of range |
| `zone.naptr.fields` | error | a NAPTR record without six fields |
| `zone.naptr.order-range` | error | the order of a NAPTR record is out of range |
| `zone.naptr.preference-range` | error | the preference of a NAPTR record is out of range |
| `zone.naptr.flags` | warning | the flags of a NAPTR record are not alphanumeric (RFC 3403 section 4.1; the zone loads, as in BIND) |
| `zone.naptr.regexp-replacement` | warning | a NAPTR record sets both a regexp and a replacement (RFC 3403 section 4.1; the zone loads, as in BIND) |
| `zone.caa.fields` | error | a CAA record without three fields |
| `zone.caa.flags-range` | error | the flags of a CAA record are out of range |
| `zone.caa.flags-undefined` | warning | a CAA record sets undefined flag bits |
| `zone.caa.tag-syntax` | error | a CAA tag does not match the RFC 8659 syntax |
| `zone.caa.tag-length` | warning | a CAA tag of more than 15 characters (RFC 6844 section 5.1; the zone loads, as in BIND) |
| `zone.caa.tag-critical` | warning | an unknown CAA tag with the critical flag set (issuers refuse issuance, RFC 8659 section 4.1; the zone loads, as in BIND) |
| `zone.caa.tag-unknown` | warning | an unrecognized CAA tag |
| `zone.sshfp.fields` | error | an SSHFP record without its algorithm and fingerprint type |
| `zone.sshfp.algorithm-range` | error | the algorithm of an SSHFP record is out of range |
| `zone.sshfp.algorithm-unassigned` | warning | an SSHFP algorithm that is not assigned |
| `zone.sshfp.fptype-range` | error | the fingerprint type of an SSHFP record is out of range |
| `zone.sshfp.fptype-unassigned` | warning | an SSHFP fingerprint type that is not assigned |
| `zone.sshfp.fingerprint-hex` | error | the fingerprint of an SSHFP record is not hexadecimal |
| `zone.sshfp.fingerprint-length` | error | the fingerprint of an SSHFP record does not have the length of its fingerprint type |
| `zone.soa.mname-cname` | warning | the SOA MNAME points to a CNAME |
| `zone.meta-type` | error | a meta-type appears as a standalone RRset |
| `zone.dsync.type-unknown` | warning | a DSYNC record names an unknown RR type |
| `zone.svcb.params` | error | the SvcParams of an SVCB or HTTPS record break RFC 9460 (order, mandatory, a value of a known key) |
| `zone.deleg.rdata` | error | the DelegInfos of a DELEG or DELEGPARAM record are malformed (draft-ietf-deleg section 3: order, a value of a known key) |
| `zone.deleg.keys` | error | a DELEG or DELEGPARAM record that resolvers do not use: server keys that may not be together, a missing mandatory key, a name below the delegation |
| `zone.deleg.no-server` | warning | a DELEG or DELEGPARAM record without a server-ipv4, server-ipv6, server-name or include-delegparam key |
| `zone.deleg.place` | error | a Delegation Type (DELEG, TYPE61440-61951) at the zone apex, at a wildcard, or one that makes no delegation where there is none |
| `zone.deleg.unsigned` | error | a Delegation Type of a signed zone has no RRSIG or is missing in the NSEC3 record of its name: the zone was signed by a tool that does not know it |
| `zone.deleg.adt` | warning | a signed zone with Delegation Types has no DNSKEY with the ADT flag (draft-ietf-dnsop-delext section 6.1) |
| `zone.svcb.param-value` | warning | an SVCB / HTTPS ohttp (key8) that is not empty, or tls-supported-groups (key9) that is no list of unique groups (the zone loads, as in BIND) |
| `zone.svcb.alias-params` | error | an SVCB record in AliasMode (SvcPriority 0) has SvcParams (RFC 9460 section 2.4.2; BIND check-svcb) |
| `zone.svcb.dns-params` | error | an SVCB record of a DNS server (_dns) has no alpn, or no dohpath with an alpn that names HTTP (RFC 9461 sections 4.1 and 5; BIND check-svcb) |
| `zone.rdata.unencodable` | error | the RDATA of a record in its text form cannot be written in wire format (a field is missing, out of range or not of the form its type needs) |
| `zone.x25.address` | error | the address of an X25 record is not a string of at least 4 decimal digits (RFC 1183 section 3.1, BIND) |
| `zone.gpos.coordinate` | warning | a GPOS longitude, latitude or altitude is not a decimal number (RFC 1712 section 3; the zone loads, as in BIND) |
| `zone.rdata.type-name` | error | a type of an RRSIG, NSEC, NSEC3 or CSYNC record is not a type mnemonic or TYPEnnn (RFC 4034 sections 3.2 and 4.2, RFC 3597 section 5) |
| `zone.a6.fields` | error | an A6 record lacks its address suffix or its prefix name, or has more fields (RFC 2874 section 3.1.1) |
| `zone.apl.item` | error | an item of an APL record is not [!]family:address/prefix with family 1 or 2 and a prefix in range (RFC 3123 section 5) |
| `zone.tlsa.data-length` | warning | the data of a TLSA or SMIMEA record does not have the size of its matching type (RFC 6698 section 2.1.3; the zone loads, as in BIND) |
| `zone.lp.fqdn-owner` | warning | the FQDN of an LP record is its owner name (RFC 6742 section 2.4.1.2) |
| `zone.record.wire` | error | a record cannot be serialized to wire format |
| `zone.soa.missing` | error | the zone has no SOA record at the apex |
| `zone.soa.multiple` | error | more than one SOA record that every client sees |
| `zone.soa.invalid` | error | the SOA records of the zone are not valid |
| `zone.soa.location-undefined` | warning | the SOA record is restricted to a location the zone does not define |
| `zone.soa.expired` | warning | the SOA record has expired |
| `zone.soa.retry` | warning | the SOA retry interval is longer than the refresh interval |
| `zone.soa.expire` | warning | the SOA expire time is shorter than refresh + retry, or not greater than the minimum |
| `zone.soa.minimum` | warning | the TTL of negative answers, min(SOA TTL, minimum), is over 7 days |
| `zone.ns.missing` | error | the zone has no NS record at the apex |
| `zone.catalog.version` | error | a catalog zone lacks its version TXT record, or has more than one |
| `zone.catalog.name-too-long` | error | a name in a catalog zone is too long to check |
| `zone.catalog.orphan-group` | warning | a group TXT record of a catalog zone has no member PTR record |
| `zone.catalog.member-ptrs` | error | a member node of a catalog zone has more than one PTR record |
| `zone.catalog.member-duplicate` | error | two member nodes of a catalog zone name the same zone |
| `db.finding` | error | a finding of karidns-dbloader --check that carries no code of its own (the severity is the message's) |
| `db.checking` | info | the database that is being checked |
| `db.summary` | info | the number of databases and zones checked |
| `db.memory.estimate` | info | what the database needs in memory, computed from its zone and record counts: the Backend, the loader, and the memory-limit that keeps every zone |
| `db.memory.limit-below-all` | note | memory-limit is below what every zone needs: the share of zones that fit, and the recommended memory-limit |
| `db.memory.limit-low` | warning | memory-limit keeps less than half of the zones in memory: most queries will wait for a read of the database |
| `db.memory.ram-small` | warning | the zone store's pages, the Backend's heap and the system need more than the RAM: queries spread over more zones read the store from the disk again and again |
| `db.memory.limit-tiny` | error | memory-limit cannot hold the zones of the reads that run at once (fetch-concurrency): nearly every query for a database zone waits or fails |
| `db.disabled` | error | the configuration has no database block |
| `db.loader-missing` | error | the database loader is not installed |
| `db.view-not-found` | error | the view named on the command line is not defined |
| `db.view-none` | error | the view takes no zones from the database |
| `db.nothing` | error | no view reads a database |
| `db.identity.no-loader-user` | error | run by root without a loader-user, so there are no rights to check with |
| `db.identity.root` | error | loader-user or loader-group is root by another name |
| `db.identity.user` | error | the loader-user does not exist |
| `db.identity.group` | error | the loader-group does not exist |
| `db.loader.line-too-long` | error | the loader wrote a line that is too long |
| `db.loader.failed` | error | the loader did not finish its check |
| `db.loader.protocol` | warning | the loader printed lines that are not part of its protocol |
| `db.protocol.zone` | error | a zone line of the loader does not decode |
| `db.protocol.settings` | error | a settings line of the loader does not decode |
| `db.view.undefined` | warning | karidns_domain_views names a view that is not defined |
| `db.view.not-shared` | warning | karidns_domain_views names a view that does not read the shared source |
| `db.view.unserved` | warning | karidns_domain_views maps the zone only to views that do not read it |
| `db.zone.shadowed` | warning | a zone of the configuration hides the database zone |
| `db.zone.shadowed-program` | warning | a program or forward zone of the configuration hides the database zone |
| `db.catalog.case` | warning | domains.catalog has upper-case letters: the catalog zone producer does not list the zone |
| `db.catalog.consumed` | error | the server makes this catalog zone from the database and also consumes it (catalog-zones) |
| `db.settings.ceiling-entry` | warning | an ACL entry of the settings is outside acl-ceiling |
| `db.settings.ceiling-key` | warning | a key of the settings is not listed in acl-ceiling |
| `db.settings.ceiling-missing` | warning | the settings have ACL entries but acl-ceiling is not configured |
| `db.settings.profile` | error | the settings text of a profile does not parse |
| `db.settings.zone` | error | the settings of a zone do not parse |
| `db.settings.combined` | error | the settings of a profile and of its zone together do not parse |
| `db.settings.key-undefined` | error | the settings name a TSIG key that is not defined |
| `db.settings.tls-undefined` | error | the settings name a tls statement that is not defined, or that allows TLSv1.2 only |
| `db.settings.transfer-tls-open` | warning | an allow-transfer transport tls without a key and no listener with a ca-file: every transfer of the zone is refused |
| `db.import.open` | error | the database could not be opened for writing |
| `db.import.schema` | error | the database lacks a table or a column the import needs |
| `db.import.option` | error | an import option is not valid: a zone type, a view name or a record type of the types filter |
| `db.import.zone-name` | error | the zone name is not valid, or the zone is not in the tinydns data file |
| `db.import.rows` | error | the zone cannot be written as rows of the PowerDNS schema |
| `db.import.serial` | error | the SOA serial of the file does not grow past the serial in the database (RFC 1982) |
| `db.import.checks` | error | the zone checks found errors; nothing was written |
| `db.import.strict` | error | the zone checks printed warnings and strict mode is on |
| `db.import.busy` | error | another import holds the zone or the database; nothing was written |
| `db.import.write` | error | a database write failed; the transaction was rolled back and nothing was written |
| `db.import.keys` | warning | the zone has cryptokeys but the imported data is not presigned, so the loader refuses the zone |
| `db.import.file-zone` | warning | the zone is also a file zone of the configuration, and the file zone is served |
| `db.import.no-reload` | warning | a reload request was asked for but the database has no karidns_reload_requests table |
| `db.import.dry-run` | info | a dry run: everything but the commit was done, and nothing was written |
| `db.import.verify` | error | the zone read back from the transaction is not one the loader would load; the transaction was rolled back |
| `db.import.not-primary` | warning | the zone in the database is not a primary zone: the server does not serve the records written (they are checked all the same) |
| `db.import.done` | info | a zone was imported, with the number of RRsets added, replaced and deleted |
| `db.import.summary` | info | the end of an import of several zones: how many were imported and how many failed |
| `db.import.change` | note | an RRset the import adds, replaces or deletes (listed for --dry-run and --verbose) |
| `db.import.changed` | error | the zone changed under the tool (import --signer: it is not the zone the file was made from; apply: not at --expect-generation); nothing was written (exit 3) |
| `db.apply.changes` | error | apply: the change file is not valid: a line, an owner, a type, a TTL or an RDATA a change file does not take |
| `db.apply.zone` | error | apply: the zone is not there (or is there, with --create), is not a primary zone, or the change would take its SOA away |
| `db.render.input` | error | render: the records on standard input are not lines of the form owner TAB type TAB prio TAB content, or there are too many |
| `db.idn.input` | error | idn: the names on standard input are not lines of the form a TAB name or u TAB name, or there are too many |
| `db.idn.unavailable` | error | idn: this karidns-zone was built without libidn2 and cannot convert internationalized names |
| `db.import.signer` | error | import --signer cannot take this file or zone: the file is not a signed zone, or the zone is not a primary zone of the database; nothing was written |
| `db.import.signer-zone` | info | the zone is signed by karidns-signer: the import kept its DNSSEC records and signer metadata, and the zone is served again after the next signing |
| `db.import.analyze` | info | imports that wrote or removed 1000 records or more refreshed the stale planner statistics of the records table (ANALYZE, PostgreSQL) |
| `db.import.analyze-skipped` | info | ANALYZE of the records table was skipped: another session (a VACUUM or ANALYZE, often autovacuum) held its lock |
| `db.import.analyze-denied` | info | the database role may not ANALYZE the records table (owner, or MAINTAIN on PostgreSQL 17 and later); autovacuum refreshes the statistics later |
| `db.import.analyze-failed` | warning | ANALYZE of the records table after an import failed; the import is committed |
| `db.export.open` | error | the database could not be opened |
| `db.export.not-found` | error | the zone is not in the database, or not in the view asked for |
| `db.export.zone-type` | error | the zone is not a primary zone: its records are not what the server serves |
| `db.export.read` | error | the rows of the zone could not be read |
| `db.export.zone` | error | the rows of the zone do not make a zone the server would load |
| `db.export.write` | error | the zone could not be written as text |
| `db.export.warning` | warning | the reader of the database zone printed a warning about the rows it exports |
| `db.export.done` | info | a zone was exported to a file, or every zone to a directory |
| `db.zone.no-source` | error | no database was named: no --sqlite3 or --conninfo-file, and no configuration with options { database { } } |
| `db.zone.driver` | error | the database driver is not one this build of karidns-zone has |
| `db.zone.output` | error | an output file or directory could not be used, created, written or renamed |
| `db.zone.output-exists` | error | an output file exists and --force was not given |

<!-- END CODES -->

---

## EXIT STATUS

`0`
: All checked configuration files and zone files are valid. Warnings do not change the exit status. `-h` and `--help` print the usage text to standard output and also exit with 0 (as `karictl` and `karidns-dbloader` do).

`1`
: Problems found: unreadable file, syntax error or validation error (a ZONEMD digest mismatch is a warning). `db`: an error in the database or its data, a database that cannot be read with the rights of the loader, or a loader that is not installed (`DB support is not installed`).

`2`
: Usage error (a missing or unknown command, missing or too many arguments, an unknown option or a bad value of one; the usage text goes to standard error). Nothing was checked. Before this release a usage error exited with 1. With `--json` the document holds the usage error (`usage.*`) and nothing is written to standard error.

---

## EXAMPLES

### Check Configuration File Syntax
```sh
karicheck conf /usr/local/etc/karidns/karidns.conf
```

### Validate All Zones Declared in Configuration
```sh
karicheck zones /usr/local/etc/karidns/karidns.conf
```

### Validate a Zone Using Its Configuration
```sh
karicheck zone example.com /usr/local/etc/karidns/karidns.conf
```

### Validate a Specific Master Zone Standalone
```sh
karicheck zone example.com master/example.com.zone
```

### Check a Zone as `named-checkzone` Does
```sh
karicheck zone -M warn -i full example.com master/example.com.zone
karicheck zone -k fail -m fail -n fail -i local -l 86400 example.com master/example.com.zone
karicheck zone -q example.com master/example.com.zone && echo valid
karicheck zones -k warn -r fail /usr/local/etc/karidns/karidns.conf
```

### Check the Zones of a Database
```sh
karicheck db /usr/local/etc/karidns/karidns.conf
karicheck db internal /usr/local/etc/karidns/karidns.conf
```

---

## SEE ALSO

- [`karidns(8)`](karidns.md) — KariDNS authoritative DNS server daemon
- [`karictl(8)`](karictl.md) — KariDNS server management and control utility
- [`karidns-dbloader(8)`](karidns-dbloader.md) — The database loader that `karicheck db` runs with `--check`
- [`dag(1)`](dag.md) — DNS anomaly generator and test client
- [`KariDNS RFC Guideline`](../KariDNS_RFC_GUIDELINE.md) — Detailed RFC compliance and design boundary document

---

## AUTHORS

Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)

```text
KariDNS                         September 2026                  KARICHECK(8)
```

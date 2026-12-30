# KARIDNS-SIGNZONE(8) — KariDNS DNSSEC Zone Signer

## NAME

**karidns-signzone** — makes DNSSEC keys, signs a zone (RRSIG, NSEC or NSEC3, optional ZONEMD) and checks a signed zone, with the options and defaults of BIND 9.20 `dnssec-keygen`, `dnssec-signzone`, `dnssec-verify` and `dnssec-dsfromkey`

## SYNOPSIS

```text
karidns-signzone keygen -a ALG [options] <zone>
karidns-signzone key import [--json] <K*.private> [<K*.key>]
karidns-signzone key export --flags 256|257|258|259 [--dir DIR] [--json] <zone> <key-text-file|->
karidns-signzone key dnskey --keys-fd N
karidns-signzone dsfromkey [options] <keyfile>
karidns-signzone dsfromkey [options] -f <zonefile|-> [<zone>]
karidns-signzone dsfromkey [options] -s [-K <dir>] <zone>
karidns-signzone sign [options] <zonefile> [<keyfile>...]
karidns-signzone verify [-o origin] [-x] [-z] [-q] <zonefile>
karidns-signzone --version | -h | --help
```

## DESCRIPTION

`karidns-signzone` is KariDNS's own DNSSEC signer. It does what the BIND tools `dnssec-keygen`, `dnssec-signzone`, `dnssec-verify` and `dnssec-dsfromkey` do, in one program that needs no BIND, for [`karidns-signer(8)`](karidns-signer.md) and for anyone who signs a zone file. **Its options and its defaults are those of BIND 9.20**: an operator who knows `dnssec-signzone -S -K keys -o example.com zone` types the same words, and gets the same signed zone (the same records and, for the algorithms whose signatures are deterministic, the same bytes), the same `dsset-` file, the same lines on standard output and the same exit status. The differences are on purpose and are listed in **INTENDED DIFFERENCES FROM BIND**. It makes the keys (algorithms 8, 10, 13, 14, 15, 16 and 18), signs a zone given as zone-file text, and checks the result. The server never signs (KariDNS serves pre-signed zones) and never sees a private key: this program runs beside the zone, in an ordinary process, and its output is what is imported into the database or served from a file.

`karidns-signzone` reads and writes the zone text as BIND does: the output is `-O text` (the default: the columns of `dns_master_style_explicitttl`, RDATA over several lines with BIND's comments, RRsets in BIND's order) or `-O full` (one record per line; the default when the zone goes to standard output). A signed zone made here is byte for byte the zone BIND makes, but for the two header lines (`; File written on ...` and `; karidns-signzone version ...`).

What `sign` does, in order:

1. Reads the zone (with its `$INCLUDE` files: they are read before the sandbox) and the keys. The keys are the ones named on the command line, or, when none is named, the private keys of the DNSKEY RRset of the zone in the key directory (`-K`, default `.`), or, with `-S`, the key files of the key directory by their timing metadata (below).
2. Gives each RRset **one TTL**, the TTL of its first record in the file (BIND does the same and warns; RFC 2181 section 5.2 says there is one).
3. Sets the SOA serial (`-N`).
4. Makes the NSEC chain or the NSEC3 chain and NSEC3PARAM (RFC 4034 section 4, RFC 5155 section 7.1; an existing chain is kept unless `-u`). The DNSKEY RRset of the zone is the one the input has; the keys named are not added to it (BIND), unless `-S`.
5. Signs every authoritative RRset with every algorithm of the DNSKEY RRset (RFC 4035 section 2.2, RFC 6840 section 5.11), except what a signature of the input already covers (below). Delegation NS RRsets, glue, and names below a delegation point or a DNAME are never signed and have no NSEC (RFC 4035 section 2.2). A delegation point has an NSEC and its DS RRset is signed.
6. With `--zonemd`, makes the digest over the signed zone (RFC 8976 section 3.3, SIMPLE scheme, SHA-384 or SHA-512) and signs the ZONEMD RRset.
7. **Reads the written text again** and checks it with the verifier, unless `-P`. The check parses the output, so a fault in the memory of the signer does not hide itself. A zone that does not verify is not written (BIND removes the temporary file).
8. Writes `dsset-<zone>.` (and with `-C` `keyset-<zone>.`) to the DS directory (`-d`, default `.`), and prints what `dnssec-signzone` prints: the algorithms and the keys the zone has, `Zone fully signed:` and the name of the output file.

### Which key signs what

As BIND 9.20: with no option the **zone-signing keys** (keys without the SEP flag) sign every RRset, and the **key-signing keys** (the SEP flag, or named with `-k`) sign the DNSKEY, CDS and CDNSKEY RRsets of the apex as well. With `-x` the DNSKEY, CDS and CDNSKEY RRsets are signed by the key-signing keys only (by a zone-signing key when no key-signing key of the algorithm exists). With `-z` the SEP flag is ignored: every key signs every RRset (a zone with a zone-signing key only is signed). A key that is revoked (the REVOKE bit, RFC 5011 section 2.1) signs the DNSKEY RRset and nothing else. A zone whose DNSKEY RRset has only key-signing keys is refused before it is signed (`No non-KSK DNSKEY found; supply a ZSK or use '-z'.`; with `-P` it is a warning). After the signing the check wants, for every algorithm, a self-signed key-signing key and a zone-signing key (`dnssec-verify` default), or what `-x` / `-z` say.

### Signatures of the input

As BIND: a signature of the input is **kept** when it verifies, is not due (`-i`: it expires at least the interval from now) and its Original TTL is the RRset's; a signature that fails the check is dropped and made again (the signatures of the input may come from a database other roles write: a forged one is never published). A signature of a key that is not in the zone is kept while it is valid and no key file of the key directory says the key was given up (`-R` drops it, `-Q` drops the signatures of a key that is no longer active: its `Inactive` or `Delete` time has come); a signature whose inception is in the future is kept (BIND: such a zone then fails the check).

### Smart signing (`-S`, `-K`, `-G`, `-T`)

With `-S` the key files of the key directory (`K<zone>+aaa+ttttt.private`, key format 1.3) are merged with the keys of the zone and the keys named, by their timing metadata at the clock (`Publish`, `Activate`, `Revoke`, `Inactive`, `Delete`, `SyncPublish`, `SyncDelete`, as `dnssec-keygen -P -A -R -I -D` writes them): a key whose `Publish` time has come is added to the DNSKEY RRset (`Fetching example.com/ECDSAP256SHA256/12345 (KSK) from key repository.`; a key named on the command line is published too, `from key file`), one whose `Delete` time has come is taken out (`Removing expired key ...`), one whose `Revoke` time has come is replaced by its revoked form (`Removing revoked key ...`), a key whose `Activate` time has not come is published and does not sign, and when a published key's activation is nearer than the TTL of the DNSKEY RRset, its activation is delayed to that TTL (`Delaying activation to match the DNSKEY TTL`). The TTL of the DNSKEY RRs a zone without a DNSKEY RRset gets is that of the first RR added: `-T` for a key named, else the shortest TTL (`-L`) of the key files, else the SOA TTL. A key that takes over from another (`dnssec-keygen -S`: `Predecessor` / `Successor`) does not sign an RRset whose signature by the key before it is kept.

CDS and CDNSKEY RRs follow `SyncPublish` and `SyncDelete`: `-G cdnskey,cds:sha-256` (the default) publishes a CDNSKEY and a SHA-256 CDS of every key whose `SyncPublish` time has come and whose `SyncDelete` time has not; a CDS of a digest `-G` does not name, and the CDS and CDNSKEY of a key whose `SyncDelete` time has come, are taken out. `-G` takes `cdnskey` and `cds:sha-256`, `cds:sha-384` (SHA-1 is refused).

Key states of `dnssec-policy` (`.state` files) are not read.

### The verifier

`verify` (and the last step of `sign`) parses a signed zone file and checks, as `dnssec-verify` does: for every algorithm of the DNSKEY RRset a self-signed key-signing key and the signatures of the zone-signing keys on every authoritative RRset and every DS; a revoked key-signing key must be self-signed; the key tag, algorithm, signer name, labels, original TTL and times of every RRSIG, and the signature over the canonical RRset (RFC 4034 section 3.1.8.1); the NSEC chain (complete, closed, next names, type bitmaps) or the NSEC3 chain (NSEC3PARAM, the hashes recomputed, closed ring, bitmaps, one opt-out flag); and, when `--zonemd` made one, the ZONEMD (serial and digest). **What it accepts and what it refuses is what BIND 9.20 does** (`dnssec-verify`, and the check at the end of `dnssec-signzone`), measured against 9.20.30 on 62 zones that were changed in one place and signed again, so that the one thing wrong is the one thing tested (`tests/run_signzone_verify_bind_test.sh`). BIND is more lenient than the RFCs in some places; the checks it does not make are in `--strict`, for `sign` and `verify`:

- the RRs of an RRset have different TTLs (RFC 2181 section 5.2; BIND's loader gives all of them the TTL of the first)
- an RRSIG over the NS RRset of a delegation, over glue, over a name below a delegation or a DNAME, over an RRSIG, or over a type the name does not have (RFC 4035 section 2.2; BIND only warns about the NS of a delegation)
- an RRSIG whose Labels is less than the labels of its owner (RFC 4034 section 3.1.3: BIND takes it for the expansion of a wildcard and checks it against the wildcard)
- a key without the Zone Key bit, or a revoked key, that signs an RRset (RFC 4034 section 2.1.1, RFC 5011 section 2.1: a revoked key signs the DNSKEY RRset only); CDS and CDNSKEY signed by no key-signing key (RFC 7344 section 4.1)
- DNSKEY RRs that cannot be read: another protocol than 3, an unknown algorithm, a key of a wrong length (BIND counts such a key and goes on)
- NSEC3: an owner that is no hash label, flags other than those of the NSEC3 of the apex (RFC 5155 section 3.1.2; BIND takes the opt-out state from the apex NSEC3 only), two NSEC3 RRs at a name
- a ZONEMD at the apex (RFC 8976 sections 3.3, 4): the serial, the size of the digest, the digest of the zone, one RR for each scheme and hash algorithm (BIND does not look at a ZONEMD; `sign --zonemd` checks the one it made, without `--strict`)

A zone that `karidns-signzone` signs passes `--strict`. It is not a validating resolver: DNSSEC validation is outside the scope of KariDNS. Warnings (more than 50 NSEC3 iterations: RFC 9276 section 3.1 says 0) are not errors.

### Keys

A key is the file pair BIND writes: `K<zone>+aaa+ttttt.private` (`Private-key-format: v1.3`, with the timing lines, or v1.2 without them with `keygen -C`) and `K<zone>+aaa+ttttt.key` (the DNSKEY RR and comments). `sign` takes keys

- as names on the command line (`Kexample.com.+013+12345`, with or without `.key` / `.private`; a name that is not absolute is looked for in `-K`; `-k NAME` names a key as a key-signing key whatever its flags say). The named key signs, and is published with `-S`.
- from an **inherited descriptor**: `--keys-fd N` (N is 3 or more; a karidns extension). The descriptor holds records, each `FLAGS ACTIVE PUBLISHED LENGTH` and a line feed, then LENGTH octets of key text and a line feed. No key file is written anywhere. The keys of the descriptor are **keys named**, as key files on the command line are: with no key argument the private keys of the zone's other DNSKEYs are not looked for in the key directory (that is what [`karidns-signer(8)`](karidns-signer.md) does: it gives every key of the zone, those that do not sign with ACTIVE 0). A key of the descriptor is its text, not the name of a file: two keys with the same algorithm and key tag are two keys, and both sign; the same key twice is refused.

The flags of a key must be 256 or 257 (and 384, 385 when it is revoked; 2 more with the ADT flag, below): the Zone Key bit must be set (RFC 4034 section 2.1.1) and no other bit than the SEP, REVOKE and ADT bits is free.

Every buffer that held key text is wiped (`OPENSSL_cleanse()`), a message never contains key material, and the process takes no core file.

The `.key` file of a key of the zone is read as BIND reads it (comments, parentheses). A `.key` file that BIND refuses is refused everywhere (`sign`, `dsfromkey`, `keygen -S`, `key import`): a record or a word before the DNSKEY, a quoted name, a wrong TTL, base64 without its padding. In the key directory of `-S` such a file, or one of another zone, is a warning and the key is not used. A private key file without its `.key` file is not used. `<zone>` in the file name is the zone name as BIND writes it there, however `-o` spells it: in lower case, and every character that is no letter, digit, `-` or `_` as `%XX` (`x+y.example`: `Kx%2By.example.+013+12345.key`). The names of the `dsset-` and `keyset-` files are made so too (`dsset-0%2F25.2.0.192.in-addr.arpa.`).

**A key that is kept elsewhere** (its `.private` file has an `External:` line, as `dnssec-importkey` writes it) signs nothing here. Its signatures of the input stay while they are good and not due. When one has to be made again, `karidns-signzone` does what BIND does:

- with `-S`, a key that its timing metadata make active counts as a signing key: as soon as a signature has to be made with it (a due one, one that no longer fits its RRset, a new RRset, a zone signed for the first time), the run stops with `dnskey 'example.com/ED25519/11995' failed to sign data: not a private key` (`failure` for ECDSA) and nothing is written;
- without `-S`, or when the key is not active (only a `Publish` time), a due signature is dropped without a message (BIND names it with `-v 2`: `rrsig by ... dropped - refresh`), and the check after signing fails if nothing else covers the RRset.

Renew its signatures where the private key is before they come within `-i` of their expiry, and put them into the input.

### Algorithms

| Algorithm | Name | New keys | Notes |
|:---|:---|:---|:---|
| 8 | RSASHA256 | yes, 2048 to 4096 bits (default 2048) | RFC 5702. `key import` accepts 1024 to 4096 bits and warns below 2048 |
| 10 | RSASHA512 | yes, warns | "NOT RECOMMENDED" in the IANA registry (RFC 9904) |
| 13 | ECDSAP256SHA256 | yes | RFC 6605; the recommended algorithm for new deployments |
| 14 | ECDSAP384SHA384 | yes | RFC 6605 |
| 15 | ED25519 | yes | RFC 8080 |
| 16 | ED448 | yes | RFC 8080 |
| 18 | MLDSA44 | yes, OpenSSL 3.5 or later | draft-westerbaan-dnssec-mldsa-04: pure ML-DSA-44, empty context, key text v1.3 with the 32-octet seed |
| 5, 7, 12, 17, 19, 23 | | **refused** | MUST NOT (SHA-1 and GOST: RFC 9904 and the IANA registry), or not implemented |

Algorithm 18 needs OpenSSL 3.5 at run time. With an older library `keygen -a 18` and every use of an algorithm 18 key stop with "this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)"; the other algorithms work. An ML-DSA-44 signature is 2420 octets and the public key 1312 octets, so a DNSKEY RRset with two such keys is about 5 KB: answers go over TCP. ML-DSA signatures are **hedged** (FIPS 204 section 3.4, the OpenSSL default); `--deterministic` gives the deterministic variant for known-answer tests. `--deterministic` has no effect on the other algorithms (RSA PKCS#1 v1.5, Ed25519 and Ed448 are deterministic by nature; ECDSA uses a random k as BIND does).

### Sandbox

On FreeBSD the program enters **capability mode** (`cap_enter()`) once everything it must read is read: the keys, the zone and the files its `$INCLUDE` lines name, the key repository of `-S`; and the descriptors it will write are open: the temporary output file, the directory of the output, the key directory (to open key files below it), the DS directory (`dsset-` files are made as temporary files first and renamed). The parsing of the zone text, the signing, the check and the writing then run in the sandbox, with the descriptors limited by `cap_rights_limit()`. A fault in the parser cannot open a file or a socket while the keys are in memory. `key dnskey` (0.8) reads its descriptor whole, then parses the key texts in the sandbox too. The JSON result of `sign` and `verify`, and every line of `key dnskey`, says `"sandbox":"capsicum"` there and `"none"` elsewhere (Linux and macOS have no sandbox here; the program builds there for the unit tests and for use on a trusted host). `selftest-sandbox` enters the sandbox and tries to open a file (it must fail). A zone that has an `$INCLUDE` line is parsed twice, once before the sandbox, to know which files to read.

## COMMANDS

### keygen

```text
karidns-signzone keygen -a ALG [-b BITS] [-f KSK|ZSK|REVOKE] [-K DIR] [-L TTL] [-M MIN:MAX] [-C] [-3] [-q]
                        [-P DATE|sync DATE] [-A DATE] [-R DATE] [-I DATE] [-D DATE|sync DATE] [-i INTERVAL] [-G] [-S KEY] <zone>
```

As `dnssec-keygen`: `-a` is required (there is no default algorithm). It writes `K<zone>+aaa+ttttt.key` (mode 0644) and `.private` (mode 0600, never over an existing file) to `-K` (default `.`) and prints the stem. Key format 1.3 with `Created`, `Publish` and `Activate` (all now unless `-P`, `-A` say otherwise; `-G` sets neither, `none` unsets one), `-R`, `-I`, `-D` and `-P sync` / `-D sync` (`SyncPublish`, `SyncDelete`); `-C` writes format 1.2 without times. `-i` is the prepublication interval (`Publish` is `Activate` minus it). `-S KEY` makes the successor of a key: it is published 30 days (`-i`) before the other becomes inactive and active when it does, and the two files name each other (`Successor`, `Predecessor`); when the private file of the other key cannot be replaced, no new key is left. A private file of another user that may be written becomes the file of the user who runs `keygen` (with a warning). `-f KSK` sets the SEP flag, `-f REVOKE` the REVOKE bit. `-f ADT` (not in BIND; it may stand beside another `-f`) sets the ADT flag of draft-ietf-dnsop-delext section 6.1, flags 258 and 259: it tells resolvers that every referral of the zone proves which Delegation Types (`DELEG`) the name has, so that nobody can take `DELEG` out of an answer. Never set by itself: it is right only when every server of the zone knows these types, since a referral of another server then fails validation. `-L TTL` is the TTL of the DNSKEY RR in the `.key` file. `-M MIN:MAX` (256 key tags or more, as the BIND 9.20 after 9.20.32) keeps the key tag in the range, as does a collision check against the keys of the zone in the directory (a key tag that could collide with the tag of a revoked key is made again). Dates are `YYYYMMDD[HHMMSS]`, `now`, `+offset` (`30d`, `1y`, `2h`, `mi` minutes, `mo` months), `none`.

Karidns extensions: `--stdout` writes the key text to standard output instead of files (the line `key tag N, algorithm A, flags F` goes to standard error); `--json` prints one JSON object (with files when `-K` / `--dir` is given, else the key text; an octet of a name that is no UTF-8 is written as U+FFFD); `--avoid ALG+TAG,...|@FILE` makes a key again when its pair is on the list (at most 64 times); `--ksk`, `--zsk`, `--bits`, `--dir`, `--now T` (the clock).

### key import, key export

`key import` reads a BIND key file (and, to learn the flags, the `.key` file) and writes the key text, as the `content` column of the PowerDNS table `cryptokeys` keeps it: the timing lines are **not kept** and are listed on standard error. `key export` writes the BIND files from the key text, for BIND tools (an oracle, a way back).

`key dnskey --keys-fd N` reads the records of a key descriptor (the form of `sign --keys-fd`) and prints one JSON object per record, in their order: `{"algorithm":A,"tag":T,"flags":F,"warnings":W,"dnskey":"F 3 A BASE64","sandbox":S}` (the DNSKEY RDATA in presentation form and the key tag of RFC 4034 appendix B), or `{"error":"...","sandbox":S}` for a key that cannot be read (an algorithm that is refused, a broken text, algorithm 18 without OpenSSL 3.5, flags without the Zone Key bit or with another bit than SEP and REVOKE). The message never holds key material. Exit status 0 when every record could be framed; a descriptor that is not records is an error. `karidns-signer` uses it for the DNSKEY RRset of a zone and the key tags of its keys, so that Node does no key arithmetic. The key text comes from the database (`cryptokeys.content`): the descriptor is read whole, the key types of every algorithm are fetched from OpenSSL, and the records are parsed in capability mode, as `sign` parses the zone (FreeBSD; `S` is `"capsicum"`, elsewhere and in the coverage and sanitizer builds `"none"`).

### dsfromkey

```text
karidns-signzone dsfromkey [-2|-a ALG]... [-A] [-C] [-T TTL] [-w] <keyfile>
karidns-signzone dsfromkey [...] -f <zonefile|-> [<zone>]
karidns-signzone dsfromkey [...] -s [-K DIR] <zone>
```

As `dnssec-dsfromkey`: the DS (with `-C` CDS) records of a key file (a zone-signing key too), of the DNSKEY records of a zone file (`-f`: the keys with the SEP flag, `-A` every key of the zone) or of `keyset-<zone>` in `-K` (`-s`, the file `sign -C` writes). `-K` counts for `-s` only: a key file is named with its path, as in BIND. With `-f` and `-s` the file is read as a zone, as `sign` reads it (`$INCLUDE` too): one that does not load, in whatever record, is an error and no record is printed. The records come in the order of the RDATA of the DNSKEY records, each once, as from BIND. Digest type 2 (SHA-256) by default; `-a SHA-384` (repeatable). Never for a key with the REVOKE bit; nothing is printed and the status is 0 when no key qualifies. `-T TTL` puts a TTL in the records, `-w` splits the digest in words of 56 characters. SHA-1 (`-1`, `-a SHA-1`) is refused.

### sign

```text
karidns-signzone sign [options] <zonefile> [<keyfile>...]
```

The options are those of `dnssec-signzone` 9.20 (see its manual; `sign --help` lists them):

-S
: smart signing (above).

-K DIR
: the directory of the key files (`.`). A key name that is not absolute is looked for there.

-d DIR
: where `dsset-<zone>.` and `keyset-<zone>.` are written and the `dsset-<child>.` files of `-g` are read (`.`).

-g, -C
: `-g`: the DS RRset of a delegation is made from `dsset-<child>.` (or `keyset-<child>.`) in the DS directory; a delegation without a file loses its DS RRset. `-C`: also write `keyset-<zone>.`.

-G sync-records
: what CDS / CDNSKEY `-S` publishes (above).

-s, -e, -X
: the start and the end of the signatures, `YYYYMMDD[HHMMSS]`, `+offset` (from the start for `-e`, from now for `-s`), `now+offset`; `-X` the end for the DNSKEY RRset. Defaults: now minus one hour, 30 days after the start, `-e`.

-i INTERVAL, -j JITTER
: a signature is kept when it expires more than the interval (default a quarter of the validity) from now; each new signature expires up to JITTER seconds before the end.

-o ORIGIN, -f FILE, -I text, -O text|full, -N keep|increment|unixtime|date
: the origin (the name of the zone file), the output (`<zonefile>.signed`; `-` is standard output, in `full` style), the formats (`raw` is refused), the SOA serial.

-D
: write only the DNSSEC records (RRSIG, NSEC, NSEC3, NSEC3PARAM, and DNSKEY with `-S`) to the output, for `$INCLUDE` into the zone; the whole zone is checked in memory. Not with `-N` other than `keep`, not with `-M`. The order of the records is that of the zone. BIND's order is not one an operator can rely on: with `-n` above 1 (the default is the number of CPUs) it is the order in which the threads finish and differs from run to run (measured: five runs, five orders, the same records), and with `-n 1` it is the order of the headers in its in-memory database, which depends on the types of a name and on the size of the zone. The set of records is BIND's (`tests/run_signzone_bind_oracle_test.sh`), and with `--zonemd` the ZONEMD RR the signer makes is one of them (it is a record that is not in the zone, as the NSEC records are not; the RRSIG over it and the type in the NSEC bitmaps are in the output, and the zone and the output together verify).

-u, -3 SALT, -H ITERATIONS, -A
: the chain: an NSEC or NSEC3 chain of the input is kept; another one needs `-u` (`Zone contains NSEC records.  Use -u to update to NSEC3.`); `-3 -` is NSEC3 without a salt; `-H` at most 50; `-A` sets the opt-out flag (`-A -A` clears it).

-x, -z, -k KEY
: which keys sign what (above).

-P, -a, -Q, -R
: `-P` no check of the zone before and after signing (warnings instead); `-a` verify every signature made; `-Q`, `-R` drop signatures (above).

-T TTL, -M MAXTTL
: the TTL of the DNSKEY RRs a zone without a DNSKEY RRset gets (smart signing); no TTL of the zone is more than MAXTTL.

-t, -q, -n NCPUS, -c IN, -v, -V
: statistics; only the name of the output file; the number of threads (default the number of CPUs); the class; `-v LEVEL` is accepted (BIND prints diagnostics on standard error with it, nothing of the zone or of standard output changes); the version.

Accepted and without effect: `-v LEVEL`, `-L` (BIND uses it for the raw format only), `-U` (an undocumented switch of BIND's own tests). Refused with a message: `-E` (HSM), `-F` (FIPS mode), `-J` (journals), `-l`, `-O raw`, `-I raw`, `-c` other than `IN`.

Karidns extensions: `--keys-fd N` (keys from a descriptor), `--json` (one JSON object on standard output: `serial`, `serial_old`, `min_expire`, `rrsets_signed`, `signatures` (`new`, `kept`, `dropped`), `chain_records`, `duplicates`, `ttl_mismatches`, `verified`, `sandbox`), `--now T` (the clock), `--deterministic` (ML-DSA-44 known-answer tests), `--zonemd sha384|sha512` (add a ZONEMD, RFC 8976, scheme SIMPLE, and check it; BIND has none. Without it a ZONEMD of the input is an RRset like another one: it is kept, signed as it is and in the bitmap of the apex NSEC, as BIND does; with it the ZONEMD of the input is removed with a warning and a new one is made), `--strict` (the verification at the end also makes the checks of the RFCs that BIND does not make, see "The verifier"), `--no-reuse` (sign everything again).

The output is written to a **new file beside** `-f` (a temporary name made with `O_EXCL | O_NOFOLLOW`, mode 0666 less the umask, as BIND makes it), read back for the check, flushed, and only then **renamed** over the name (`rename(2)` is atomic: a reader sees the old zone or the new one). As in BIND, what the name holds is replaced and never written through: a file of any mode, a symbolic link (not followed, also one to a device), a named pipe; a character or block device is never replaced: it fails as `-f /dev/null` fails in BIND 9.20 on FreeBSD (`failed to open temporary output file: unexpected error`, exit status 1, after `dsset-` is written), on every system; a directory makes the rename fail (`failed to rename temp file to NAME: not a file`), and a directory where no file can be made or that does not exist makes the temporary file fail (`failed to open temporary output file: ...`, with BIND's words for the error: `-f /dev/null` and `-f /dev/stdout` on FreeBSD, where devfs takes no file, give `unexpected error`; standard output is `-f -`). That failure is reported where BIND reports it: after the zone and the keys are loaded and `dsset-` is written. When the written zone does **not verify**, nothing is written (BIND removes the temporary file).

### verify

```text
karidns-signzone verify [-o ORIGIN] [-x] [-z] [-q] [-c IN] [-I text] [--now T] [--json] [--strict] <zonefile>
```

As `dnssec-verify` (default, `-x` and `-z` ask what `sign` asks), with `--strict` (see "The verifier"), `--now T` (the time the signatures are checked at) and `--json` (`verified`, `errors`, `rrsets`, `signatures`, `signatures_ok`, `chain_records`, `nsec3`, `opt_out`, `zonemd`, `sandbox`).

## BIND 9.20 PARITY

Where the RFCs leave room, `karidns-signzone` does what BIND 9.20 does. These were **measured** with 9.20.30 on the same zone, keys and times; `tests/run_signzone_bind_oracle_test.sh` repeats the comparisons (it SKIPs where BIND is not installed): the signed zone (every record and every RRSIG header, the signature octets for RSA, Ed25519 and Ed448) and the bytes of the file for `-O text`, `-O full`, `-D` and `-f -`; who signs what in every mode; what is kept, dropped or made again; the chain rules; the lines on standard output; `dsset-` files; smart signing (the lines of the key merge, the DNSKEY RRset, CDS and CDNSKEY); the key files `keygen` writes; the exit status of every refusal.

| Question | BIND 9.20.30 and karidns-signzone |
|:---|:---|
| RRs of one RRset with different TTLs | the RRset gets the TTL of its **first** RR in the file (a warning) |
| TTL of the DNSKEY RRset | the TTL of the DNSKEY records of the input; a zone without one: `-T`, else the first TTL a key brings (smart signing) or the SOA TTL |
| TTL of NSEC, NSEC3 and NSEC3PARAM | the smaller of the SOA TTL and the SOA MINIMUM (RFC 9077); NSEC3PARAM 0; the RRSIGs: the TTL of the RRset, but not more than the validity |
| SOA serial `-N increment` | plus one; 4294967295 plus one is 1; `unixtime`, `date` (YYYYMMDD00 of the **local** date, as BIND takes it): the new value when later in serial arithmetic, else plus one |
| NSEC3 iterations | at most 50 |
| A key-signing key only | `No non-KSK DNSKEY found; supply a ZSK or use '-z'.` (exit status 1); the check then says `No self-signed KSK DNSKEY found` for a zone with a zone-signing key only |
| Signatures of a key that is not in the zone | kept while valid (also when forged: they are not checked), `-R` drops them |
| An NSEC or NSEC3 chain of the input | kept; another kind or other parameters are refused without `-u` |
| Exit status | 0, or 1 for every failure and every usage error |
| `$INCLUDE` | any path, absolute or with `..`, relative to the working directory |
| ZONEMD of the input | kept and signed as it is (BIND); `--zonemd` drops it and makes a new one (BIND makes none) |
| What `verify` accepts | what `dnssec-verify` accepts; `--strict` adds the checks of the RFCs that BIND does not make |
| The chain of the input | the NSEC3PARAM is the first of the RRset (canonical order of the RDATA) with SHA-1 and flags 0; the opt-out state, and the whole flags octet, is that of the first NSEC3 at the hash of the apex, whatever its other fields; none there: no opt-out and no check against `-A` (`tests/run_signzone_chain_bind_test.sh`) |
| The RRSIGs of an RRset | in the order of their RDATA, so not in the order of the keys (BIND keeps an RRset sorted) |
| Revoked keys | the key file given decides the key tag of the RRSIG, also when the zone has the other form of the key (nine states of key files and zones: `tests/run_signzone_keys_bind_test.sh`); a zone whose revoked KSK is not signed by itself does not verify, as in BIND |
| Algorithms | BIND has no algorithm 18; 5, 7, 12, 17, 19 and 23 are refused here |
| Names in the text | `dns_name_totext()`: `\"`, `\(`, `\)`, `\.`, `\;`, `\\`, `\@`, `\$` for those characters, every other octet outside 0x21 to 0x7E as `\DDD`, the rest as it is (all 256 octets measured, `tests/signzone_escapes.pl`); a name written in several cases (`A.example.com.`, `a.example.com.`) has the case of the **first** record of it in the input, also in the NSEC next names |
| NSEC3 and an apex of more than 222 octets | the owner of an NSEC3 RR (1 + 32 + the apex octets) cannot be a name: `fatal: addnsec3: dns_nsec3_hashname(): ran out of space`, exit status 1, no zone written (NSEC is not affected) |
| DNSKEYs of the zone that BIND cannot read | every DNSKEY of an algorithm BIND implements (5, 7, 8, 10, 13 to 16; whatever its flags and protocol) is read first, in every mode, with or without keys named: an RSA key cut short (`public key is invalid`), with an exponent of more than 5 octets, a modulus field of more than 512 octets or outside 512 to 4096 bits (RFC 3110 section 2), an exponent that is even or outside 3 to 2^32 + 1 (`out of range`), an ECDSA or EdDSA key that is not 64 / 96 / 32 / 57 octets (RFC 6605 section 4, RFC 8080 section 3: `public key is invalid`) or an ECDSA point not on the curve (`crypto failure`) stops it: `fatal: failed to load the zone keys: ...`, exit status 1, no zone written; the first such key in the canonical order of the RRset is the one named. Keys of other algorithms (18 included) are skipped. `verify` skips a key BIND cannot read (`--strict` says why). 32 keys in ten ways and the signed zone with each (`tests/run_signzone_dnskey_bind_test.sh`) |
| A zone key without a private key | with no key named or with `-S`: `warning: dns_dnssec_keylistfromrdataset: error reading K<zone>+aaa+ttttt.private: file not found`, in the order of the RRset; the key is in the key list: a zone whose keys all lack a private key is signed with nothing and fails the check after the signing (`-P`: it is written unsigned, with its `dsset-` file); `No signing keys specified or found.` only when the RRset has no such key |
| `dsset-` of a key of the zone | the key as BIND writes it again: an RSA key without the leading zero octets of its exponent and modulus (another key tag and digest than the RDATA of the zone) |
| NSEC3 and a DNSKEY of RSAMD5, DSA or RSASHA1 | `fatal: NSEC3 generation requested with NSEC-only DNSKEY` (RFC 5155 section 2), before the check of the iterations |
| A revoked KSK that does not sign the DNSKEY RRset | `revoked KSK is not self signed:` and `<zone> DNSKEY <flags> <protocol> <algorithm> <base64>`: the zone without its final dot, a space after every 56 characters of base64; a text of more than 1024 characters is `dns_rdata_totext: ran out of space` |
| The comments of the DNSKEY records (`-O text`) | BIND's names of the algorithms (`NSEC3RSASHA1`, `ECCGOST`, the number for one it has no name for, 18 included), for algorithm 253 the name at the start of the key (without its final dot) and for 254 the OID at the start of the key (OpenSSL's name of it, else its numbers; RFC 4034 appendix A.1.1), and its key id (the sum of RFC 4034 appendix B, also for algorithm 1) |
| Keys named that cannot be read | `fatal: cannot load dnskey K...: file not found` (and BIND's other `loadexplicitkeys()` errors) after the zone is read: a zone that does not load is said first (`fatal: failed loading zone from 'FILE': FILE:LINE: ...`), and with `-S` or without a key argument (`-k` keys only) the keys of the zone are read before it (their warnings, `failed to load the zone keys: ...`). The files are read before the sandbox; only the message waits |
| `-k` keys only (no key argument) | the keys of the DNSKEY RRset that have a private key in the key directory sign as well (BIND reads them first: no key argument); a key named that is one of them takes its place |
| Two keys with the same algorithm and key tag (one pair of keys in 65536; RFC 4034 appendix B: the key tag does not name a key) | as key files they have one name, and BIND keeps one key of an algorithm and key tag in its list: of two that are named (from two directories) the last one is the key, with the role (key-signing or zone-signing) of the first; where the zone or the key directory (`-S`, or `-k` keys only) has a key of that tag already, the key named takes its place and its role, whatever was named before it. `-k` makes the place a key-signing one in any case. With `-S` a key named and one of the key directory, or a key that gets the key tag of another one because it is revoked, are two keys and both sign. `verify` wants the DNSKEY RRset signed by a key-signing key itself, not by a key with its key tag (`tests/run_signzone_eqtag_bind_test.sh`, measured with 9.20.31) |

## INTENDED DIFFERENCES FROM BIND

- **Signing again a zone that has two keys with the same algorithm and key tag:** a signature of the input is tried with each of them (RFC 4035 section 5.3.1), and one that is good and not due is kept, whichever key made it. BIND 9.20 tries one key only, the first of its list: a good signature of the other key "failed to verify" and is dropped, and the first key signs once more; with only one of the two keys at hand the signatures of the other are lost and the zone can be incomplete. With `-S` and one of the two named, BIND can stop with `failed to update DNSKEY RRset at node ...: not exact` when the zone has the DNSKEYs of both, a signed zone or one that is signed for the first time; `karidns-signzone` signs it with both. Everything else is as in BIND: a signature of either key that has expired, is due (`-i`) or no longer fits its RRset is replaced by one of the key that is in the list, also when the private key of the one that made it is not there. So a key-signing key goes on signing in the place of a zone-signing key with its key tag that is withdrawn or only published, also with `--keys-fd` (the answers are larger, the zone is valid). (A key without its private key whose key tag no signing key has is an offline key: its signatures stay, whatever they are, as in BIND. With `-S`, or with no key named, that holds only while its `.key` file is in the key directory, so keep that file; without it, its signatures stay only while they are good and not due. For a key that is kept elsewhere see "Keys".) A key makes no new signature in place of one of the other key when it has a good one of its own. (BIND does: when one of two such keys is withdrawn, the key that stays gets a second signature of each RRset, with ECDSA, whose signatures differ each time, also in every later signing.)
- **Several due signatures of one key:** when a key has several signatures of an RRset and all of them are due or no longer fit the RRset, `karidns-signzone` makes one new signature. BIND makes one for each of them: with ECDSA, whose signatures differ each time, the RRset keeps that number of signatures; with Ed25519 they are identical and become one. When one of them is due and another one is not, a new one takes the place of the due one, as in BIND; with `--keys-fd` the due one goes and no new one is made.
- **At most 16 keys with the same algorithm and key tag** are tried for a signature (CVE-2023-50387), by `sign` and by `verify`, and both say so when a zone has more (`more than 16 keys have the algorithm A and the key tag T: only the first 16 are tried`); BIND tries all in `dnssec-verify`. `sign` counts the keys that sign first, then those of the DNSKEY RRset in the order of the zone. Every key that signs still signs, however many they are; what is lost beyond the first 16 is a signature of the input: that of a key that signs is made again, that of a key without its private key is dropped when a key with its key tag signs.
- SHA-1 is not used where BIND allows it: `dsfromkey -1`, `-a SHA-1`, `sign -G cds:sha-1` are refused (RFC 8624 section 3.3, RFC 9904); a SHA-1 CDS of the input is taken out. `keygen` refuses the RSA/SHA-1 algorithms 5 and 7 and RSA keys below 2048 bits; `key import` takes 1024-bit keys with a warning.
- A line of a `.private` file that BIND does not know is ignored (BIND refuses the file; a newer BIND may write one). A date before 1970 or after 2106 is ignored (BIND takes it modulo 2^32). Otherwise a `.private` file that BIND refuses is refused, with the line: no blank behind a colon, a damaged date or number, a field of the key twice; a date or number given twice counts as its later one. A `.key` file of a key of the zone that is damaged, or that is another key's, stops the run when the keys of the zone are read (`-S`, or no key named), as in BIND. Key text from `--keys-fd` is read as it is, with a warning that names the zone and the line.
- What has no meaning here is refused with a message: raw zone files, journals (`-O raw`, `-I raw`, `-J`), HSMs and FIPS (`-E`, `-F`), `dnssec-policy` (`keygen -k`, `-l`), KEY records for SIG(0) (`keygen -T KEY`, `-n` other than `zone`, `-t`, `-s`). The `.state` files of `dnssec-policy` are not read.
- The header says `; karidns-signzone version X` where BIND says `; dnssec-signzone version 9.20.30`.
- `-S` reads the key files in the order of their names, BIND in the order of the directory. The DNSKEY RRset, the RRSIGs of an RRset and the `dsset-` file do not depend on it (they are in the order of their RDATA, in BIND and here; measured with eight keys of two algorithms in two directory orders). Two things do: with the files of a zone-signing key from before and from after its revocation and `-x`, BIND signs the DNSKEY RRset of an unsigned zone with the revoked key only when the directory lists the old file first, and `karidns-signzone` does that always; and which of several keys kept elsewhere the `failed to sign data` message names.
- `-D` writes the records in the order of the zone (BIND: see `-D`; it is not an order that can be copied).
- `--zonemd` (BIND has no ZONEMD) removes the ZONEMD of the input and makes a new one; `--strict` is the verifier with the checks that BIND does not make.
- `-v LEVEL` prints no diagnostics; `-U` does nothing.
- Before some of its messages BIND prints the OpenSSL error with the place in its own source (`warning: EVP_PKEY_fromdata (opensslecdsa_link.c:238) failed (crypto failure)` before `failed to load the zone keys: crypto failure`, and the same line in `dnssec-verify` for each such key); `karidns-signzone` prints the message only.
- A zone with an `$INCLUDE` line is parsed twice (once before the sandbox).
- When the rename of the output fails (`-f` names a directory), the temporary file is removed; BIND leaves it (`tmp-XXXXXXXXXX` beside the output). Before `failed to open temporary output file: unexpected error` BIND prints a line of its own (`errno2result.c:123:isc___errno2result(): file.c`); ours does not.
- A character or block device as `-f` (`/dev/null`, a device made with `mknod`) is never replaced, on every system: `failed to open temporary output file: unexpected error`, as BIND 9.20 on FreeBSD, where devfs takes no temporary file. BIND on a system whose `/dev` takes files (Linux) renames its zone over the device.
- The reason of a zone that does not load is the one of the KariDNS zone parser (`karicheck zone`), after `failed loading zone from 'FILE': FILE:LINE:`; BIND writes `dns_rdata_fromtext: FILE:LINE: near 'TOKEN': REASON` and its own reason. Which zones load is BIND's (the key and signature records of the private algorithms included).

## EXIT STATUS

0
: Done. For `sign` the written zone verified (unless `-P`); for `verify` the zone is correct.

1
: Failed: a key, file or zone cannot be read, the zone cannot be signed, `verify` found problems, the zone `sign` wrote does not verify, or the call was wrong (every usage error).

## EXAMPLES

A key-signing key and a zone-signing key, a zone signed with NSEC, checked:

```text
karidns-signzone keygen -a ECDSAP256SHA256 -f KSK -K /var/keys example.com
karidns-signzone keygen -a ECDSAP256SHA256 -K /var/keys example.com
karidns-signzone sign -S -K /var/keys -N increment -o example.com example.com.zone
karidns-signzone verify -o example.com example.com.zone.signed
```

NSEC3 as RFC 9276 asks (no salt, 0 iterations) with a ZONEMD:

```text
karidns-signzone sign -S -K /var/keys -3 - --zonemd sha384 -o example.com example.com.zone
```

The DS record for the parent, from the `dsset-` file the signing wrote or from the key:

```text
karidns-signzone dsfromkey /var/keys/Kexample.com.+013+17512
```

A zone signed ahead of a rollover: the next key is made with its times and is published and activated when they come:

```text
karidns-signzone keygen -a ECDSAP256SHA256 -K /var/keys -P +30d -A +37d example.com
karidns-signzone sign -S -K /var/keys -o example.com example.com.zone
```

Keys over a descriptor (from a script; no key file is written):

```text
karidns-signzone sign --keys-fd 3 -x -o example.com example.com.zone 3< keys.bundle
```

## FILES

`K<zone>+aaa+ttttt.key`, `K<zone>+aaa+ttttt.private`
: The BIND key files (algorithm 3 digits, key tag 5 digits).

`dsset-<zone>.`, `keyset-<zone>.`
: The DS records and the DNSKEY RRset of the keys of the zone, written by `sign` to the DS directory.

## SEE ALSO

[`karidns-signer(8)`](karidns-signer.md), [`karidns-zone(8)`](karidns-zone.md), [`karicheck(8)`](karicheck.md), RFC 4034, RFC 4035, RFC 5155, RFC 5702, RFC 6605, RFC 6840, RFC 7344, RFC 8080, RFC 8624, RFC 8976, RFC 9077, RFC 9276, RFC 9904, draft-westerbaan-dnssec-mldsa-04.

## AUTHORS

The KariDNS authors.

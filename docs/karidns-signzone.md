# KARIDNS-SIGNZONE(8) — KariDNS DNSSEC Zone Signer

## NAME

**karidns-signzone** — makes DNSSEC keys, signs a zone (RRSIG, NSEC or NSEC3, optional ZONEMD) and checks a signed zone

## SYNOPSIS

```text
karidns-signzone keygen [-a ALG] [-b BITS] [--ksk | --zsk] [--avoid ALG+TAG,...|@FILE] [--dir DIR] [--json] <zone>
karidns-signzone key import [--json] <K*.private> [<K*.key>]
karidns-signzone key export --flags 256|257 [--dir DIR] [--json] <zone> <key-text-file|->
karidns-signzone dsfromkey [-2] [-4] [-A] <zone> [<file>|-]
karidns-signzone sign [options] <zone> <in> <out>
karidns-signzone verify [--now T] [--json] <zone> <file>
karidns-signzone --version | -h | --help
```

## DESCRIPTION

`karidns-signzone` is KariDNS's own DNSSEC signer. It does what the BIND tools `dnssec-keygen`, `dnssec-signzone`, `dnssec-verify` and `dnssec-dsfromkey` did for [`karidns-signer(8)`](karidns-signer.md), in one program that needs no BIND. It makes the keys (algorithms 8, 10, 13, 14, 15, 16 and 18), signs a zone given as zone-file text, and checks the result. The server never signs (KariDNS serves pre-signed zones) and never sees a private key: this program runs beside the zone, in an ordinary process, and its output is what is imported into the database or served from a file.

The zone goes in as text and comes out as text: every name is absolute, every record has its TTL, the signed zone is the input without its DNSKEY, RRSIG, NSEC, NSEC3 and NSEC3PARAM records, plus the DNSKEY RRset made from the keys, the NSEC (or NSEC3) chain, and the RRSIG of every authoritative RRset. The records of the input are written as they are (a record keeps its owner case); the SOA serial changes only when asked to.

What `sign` does, in order:

1. Reads the keys and the zone. The zone is parsed with the parser of the server (no `$INCLUDE`: the text is the zone).
2. Gives each RRset **one TTL**, the TTL of its first record in the file (BIND does the same and warns; RFC 2181 section 5.2 says there is one).
3. Sets the SOA serial (`--serial`).
4. Makes the DNSKEY RRset from the keys (the keys that are `published`), the NSEC chain or the NSEC3 chain and NSEC3PARAM (RFC 4034 section 4, RFC 5155 section 7.1), and, with `--zonemd`, a ZONEMD placeholder first (RFC 8976 section 3.1: the apex bitmap has ZONEMD).
5. Signs every authoritative RRset with every algorithm of the DNSKEY RRset (RFC 4035 section 2.2, RFC 6840 section 5.11), except what a valid signature of the input already covers (below). Delegation NS RRsets, glue, and names below a delegation point or a DNAME are never signed and have no NSEC (RFC 4035 section 2.2). A delegation point has an NSEC and its DS RRset is signed.
6. With `--zonemd`, makes the digest over the signed zone (RFC 8976 section 3.3, SIMPLE scheme, SHA-384 or SHA-512) and signs the ZONEMD RRset.
7. **Reads the written text again** and checks it with the verifier (below), unless `--no-verify`. The check parses the output file, so a fault in the memory of the signer does not hide itself.

### Signatures of the input

An RRSIG of the input is **kept** when all of these hold: its key is in the zone (algorithm and key tag; a key that is gone from the DNSKEY RRset loses its signatures, as `dnssec-signzone -R`), it covers the RRset as it is now (same Original TTL, Labels and signer), its inception has come, its expiration is more than `--refresh` seconds away (for a key that signs; the signature of a *retired* key, published but not active, is kept while it is valid), and **it verifies**. A signature that fails the cryptographic check is dropped and the RRset is signed again: the signatures of the input come from a database that other roles can write, so a forged one is never published. The result lists how many signatures were new, kept and dropped.

### The verifier

`verify` (and the last step of `sign`) parses a signed zone file and checks:

- every RRSIG: signer is the apex, Labels is the owner's (the root label and a leading `*` are not counted, RFC 4034 section 3.1.3), Original TTL is the RRset's, inception has come and expiration has not (serial number arithmetic, RFC 4034 section 3.1.5), the key (algorithm and key tag) is in the apex DNSKEY RRset, and the signature verifies over the canonical RRset (RFC 4034 section 3.1.8.1)
- every authoritative RRset, every DS of a delegation and every NSEC / NSEC3 RRset has a valid RRSIG of every algorithm in the DNSKEY RRset; the DNSKEY RRset, and at the apex the CDS and CDNSKEY RRsets (RFC 7344 section 4.1), have one from a key with the SEP flag of each algorithm (a key with the REVOKE bit does not count: RFC 5011 section 2.1; for CDS and CDNSKEY the verifier does not know the DS RRset, a SEP signature stands in for the key "in both the DNSKEY and DS RRsets")
- a DNSKEY with the Zone Key bit clear never verifies an RRSIG (RFC 4034 section 2.1.1), and a revoked key (the REVOKE bit, RFC 5011 section 2.1) is accepted only for the signature over the DNSKEY RRset
- no RRSIG over a delegation NS RRset, glue, an occluded name, an RRSIG, or nothing
- the NSEC chain (complete, closed, next names, type bitmaps) or the NSEC3 chain (NSEC3PARAM, the hashes recomputed, closed ring, bitmaps, one opt-out flag), and a ZONEMD (serial and digest; two ZONEMD records of one scheme and hash algorithm are an error, RFC 8976 section 4). In an opt-out chain the NSEC3 records of the insecure delegations (and of the empty non-terminals only they cause) may be there or not: RFC 5155 section 7.1 says they MAY be left out, so the chain has the records it has, and each must be right
- a **warning** (reported as `warning: ...`, not counted as an error) for more than 50 NSEC3 iterations (RFC 9276 section 3.1 says 0; a resolver may treat such a zone as insecure)

It is not a validating resolver: DNSSEC validation is outside the scope of KariDNS (`karicheck` does not verify signatures). It is the equivalent of the verify step of `dnssec-signzone` and of `dnssec-verify`.

### Keys

A key is the text BIND writes (`Private-key-format: v1.2`, `v1.3` for algorithm 18), which is also what the `content` column of the PowerDNS table `cryptokeys` holds. `sign` takes keys

- from files: `--key K<zone>.+aaa+ttttt.private` (the flags, 256 or 257, come from the `K<zone>.+aaa+ttttt.key` file next to it; the key signs and is published) and `--published-key K<zone>.+aaa+ttttt.key` (a key that is only published: in the DNSKEY RRset, signs nothing)
- from an **inherited descriptor**: `--keys-fd N` (N is 3 or more). The descriptor holds records, each `FLAGS ACTIVE PUBLISHED LENGTH` and a line feed, then LENGTH octets of key text and a line feed. `ACTIVE` and `PUBLISHED` are 0 or 1 (an active key is published). No key file is written anywhere.

The flags of a key must be 256 (zone-signing) or 257 (key-signing / CSK): the Zone Key bit (bit 7) must be set (RFC 4034 section 2.1.1: a key without it MUST NOT verify an RRSIG), and no other bit than the SEP bit (bit 15) is free. A key that is **only published** may also have the REVOKE bit (bit 8: 384 or 385, RFC 5011 section 2.1), which a key that signs may not; its algorithm needs no signatures. Any other flags are refused with a message.

With `--mode csk` (the default) every active key signs everything (BIND `-z`). With `--mode split` the keys with the SEP flag (257) sign the DNSKEY RRset **and the apex CDS and CDNSKEY RRsets** (RFC 7344 section 4.1: the CDS / CDNSKEY RRset "MUST be signed with a key that is represented in both the current DNSKEY and DS RRsets"; the signer does not know the DS RRset and takes the keys that sign the DNSKEY RRset, as BIND `-x` does, measured) and the others sign the rest (BIND `-x`). There must be an active key with the SEP flag (a validator trusts the DNSKEY RRset through it), and every algorithm of the DNSKEY RRset needs an active key that can sign each kind of RRset; otherwise `sign` stops with a message (BIND stops too).

Every buffer that held key text is wiped (`OPENSSL_cleanse()`), a message never contains key material, and the process takes no core file.

### Algorithms

| Algorithm | Name | New keys | Notes |
|:---|:---|:---|:---|
| 8 | RSASHA256 | yes, 2048 to 4096 bits (default 2048) | RFC 5702. `key import` accepts 1024 to 4096 bits and warns below 2048 |
| 10 | RSASHA512 | yes, warns | "NOT RECOMMENDED" in the IANA registry (RFC 9904) |
| 13 | ECDSAP256SHA256 | yes, **default** | RFC 6605; the recommended algorithm for new deployments |
| 14 | ECDSAP384SHA384 | yes | RFC 6605 |
| 15 | ED25519 | yes | RFC 8080 |
| 16 | ED448 | yes | RFC 8080 |
| 18 | MLDSA44 | yes, OpenSSL 3.5 or later | draft-westerbaan-dnssec-mldsa-04: pure ML-DSA-44, empty context, key text v1.3 with the 32-octet seed |
| 5, 7, 12, 17, 19, 23 | | **refused** | MUST NOT (SHA-1 and GOST: RFC 9904 and the IANA registry), or not implemented |

Algorithm 18 needs OpenSSL 3.5 at run time. With an older library `keygen -a 18` and every use of an algorithm 18 key stop with "this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)"; the other algorithms work. An ML-DSA-44 signature is 2420 octets and the public key 1312 octets, so a DNSKEY RRset with two such keys is about 5 KB: answers go over TCP. ML-DSA signatures are **hedged** (FIPS 204 section 3.4, the OpenSSL default); `--deterministic` gives the deterministic variant for known-answer tests. `--deterministic` has no effect on the other algorithms (RSA PKCS#1 v1.5, Ed25519 and Ed448 are deterministic by nature; ECDSA uses a random k as BIND does).

### Sandbox

On FreeBSD the program enters **capability mode** (`cap_enter()`) once the keys are read (a `--keys-fd` descriptor is closed, and so is standard input), the input is read, the temporary output file and the directory of the output are open and OpenSSL is warm (the providers loaded, the random generator seeded, one signature and one verification made per algorithm): the parsing of the zone text, the signing, the check and the writing then run in the sandbox, with the descriptors limited by `cap_rights_limit()` (the output file: read, write, flush; its directory: rename and unlink of the names in it). A fault in the parser cannot open a file or a socket while the keys are in memory. The JSON result of `sign` and `verify` says `"sandbox":"capsicum"` there and `"none"` elsewhere (Linux and macOS have no sandbox here; the program builds there for the unit tests and for use on a trusted host). `selftest-sandbox` enters the sandbox and tries to open a file (it must fail).

## COMMANDS

### keygen

`keygen` makes a key and writes its text to standard output (the line `key tag N, algorithm A, flags F` goes to standard error). With `--dir DIR` it writes `K<zone>.+aaa+ttttt.key` and `.private` (mode 0600, never over an existing file) and prints the stem. With `--json` the text and the DNSKEY come as one JSON object. The key tag is computed as RFC 4034 appendix B says; a key whose (algorithm, tag) pair is in `--avoid` is made again (at most 64 times): the zone must not have two keys with one pair.

### key import, key export

`key import` reads a BIND key file (and, to learn the flags, the `.key` file) and writes the key text, as the `content` column keeps it: the timing lines (`Created`, `Publish`, `Activate`, `Inactive`, `Delete`, ...) are **not kept** and are listed on standard error, so the operator sets `active` and `published` himself. The file name (zone, algorithm, key tag) and the `.key` file are checked against the key. An ML-DSA-44 key in the 2560-octet expanded form is accepted with a warning (it cannot be written as v1.3, it has no seed). `key export` writes the BIND files from the key text, for BIND tools (an oracle, a way back).

### dsfromkey

`dsfromkey` reads the DNSKEY records of a file (or standard input) and writes the DS records of those whose owner is `<zone>`: digest type 2 (SHA-256, the default) and, with `-4`, type 4 (SHA-384). As BIND 9.20 `dnssec-dsfromkey -f` (measured) it makes a DS only for a key with the SEP flag, unless `-A` (every key of the zone, a zone-signing key too), and never for a key with the REVOKE bit or without the Zone Key bit; the DNSKEY records of other owners are skipped, and a file with none of the zone's is an error. A line that starts with white space has the owner of the record before it (RFC 1035 section 5.1) Type 1 (SHA-1) is refused (RFC 9904: MUST NOT for a new DS). For the DNSKEY of `draft-westerbaan-dnssec-mldsa-04` section 6 it gives key tag 59829 and the digest `812cb1a2...4bfa` of the draft.

### sign

```text
karidns-signzone sign [options] <zone> <in> <out>
```

`<in>` is the zone text (`-` is standard input). `<out>` is a file; it may be the same file as `<in>`. The zone is written to a **new file beside it** (a temporary name in the directory of `<out>`, made with `O_EXCL | O_NOFOLLOW`, mode 0600 or the mode of the file it replaces), read back for the check, flushed, and only then **renamed over `<out>`** (`rename(2)` is atomic: a reader sees the old zone or the new one, and a run that stops for any reason leaves the old file as it was). A symbolic link as `<out>` is replaced, not followed. When the written zone does **not verify**, it is kept as `<out>.failed` for inspection (an older `.failed` is replaced) and `<out>` is not changed. `<out>` must be a regular file or not exist (a directory, a device or a pipe is refused). On FreeBSD the sandbox keeps one descriptor of the directory with the rights to rename and unlink there, and nothing else.

## OPTIONS

--key FILE.private
: A key that signs (and is published). The flags come from FILE.key. Repeatable.

--published-key FILE.key
: A key that is only in the DNSKEY RRset. Repeatable.

--keys-fd N
: Keys from descriptor N (above).

--mode csk|split
: Which keys sign what (above). Default `csk`.

--validity SECONDS
: (Every number option is a whole decimal number: no sign, no space, no trailing text, no overflow; anything else is a usage error. `--validity` is at most 2147483647, the limit of serial arithmetic.) The signatures expire SECONDS after now. Default: 30 days after the inception (BIND: 30 days from the start time).

--inception TIME, --expiration TIME
: Absolute times, `YYYYMMDDHHmmSS` or seconds since 1970. Defaults: inception is now minus one hour (BIND `-s`); `--expiration` replaces `--validity`.

--refresh SECONDS
: A signature of the input is kept when it is valid for more than this many seconds (BIND `-i`). Default a quarter of the validity.

--jitter SECONDS
: Each new signature expires up to SECONDS before the end time, a random time in [0, SECONDS) (BIND `-j`), so that a zone does not have to be signed again all at once. Default 0. Must be less than the validity.

--now EPOCH
: The clock, for tests.

--nsec
: NSEC chain (the default).

--nsec3 [--salt HEX|-] [--iterations N] [--opt-out]
: NSEC3 chain (SHA-1) and NSEC3PARAM. RFC 9276: iterations 0 and no salt are the default and the only form that is not warned about; more than 50 iterations are refused (BIND 9.20 refuses them too). `--opt-out` leaves the delegations without DS (and the empty non-terminals only they cause) out of the chain and sets the Opt-Out flag.

--serial keep|increment|unixtime|date
: The SOA serial (BIND `-N`): `increment` is the serial plus one (RFC 1982; 0 is never used: 4294967295 plus one is 1), `unixtime` the clock when that is later than the serial, `date` YYYYMMDD00 when that is later, else the serial plus one. Default `keep`.

--zonemd sha384|sha512
: Add a ZONEMD (RFC 8976, scheme SIMPLE) made over the signed zone, with the TTL of the SOA, and sign it. Off by default; a ZONEMD in the input is removed (with a warning) when this is not given. The digest needs the whole zone in memory.

--threads N
: Sign with N threads (1 to 64, default 1). The RRsets are signed in groups of 2048 and written in order, so the output is the same for any N (for deterministic algorithms) and a thread holds no lock.

--no-reuse
: Sign everything again.

--no-verify
: Do not check the written zone.

--deterministic
: ML-DSA-44: the deterministic variant (tests).

--json
: One JSON object on standard output: `serial`, `serial_old`, `min_expire` (the earliest expiration of any signature of the output), `rrsets_signed`, `signatures` (`new`, `kept`, `dropped`), `chain_records`, `duplicates`, `ttl_mismatches`, `verified`, `sandbox`.

--quiet
: Print nothing but errors.

`verify` takes `--now T` (the time the signatures are checked at) and `--json` (`verified`, `errors`, `rrsets`, `signatures`, `signatures_ok`, `chain_records`, `nsec3`, `opt_out`, `zonemd`, `sandbox`). Problems are written to standard error, one per line, the first 100.

## BIND 9.20 PARITY

Where the RFCs leave room, `karidns-signzone` does what BIND 9.20 does, so that switching from `dnssec-signzone` changes no behaviour (the "no fallback, no change" rule). These were **measured** with `dnssec-signzone` 9.20.30 on the same zone, keys and times (`tests/run_signzone_bind_oracle_test.sh` repeats the comparison: every record that is no RRSIG and every RRSIG header, and the signature octets for RSA, Ed25519 and Ed448, equal):

| Question | BIND 9.20.30 | karidns-signzone |
|:---|:---|:---|
| RRs of one RRset with different TTLs | warns "TTL set to prior TTL": the RRset gets the TTL of its **first** RR in the file | the same (a warning; `ttl_mismatches` in the result) |
| TTL of the DNSKEY RRset | the TTL of the DNSKEY records of the input (a record without a TTL takes the one before it) | the TTL of the DNSKEY records of the input if there are some, else the TTL of the SOA |
| TTL of NSEC and NSEC3 | the smaller of the SOA TTL and the SOA MINIMUM (RFC 9077) | the same |
| TTL of NSEC3PARAM, and of its RRSIG | **0** | 0 |
| inception without `-s` | now minus 3600 seconds | the same |
| expiration without `-e` | 30 days after the inception | the same |
| `-j N` | each signature expires a random time in [0, N) before the end time | the same |
| `-i` | resign when less than the interval is left; default a quarter of the validity | `--refresh`, the same default |
| SOA serial `-N increment` | plus one; 4294967295 plus one is 1 | the same |
| SOA serial `unixtime`, `date` | the new value when later in serial arithmetic, else plus one | the same |
| NSEC3 iterations | at most 50 ("NSEC3 iterations too big") | at most 50 |
| `-x`, `-z` | `-x`: KSKs sign the DNSKEY RRset only, ZSKs the rest. `-z`: all keys sign everything | `--mode split`, `--mode csk` |
| `-x` and the apex CDS / CDNSKEY | signed by the KSKs only, like the DNSKEY RRset (no ZSK signature: measured with both keys and a CDS and a CDNSKEY in the zone; without `-x` or `-z` both keys sign them) | the same |
| `dnssec-dsfromkey -f` | the DNSKEY records of the zone name; no DS for a key without the SEP flag unless `-A`; none for a revoked key (rc 0, nothing printed); another name: "no DNSKEY RR for NAME" | `dsfromkey`, the same (an error exit when nothing is made) |
| only a key-signing key | `-z`: signs everything with it. `-x` (and no option): "SOA is not signed (keys offline or inactive?)", stops | `--mode csk` signs everything with it; `--mode split` stops with the reason |
| ZONEMD | **none**: `dnssec-signzone` 9.20 makes no ZONEMD | optional (`--zonemd`), RFC 8976 |
| Algorithms | there is no algorithm 18 | 18 is available (OpenSSL 3.5); 5, 7, 12, 17, 19 and 23 are refused |

The names that are in the zone are the same as BIND's in every case of the oracle test: authoritative names, delegation points (NSEC at a delegation, DS signed, NS not), glue and names below a delegation or a DNAME (no NSEC, no RRSIG), empty non-terminals (no NSEC; an NSEC3 with an empty bitmap), wildcards (Labels without the `*`), mixed case (the NSEC next name keeps its case, RFC 6840 section 5.1), unknown types in `\#` form, duplicate RRs (written once).

## EXIT STATUS

0
: Done. For `sign` the written zone verified (unless `--no-verify`); for `verify` the zone is correct.

1
: Failed: a key, file or zone cannot be read, the zone cannot be signed, `verify` found problems, or the zone `sign` wrote does not verify (it is kept as `<out>.failed`; `<out>` is not changed).

2
: A usage error.

## EXAMPLES

A key-signing key and a zone-signing key, a zone signed with NSEC, checked:

```text
karidns-signzone keygen -a 13 --ksk --dir /var/keys example.com
karidns-signzone keygen -a 13 --dir /var/keys example.com
karidns-signzone sign --mode split --serial increment \
    --key /var/keys/Kexample.com.+013+17512.private --key /var/keys/Kexample.com.+013+43211.private \
    example.com example.com.zone example.com.zone.signed
karidns-signzone verify example.com example.com.zone.signed
```

NSEC3 as RFC 9276 asks (no salt, 0 iterations) with a ZONEMD:

```text
karidns-signzone sign --nsec3 --zonemd sha384 --key K.private example.com in.zone out.zone
```

The DS record for the parent:

```text
karidns-signzone dsfromkey example.com /var/keys/Kexample.com.+013+17512.key
```

Keys over a descriptor (from a script; no key file is written):

```text
karidns-signzone sign --keys-fd 3 example.com in.zone out.zone 3< keys.bundle
```

## FILES

`K<zone>.+aaa+ttttt.key`, `K<zone>.+aaa+ttttt.private`
: The BIND key files (algorithm 3 digits, key tag 5 digits).

## SEE ALSO

[`karidns-signer(8)`](karidns-signer.md), [`karidns-zone(8)`](karidns-zone.md), [`karicheck(8)`](karicheck.md), RFC 4034, RFC 4035, RFC 5155, RFC 5702, RFC 6605, RFC 6840, RFC 8080, RFC 8976, RFC 9077, RFC 9276, RFC 9904, draft-westerbaan-dnssec-mldsa-04.

## AUTHORS

The KariDNS authors.

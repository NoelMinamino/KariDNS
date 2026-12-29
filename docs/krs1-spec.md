# KariDNS Zone Distribution Formats, version 1 (KRS1, KRD1, KRM1)

This document defines how KariDNS names the content of a zone, and the octets that the name is made of:

- **KRS1**, the canonical record stream: everything that decides how a zone is served, as one sequence of octets that is the same on every machine;
- the **content id**, a SHA-384 hash of that stream;
- **KRD1**, the difference between two versions of a zone;
- **KRM1**, the manifest: the list of the zones of a server with their content ids, in buckets.

**What exists today:** the library (`src/zone/dns_zone_krs*.c`, `src/lib/dns_krm.c`, `src/config/dns_zone_settings.c`), `karicheck zone --content-id` ([karicheck.md](karicheck.md)), and a server that gives its zones to others (`publish-feed`, [karidns.md](karidns.md)): it sends KRS1 and KRM1, over the operations of [kdctl1-spec.md](kdctl1-spec.md) 13.5. No server receives them yet, and none sends KRD1. Section 9 names what the distribution between servers will add; it is not normative.

The byte layouts, the orders, the limits and the checks of a receiver are normative. The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 / RFC 8174.

## 1. Purpose

An SOA serial says that somebody meant to change a zone. It does not say what a server holds: a zone can change under the same serial, a serial can go back, and a change of the settings of a zone has no serial at all. Two servers that hold the same content id for a zone serve the same records to the same clients under the same settings.

### 1.1 Relation to ZONEMD

The content id is **not** a ZONEMD digest (RFC 8976) and cannot be compared with one:

| | ZONEMD, SIMPLE scheme | content id |
|---|---|---|
| Names | lower case (RFC 4034 section 6.2) | letter case as served (RFC 5936 section 3.4 asks a transfer to keep it) |
| Apex ZONEMD and its RRSIG | left out | included: they are served |
| Records that only some clients see | not known | included, with what restricts them |
| Settings of the zone | not known | included |
| Purpose | the zone as published, checked by anybody | equality of two KariDNS servers |

### 1.2 Terms

- **Item**: one length-prefixed element of a stream (section 3).
- **Record**: an RR with the KariDNS attributes that belong to it (section 4.6).
- **Head**: the items before the first record: zone, settings, tables.
- **Restricted record**: a record that only some clients see, or only at some times: it has a location tag, an ECS tag, a tinydns location or a time stamp.

## 2. Encoding rules

- Integers are unsigned and big-endian; `u8`, `u16`, `u32`, `u64` have 1, 2, 4 and 8 octets. `i64` is 8 octets in two's complement. No C structure is ever written.
- `a || b` is concatenation. `H(x)` is SHA-384 (FIPS 180-4), 48 octets.
- A **name** is a domain name in wire form without compression: labels of 1 to 63 octets, each behind its length octet, then the root label, 255 octets at most (RFC 1035 section 3.1). A length octet above 63 MUST be refused.
- **Lower case** means that the octets 0x41-0x5A are replaced by 0x61-0x7A and no other octet changes (RFC 4343).
- Every hash has a string of its own in front of its input, so that no hash of one kind is a hash of another: `"KRS1 content"`, `"KRM1 name"`, `"KRM1 bucket"`, `"KRM1 root"`, in ASCII without a final zero octet.

## 3. Items

A KRS1 stream and a KRD1 difference are four octets of magic, then items up to the END item, then nothing:

```
item    u32 length | u8 kind | body
```

`length` counts the kind and the body, so it is at least 1. It is at most **65,942** (`KRS_ITEM_MAX`: the kind and the largest record of section 4.6). A receiver reserves one buffer of that size once, before it reads anything; it MUST NOT reserve memory because of a length or a count that it read.

| Kind | Name | In KRS1 | In KRD1 |
|---|---|---|---|
| 1 | ZONE | exactly one, first | exactly one, first |
| 2 | SETTINGS | at most one | in a new head |
| 3 | LOCATION | any number | in a new head |
| 4 | LOCATION-TAG | any number | in a new head |
| 5 | ECS-TAG | any number | in a new head |
| 6 | RECORD | any number | a record that is added |
| 7 | END | exactly one, last | exactly one, last |
| 16 | VERSIONS | - | exactly one, second |
| 17 | DELETE | - | a record that is removed |

Items stand in the order of the table's rows for KRS1 (the kinds never go down). Another kind, a kind that is not allowed at its place, and a body with too few or too many octets MUST be refused.

## 4. KRS1, the canonical record stream

The magic is `"KRS1"`. For one content there is exactly one stream. A receiver MUST refuse a stream that breaks any rule of this section, also when the meaning would be clear: the content id is only worth something if nobody accepts a second spelling.

### 4.1 ZONE

```
u16 class | name apex
```

The class is 1 (IN). The apex is in lower case.

### 4.2 SETTINGS

The settings of the zone as text: 1 to 32,768 octets, each 0x20-0x7E or 0x0A. A zone without settings has no such item. The text is in the syntax of a `zone` statement, in the canonical form of section 5. A decoder checks the octets and the length; whoever puts the settings into force MUST also check that the text is canonical.

### 4.3 LOCATION: a tinydns location

```
2 octets code | u8 prefix length (0-32) | 4 octets IPv4 network
```

A client belongs to the location with the longest prefix that covers it. The octets of the network behind the prefix are zero. The items are in strictly ascending order of (prefix length, network), so a network is there once. At most 4,096.

When the data define a network twice, the first definition counts and the second is not written: that is how the server decides.

### 4.4 LOCATION-TAG and ECS-TAG

One address range of a tag definition (`$LOCATION-TAG`, `$ECS-SUBNET-TAG`):

```
u8 length (1-63) | tag | u8 family | (family 1 or 2:) u8 prefix length | address
```

- The tag is in lower case (tags are compared without case) and has no zero octet.
- Family 0 is `any` and ends the item. 1 is IPv4 (prefix 0-32, 4 octets), 2 is IPv6 (prefix 0-128, 16 octets), the numbers of RFC 7871 section 6. The bits of the address behind the prefix are zero.
- **The items stand in the order of the definitions, which is part of the content**: the first range that covers a client decides, and the ECS ranges that were passed over before it count for the SCOPE PREFIX-LENGTH of the answer (RFC 7871 section 7.2.1). A server that has only the ranges below can answer with a shorter scope than one that has all definitions of the configuration; every client inside that scope gets the same answer, so it is right.
- At most 4,096 definitions of each kind (a definition is a run of items with one tag) and 65,536 items of both kinds together.

The ranges are those that decide for the zone:

- those of the zone data, as they are written there, if it has any of the kind;
- else, if some record of the zone has a tag of the kind, those of the configuration, cut to what decides which records of this zone a client sees: every range of a tag that some record has, and a range of another tag only when it has addresses in common with a later range of a tag that some record has. Such a range takes clients away from the later one, so leaving it out would change answers; any other range decides nothing here. So a new tag for one zone does not change the content id of the zones that do not know the tag, unless it takes away clients of theirs. An Extended AXFR carries the same ranges;
- else none.

A definition without an address range decides nothing and is not written. When a zone has records with a tag and no range of the kind, no client has the tag. A receiver MUST NOT use tag definitions of its own configuration for a zone that it received.

### 4.5 END

```
u64 number of RECORD items
```

### 4.6 RECORD

```
name owner | u16 type | u16 class | u32 TTL | u16 RDLENGTH | RDATA |
u8 attributes | [tag] | [tag] | [2 octets] | [i64] | [u16]
```

The first line is the RR in wire form (RFC 1035 section 3.2.1) without compression, the RDATA too, whatever the type (RFC 3597 section 4). It is what the server serves:

- the owner and the names in the RDATA keep their letter case, which is a part of the content;
- the class is the class of the zone;
- the TTL is at most 2^31 - 1 (RFC 2181 section 8), and it is the one that the server serves, after the TTLs of the zone were made equal (RFC 2181 section 5.2), which every source of a zone does:
  - the records of one owner and one type **that are for the same clients at the same times** (the same tags, compared without case, the same location, time stamp and bit 0x10) all get the lowest TTL among them. Records of the RRset with other restrictions are a group of their own;
  - then every RRSIG record gets the TTL of the RRset that it covers (RFC 4034 section 3), which can raise it or lower it: that of the first record, in the order of the zone, with its owner and the covered type, whatever the restrictions of either. RRSIG records are no group of the rule before, and one that covers a type that its owner does not have keeps its TTL;
- the owner is the apex or below it (RFC 1034 section 4.2);
- the type is neither 0 nor one of the types that cannot be zone data: OPT, NXNAME, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY (RFC 6895 section 3.1, RFC 9824);
- RDATA of a type that KariDNS knows has the structure of its type, with every domain name whole and uncompressed and nothing behind the last field; the RDATA of any other type is opaque (RFC 3597 section 3). TYPE 65401 and 65402 are the ALIAS and LUA records of PowerDNS.

`attributes` says which fields follow, in this order. Other bits MUST be zero.

| Bit | Field | Meaning |
|---|---|---|
| 0x01 | `u8 length (1-63)`, then the tag | `$LOCATION`: only for clients of this location tag. Lower case, no zero octet |
| 0x02 | `u8 length (1-63)`, then the tag | `$ECS-SUBNET`: only for queries of this ECS tag. As above |
| 0x04 | 2 octets | tinydns location code. Not 00 00 |
| 0x08 | `i64` | tinydns time stamp: the TAI64 label of the line minus 2^62 (0x4000000000000000), so `400000006774857f` is 1735689599. Nothing else is subtracted: the 10 seconds between TAI and UTC in 1970 and the leap seconds stay in it, and KariDNS compares the number with its clock (seconds since 1970-01-01 UTC). Not 0 |
| 0x10 | - | the time stamp is when the record ends and its TTL counts down; without it the time stamp is when the record begins. Only with 0x08 |
| 0x20 | `u16` | the **place** of the record at its owner (section 4.8) |

A time stamp and a TTL are written as the zone has them, never as they are at the moment of writing.

An Extended AXFR (docs/karidns.md) carries the same attributes with records of class 65302, some of which change the meaning of the records behind them. No such record is used here: every record says everything about itself, so records can be sorted, and one can be removed or added alone.

### 4.7 Order of the records

The records are in strictly ascending order of this **key**; the first part that differs decides:

1. the owner, in the canonical order of RFC 4034 section 6.1 (without letter case);
2. the type, as a number;
3. the class, as a number;
4. the RDATA in canonical form (RFC 4034 section 6.2: the names in the RDATA of the types that RFC 4034 lists, without NSEC (RFC 6840 section 5.1), in lower case; the RDATA of every other type, HTTPS and SVCB for example, as it is), as octets, the shorter one first when one is the beginning of the other (RFC 4034 section 6.3);
5. the attributes: the octets from `attributes` to the end of the record as they are without a place, so without the bit 0x20 and the last field.

Two records with one key are **the same record** (RFC 2181 section 5), also when they differ in the TTL, in letter case or in the place. A stream cannot have both: a sender writes the one that comes first in the order of the zone, and a receiver MUST refuse the second. What the key leaves out is content all the same: a zone in which one of these has changed has another content id.

### 4.8 Place

The order of the records of an RRset has no meaning (RFC 1034 section 3.6) and is not a part of the content. **A server that received a zone in this format may therefore answer with the records of an RRset in another order than the server it came from** (KariDNS answers in the order in which it stores them and does not rotate them); the set is the same. For the same reason `minimal-any` may choose another RRset for a question of type ANY (RFC 8482 section 4.1 leaves the choice to the server).

There are exceptions. Where a name has several SOA, CNAME or DNAME records (for different clients), KariDNS answers with the first one that the client may see; and where a CNAME stands beside other data, it matters which comes first. A zone with several NSEC3PARAM records has several NSEC3 chains, and KariDNS answers with the chain of the first one.

An owner is **ordered** when, after the removal of repeated records, it has

- two or more SOA records, or two or more CNAME, two or more DNAME or two or more NSEC3PARAM records; or
- a CNAME record and a record of a type other than CNAME, RRSIG and NSEC.

Every record of an ordered owner has a place: 0 for the first one in the order of the zone, 1 for the next, and so on without a gap. A repeated record has the place of its first copy. A record of another owner has no place. An owner is the same with any letter case. An ordered owner has at most 65,536 records; a zone that has more there cannot be written.

A receiver MUST check, at the end of each owner, that all its records have a place or none, that the owner is ordered exactly when they have one, and that the places are 0 to n - 1, each once.

## 5. Canonical settings

The text says what a secondary **receives** from a server for the zone (the settings of an Extended AXFR, docs/karidns.md "The settings of the primary"), in one spelling. It is not a copy of the configuration:

- What a statement of the configuration says and the text cannot is written as something that lets in nobody whom the server refuses. `allow-transfer` lists with a negated key all become `none`, and so does `{ !192.0.2.1; key "k"; }` without `transfer-acl-match`: such lists have one content id, although the server itself tells them apart.
- The text is never empty: `additional-from-auth` is always there. So a zone of a server always has a SETTINGS item, also one for which nothing is configured, and "nothing written" and "the defaults written out" are one content. **Only a zone file by itself, without a server, has a stream without SETTINGS**, and a receiver MUST refuse a zone from another server that has none.
- An `allow-transfer` that stands only in `options` or in the view is not in the text (unless the zone has a `tsig-key`), as if it was written nowhere: the secondary has its own. For the other statements the value in force is written, whoever wrote it.
- The same clients can be described in several ways that are not made equal: `{ !192.0.2.1; 192.0.2.0/24; key "k"; }` and `{ key "k"; !192.0.2.1; 192.0.2.0/24; }` are the same here (keys stand behind the addresses), `{ 192.0.2.0/25; 192.0.2.128/25; }` and `{ 192.0.2.0/24; }` are not.

Only these statements can be there, in this order, each at most once, each on one line that ends in 0x0A:

```
allow-transfer port 853 transport tls { 192.0.2.1; !198.51.100.7; 198.51.100.0/24; key "axfr.example"; };
transfer-acl-match any;
ecs-trusted-resolvers { 192.0.2.53; 2001:db8::/32; };
additional-from-auth yes;
zone-udp-bufsize 1232;
```

- **An address list keeps its order**, because the first entry that matches decides. An entry whose text (as it is written here) an earlier one has is left out: it can never be the first. An address is written as RFC 5952 (IPv6) and dotted decimal (IPv4) say, with the bits behind the prefix zero; the prefix length is left out when it is 32 or 128. `any` and `none` (which is the same as `!any`) end a list: what stands behind one of them is left out. A `none` behind other entries is left out too, because an address that no entry matches is refused anyway; so `none` stands only alone in its list, and `!any` and `!none` never.
- **`port` and `transport`** say for which requests the list of `allow-transfer` holds: a port from 1 to 65535 without leading zeros, `tcp` or `tls`, `port` in front of `transport`, each absent when any is meant. A receiver that passes the zone on MUST keep to them.
- A list that has negated entries only lets nobody in, and is written `{ none; }` as well.
- An `allow-transfer` whose addresses let nobody in is `allow-transfer { none; };`, without keys, `port`, `transport` and `transfer-acl-match`. The one exception is a list with keys and `transfer-acl-match any`: the keys decide alone then, and only they are written.
- The list has every condition of the server that it came from. A receiver MUST let it decide alone: it MUST NOT add the key with which it fetches the zone itself. (The text of an Extended AXFR says so with the comment line `# allow-transfer is complete`; that line is not a part of the canonical text, so it changes no content id.)
- **Keys** stand behind the addresses, sorted by octets, in lower case, without a final dot, each once: only their names. Their order has no meaning. A name is a domain name of at most 255 characters; its labels have letters, digits, `-` and `_`.
- `transfer-acl-match` is `any` or `all`, and absent when the zone does not say it.
- `additional-from-auth` is `yes`, `no` or `in-domain` and always there: the value in force.
- `zone-udp-bufsize` is a number from 512 to 4096 without leading zeros, and absent when none is configured.
- One space stands where the example has one. There are no comments.

Nothing else of the configuration is ever in the text, in particular no TSIG secret, `masters`, `also-notify`, `allow-update` and `allow-query`. Trusted resolvers that came with the zone data are written in `ecs-trusted-resolvers`.

A text above 32,768 octets makes the zone impossible to write: a sender MUST NOT leave the settings out or cut them, because the receiver would then transfer the zone to whom its own configuration allows. A server that passes a zone on MUST pass on the octets of the settings that it received.

## 6. Content id

```
content id = H( "KRS1 content" || the KRS1 stream from its magic to the end of the END item )
```

It is shown as 96 lower-case hexadecimal digits. It is computed while the stream is written or read; no part of the stream has to be kept. Whether a stream or a difference travels compressed changes nothing: the hash is over the octets defined here.

## 7. KRD1, the difference between two versions

```
"KRD1" | ZONE | VERSIONS | [new head: SETTINGS, LOCATION, LOCATION-TAG, ECS-TAG] | DELETE and RECORD items | END
```

- ZONE is that of both versions.
- VERSIONS is `48 octets content id of the old version | 48 octets content id of the new version | u8 flags`. Flag 0x01: the head changed, and the items 2 to 5 of the **whole** new head follow. Without the flag there are none of them, and the head of the old version stays. A receiver need not find out whether an announced head really differs. Other flags MUST be zero.
- DELETE has the body of a RECORD of the old version, RECORD that of a record of the new version. The two kinds together are in ascending order of the key of section 4.7. Where a record has another TTL, other letters or another place in the new version, both items have one key: the DELETE stands directly in front of the RECORD. No other key is there twice. A record that is the same octets in both versions is not mentioned, and a receiver MUST refuse a DELETE and a RECORD of the same octets.
- END is `u64 number of DELETE items | u64 number of RECORD items`.

**Applying** a difference to the old version is a merge of two sorted sequences and gives the new stream. A receiver MUST refuse the difference when a deleted record is not in the old version with the same octets, when the key of an added one is there already (and not deleted), when the result breaks a rule of section 4, or when the content id of the result is not the one that VERSIONS names. It keeps the old version then. The old content id tells the receiver whether the difference is for the version it has; the new one is what decides.

## 8. KRM1, the manifest

A manifest names every zone of a set and its content. It is cut into 1,024 buckets, so that a server that holds a manifest finds one changed zone among a million with one root and one bucket.

### 8.1 Bucket

The bucket of a zone is the first 10 bits of `H("KRM1 name" || name)` as a number, 0 to 1,023. The name is in lower case here and in the whole manifest.

```
bucket  "KRB1" | u16 number of the bucket | u32 n | n entries
entry   name | u8 state | (state 0:) u32 serial | u64 size | 48 octets content id
```

- State 0: the zone is there. The serial is that of its SOA records, for people; it decides nothing. `size` is the number of octets of its KRS1 stream.
- State 1: the zone belongs to the set, but the server cannot serve it now (its file has an error, its settings are too long). It is **not** removed. Nothing follows the state.
- The entries are in strictly ascending order of the octets of their names, compared as in 4.7 item 4. Every name belongs to this bucket. `n` is at least 1. Class IN only.
- A bucket has at most 1,048,576 octets (about 11,000 zones; an even distribution reaches that at 11 million).

`bucket id = H("KRM1 bucket" || bucket)`.

### 8.2 Root

```
root    "KRM1" | 128 octets bitmap | 48 octets bucket id, for every bucket that is not empty
```

Bit 7 of the first octet of the bitmap is bucket 0, bit 6 is bucket 1, and so on. The ids stand in the order of the numbers. A root therefore has 132 to 49,284 octets; that of an empty set has 132.

`manifest id = H("KRM1 root" || root)`. Two servers with the same manifest id hold the same zones with the same content.

### 8.3 Checks

A receiver MUST check the hash of a root against the manifest id and the hash of a bucket against the root before it uses them, and then every rule above. It MUST NOT remove a zone unless it holds the whole manifest: the root and every bucket whose id differs from the one it knows.

## 9. Later: the exchange between servers (not normative)

The formats above will travel as objects of the bulk layer of KDCTL/1 ([kdctl1-spec.md](kdctl1-spec.md) section 13), with operations in the range 0x0400-0x04FF that section 13.5 reserves: one that waits for another manifest id, one that asks for the changes since a manifest id, one that asks for a batch of zones by content id. What is fixed here for them:

- a zone is asked for by content id, never by serial; the receiver names the content id that it has, and the sender answers with a KRD1 difference from exactly that version or with the KRS1 stream;
- the entries of a list of changes are entries of section 8.1;
- objects may be compressed; ids never depend on it.

The operations, the types of the objects and their limits are in [kdctl1-spec.md](kdctl1-spec.md) 13.5. A manifest has no path of servers: what keeps servers that take from each other from bringing back an old version is the age, which travels beside it.

## 10. Errors

A decoder reports one of these; the text with it says what and where.

| Error | Meaning |
|---|---|
| MALFORMED | wrong magic, length, kind or field; octets behind END |
| ORDER | an item out of order, a record twice, places that are not complete |
| LIMIT | more than a limit of this document allows |
| TRUNCATED | the input ended before END |
| MISMATCH | a difference does not fit the old version, or the result does not have the content id that was named |
| INTERNAL | the decoder ran out of memory or its hash function failed: no statement about the input |

After any error the decoder accepts nothing more, and what it gave out before MUST NOT be used.

## 11. Versions

The digit in a magic is the version of the format. Version 1 has no field for extensions: anything a receiver does not know is refused. A new attribute, a new statement in the settings, or another hash is a new version with another magic and other content ids. Two servers can compare content ids only when both know the version that the other one uses.

A later KariDNS may learn the structure of more RR types (section 4.6). That never changes the stream or the id of a zone; it can only make a receiver refuse malformed RDATA that an older one took as opaque.

## 12. Limits

| What | Limit |
|---|---|
| Item | 65,942 octets with its kind |
| Settings | 32,768 octets |
| tinydns locations | 4,096 |
| Tag definitions, of each kind | 4,096 |
| Address ranges in all tag definitions | 65,536 |
| Records of an ordered owner | 65,536 |
| Bucket | 1,048,576 octets |
| Records, octets of a zone | none here: the receiver applies `max-zone-records` and `max-zone-bytes` while it reads |

A decoder of a stream or difference needs about 140 KB whatever the zone has: the item it assembles, the record before it, and the bitmap of places. A writer needs about 210 KB, and the records of one owner at a time to sort them.

## 13. Security considerations

- **The formats authenticate nobody.** A content id proves that two servers hold the same octets, not that the octets are right. Who may send a zone is the matter of the channel. A server that passes zones on can alter them; signed zones keep the protection of DNSSEC from end to end.
- **The input is hostile** also behind an authenticated channel: the peer may be compromised. Memory does not depend on any length or count in the input, work is linear in its octets, and there is one encoding for one content, so nothing hides in a second one.
- SHA-384 is collision-resistant. A sum or XOR of hashes per record, which would make updates cheap, is not: such sets can be forged, and MUST NOT be used in its place.
- **The content id is no secret and gives something away:** whoever knows most of a small zone can test guesses about the rest against it. It SHOULD be shown only to those who may transfer the zone.
- The settings name addresses and TSIG key names, never secrets.
- An error in the middle of a stream leaves records that were already given out. A receiver builds beside the zone it serves and installs only after END and after the comparison of the content id.

## 14. Test vectors

`tests/vectors/krs1.txt` has five zones with their streams and content ids (record types, letter case, tags, tinydns data with several SOA records, settings), a difference between two of them, and a manifest with its buckets, root and id. The C code writes the file (`test_zone_krs --print-vectors`); a **second implementation in Perl**, written from this text (`tests/krs1_vectors_check.pl`), must arrive at the same octets. The smallest one:

```
zone example.test.
  @ 3600 SOA ns1 host 1 7200 3600 1209600 300
  @ 300 NS ns1        ns1 300 A 192.0.2.1
  www 300 A 192.0.2.10 www 300 A 192.0.2.9    www 300 AAAA 2001:db8::9

4b525331                                                    magic
00000011010001076578616d706c65047465737400                  ZONE
0000002c06076578616d706c65047465737400000200010000012c00    NS
12036e7331076578616d706c6504746573740000
0000005306076578616d706c650474657374000006000100000e1000    SOA
39036e7331076578616d706c6504746573740004686f737407657861
6d706c650474657374000000000100001c2000000e10001275000000
012c00
0000002206036e7331076578616d706c650474657374000001000100    A ns1
00012c0004c000020100
000000220603777777076578616d706c650474657374000001000100    A www .9
00012c0004c000020900
000000220603777777076578616d706c650474657374000001000100    A www .10
00012c0004c000020a00
0000002e0603777777076578616d706c65047465737400001c000100    AAAA www
00012c001020010db800000000000000000000000900
00000009070000000000000006                                  END

content id
ef883c8c5feecf6766c5b5c0cda347d9039897029d1d82cd
9610ee6661becf3f68cb4b3178e04373caf6c281d9f599fa
```

## 15. Sources

RFC 1034 section 3.6, RFC 1035 sections 3.1 and 3.2.1, RFC 2181 sections 5 and 8, RFC 3597 sections 3 to 7, RFC 4034 sections 6.1 to 6.3, RFC 4343, RFC 5936 section 3.4, RFC 5952, RFC 6895 section 3.1, RFC 7871 sections 6 and 7.2.1, RFC 8482 section 4.1, RFC 8976 section 3.3, RFC 9460 section 2.2, RFC 9824; FIPS 180-4.

# Benchmarks

Measured figures of KariDNS 0.7.0 and 0.7.1, beside its own older versions and other authoritative servers. Every figure belongs to
the hosts and conditions written here; other hardware gives other numbers. The load generators are
[dnsqps](dnsqps.md), written for this project, and `dnsperf`, an independent one: both measured every cell.

The short version, for one server machine with 8 logical CPUs and a 1 Gbit/s network card:

- **With ordinary answers KariDNS 0.7.0 and NSD both reach the limit of the network card**, about 770,000 answers a second.
  This comparison cannot say which of the two is faster.
- **With short answers NSD is the faster one on 4 CPUs**: by 5 to 30 % at 192 flows, most with 20,000 zones.
- **0.7.0 against 0.6.2**: 1.3 to 2.3 times the clean rate in these tables, where the network card stops 0.7.0 in many cells.
- **SQLite3 and PostgreSQL** zones are answered at the rate of zone files with 1 and 100 zones, and with 20,000 zones on 4 CPUs
  about 7 to 9 % below it (ordinary answers) or 2 to 4 % below it (short answers).
- **One client address or 131,000**: the rate is the same for KariDNS, NSD and Knot DNS (section 8).
- **0.7.1 is as fast as 0.7.0**: 794,000 and 795,000 short answers a second on 4 CPUs, measured in turn. Rows named 0.7.0 hold for 0.7.1 as well.
- **100 million zones (1 billion records)** are served from one machine with 16 GB of memory, with the limits of section 5.

## 1. How it was measured

| | |
|---|---|
| Server | Intel Xeon E3-1225 v3 at 3.2 GHz, 8 logical CPUs as FreeBSD reports them, 16 GB of memory, one SATA SSD with ZFS, one 1 Gbit/s port with one queue; FreeBSD 15.1 |
| Client | Intel Core i7-4770, 8 logical CPUs, 32 GB of memory, 1 Gbit/s; FreeBSD 15.1. It only sends |
| Versions | KariDNS 0.7.0 (commit e352018; the release differs from it in tests, documents and one message of the loader), KariDNS 0.7.1 (the release) where a row says so, NSD 4.15.4, Knot DNS 3.6.2, BIND 9.20.31, PowerDNS 5.1.5, dnsperf 2.14.0 |
| Dates | KariDNS 0.7.0: 17 December 2026. The other rows: 2 to 5 December 2026, 16 cells of them again on 17 December; 17 and 18 December, two runs each: the short answers of BIND, PowerDNS and KariDNS 0.7.1 with a database for 20,000 zones (dnsqps), and section 8 |
| Zones | 1, 100 or 20,000 zones of 10 records (SOA, 2 NS, 7 A), the same for every server, not signed |
| Queries | UDP over IPv4, type A, names that exist, drawn evenly over all zones, no EDNS where nothing else is said |
| CPUs | "4 CPUs": the server is held on 4 of the 8 logical CPUs. "8 CPUs": all of them. A database server shares the CPUs with the name server |
| Flows | 192 or 24 client sockets, each with its own port, all from one address |

**Settings.** KariDNS has its defaults (with a database also the zone store). NSD, Knot DNS, BIND and PowerDNS have as many
server processes or threads as there are CPUs, NSD and PowerDNS with `reuseport`, and no query logging; the rest is their
default. Nobody tuned them further; somebody who knows them well may get more.

**The size of the answer matters.** The network card sends at most 1 Gbit/s, and that is fewer long answers than short ones:

| Answer to the test query | DNS message | On the wire | The card's limit by calculation |
|---|---|---|---|
| with the NS records of the zone: KariDNS, NSD and BIND by default | 89 octets | 155 octets | about 805,000 a second |
| the address only: Knot DNS and PowerDNS by default; the others with `minimal-responses` | 45 octets (up to 49 with the longer names of 20,000 zones) | 111 octets | about 1,126,000 a second |

So the tables are in two groups, and only rows of one group should be compared. The highest rates measured are 96 to 97 %
of these limits.

### What the figures mean

A figure like `697 (773)` is in **thousands of answers a second**:

- `773`, the **highest answered rate**: one run of 20 s with more queries than can be answered; the answers are counted. A server
  that answers fewer when it is overloaded has the best of the rates that were tried.
- `697`, the **clean rate**: a run of 30 s at 90 % of that rate must lose at most 0.1 % of the queries (no answer within the
  timeout). If it loses more, 80 %, 70 % and so on are tried. So the clean rate is a step, not the exact edge.
- `L`: measured with the older method, a ladder of rising rates; the figure is the highest step at which 2 of 3 runs of 30 s lost
  at most 0.1 %.
- `>=`: the true value may be higher: the limit of the server was not reached. Either the sender sent less than it was asked for,
  or the highest rate that was tried was still answered but for a few per cent, with CPU time to spare.
- `-`: not measured.

Most cells were measured once; where there are two runs the table has their mean. Two runs of one cell on one day differed by up to
3 %, and the same server gave 763,000 and 803,000 on one day with 6 and with 3 threads in the sender. Differences of a few per cent
mean nothing. In sections 2 and 3 the sender had 3 threads, or 6 where 3 were not enough; it had 6 in all rows of 0.7 and in the rows of 20,000 zones without an `L`.

## 2. Comparison with other servers, 192 flows

### Ordinary answers (89 octets)

4 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, zone files | 697 (773) | >= 693 (770) | 697 (773) | >= 694 (770) | 696 (773) | >= 694 (770) |
| KariDNS 0.7.0, SQLite3 | 697 (773) | >= 694 (770) | 697 (773) | >= 694 (770) | 632 (702) | 642 (712) |
| KariDNS 0.7.0, PostgreSQL | 696 (773) | >= 694 (770) | 696 (773) | >= 694 (770) | 631 (701) | 644 (715) |
| NSD 4.15.4 | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) |
| BIND 9.20.31 | 210 (233) | 191 (238) | >= 190 L | >= 190 L | - | >= 170 L |

8 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, zone files | 697 (774) | 693 (770) | 697 (774) | >= 694 (770) | 699 (776) | >= 693 (770) |
| KariDNS 0.7.0, SQLite3 | 694 (770) | >= 694 (770) | 698 (775) | 693 (770) | 700 (777) | >= 693 (770) |
| KariDNS 0.7.0, PostgreSQL | 697 (774) | 693 (770) | 697 (774) | 693 (770) | 699 (777) | 693 (770) |
| NSD 4.15.4 | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) |
| BIND 9.20.31 | 302 (377) | 269 (336) | >= 270 L | >= 270 L | 262 (327) | 260 (325) |

The rows of KariDNS and NSD at 770 to 777 are the network card, not the servers. With 20,000 database zones on 4 CPUs
KariDNS stays below that limit.

### Short answers (45 octets)

4 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, `minimal-responses yes` | 852 (946) | 844 (937) | 833 (925) | 853 (948) | 687 (763) | >= 695 (772) |
| KariDNS 0.7.1, SQLite3, `minimal-responses yes` | - | - | - | - | 669 (743) | - |
| KariDNS 0.7.1, PostgreSQL, `minimal-responses yes` | - | - | - | - | 673 (747) | - |
| NSD 4.15.4, `minimal-responses: yes` | 985 (1094) | 887 (985) | 984 (1093) | 962 (1068) | 892 (991) | 868 (964) |
| Knot DNS 3.6.2 | 806 (895) | 703 (878) | 691 (863) | >= 719 (798) | 602 (752) | 665 (738) |
| BIND 9.20.31, `minimal-responses yes` | - | - | 212 (235) | 201 (223) | 170 (213) | >= 190 L |
| PowerDNS 5.1.5, zone files | 651 (723) | 596 (662) | >= 600 L | >= 600 L | 136 (679) | - |
| PowerDNS 5.1.5, SQLite3 | >= 638 (708) | 574 (716) | - | - | 44 (111) | - |
| PowerDNS 5.1.5, PostgreSQL | 649 (721) | 567 (709) | - | - | 31 (156) | - |

8 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, `minimal-responses yes` | 966 (1073) | >= 886 (984) | 976 (1084) | >= 840 (933) | 927 (1030) | >= 823 (914) |
| NSD 4.15.4, `minimal-responses: yes` | 985 (1094) | >= 674 (748) | - | - | - | - |
| Knot DNS 3.6.2 | 781 (867) | 554 (692) | 672 (839) | >= 649 (720) | >= 640 L | >= 480 L |
| PowerDNS 5.1.5, zone files | 969 (1076) | >= 638 (708) | >= 920 L | >= 720 L | - | - |
| PowerDNS 5.1.5, SQLite3 | >= 895 (994) | 703 (878) | - | - | - | - |
| PowerDNS 5.1.5, PostgreSQL | 943 (1047) | >= 646 (717) | - | - | - | - |

On 4 CPUs NSD needs less CPU time for an answer. On 8 CPUs the best rows of KariDNS, NSD and PowerDNS are near the limit of the
card.

**PowerDNS with 20,000 zones.** Read these rows with care; until 18 December 2026 this page had figures that were far too low,
from runs that did not reach its limit.

- It answers from its packet cache: about 99 % or more of the queries of this test. The entries live for 20 s by default, and all names
  of this test are asked at nearly the same time, so they expire together. In that second many questions go to the backend at once.
  Traffic from real resolvers is not like that.
- That burst costs some queries at nearly every rate, which is why its clean rate, with at most 0.1 % lost, is so low. With at most
  1 % lost it is 475,000 for zone files, 78,000 for SQLite3 and about 100,000 for PostgreSQL.
- With a database the rate does not end at the CPU, of which about a quarter was used. PowerDNS restarts itself when more than 5,000
  questions wait for the backend (`max-queue-length`, its default). It did so at 160,000 queries a second offered with SQLite3 and at
  140,000 to 200,000 with PostgreSQL. The highest rate in the table is the best one before that.
- It ran with 4 receiver and 4 distributor threads, with its caches filled before the run; the rest is its default. We did not
  look for better settings.

KariDNS does not ask the database for a query: it copies the zones into its own store and answers from there. In return the first
copy takes time, and a change in the database is served a moment later.

### EDNS, 4 CPUs

Queries with EDNS make the answer 11 octets longer, so the limit of the card is lower as well. Ordinary answers:

| Server | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|
| KariDNS 0.7.0, zone files | 664 (737) | >= 661 (734) | 635 (705) | >= 633 (703) |
| NSD 4.15.4 | 660 (733) | 660 (733) | 632 (702) | 632 (702) |
| BIND 9.20.31 | >= 190 L | >= 170 L | 172 (190) | 152 (190) |

Short answers (NSD and BIND were not measured so):

| Server | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|
| KariDNS 0.7.0, `minimal-responses yes` | 776 (862) | 793 (881) | 657 (729) | 666 (739) |
| Knot DNS 3.6.2 | 675 (749) | 611 (763) | 597 (663) | 505 (630) |
| PowerDNS 5.1.5, zone files | 583 (648) | >= 560 (622) | - | - |

## 3. The same with 24 flows

Few flows are harder for a server that gives each flow to one fixed process or thread: some of them get more than others.

Ordinary answers, 4 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, zone files | 696 (773) | >= 692 (769) | 697 (773) | >= 693 (770) | 696 (772) | 683 (759) |
| KariDNS 0.7.0, SQLite3 | 697 (773) | >= 694 (770) | 697 (773) | >= 694 (770) | 638 (708) | 636 (706) |
| KariDNS 0.7.0, PostgreSQL | 697 (773) | >= 694 (770) | 696 (773) | >= 693 (770) | 637 (708) | 643 (713) |
| NSD 4.15.4 | 693 (769) | 693 (769) | 694 (770) | 693 (769) | 694 (771) | 686 (762) |
| BIND 9.20.31 | 172 (215) | 169 (210) | >= 170 L | 170 L | >= 150 L | 170 L |

Ordinary answers, 8 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, zone files | 698 (775) | 692 (769) | 693 (769) | 693 (769) | 699 (777) | 693 (770) |
| KariDNS 0.7.0, SQLite3 | 693 (769) | 691 (767) | 696 (773) | 690 (766) | 699 (776) | 690 (767) |
| KariDNS 0.7.0, PostgreSQL | 690 (766) | 691 (767) | 696 (773) | 690 (766) | 695 (772) | 691 (767) |
| NSD 4.15.4 | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) | 693 (769) |
| BIND 9.20.31 | 195 (324) | 227 (283) | >= 190 L | 215 L | 206 (228) | 215 (268) |

Short answers, 4 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, `minimal-responses yes` | 834 (926) | >= 848 (942) | 843 (936) | 844 (938) | 695 (772) | 687 (763) |
| KariDNS 0.7.1, SQLite3, `minimal-responses yes` | - | - | - | - | 671 (746) | - |
| KariDNS 0.7.1, PostgreSQL, `minimal-responses yes` | - | - | - | - | 674 (748) | - |
| NSD 4.15.4, `minimal-responses: yes` | 986 (1095) | 815 (905) | 941 (1045) | >= 829 (920) | 694 (867) | >= 735 (817) |
| Knot DNS 3.6.2 | 598 (854) | >= 720 (800) | >= 672 (747) | 578 (642) | 554 (692) | >= 533 (592) |
| BIND 9.20.31, `minimal-responses yes` | - | - | 188 (208) | 169 (210) | 144 to 189 (208) | 150 L |
| PowerDNS 5.1.5, zone files | 566 (707) | 511 (638) | >= 560 L | >= 400 L | 130 (648) | - |
| PowerDNS 5.1.5, SQLite3 | 538 (597) | 558 (697) | - | - | 36 (177) | - |
| PowerDNS 5.1.5, PostgreSQL | 616 (684) | 448 (559) | - | - | see below | - |

Short answers, 8 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| KariDNS 0.7.0, `minimal-responses yes` | 970 (1077) | >= 880 (977) | 954 (1060) | >= 879 (976) | 926 (1029) | >= 915 (1016) |
| NSD 4.15.4, `minimal-responses: yes` | 984 (1093) | >= 782 (868) | - | - | - | - |
| Knot DNS 3.6.2 | 722 (902) | >= 549 (686) | 558 (697) | 567 (630) | >= 600 L | >= 480 L |
| PowerDNS 5.1.5, zone files | 876 (973) | >= 624 (780) | >= 680 L | >= 640 L | - | - |
| PowerDNS 5.1.5, SQLite3 | 779 (973) | 672 (746) | - | - | - | - |
| PowerDNS 5.1.5, PostgreSQL | 688 (983) | >= 634 (792) | - | - | - | - |

PowerDNS with PostgreSQL, 20,000 zones and 24 flows gave no stable figure: 174,000 and 110,000 in two runs, and in a third it restarted
at every rate tried, 112,000 the lowest. What section 2 says on PowerDNS holds here too.

## 4. KariDNS from July 2026 to 0.7.0

Ordinary answers, 192 flows, zone files where nothing else is said, every version with its own defaults. The versions before 0.6
were made for few zones: with 20,000 they answered a few thousand queries a second at most.

4 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| 20 July 2026 (cb4ba67) | 187 (207) | 186 (207) | >= 150 L | >= 150 L | 1 L | 1 L |
| 13 August 2026 (919252d) | 178 (197) | 171 (190) | 136 (151) | 140 (155) | 1 L | 1 L |
| 0.0.5 | 135 (149) | 164 (182) | 135 (149) | 130 (144) | 1 L | 1 L |
| 0.4.2 | 403 (447) | 396 (440) | >= 150 L | >= 150 L | <1 L | <1 L |
| 0.5.0 | 411 (456) | 408 (453) | 112 (124) | 112 (124) | <1 L | <1 L |
| 0.6.2 | 370 (410) | 344 (430) | 317 (351) | 366 (407) | 297 (329) | 334 (371) |
| 0.7.0 | 697 (773) | >= 693 (770) | 697 (773) | >= 694 (770) | 696 (773) | >= 694 (770) |
| 0.6.2, SQLite3 | 364 (404) | >= 394 (438) | 330 (366) | >= 376 (417) | 324 (359) | 350 (388) |
| 0.7.0, SQLite3 | 697 (773) | >= 694 (770) | 697 (773) | >= 694 (770) | 632 (702) | 642 (712) |
| 0.6.2, PostgreSQL | 326 (362) | 392 (435) | - | - | - | - |
| 0.7.0, PostgreSQL | 696 (773) | >= 694 (770) | 696 (773) | >= 694 (770) | 631 (701) | 644 (715) |

8 CPUs:

| Server | 1 zone, dnsqps | 1 zone, dnsperf | 100 zones, dnsqps | 100 zones, dnsperf | 20,000 zones, dnsqps | 20,000 zones, dnsperf |
|---|---|---|---|---|---|---|
| 20 July 2026 (cb4ba67) | 229 (254) | 228 (253) | 190 L | 190 L | 3 L | 3 L |
| 13 August 2026 (919252d) | 221 (245) | 220 (244) | 190 L | 150 L | 3 L | 3 L |
| 0.0.5 | 171 (189) | 214 (237) | 171 (189) | >= 192 (213) | 3 L | 3 L |
| 0.4.2 | 355 (444) | >= 397 (440) | 270 L | 270 L | 2 L | 2 L |
| 0.5.0 | 408 (453) | >= 420 (466) | 215 L | 190 L | 1 L | 1 L |
| 0.6.2 | 436 (484) | 445 (556) | 518 (575) | - | 422 (468) | >= 466 (518) |
| 0.7.0 | 697 (774) | 693 (770) | 697 (774) | >= 694 (770) | 699 (776) | >= 693 (770) |
| 0.6.2, SQLite3 | 450 (500) | >= 497 (552) | 514 (571) | 488 (542) | 480 (533) | 491 (545) |
| 0.7.0, SQLite3 | 694 (770) | >= 694 (770) | 698 (775) | 693 (770) | 700 (777) | >= 693 (770) |
| 0.6.2, PostgreSQL | 418 (464) | >= 464 (516) | - | - | - | - |
| 0.7.0, PostgreSQL | 697 (774) | 693 (770) | 697 (774) | 693 (770) | 699 (777) | 693 (770) |

## 5. 100 million zones, 1 billion records

One run on the server of section 1 (16 GB of memory, all CPUs) on 17 December 2026: 100,000,000 zones of 10 records in SQLite3,
`memory-limit 2G`, the zone store on ZFS on the same SSD as the database.

| | |
|---|---|
| First fill of the store | 2 h 16 min, while queries were answered |
| SERVFAIL | none |
| Largest memory of the server processes | 10.3 GB |
| Size of the store | 108 GB |
| Answered within 1 s during the fill: 2,000 a second over one million zones | 95.3 % |
| the same: 300 a second over the zones that are read last | 92.6 % |
| the same: 200 a second for names that do not exist | 97.2 % |

After the fill, from the client of section 1, with 1 s to answer:

| Load | Answered | p50 | p99 |
|---|---|---|---|
| 100,000 a second over 1 million zones, the first 30 s | 91.7 % | 0.12 ms | 503 ms |
| 200,000 a second, the same zones | 100 % | 0.11 ms | 0.16 ms |
| 400,000 a second, the same zones | 100 % | 0.10 ms | 0.16 ms |
| 20,000 a second, nearly every query for another zone | 54.5 % (10,800 a second) | 176 ms | 973 ms |
| 50,000 a second, nearly every query for another zone | 31.4 % (15,500 a second) | 252 ms | 940 ms |
| 200,000 a second over 1 million zones, right after these | 93.3 % | 0.13 ms | 260 ms |

The last rows show the limit: a zone that is not in memory is read from the SSD, and this machine does so for about 11,000 to
15,000 queries a second. What is too late is not answered, so that a resolver asks another server.

## 6. A small virtual machine

A bhyve guest with FreeBSD and UFS on the server of section 1. 30,000 queries a second for 60 s, evenly over all zones, sent right
after the start; the zone store of SQLite3 is empty then and fills during the run.

| Guest | Source | Zones | Lost | p99 | Memory of the server, peak |
|---|---|---|---|---|---|
| 1 vCPU, 512 MB | zone files | 10,000 | 0 | 0.26 ms | 156 MB |
| 1 vCPU, 512 MB | SQLite3 | 10,000 | 0 | 0.31 ms | 122 MB |
| 1 vCPU, 512 MB | SQLite3 | 100,000 | 44.3 % | 906 ms | 327 MB |
| 1 vCPU, 1 GB | zone files | 100,000 | 0 | 0.28 ms | 863 MB |
| 1 vCPU, 1 GB | SQLite3 | 100,000 | 21.3 % | 839 ms | 352 MB |
| 2 vCPUs, 1 GB | SQLite3 | 100,000 | 0 | 0.33 ms | 486 MB |

On one vCPU the first fill and the answers compete for the same CPU: let the fill end before the server gets its traffic.
With 100,000 zones the 512 MB guest answered 99.8 % of 20,000 queries a second when the store was complete, and all of 20,000 and of
30,000 after a restart, which took 0.02 s.
One million zones are too many for 1 GB at this rate: the server keeps running, but about 65 % of the queries were lost after the
fill.

## 7. TCP

20,000 zone files, 4 CPUs, 192 connections, KariDNS 0.7.0 only:

| Setting and use | Answers a second |
|---|---|
| `tcp-connection-reuse no` (default): a connection for every query | 111,000 to 113,000 |
| `tcp-connection-reuse yes`: one query at a time on a kept connection | 164,000 to 170,000 |
| `tcp-connection-reuse yes`: 8 queries at a time on each connection | 595,000 to 625,000 |

## 8. One client address or many

Does the rate change when the queries come from many clients? 17 December 2026, 4 CPUs, 20,000 zone files, short answers, 192 source
ports in both rows, sent by `dnsqps` with netmap. "Many": every query has an address drawn at random from the 131,072 of
198.18.0.0/15. Highest answered rate in thousands a second, two runs:

| Server | One address | Many addresses |
|---|---|---|
| KariDNS 0.7.1 | 782, 784 | 772, 780 |
| NSD 4.15.4 | 1026, 1023 | 1026, 1026 |
| Knot DNS 3.6.2 | 747, 755 | 750, 738 |

No difference beyond that between two runs, and none with 24 ports either. NSD is close to the limit of the network card here, so
its true figure may be higher. These rows have another sender than sections 2 and 3: do not mix them.

## 9. What was not measured

- A faster network card: the limits of KariDNS 0.7.0 and NSD with ordinary answers are not known from these runs.
- Signed zones, zone transfers under load, IPv6 for 0.7.
- PowerDNS with 20,000 zones on 8 CPUs, with EDNS and with `dnsperf`: the older figures did not reach its limit and were taken out.
- The other servers with 100 million zones, on the small virtual machine, and over TCP.

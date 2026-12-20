#ifndef DNS_ZONE_MASTERFMT_H
#define DNS_ZONE_MASTERFMT_H

/*
 * dns_zone_masterfmt.h - the zone file text of BIND 9.20 dnssec-signzone (rank 2, ordinary process code): what lib/dns/masterdump.c writes with
 * dns_master_style_explicitttl ("-O text", the default) and dns_master_style_full ("-O full", and the output to standard output).
 *
 * The signing engine hands over the records of the signed zone one at a time, in the order of the output: the names in canonical order (RFC 4034 section 6.1),
 * the RRsets of a name in the order of BIND's dump_order() (SOA, NS, the others by type, each RRset followed by its RRSIG RRs), the NSEC3 chain last.  A record
 * is its owner, TTL, type and the RDATA in presentation form ("13 2 3600 20270119080257 ..." for an RRSIG).  This module lays it out as BIND does: the columns
 * of the style (masterdump.c indent()), the owner and the class only where the style prints them, and the multi-line form of SOA, DNSKEY, CDNSKEY, RRSIG, DS, CDS,
 * SSHFP, TLSA, SMIMEA, ZONEMD, NSEC3 and of RDATA in the RFC 3597 form (BIND rdata.c: the comments of the SOA fields, "; KSK; alg = ...; key id = ..." of a DNSKEY,
 * the words of base64 and hex).  Other types are written as the presentation text says.
 *
 * It is the part of the output that the user can compare with a file BIND wrote (tests/run_signzone_bind_oracle_test.sh compares the bytes, but for the line
 * that says when and by what the file was written).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "dns_zone_dnssec.h"

typedef struct {
    FILE *f;
    bool full;                 /* dns_master_style_full: one line per RR, owner and class on every line, "; resign=" after an RRSIG RRset; else dns_master_style_explicitttl */
    bool per_rrset;            /* -D: every RRset starts with its owner and class (BIND dumpnode() writes the RRsets one at a time) */
    bool failed;               /* a write failed */
    char owner[ZD_NAME_TEXT_MAX];      /* the owner of the record before */
    bool have_owner;
    bool class_printed;        /* the class was written for this name */
    char set_type[32];         /* the RRset before: its type (the type covered, for an RRSIG) */
    bool set_sig;
    char resign[16];           /* the earliest expiration of the RRSIG RRset before (full style: "; resign=") */
    zd_str_t buf;
} zmf_t;

void zmf_init(zmf_t *w, FILE *f, bool full, bool per_rrset);
void zmf_free(zmf_t *w);
/* One record: owner (absolute, as the output has it), TTL, type text ("A", "RRSIG", "TYPE65280"), RDATA in presentation form.  0, or -1 when the write failed. */
int zmf_rr(zmf_t *w, const char *owner, uint32_t ttl, const char *type, const char *rdata);
/* The end of the zone (the last "; resign=" line).  0, or -1. */
int zmf_finish(zmf_t *w);

/* The dump_order() of BIND masterdump.c: the key the RRsets of a name are sorted by (SOA 0, NS 1, the others type + 2; twice that, plus 1 for the signatures) */
int zmf_dump_order(uint16_t type, bool sig);

#endif /* DNS_ZONE_MASTERFMT_H */

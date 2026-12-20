#ifndef DNS_ZONE_DNSSEC_VERIFY_H
#define DNS_ZONE_DNSSEC_VERIFY_H

/*
 * dns_zone_dnssec_verify.h - the check of a signed zone that karidns-signzone runs over the text it has written (and `karidns-signzone verify`
 * runs over any signed zone file): the role of the verify step of BIND's dnssec-signzone and of dnssec-verify (rank 2, ordinary process code).
 *
 * The zone is the arena the zone parser made of the output text, so this is a second reading, independent of the signer's memory.  What is
 * checked (every failure is reported, up to a limit, and counted):
 *
 *   - every RRSIG parses, is made by the zone (signer name = apex, RFC 4034 section 3.1.7), has the Labels of its owner (section 3.1.3), the
 *     Original TTL of its RRset, an inception that has come and an expiration that has not (section 3.1.5, serial arithmetic), a key in the
 *     apex DNSKEY RRset (algorithm and key tag), and a signature that verifies over the canonical RRset (section 3.1.8.1)
 *   - every authoritative RRset, the DS RRset of a delegation and the NSEC / NSEC3 RRsets have an RRSIG of every algorithm of the DNSKEY RRset
 *     (RFC 4035 section 2.2, RFC 6840 section 5.11); the DNSKEY RRset has one of a key with the SEP flag of each algorithm
 *   - no RRSIG over the NS RRset of a delegation, glue, a name below a delegation or a DNAME (RFC 4035 section 2.2), over an RRSIG, or over
 *     nothing
 *   - the NSEC chain (RFC 4034 section 4, RFC 4035 section 2.3) or the NSEC3 chain (RFC 5155 sections 3, 7.1) is complete and closed, its
 *     bitmaps are those of the names, the NSEC3 hashes are computed again from the parameters of the NSEC3PARAM
 *   - a ZONEMD at the apex (RFC 8976) has the SOA serial and the digest of the zone
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_zone_parser.h"

typedef struct {
    uint32_t now;
} zv_params_t;

typedef struct {
    size_t rrsets, rrsigs, rrsigs_ok;
    size_t chain_records;
    bool nsec3, optout, zonemd;      /* what the zone uses */
    size_t errors;                   /* the number of problems found (the report callback gets at most 100 of them) */
    size_t warnings;                 /* what is allowed but not advised (reported with the prefix "warning: ", not counted in errors) */
} zv_stats_t;

typedef void (*zv_report_t)(void *ud, const char *msg);

/* 0: no problem; 1: problems were found (reported); -1: the check could not be done (err says why).  The data outside the zone must have
 * been dropped (zone_arena_drop_out_of_zone()). */
int zv_verify_zone(const zone_arena_t *arena, const char *domain, const zv_params_t *p, zv_report_t report, void *ud, zv_stats_t *st, char *err,
                   size_t errlen);

#endif /* DNS_ZONE_DNSSEC_VERIFY_H */

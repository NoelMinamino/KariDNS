#ifndef DNS_ZONE_DNSSEC_VERIFY_H
#define DNS_ZONE_DNSSEC_VERIFY_H

/*
 * dns_zone_dnssec_verify.h - the check of a signed zone that karidns-signzone runs over the text it has written (and `karidns-signzone verify`
 * runs over any signed zone file): the role of the verify step of BIND's dnssec-signzone and of dnssec-verify (rank 2, ordinary process code).
 *
 * The zone is the arena the zone parser made of the output text, so this is a second reading, independent of the signer's memory.  The default
 * accepts and refuses what BIND 9.20 does (dnssec-verify, and the verification step of dnssec-signzone; measured against 9.20.30 with
 * tests/run_signzone_verify_bind_test.sh).  What is checked (every failure is reported, up to a limit, and counted):
 *
 *   - every RRSIG parses, is made by the zone (signer name = apex, RFC 4034 section 3.1.7), has the Original TTL of its RRset, an inception that
 *     has come and an expiration that has not (section 3.1.5, serial arithmetic), a key in the apex DNSKEY RRset (algorithm and key tag), and a
 *     signature that verifies over the canonical RRset (section 3.1.8.1); its Labels is not more than the labels of its owner (less is a
 *     wildcard's expansion, section 3.1.3)
 *   - every authoritative RRset, the DS RRset of a delegation and the NSEC / NSEC3 RRsets have an RRSIG of every algorithm of the DNSKEY RRset
 *     (RFC 4035 section 2.2, RFC 6840 section 5.11); the DNSKEY RRset has one of a key with the SEP flag of each algorithm
 *   - the NSEC chain (RFC 4034 section 4, RFC 4035 section 2.3) or the NSEC3 chain (RFC 5155 sections 3, 7.1) is complete and closed, its
 *     bitmaps are those of the names, the NSEC3 hashes are computed again from the parameters of the NSEC3PARAM; the opt-out flag of the apex
 *     NSEC3 says which chain is expected; of several NSEC3 RRs of a name those with the parameters of the NSEC3PARAM count and one is allowed
 *
 * What BIND does not check, and KariDNS does with `strict` (karidns-signzone --strict), because RFCs say it:
 *
 *   - the RRs of an RRset have one TTL (RFC 2181 section 5.2); BIND's loader gives them the TTL of the first RR
 *   - an RRSIG over the NS RRset of a delegation, glue, a name below a delegation or a DNAME, over an RRSIG, or over nothing (RFC 4035
 *     section 2.2); BIND warns about the NS of a delegation and accepts the others
 *   - an RRSIG with Labels less than its owner's labels (RFC 4034 section 3.1.3: in a zone file the RRSIG has the labels of its owner)
 *   - a key with the Zone Key bit clear (RFC 4034 section 2.1.1) or a revoked key (RFC 5011 section 2.1) that signs an RRset (the DNSKEY RRset
 *     excepted for a revoked key); a CDS / CDNSKEY RRset signed by no key-signing key (RFC 7344 section 4.1)
 *   - DNSKEY RRs that cannot be read (protocol other than 3, an unknown algorithm, a wrong key length)
 *   - NSEC3 RRs: an owner that is no hash label, flags other than those of the apex NSEC3 (RFC 5155 section 3.1.2), two RRs at a name
 *   - the ZONEMD of the apex (RFC 8976 sections 3.3, 4): the SOA serial, a digest of the size of its hash, the digest of the zone, one RR per
 *     scheme and hash algorithm; `zonemd` makes this check without the others (the zone has the ZONEMD karidns-signzone --zonemd made)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_zone_parser.h"

typedef void (*zv_report_t)(void *ud, const char *msg);

typedef struct {
    uint32_t now;
    bool ignore_kskflag;             /* -z (dnssec-verify): the SEP flag plays no part: one self-signed key of an algorithm, whatever its flags, makes the algorithm complete */
    bool keyset_kskonly;             /* -x: the DNSKEY RRset need not be signed by the zone-signing keys */
    bool zonemd;                     /* also check the ZONEMD of the apex (RFC 8976 sections 3.3, 4): the zone carries the ZONEMD that karidns-signzone --zonemd made.  BIND's tools do not look at a ZONEMD */
    bool strict;                     /* the checks of KariDNS that BIND's dnssec-verify does not make (the list is above); the default accepts and refuses what BIND 9.20 does */
    /* Lines that BIND's dnssec-verify / dnssec-signzone print on standard output ("Verifying the zone using the following algorithms:", ...); NULL: none */
    zv_report_t info;
    void *info_ud;
} zv_params_t;

typedef struct {
    size_t rrsets, rrsigs, rrsigs_ok;
    size_t chain_records;
    bool nsec3, optout, zonemd;      /* what the zone uses */
    size_t errors;                   /* the number of problems found (the report callback gets at most 100 of them) */
    /* the keys of the apex DNSKEY RRset by algorithm, as BIND's print_summary() counts them: active = signs the DNSKEY RRset (a zone-signing key: or the SOA), standby = does not,
     * revoked = REVOKE flag */
    unsigned char ksk_active[256], ksk_standby[256], ksk_revoked[256], zsk_active[256], zsk_standby[256], zsk_revoked[256];
    unsigned char act_alg[256];      /* the algorithms the zone was checked for */
    bool complete;                   /* BIND: "Zone fully signed" */
} zv_stats_t;

/* 0: no problem; 1: problems were found (reported); -1: the check could not be done (err says why).  The data outside the zone must have
 * been dropped (zone_arena_drop_out_of_zone()). */
int zv_verify_zone(const zone_arena_t *arena, const char *domain, const zv_params_t *p, zv_report_t report, void *ud, zv_stats_t *st, char *err,
                   size_t errlen);

#endif /* DNS_ZONE_DNSSEC_VERIFY_H */

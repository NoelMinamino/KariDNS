#ifndef DNS_ZONE_CANON_H
#define DNS_ZONE_CANON_H

/*
 * dns_zone_canon.h - canonical RRs of a parsed zone, their order, and the ZONEMD SIMPLE digest (rank 2, ordinary process code).
 *
 * One implementation for the checks of karicheck / karidns-dbloader --check (the ZONEMD verification of dns_zone_lint.c) and for the
 * signer (ZONEMD generation, the canonical RRsets that are signed):
 *   RFC 4034 section 6.1  canonical owner name order, section 6.2 canonical RR form (uncompressed names, lower-case owner and
 *                         the names inside the RDATA of the types of RFC 6840 section 5.1), section 6.3 canonical RR order
 *                         (RDATA as left-justified octets, a shorter one first)
 *   RFC 8976 section 3.3.1 the SIMPLE scheme: RRs in canonical order, the TYPE ascending inside one owner name, hashed as
 *                         RR(1) | RR(2) | ...; section 3.3.1.1 what is left out (the apex ZONEMD and the RRSIG covering it) and the
 *                         duplicates, which are included once
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_zone_parser.h"

/* one RR in canonical wire form: owner name, TYPE, CLASS, TTL, RDLENGTH, RDATA */
typedef struct {
    const dns_record_t *rec;
    uint8_t *wire;
    uint16_t len;
    uint16_t rdata_off;
} zone_canon_rr_t;

/* RFC 4034 section 6.2 canonical form of one record; *out->wire is allocated (free it with zone_canon_free or free()).  false: the
 * record cannot be written in wire form, or out of memory */
bool zone_canon_rr(const dns_record_t *rec, zone_canon_rr_t *out);
/* qsort() comparator over zone_canon_rr_t: owner (RFC 4034 section 6.1), TYPE (RFC 8976 section 3.3.1), RDATA (section 6.3).  A total
 * order: equal RRs (the duplicates of RFC 4034 section 6.3) are adjacent after qsort(). */
int zone_canon_cmp(const void *a, const void *b);
/* RFC 8976 section 3.3.1 SIMPLE digest of RRs sorted with zone_canon_cmp(): halg 1 = SHA-384, 2 = SHA-512 (RFC 8976 section 2.2.3).
 * An RR equal to the one before it (owner, CLASS, TYPE, RDATA) is hashed once. */
bool zone_canon_digest(const zone_canon_rr_t *rrs, size_t n, uint8_t halg, uint8_t *md, unsigned int *md_len);
/* frees the wire forms and the array of a set from zone_canon_zonemd_set() (NULL-safe) */
void zone_canon_free(zone_canon_rr_t *rrs, size_t n);

typedef enum {
    ZONE_CANON_OK = 0,
    ZONE_CANON_OOM,
    ZONE_CANON_RECORD        /* *bad is a record that cannot be written in canonical form */
} zone_canon_status_t;

/* The records the ZONEMD digest of the zone `domain` covers (RFC 8976 section 3.3.1.1): every record of the arena except the
 * ZONEMD RRs at the apex and the RRSIGs covering them, in canonical form and canonical order.  The caller has dropped the data
 * outside the zone (zone_arena_drop_out_of_zone()).  On ZONE_CANON_OK *rrs and *n are the set; otherwise *rrs is NULL. */
zone_canon_status_t zone_canon_zonemd_set(const zone_arena_t *arena, const char *domain, zone_canon_rr_t **rrs, size_t *n,
                                          const dns_record_t **bad);

/* ---- wire form: the signer and the verifier work on RRs that are only octets (a generated NSEC / NSEC3 / RRSIG has no dns_record_t) ----
 * An RR in canonical wire form (the layout of zone_canon_rr(): owner uncompressed and lower case, TYPE, CLASS, TTL, RDLENGTH, RDATA). */
typedef struct {
    const uint8_t *wire;
    size_t len;
} zone_canon_wire_t;

/* RFC 4034 section 6.1 on two uncompressed names: the labels from the last one, each as lower-case octets, a shorter label first, a name
 * before its sub-names.  alen / blen are the lengths of the names. */
int zone_canon_name_wire_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen);
/* the length of the uncompressed name at the start of buf (inside len octets, at most 255), 0 if there is none */
size_t zone_canon_wire_name_len(const uint8_t *buf, size_t len);
/* qsort() comparator over zone_canon_wire_t: owner (section 6.1), TYPE (RFC 8976 section 3.3.1), CLASS, RDATA (section 6.3); TTL is not compared */
int zone_canon_wire_cmp(const void *a, const void *b);
/* the SIMPLE digest (RFC 8976 section 3.3.1) of RRs sorted with zone_canon_wire_cmp(); an RR equal to the one before is hashed once
 * (section 3.3.1.1).  halg 1 = SHA-384, 2 = SHA-512. */
bool zone_canon_wire_digest(const zone_canon_wire_t *rrs, size_t n, uint8_t halg, uint8_t *md, unsigned int *md_len);

#endif /* DNS_ZONE_CANON_H */

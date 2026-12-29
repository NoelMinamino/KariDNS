#ifndef DNS_ZONE_DNSSEC_H
#define DNS_ZONE_DNSSEC_H

/*
 * dns_zone_dnssec.h - what the zone signer (dns_zone_sign.c) and the zone verifier (dns_zone_dnssec_verify.c) share (rank 2, ordinary
 * process code): the classification of the names of a zone, the NSEC type bitmap, the NSEC3 owner set, the RRSIG fields and the data
 * an RRSIG signs, and the presentation text of the records the signer makes.
 *
 *   RFC 4035 section 2.2 - 2.3   what is signed, which names get an NSEC: authoritative names and delegation points; glue and
 *                                names below a delegation (or below a DNAME) are occluded, empty non-terminals have no NSEC
 *   RFC 4034 section 3.1.3       the Labels field: the root label and a leading "*" are not counted
 *   RFC 4034 section 3.1.8.1     the data an RRSIG signs: the RRSIG RDATA without the signature, then the RRset in canonical form
 *   RFC 4034 section 4.1.2       the type bitmap (windows of 256 types, no empty window)
 *   RFC 5155 section 7.1         the NSEC3 owners: every authoritative name, delegation point and empty non-terminal, minus (opt-out)
 *                                the insecure delegations and the empty non-terminals derived only from them
 *
 * The two modules are on purpose two readings of the same rules: the signer works on the parsed input, the verifier on the text the
 * signer wrote.  What they share is this file; tests/test_zone_sign.c checks it against the RFCs, and the external oracles of
 * tests/run_signzone_*_test.sh (BIND 9.20, an OpenSSL ML-DSA check written without this code) check the result.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_zone_canon.h"
#include "dns_zone_cut.h"

#define ZD_MAX_LABELS 127

/* DNSKEY flags (RFC 4034 section 2.1.1; RFC 5011 section 2.1) */
#define ZD_KEYFLAG_ZONE 0x0100u        /* bit 7: Zone Key */
#define ZD_KEYFLAG_REVOKE 0x0080u      /* bit 8: REVOKE */
#define ZD_KEYFLAG_SEP 0x0001u         /* bit 15: Secure Entry Point */
#define ZD_KEYFLAG_ADT DNS_DNSKEY_FLAG_ADT   /* bit 14: Authoritative Delegation Types (draft-ietf-dnsop-delext-14 section 6.1) */
/* The keys of one algorithm and key tag that are tried for one RRSIG.  RFC 4035 section 5.3.1 has each one tried, and a zone made to have many of them makes the work grow as keys x signatures
 * (CVE-2023-50387, KeyTrap).  Two keys of a zone meet by chance once in 65536 pairs; the bound is far above what is not made on purpose */
#define ZD_SAME_TAG_MAX 16

/* ---- sets of RRs in wire form ---------------------------------------------------------------------------------------------------- */

/* sorts RRs (zone_canon_rr_t: only wire and len are read) in canonical order: owner, TYPE, CLASS, RDATA; equal RRs end up adjacent */
void zd_sort_rrs(zone_canon_rr_t *rrs, size_t n);
/* an RR made from its parts (owner is the uncompressed lower-case name); rec is NULL.  false: too long or out of memory */
bool zd_make_rr(zone_canon_rr_t *out, const uint8_t *owner, size_t owner_len, uint16_t type, uint32_t ttl, const uint8_t *rdata, size_t rdlen);
/* the fields of a canonical RR (zone_canon_rr_t.wire); owner_len = length of the owner name */
size_t zd_rr_owner_len(const zone_canon_rr_t *rr);
uint16_t zd_rr_type(const zone_canon_rr_t *rr);
uint32_t zd_rr_ttl(const zone_canon_rr_t *rr);
const uint8_t *zd_rr_rdata(const zone_canon_rr_t *rr, size_t *rdlen);

/* ---- names ----------------------------------------------------------------------------------------------------------------------- */

typedef enum {
    ZD_AUTH = 0,          /* authoritative: at or below the apex, not below a delegation point or a DNAME */
    ZD_DELEG,             /* a delegation point (dns_zone_cut.h: NS or an NS-Omitting Delegation Type below the apex): only NS, DS and the Delegation Types are the zone's own */
    ZD_OCCLUDED           /* below a delegation point (glue included) or below a DNAME owner: not the zone's data */
} zd_kind_t;

typedef struct {
    size_t first, n;           /* the RRs of the name: rrs[first .. first + n) */
    const uint8_t *wire;       /* the owner, canonical wire form (points into rrs[first].wire) */
    size_t wlen;
    uint8_t kind;              /* zd_kind_t */
    uint8_t labels;            /* the RRSIG Labels field of the name (RFC 4034 section 3.1.3) */
    bool apex, has_ds, has_dname;
    bool has_signed;           /* at a delegation point: an RRset that the parent signs (DS, a Delegation Type), so it is no insecure delegation without records of its own (zone_cut_signs()) */
} zd_name_t;

typedef struct {
    const zone_canon_rr_t *rrs;    /* sorted (zd_sort_rrs); the caller keeps them */
    size_t nrr;
    zd_name_t *names;              /* owned: zd_zone_free() */
    size_t nnames;
    const uint8_t *apex;
    size_t apex_len;
} zd_zone_t;

/* Classifies the names of the sorted RRs.  The caller leaves out RRSIG, NSEC and NSEC3 RRs: the names that only carry those (the NSEC3
 * owners) are not part of the zone's data.  An RR outside the apex is an error. */
bool zd_zone_build(zd_zone_t *z, const zone_canon_rr_t *rrs, size_t nrr, const uint8_t *apex, size_t apex_len, char *err, size_t errlen);
void zd_zone_free(zd_zone_t *z);
/* name is equal to anc or below it */
bool zd_name_in(const uint8_t *name, size_t nlen, const uint8_t *anc, size_t alen);
/* the number of labels of a name (without the root) */
size_t zd_name_label_count(const uint8_t *name, size_t nlen);
/* RFC 4034 section 3.1.3 */
uint8_t zd_rrsig_labels(const uint8_t *name, size_t nlen);

/* ---- type bitmap (RFC 4034 section 4.1.2) --------------------------------------------------------------------------------------- */

#define ZD_BITMAP_MAX 8704    /* 256 windows of 34 octets */
/* types: sorted ascending, no duplicates.  Returns the length written to out (cap must be ZD_BITMAP_MAX). */
size_t zd_bitmap_encode(const uint16_t *types, size_t n, uint8_t *out);
/* decodes and checks the canonical form (ascending windows, 1 - 32 octets each, no trailing zero octet).  false: malformed.  *n <= cap */
bool zd_bitmap_decode(const uint8_t *bm, size_t len, uint16_t *types, size_t cap, size_t *n);

/* ---- NSEC3 (RFC 5155) ------------------------------------------------------------------------------------------------------------ */

typedef struct {
    const uint8_t *wire;       /* the original owner (a name of the zone or an empty non-terminal: a suffix of one) */
    size_t wlen;
    ptrdiff_t name_idx;        /* index into zd_zone_t.names, -1 for an empty non-terminal */
    uint8_t hash[20];
} zd_n3_t;

/* test hook: when set, the NSEC3 hash of every owner comes from it (tests/test_zone_sign.c forces a collision with it) */
extern void (*zd_nsec3_hash_override)(const uint8_t *wire, size_t wlen, uint8_t hash[20]);

/* the NSEC3 hash of one name (RFC 5155 section 5) */
bool zd_nsec3_hash_name(const uint8_t *wire, size_t wlen, const uint8_t *salt, size_t salt_len, uint16_t iterations, uint8_t hash[20]);

/* The NSEC3 owners of the zone in hash order, with their hashes.  optout: the insecure delegations (NS without DS) and the empty
 * non-terminals derived only from them are left out (RFC 5155 section 7.1).  false: out of memory or a hash collision between two
 * different names (RFC 5155 section 7.1: a new salt would be needed). */
bool zd_nsec3_set(const zd_zone_t *z, bool optout, const uint8_t *salt, size_t salt_len, uint16_t iterations, zd_n3_t **out, size_t *n,
                  char *err, size_t errlen);

/* ---- RRSIG ----------------------------------------------------------------------------------------------------------------------- */

typedef struct {
    uint16_t covered;
    uint8_t alg, labels;
    uint32_t orig_ttl, expiration, inception;
    uint16_t tag;
    const uint8_t *signer;     /* wire name, points into the RDATA */
    size_t signer_len;
    const uint8_t *sig;
    size_t sig_len;
} zd_rrsig_t;

/* parses canonical RRSIG RDATA; false when it is shorter than a header or the signer is not a name */
bool zd_rrsig_parse(const uint8_t *rdata, size_t len, zd_rrsig_t *out);
/* the RRSIG RDATA without the signature (RFC 4034 section 3.1.8.1) into out (18 octets and the signer); returns its length */
size_t zd_rrsig_header(const zd_rrsig_t *h, uint8_t *out);
/* the RRSIGs of a zone by (owner, type covered), for the RRsets that look for theirs */
typedef struct {
    const zone_canon_rr_t *rr;
    const uint8_t *owner;
    size_t olen;
    uint16_t covered;
    uint8_t used;              /* the user marks the signatures it took */
} zd_sigent_t;
/* out has room for n entries; the RRs that are no readable RRSIG are counted in *unparsable and left out.  Returns the number of entries,
 * sorted by owner (canonical order) and type covered */
size_t zd_sig_index(const zone_canon_rr_t *sigs, size_t n, zd_sigent_t *out, size_t *unparsable);
/* the entries [lo, hi) of idx that cover (owner, type) */
void zd_sig_range(const zd_sigent_t *idx, size_t n, const uint8_t *owner, size_t olen, uint16_t type, size_t *lo, size_t *hi);

/* the size of the data an RRSIG signs: the header with a signer of signer_len octets and the RRset (duplicates once, each RR with the TTL
 * orig_ttl) */
size_t zd_signed_data_size(const zone_canon_rr_t *set, size_t n, size_t signer_len);
/* the data an RRSIG signs; set is sorted, duplicates are left out.  Returns the length (== zd_signed_data_size()).  The header is built from
 * h (its sig is not used). */
size_t zd_signed_data(uint8_t *buf, const zd_rrsig_t *h, const zone_canon_rr_t *set, size_t n);
/* The same for an RRSIG whose Labels is less than the labels of the owner: the RRset was a wildcard's (RFC 4034 section 3.1.3), the owner in the signed data is "*." and the rightmost h->labels labels
 * (section 3.1.8.3).  BIND dnssec-verify accepts such a signature in a zone file. */
size_t zd_signed_data_wild_size(const zone_canon_rr_t *set, size_t n, size_t signer_len, uint8_t labels);
size_t zd_signed_data_wild(uint8_t *buf, const zd_rrsig_t *h, const zone_canon_rr_t *set, size_t n);

/* serial number arithmetic of RFC 1982 / RFC 4034 section 3.1.5 */
bool zd_serial_gt(uint32_t a, uint32_t b);

/* ---- presentation text of the records the signer makes ---------------------------------------------------------------------------- */

typedef struct {
    char *p;
    size_t len, cap;
    bool oom;
} zd_str_t;
void zd_str_init(zd_str_t *s);
void zd_str_free(zd_str_t *s);
void zd_str_reset(zd_str_t *s);
void zd_str_printf(zd_str_t *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void zd_str_mem(zd_str_t *s, const void *p, size_t n);

size_t zd_b64_encode(const uint8_t *in, size_t n, char *out);       /* out needs 4 * ((n + 2) / 3) + 1 */
/* YYYYMMDDHHmmSS of a time (RFC 4034 section 3.2); out needs 16 */
void zd_time_text(uint32_t t, char out[16]);

/* appended as one line each: "owner ttl IN TYPE rdata\n" */
void zd_fmt_rrsig(zd_str_t *s, const char *owner, uint32_t ttl, const zd_rrsig_t *h, const char *signer_text);
/* a record of the types the signer makes, from its canonical RDATA (DNSKEY, NSEC, NSEC3, NSEC3PARAM, ZONEMD; others as RFC 3597 "\#") */
void zd_fmt_rr(zd_str_t *s, const char *owner, uint32_t ttl, uint16_t type, const uint8_t *rdata, size_t rdlen, const char *next_text);
/* the NSEC3 owner label of a hash: base32hex, upper case */
void zd_n3_label(const uint8_t hash[20], char out[33]);
/* The presentation text of a name given in wire form, ready for the owner field or a name in the RDATA of a zone file line (RFC 1035 section 5.1,
 * RFC 4343): "." and a backslash inside a label are written with a backslash in front, a space, a control or non-ASCII octet and the characters the
 * zone-file lexer reads (double quote, semicolon, parentheses, at sign, dollar sign) as a backslash and three decimal digits; the case is as in wire.
 * The root is ".".  out needs ZD_NAME_TEXT_MAX; returns the length, 0 when wire is no name. */
#define ZD_NAME_TEXT_MAX 1100
size_t zd_name_text(const uint8_t *wire, size_t wlen, char *out, size_t cap);

#endif /* DNS_ZONE_DNSSEC_H */

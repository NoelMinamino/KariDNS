#ifndef DNS_ZONE_KRS_INT_H
#define DNS_ZONE_KRS_INT_H

/* dns_zone_krs_int.h - what the three files of KRS1 share (dns_zone_krs.c, dns_zone_krs_diff.c, dns_zone_krs_image.c) */

#include "dns_zone_krs.h"

/* what decides whether the records of an owner have places (section 4.8) */
typedef struct {
    uint32_t n, soa, cname, dname, nsec3param;
    uint32_t beside;                      /* records of a type other than CNAME, RRSIG and NSEC */
} krs_owner_t;
void krs_owner_add(krs_owner_t *o, uint16_t type);
bool krs_owner_ordered(const krs_owner_t *o);

/* the same octets: TTL, letters and place too, which krs_rec_cmp() does not look at */
bool krs_rec_same(const krs_rec_t *a, const krs_rec_t *b);

/* the next item of a source; the end of a reader's input before the END item is KRS_E_TRUNCATED; *why is set for an error */
krs_rc_t krs_pull(krs_src_t *src, krs_item_t *it, const char **why);

void *krs_calloc(size_t n, size_t size);
/* size octets of which the first `zero` are 0.  The rest is a buffer that is written before it is read: a reader, a writer and a build are made for every zone of a feed, and their buffers are for the
 * longest item, so clearing them was a fifth of the work of a first sync with small zones */
void *krs_new(size_t size, size_t zero);
/* p grown to at least `need` elements of `size` octets (by doubling); NULL: out of memory, p and *cap as they were */
void *krs_grow(void *p, size_t *cap, size_t need, size_t size);

#endif

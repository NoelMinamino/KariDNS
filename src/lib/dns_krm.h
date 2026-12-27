#ifndef DNS_KRM_H
#define DNS_KRM_H

/*
 * dns_krm.h - KRM1, the manifest: the zones of a server and their content ids, in 1,024 buckets (docs/krs1-spec.md section 8).
 *
 * Pure functions over buffers of the caller: no I/O and no allocation.  The decoders read hostile input.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KRM_BUCKETS 1024u
#define KRM_ID_LEN 48u                                                /* SHA-384 */
#define KRM_BUCKET_MAX 1048576u                                       /* octets of a bucket */
#define KRM_BUCKET_HDR 10u                                            /* magic, number, count */
#define KRM_ENTRY_MAX (255u + 1 + 4 + 8 + KRM_ID_LEN)
#define KRM_ROOT_MIN (4u + KRM_BUCKETS / 8)
#define KRM_ROOT_MAX (KRM_ROOT_MIN + KRM_BUCKETS * KRM_ID_LEN)

typedef enum { KRM_PRESENT = 0, KRM_UNAVAILABLE = 1 } krm_state_t;

typedef struct {
    const uint8_t *name;                  /* wire form, lower case */
    uint16_t name_len;
    uint8_t state;                        /* krm_state_t; the rest is 0 unless it is KRM_PRESENT */
    uint32_t serial;
    uint64_t size;                        /* octets of the KRS1 stream */
    uint8_t id[KRM_ID_LEN];
} krm_entry_t;

/* the bucket of a zone name (wire form, lower case); -1: not such a name, or the hash function failed */
int krm_bucket_of(const uint8_t *name, size_t len);

/* The n entries (n > 0, in the order of 8.1, all of this bucket) as a bucket at out.  *len: its octets.  false: why says what is wrong
 * (an entry out of order or malformed, more than cap or KRM_BUCKET_MAX octets) */
bool krm_bucket_encode(unsigned bucket, const krm_entry_t *e, uint32_t n, uint8_t *out, size_t cap, size_t *len, const char **why);

/* a bucket that is read entry by entry; the entries point into buf */
typedef struct { const uint8_t *p, *end; uint32_t left; } krm_bucket_t;
/* checks all of the bucket (8.1; its hash is the caller's to compare, krm_bucket_id()) */
bool krm_bucket_open(krm_bucket_t *b, unsigned bucket, const uint8_t *buf, size_t len, const char **why);
/* false at the end */
bool krm_bucket_next(krm_bucket_t *b, krm_entry_t *e);

typedef struct {
    uint8_t used[KRM_BUCKETS / 8];        /* bit 7 of the first octet: bucket 0 */
    uint8_t id[KRM_BUCKETS][KRM_ID_LEN];  /* zero for a bucket that is empty */
} krm_root_t;
static inline bool krm_root_has(const krm_root_t *r, unsigned bucket) { return (r->used[bucket >> 3] >> (7 - (bucket & 7))) & 1; }
void krm_root_set(krm_root_t *r, unsigned bucket, const uint8_t id[KRM_ID_LEN]);
/* the octets of the root at out (KRM_ROOT_MAX); returns their number */
size_t krm_root_encode(const krm_root_t *r, uint8_t *out);
bool krm_root_decode(krm_root_t *r, const uint8_t *buf, size_t len, const char **why);

/* the ids of 8.1 and 8.2: of the octets of a bucket, of a root; false: the hash function failed */
bool krm_bucket_id(const uint8_t *buf, size_t len, uint8_t id[KRM_ID_LEN]);
bool krm_manifest_id(const uint8_t *root, size_t len, uint8_t id[KRM_ID_LEN]);

#ifdef KARIDNS_UNIT_TEST
extern bool krm_test_fail_hash;
#endif

#endif

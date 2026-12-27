#ifndef DNS_ZONE_KRS_H
#define DNS_ZONE_KRS_H

/*
 * dns_zone_krs.h - KRS1, the canonical record stream of a zone, its content id, and KRD1, the difference between two versions
 * (docs/krs1-spec.md; the section numbers below are those of that document).
 *
 * No I/O and no server code: the octets come from the caller and go to a sink.  Every sequence of items has the same shape, a source
 * that is pulled (krs_src_t): a zone image (krs_image_t) or a decoder that is fed with chunks (krs_reader_t).  A writer encodes the items,
 * checks them with the code of the decoder (so nothing is written that a receiver refuses), hashes them and gives them to its sink.
 *
 * The decoder reads hostile input: every length, count, order and name is checked, and its memory is allocated once (krs_reader_new()),
 * never because of what the input says.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_zone_image.h"

#define KRS_ID_LEN 48u                    /* SHA-384 */
#define KRS_ID_TEXT_SIZE (2 * KRS_ID_LEN + 1)
#define KRS_TAG_MAX 63u
#define KRS_ATTR_MAX (1u + 2 * (1 + KRS_TAG_MAX) + 2 + 8 + 2)                 /* the attributes of a record (4.6) */
#define KRS_ITEM_MAX (1u + 255 + 10 + 65535 + KRS_ATTR_MAX)                   /* kind and body of the longest item (3) */
#define KRS_LOCATION_MAX 4096u
#define KRS_TAGDEF_MAX 4096u              /* definitions of one kind */
#define KRS_RANGE_MAX 65536u              /* address ranges in all tag definitions */
#define KRS_PLACE_MAX 65536u              /* records of an ordered owner (4.8) */

typedef enum {
    KRS_OK = 0,
    KRS_MORE = 1,               /* a reader has used up its chunk */
    KRS_DONE = 2,               /* a source: the END item was the last one */
    KRS_E_MALFORMED = -1,       /* the errors of section 10 */
    KRS_E_ORDER = -2,
    KRS_E_LIMIT = -3,
    KRS_E_TRUNCATED = -4,
    KRS_E_MISMATCH = -5,
    KRS_E_INTERNAL = -6,
    KRS_E_SINK = -7             /* the sink did not take the octets (its result, not the zone's) */
} krs_rc_t;

typedef enum {
    KRS_ZONE = 1, KRS_SETTINGS = 2, KRS_LOCATION = 3, KRS_LOC_TAG = 4, KRS_ECS_TAG = 5, KRS_RECORD = 6, KRS_END = 7,
    KRS_VERSIONS = 16, KRS_DELETE = 17
} krs_kind_t;

/* the attributes of a record (4.6), decoded */
#define KRS_A_LOC_TAG   0x01u
#define KRS_A_ECS_TAG   0x02u
#define KRS_A_LOCATION  0x04u
#define KRS_A_TIME      0x08u
#define KRS_A_COUNTDOWN 0x10u
#define KRS_A_PLACE     0x20u
typedef struct {
    uint8_t flags;                        /* KRS_A_* */
    uint8_t loc_tag_len, ecs_tag_len;
    char location[2];
    uint16_t place;
    int64_t time;
    const char *loc_tag, *ecs_tag;        /* not NUL-terminated */
} krs_attrs_t;

typedef struct {
    const uint8_t *owner;                 /* wire form, letter case as served */
    const uint8_t *rdata;
    const uint8_t *attrs;                 /* encoded: krs_attrs_encode() / krs_attrs_parse() */
    uint32_t ttl;
    uint16_t owner_len, type, cls, rdlen, attrs_len;
} krs_rec_t;

#define KRS_VF_HEAD 0x01u                 /* VERSIONS: the whole new head follows (7) */
typedef struct {
    krs_kind_t kind;
    union {
        struct { const uint8_t *apex; uint16_t apex_len; } zone;               /* wire form, lower case; class IN */
        struct { const char *text; uint32_t len; } settings;
        struct { uint8_t code[2], bits, net[4]; } location;
        struct { const char *tag; uint8_t tag_len, family, bits, addr[16]; } range;        /* family 0 any, 1 IPv4, 2 IPv6 */
        krs_rec_t rec;                                                         /* KRS_RECORD, KRS_DELETE */
        struct { uint8_t from[KRS_ID_LEN], to[KRS_ID_LEN], flags; } versions;
        struct { uint64_t deletes, records; } end;                             /* deletes: KRD1 only */
    } u;
} krs_item_t;

/* A sequence of items.  next(): KRS_OK and an item, which is good until the next call; KRS_DONE after the END item; or an error (a negative
 * value, or KRS_MORE from a reader whose input ended too early).  why(): what is wrong, after an error. */
typedef struct {
    krs_rc_t (*next)(void *ud, krs_item_t *it);
    const char *(*why)(const void *ud);
    void *ud;
} krs_src_t;

/* 0 = the octets were taken */
typedef int (*krs_sink_fn)(void *ud, const uint8_t *data, size_t len);

/* ---- attributes and records ---- */
/* tags are written in lower case; returns the length (at most KRS_ATTR_MAX) */
size_t krs_attrs_encode(const krs_attrs_t *a, uint8_t *out);
/* the length of the attributes at p, 0 when they are malformed or longer than avail */
size_t krs_attrs_parse(const uint8_t *p, size_t avail, krs_attrs_t *a);
/* the order of section 4.7.  0: the same record, which can differ in its TTL, in the letters of its names and in its place */
int krs_rec_cmp(const krs_rec_t *a, const krs_rec_t *b);

/* ---- writer: items -> octets ---- */
typedef struct krs_writer_s krs_writer_t;
/* diff: a KRD1 difference instead of a KRS1 stream.  sink NULL: only the id and the size are wanted.  NULL: out of memory */
krs_writer_t *krs_writer_new(bool diff, krs_sink_fn sink, void *ud);
void krs_writer_free(krs_writer_t *w);
/* every item in its order, the END item too (its counts are filled in here) */
krs_rc_t krs_writer_put(krs_writer_t *w, const krs_item_t *it);
/* after the END item: the rest goes to the sink.  id: the content id (KRS_ID_LEN octets, NULL for a difference); size may be NULL */
krs_rc_t krs_writer_finish(krs_writer_t *w, uint8_t *id, uint64_t *size);
const char *krs_writer_why(const krs_writer_t *w);

/* ---- reader: octets -> items ---- */
typedef struct krs_reader_s krs_reader_t;
krs_reader_t *krs_reader_new(bool diff);
void krs_reader_free(krs_reader_t *r);
/* the next chunk of the input; the caller keeps it unchanged until krs_reader_next() answers KRS_MORE (or an error) */
void krs_reader_feed(krs_reader_t *r, const uint8_t *data, size_t len);
/* KRS_OK and an item, KRS_MORE when the chunk is used up, or an error.  The END item is not the verdict: what comes behind it is refused, and only
 * krs_reader_finish() says that the stream is good.  So after the END item the answer is KRS_MORE as well. */
krs_rc_t krs_reader_next(krs_reader_t *r, krs_item_t *it);
/* the end of the input: KRS_OK when the END item was the last thing in it, and the content id (NULL for a difference) */
krs_rc_t krs_reader_finish(krs_reader_t *r, uint8_t *id);
const char *krs_reader_why(const krs_reader_t *r);
/* the reader as a source: the input that has been fed is all there is */
krs_src_t krs_reader_src(krs_reader_t *r);

/* all of src through w, to krs_writer_finish() */
krs_rc_t krs_copy(krs_src_t *src, krs_writer_t *w, uint8_t *id, uint64_t *size, const char **why);

/* ---- KRD1 (7) ---- */
/* the difference from the version `from` (its stream is old_src) to the version `to`; both versions of one zone */
krs_rc_t krs_diff_make(krs_src_t *old_src, krs_src_t *new_src, const uint8_t from[KRS_ID_LEN], const uint8_t to[KRS_ID_LEN],
                       krs_sink_fn sink, void *ud, uint64_t *size, const char **why);
/* old_src with the difference diff_src applied, through w (a KRS1 writer).  KRS_OK only when the result has the content id the
 * difference names; it is copied to id.  What w gave its sink before that MUST NOT be used after an error. */
krs_rc_t krs_diff_apply(krs_src_t *old_src, krs_src_t *diff_src, krs_writer_t *w, uint8_t id[KRS_ID_LEN], const char **why);

/* ---- a zone image as a source ---- */
typedef struct {
    const char *apex;                     /* the zone (text) */
    const char *settings;                 /* canonical text (zone_settings_canonical()); NULL or "" = none */
    size_t settings_len;
    /* the tag definitions of the configuration ([0] location-tags, [1] ecs-tags): used when the zone data has none of the kind and
     * some record has a tag of the kind (4.4) */
    const ecs_tag_def_t *conf_tags[2];
    int conf_tag_count[2];
} krs_image_opts_t;
typedef struct krs_image_s krs_image_t;
/* img, and what opts points to, must stay until krs_image_free().  NULL: out of memory */
krs_image_t *krs_image_new(const zone_image_t *img, const krs_image_opts_t *opts);
void krs_image_free(krs_image_t *s);
krs_rc_t krs_image_next(krs_image_t *s, krs_item_t *it);
const char *krs_image_why(const krs_image_t *s);
krs_src_t krs_image_src(krs_image_t *s);

/* the content id of the zone: krs_image_new(), krs_copy() and no sink */
krs_rc_t krs_image_id(const zone_image_t *img, const krs_image_opts_t *opts, uint8_t id[KRS_ID_LEN], uint64_t *size, const char **why);
void krs_id_text(const uint8_t id[KRS_ID_LEN], char out[KRS_ID_TEXT_SIZE]);

#ifdef KARIDNS_UNIT_TEST
extern int krs_test_fail_alloc;           /* the unit tests: the n-th allocation from now fails (0: none) */
extern bool krs_test_fail_hash;           /* ... and so does the hash function */
#endif

#endif

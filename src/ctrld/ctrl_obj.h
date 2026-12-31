#ifndef CTRL_OBJ_H
#define CTRL_OBJ_H

/*
 * ctrl_obj.h - the objects of docs/kdctl1-spec.md 13.5 as they are read by the server that fetches them: "KRO1", unpacking, and the zones in a batch.
 *
 * Everything here comes from another server and can be anything.  Memory is one chunk and the state of zlib, however large an object is or says that it is; how much is unpacked at a time
 * is the caller's matter.  Pure code: no I/O.
 */

#include <zlib.h>

#include "ctl_keys.h"

/* the object types of 13.5 */
enum { REPL_OBJ_ROOT = 0x0001, REPL_OBJ_BUCKET = 0x0002, REPL_OBJ_BATCH = 0x0003 };
#define REPL_DIFF_MAX (1u << 20)                 /* octets of a difference (KRD1) */
#define OBJ_HDR 8                                /* "KRO1", type (2), codec (1), reserved (1) */

/* what the readers say beside a number of octets */
enum { OBJ_DRY = 0, OBJ_BAD = -1, OBJ_END = -2 };

/* --- the content of an object ------------------------------------------------------------------------------------------------------------- */
typedef struct {
    uint16_t type;
    uint8_t *in;                                 /* a chunk */
    uint32_t cap, len, at;                       /* of it: room, octets, and how many were read */
    uint64_t have, total;                        /* packed octets that have come, and those of the whole object */
    bool open, packed, over, bad;                /* open: the header was right */
    z_stream z;
} obj_in_t;
/* chunk: the longest that obj_give() gets.  false: no memory.  obj_free() in any case, also of one that is all zero */
bool obj_start(obj_in_t *o, uint16_t type, uint32_t chunk);
void obj_free(obj_in_t *o);
/* The next chunk may come: the one before was read */
static inline bool obj_room(const obj_in_t *o) { return o->at == o->len; }
/* The n octets at off, of total; only with obj_room().  false: they are not the next ones */
bool obj_give(obj_in_t *o, uint64_t off, const uint8_t *p, size_t n, uint64_t total);
/* Up to cap (> 0) octets of the content.  OBJ_DRY: another chunk is needed; OBJ_END: that was all, and the object had nothing else; OBJ_BAD, and it stays so */
int obj_pull(obj_in_t *o, uint8_t *out, size_t cap);

/* --- a batch: zones, one after the other ------------------------------------------------------------------------------------------------- */
enum { BATCH_DRY = OBJ_DRY, BATCH_BAD = OBJ_BAD, BATCH_END = OBJ_END, BATCH_ZONE = 1, BATCH_DATA = 2, BATCH_TAIL = 3 };
typedef struct {
    obj_in_t in;
    ctl_hasher_t *id;                            /* over the content */
    enum { AT_NAME = 0, AT_KIND, AT_LENGTH, AT_PIECE, AT_TAIL } at;
    uint8_t b[320];                              /* what is read as a whole: a name and its kind, a length, a tail */
    size_t n;
    uint32_t left;                               /* of a piece */
    uint64_t size;                               /* octets of the zone so far */
    uint8_t kind;                                /* of the zone: 0 all of it, 1 the difference from the version that the plan has named */
} batch_in_t;
bool batch_start(batch_in_t *b, ctl_crypto_t *c, uint32_t chunk);
void batch_free(batch_in_t *b);
/* What comes next: BATCH_ZONE: a zone begins, its name has *n octets in b->b; BATCH_DATA: *n octets of it are at out (cap > 0); BATCH_TAIL: it has ended.  BATCH_END: after the last one;
 * want: the id of the batch, which its content has to have */
int batch_next(batch_in_t *b, uint8_t *out, size_t cap, size_t *n, const uint8_t want[CTL_HASH_LEN]);
/* After BATCH_TAIL: was all of the zone there?  Then *id is what it says that it is, and size what came */
bool batch_tail(const batch_in_t *b, const uint8_t **id);

#endif

/*
 * ctrl_bulk_object.h - the objects of the bulk tests (tests/run_ctrl_bulk_test.sh), on both sides: the octets follow from a seed and the offset, so nobody has to send or keep the original
 * to compare with.  The id of an object that is fetched has its size and its seed.  Included by karidns-ctrl-test (its hooks, never installed) and by tests/ctrl_bulk_client.c.
 */
#ifndef CTRL_BULK_OBJECT_H
#define CTRL_BULK_OBJECT_H

#include "ctl_bulk.h"

#define BULK_OBJECT_MAX (256u << 20)

typedef struct { uint64_t size, seed; } bulk_object_t;

static int bulk_object_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    const bulk_object_t *const o = arg;
    if (off + n > o->size) return CTL_ERR;
    while (n > 0) {
        uint64_t x = (off / 8 + 1) * 0x9e3779b97f4a7c15ull ^ o->seed;
        uint8_t w[8];
        const size_t at = off % 8, k = n < 8 - at ? n : 8 - at;
        x ^= x >> 29;
        x *= 0xbf58476d1ce4e5b9ull;
        ctl_put64(w, x ^ x >> 32);
        memcpy(p, w + at, k);
        p += k;
        off += k;
        n -= k;
    }
    return CTL_OK;
}
static inline void bulk_object_id(const bulk_object_t *o, uint8_t id[CTL_HASH_LEN]) {
    memset(id, 0, CTL_HASH_LEN);
    ctl_put64(id, o->size);
    ctl_put64(id + 8, o->seed);
}

#endif

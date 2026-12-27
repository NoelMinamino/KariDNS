/*
 * fuzz_ctrl_obj.c - libFuzzer harness for the objects that come from another server (src/ctrld/ctrl_obj.c, docs/kdctl1-spec.md 13.5): "KRO1", its unpacking, and the zones in a batch.
 *
 * The first octet says how the input is used: as an object as it is; as the content of one, packed or not; and in which pieces it comes and is read.  Whatever comes: the same octets give the
 * same content however they are cut, nothing is written behind the room that there is, and what is said once stays so.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/ctrld/ctrl_obj.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)
#define CHUNK 16384u
#define OUT (1u << 20)

static ctl_crypto_t *C;

/* gives the next chunk, of `chunk` octets as the transfers do.  false: that was all */
static bool give(obj_in_t *o, const uint8_t *p, size_t n, size_t chunk) {
    if (o->have == n) return false;
    const size_t k = n - (size_t)o->have < chunk ? n - (size_t)o->have : chunk;
    uint8_t *const c = malloc(k);                /* (its end is seen by ASan) */
    MUST(c && obj_room(o) && !obj_give(o, o->have + 1, p, k, n));
    memcpy(c, p + o->have, k);
    MUST(obj_give(o, o->have, c, k, n));
    free(c);
    return true;
}

/* the content, read in pieces of cap octets at most.  -1: it is none */
static long content(uint16_t type, const uint8_t *p, size_t n, size_t chunk, size_t cap, uint8_t *out) {
    obj_in_t o;
    size_t len = 0;
    long r = 0;
    MUST(obj_start(&o, type, CHUNK));
    while (r == 0 && len < OUT) {
        uint8_t *const b = malloc(cap);
        MUST(b);
        const int k = obj_pull(&o, b, cap);
        if (k > 0) {
            MUST((size_t)k <= cap);
            const size_t m = (size_t)k < OUT - len ? (size_t)k : OUT - len;
            memcpy(out + len, b, m);
            len += m;
        } else if (k == OBJ_DRY) {
            MUST(obj_room(&o));
            if (!give(&o, p, n, chunk)) r = -1;                          /* cut off */
        } else {
            MUST((k == OBJ_BAD || k == OBJ_END) && obj_pull(&o, b, cap) == k);
            r = k == OBJ_BAD ? -1 : 1;
        }
        free(b);
    }
    obj_free(&o);
    obj_free(&o);
    return r < 0 ? -1 : (long)len;
}

/* The zones of a batch: the names, the octets and the tails as they come, one after the other */
static long zones(const uint8_t *p, size_t n, size_t chunk, size_t cap, const uint8_t *want, uint8_t *out, unsigned *count) {
    batch_in_t b;
    size_t len = 0;
    long r = 0;
    bool open = false;
    uint64_t size = 0;
    *count = 0;
    MUST(batch_start(&b, C, CHUNK));
    while (r == 0 && len < OUT - 400) {
        size_t k = 0;
        const uint8_t *id;
        uint8_t *const t = malloc(cap);
        MUST(t);
        switch (batch_next(&b, t, cap, &k, want)) {
            case BATCH_DRY: if (!obj_room(&b.in) || !give(&b.in, p, n, chunk)) r = -1; break;
            case BATCH_ZONE:
                MUST(!open && ctl_zone_name_ok(b.b, k));
                open = true;
                size = 0;
                memcpy(out + len, b.b, k);
                len += k;
                ++*count;
                break;
            case BATCH_DATA:
                MUST(open && k > 0 && k <= cap);
                size += k;
                if (k > OUT - 400 - len) k = OUT - 400 - len;
                memcpy(out + len, t, k);
                len += k;
                break;
            case BATCH_TAIL: {
                const bool ok = batch_tail(&b, &id);
                MUST(open && b.size == size);
                open = false;
                out[len++] = ok;
                memcpy(out + len, id, CTL_HASH_LEN);
                len += CTL_HASH_LEN;
                break;
            }
            case BATCH_END: MUST(!open && batch_next(&b, t, cap, &k, want) == BATCH_END); r = 1; break;
            default: MUST(batch_next(&b, t, cap, &k, want) == BATCH_BAD); r = -1; break;
        }
        free(t);
    }
    batch_free(&b);
    batch_free(&b);
    return r < 0 ? -1 - (long)len : (long)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t a[OUT], b[OUT], obj[OUT];
    static const size_t CAP[] = { 1, 7, 60, 4096, 65536 }, PART[] = { 16384, 1, 100, 5000 };
    uint8_t id[CTL_HASH_LEN];
    unsigned x, y;
    if (!C) MUST(ctl_crypto_new(&C) != CTL_ERR);
    if (size < 1 || size > 100000) return 0;
    const uint8_t how = *data++;
    size--;
    const uint16_t type = how & 1 ? REPL_OBJ_BATCH : REPL_OBJ_BUCKET;
    const uint8_t *p = data;
    size_t n = size;
    if (how & 2) {                               /* the input is the content */
        uLongf z = sizeof(obj) - OBJ_HDR;
        memcpy(obj, "KRO1", 4);
        ctl_put16(obj + 4, type);
        obj[6] = how >> 2 & 1;
        obj[7] = 0;
        if (obj[6]) MUST(compress2(obj + OBJ_HDR, &z, data, (uLong)size, 1) == Z_OK);
        else memcpy(obj + OBJ_HDR, data, z = size);
        p = obj;
        n = OBJ_HDR + z;
    }
    const size_t chunk = PART[how >> 3 & 3], cap = CAP[(how >> 5) % 5];
    if (type == REPL_OBJ_BUCKET) {
        const long l = content(type, p, n, CHUNK, 65536, a);
        MUST(!(how & 2) || (l == (long)size && memcmp(a, data, size) == 0));
        if (chunk == 1 && n < OBJ_HDR) return 0;
        const long m = content(type, p, n, chunk < OBJ_HDR ? OBJ_HDR : chunk, cap, b);      /* (the header is in the first chunk) */
        MUST(l == m && (l <= 0 || memcmp(a, b, (size_t)l) == 0));
        return 0;
    }
    MUST(ctl_hash1(C, data, size, id) == CTL_OK);
    const long l = zones(p, n, CHUNK, 65536, id, a, &x), m = zones(p, n, chunk < OBJ_HDR ? OBJ_HDR : chunk, cap, id, b, &y);
    MUST(x == y && (l < 0) == (m < 0));
    if (l > 0) MUST(l == m && memcmp(a, b, (size_t)l) == 0);
    id[0] ^= 1;
    MUST(zones(p, n, CHUNK, 65536, id, a, &x) < 0 || l > (long)OUT - 400 - 65536);           /* the id of something else */
    return 0;
}

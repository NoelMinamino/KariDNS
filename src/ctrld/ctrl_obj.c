/*
 * ctrl_obj.c - the objects of docs/kdctl1-spec.md 13.5, read.  See ctrl_obj.h.
 */
#include <stdlib.h>

#include "ctrl_obj.h"

#define TAIL_LEN 60                              /* behind the length 0: state (1), reserved (3), size (8), content id (48) */

bool obj_start(obj_in_t *o, uint16_t type, uint32_t chunk) {
    memset(o, 0, sizeof(*o));
    o->type = type;
    o->cap = chunk;
    return (o->in = malloc(chunk)) != NULL;
}

void obj_free(obj_in_t *o) {
    if (o->packed) inflateEnd(&o->z);
    free(o->in);
    memset(o, 0, sizeof(*o));
}

bool obj_give(obj_in_t *o, uint64_t off, const uint8_t *p, size_t n, uint64_t total) {
    if (off != o->have || n > o->cap) return false;
    memcpy(o->in, p, n);
    o->len = (uint32_t)n;
    o->at = 0;
    o->have += n;
    o->total = total;
    return true;
}

static int bad(obj_in_t *o) {
    o->bad = true;
    return OBJ_BAD;
}

/* The header.  It is in the first chunk: there is none shorter than 16 KiB but the last one */
static bool open_ok(obj_in_t *o) {
    const uint8_t *const h = o->in;
    if (o->len < OBJ_HDR || memcmp(h, "KRO1", 4) != 0 || ctl_get16(h + 4) != o->type || h[6] > 1 || h[7] != 0) return false;
    o->open = true;
    o->at = OBJ_HDR;
    if (h[6] == 0) return true;
    return o->packed = inflateInit(&o->z) == Z_OK;
}

int obj_pull(obj_in_t *o, uint8_t *out, size_t cap) {
    if (o->bad) return OBJ_BAD;
    if (cap > INT32_MAX) cap = INT32_MAX;
    if (!o->open) {
        if (o->have == 0) return OBJ_DRY;
        if (!open_ok(o)) return bad(o);
    }
    const bool last = o->have == o->total;
    if (!o->packed) {
        const size_t left = o->len - o->at, n = left < cap ? left : cap;
        if (n == 0) return last ? OBJ_END : OBJ_DRY;
        memcpy(out, o->in + o->at, n);
        o->at += (uint32_t)n;
        return (int)n;
    }
    if (!o->over) {
        o->z.next_in = o->in + o->at;
        o->z.avail_in = o->len - o->at;
        o->z.next_out = out;
        o->z.avail_out = (uInt)cap;
        const int r = inflate(&o->z, Z_NO_FLUSH);
        o->at = o->len - o->z.avail_in;
        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR) return bad(o);
        o->over = r == Z_STREAM_END;
        const size_t n = cap - o->z.avail_out;
        if (n) return (int)n;
        if (!o->over) return last && o->at == o->len ? bad(o) : OBJ_DRY;       /* it is cut off */
    }
    return last && o->at == o->len ? OBJ_END : bad(o);                   /* something behind the end */
}

/* --- a batch ---------------------------------------------------------------------------------------------------------------------------------- */

bool batch_start(batch_in_t *b, ctl_crypto_t *c, uint32_t chunk) {
    memset(b, 0, sizeof(*b));
    return obj_start(&b->in, REPL_OBJ_BATCH, chunk) && (b->id = ctl_hasher_new(c)) != NULL;
}

void batch_free(batch_in_t *b) {
    obj_free(&b->in);
    ctl_hasher_final(b->id, NULL);
    memset(b, 0, sizeof(*b));
}

/* obj_pull(), and what comes goes into the id */
static int pull(batch_in_t *b, uint8_t *out, size_t cap) {
    const int n = obj_pull(&b->in, out, cap);
    return n > 0 && ctl_hasher_add(b->id, out, (size_t)n) != CTL_OK ? bad(&b->in) : n;
}

/* Until b->b has `want` octets: 1, or what obj_pull() says.  want <= sizeof(b->b) */
static int whole(batch_in_t *b, size_t want) {
    while (b->n < want) {
        const int n = pull(b, b->b + b->n, want - b->n);
        if (n <= 0) return n;
        b->n += (size_t)n;
    }
    return 1;
}

/* A name is read label by label: its length is known only at its end */
static int name(batch_in_t *b) {
    for (size_t at = 0;;) {
        const int r = whole(b, at + 1);
        if (r <= 0) return r;
        const size_t l = b->b[at];
        if (l == 0) return ctl_zone_name_ok(b->b, at + 1) ? 1 : bad(&b->in);
        if (l > 63 || at + 1 + l >= 255) return bad(&b->in);
        at += 1 + l;
    }
}

static int batch_over(batch_in_t *b, const uint8_t *want) {
    uint8_t id[CTL_HASH_LEN];
    const int r = ctl_hasher_final(b->id, id);
    b->id = NULL;
    if (r == CTL_OK && memcmp(id, want, sizeof(id)) == 0) return BATCH_END;
    return bad(&b->in);
}

int batch_next(batch_in_t *b, uint8_t *out, size_t cap, size_t *n, const uint8_t want[CTL_HASH_LEN]) {
    int r;
    if (b->in.bad) return BATCH_BAD;
    for (;;) switch (b->at) {
        case AT_NAME:
            if (!b->id) return BATCH_END;
            r = name(b);
            if (r == OBJ_END) return b->n ? bad(&b->in) : batch_over(b, want);      /* between two zones, and nowhere else */
            if (r <= 0) return r;
            b->left = (uint32_t)b->n;            /* (of the name, until the next step) */
            b->at = AT_KIND;
            break;
        case AT_KIND:
            r = whole(b, b->left + 4);
            if (r <= 0) return r == OBJ_END ? bad(&b->in) : r;
            if (b->b[b->left] > 1 || !ctl_is_zero(b->b + b->left + 1, 3)) return bad(&b->in);
            b->kind = b->b[b->left];
            *n = b->left;
            b->n = 0;
            b->size = 0;
            b->at = AT_LENGTH;
            return BATCH_ZONE;
        case AT_LENGTH:
            r = whole(b, 4);
            if (r <= 0) return r == OBJ_END ? bad(&b->in) : r;
            b->left = ctl_get32(b->b);
            b->n = 0;
            if (b->kind && b->left > REPL_DIFF_MAX - b->size) return bad(&b->in);        /* (never more than that: size stays below it) */
            b->at = b->left ? AT_PIECE : AT_TAIL;
            break;
        case AT_PIECE:
            r = pull(b, out, b->left < cap ? b->left : cap);
            if (r <= 0) return r == OBJ_END ? bad(&b->in) : r;
            b->left -= (uint32_t)r;
            b->size += (uint32_t)r;
            *n = (size_t)r;
            if (b->left == 0) b->at = AT_LENGTH;
            return BATCH_DATA;
        default:
            r = whole(b, TAIL_LEN);
            if (r <= 0) return r == OBJ_END ? bad(&b->in) : r;
            if (b->b[0] > 1 || !ctl_is_zero(b->b + 1, 3)) return bad(&b->in);
            b->n = 0;                            /* (the octets stay until the next call) */
            b->at = AT_NAME;
            return BATCH_TAIL;
    }
}

bool batch_tail(const batch_in_t *b, const uint8_t **id) {
    *id = b->b + 12;
    return b->b[0] == 0 && ctl_get64(b->b + 4) == b->size;
}

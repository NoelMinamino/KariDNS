/*
 * ctl_bulk.c - transfer of one object on a bulk stream (docs/kdctl1-spec.md 13).  See ctl_bulk.h.
 */
#include <stdlib.h>

#include "ctl_bulk.h"

static const char CHUNK_LABEL[] = "KDCTL-v1 chunk", ROOT_LABEL[] = "KDCTL-v1 root";
#define PIECE 4096
#define HASHES_PER_PUMP 4                        /* chunks read back in one call, so that the event loop never waits long */

static uint64_t count_of(const ctl_bulk_desc_t *d) { return (d->total_len + d->chunk_size - 1) / d->chunk_size; }

static uint32_t len_of(const ctl_bulk_desc_t *d, uint64_t index) {
    const uint64_t left = d->total_len - index * d->chunk_size;
    return left < d->chunk_size ? (uint32_t)left : d->chunk_size;
}

int ctl_bulk_chunk_hash(ctl_crypto_t *c, uint64_t index, const uint8_t *p, size_t n, uint8_t out[CTL_HASH_LEN]) {
    uint8_t i[8];
    ctl_put64(i, index);
    const ctl_iov_t v[] = { { CHUNK_LABEL, sizeof(CHUNK_LABEL) - 1 }, { i, 8 }, { p, n } };
    return ctl_hash(c, v, 3, out);
}

/* the hash of a chunk that is read from the object, whose bytes also go into `whole`.  CTL_ERR_AGAIN: a part of it is in t, and the same call goes on there */
static int hash_stored(ctl_crypto_t *c, const ctl_bulk_io_t *io, const ctl_bulk_desc_t *d, uint64_t index, ctl_hasher_t *whole, ctl_bulk_part_t *t, uint8_t out[CTL_HASH_LEN]) {
    uint8_t p[PIECE], i[8];
    bool ok = true;
    if (!t->h) {
        ctl_put64(i, index);
        *t = (ctl_bulk_part_t){ .h = ctl_hasher_new(c), .index = index };
        ok = t->h && ctl_hasher_add(t->h, CHUNK_LABEL, sizeof(CHUNK_LABEL) - 1) == CTL_OK && ctl_hasher_add(t->h, i, 8) == CTL_OK;
    }
    const uint32_t len = len_of(d, index);
    while (ok && t->off < len) {
        const uint32_t n = len - t->off < PIECE ? len - t->off : PIECE;
        const int got = io->read(io->arg, index * d->chunk_size + t->off, p, n);
        if (got == CTL_ERR_AGAIN) return got;
        ok = got == CTL_OK && ctl_hasher_add(t->h, p, n) == CTL_OK && (!whole || ctl_hasher_add(whole, p, n) == CTL_OK);
        t->off += n;
    }
    const int r = ctl_hasher_final(t->h, ok ? out : NULL);
    t->h = NULL;
    return ok ? r : CTL_ERR;
}

/* what the object said, with the time that it has said AGAIN: CTL_ERR_LIMIT when that is too long */
static int patience(ctl_bulk_t *b, uint64_t mono, bool some, int r) {
    if (r != CTL_ERR_AGAIN || some) b->idle_since = 0;
    if (r != CTL_ERR_AGAIN) return r;
    if (!b->idle_since) b->idle_since = mono ? mono : 1;
    return mono >= b->idle_since && mono - b->idle_since >= CTL_BULK_IDLE ? CTL_ERR_LIMIT : r;
}

static int hash_one(ctl_bulk_t *b, uint64_t mono, uint64_t index, uint8_t out[CTL_HASH_LEN]) {
    const uint32_t from = b->part.h ? b->part.off : 0;
    const int r = hash_stored(b->c, &b->io, &b->d, index, b->h_object, &b->part, out);
    return patience(b, mono, b->part.off > from, r);
}

int ctl_bulk_describe(ctl_crypto_t *c, const ctl_bulk_io_t *io, ctl_bulk_desc_t *d) {
    if (!ctl_chunk_size_ok(d->chunk_size) || d->total_len > CTL_BULK_TOTAL_MAX) return CTL_ERR;
    ctl_hasher_t *o = ctl_hasher_new(c), *r = ctl_hasher_new(c);
    bool ok = o && r && ctl_hasher_add(r, ROOT_LABEL, sizeof(ROOT_LABEL) - 1) == CTL_OK;
    ctl_bulk_part_t part = { .h = NULL };
    for (uint64_t i = 0; ok && i < count_of(d); i++) {
        uint8_t h[CTL_HASH_LEN];
        ok = hash_stored(c, io, d, i, o, &part, h) == CTL_OK && ctl_hasher_add(r, h, sizeof(h)) == CTL_OK;
    }
    ctl_hasher_final(part.h, NULL);
    d->hash_alg = CTL_BULK_HASH_SHA384;
    const int a = ctl_hasher_final(o, ok ? d->object_hash : NULL), b = ctl_hasher_final(r, ok ? d->chunk_root : NULL);
    return ok && a == CTL_OK && b == CTL_OK ? CTL_OK : CTL_ERR;
}

int ctl_bulk_sum_start(ctl_bulk_sum_t *s, ctl_crypto_t *c, uint32_t chunk) {
    *s = (ctl_bulk_sum_t){ .c = c, .whole = ctl_hasher_new(c), .root = ctl_hasher_new(c), .chunk = chunk };
    return s->whole && s->root && ctl_chunk_size_ok(chunk) && ctl_hasher_add(s->root, ROOT_LABEL, sizeof(ROOT_LABEL) - 1) == CTL_OK ? CTL_OK : CTL_ERR;
}

/* the chunk is full, or the object ends: its hash goes into the root */
static int sum_chunk(ctl_bulk_sum_t *s) {
    uint8_t h[CTL_HASH_LEN];
    const int r = ctl_hasher_final(s->part, h);
    s->part = NULL;
    return r == CTL_OK ? ctl_hasher_add(s->root, h, sizeof(h)) : r;
}

int ctl_bulk_sum_add(ctl_bulk_sum_t *s, const uint8_t *p, size_t n) {
    if (ctl_hasher_add(s->whole, p, n) != CTL_OK) return CTL_ERR;
    while (n) {
        const uint32_t at = (uint32_t)(s->len % s->chunk);
        const size_t k = n < s->chunk - at ? n : s->chunk - at;
        if (at == 0) {
            uint8_t i[8];
            ctl_put64(i, s->len / s->chunk);
            s->part = ctl_hasher_new(s->c);
            if (!s->part || ctl_hasher_add(s->part, CHUNK_LABEL, sizeof(CHUNK_LABEL) - 1) != CTL_OK || ctl_hasher_add(s->part, i, 8) != CTL_OK) return CTL_ERR;
        }
        if (ctl_hasher_add(s->part, p, k) != CTL_OK) return CTL_ERR;
        s->len += k;
        p += k;
        n -= k;
        if (at + k == s->chunk && sum_chunk(s) != CTL_OK) return CTL_ERR;
    }
    return CTL_OK;
}

int ctl_bulk_sum_end(ctl_bulk_sum_t *s, ctl_bulk_desc_t *d) {
    bool ok = d != NULL;
    if (ok && s->part) ok = sum_chunk(s) == CTL_OK;
    ctl_hasher_final(s->part, NULL);
    const int a = ctl_hasher_final(s->whole, ok ? d->object_hash : NULL), b = ctl_hasher_final(s->root, ok ? d->chunk_root : NULL);
    if (ok) {
        d->hash_alg = CTL_BULK_HASH_SHA384;
        d->chunk_size = s->chunk;
        d->total_len = s->len;
    }
    memset(s, 0, sizeof(*s));
    return ok && a == CTL_OK && b == CTL_OK ? CTL_OK : CTL_ERR;
}

uint64_t ctl_bulk_resume_at(const ctl_bulk_desc_t *put, const ctl_bulk_desc_t *kept, uint64_t have) {
    const bool same = put->chunk_size == kept->chunk_size && put->total_len == kept->total_len && memcmp(put->object_id, kept->object_id, CTL_HASH_LEN) == 0
                      && memcmp(put->object_hash, kept->object_hash, CTL_HASH_LEN) == 0 && memcmp(put->chunk_root, kept->chunk_root, CTL_HASH_LEN) == 0;
    return same && have <= count_of(put) ? have : 0;
}

/* --- messages ------------------------------------------------------------------------------------------------------------------------------ */

/* a whole control message at the start of the stream: 1, 0 not yet, CTL_ERR.  *total is what to consume. */
static int control(const ctl_stream_t *s, ctl_bulk_msg_t *m, uint32_t *total) {
    uint8_t type;
    uint32_t len;
    if (s->rx_ready < CTL_BULK_MSG_HDR) return 0;
    const uint8_t *p = ctl_stream_data(s);
    if (ctl_bulk_hdr_get(p, &type, &len) != CTL_OK || type == CTL_B_CHUNK) return CTL_ERR;
    if (s->rx_ready < CTL_BULK_MSG_HDR + len) return 0;
    *total = CTL_BULK_MSG_HDR + len;
    return ctl_bulk_body_get(type, p + CTL_BULK_MSG_HDR, len, m) == CTL_OK ? 1 : CTL_ERR;
}

static void consumed(ctl_conn_t *c, ctl_stream_t *s, uint32_t n) {       /* a control message opens the window at once (11.5) */
    ctl_stream_consume(c, s, n);
    ctl_stream_announce(c, s, true);
}

int ctl_bulk_first(ctl_conn_t *c, ctl_stream_t *s, uint8_t *type, ctl_bulk_desc_t *d) {
    ctl_bulk_msg_t m;
    uint32_t n;
    const int r = control(s, &m, &n);
    if (r != 1) return r < 0 || ctl_stream_ended(s) ? CTL_ERR : 0;
    if (m.type != CTL_B_GET && m.type != CTL_B_PUT) return CTL_ERR;
    *type = m.type;
    *d = m.u.desc;
    if (!ctl_chunk_size_ok(d->chunk_size) || d->total_len > CTL_BULK_TOTAL_MAX || (m.type == CTL_B_PUT && d->hash_alg != CTL_BULK_HASH_SHA384)) return CTL_ERR;
    consumed(c, s, n);
    return 1;
}

void ctl_bulk_refuse(ctl_conn_t *c, ctl_stream_t *s, uint64_t mono, uint8_t type, uint16_t status, uint32_t chunk_size) {
    uint8_t m[CTL_BULK_MSG_HDR + 16];
    const ctl_bulk_desc_t a = { .status = status, .chunk_size = status == CTL_ST_TOO_LARGE ? chunk_size : 0 };
    const size_t n = type == CTL_B_GET ? ctl_bulk_put_end(m, CTL_END_ABORTED, status, 0) : ctl_bulk_put_desc(m, CTL_B_ACCEPT, &a);
    if (ctl_stream_reserve(c, s, CTL_POOL_SMALL) != CTL_OK || ctl_stream_write(c, s, mono, m, n, true) != CTL_OK) ctl_stream_reset(c, s, status);
}

/* --- ends ---------------------------------------------------------------------------------------------------------------------------------- */

static void finish(ctl_bulk_t *b, ctl_bulk_result_t result, uint16_t status) {
    b->result = result;
    b->status = status;
    b->fin_pending = true;
}

/* the transfer ends without a message: a reset in both directions */
static void broken(ctl_bulk_t *b, ctl_stream_t *s, uint16_t status) {
    b->result = CTL_BULK_ABORTED;
    b->status = status;
    b->fin_pending = false;
    ctl_stream_reset(b->conn, s, status);
    ctl_stream_stop(b->conn, s, status);
    ctl_stream_sweep(b->conn, s);
}

static ctl_bulk_chunk_t *again_find(ctl_bulk_t *b, uint64_t index) {
    for (unsigned i = 0; i < b->nagain; i++) if (b->again[i].index == index) return &b->again[i];
    return NULL;
}

static ctl_bulk_chunk_t *again_add(ctl_bulk_t *b, uint64_t index) {
    if (!b->again) b->again = calloc(CTL_BULK_REPEATED, sizeof(*b->again));
    if (!b->again || b->nagain == CTL_BULK_REPEATED) return NULL;
    ctl_bulk_chunk_t *k = &b->again[b->nagain++];
    *k = (ctl_bulk_chunk_t){ .index = index };
    return k;
}

/* --- sender --------------------------------------------------------------------------------------------------------------------------------- */

static void send_end(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono, uint8_t end, uint16_t status) {
    uint8_t m[CTL_BULK_MSG_HDR + 12];
    ctl_stream_write(b->conn, s, mono, m, ctl_bulk_put_end(m, end, status, b->next), false);
}

static void send_abort(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono, uint16_t status) {
    if (b->out || ctl_stream_room(s) < CTL_BULK_MSG_HDR + 12) {          /* in the middle of a chunk no message can start */
        broken(b, s, status);
        return;
    }
    send_end(b, s, mono, CTL_END_ABORTED, status);
    finish(b, CTL_BULK_ABORTED, status);
}

/* the limits of 13.3: false ends the transfer */
static bool nacked(ctl_bulk_t *b, const ctl_bulk_msg_t *m) {
    for (unsigned i = 0; i < m->u.nack.n; i++) {
        const uint64_t index = ctl_get64(m->u.nack.idx + 8 * i);
        if (index < b->d.start_chunk || index >= b->next) return false;  /* never sent */
        ctl_bulk_chunk_t *k = again_find(b, index);
        if (!k) k = again_add(b, index);
        if (!k || k->asked || k->tries == CTL_BULK_REPEATS || b->waiting + len_of(&b->d, index) > CTL_BULK_WAITING) return false;
        k->asked = true;
        k->tries++;
        b->waiting += len_of(&b->d, index);
    }
    return true;
}

static void send_header(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint8_t m[CTL_BULK_MSG_HDR + 160];
    ctl_stream_write(b->conn, s, mono, m, ctl_bulk_put_desc(m, CTL_B_HEADER, &b->d), false);
    b->next = b->d.start_chunk;
    b->started = true;
}

/* one message of the receiver; false: it has no place here */
static bool sender_control(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono, const ctl_bulk_msg_t *m) {
    if (m->type == CTL_B_EXT) return true;                               /* no type is known in v1 (13.2) */
    if (m->type == CTL_B_ACCEPT && !b->started) {
        if (m->u.desc.status != CTL_ST_OK) {
            b->accept_chunk = m->u.desc.chunk_size;
            finish(b, CTL_BULK_ABORTED, m->u.desc.status);
            return true;
        }
        if (m->u.desc.start_chunk > b->chunks || ctl_rand(b->d.transfer_id, 16) != CTL_OK) return false;
        b->d.start_chunk = m->u.desc.start_chunk;
        send_header(b, s, mono);
        return true;
    }
    if (m->type == CTL_B_NACK && b->started) {
        if (!nacked(b, m)) send_abort(b, s, mono, CTL_ST_FAILED);
        return true;
    }
    if (m->type != CTL_B_DONE || !b->started || (!b->complete && m->u.done.status == CTL_ST_OK)) return false;
    const bool same = memcmp(m->u.done.hash, b->d.object_hash, CTL_HASH_LEN) == 0;
    if (m->u.done.status == CTL_ST_OK && same) finish(b, CTL_BULK_COMPLETE, CTL_ST_OK);
    else if (b->out) broken(b, s, m->u.done.status ? m->u.done.status : CTL_ST_FAILED);
    else finish(b, CTL_BULK_ABORTED, m->u.done.status ? m->u.done.status : CTL_ST_FAILED);
    return true;
}

static void sender_input(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    while (b->result == CTL_BULK_RUNNING) {
        ctl_bulk_msg_t m;
        uint32_t n;
        const int r = control(s, &m, &n);
        if (r == 0) {
            if (ctl_stream_ended(s)) broken(b, s, CTL_ST_FAILED);        /* FIN before BULK_DONE */
            return;
        }
        if (r < 0 || !sender_control(b, s, mono, &m)) {
            broken(b, s, CTL_ST_BAD_REQUEST);
            return;
        }
        if (b->result == CTL_BULK_RUNNING || b->fin_pending) consumed(b->conn, s, n);
    }
}

/* the next chunk to go out: the one whose hash has been begun, or one that was asked for again, comes first */
static bool next_chunk(ctl_bulk_t *b) {
    if (b->part.h) {
        b->out_index = b->part.index;
        return true;
    }
    for (unsigned i = 0; i < b->nagain; i++) {
        if (!b->again[i].asked) continue;
        b->out_index = b->again[i].index;
        return true;
    }
    b->out_index = b->next;
    return b->next < b->chunks;
}

/* at a chunk boundary: the head of the next chunk, or an end; false: nothing more to do now */
static bool send_next(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint8_t p[CTL_BULK_MSG_HDR + CTL_BULK_CHUNK_HDR];
    if (ctl_stream_room(s) < sizeof(p)) return false;
    if (b->stop && !b->complete) {
        send_end(b, s, mono, CTL_END_PARTIAL, CTL_ST_OK);
        b->resume = b->next;
        finish(b, CTL_BULK_PARTIAL, CTL_ST_OK);
        return false;
    }
    if (!next_chunk(b)) {
        if (!b->complete) send_end(b, s, mono, CTL_END_COMPLETE, CTL_ST_OK);
        b->complete = true;                                              /* and ready for NACKs until BULK_DONE */
        return false;
    }
    b->out_len = len_of(&b->d, b->out_index);
    b->out_off = 0;
    ctl_bulk_hdr_put(p, CTL_B_CHUNK, CTL_BULK_CHUNK_HDR + b->out_len);
    ctl_put64(p + CTL_BULK_MSG_HDR, b->out_index);
    const int got = hash_one(b, mono, b->out_index, p + CTL_BULK_MSG_HDR + 8);
    if (got == CTL_ERR_AGAIN) return false;
    if (got == CTL_ERR_LIMIT && !b->complete) {
        b->stop = true;                                                  /* nothing of this chunk has been sent: a planned stop */
        return send_next(b, s, mono);
    }
    if (got != CTL_OK) {
        send_abort(b, s, mono, got == CTL_ERR_LIMIT ? CTL_ST_BUSY : CTL_ST_FAILED);
        return false;
    }
    ctl_stream_write(b->conn, s, mono, p, sizeof(p), false);
    b->out = true;
    return true;
}

static void sender_output(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint8_t p[PIECE];
    while (b->result == CTL_BULK_RUNNING && b->started) {
        if (!b->out && !send_next(b, s, mono)) return;
        const uint32_t n = b->out_len - b->out_off < PIECE ? b->out_len - b->out_off : PIECE;
        if (ctl_stream_room(s) < n) ctl_stream_more(b->conn, s);
        if (ctl_stream_room(s) < n) return;
        const int got = patience(b, mono, false, b->io.read(b->io.arg, b->out_index * b->d.chunk_size + b->out_off, p, n));
        if (got == CTL_ERR_AGAIN) return;
        if (got != CTL_OK) {
            broken(b, s, got == CTL_ERR_LIMIT ? CTL_ST_BUSY : CTL_ST_FAILED);
            return;
        }
        ctl_stream_write(b->conn, s, mono, p, n, false);
        b->out_off += n;
        if (b->out_off < b->out_len) continue;
        b->out = false;
        ctl_bulk_chunk_t *k = again_find(b, b->out_index);
        if (k) {                                                         /* only a chunk that was sent before can be in this list */
            k->asked = false;
            b->waiting -= b->out_len;
        } else {
            b->next++;
        }
    }
}

/* --- receiver ------------------------------------------------------------------------------------------------------------------------------- */

static uint64_t first_missing(const ctl_bulk_t *b) {
    if (!b->started) return b->d.start_chunk;
    uint64_t m = b->next;
    for (unsigned i = 0; i < b->nagain; i++) if (b->again[i].index < m) m = b->again[i].index;
    if (b->held && ctl_get64(b->buf) < m) m = ctl_get64(b->buf);
    return m;
}

uint64_t ctl_bulk_resume(const ctl_bulk_t *b) { return b->sender ? 0 : first_missing(b); }

/* BULK_DONE */
static void send_done(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono, uint16_t status, const uint8_t *hash) {
    static const uint8_t NONE[CTL_HASH_LEN];
    uint8_t m[CTL_BULK_MSG_HDR + 50];
    b->resume = first_missing(b);
    if (ctl_stream_room(s) < sizeof(m)) {
        broken(b, s, status ? status : CTL_ST_BUSY);
        return;
    }
    ctl_stream_write(b->conn, s, mono, m, ctl_bulk_put_done(m, status, hash ? hash : NONE), false);
    finish(b, status == CTL_ST_OK ? CTL_BULK_COMPLETE : CTL_BULK_ABORTED, status);
}

/* the running hashes over the chunks from 0 on, in order; `fresh` is the content of chunk b->hashed when it is still in the buffer */
static int hash_on(ctl_bulk_t *b, uint64_t mono, const uint8_t *fresh, const uint8_t *fresh_hash) {
    const uint64_t to = first_missing(b);
    for (int i = 0; b->hashed < to && i < HASHES_PER_PUMP; i++) {
        uint8_t h[CTL_HASH_LEN];
        if (fresh) {
            memcpy(h, fresh_hash, sizeof(h));
            if (ctl_hasher_add(b->h_object, fresh, len_of(&b->d, b->hashed)) != CTL_OK) return CTL_ERR;
            fresh = NULL;
        } else {
            const int got = hash_one(b, mono, b->hashed, h);
            if (got != CTL_OK) return got;
        }
        if (ctl_hasher_add(b->h_root, h, sizeof(h)) != CTL_OK) return CTL_ERR;
        b->hashed++;
    }
    return CTL_OK;
}

/* kept chunks (13.4): a few per call, and neither side takes the time for a stall */
static int hash_kept(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    const uint64_t before = b->hashed;
    const int got = hash_on(b, mono, NULL, NULL);
    if (got != CTL_OK && got != CTL_ERR_AGAIN) return got;
    const bool more = b->hashed < first_missing(b);
    s->work = more && got == CTL_OK;
    if (b->hashed > before) s->progress = mono;
    if (more && mono >= b->alive_at) {
        ctl_stream_alive(b->conn, s);
        b->alive_at = mono + CTL_BULK_ALIVE;
    }
    return CTL_OK;
}

static void check_object(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint8_t o[CTL_HASH_LEN], r[CTL_HASH_LEN];
    if (ctl_stream_room(s) < CTL_BULK_MSG_HDR + 50) return;              /* earlier NACKs are not acknowledged yet */
    const int a = ctl_hasher_final(b->h_object, o), z = ctl_hasher_final(b->h_root, r);
    b->h_object = b->h_root = NULL;
    const bool ok = a == CTL_OK && z == CTL_OK && memcmp(o, b->d.object_hash, sizeof(o)) == 0 && memcmp(r, b->d.chunk_root, sizeof(r)) == 0;
    send_done(b, s, mono, ok ? CTL_ST_OK : CTL_ST_FAILED, a == CTL_OK ? o : NULL);
    if (!ok) b->resume = 0;                                              /* one of the pieces is wrong, and nobody knows which */
}

/* every chunk from b->next up to `to` is missing */
static bool missing_until(ctl_bulk_t *b, uint64_t to) {
    if (to - b->next > CTL_BULK_REPEATED - b->nagain) return false;
    for (; b->next < to; b->next++) if (!again_add(b, b->next)) return false;
    return true;
}

/* The good chunk in the buffer goes to the object.  AGAIN: it stays there, and counts as missing */
static void chunk_keep(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    const uint8_t *const data = b->buf + CTL_BULK_CHUNK_HDR;
    const uint64_t i = ctl_get64(b->buf);
    int got = patience(b, mono, false, b->io.write(b->io.arg, i * b->d.chunk_size, data, b->held));
    if (got == CTL_ERR_AGAIN) return;
    if (got == CTL_OK) {
        b->held = 0;
        ctl_bulk_chunk_t *const k = again_find(b, i);
        if (k) *k = b->again[--b->nagain];
        got = hash_on(b, mono, b->hashed == i ? data : NULL, b->buf + 8);
        if (got == CTL_OK || got == CTL_ERR_AGAIN) return;
    }
    send_done(b, s, mono, got == CTL_ERR_LIMIT ? CTL_ST_BUSY : CTL_ST_FAILED, NULL);
}

static void chunk_arrived(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint8_t h[CTL_HASH_LEN];
    const uint8_t *data = b->buf + CTL_BULK_CHUNK_HDR;
    const uint32_t len = b->buf_need - CTL_BULK_CHUNK_HDR;
    const uint64_t i = ctl_get64(b->buf);
    b->buf_need = b->buf_got = 0;
    if (i >= b->chunks || len != len_of(&b->d, i)) {
        broken(b, s, CTL_ST_BAD_REQUEST);
        return;
    }
    ctl_bulk_chunk_t *k = again_find(b, i);
    if (i < b->next && !k) return;                                       /* it is here already */
    if (k && k->asked) {
        k->asked = false;
        b->waiting -= len;
    }
    if (i >= b->next) {
        if (!missing_until(b, i)) {
            send_done(b, s, mono, CTL_ST_FAILED, NULL);
            return;
        }
        b->next = i + 1;
    }
    if (ctl_bulk_chunk_hash(b->c, i, data, len, h) != CTL_OK || memcmp(h, b->buf + 8, sizeof(h)) != 0) {      /* ask_again() names it, up to three times */
        if (!k) k = again_add(b, i);
        if (!k || k->tries == CTL_BULK_REPEATS) send_done(b, s, mono, CTL_ST_FAILED, NULL);
        return;
    }
    b->held = len;
    chunk_keep(b, s, mono);
}

static void ask_again(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    uint64_t idx[CTL_BULK_NACK_MAX];
    uint8_t m[CTL_BULK_CTRL_MAX];
    unsigned n = 0;
    if (ctl_stream_room(s) < sizeof(m)) return;                          /* earlier ones are not acknowledged yet */
    for (unsigned i = 0; i < b->nagain && n < CTL_BULK_NACK_MAX; i++) {
        ctl_bulk_chunk_t *k = &b->again[i];
        const uint32_t len = len_of(&b->d, k->index);
        if (k->asked || b->waiting + len > CTL_BULK_WAITING) continue;
        k->asked = true;
        k->tries++;
        b->waiting += len;
        idx[n++] = k->index;
    }
    if (n) ctl_stream_write(b->conn, s, mono, m, ctl_bulk_put_nack(m, idx, n), false);
}

/* BULK_HEADER against what was asked for, or what BULK_PUT said */
static uint16_t header_bad(const ctl_bulk_t *b, const ctl_bulk_desc_t *h) {
    if (h->object_type != b->d.object_type || h->hash_alg != CTL_BULK_HASH_SHA384 || !ctl_chunk_size_ok(h->chunk_size)) return CTL_ST_BAD_REQUEST;
    if (h->chunk_size > b->max_chunk || h->total_len > b->total_max || h->total_len > CTL_BULK_TOTAL_MAX) return CTL_ST_TOO_LARGE;
    if (b->resumed && (h->chunk_size != b->d.chunk_size || h->total_len != b->d.total_len || memcmp(h->object_hash, b->d.object_hash, CTL_HASH_LEN) != 0
                       || memcmp(h->chunk_root, b->d.chunk_root, CTL_HASH_LEN) != 0)) return CTL_ST_PRECONDITION;      /* another object: again, from 0 */
    if (h->start_chunk != b->d.start_chunk || h->start_chunk > count_of(h)) return CTL_ST_BAD_REQUEST;
    return CTL_ST_OK;
}

static void receiver_control(ctl_bulk_t *b, ctl_stream_t *s, const ctl_bulk_msg_t *m) {
    if (m->type == CTL_B_EXT) return;
    if (m->type == CTL_B_HEADER && !b->started) {
        const uint16_t bad = header_bad(b, &m->u.desc);
        if (bad != CTL_ST_OK) {
            broken(b, s, bad);
            return;
        }
        uint8_t id[CTL_HASH_LEN];
        memcpy(id, b->d.object_id, sizeof(id));
        b->d = m->u.desc;
        memcpy(b->d.object_id, id, sizeof(id));
        b->chunks = count_of(&b->d);
        b->next = b->d.start_chunk;
        b->started = true;
        return;
    }
    if (m->type != CTL_B_END || (!b->started && m->u.end.end != CTL_END_ABORTED)) {
        broken(b, s, CTL_ST_BAD_REQUEST);
        return;
    }
    if (m->u.end.end == CTL_END_COMPLETE) {
        const bool ok = !b->complete && m->u.end.next_chunk == b->chunks && missing_until(b, b->chunks);
        b->complete = true;
        if (!ok) broken(b, s, CTL_ST_FAILED);
        return;
    }
    b->resume = first_missing(b);
    if (m->u.end.end == CTL_END_PARTIAL) finish(b, CTL_BULK_PARTIAL, CTL_ST_OK);
    else finish(b, CTL_BULK_ABORTED, m->u.end.status ? m->u.end.status : CTL_ST_FAILED);
}

/* the next message, or the next bytes of a chunk; false: nothing that can be used is here */
static bool receive_some(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    if (b->held) return false;
    if (b->buf_need) {                                                   /* what is here leaves the window at once (13.3) */
        const uint32_t want = b->buf_need - b->buf_got, n = want < s->rx_ready ? want : s->rx_ready;
        if (n == 0) return false;
        memcpy(b->buf + b->buf_got, ctl_stream_data(s), n);
        b->buf_got += n;
        ctl_stream_consume(b->conn, s, n);
        if (b->buf_got == b->buf_need) chunk_arrived(b, s, mono);
        return true;
    }
    if (s->rx_ready < CTL_BULK_MSG_HDR) return false;
    uint8_t type;
    uint32_t len;
    ctl_bulk_msg_t m;
    if (ctl_bulk_hdr_get(ctl_stream_data(s), &type, &len) == CTL_OK && type == CTL_B_CHUNK) {
        if (!b->started || len > CTL_BULK_CHUNK_HDR + b->d.chunk_size) {
            broken(b, s, CTL_ST_BAD_REQUEST);
            return false;
        }
        b->buf_need = len;
        ctl_stream_consume(b->conn, s, CTL_BULK_MSG_HDR);
        return true;
    }
    const int r = control(s, &m, &len);
    if (r == 0) return false;
    if (r < 0) {
        broken(b, s, CTL_ST_BAD_REQUEST);
        return false;
    }
    receiver_control(b, s, &m);
    if (b->result == CTL_BULK_RUNNING || b->fin_pending) consumed(b->conn, s, len);
    return true;
}

/* When half of the window is used up in less than two round trips, the window is what limits the sender: twice as much, if the pool has it (11.5).  On a short path this never happens at
 * the rates of bulk-rate-limit, and the memory stays as it is. */
static void widen(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    if (s->rx_base - b->half_base < s->rx_win / 2) return;
    if (b->half_at && b->conn->cc.have_rtt && mono - b->half_at < 2 * b->conn->cc.min_rtt && s->rx_extra < CTL_BULK_WINDOW_MAX) (void)ctl_stream_window(b->conn, s, s->rx_extra * 2);
    b->half_base = s->rx_base;
    b->half_at = mono;
}

static void receiver_input(ctl_bulk_t *b, ctl_stream_t *s, uint64_t mono) {
    if (b->held) chunk_keep(b, s, mono);
    while (b->result == CTL_BULK_RUNNING && receive_some(b, s, mono)) widen(b, s, mono);
    if (b->result != CTL_BULK_RUNNING || b->held || !ctl_stream_ended(s)) return;
    b->resume = first_missing(b);                                        /* FIN without BULK_END counts as ABORTED (13.3) */
    finish(b, CTL_BULK_ABORTED, CTL_ST_FAILED);
}

/* --- both ------------------------------------------------------------------------------------------------------------------------------------- */

ctl_bulk_result_t ctl_bulk_pump(ctl_bulk_t *b, uint64_t mono) {
    ctl_stream_t *s = ctl_stream_find(b->conn, b->stream);
    if (!s || s->rx_reset || s->reset || s->discard) {                   /* the other side, a timeout, or the end of the session */
        if (b->result == CTL_BULK_RUNNING) {
            b->status = s && s->rx_reset ? s->rx_code : s && s->reset ? s->reset_code : CTL_ST_FAILED;
            b->resume = ctl_bulk_resume(b);
            b->result = CTL_BULK_ABORTED;
        }
        if (s) {
            s->work = false;
            s->rx_told = true;
            ctl_stream_reset(b->conn, s, b->status);
            ctl_stream_stop(b->conn, s, b->status);                      /* (also when only this side's direction was ended: what still comes would keep the stream open) */
            ctl_stream_sweep(b->conn, s);
        }
        return b->result;
    }
    if (b->sender) {
        sender_input(b, s, mono);
        sender_output(b, s, mono);
    } else {
        receiver_input(b, s, mono);
        if (b->result == CTL_BULK_RUNNING && b->started) {
            const int got = hash_kept(b, s, mono);
            if (got != CTL_OK) send_done(b, s, mono, got == CTL_ERR_LIMIT ? CTL_ST_BUSY : CTL_ST_FAILED, NULL);
            else if (b->nagain && !b->held) ask_again(b, s, mono);
            else if (b->complete && b->hashed == b->chunks) check_object(b, s, mono);
        }
    }
    if (b->result == CTL_BULK_RUNNING) return b->result;
    s->work = false;
    s->rx_told = true;
    if (b->fin_pending) {
        b->fin_pending = false;
        ctl_stream_write(b->conn, s, mono, NULL, 0, true);
        if (b->result == CTL_BULK_ABORTED && !ctl_stream_ended(s)) ctl_stream_stop(b->conn, s, b->status);      /* nothing more is wanted */
    }
    if (s->used && !s->discard) ctl_stream_consume(b->conn, s, s->rx_ready);
    ctl_stream_sweep(b->conn, s);
    return b->result;
}

static void setup(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, bool sender, const ctl_bulk_desc_t *d, const ctl_bulk_io_t *io) {
    memset(b, 0, sizeof(*b));
    b->c = c;
    b->conn = conn;
    b->sender = sender;
    b->d = *d;
    b->io = *io;
}

static bool send_ok(const ctl_bulk_desc_t *d) { return ctl_chunk_size_ok(d->chunk_size) && d->total_len <= CTL_BULK_TOTAL_MAX && d->start_chunk <= count_of(d); }

/* a stream of this side on which nothing was sent */
static int no_start(ctl_bulk_t *b, ctl_stream_t *s) {
    ctl_bulk_free(b);
    ctl_stream_reset(b->conn, s, CTL_ST_BUSY);
    ctl_stream_stop(b->conn, s, CTL_ST_BUSY);
    return CTL_ERR_BUSY;
}

int ctl_bulk_put(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *d, const ctl_bulk_io_t *io) {
    uint8_t m[CTL_BULK_MSG_HDR + 160];
    setup(b, c, conn, true, d, io);
    if (!send_ok(d)) return CTL_ERR;
    ctl_stream_t *s = ctl_stream_open(conn, mono, true);
    if (!s) return CTL_ERR_BUSY;
    b->stream = s->id;
    b->chunks = count_of(d);
    if (ctl_stream_reserve(conn, s, CTL_BULK_SEND_MEM) != CTL_OK) return no_start(b, s);
    return ctl_stream_write(conn, s, mono, m, ctl_bulk_put_desc(m, CTL_B_PUT, d), false);
}

int ctl_bulk_give(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, ctl_stream_t *s, uint64_t mono, const ctl_bulk_desc_t *d, const ctl_bulk_io_t *io) {
    setup(b, c, conn, true, d, io);
    if (!send_ok(d) || ctl_rand(b->d.transfer_id, 16) != CTL_OK) return CTL_ERR;
    if (ctl_stream_reserve(conn, s, CTL_BULK_SEND_MEM) != CTL_OK) return CTL_ERR_BUSY;
    b->stream = s->id;
    b->chunks = count_of(d);
    send_header(b, s, mono);
    return CTL_OK;
}

/* everything a transfer needs is taken before the first message goes out: verification buffer, window, memory for the messages */
static int receiver_ready(ctl_bulk_t *b, ctl_stream_t *s) {
    const uint32_t cap = b->max_chunk + CTL_BULK_VERIFY_EXTRA;
    if (!ctl_pool_recv(b->conn->pool, b->conn->peer, cap)) return CTL_ERR_BUSY;
    b->buf_cap = cap;
    b->buf = malloc(cap);
    b->h_object = ctl_hasher_new(b->c);
    b->h_root = ctl_hasher_new(b->c);
    if (!b->buf || !b->h_object || !b->h_root || ctl_hasher_add(b->h_root, ROOT_LABEL, sizeof(ROOT_LABEL) - 1) != CTL_OK) return CTL_ERR_BUSY;
    if (ctl_stream_reserve(b->conn, s, CTL_POOL_SMALL) != CTL_OK) return CTL_ERR_BUSY;
    b->stream = s->id;
    if (ctl_stream_window(b->conn, s, CTL_BULK_WINDOW_MIN) == CTL_OK) return CTL_OK;
    ctl_stream_unreserve(b->conn, s);
    return CTL_ERR_BUSY;
}

int ctl_bulk_get(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *want, const ctl_bulk_desc_t *kept, uint64_t total_max, const ctl_bulk_io_t *io) {
    uint8_t m[CTL_BULK_MSG_HDR + 160];
    setup(b, c, conn, false, want, io);
    if (!ctl_chunk_size_ok(want->chunk_size)) return CTL_ERR;
    b->max_chunk = want->chunk_size;
    b->total_max = total_max;
    ctl_stream_t *s = ctl_stream_open(conn, mono, true);
    if (!s) return CTL_ERR_BUSY;
    if (receiver_ready(b, s) != CTL_OK) return no_start(b, s);
    const int r = ctl_stream_write(conn, s, mono, m, ctl_bulk_put_desc(m, CTL_B_GET, want), false);
    if (kept) {
        b->resumed = true;
        b->d = *kept;
        b->d.object_type = want->object_type;
        b->d.start_chunk = want->start_chunk;
        memcpy(b->d.object_id, want->object_id, CTL_HASH_LEN);
    }
    return r;
}

void ctl_bulk_kept_free(ctl_bulk_kept_t *k) {
    ctl_hasher_final(k->h_object, NULL);
    ctl_hasher_final(k->h_root, NULL);
    memset(k, 0, sizeof(*k));
}

void ctl_bulk_keep(ctl_bulk_t *b, ctl_bulk_kept_t *k) {
    memset(k, 0, sizeof(*k));
    if (b->hashed == 0 || !b->h_object || !b->h_root) return;            /* (without the hashes: the object was whole, or wrong) */
    *k = (ctl_bulk_kept_t){ .d = b->d, .have = b->hashed, .h_object = b->h_object, .h_root = b->h_root };
    b->h_object = b->h_root = NULL;
}

int ctl_bulk_get_on(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *want, ctl_bulk_kept_t *k, uint64_t total_max, const ctl_bulk_io_t *io) {
    ctl_bulk_desc_t w = *want;
    w.start_chunk = k->have;
    const int r = ctl_bulk_get(b, c, conn, mono, &w, k->have ? &k->d : NULL, total_max, io);
    if (r != CTL_OK) {
        ctl_bulk_free(b);
        return r;
    }
    if (!k->have) return CTL_OK;
    ctl_hasher_final(b->h_object, NULL);
    ctl_hasher_final(b->h_root, NULL);
    b->h_object = k->h_object;
    b->h_root = k->h_root;
    b->hashed = k->have;
    memset(k, 0, sizeof(*k));
    return CTL_OK;
}

int ctl_bulk_take(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, ctl_stream_t *s, uint64_t mono, const ctl_bulk_desc_t *d, uint64_t total_max, const ctl_bulk_io_t *io) {
    uint8_t m[CTL_BULK_MSG_HDR + 16];
    setup(b, c, conn, false, d, io);
    b->max_chunk = d->chunk_size;
    b->total_max = total_max;
    b->resumed = true;                                                   /* BULK_HEADER has to repeat the values of BULK_PUT */
    if (!send_ok(d) || d->total_len > total_max) return CTL_ERR;
    if (receiver_ready(b, s) != CTL_OK) {
        ctl_bulk_free(b);
        return CTL_ERR_BUSY;
    }
    const ctl_bulk_desc_t a = { .status = CTL_ST_OK, .start_chunk = d->start_chunk };
    return ctl_stream_write(conn, s, mono, m, ctl_bulk_put_desc(m, CTL_B_ACCEPT, &a), false);
}

void ctl_bulk_free(ctl_bulk_t *b) {
    if (b->buf_cap) {
        ctl_stream_t *s = b->stream ? ctl_stream_find(b->conn, b->stream) : NULL;
        if (s) s->work = false;                                          /* nobody is left to do it */
        ctl_pool_recv_free(b->conn->pool, b->conn->peer, b->buf_cap);
    }
    free(b->buf);
    free(b->again);
    ctl_hasher_final(b->h_object, NULL);
    ctl_hasher_final(b->h_root, NULL);
    ctl_hasher_final(b->part.h, NULL);
    b->part.h = NULL;
    b->held = 0;
    b->buf = NULL;
    b->again = NULL;
    b->h_object = b->h_root = NULL;
    b->buf_cap = 0;
    b->nagain = 0;
}

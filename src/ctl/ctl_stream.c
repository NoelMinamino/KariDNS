/*
 * ctl_stream.c - streams, flow control and their memory (docs/kdctl1-spec.md 11.1, 11.2, 11.5).  See ctl_stream.h.
 */
#include <stdlib.h>

#include "ctl_stream.h"

#define RPC 0
#define BULK 1
#define KIB 1024u

/* --- pool --------------------------------------------------------------------------------------------------------------------------------- */

void ctl_pool_set_rate(ctl_pool_t *p, uint64_t bulk_bits_per_s, uint64_t mono) {
    p->bulk_rate = (ctl_rate_t){ bulk_bits_per_s < 8 ? 1 : bulk_bits_per_s / 8, CTL_SEC, CTL_CC_BURST * CTL_DGRAM_MAX };
    ctl_bucket_fill(&p->bulk, p->bulk_rate, mono);
}

void ctl_pool_init(ctl_pool_t *p, uint64_t bulk_bits_per_s, uint64_t mono) {
    memset(p, 0, sizeof(*p));
    ctl_pool_set_rate(p, bulk_bits_per_s, mono);
}

bool ctl_pool_recv(ctl_pool_t *p, unsigned peer, uint32_t bytes) {
    if (!p) return true;
    const uint32_t left = CTL_POOL_RECV_PEER - p->recv_peer[peer], kept = p->sessions[peer] < CTL_POOL_PEER_SESSIONS ? (CTL_POOL_PEER_SESSIONS - p->sessions[peer]) * CTL_BULK_WIN0 * KIB : 0;
    if (bytes > CTL_POOL_RECV_BULK - p->recv_bulk || left < kept || bytes > left - kept) return false;
    p->recv_bulk += bytes;
    p->recv_peer[peer] += bytes;
    return true;
}

void ctl_pool_recv_free(ctl_pool_t *p, unsigned peer, uint32_t bytes) {
    if (!p) return;
    p->recv_bulk -= bytes;
    p->recv_peer[peer] -= bytes;
}

bool ctl_pool_session(ctl_pool_t *p, unsigned peer) {
    if (CTL_BULK_WIN0 * KIB > CTL_POOL_RECV_PEER - p->recv_peer[peer]) return false;
    p->recv_peer[peer] += CTL_BULK_WIN0 * KIB;
    p->sessions[peer]++;
    return true;
}

void ctl_pool_session_free(ctl_pool_t *p, unsigned peer) {
    p->recv_peer[peer] -= CTL_BULK_WIN0 * KIB;
    p->sessions[peer]--;
}

/* --- spans ---------------------------------------------------------------------------------------------------------------------------------- */

static bool spans_add(ctl_spans_t *s, uint32_t a, uint32_t b, bool force) {
    if (a >= b) return true;
    unsigned i = 0, j;
    while (i < s->n && s->r[i].b < a) i++;
    for (j = i; j < s->n && s->r[j].a <= b; j++) {                       /* r[i..j) touch or overlap [a, b) */
        if (s->r[j].a < a) a = s->r[j].a;
        if (s->r[j].b > b) b = s->r[j].b;
    }
    if (i == j) {
        if (s->n == CTL_SPANS) {
            if (!force) return false;
            if (i == s->n) s->r[--i].b = b;                              /* the neighbour takes the gap as well */
            else s->r[i].a = a;
            return true;
        }
        memmove(&s->r[i + 1], &s->r[i], (s->n - i) * sizeof(s->r[0]));
        s->n++;
    } else {
        memmove(&s->r[i + 1], &s->r[j], (s->n - j) * sizeof(s->r[0]));
        s->n = (uint8_t)(s->n - (j - i - 1));
    }
    s->r[i].a = a;
    s->r[i].b = b;
    return true;
}

bool ctl_spans_add(ctl_spans_t *s, uint32_t a, uint32_t b) { return spans_add(s, a, b, false); }
void ctl_spans_cover(ctl_spans_t *s, uint32_t a, uint32_t b) { spans_add(s, a, b, true); }

void ctl_spans_shift(ctl_spans_t *s, uint32_t k) {
    unsigned n = 0;
    for (unsigned i = 0; i < s->n; i++) {
        if (s->r[i].b <= k) continue;
        s->r[n].a = s->r[i].a > k ? s->r[i].a - k : 0;
        s->r[n].b = s->r[i].b - k;
        n++;
    }
    s->n = (uint8_t)n;
}

/* --- records of streams ------------------------------------------------------------------------------------------------------------------------ */

bool ctl_stream_is_mine(const ctl_conn_t *c, uint32_t id) { return (id & 1) == (c->initiator ? 0u : 1u); }

ctl_stream_t *ctl_stream_find(ctl_conn_t *c, uint32_t id) {
    for (int i = 0; i < CTL_STREAMS; i++) if (c->st[i].used && c->st[i].id == id) return &c->st[i];
    return NULL;
}

static unsigned open_count(const ctl_conn_t *c, unsigned kind) {        /* kind: the two lowest bits of the id */
    unsigned n = 0;
    for (int i = 0; i < CTL_STREAMS; i++) n += c->st[i].used && (c->st[i].id & 3) == kind;
    return n;
}

static ctl_stream_t *stream_new(ctl_conn_t *c, uint64_t mono, uint32_t id) {
    const bool bulk = ctl_stream_is_bulk(id);
    ctl_stream_t *s = c->st;
    while (s < c->st + CTL_STREAMS && s->used) s++;
    if (s == c->st + CTL_STREAMS) return NULL;
    memset(s, 0, sizeof(*s));
    s->id = id;
    s->used = true;
    s->rx_final = CTL_NO_FINAL;
    s->rx_win = (bulk ? c->mine.max_bulk_stream : c->mine.max_rpc_stream) * KIB;
    s->rx_limit = s->rx_win;
    s->tx_limit = (uint64_t)(bulk ? c->theirs.max_bulk_stream : c->theirs.max_rpc_stream) * KIB;
    s->progress = mono;
    return s;
}

static void rx_drop(ctl_conn_t *c, ctl_stream_t *s) {
    free(s->rx);
    s->rx = NULL;
    s->rx_cap = s->rx_head = s->rx_ready = 0;
    s->rx_sp.n = 0;
    if (s->rx_extra) {                                                   /* what was granted stays granted; the stream's own limit bounds the memory */
        c->rx[BULK].window -= s->rx_extra;
        ctl_pool_recv_free(c->pool, c->peer, s->rx_extra);
        s->rx_extra = 0;
    }
}

static void tx_drop(ctl_conn_t *c, ctl_stream_t *s) {
    free(s->tx);
    s->tx = NULL;
    if (c->pool && s->mem == 1) {
        c->pool->small--;
        c->pool->small_peer[c->peer]--;
    } else if (c->pool && s->mem == 2) {
        c->pool->large -= s->tx_cap;
        c->pool->large_peer[c->peer] -= s->tx_cap;
    }
    s->mem = 0;
    s->tx_cap = s->tx_head = s->tx_len = s->tx_sent = 0;
    s->lost.n = s->acked.n = 0;
}

static bool rx_over(const ctl_conn_t *c, const ctl_stream_t *s) {
    if (s->rx_reset) return s->rx_told || s->discard || !ctl_stream_is_mine(c, s->id);
    return s->rx_final != CTL_NO_FINAL && s->rx_base == s->rx_final;
}
static bool tx_over(const ctl_stream_t *s) { return s->reset == CTL_CTRL_ACKED || s->tx_done; }

void ctl_stream_sweep(ctl_conn_t *c, ctl_stream_t *s) {
    if (!s->used || !rx_over(c, s) || !tx_over(s)) return;
    rx_drop(c, s);
    tx_drop(c, s);
    s->used = false;
}

ctl_stream_t *ctl_stream_open(ctl_conn_t *c, uint64_t mono, bool bulk) {
    const unsigned kind = (bulk ? 2u : 0u) | (c->initiator ? 0u : 1u);
    if (c->closed || open_count(c, kind) >= (bulk ? c->theirs.max_bulk_streams : c->theirs.max_rpc_streams)) return NULL;
    ctl_stream_t *s = stream_new(c, mono, c->opened[bulk] << 2 | kind);
    if (s) c->opened[bulk]++;
    return s;
}

/* --- sending -------------------------------------------------------------------------------------------------------------------------------------- */

/* What waits for its acknowledgement is a ring: a transfer writes a little for every acknowledgement, and nothing is moved for it.  n octets at `off` behind tx_base */
static void tx_get(const ctl_stream_t *s, uint32_t off, uint8_t *p, uint32_t n) {
    const uint32_t at = (s->tx_head + off) % s->tx_cap, k = n < s->tx_cap - at ? n : s->tx_cap - at;
    memcpy(p, s->tx + at, k);
    memcpy(p + k, s->tx, n - k);
}

int ctl_stream_reserve(ctl_conn_t *c, ctl_stream_t *s, uint32_t bytes) {
    ctl_pool_t *p = c->pool;
    const uint8_t mem = bytes <= CTL_POOL_SMALL ? 1 : 2;
    if (mem == 1) bytes = CTL_POOL_SMALL;
    if (s->tx) return CTL_ERR;
    if (p && mem == 1 && (p->small >= CTL_POOL_SMALLS || p->small_peer[c->peer] >= CTL_POOL_SMALL_PEER)) return CTL_ERR_BUSY;
    if (p && mem == 2 && (bytes > CTL_POOL_LARGE - p->large || bytes > CTL_POOL_LARGE_PEER - p->large_peer[c->peer])) return CTL_ERR_BUSY;
    s->tx = malloc(bytes);
    if (!s->tx) return CTL_ERR_BUSY;
    s->tx_cap = bytes;
    s->mem = mem;
    if (p && mem == 1) {
        p->small++;
        p->small_peer[c->peer]++;
    } else if (p) {
        p->large += bytes;
        p->large_peer[c->peer] += bytes;
    }
    return CTL_OK;
}

void ctl_stream_more(ctl_conn_t *c, ctl_stream_t *s) {
    ctl_pool_t *p = c->pool;
    if (s->mem != 2 || s->tx_cap >= CTL_BULK_SEND_MAX || s->tx_sent < s->tx_len) return;
    const uint32_t cap = s->tx_cap < CTL_BULK_SEND_MAX / 2 ? s->tx_cap * 2 : CTL_BULK_SEND_MAX, add = cap - s->tx_cap;
    if (p && (p->large + add > CTL_POOL_LARGE_GROW || p->large_peer[c->peer] + add > CTL_BULK_SEND_MAX)) return;
    uint8_t *const tx = malloc(cap);
    if (!tx) return;
    tx_get(s, 0, tx, s->tx_len);
    free(s->tx);
    s->tx = tx;
    s->tx_head = 0;
    s->tx_cap = cap;
    if (!p) return;
    p->large += add;
    p->large_peer[c->peer] += add;
}

void ctl_stream_unreserve(ctl_conn_t *c, ctl_stream_t *s) { tx_drop(c, s); }

uint32_t ctl_stream_room(const ctl_stream_t *s) { return s->tx_cap - s->tx_len; }

int ctl_stream_write(ctl_conn_t *c, ctl_stream_t *s, uint64_t mono, const void *p, size_t n, bool fin) {
    (void)c;
    if (s->tx_fin || s->reset || n > ctl_stream_room(s)) return CTL_ERR;
    if (n) {
        const size_t at = (s->tx_head + s->tx_len) % s->tx_cap, k = n < s->tx_cap - at ? n : s->tx_cap - at;
        memcpy(s->tx + at, p, k);
        memcpy(s->tx, (const uint8_t *)p + k, n - k);
    }
    if (s->tx_len == 0) s->progress = mono;
    s->tx_len += (uint32_t)n;
    s->tx_fin = fin;
    return CTL_OK;
}

void ctl_stream_reset(ctl_conn_t *c, ctl_stream_t *s, uint16_t code) {
    if (s->reset || tx_over(s)) return;
    const uint64_t end = s->tx_base + s->tx_sent;
    if (!ctl_stream_is_bulk(s->id) && s->tx_gate > end) c->tx[RPC].used -= s->tx_gate - end;        /* never sent, so never counted by the receiver */
    s->reset = CTL_CTRL_PENDING;
    s->reset_code = code;
    s->tx_final = end;
    tx_drop(c, s);
    if (c->tx_end) c->tx_end(c->arg, c, s->id, false);
}

/* --- receiving ------------------------------------------------------------------------------------------------------------------------------------- */

void ctl_stream_announce(ctl_conn_t *c, ctl_stream_t *s, bool stream_too) {
    c->rx[ctl_stream_is_bulk(s->id)].max_due = true;
    if (stream_too && s->rx_final == CTL_NO_FINAL && !s->discard) s->rx_max = true;
}

void ctl_stream_consume(ctl_conn_t *c, ctl_stream_t *s, uint32_t n) {
    const unsigned k = ctl_stream_is_bulk(s->id);
    if (n > s->rx_ready) n = s->rx_ready;
    s->rx_head += n;
    s->rx_ready -= n;
    s->rx_base += n;
    ctl_spans_shift(&s->rx_sp, n);
    c->rx[k].consumed += n;
    if (s->rx_ready == 0 && s->rx_sp.n == 0) {                           /* nothing is held: give the memory back */
        free(s->rx);
        s->rx = NULL;
        s->rx_cap = s->rx_head = 0;
    }
    if (k == RPC) return;                                                /* ctl_rpc.c announces after a whole message (11.5) */
    if (c->rx[k].consumed + c->rx[k].window >= c->rx[k].limit + c->rx[k].window / 4) c->rx[k].max_due = true;
    if (s->rx_base + s->rx_win >= s->rx_limit + s->rx_win / 4 && s->rx_final == CTL_NO_FINAL && !s->discard) s->rx_max = true;
}

int ctl_stream_window(ctl_conn_t *c, ctl_stream_t *s, uint32_t bytes) {
    if (bytes <= s->rx_extra) return CTL_OK;
    if (!ctl_pool_recv(c->pool, c->peer, bytes - s->rx_extra)) return CTL_ERR_BUSY;
    c->rx[BULK].window += bytes - s->rx_extra;
    s->rx_extra = bytes;
    s->rx_win = bytes;
    ctl_stream_announce(c, s, true);
    return CTL_OK;
}

/* The memory behind it: all streams together stay below the limit of the class, which is reserved and does not change here.  With one call per
 * CTL_BULK_ALIVE a session of CTL_MAX_AGE comes to 360 bytes. */
void ctl_stream_alive(ctl_conn_t *c, ctl_stream_t *s) {
    s->rx_win++;
    ctl_stream_announce(c, s, true);
}

/* everything up to rx_high leaves the memory and counts as consumed */
static void rx_consume_all(ctl_conn_t *c, ctl_stream_t *s) {
    c->rx[ctl_stream_is_bulk(s->id)].consumed += s->rx_high - s->rx_base;
    s->rx_base = s->rx_high;
    rx_drop(c, s);
}

void ctl_stream_stop(ctl_conn_t *c, ctl_stream_t *s, uint16_t code) {
    s->rx_told = true;
    if (s->discard || s->rx_reset) return;
    const bool ended = ctl_stream_ended(s);
    rx_consume_all(c, s);
    s->discard = true;
    s->rx_max = false;
    ctl_stream_announce(c, s, false);
    if (ended) return;                                                   /* there is nothing left to stop */
    s->stop = CTL_CTRL_PENDING;
    s->stop_code = code;
}

static int fail(ctl_conn_t *c, uint16_t code) {
    c->close_code = code;
    return CTL_ERR;
}

/* the stream a frame names.  NULL with *r CTL_OK: it has ended already, and the frame is late; else the frame is an error. */
static ctl_stream_t *stream_of(ctl_conn_t *c, uint64_t mono, uint32_t id, int *r) {
    const unsigned bulk = ctl_stream_is_bulk(id);
    ctl_stream_t *s = ctl_stream_find(c, id);
    *r = CTL_OK;
    if (s) return s;
    if (ctl_stream_is_mine(c, id)) {
        if (id >> 2 >= c->opened[bulk]) *r = fail(c, CTL_CLOSE_FLOW_ERROR);
        return NULL;
    }
    const unsigned most = bulk ? c->mine.max_bulk_streams : c->mine.max_rpc_streams;
    while (c->seen[bulk] <= id >> 2) {                                   /* ids are used in order, so the lower ones are open as well */
        s = open_count(c, id & 3) < 2 * most ? stream_new(c, mono, c->seen[bulk] << 2 | (id & 3)) : NULL;
        if (!s) {
            *r = fail(c, CTL_CLOSE_FLOW_ERROR);
            return NULL;
        }
        c->seen[bulk]++;
        if (open_count(c, id & 3) > most) {                              /* one too many: no error of the session (11.2) */
            s->discard = true;
            s->stop = s->reset = CTL_CTRL_PENDING;
            s->stop_code = s->reset_code = CTL_ST_BUSY;
        }
    }
    return s;
}

/* bytes up to `end` exist: both limits */
static int rx_grow(ctl_conn_t *c, ctl_stream_t *s, uint64_t end) {
    if (end <= s->rx_high) return CTL_OK;
    const unsigned k = ctl_stream_is_bulk(s->id);
    if (end > s->rx_limit || end - s->rx_high > c->rx[k].limit - c->rx[k].sum) return fail(c, CTL_CLOSE_FLOW_ERROR);
    c->rx[k].sum += end - s->rx_high;
    s->rx_high = end;
    return CTL_OK;
}

static int rx_final(ctl_conn_t *c, ctl_stream_t *s, uint64_t final) {
    if ((s->rx_final != CTL_NO_FINAL && s->rx_final != final) || final < s->rx_high) return fail(c, CTL_CLOSE_FLOW_ERROR);
    const int r = rx_grow(c, s, final);
    if (r == CTL_OK) {
        s->rx_final = final;
        s->rx_max = false;
    }
    return r;
}

/* room for `end` bytes from rx_base */
static int rx_room(ctl_stream_t *s, uint32_t end) {
    if (end <= s->rx_cap - s->rx_head) return CTL_OK;
    const uint32_t held = s->rx_sp.n ? s->rx_sp.r[s->rx_sp.n - 1].b : s->rx_ready;
    if (s->rx_head) memmove(s->rx, s->rx + s->rx_head, held);
    s->rx_head = 0;
    if (end <= s->rx_cap) return CTL_OK;
    uint32_t cap = s->rx_cap ? s->rx_cap : 2048;
    while (cap < end) cap *= 2;
    if (cap > s->rx_win) cap = s->rx_win > end ? s->rx_win : end;
    uint8_t *p = realloc(s->rx, cap);
    if (!p) return CTL_ERR_LIMIT;
    s->rx = p;
    s->rx_cap = cap;
    return CTL_OK;
}

static int rx_stream(ctl_conn_t *c, uint64_t mono, const ctl_frame_t *f) {
    int r;
    ctl_stream_t *s = stream_of(c, mono, f->u.stream.id, &r);
    if (!s || s->rx_reset) return r;
    uint64_t off = f->u.stream.off;
    const uint8_t *data = f->u.stream.data;
    const uint64_t end = off + f->u.stream.len, high = s->rx_high;
    if (s->rx_final != CTL_NO_FINAL && end > s->rx_final) return fail(c, CTL_CLOSE_FLOW_ERROR);
    if (rx_grow(c, s, end) != CTL_OK || (f->u.stream.fin && rx_final(c, s, end) != CTL_OK)) return CTL_ERR;
    if (s->rx_high > high || f->u.stream.fin) s->progress = mono;
    if (s->discard) {
        rx_consume_all(c, s);
        ctl_stream_announce(c, s, false);
        ctl_stream_sweep(c, s);
        return CTL_OK;
    }
    if (off < s->rx_base + s->rx_ready) {                                /* this much was here before, and is not compared (11.2) */
        const uint64_t skip = s->rx_base + s->rx_ready - off;
        if (skip >= f->u.stream.len) {
            ctl_stream_sweep(c, s);
            return CTL_OK;
        }
        off += skip;
        data += skip;
    }
    if (off == end) {                                                    /* a FIN alone may be the last thing the stream waited for */
        ctl_stream_sweep(c, s);
        return CTL_OK;
    }
    const uint32_t a = (uint32_t)(off - s->rx_base), b = (uint32_t)(end - s->rx_base);
    ctl_spans_t sp = s->rx_sp;
    if (a > s->rx_ready && !ctl_spans_add(&sp, a, b)) return CTL_ERR_LIMIT;
    if (rx_room(s, b) != CTL_OK) return CTL_ERR_LIMIT;
    memcpy(s->rx + s->rx_head + a, data, b - a);
    s->progress = mono;
    s->rx_sp = sp;
    if (a > s->rx_ready) return CTL_OK;
    s->rx_ready = b;
    while (s->rx_sp.n && s->rx_sp.r[0].a <= s->rx_ready) {
        if (s->rx_sp.r[0].b > s->rx_ready) s->rx_ready = s->rx_sp.r[0].b;
        s->rx_sp.n--;
        memmove(&s->rx_sp.r[0], &s->rx_sp.r[1], s->rx_sp.n * sizeof(s->rx_sp.r[0]));
    }
    return CTL_OK;
}

static int rx_reset(ctl_conn_t *c, uint64_t mono, const ctl_frame_t *f) {
    int r;
    ctl_stream_t *s = stream_of(c, mono, f->u.reset.id, &r);
    if (!s || s->rx_reset) return r;
    const bool whole = ctl_stream_ended(s);
    if (rx_final(c, s, f->u.reset.final_size) != CTL_OK) return CTL_ERR;
    if (whole && !s->discard) return CTL_OK;                             /* everything had arrived before */
    rx_consume_all(c, s);
    ctl_stream_announce(c, s, false);
    s->rx_reset = true;
    s->rx_code = f->u.reset.code;
    if (!ctl_stream_is_mine(c, s->id) && !ctl_stream_is_bulk(s->id)) ctl_stream_reset(c, s, s->rx_code);       /* no request, so no answer */
    ctl_stream_sweep(c, s);
    return CTL_OK;
}

/* --- what became of a sent packet ----------------------------------------------------------------------------------------------------------------- */

static void data_acked(ctl_conn_t *c, ctl_stream_t *s, const ctl_sent_t *w, uint64_t mono) {
    s->progress = mono;
    if (w->what & CTL_W_FIN) s->fin_acked = true;
    const uint64_t end = w->off + w->len;
    if (end > s->tx_base) {
        const uint32_t a = w->off > s->tx_base ? (uint32_t)(w->off - s->tx_base) : 0, b = (uint32_t)(end - s->tx_base);
        if (!ctl_spans_add(&s->acked, a, b)) ctl_spans_cover(&s->lost, a, b);           /* no room to remember it: it is sent again */
        if (s->acked.n && s->acked.r[0].a == 0) {
            const uint32_t k = s->acked.r[0].b;
            ctl_spans_shift(&s->acked, k);
            ctl_spans_shift(&s->lost, k);
            s->tx_base += k;
            s->tx_head = (s->tx_head + k) % s->tx_cap;
            s->tx_len -= k;
            s->tx_sent -= k;
        }
    }
    if (!s->fin_acked || s->tx_len || s->tx_done) return;
    s->tx_done = true;
    tx_drop(c, s);
    if (c->tx_end) c->tx_end(c->arg, c, s->id, true);
}

typedef struct {
    ctl_conn_t *c;
    uint64_t mono;
} settle_t;

static void settled(void *arg, const ctl_sent_t *w, bool acked) {
    ctl_conn_t *c = ((settle_t *)arg)->c;
    if (!acked) {                                                        /* the limits are computed anew when they are sent */
        if (w->what & CTL_W_RPC_MAX) c->rx[RPC].max_due = true;
        if (w->what & CTL_W_BULK_MAX) c->rx[BULK].max_due = true;
        for (int i = 0; w->what & CTL_W_STREAM_MAX && i < CTL_STREAMS; i++) {
            ctl_stream_t *s = &c->st[i];
            if (s->used && s->rx_final == CTL_NO_FINAL && !s->discard) s->rx_max = true;
        }
    }
    if (!(w->what & (CTL_W_RESET | CTL_W_STOP | CTL_W_DATA | CTL_W_FIN))) return;
    ctl_stream_t *s = ctl_stream_find(c, w->stream);
    if (!s) return;
    if (w->what & CTL_W_RESET && s->reset == CTL_CTRL_SENT) s->reset = acked ? CTL_CTRL_ACKED : CTL_CTRL_PENDING;
    if (w->what & CTL_W_STOP && s->stop == CTL_CTRL_SENT) s->stop = acked ? CTL_CTRL_ACKED : CTL_CTRL_PENDING;
    if (w->what & (CTL_W_DATA | CTL_W_FIN) && !s->reset) {
        if (acked) {
            data_acked(c, s, w, ((settle_t *)arg)->mono);
        } else {
            const uint64_t end = w->off + w->len;
            if (end > s->tx_base) ctl_spans_cover(&s->lost, w->off > s->tx_base ? (uint32_t)(w->off - s->tx_base) : 0, (uint32_t)(end - s->tx_base));
            if (w->what & CTL_W_FIN && !s->fin_acked) s->fin_lost = true;
        }
    }
    ctl_stream_sweep(c, s);
}

/* --- packets in --------------------------------------------------------------------------------------------------------------------------------------- */

static int rx_max(ctl_conn_t *c, uint64_t mono, const ctl_frame_t *f) {
    if (f->type == CTL_F_MAX_DATA) {                                     /* limits only grow */
        if (f->u.max_data.limit > c->tx[f->u.max_data.cls].limit) c->tx[f->u.max_data.cls].limit = f->u.max_data.limit;
        return CTL_OK;
    }
    int r;
    ctl_stream_t *s = stream_of(c, mono, f->u.max_stream.id, &r);
    if (s && f->u.max_stream.limit > s->tx_limit) {                      /* a repeated limit says nothing: a PING alone brings it (11.5) */
        s->tx_limit = f->u.max_stream.limit;
        if (ctl_stream_is_bulk(s->id)) s->progress = mono;
    }
    return r;
}

static int rx_stop(ctl_conn_t *c, uint64_t mono, const ctl_frame_t *f) {
    int r;
    ctl_stream_t *s = stream_of(c, mono, f->u.stop.id, &r);
    if (!s) return r;
    s->stopped = true;
    if (s->fin_sent) return CTL_OK;
    ctl_stream_reset(c, s, f->u.stop.code);
    /* the peer has cancelled a request: nobody looks at it any more, so it leaves the receive memory now, and what of it comes later is not kept */
    if (!ctl_stream_is_mine(c, s->id) && !ctl_stream_is_bulk(s->id)) ctl_stream_stop(c, s, f->u.stop.code);
    return CTL_OK;
}

static void answer_ping(ctl_conn_t *c) {                                 /* the limits as they are now, not the last ones sent (11.5) */
    c->rx[RPC].max_due = c->rx[BULK].max_due = true;
    for (int i = 0; i < CTL_STREAMS; i++) if (c->st[i].used) ctl_stream_announce(c, &c->st[i], true);
}

int ctl_conn_rx(ctl_conn_t *c, uint64_t mono, uint64_t pn, const uint8_t *p, size_t len) {
    ctl_frame_t f;
    size_t off = 0;
    bool eliciting = false;
    int r;
    if (c->closed) return CTL_ERR;
    while ((r = ctl_frame_next(p, len, &off, &f)) == 1) {
        settle_t w = { c, mono };
        eliciting |= ctl_frame_eliciting(f.type);
        r = CTL_OK;
        switch (f.type) {
        case CTL_F_PING: answer_ping(c); break;
        case CTL_F_ACK:
            r = ctl_cc_ack(&c->cc, mono, &f.u.ack, c->next_pn, settled, &w);
            if (r != CTL_OK) c->close_code = CTL_CLOSE_FRAME_ERROR;
            break;
        case CTL_F_CLOSE:
            c->closed = true;
            c->peer_close_code = f.u.close.code;
            return CTL_OK;                                               /* nothing is answered (11.7) */
        case CTL_F_STREAM: r = rx_stream(c, mono, &f); break;
        case CTL_F_MAX_DATA:
        case CTL_F_MAX_STREAM_DATA: r = rx_max(c, mono, &f); break;
        case CTL_F_RESET_STREAM: r = rx_reset(c, mono, &f); break;
        case CTL_F_STOP_STREAM: r = rx_stop(c, mono, &f); break;
        default: break;                                                  /* PADDING */
        }
        if (r == CTL_ERR_LIMIT) return r;
        if (r != CTL_OK) {
            ctl_conn_close(c, c->close_code);
            return CTL_ERR;
        }
    }
    if (r != 0) {
        ctl_conn_close(c, CTL_CLOSE_FRAME_ERROR);
        return CTL_ERR;
    }
    ctl_ackgen_rx(&c->ag, mono, pn, eliciting);
    return CTL_OK;
}

/* --- packets out -------------------------------------------------------------------------------------------------------------------------------------- */

/* how many bytes of data that was never sent may go now; an RPC message starts only when the credit covers all of it (11.5) */
static uint32_t tx_new(ctl_conn_t *c, ctl_stream_t *s) {
    const uint32_t n = s->tx_len - s->tx_sent;
    const uint64_t pos = s->tx_base + s->tx_sent;
    if (n == 0) return 0;
    if (ctl_stream_is_bulk(s->id)) {
        const uint64_t a = s->tx_limit > pos ? s->tx_limit - pos : 0, b = c->tx[BULK].limit > c->tx[BULK].used ? c->tx[BULK].limit - c->tx[BULK].used : 0;
        const uint64_t room = a < b ? a : b;
        if (room < n) c->blocked = true;
        return room < n ? (uint32_t)room : n;
    }
    if (pos == s->tx_gate) {
        if (n < CTL_ENV_LEN) return 0;
        uint8_t len[4];
        tx_get(s, s->tx_sent + 8, len, 4);
        const uint64_t need = CTL_ENV_LEN + (uint64_t)ctl_get32(len);
        if (pos + need > s->tx_limit || c->tx[RPC].used + need > c->tx[RPC].limit) {
            c->blocked = true;
            return 0;
        }
        c->tx[RPC].used += need;
        s->tx_gate += need;
    }
    return s->tx_gate - pos < n ? (uint32_t)(s->tx_gate - pos) : n;
}

/* one STREAM frame of this stream; 0: it has nothing to send */
static size_t put_data(ctl_conn_t *c, ctl_stream_t *s, uint8_t *p, size_t cap, ctl_sent_t *w) {
    if (s->reset || cap <= CTL_FRAME_HDR + 12) return 0;
    const uint32_t most = (uint32_t)(cap - CTL_FRAME_HDR - 12);
    uint32_t a, n;
    if (s->lost.n) {
        a = s->lost.r[0].a;
        n = s->lost.r[0].b - a;
        if (n > most) n = most;
        ctl_spans_t rest = { .n = 0 };
        for (unsigned i = 0; i < s->lost.n; i++) if (s->lost.r[i].b > a + n) ctl_spans_add(&rest, s->lost.r[i].a > a + n ? s->lost.r[i].a : a + n, s->lost.r[i].b);
        s->lost = rest;
    } else {
        a = s->tx_sent;
        n = tx_new(c, s);
        if (n > most) n = most;
        const bool fin = s->tx_fin && a + n == s->tx_len && (!s->fin_sent || s->fin_lost);
        if (n == 0 && !fin) return 0;
        s->tx_sent += n;
        if (ctl_stream_is_bulk(s->id)) c->tx[BULK].used += n;
    }
    const bool fin = s->tx_fin && a + n == s->tx_len;
    const size_t h = ctl_put_stream_hdr(p, cap, s->id, s->tx_base + a, n, fin);
    if (n) tx_get(s, a, p + h, n);
    w->stream = s->id;
    w->off = s->tx_base + a;
    w->len = n & 0x7ff;
    w->what |= CTL_W_DATA | (fin ? CTL_W_FIN : 0);
    if (fin) {
        s->fin_sent = true;
        s->fin_lost = false;
    }
    return h + n;
}

/* RESET_STREAM and STOP_STREAM of one stream */
static size_t put_ctrl(ctl_stream_t *s, uint8_t *p, size_t cap, ctl_sent_t *w) {
    size_t o = 0;
    if (s->reset == CTL_CTRL_PENDING) {
        const size_t n = ctl_put_reset(p, cap, s->id, s->reset_code, s->tx_final);
        if (n) {
            s->reset = CTL_CTRL_SENT;
            w->what |= CTL_W_RESET;
        }
        o += n;
    }
    if (s->stop == CTL_CTRL_PENDING) {
        const size_t n = ctl_put_stop(p + o, cap - o, s->id, s->stop_code);
        if (n) {
            s->stop = CTL_CTRL_SENT;
            w->what |= CTL_W_STOP;
        }
        o += n;
    }
    if (o) w->stream = s->id;
    return o;
}

static size_t put_limits(ctl_conn_t *c, uint8_t *p, size_t cap, ctl_sent_t *w) {
    size_t o = 0;
    for (unsigned k = 0; k < 2; k++) {
        if (!c->rx[k].max_due) continue;
        const uint64_t now = c->rx[k].consumed + c->rx[k].window;
        if (now > c->rx[k].limit) c->rx[k].limit = now;
        const size_t n = ctl_put_max_data(p + o, cap - o, (uint8_t)k, c->rx[k].limit);
        if (!n) return o;
        o += n;
        c->rx[k].max_due = false;
        w->what |= k ? CTL_W_BULK_MAX : CTL_W_RPC_MAX;
    }
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *s = &c->st[i];
        if (!s->used || !s->rx_max) continue;
        if (s->rx_base + s->rx_win > s->rx_limit) s->rx_limit = s->rx_base + s->rx_win;
        const size_t n = ctl_put_max_stream(p + o, cap - o, s->id, s->rx_limit);
        if (!n) return o;
        o += n;
        s->rx_max = false;
        w->what |= CTL_W_STREAM_MAX;
    }
    return o;
}

/* the frames of one stream: controls first, then RPC data, then bulk data */
static size_t put_stream(ctl_conn_t *c, uint64_t mono, uint8_t *p, size_t cap, ctl_sent_t *w) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        const size_t n = c->st[i].used ? put_ctrl(&c->st[i], p, cap, w) : 0;
        if (n) return n;
    }
    for (int pass = RPC; pass <= BULK; pass++) {
        if (pass == BULK && c->pool && !ctl_bucket_ready(&c->pool->bulk, c->pool->bulk_rate, mono, CTL_DGRAM_MAX)) {
            c->bulk_wait = mono + (uint64_t)CTL_DGRAM_MAX * CTL_SEC / c->pool->bulk_rate.num + 1;
            return 0;
        }
        for (unsigned i = 0; i < CTL_STREAMS; i++) {
            ctl_stream_t *s = &c->st[(c->turn + i) % CTL_STREAMS];
            if (!s->used || ctl_stream_is_bulk(s->id) != (pass == BULK)) continue;
            const size_t n = put_data(c, s, p, cap, w);
            if (!n) continue;
            c->turn = (c->turn + i + 1) % CTL_STREAMS;
            if (pass == BULK && c->pool) ctl_bucket_take(&c->pool->bulk, c->pool->bulk_rate, mono, n);
            return n;
        }
    }
    return 0;
}

size_t ctl_conn_build(ctl_conn_t *c, uint64_t mono, uint8_t *out, size_t cap, ctl_sent_t *what, bool *eliciting) {
    size_t o = 0;
    memset(what, 0, sizeof(*what));
    *eliciting = false;
    if (c->close_due) {                                                  /* once, and nothing after it (11.7) */
        c->close_due = false;
        return ctl_put_close(out, cap, c->close_code, NULL);
    }
    if (c->closed) return 0;
    if (c->ag.waiting) {
        const uint64_t due = c->ag.due;
        const unsigned waiting = c->ag.waiting;
        ctl_ack_t a;
        ctl_ackgen_build(&c->ag, mono, &a);
        o = ctl_put_ack(out, cap, &a);
        c->ag.due = due;                                                 /* it stays due until the packet is really made */
        c->ag.waiting = waiting;
    }
    const size_t ack = o;
    if (ctl_cc_may_send(&c->cc, mono)) {
        c->blocked = false;
        c->bulk_wait = 0;
        o += put_limits(c, out + o, cap - o, what);
        o += put_stream(c, mono, out + o, cap - o, what);
        if (o == ack && (c->want_ping || c->cc.probes)) o += ctl_put_ping(out + o, cap - o);
        if (o > ack) c->want_ping = false;
    }
    *eliciting = o > ack;
    if (o == ack && c->ag.due > mono) return 0;
    c->ag.waiting = 0;
    c->ag.due = UINT64_MAX;
    return o;
}

void ctl_conn_sent(ctl_conn_t *c, uint64_t mono, uint64_t pn, size_t dgram_len, const ctl_sent_t *what, bool eliciting) {
    c->next_pn = pn + 1;
    if (!eliciting) return;
    ctl_cc_sent(&c->cc, mono, (uint32_t)pn, (unsigned)dgram_len, what);
    c->last_eliciting = mono;
}

/* --- time ------------------------------------------------------------------------------------------------------------------------------------------------- */

void ctl_conn_close(ctl_conn_t *c, uint16_t code) {
    if (c->closed) return;
    c->closed = c->close_due = true;
    c->close_code = code;
}

static bool tx_waits(const ctl_stream_t *s) { return !s->reset && !s->tx_done && (s->tx_len || s->tx_fin); }

/* a request of this side whose answer has not come yet */
static bool awaits_answer(const ctl_conn_t *c, const ctl_stream_t *s) {
    return s->used && !ctl_stream_is_bulk(s->id) && ctl_stream_is_mine(c, s->id) && s->fin_sent && !s->rx_reset && !s->discard && !ctl_stream_ended(s);
}

/* 30 s without a byte or an ACK where the other side is the one to act (11.2, 11.5) */
static void stall(ctl_conn_t *c, ctl_stream_t *s, uint64_t mono) {
    if (mono < s->progress || mono - s->progress < CTL_STREAM_STALL) return;
    const bool bulk = ctl_stream_is_bulk(s->id), rx_part = !s->discard && !s->rx_reset && !ctl_stream_ended(s);
    if (bulk || (rx_part && !ctl_stream_is_mine(c, s->id))) {
        ctl_stream_reset(c, s, CTL_ST_TIMEOUT);
        ctl_stream_stop(c, s, CTL_ST_TIMEOUT);
    } else if (tx_waits(s)) {
        ctl_stream_reset(c, s, CTL_ST_TIMEOUT);
    }
    ctl_stream_sweep(c, s);
}

static uint64_t ping_at(const ctl_conn_t *c) {
    uint64_t t = UINT64_MAX;
    if (c->blocked && !c->cc.flight_n) t = c->last_eliciting + ctl_cc_pto(&c->cc);       /* the answer brings a limit that was lost */
    for (int i = 0; i < CTL_STREAMS; i++) if (awaits_answer(c, &c->st[i]) && c->last_eliciting + CTL_KEEP_PING < t) t = c->last_eliciting + CTL_KEEP_PING;
    return t;
}

void ctl_conn_tick(ctl_conn_t *c, uint64_t mono) {
    if (c->closed) return;
    settle_t w = { c, mono };
    ctl_cc_timer(&c->cc, mono, settled, &w);
    if (mono >= ping_at(c)) c->want_ping = true;
    for (int i = 0; i < CTL_STREAMS; i++) if (c->st[i].used) stall(c, &c->st[i], mono);
}

uint64_t ctl_conn_deadline(const ctl_conn_t *c, uint64_t mono) {
    if (c->close_due) return mono;
    if (c->closed) return UINT64_MAX;
    uint64_t t = ctl_cc_deadline(&c->cc);
    const uint64_t ping = ping_at(c), send = ctl_cc_next_send(&c->cc);
    if (c->ag.due < t) t = c->ag.due;
    if (ping < t) t = ping;
    if (send > mono && send < t) t = send;                               /* paced; if there is nothing to send the call finds that out */
    if (c->bulk_wait > mono && c->bulk_wait < t) t = c->bulk_wait;
    for (int i = 0; i < CTL_STREAMS; i++) {
        const ctl_stream_t *s = &c->st[i];
        if (s->used && s->work && !s->reset && !s->discard) return mono;
        if (s->used && (tx_waits(s) || ctl_stream_is_bulk(s->id) || !ctl_stream_ended(s)) && s->progress + CTL_STREAM_STALL > mono && s->progress + CTL_STREAM_STALL < t) t = s->progress + CTL_STREAM_STALL;
    }
    return t;
}

/* --- life ---------------------------------------------------------------------------------------------------------------------------------------------------- */

int ctl_conn_init(ctl_conn_t *c, bool initiator, unsigned peer, ctl_pool_t *pool, const ctl_params_t *mine, uint64_t mono, uint64_t rtt, uint64_t granularity) {
    memset(c, 0, sizeof(*c));
    c->initiator = initiator;
    c->peer = peer;
    c->pool = pool;
    c->mine = *mine;
    c->rx[RPC].window = mine->max_rpc * KIB;
    c->rx[BULK].window = mine->max_bulk * KIB;
    c->rx[RPC].limit = c->rx[RPC].window;
    c->rx[BULK].limit = c->rx[BULK].window;
    c->last_eliciting = mono;
    ctl_ackgen_init(&c->ag);
    return ctl_cc_init(&c->cc, mono, rtt, granularity);
}

void ctl_conn_set_peer_params(ctl_conn_t *c, const ctl_params_t *theirs) {
    c->theirs = *theirs;
    c->tx[RPC].limit = (uint64_t)theirs->max_rpc * KIB;
    c->tx[BULK].limit = (uint64_t)theirs->max_bulk * KIB;
}

void ctl_conn_free(ctl_conn_t *c) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *s = &c->st[i];
        if (!s->used) continue;
        const bool told = s->reset || s->tx_done;
        rx_drop(c, s);
        tx_drop(c, s);
        s->used = false;
        if (!told && c->tx_end) c->tx_end(c->arg, c, s->id, false);
    }
    ctl_cc_free(&c->cc);
}

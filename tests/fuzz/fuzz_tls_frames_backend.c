/*
 * fuzz_tls_frames_backend.c - the Backend's side of the link (src/server/core/dns_tls_conn.c, src/tls/tls_ring.c) against a karidns-tls that has been taken over (0.8 A3).
 *
 * The input is a list of steps: raw octets and positions in the Q ring, frames that are nearly right, positions of the A ring, and between them what the Backend does by itself: connections,
 * answers now and later, closes, ticks, zone transfers with the steps of their threads; and any word of their channels.  After each step the slots must be consistent, and whatever the peer did, what the Backend writes into the A ring keeps the rules that an honest
 * karidns-tls checks: only ANSWER, NONE, XFER and CLOSE, for a connection that said READY, one end for each query, nothing after CLOSE; and no channel is handed out while its thread runs.  A link that was called broken stays so and gives nothing.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_tls_conn.h"
#include "dns_tls_xfer.h"

#define SLOTS 4u
#define CAP 4096u

#define must(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

void syslog(int priority, const char *format, ...);
void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

static tls_link_mem_t *g_mem;
static uint8_t *g_buf;                     /* exactly TLS_FRAME_MAX octets: one more is an error of AddressSanitizer */

/* A frame as the peer writes it: without a look at what is still in use */
static void put(uint8_t *ring, _Atomic uint32_t *tail, uint32_t *pos, tls_frame_t *f) {
    f->magic = TLS_FRAME_MAGIC;
    for (uint32_t k = 0; k < sizeof(*f); k++) ring[(*pos + k) % CAP] = ((const uint8_t *)f)[k];
    for (uint32_t k = 0; k < f->len && k < CAP; k++) ring[(*pos + TLS_FRAME_HDR + k) % CAP] = (uint8_t)k;
    *pos += tls_frame_size(f->len);
    atomic_store(tail, *pos);
}

typedef struct { uint64_t gen; bool closed; } seen_t;

static void check(const tls_back_t *b) {
    uint32_t used = 0, wanted = 0, nfree = 0;
    for (uint32_t i = 0; i < SLOTS; i++) {
        const tls_slot_t *const s = &b->slot[i];
        used += s->state != TLS_S_FREE;
        wanted += s->close_wanted;
        must(s->state <= TLS_S_CLOSING && s->nopen <= TLS_OPEN_MAX && (s->state == TLS_S_UP || s->nopen == 0) && (!s->close_wanted || s->state == TLS_S_CLOSING));
        must(s->state == TLS_S_FREE || (s->gen > 0 && s->gen <= b->gen));
        for (uint8_t k = 0; k < s->nopen; k++) {
            for (uint8_t j = 0; j < k; j++) must(s->qid[j] != s->qid[k]);
        }
    }
    for (uint32_t i = b->free; i && nfree <= SLOTS; i = b->slot[i - 1].next_free) {
        must(i <= SLOTS && b->slot[i - 1].state == TLS_S_FREE);
        nfree++;
    }
    must(used == b->in_use && nfree == SLOTS - used && wanted == b->nwanted && b->broken < TLS_BAD_N);
}

/* An honest reader of the A ring */
static void read_answers(tls_ring_t *a, seen_t *seen, int max) {
    tls_frame_t f;
    tls_broken_t why = TLS_OK;
    while (max-- > 0) {
        const int r = tls_ring_get(a, &f, g_buf, &why);
        must(r >= 0);
        if (r == 0) return;
        must(f.slot < SLOTS && f.flags == 0 && f.gen != 0 && (f.type == TLS_F_XFER ? f.aux >> 24 < TLS_XFER_CHANNELS && (f.aux & TLS_X_USE_MAX) != 0 : f.aux == 0));
        must(f.type == TLS_F_ANSWER ? f.len >= 12 : f.len == 0);
        must(f.type == TLS_F_ANSWER || f.type == TLS_F_NONE || f.type == TLS_F_XFER || (f.type == TLS_F_CLOSE && f.qid == 0));
        seen_t *const s = &seen[f.slot];
        if (f.gen != s->gen) {
            must(f.gen > s->gen);
            *s = (seen_t){ .gen = f.gen };
        }
        must(!s->closed);
        s->closed = f.type == TLS_F_CLOSE;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint8_t text[TLS_FRAME_MAX] = { 0 };
    static tls_shm_t stats;
    tls_slot_t slot[SLOTS];
    tls_back_t b;
    tls_ring_t a;
    static tls_xfers_t t;
    struct { bool runs, marked; } th[TLS_XFER_CHANNELS] = { 0 };
    uint32_t tick = 0;
    uint32_t tail_pos = 0;                 /* of the peer */
    seen_t seen[SLOTS];
    tls_query_t parked[8];
    uint32_t np = 0;
    int64_t now = 0;
    bool honest_head = true;               /* the head of the A ring was moved by read_answers() only */
    if (!g_mem) {
        g_mem = aligned_alloc(4096, sizeof(*g_mem));
        g_buf = malloc(TLS_FRAME_MAX);
        if (!g_mem || !g_buf) abort();
        memset(g_mem, 0, sizeof(*g_mem));
    }
    memset(g_mem, 0, offsetof(tls_link_mem_t, q) + CAP);
    for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) memset(&g_mem->x[k], 0, 4096);
    tls_xfers_init(&t);
    for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) t.x[k].sleeper.kq = -1;
    t.cap = CAP;
    memset(seen, 0, sizeof(seen));
    memset(slot, 0, sizeof(slot));
    tls_back_init(&b, slot, SLOTS, &stats);
    must(b.reserve == 65536 + 64);
    tls_back_link(&b, g_mem, 1, 0);
    tls_xfers_link(&t, g_mem, 1);
    tls_ring_a_reader(&a, g_mem);
    b.q.cap = b.a.cap = a.cap = CAP;
    b.reserve = 1000;
    size_t i = 0;
#define NEXT (i < size ? data[i++] : 0)
    while (i < size) {
        const uint8_t op = NEXT;
        const uint32_t s = op >> 5 & 3;
        const uint64_t late = atomic_load(&stats.late_answers);
        uint32_t tail = b.a.pos;
        const tls_broken_t was = b.broken;
        switch (op & 31) {
            case 0: {                      /* raw octets behind the tail, and any new tail */
                uint32_t n = NEXT;
                for (uint32_t k = 0; k < n && i < size; k++) g_mem->q[(tail_pos + k) % CAP] = data[i++];
                const uint8_t move = NEXT;
                tail_pos += move & 1 ? move : (move & 0x7eu) * 4;
                atomic_store(&g_mem->q_tail.v, tail_pos);
                break;
            }
            case 1: case 2: case 3: case 4: case 5: {      /* a frame, right but for one thing at most */
                static const uint16_t type[] = { TLS_F_READY, TLS_F_QUERY, TLS_F_QUERY, TLS_F_CLOSED, TLS_F_QUERY };
                const uint8_t v = NEXT, twist = NEXT;
                tls_frame_t f = { .type = type[(op & 31) - 1], .slot = s, .gen = slot[s].gen, .qid = v };
                if (f.type == TLS_F_READY) f.aux = 0x0303 + (v & 1), f.flags = v >> 1 & 3;
                if (f.type == TLS_F_CLOSED) f.aux = 1 + v % (TLS_WHY_N - 1), f.qid = 0;
                if (f.type == TLS_F_QUERY) f.len = NEXT;
                if (twist & 1) {
                    const uint32_t x = NEXT;
                    switch (twist >> 1 & 7) {
                        case 0: f.type = (uint16_t)x; break;
                        case 1: f.flags = (uint16_t)x; break;
                        case 2: f.len = x * 16; break;
                        case 3: f.slot = x < 128 ? x : ~x; break;
                        case 4: f.gen += x < 128 ? x : (uint64_t)0 - (256 - x); break;
                        case 5: f.aux = x; break;
                        default: f.qid = x; break;
                    }
                }
                put(g_mem->q, &g_mem->q_tail.v, &tail_pos, &f);
                break;
            }
            case 6: {                      /* the head of the A ring, anywhere */
                const uint8_t v = NEXT;
                const uint32_t h = atomic_load(&g_mem->a_head.v);
                atomic_store(&g_mem->a_head.v, v & 1 ? h + v * 8 : h - v);
                honest_head = false;
                break;
            }
            case 7: if (honest_head) read_answers(&a, seen, 1 + NEXT % 8); break;
            case 8: {
                tls_open_msg_t m;
                const int r = tls_back_open(&b, 0, &m);
                must(r < 0 || (m.gen == b.gen && (uint32_t)r == m.slot && m.slot < SLOTS && m.magic == TLS_OPEN_MAGIC && m.zero == 0));
                if (r >= 0 && s == 3) tls_back_unopen(&b, m.slot);
                break;
            }
            case 9: tls_back_close(&b, s, slot[s].gen - (NEXT == 1)); break;
            case 10:                       /* a parked query gets its end, perhaps for the second time */
                if (np > 0) {
                    const uint32_t k = NEXT % np;
                    const size_t len = NEXT * 5u;
                    if (tls_back_end(&b, &parked[k], len ? text : NULL, len) && s != 3) parked[k] = parked[--np];
                }
                break;
            case 11: case 12:
                now += NEXT * (s ? 1000 : 10);
                must(tls_back_tick(&b, now) == !b.broken);
                if (b.tick != tick && !b.broken) {
                    tick = b.tick;
                    const tls_broken_t bad = tls_xfers_tick(&t, tick);
                    if (bad != TLS_OK) tls_back_break(&b, bad);
                    must(b.broken == bad);
                }
                break;
            case 16: case 17: {            /* the answer to a parked query is a transfer */
                const int c = tls_xfers_free(&t);
                if (np == 0 || c < 0) break;
                must(!th[c].runs);
                const uint8_t v = NEXT;
                const tls_query_t q = parked[v % np];
                if (!tls_back_room(&b)) break;
                tail = b.a.pos;            /* (it may have written a CLOSE that waited) */
                tls_xout_t *const x = tls_xfers_take(&t, c, q.slot, q.gen);
                tls_x_limits(x, (v & 0x40) * 100, v & 0x80 ? now + 5000 : 0, now);
                must(x->use > 0 && x->use <= TLS_X_USE_MAX && x->epoch == 1);
                th[c].runs = v & 0x20;
                th[c].marked = false;
                const int r = th[c].runs ? tls_back_xfer(&b, &q, (uint32_t)c, x->use) : 0;
                must(r >= 0);
                if (r > 0) tls_xfers_named(&t, c);
                else tls_xfers_unnamed(&t, c, th[c].runs);
                if (r > 0 || b.broken) parked[v % np] = parked[np - 1], np--;
                break;
            }
            case 18: case 19: case 20: {   /* a step of a thread */
                const uint8_t v = NEXT;
                const uint32_t c = v & 3;
                tls_xout_t *const x = &t.x[c];
                if (!th[c].runs) break;
                const bool work = tls_x_work(x);
                int r;
                if (th[c].marked) {
                    r = tls_x_released(x, now);
                    must(r <= 0 || work);
                } else if (v & 0x80) {
                    if (v & 0x40) {
                        tls_x_mark(x, TLS_X_ANSWER);
                        tls_x_gone(x);
                        th[c].runs = false;
                        break;
                    }
                    tls_x_mark(x, TLS_X_COMPLETE);
                    th[c].marked = true;
                    r = 0;
                } else {
                    r = tls_x_put(x, text, 12 + (v >> 2) * 40u, now);
                }
                if (r < 0) must(x->why != NULL);
                if (r < 0) tls_x_mark(x, TLS_X_ABORTED);
                if (r < 0 || (r > 0 && th[c].marked)) {
                    tls_x_gone(x);
                    th[c].runs = false;
                }
                must(x->r.pos - x->r.seen <= CAP);
                (void)tls_x_wait_ms(x, now);
                break;
            }
            case 21: case 22: {            /* a word of a channel: what an honest karidns-tls would write, or anything */
                const uint8_t v = NEXT, w = NEXT;
                tls_xmem_t *const m = &g_mem->x[v & 3];
                const uint32_t to = t.x[v & 3].r.pos, x = v & 0x80 ? w : v & 0x40 ? to : t.x[v & 3].use;
                if ((v >> 2 & 7) == 0) atomic_store(&m->tail.v, x);
                if ((v >> 2 & 7) == 1) atomic_store(&m->end.v, (uint64_t)x << 32 | w);
                if ((v >> 2 & 7) == 2) atomic_store(&m->wait.v, x);
                if ((v >> 2 & 7) == 3) atomic_store(&m->head.v, x);
                if ((v >> 2 & 7) == 4) atomic_store(&m->moved.v, x);
                if ((v >> 2 & 7) >= 5) atomic_store(&m->rel.v, (v >> 2 & 7) == 7 ? x | TLS_X_CUT : x);
                break;
            }
            default: {                     /* a turn */
                tls_back_got_t e;
                memset(&e, 0, sizeof(e));
                const uint32_t pos = b.q.pos;
                const bool work = tls_back_work(&b);
                const uint32_t need = b.need;
                const tls_back_event_t r = tls_back_next(&b, &e, g_buf);
                if (!work && need == 0) must(r == TLS_B_NONE || r == TLS_B_FULL || r == TLS_B_BROKEN);
                must((r == TLS_B_BROKEN) == (b.broken != TLS_OK));
                if (r == TLS_B_NONE || r == TLS_B_FULL) must(b.q.pos == pos);
                if (r > TLS_B_FULL) must(b.q.pos - pos >= TLS_FRAME_HDR && b.q.pos - pos <= CAP);
                if (r == TLS_B_QUERY) {
                    must(e.len <= CAP - TLS_FRAME_HDR && e.q.slot < SLOTS && e.q.epoch == 1 && slot[e.q.slot].state == TLS_S_UP && slot[e.q.slot].gen == e.q.gen && slot[e.q.slot].nopen > 0);
                    for (uint32_t k = 0; k < e.len; k++) must(g_buf[k] == g_mem->q[(pos + TLS_FRAME_HDR + k) % CAP]);
                    if (np < 8 && s) parked[np++] = e.q;
                    else must(tls_back_end(&b, &e.q, text, 12 + s * 100));      /* (there is room: it was looked at before the query was taken) */
                }
                if (r == TLS_B_CLOSED) tls_xfers_closed(&t, e.q.slot, e.q.gen);
                if (r == TLS_B_CLOSED) must(e.why >= 1 && e.why < TLS_WHY_N && slot[e.q.slot].state == TLS_S_FREE);
                break;
            }
        }
        (void)tls_back_wants(&b);
        (void)tls_back_work(&b);
        check(&b);
        if (was != TLS_OK) must(b.broken == was && b.a.pos == tail);
        if (atomic_load(&stats.late_answers) != late) must(b.a.pos == tail);
    }
    if (honest_head) read_answers(&a, seen, 1000);
    /* a new link: nothing of the old one counts */
    tls_back_down(&b);
    tls_xfers_down(&t);
    must(tls_xfers_free(&t) == -1);
    for (uint32_t k = 0; k < np; k++) must(tls_back_end(&b, &parked[k], text, 12));
    memset(g_mem, 0, offsetof(tls_link_mem_t, q));
    tls_back_link(&b, g_mem, 2, now);
    tls_xfers_link(&t, g_mem, 2);
    for (uint32_t k = 0; k < 100; k++) must(tls_xfers_tick(&t, tick + k) == TLS_OK);
    for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) {
        if (th[k].runs) must(tls_x_put(&t.x[k], text, 12, now) == -1);
        if (th[k].runs) tls_x_gone(&t.x[k]);
    }
    must(tls_xfers_free(&t) == 0);
    for (uint32_t k = 0; k < np; k++) must(tls_back_end(&b, &parked[k], text, 12) && b.a.pos == 0);
    check(&b);
    return 0;
}

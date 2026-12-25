/*
 * fuzz_tls_frames_proxy.c - the side of karidns-tls (src/tls/tls_conn.c, src/tls/tls_ring.c) against a Backend that has been taken over (0.8 A3): it must not get at the TLS keys.
 *
 * The input is a list of steps: raw octets and positions in the A ring, frames that are nearly right, opening messages, and between them what the clients do: octets, the end of their
 * side, resets, reading, and another ca-file.  Zone transfers too: XFER, and messages, end marks and words in the channels.  After each step the pool must be what the queues say, and whatever the Backend did, what goes into the Q ring keeps the rules that an honest Backend checks: READY
 * first, never more than 16 queries open, CLOSED once and last; a channel is given back only under the number that XFER said.  A link that was called broken stays so and gives nothing.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tls_conn.h"

#define CONNS 4u
#define CAP 4096u
#define CHUNKS 24u
#define CHANS 4u                           /* channels that the steps use */

#define must(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

static tls_link_mem_t *g_mem;
static uint8_t *g_buf;                     /* exactly TLS_FRAME_MAX octets */
static tls_chunk_t *g_chunk;

/* A frame as the peer writes it: without a look at what is still in use */
static void put(uint8_t *ring, _Atomic uint32_t *tail, uint32_t *pos, tls_frame_t *f) {
    f->magic = TLS_FRAME_MAGIC;
    for (uint32_t k = 0; k < sizeof(*f); k++) ring[(*pos + k) % CAP] = ((const uint8_t *)f)[k];
    for (uint32_t k = 0; k < f->len && k < CAP; k++) ring[(*pos + TLS_FRAME_HDR + k) % CAP] = (uint8_t)k;
    *pos += tls_frame_size(f->len);
    atomic_store(tail, *pos);
}

typedef struct { uint64_t gen; int up; bool over; uint32_t last_qid, n; } seen_t;

static void check(const tls_front_t *f) {
    uint32_t used = 0, up = 0, nx = 0;
    for (uint32_t i = 0; i < CONNS; i++) {
        const tls_conn_t *const c = &f->conn[i];
        const tls_queue_t *const q[2] = { &c->in, &c->out };
        for (int j = 0; j < 2; j++) {
            uint32_t octets = 0, last = 0;
            for (uint32_t x = q[j]->head; x; x = f->pool.c[x - 1].next) {
                must(x <= f->pool.fresh && ++used <= CHUNKS);
                const tls_chunk_t *const k = &f->pool.c[x - 1];
                must(k->from < k->to && k->to <= sizeof(k->data));
                octets += (uint32_t)(k->to - k->from);
                last = x;
            }
            must(octets == q[j]->octets && last == q[j]->tail);
        }
        up += c->state == TLS_C_UP || c->state == TLS_C_DRAIN || c->state == TLS_C_LAST;
        must(c->state <= TLS_C_GONE && c->nopen <= TLS_OPEN_MAX);
        must((c->state != TLS_C_FREE && c->state != TLS_C_GONE) || (c->in.octets == 0 && c->out.octets == 0 && c->nopen == 0));
        must(c->state != TLS_C_LAST || (c->in.octets == 0 && c->nopen == 0));
        must(c->x_front + c->x_left <= c->out.octets && (c->x_left || !c->x_front) && (c->nx == 0 || c->state == TLS_C_UP || c->state == TLS_C_DRAIN));
        uint32_t of_c = 0;
        for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) of_c += f->x[k].use != 0 && f->x[k].slot == i;
        must(of_c == c->nx);
        nx += c->nx;
    }
    must(used == f->pool.used && up == f->up && nx == f->nx && f->broken < TLS_BAD_N);
}

/* An honest reader of the Q ring */
static void read_queries(const tls_front_t *f, tls_ring_t *q, seen_t *seen) {
    tls_frame_t h;
    tls_broken_t why = TLS_OK;
    int r;
    while ((r = tls_ring_get(q, &h, g_buf, &why)) > 0) {
        must(h.slot < CONNS && h.gen != 0 && h.gen <= f->last_gen);
        seen_t *const s = &seen[h.slot];
        if (h.gen != s->gen) {
            must(h.gen > s->gen);
            *s = (seen_t){ .gen = h.gen };
        }
        must(!s->over);
        if (h.type == TLS_F_READY) {
            must(!s->up && h.len == 0 && (h.aux == 0x0303 || h.aux == 0x0304) && h.flags <= 3);
            s->up = 1;
        } else if (h.type == TLS_F_QUERY) {
            must(s->up && h.flags == 0 && h.aux == 0 && (s->n++ == 0 || h.qid == s->last_qid + 1));
            s->last_qid = h.qid;
        } else {
            must(h.type == TLS_F_CLOSED && h.len == 0 && h.flags == 0 && h.qid == 0 && h.aux >= 1 && h.aux < TLS_WHY_N);
            s->over = true;
        }
    }
    must(r == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint8_t text[TLS_FRAME_MAX] = { 0 };
    static tls_shm_t stats;
    tls_conn_t conn[CONNS];
    tls_front_t f;
    tls_ring_t q;
    uint32_t tail_pos = 0;                 /* of the peer */
    seen_t seen[CONNS];
    int64_t now = 0;
    bool honest_head = true;
    if (!g_mem) {
        g_mem = aligned_alloc(4096, sizeof(*g_mem));
        g_buf = malloc(TLS_FRAME_MAX);
        g_chunk = malloc(CHUNKS * sizeof(*g_chunk));
        if (!g_mem || !g_buf || !g_chunk) abort();
        memset(g_mem, 0, sizeof(*g_mem));
    }
    memset(g_mem, 0, offsetof(tls_link_mem_t, q));
    memset(g_mem->a, 0, CAP);
    for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) memset(&g_mem->x[k], 0, k < CHANS ? 4096 + CAP : 4096);
    tls_ring_t xw[CHANS];                  /* the threads of the peer */
    uint32_t xuse[CHANS] = { 0 };
    for (uint32_t k = 0; k < CHANS; k++) tls_ring_x_writer(&xw[k], &g_mem->x[k], CAP);
    memset(conn, 0, sizeof(conn));
    memset(seen, 0, sizeof(seen));
    const uint32_t chunks = size ? 1 + data[0] % CHUNKS : 1;
    tls_front_init(&f, g_mem, conn, CONNS, 2, g_chunk, chunks, 30000, &stats);
    tls_ring_q_reader(&q, g_mem);
    f.q.cap = f.a.cap = q.cap = f.x_cap = CAP;
    size_t i = 1;
#define NEXT (i < size ? data[i++] : 0)
    while (i < size) {
        const uint8_t op = NEXT;
        const uint32_t sl = op >> 5 & 3;
        tls_conn_t *const c = &conn[sl];
        uint32_t rel[TLS_XFER_CHANNELS], use[TLS_XFER_CHANNELS];
        for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) {
            rel[k] = atomic_load(&g_mem->x[k].rel.v);
            use[k] = f.x[k].use;
        }
        const tls_broken_t was = f.broken;
        const uint32_t tail = f.q.pos;
        switch (op & 31) {
            case 0: {                      /* raw octets behind the tail, and any new tail */
                uint32_t n = NEXT;
                for (uint32_t k = 0; k < n && i < size; k++) g_mem->a[(tail_pos + k) % CAP] = data[i++];
                const uint8_t move = NEXT;
                tail_pos += move & 1 ? move : (move & 0x7eu) * 4;
                atomic_store(&g_mem->a_tail.v, tail_pos);
                break;
            }
            case 1: case 2: case 3: {      /* a frame, right but for one thing at most */
                static const uint16_t type[] = { TLS_F_ANSWER, TLS_F_NONE, TLS_F_CLOSE };
                const uint8_t v = NEXT, twist = NEXT;
                tls_frame_t h = { .type = type[(op & 31) - 1], .slot = sl, .gen = c->gen, .qid = c->nopen ? c->open_qid[v % c->nopen] : v };
                if (h.type == TLS_F_CLOSE) h.qid = 0;
                if (h.type == TLS_F_ANSWER) h.len = 12 + NEXT * 14u;
                if (twist & 1) {
                    const uint32_t x = NEXT;
                    switch (twist >> 1 & 7) {
                        case 0: h.type = (uint16_t)x; break;
                        case 1: h.flags = (uint16_t)x; break;
                        case 2: h.len = x * 16; break;
                        case 3: h.slot = x < 128 ? x : ~x; break;
                        case 4: h.gen += x < 128 ? x : (uint64_t)0 - (256 - x); break;
                        case 5: h.aux = x; break;
                        default: h.qid = x; break;
                    }
                }
                put(g_mem->a, &g_mem->a_tail.v, &tail_pos, &h);
                break;
            }
            case 4: {                      /* the head of the Q ring, anywhere */
                const uint8_t v = NEXT;
                const uint32_t h = atomic_load(&g_mem->q_head.v);
                atomic_store(&g_mem->q_head.v, v & 1 ? h + v * 8 : h - v);
                honest_head = false;
                break;
            }
            case 5: {                      /* an opening message */
                const uint8_t twist = NEXT;
                tls_open_msg_t m = { .magic = TLS_OPEN_MAGIC, .slot = sl, .listener = twist >> 7, .gen = f.last_gen + 1 };
                if ((twist & 7) == 7) ((uint8_t *)&m)[NEXT % sizeof(m)] ^= (uint8_t)(1u << (twist >> 3 & 7));
                const tls_conn_t *const o = tls_front_open(&f, &m, (twist & 7) != 6, now);
                must((o == NULL) == (f.broken != TLS_OK));
                break;
            }
            case 6: {
                const uint8_t v = NEXT;
                tls_front_ready(&f, c, 0x0303 + (v & 1), v >> 1 & 3, 1, now);
                break;
            }
            case 7: case 8: {              /* octets of the client */
                uint32_t n = NEXT;
                if ((op & 31) == 8) n *= 20;
                const uint8_t head[2] = { (uint8_t)(n >> 8), (uint8_t)n };
                const uint8_t part = NEXT;
                if (tls_front_reads(c) && tls_front_received(&f, c, part & 1 ? data + i - 1 : head, part & 1 ? 1 : 2, now) && !(part & 2)) (void)tls_front_received(&f, c, text, n, now);
                break;
            }
            case 9: if (tls_front_reads(c)) tls_front_end(&f, c, NEXT & 1, now); break;
            case 10: tls_front_fail(&f, c, TLS_WHY_LOST); break;
            case 11: {
                const uint8_t *p;
                const size_t n = tls_front_out(&f, c, &p), all = tls_front_gather(&f, c, g_buf, TLS_FRAME_MAX);
                must(n <= all && all <= c->out.octets && (n == 0 || (p[0] == g_buf[0] && p[n - 1] == g_buf[n - 1])));
                tls_front_sent(&f, c, NEXT & 1 ? all : n, now);
                break;
            }
            case 12:
                now += NEXT * 100;
                (void)tls_front_tick(&f, now);
                break;
            case 13:
                for (tls_conn_t *k; (k = tls_front_next(&f)) != NULL;) {
                    must(k->state != TLS_C_FREE);
                    if (tls_front_over(k)) tls_front_closed(&f, k);
                }
                break;
            case 14: {
                const bool work = tls_front_work(&f), any = f.send.head != NULL;
                const int r = tls_front_queries(&f);
                must(work || r <= 0 || !any);
                break;
            }
            case 16: case 17: {            /* the next use of a channel, and its XFER; or that again, or another one */
                const uint8_t v = NEXT, twist = NEXT;
                const uint32_t ch = v & (CHANS - 1);
                if (twist & 1 || !xuse[ch]) {
                    xuse[ch]++;
                    atomic_store(&g_mem->x[ch].tail.v, 0);
                    atomic_store(&g_mem->x[ch].head.v, 0);
                    atomic_store(&g_mem->x[ch].end.v, 0);
                    atomic_store(&g_mem->x[ch].rel.v, 0);
                    rel[ch] = 0;
                    tls_ring_x_writer(&xw[ch], &g_mem->x[ch], CAP);
                }
                tls_frame_t h = { .type = TLS_F_XFER, .slot = sl, .gen = c->gen, .qid = c->nopen ? c->open_qid[(v >> 2) % c->nopen] : v, .aux = ch << 24 | xuse[ch] };
                if ((twist & 14) == 14) h.aux ^= 1u << (twist >> 4) * 2;
                if ((twist & 14) == 12) h.gen -= twist >> 4;
                put(g_mem->a, &g_mem->a_tail.v, &tail_pos, &h);
                break;
            }
            case 18: case 19: {            /* a message in a channel, right but for one thing at most */
                const uint8_t v = NEXT, twist = NEXT;
                const uint32_t ch = v & (CHANS - 1);
                tls_frame_t h = { .type = TLS_F_DATA, .slot = ch, .gen = xuse[ch], .len = 12 + (v >> 2) * 20u };
                if ((twist & 7) == 7) ((uint8_t *)&h)[4 + NEXT % 28] ^= (uint8_t)(1u << (twist >> 3 & 7));
                h.len %= CAP;
                const struct iovec iov = { (void *)(uintptr_t)text, h.len };
                (void)tls_ring_put(&xw[ch], &h, &iov, 1);
                break;
            }
            case 20: {                     /* the end of a use */
                const uint8_t v = NEXT;
                const uint32_t ch = v & (CHANS - 1);
                atomic_store(&g_mem->x[ch].end.v, tls_x_end(xuse[ch], v >> 2 & 3, xw[ch].pos + (v >= 0xe0 ? 8 : 0)));
                break;
            }
            case 21: {                     /* any word of a channel */
                const uint8_t v = NEXT;
                const uint32_t ch = v & (CHANS - 1), x = NEXT * (v & 0x80 ? 8u : 1u);
                if ((v >> 2 & 3) == 0) atomic_store(&g_mem->x[ch].tail.v, x);
                if ((v >> 2 & 3) == 1) atomic_store(&g_mem->x[ch].head.v, x);
                if ((v >> 2 & 3) == 2) atomic_store(&g_mem->x[ch].wait.v, x);
                if ((v >> 2 & 3) == 3) atomic_store(&g_mem->x[ch].end.v, (uint64_t)x << 32 | (uint64_t)xuse[ch] << 40 | NEXT);
                break;
            }
            case 24:                       /* the ca-file of the listener has changed: no octet of this client goes to the Backend any more */
                tls_front_drain(&f, c);
                must(c->state != TLS_C_UP && (c->state != TLS_C_DRAIN || (c->in.octets == 0 && !tls_front_reads(c))));
                break;
            case 25: {                     /* how much the client's kernel has */
                const uint32_t on_way = NEXT * 64u;
                must(!tls_front_awaits(&f, c) || c->nended > 0);
                tls_front_on_way(&f, c, on_way, now);
                must(on_way || !tls_front_awaits(&f, c));
                break;
            }
            case 22: case 23: {
                const bool work = tls_front_work(&f), any = tls_ring_any(&f.a) || f.send.head != NULL;
                const int r = tls_front_transfers(&f, g_buf, now);
                must((r < 0) == (f.broken != TLS_OK) && (work || any || r == 0));
                (void)tls_front_rings(&f);
                break;
            }
            default: {
                const int r = tls_front_answers(&f, 1 + (int)sl, g_buf, now);
                must((r < 0) == (f.broken != TLS_OK));
                break;
            }
        }
        (void)tls_front_wants(&f);
        (void)tls_front_work(&f);
        check(&f);
        for (uint32_t k = 0; k < TLS_XFER_CHANNELS; k++) {      /* (what is given back is the use that ran here, or the one of an XFER that was read just now) */
            const uint32_t r = atomic_load(&g_mem->x[k].rel.v);
            must(r == rel[k] || (r & ~TLS_X_CUT) == use[k] || (op & 31) == 15 || (op & 31) > 25);
        }
        if (was != TLS_OK) must(f.broken == was && f.q.pos == tail);
        if (honest_head) read_queries(&f, &q, seen);
    }
    return 0;
}

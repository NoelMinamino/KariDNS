/*
 * fuzz_tls_peer_frames.c - the places for connections to primaries and NOTIFY targets (0.8 A3 PR 3), each side against the other one when that has been taken over.
 *
 * The first octet chooses the side.  The rest is a list of steps: raw octets and positions in the ring that the side reads, frames that are nearly right, and any word of the place.
 *   the Backend (dns_tls_peer.c): a message is given only with 12 to 65,535 octets, behind one UP and under the right place and use; once it is over it stays so and gives nothing; what broke a rule is
 *     told to kd-tls, and nothing else is
 *   karidns-tls (src/tls/tls_peer.c): one request, 12 to TLS_R_MAX octets, behind the UP; a place comes back under the use that ran there
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_tls_peer.h"
#include "tls_peer.h"

#define must(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

static tls_peer_mem_t *g_mem;
static uint8_t *g_buf, *g_req, *g_up;      /* exactly as long as what may be written there */
static uint32_t g_epoch;
static tls_shm_t g_shm;

/* A frame as the peer writes it: without a look at what is still in use */
static void put(uint8_t *ring, uint32_t cap, _Atomic uint32_t *tail, uint32_t *pos, tls_frame_t *f) {
    f->magic = TLS_FRAME_MAGIC;
    for (uint32_t k = 0; k < sizeof(*f); k++) ring[(*pos + k) % cap] = ((const uint8_t *)f)[k];
    *pos += tls_frame_size(f->len);
    atomic_store(tail, *pos);
}

/* One field of a frame gets another value */
static void twisted(tls_frame_t *h, uint8_t twist, uint32_t x) {
    switch (twist >> 1 & 7) {
        case 0: h->type = (uint16_t)x; break;
        case 1: h->flags = (uint16_t)x; break;
        case 2: h->len = x * 300; break;
        case 3: h->slot = x; break;
        case 4: h->gen += x; break;
        case 5: h->aux = x; break;
        default: h->qid = x; break;
    }
}

#define NEXT (i < size ? data[i++] : 0)

static void backend(const uint8_t *data, size_t size) {
    tls_link_t *const l = &g_tls_cli.link[0];
    size_t i = 1;
    uint32_t pos = 0, messages = 0;
    int why;
    l->epoch = ++g_epoch;
    l->peer = g_mem;
    atomic_store(&l->used, true);
    atomic_store(&l->gone, false);
    atomic_store(&l->bad, TLS_OK);
    atomic_store(&l->users, 1);
    for (int k = 0; k < TLS_LINK_FDS_MAX; k++) l->fd[k] = -1;
    tls_peers_link(l);
    tls_peer_t *const p = tls_peer_take(false, false, &why);
    must(p && p->i == 0 && atomic_load(&l->users) == 2);
    p->dialed = true;
    tls_pmem_t *const m = p->m;
    bool up = false;
    while (i < size) {
        switch (NEXT % 8) {
            case 0: {                      /* raw octets behind the tail, and any new tail */
                const uint32_t n = NEXT;
                for (uint32_t k = 0; k < n && i < size; k++) m->p[(pos + k) % TLS_P_CAP] = data[i++];
                const uint8_t move = NEXT;
                pos += move & 1 ? move : move * 4u;
                atomic_store(&m->p_tail.v, pos);
                break;
            }
            case 1: case 2: {
                const uint8_t v = NEXT, twist = NEXT;
                tls_frame_t h = { .type = TLS_F_DATA, .slot = p->i, .gen = p->use, .len = 12 + v * 257u % 65524 };
                if (v & 1) h.type = TLS_F_UP, h.len = sizeof(tls_up_msg_t);
                if (twist & 1) twisted(&h, twist, NEXT);
                put(m->p, TLS_P_CAP, &m->p_tail.v, &pos, &h);
                break;
            }
            case 3: {                      /* an end mark, right but for one thing at most */
                const uint8_t v = NEXT;
                atomic_store(&m->note.v, v);
                atomic_store(&m->end.v, tls_x_end(p->use + (v >> 5 == 7), 1 + (v & 31) % (TLS_E_N + 1), pos + (v >> 5 == 6 ? 8 : 0)));
                break;
            }
            case 4: {
                const uint8_t kind = NEXT, at = NEXT;
                atomic_store(&m->end.v, (uint64_t)p->use << 40 | (uint64_t)kind << 32 | at);
                break;
            }
            case 5: if (NEXT == 7) atomic_store(&l->gone, true); break;
            case 6: atomic_store(&m->p_tail.v, pos + NEXT * 8); break;
            default: {
                uint32_t len = 0;
                const bool over = p->why != TLS_E_RUNS;
                const uint32_t head = p->in.pos;
                const int r = tls_peer_step(p, up ? g_buf : g_up, &len);
                must(!over || (r == -1 && p->in.pos == head));
                must((r == -1) == (p->why != TLS_E_RUNS));
                if (r == 1) {
                    must(up ? len >= 12 && len <= TLS_FRAME_MAX : len == sizeof(tls_up_msg_t));
                    must(p->up && p->in.pos == head + tls_frame_size(len));
                    messages += up;
                    up = true;
                }
                must((p->why == TLS_E_RULES) == (atomic_load(&l->bad) != TLS_OK));
                must(p->why == TLS_E_RUNS || p->why == TLS_E_RULES || p->why == TLS_E_LINK || p->why < TLS_E_N);
                break;
            }
        }
    }
    const uint32_t use = p->use;
    tls_peer_give(p);
    must(atomic_load(&l->users) == 1 && atomic_load(&m->bye.v) == use);
    must(tls_peers_tick(l, 1) == (tls_broken_t)atomic_load(&l->bad));
    atomic_store(&l->used, false);
}

static void karidns_tls(const uint8_t *data, size_t size) {
    static const uint8_t text[2000] = { 0 };
    tls_pfront_t f;
    size_t i = 1;
    uint32_t pos = 0, use = 0;
    int asked = 0;
    tls_pmem_t *const m = &g_mem->place[1];
    tls_pf_init(&f, g_mem, 2);
    while (i < size) {
        const tls_broken_t was = f.broken;
        const uint32_t out = f.p[1].out.pos;
        const bool used = f.p[1].use != 0;
        switch (NEXT % 11) {
            case 0: {
                const uint8_t twist = NEXT;
                tls_dial_msg_t d = { .magic = TLS_DIAL_MAGIC, .place = 1, .use = use + 1 };
                if ((twist & 7) == 7) ((uint8_t *)&d)[NEXT % 12] ^= (uint8_t)(1u << (twist >> 3 & 7));
                if (!used && !(twist & 0x40)) {      /* an honest beginning */
                    memset(m, 0, 4096);
                    pos = 0;
                    asked = 0;
                }
                atomic_store(&m->use.v, use + 1);
                const int r = tls_pf_open(&f, &d);
                must(r == 1 || (r == -1 && f.broken != TLS_OK));
                if (r == 1) use = d.use;
                break;
            }
            case 1: {
                const uint32_t n = NEXT;
                for (uint32_t k = 0; k < n && i < size; k++) m->r[(pos + k) % TLS_R_CAP] = data[i++];
                pos += NEXT * 8u;
                atomic_store(&m->r_tail.v, pos);
                break;
            }
            case 2: {
                const uint8_t v = NEXT, twist = NEXT;
                tls_frame_t h = { .type = TLS_F_DATA, .slot = 1, .gen = use, .len = 12 + v * 16u };
                if (twist & 1) twisted(&h, twist, NEXT);
                put(m->r, TLS_R_CAP, &m->r_tail.v, &pos, &h);
                break;
            }
            case 3: atomic_store(&m->r_tail.v, atomic_load(&m->r_tail.v) + NEXT - 128u); break;
            case 4: {
                const uint8_t v = NEXT;
                const uint32_t h = atomic_load(&m->p_head.v);
                atomic_store(&m->p_head.v, v & 1 ? h + v * 8u : v & 2 ? out : h - v);
                break;
            }
            case 5: atomic_store(&m->bye.v, NEXT & 1 ? use : NEXT); break;
            case 6:
                if (used) {
                    const tls_up_msg_t u = { .version = 0x0304 };
                    must(tls_pf_up(&f, 1, &u) >= 0 || f.broken != TLS_OK);
                }
                break;
            case 7: if (used) must(tls_pf_data(&f, 1, text, 12 + NEXT * 7u) >= 0 || f.broken != TLS_OK); break;
            case 8: if (used) tls_pf_end(&f, 1, TLS_E_LOST, 1); break;
            case 9:
                if (used && f.broken == TLS_OK) {
                    const int n = tls_pf_request(&f, 1, g_req);
                    must(n == 0 || n == -1 || (n >= 12 && n <= (int)TLS_R_MAX && f.p[1].up && ++asked == 1));
                    must((n == -1) == (f.broken != TLS_OK));
                }
                break;
            default:
                if (used && f.broken == TLS_OK) {
                    const int left = tls_pf_left(&f, 1);
                    must((left == -1) == (f.broken != TLS_OK));
                    if (left == 1) {
                        tls_pf_close(&f, 1);
                        must(atomic_load(&m->rel.v) == use && f.used == 0);
                    }
                }
                break;
        }
        must(f.used == (f.p[1].use != 0) && f.p[0].use == 0 && (was == TLS_OK || f.broken == was));
        (void)tls_pf_work(&f);
        must((tls_pf_wants(&f) & TLS_WANT_ROOM) == 0 || (f.p[1].need && f.p[1].use));
        (void)tls_pf_rings(&f);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_mem) {
        g_mem = aligned_alloc(4096, sizeof(*g_mem));
        g_buf = malloc(TLS_FRAME_MAX);
        g_req = malloc(TLS_R_MAX);
        g_up = malloc(sizeof(tls_up_msg_t));
        if (!g_mem || !g_buf || !g_req || !g_up) abort();
        memset(g_mem, 0, sizeof(*g_mem));
        g_tls_cli.shm = &g_shm;
    }
    if (size < 2) return 0;
    memset(&g_mem->place[1], 0, 4096);
    if (data[0] & 1) backend(data, size);
    else {
        atomic_store(&g_mem->place[0].use.v, 0);      /* (what backend() left: a message with a flipped bit that names place 0 would be a right one) */
        karidns_tls(data, size);
    }
    return 0;
}

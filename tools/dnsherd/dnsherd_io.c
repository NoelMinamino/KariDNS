/* dnsherd: the sockets and the worker thread.  Every query leaves from a socket of its own (a new source port, RFC 5452 9.2), as a stub resolver's does; it is
 * closed with the try, so an answer that comes later finds nobody. */
#include "dnsherd.h"
#include "dnsherd_loop.h"
#include "dq_tcp_rx.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/tcp.h>
#endif

#define NIL 0xFFFFFFFFu
#define RXMAX 65535
#define WAIT_MAX_NS 20000000ull   /* the longest sleep: the stop flag is looked at */
#define RX_BURST 32      /* reads and messages of one socket in a turn: a server that never stops sending does not keep the worker from the deadlines, the other
                          * sockets, the arrivals and the stop flag */
#define PEND_TURN 128    /* sockets with messages left over that are looked at in a turn, as many as events */

/* ---------------------------------------------------------------- addresses */
int hd_resolve(const char *s, int port, struct sockaddr_storage *ss, socklen_t *len, char *err, size_t errlen) {
    char host[256], ps[8];
    int p = port;
    if (!dq_split_hostport(s, host, sizeof host, &p)) { snprintf(err, errlen, "bad server '%.100s'", s); return -1; }
    if (!dq_hostport_strict(s, host, sizeof host, &p)) p = port;   /* (no port of its own) */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_DGRAM;
    snprintf(ps, sizeof ps, "%d", p);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) { snprintf(err, errlen, "cannot resolve '%.100s'", host); return -1; }
    memcpy(ss, res->ai_addr, (size_t)res->ai_addrlen);
    *len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

#ifdef _WIN32
int hd_src_iface(hd_cfg_t *c, char *err, size_t errlen) { (void)c; snprintf(err, errlen, "--bind-iface is not available on Windows: name the addresses with --bind-addrs"); return -1; }
#else
int hd_src_iface(hd_cfg_t *c, char *err, size_t errlen) {
    struct ifaddrs *ifa;
    unsigned before = c->nsrc;
    if (getifaddrs(&ifa) < 0) { snprintf(err, errlen, "cannot list the interfaces: %s", strerror(errno)); return -1; }
    for (const struct ifaddrs *p = ifa; p && c->nsrc < HD_MAXSRC; p = p->ifa_next) {
        if (!p->ifa_addr || strcmp(p->ifa_name, c->iface)) continue;
        hd_addr_t *a = &c->src[c->nsrc];
        memset(a, 0, sizeof *a);
        if (p->ifa_addr->sa_family == AF_INET) {
            memcpy(a->ip, &((const struct sockaddr_in *)(const void *)p->ifa_addr)->sin_addr, 4);
        } else if (p->ifa_addr->sa_family == AF_INET6) {
            const struct in6_addr *i6 = &((const struct sockaddr_in6 *)(const void *)p->ifa_addr)->sin6_addr;
            if (IN6_IS_ADDR_LINKLOCAL(i6)) continue;   /* (it reaches nothing beyond the link, and needs a scope) */
            memcpy(a->ip, i6, 16);
            a->v6 = true;
        } else {
            continue;
        }
        c->nsrc++;
    }
    freeifaddrs(ifa);
    if (c->nsrc > before) return 0;
    snprintf(err, errlen, "--bind-iface: no usable address on '%.60s'", c->iface);
    return -1;
}
#endif

static socklen_t sock_addr(struct sockaddr_storage *ss, const uint8_t *ip, bool v6) {
    memset(ss, 0, sizeof *ss);
    if (v6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)(void *)ss;
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_addr, ip, 16);
        return sizeof *a;
    }
    struct sockaddr_in *a = (struct sockaddr_in *)(void *)ss;
    a->sin_family = AF_INET;
    memcpy(&a->sin_addr, ip, 4);
    return sizeof *a;
}

/* a source address that is no address of this host (-b): the socket may be bound to it all the same */
static int any_source(dq_sock_t s, bool v6) {
    int on = 1;
#if defined(__FreeBSD__)
    return v6 ? setsockopt(s, IPPROTO_IPV6, IPV6_BINDANY, &on, sizeof on) : setsockopt(s, IPPROTO_IP, IP_BINDANY, &on, sizeof on);
#elif defined(__linux__)
#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif
    return v6 ? setsockopt(s, IPPROTO_IPV6, IPV6_FREEBIND, &on, sizeof on) : setsockopt(s, IPPROTO_IP, IP_FREEBIND, &on, sizeof on);
#else
    (void)s; (void)v6; (void)on;
#ifdef _WIN32
    WSASetLastError(WSAEOPNOTSUPP);
#else
    errno = EOPNOTSUPP;
#endif
    return -1;
#endif
}

/* the source address of a client: the same one all through the run; NULL = the kernel's choice */
static const uint8_t *source_of(const hd_run_t *r, unsigned client, bool v6, uint8_t buf[16]) {
    if (r->cfg->pfx.on) {
        uint64_t rng = (r->cfg->seed ^ ((uint64_t)client + 1) * 0x9E3779B97F4A7C15ull) | 1;
        dq_rng_next(&rng);
        dq_prefix_pick(&r->cfg->pfx, &rng, buf);
        return buf;
    }
    if (v6) return r->nsrc6 ? r->src6[client % r->nsrc6].ip : NULL;
    return r->nsrc4 ? r->src4[client % r->nsrc4].ip : NULL;
}

static int bind_src(const hd_run_t *r, dq_sock_t s, const uint8_t *ip, bool v6) {
    struct sockaddr_storage ss;
    if (r->cfg->pfx.on && any_source(s, v6) < 0) return -1;
    socklen_t l = sock_addr(&ss, ip, v6);
    return bind(s, (const struct sockaddr *)&ss, l);
}

int hd_src_test(const hd_run_t *r, char *err, size_t errlen) {
    const hd_cfg_t *c = r->cfg;
    bool fam[2] = { false, false };
    for (unsigned i = 0; i < c->nserver; i++) fam[r->dst[i].ss_family == AF_INET6] = true;
    if ((c->pfx.on && fam[!c->pfx.v6]) || (r->nsrc4 + r->nsrc6 && ((fam[0] && !r->nsrc4) || (fam[1] && !r->nsrc6)))) {
        snprintf(err, errlen, "the servers are IPv4 and IPv6 or of another family than the source addresses: give source addresses for each");
        return -1;
    }
    unsigned n = c->pfx.on ? 1 : r->nsrc4 + r->nsrc6;
    for (unsigned i = 0; i < n; i++) {
        const uint8_t *ip = c->pfx.on ? c->pfx.base : i < r->nsrc4 ? r->src4[i].ip : r->src6[i - r->nsrc4].ip;
        bool v6 = c->pfx.on ? c->pfx.v6 : i >= r->nsrc4;
        char t[64] = "", eb[160];
        dq_sock_t s = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        int rc = s == DQ_BADSOCK ? -1 : bind_src(r, s, ip, v6), e = dq_sock_errno();
        if (s != DQ_BADSOCK) dq_sock_close(s);
        if (rc == 0) continue;
        inet_ntop(v6 ? AF_INET6 : AF_INET, ip, t, sizeof t);
        snprintf(err, errlen, "cannot send from %s: %s%s", t, dq_sock_strerror(e, eb, sizeof eb),
                 !c->pfx.on ? " (is it an address of this host?)" : e == EPERM || e == EACCES ? " (-b ADDR/LEN needs root)" : " (-b ADDR/LEN)");
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------- the worker */
typedef struct {
    hd_lookup_t l;
    uint64_t asked;            /* when the client was asked: the latency counts from there */
    dq_sock_t fd;
    uint32_t client, hpos, next;
    uint16_t gen;              /* an event of a socket this slot had before is not taken for one of the new socket */
    bool writing;              /* TCP: connecting, or the query is not all out */
    bool pend;                 /* TCP: in the list of the sockets with messages left in rx, between pprev and pnext (NIL: an end) */
    uint32_t pprev, pnext;
    uint16_t txlen, txoff;
    uint8_t tx[2 + HD_QMAX];
    dq_tcp_rx_t rx;
} slot_t;

struct hd_worker {
    hd_run_t *r;
    unsigned idx, nclients, nslots, nout;
    hd_mach_t m;
    hd_counts_t c;
    dq_hist_t h;
    hd_client_t *clients;
    hd_srv_t *srv;             /* nserver per client */
    hd_cache_t **cache;        /* by client; NULL: a stub */
    slot_t *slots;
    uint32_t *heap, freel;     /* the slots in use, the earliest deadline first */
    uint32_t phead, ptail;     /* the sockets with messages left over (no event tells of them: they are out of the kernel), the oldest first */
    hd_loop_t *loop;
    uint64_t t_last, left;     /* left: the lookups still to start (-N) */
    hd_arr_t arr;
    atomic_bool done;
    hd_live_t live;
    uint8_t rx[RXMAX];
    hd_ans_t ans;
};

static bool is_forwarder(const hd_cfg_t *c, unsigned client) {   /* client: its number in the whole run; the forwarders are spread evenly over the numbers */
    return (uint64_t)((client + 1) * c->forwarders + 1e-9) > (uint64_t)(client * c->forwarders + 1e-9);
}

/* the clients of worker idx are idx, idx + nthreads, ... */
static unsigned global_client(const hd_worker_t *w, unsigned k) { return k * w->r->nthreads + w->idx; }

hd_worker_t *hd_worker_new(hd_run_t *r, unsigned idx, char *err, size_t errlen) {
    const hd_cfg_t *c = r->cfg;
    hd_worker_t *w = calloc(1, sizeof *w);
    if (!w) goto nomem;
    w->r = r;
    w->idx = idx;
    w->nclients = (unsigned)dq_share(c->clients, r->nthreads, idx);
    w->nslots = r->slots;
    w->left = c->count ? dq_share(c->count, r->nthreads, idx) : UINT64_MAX;
    w->phead = w->ptail = NIL;
    w->m = (hd_mach_t){ &c->cc, &w->c, (c->seed + 1) * 0x9E3779B97F4A7C15ull ^ ((uint64_t)idx + 1) << 32 };
    if (!w->m.rng) w->m.rng = 1;
    dq_hist_init(&w->h);
    w->clients = calloc(w->nclients, sizeof *w->clients);
    w->srv = calloc((size_t)w->nclients * c->nserver, sizeof *w->srv);
    w->cache = calloc(w->nclients, sizeof *w->cache);
    w->slots = calloc(w->nslots, sizeof *w->slots);
    w->heap = malloc(w->nslots * sizeof *w->heap);
    if (!w->clients || !w->srv || !w->cache || !w->slots || !w->heap) goto nomem;
    for (unsigned k = 0; k < w->nclients; k++) {
        hd_client_init(&w->m, &w->clients[k], &w->srv[(size_t)k * c->nserver]);
        if (is_forwarder(c, global_client(w, k)) && !(w->cache[k] = hd_cache_new(c->cache_size))) goto nomem;
    }
    for (uint32_t i = w->nslots; i-- > 0; ) { w->slots[i].fd = DQ_BADSOCK; w->slots[i].next = i + 1 < w->nslots ? i + 1 : NIL; }
    w->loop = hd_loop_new();
    if (!w->loop) { snprintf(err, errlen, "cannot create a %s", hd_loop_name); hd_worker_free(w); return NULL; }
    hd_arrcfg_t a = { .rate = c->rate * w->nclients / c->clients, .on_ns = (uint64_t)(c->burst_on * 1e9), .off_ns = (uint64_t)(c->burst_off * 1e9),
                      .flash_at = (uint64_t)(c->flash_at * 1e9), .flash_len = (uint64_t)(c->flash_len * 1e9), .flash_factor = c->flash_factor,
                      .sync_ns = (uint64_t)(c->sync * 1e9), .nclients = w->nclients };
    hd_arr_init(&w->arr, &a, dq_rng_next(&w->m.rng));
    return w;
nomem:
    snprintf(err, errlen, "out of memory");
    hd_worker_free(w);
    return NULL;
}

void hd_worker_free(hd_worker_t *w) {
    if (!w) return;
    for (unsigned k = 0; w->cache && k < w->nclients; k++) hd_cache_free(w->cache[k]);
    hd_loop_free(w->loop);
    free(w->clients);
    free(w->srv);
    free(w->cache);
    free(w->slots);
    free(w->heap);
    free(w);
}

bool hd_worker_done(const hd_worker_t *w) { return atomic_load(&w->done); }
const hd_live_t *hd_worker_live(const hd_worker_t *w) { return &w->live; }

static void bump(_Atomic uint64_t *v) { atomic_store_explicit(v, atomic_load_explicit(v, memory_order_relaxed) + 1, memory_order_relaxed); }   /* (one writer) */

/* ----- the deadlines: a binary heap */
static uint64_t due(const hd_worker_t *w, uint32_t h) { return w->slots[w->heap[h]].l.deadline; }
static void heap_set(hd_worker_t *w, uint32_t h, uint32_t i) { w->heap[h] = i; w->slots[i].hpos = h; }

static void heap_fix(hd_worker_t *w, uint32_t h) {   /* the slot at h has a new deadline */
    uint32_t i = w->heap[h];
    uint64_t d = w->slots[i].l.deadline;
    while (h && due(w, (h - 1) / 2) > d) { heap_set(w, h, w->heap[(h - 1) / 2]); h = (h - 1) / 2; }
    for (;;) {
        uint32_t k = 2 * h + 1;
        if (k >= w->nout) break;
        if (k + 1 < w->nout && due(w, k + 1) < due(w, k)) k++;
        if (due(w, k) >= d) break;
        heap_set(w, h, w->heap[k]);
        h = k;
    }
    heap_set(w, h, i);
}

/* ----- a try */
static uint32_t ev_id(const hd_worker_t *w, const slot_t *s) { return (uint32_t)s->gen << 16 | (uint32_t)(s - w->slots); }

static void pend_add(hd_worker_t *w, slot_t *s) {   /* at the end; once */
    if (s->pend) return;
    uint32_t i = (uint32_t)(s - w->slots);
    s->pend = true;
    s->pprev = w->ptail;
    s->pnext = NIL;
    if (w->ptail == NIL) w->phead = i; else w->slots[w->ptail].pnext = i;
    w->ptail = i;
}

static void pend_del(hd_worker_t *w, slot_t *s) {
    if (!s->pend) return;
    s->pend = false;
    if (s->pprev == NIL) w->phead = s->pnext; else w->slots[s->pprev].pnext = s->pnext;
    if (s->pnext == NIL) w->ptail = s->pprev; else w->slots[s->pnext].pprev = s->pprev;
}

static void hang_up(hd_worker_t *w, slot_t *s) {
    if (s->fd == DQ_BADSOCK) return;
    pend_del(w, s);
    hd_loop_close(w->loop, s->fd, ev_id(w, s));
    s->fd = DQ_BADSOCK;
    s->gen++;
    dq_tcp_rx_free(&s->rx);
}

/* a failed connect() or send(): 1 = this host's trouble (ports, buffers), not the server's */
static bool local_trouble(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEADDRNOTAVAIL || e == WSAEADDRINUSE || e == WSAENOBUFS;
#else
    return errno == EADDRNOTAVAIL || errno == EADDRINUSE || errno == ENOBUFS || errno == ENOMEM || errno == EPERM || errno == EACCES;
#endif
}

static int no_send(hd_worker_t *w, slot_t *s, uint64_t now, bool local) {
    if (!local) return hd_lookup_neterr(&w->m, &w->clients[s->client], &s->l, now);
    w->c.local_errors++;
    return HD_FAIL;   /* (the lookup ends: to try again at once would only make it worse) */
}

static int tcp_push(hd_worker_t *w, slot_t *s, uint64_t now) {   /* the socket is writable: connected, or not */
    int e = 0;
    socklen_t el = sizeof e;
    if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, (char *)&e, &el) < 0 || e) return no_send(w, s, now, false);
    while (s->txoff < s->txlen) {
        int r = (int)send(s->fd, (const char *)s->tx + s->txoff, (size_t)(s->txlen - s->txoff), 0);
        if (r < 0) return dq_sock_would_block() ? HD_WAIT : no_send(w, s, now, local_trouble());
        s->txoff = (uint16_t)(s->txoff + r);
    }
    s->writing = false;
    hd_lookup_sent(&w->m, &s->l, s->txlen);
    bump(&w->live.wire);
    return hd_loop_to_read(w->loop, s->fd, ev_id(w, s)) < 0 ? no_send(w, s, now, true) : HD_WAIT;
}

static int transmit(hd_worker_t *w, slot_t *s, uint64_t now) {   /* a new socket, the query: HD_WAIT, or what the client does about a failure */
    const hd_run_t *r = w->r;
    const struct sockaddr_storage *dst = &r->dst[s->l.srv];
    bool v6 = dst->ss_family == AF_INET6, tcp = s->l.tcp;
    size_t n = hd_lookup_query(&w->m, &w->clients[s->client], &s->l, s->tx + 2, HD_QMAX);
    s->tx[0] = (uint8_t)(n >> 8);
    s->tx[1] = (uint8_t)n;
    uint8_t buf[16];
    const uint8_t *src = source_of(r, global_client(w, s->client), v6, buf);
    s->fd = socket(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (s->fd == DQ_BADSOCK) return no_send(w, s, now, true);
    if (dq_sock_nonblock(s->fd) < 0 || (src && bind_src(r, s->fd, src, v6) < 0)) return no_send(w, s, now, true);
    int rc = connect(s->fd, (const struct sockaddr *)dst, r->dlen[s->l.srv]);
    if (rc < 0 && !(tcp && dq_sock_in_progress())) return no_send(w, s, now, local_trouble());
    if (tcp) {
        int one = 1;
        setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
        dq_tcp_rx_init(&s->rx);
        s->writing = true;
        s->txoff = 0;
        s->txlen = (uint16_t)(n + 2);
        return hd_loop_add(w->loop, s->fd, true, ev_id(w, s)) < 0 ? no_send(w, s, now, true) : HD_WAIT;
    }
    if (send(s->fd, (const char *)s->tx + 2, n, 0) < 0) return no_send(w, s, now, local_trouble());
    hd_lookup_sent(&w->m, &s->l, n);
    bump(&w->live.wire);
    return hd_loop_add(w->loop, s->fd, false, ev_id(w, s)) < 0 ? no_send(w, s, now, true) : HD_WAIT;
}

/* does what the client's state machine said, until it waits or the lookup is over */
static void act(hd_worker_t *w, slot_t *s, int a, uint64_t now) {
    while (a == HD_SEND) {
        hang_up(w, s);
        a = transmit(w, s, now);
        heap_fix(w, s->hpos);   /* (a new deadline) */
    }
    if (a == HD_WAIT) return;
    hang_up(w, s);
    if (a == HD_OK) {
        uint64_t lat = now > s->asked ? now - s->asked : 0;
        w->c.ok++;
        dq_hist_add(&w->h, lat);
        bump(&w->live.done);
        bump(&w->live.b[dq_hist_bucket(lat)]);
    } else {
        w->c.failed++;
        bump(&w->live.failed);
    }
    w->t_last = now;
    uint32_t h = s->hpos, last = w->heap[--w->nout];
    if (h < w->nout) { heap_set(w, h, last); heap_fix(w, h); }
    s->next = w->freel;
    w->freel = (uint32_t)(s - w->slots);
}

static void ask(hd_worker_t *w, uint64_t now, uint64_t asked, bool hottest, unsigned client) {
    hd_lookup_t l;
    memset(&l, 0, sizeof l);
    l.nlen = (uint8_t)hd_names_draw(w->r->names, &w->m.rng, hottest, l.name, &l.qtype);
    l.dobit = w->r->cfg->dobit > 0 && (double)(dq_rng_next(&w->m.rng) >> 32) < w->r->cfg->dobit * 4294967296.0;
    l.cd = w->r->cfg->cd > 0 && (double)(dq_rng_next(&w->m.rng) >> 32) < w->r->cfg->cd * 4294967296.0;
    int hit = w->cache[client] ? hd_cache_get(w->cache[client], now, l.name, l.nlen, l.qtype, l.dobit) : HD_MISS;
    if (hit == HD_MISS && w->nout == w->nslots) { w->c.overrun++; return; }   /* (an answer from the cache needs no slot) */
    w->c.lookups++;
    bump(&w->live.lookups);
    if (hit != HD_MISS) {
        if (hit == HD_HIT) w->c.hit++; else w->c.neg_hit++;
        bump(&w->live.done);
        w->t_last = now;
        return;
    }
    slot_t *s = &w->slots[w->freel];
    w->freel = s->next;
    s->l = l;
    s->client = client;
    s->asked = asked;
    int a = hd_lookup_start(&w->m, &w->clients[client], &s->l, now);
    heap_set(w, w->nout++, (uint32_t)(s - w->slots));
    act(w, s, a, now);
}

/* a DNS message came for the slot */
static int answer(hd_worker_t *w, slot_t *s, uint64_t now, const uint8_t *p, size_t n) {
    int a = hd_lookup_answer(&w->m, &w->clients[s->client], &s->l, now, p, n);
    if (a != HD_OK || !w->cache[s->client]) return a;
    hd_resp_t r;
    hd_resp_parse(p, n, &r);
    hd_resp_answer(p, n, &r, s->l.name, s->l.nlen, s->l.qtype, &w->ans);
    hd_cache_put(w->cache[s->client], now, &w->ans, s->l.qtype, s->l.dobit);
    return a;
}

/* reads what the socket has, RX_BURST steps at most.  What stays in the kernel is an event again in the next turn; messages that stay in rx are not, so the
 * socket is put in the pending list */
static void readable(hd_worker_t *w, slot_t *s, uint64_t now) {
    int a = HD_WAIT;
    hd_client_t *c = &w->clients[s->client];
    if (s->writing) { act(w, s, tcp_push(w, s, now), now); return; }
    for (unsigned k = 0; a == HD_WAIT && k < RX_BURST; k++) {
        if (!s->l.tcp) {
            int n = (int)recv(s->fd, (char *)w->rx, sizeof w->rx, 0);
            if (n < 0 && dq_sock_would_block()) return;
            a = n < 0 ? hd_lookup_neterr(&w->m, c, &s->l, now) : answer(w, s, now, w->rx, (size_t)n);
            continue;
        }
        size_t room, ml;
        const uint8_t *m;
        if (dq_tcp_rx_next(&s->rx, &m, &ml)) { a = answer(w, s, now, m, ml); continue; }
        uint8_t *b = dq_tcp_rx_space(&s->rx, &room);
        if (!b) { a = no_send(w, s, now, true); break; }
        int n = (int)recv(s->fd, (char *)b, room, 0);
        if (n < 0 && dq_sock_would_block()) return;
        if (n <= 0) { a = hd_lookup_neterr(&w->m, c, &s->l, now); break; }   /* closed before the answer */
        dq_tcp_rx_commit(&s->rx, (size_t)n);
    }
    if (a == HD_WAIT && s->l.tcp && dq_tcp_rx_partial(&s->rx)) pend_add(w, s);   /* (a part of one message too: the next look finds out, and waits) */
    act(w, s, a, now);
}

void *hd_worker_main(void *arg) {
    hd_worker_t *w = arg;
    hd_run_t *r = w->r;
    while (!atomic_load(&r->go) && !atomic_load(r->stop)) dq_sleep_us(200);
    const uint64_t t0 = r->t0, t_end = r->cfg->duration > 0 ? t0 + (uint64_t)(r->cfg->duration * 1e9) : UINT64_MAX;
    w->t_last = t0;
    while (!atomic_load(r->stop)) {
        uint64_t now = dq_now_ns(), next = UINT64_MAX;
        bool more = now < t_end && w->left;
        for (unsigned k = 0; more; k++) {   /* the arrivals that are due; not too many before the answers get their turn */
            int kind;
            unsigned client;
            uint64_t at = hd_arr_peek(&w->arr, &kind);
            if (at > UINT64_MAX - t0) break;
            next = t0 + at;
            if (next > now || k == 64) break;
            hd_arr_take(&w->arr, &client);
            ask(w, now, next, kind != HD_ARR_BASE, client);
            more = --w->left > 0;
            next = UINT64_MAX;
        }
        if (!more && !w->nout) break;
        while (w->nout && due(w, 0) <= now) {
            slot_t *s = &w->slots[w->heap[0]];
            act(w, s, hd_lookup_timeout(&w->m, &w->clients[s->client], &s->l, now), now);
        }
        if (w->nout && due(w, 0) < next) next = due(w, 0);
        if (more && t_end < next) next = t_end;
        now = dq_now_ns();
        uint64_t ns = next > now && w->phead == NIL ? next - now : 0;
        hd_ev_t ev[128];
        int n = hd_loop_wait(w->loop, ev, 128, (ns < WAIT_MAX_NS ? ns : WAIT_MAX_NS) / 1000);
        now = dq_now_ns();
        for (int i = 0; i < n; i++) {
            slot_t *s = &w->slots[ev[i].id & 0xFFFF];
            if (s->fd != DQ_BADSOCK && s->gen == ev[i].id >> 16) readable(w, s, now);
        }
        uint32_t last = w->ptail;   /* (one that is put in again comes after it: next turn) */
        for (unsigned k = 0; k < PEND_TURN && w->phead != NIL; k++) {
            uint32_t i = w->phead;
            pend_del(w, &w->slots[i]);
            readable(w, &w->slots[i], now);
            if (i == last) break;
        }
    }
    w->c.abandoned = w->nout;
    while (w->nout) hang_up(w, &w->slots[w->heap[--w->nout]]);
    atomic_store(&w->done, true);
    return NULL;
}

void hd_worker_result(const hd_worker_t *w, hd_report_t *rep) {
    hd_counts_add(&rep->c, &w->c);
    dq_hist_merge(&rep->h, &w->h);
    double s = w->t_last > w->r->t0 ? (double)(w->t_last - w->r->t0) / 1e9 : 0;
    if (s > rep->run_s) rep->run_s = s;
}

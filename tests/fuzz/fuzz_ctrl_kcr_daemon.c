/*
 * fuzz_ctrl_kcr_daemon.c - libFuzzer harness for karidns-ctrl's end of the pipes that the zones of the feeds come over (src/ctrld/ctrl_repl.c, src/ctrld/ctrl_feed.c, src/ctl/ctl_kcr.c)
 * against a Backend that has been taken over, and against peers that ask for anything (docs/kdctl1-spec.md 13.5, 14.10).
 *
 * The input is a list of steps: octets of any kind, frames that are right or nearly, requests, transfers, time.  Whatever comes: a call is told once, a zone is asked for only when the last one
 * has ended, an object has the id and the hashes that it was opened with, and nobody gets one of a feed that is not for him.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <unistd.h>

#define REPL_SPOOL_MAX 2000000ull
#include "../../src/ctrld/ctrl_repl.h"
#include "../../src/ctrld/ctrl_state.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static uint8_t g_in[200000];
static size_t g_nin;
static bool g_eof, g_full;                       /* the server is gone; the disk is full */
static ctl_kcr_t g_want;                         /* the last WANT; type 0: none that has no END */
static uint8_t g_wantb[CTL_KCR_WANT_MAX];
static bool g_told[CTL_CALLS];

static ssize_t f_read(int fd, void *p, size_t n) {
    MUST(fd == 3 && n > 0);
    if (g_nin == 0) { if (g_eof) return 0; errno = EAGAIN; return -1; }
    if (n > g_nin) n = g_nin;
    memcpy(p, g_in, n);
    memmove(g_in, g_in + n, g_nin - n);
    g_nin -= n;
    return (ssize_t)n;
}
static ssize_t f_write(int fd, const void *p, size_t n) {
    ctl_kcr_t f;
    if (fd != 4) {
        if (g_full) { errno = ENOSPC; return -1; }
        return write(fd, p, n);
    }
    if (g_eof) { errno = EPIPE; return -1; }
    MUST(n <= sizeof(g_wantb) && ctl_kcr_next(p, n, CTL_KCR_DAEMON, ((const uint8_t *)p)[4] == CTL_KCR_HELLO, &f) == (int)n);
    if (f.type == CTL_KCR_WANT) {
        MUST(g_want.type == 0);
        memcpy(g_wantb, p, n);
        MUST(ctl_kcr_next(g_wantb, n, CTL_KCR_DAEMON, false, &g_want) == (int)n);
    }
    return (ssize_t)n;
}
static int f_statfs(int fd, struct statfs *s) {
    const int r = fstatfs(fd, s);
    s->f_bavail = g_full ? 0 : s->f_blocks;      /* (not what this host has) */
    s->f_ffree = 1000000;
    return r;
}
static void f_finish(ctl_rpc_t *r, ctl_call_t *c, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    const size_t i = (size_t)(c - r->call);
    (void)mono;
    MUST(i < CTL_CALLS && c->used && c->running && !g_told[i] && status <= CTL_ST_MAX && ctl_tlv_check(tlv, len) == CTL_OK && CTL_ENV_LEN + len <= c->op->resp_max);
    g_told[i] = true;
    c->used = c->running = false;
}
#define read f_read
#define write f_write
#define fstatfs f_statfs
#define ctl_rpc_finish f_finish
#include "../../src/ctrld/ctrl_repl.c"
#include "../../src/ctrld/ctrl_feed.c"
#include "../../src/ctrld/ctrl_ages.c"
#undef read
#undef write
#undef fstatfs
#undef ctl_rpc_finish

static const uint8_t *D;
static size_t N;
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

static ctl_crypto_t *C;
static ctl_resp_t *P;                            /* the peers p0 to p3 */
static ctrl_repl_t *R;
static char g_top[200];
static int g_dir = -1;

static void clean(void) {
    const int d = openat(g_dir, "spool", O_RDONLY | O_DIRECTORY);
    char *const names = d < 0 ? NULL : st_list(d);
    for (const char *n = names; n && *n; n += strlen(n) + 1) (void)unlinkat(d, n, 0);
    free(names);
    (void)unlinkat(g_dir, "spool", AT_REMOVEDIR);
    (void)rmdir(g_top);
}
static void start(void) {
    const char *const tmp = getenv("TMPDIR");
    snprintf(g_top, sizeof(g_top), "%s/fuzz_kcrd.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    MUST(mkdtemp(g_top) && (g_dir = open(g_top, O_RDONLY | O_DIRECTORY)) >= 0 && ctl_crypto_new(&C) != CTL_ERR && (P = calloc(1, sizeof(*P))) != NULL);
    for (unsigned i = 0; i < 4; i++) snprintf(P->peer[i].name, sizeof(P->peer[i].name), "p%u", i);
    atexit(clean);
}

/* --- what the server and the peers say ------------------------------------------------------------------------------------------------------------------------------------ */

static const char *const ZONE[] = { "", "\1a\4test", "\1b\4test", "\3www\1a\4test", "\1\001", "\4zone\4test\3sub" };
static const uint8_t *zone_of(uint8_t x, size_t *n) {
    const char *const z = ZONE[x % 6];
    *n = strlen(z) + 1;
    return (const uint8_t *)z;
}
static void id_of(uint8_t x, uint8_t id[48]) { memset(id, 'a' + x % 4, 48); }
static const char *const FEED[] = { "one", "two", "three" };

static size_t server_says(uint8_t s, uint8_t *b) {
    static unsigned nfeed;
    uint8_t id[48], id2[48];
    size_t zn;
    const uint8_t *const z = zone_of(next(), &zn);
    const uint8_t x = next();
    id_of(x, id);
    id_of((uint8_t)(x + 1), id2);
    switch (s % 8) {
        case 0: return ctl_kcr_put_hello(b);
        case 1: {
            char p[4][3], *v[4];
            for (unsigned i = 0; i < 4; i++) snprintf(v[i] = p[i], 3, "p%u", (x >> (2 * i)) & 3);
            return ctl_kcr_put_feed(b, (uint16_t)nfeed++, x >> 5 & 1, FEED[x % 3], v, 1 + (x >> 6));
        }
        case 2: {
            const unsigned n = x & 0x80 ? x % 4 : nfeed;
            nfeed = 0;
            return ctl_kcr_put_feeds(b, (uint16_t)(n > CTL_KCR_FEEDS ? CTL_KCR_FEEDS : n));
        }
        case 3: case 4: return ctl_kcr_put_zone(b, x >> 7, z, zn, x, x & 0x40 ? 2000000 : 100, x & 0x20 ? NULL : id);
        case 5: return ctl_kcr_put_gone(b, x >> 7, z, zn);
        case 6: {
            const uint8_t v = next();
            if (v % 4 == 0) return ctl_kcr_put_age(b, x >> 7, v & 0x10 ? CTL_AGE_NONE : x * 1000u);
            if (v % 4 == 3) return ctl_kcr_put_diff(b, x >> 7, z, zn, id, id2, v & 0x10 ? 0 : x + 1u);
            return ctl_kcr_put_old(b, x >> 7, z, zn, x & 0x40 ? CTL_AGE_NONE : x * 1000u);
        }
        default: return ctl_kcr_put_complete(b, x >> 7);
    }
}
/* an answer to the WANT, or nearly */
static size_t answer(uint8_t s, uint8_t *b) {
    const uint8_t x = next();
    const uint64_t token = g_want.token + (x == 255);
    size_t n = 0;
    uint8_t id[48];
    if (s & 0x10) return ctl_kcr_put_begin(b, token, CTL_KCR_WHOLE, x == 254 ? CTL_AGE_NONE : x);
    if (s & 0x20) {
        n = (size_t)(x + 1) * (s & 0x40 ? 200 : 1);
        for (size_t i = 0; i < n; i++) b[CTL_KCR_HDR + 8 + i] = (uint8_t)(i * x);
        return ctl_kcr_put_data(b, token, n);
    }
    id_of(x >> 2, id);
    if (token == g_want.token) g_want.type = 0;
    return ctl_kcr_put_end(b, token, x % 3, 1000, x % 3 || g_want.type || !(x & 0x40) ? id : g_want.id);
}
static void ask(uint8_t s, uint64_t mono) {
    static uint8_t b[CTL_RPC_REQ_MAX], t[CTL_RPC_REQ_MAX];
    static const uint16_t OP[] = { CTL_OP_REPL_HEAD, CTL_OP_REPL_CHANGES, CTL_OP_REPL_PLAN, CTL_OP_REPL_BUCKETS };
    static ctl_session_t session;
    const uint8_t x = next();
    const uint16_t op = s >> 4 == 15 ? CTL_OP_REPL_EXPIRE : OP[(s >> 4) % 4];
    size_t n = 0, tn = 0, i = 0;
    while (i < CTL_CALLS && P->rpc.call[i].used) i++;
    if (i == CTL_CALLS) return;
    const char *const f = FEED[x % 3];
    if (x & 0x80) MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_FEED, f, strlen(f)) == CTL_OK);
    if (s & 0x10) {
        uint8_t id[48];
        id_of(x, id);
        const ctrl_feed_t *const have = x & 0x40 && R->nfeeds ? &R->feed[0] : NULL;
        MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_MANIFEST, have ? have->id : id, 48) == CTL_OK && ctl_tlv_put_u32(b, sizeof(b), &n, CTL_T_WAIT, next() * 1000u) == CTL_OK);
    }
    if (s & 0x20) {
        for (size_t k = next() % 8; k; k--) {
            size_t zn;
            const uint8_t *const z = zone_of(next(), &zn);
            memcpy(t + tn, z, zn);
            id_of(next(), t + tn + zn);
            memset(t + tn + zn + 48, 0, 48);
            tn += zn + 96;
        }
        if (s & 0x40 && tn) t[(next() * 256u + next()) % tn] = next();
        MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_ZONES, t, tn) == CTL_OK);
    }
    if (op == CTL_OP_REPL_BUCKETS) {      /* buckets that are there, and ids that nobody has */
        const uint8_t y = next();
        const ctrl_feed_t *const have = R->nfeeds ? &R->feed[y & 1] : NULL;
        tn = 0;
        for (unsigned k = 0; have && have->used && have->have && k < KRM_BUCKETS && tn < (y >> 1) * 48u; k++) if (krm_root_has(have->work, k)) memcpy(t + tn, have->work->id[k], 48), tn += 48;
        if (y & 2) id_of(next(), t + tn), tn += 48;
        if (y == 0xfc) memset(t + tn, 1, 3000), tn += 3000;
        MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_BUCKETS, t, tn) == CTL_OK);
    }
    if (op == CTL_OP_REPL_EXPIRE) {              /* a list that is there, or not; behind a zone of it, or something else */
        const uint8_t y = next();
        size_t zn;
        const uint8_t *const z = zone_of(next(), &zn);
        const struct old_list *o = R->age[x % 3].old;
        for (int k = y & 3; o && k > 1; k--) o = o->next;
        ctl_put64(t, y & 0x80 ? y : y & 3 && o ? o->number : R->age[x % 3].number);
        MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_TIMES, t, 8) == CTL_OK);
        if (y & 0x10) MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_CURSOR, z, zn - (y >> 5 & 1)) == CTL_OK);
    }
    if (ctl_tlv_check(b, n) != CTL_OK) return;   /* (ctl_rpc.c refuses it) */
    P->rpc.call[i] = (ctl_call_t){ .used = true, .running = true, .peer = x >> 4 & 3, .s = &session, .op = ctl_op_find(op) };
    g_told[i] = false;
    uint8_t *const body = malloc(n + 1);         /* (its end is seen by ASan) */
    MUST(body);
    memcpy(body, b, n);
    ctrl_repl_exec(R, &P->rpc.call[i], (ctl_now_t){ mono, 0 }, body, n);
    free(body);
}
/* a peer fetches something whole */
static void fetch(ctrl_bulk_reg_t *G) {
    static uint8_t b[70000];
    const uint8_t x = next();
    unsigned type = x % 3;
    const unsigned peer = x >> 2 & 3;
    const uint8_t *id = NULL;
    ctl_bulk_desc_t d = { .chunk_size = x & 0x80 ? 1u << 20 : 16384 }, is;
    ctl_bulk_io_t io;
    void *o = NULL;
    const ctrl_feed_t *const f = &R->feed[x >> 4 & 1];
    if (!f->used || !f->have) return;
    const feed_kept_t *const k = type < 2 && x & 0x20 ? f->kept : NULL;      /* one that is not in the present manifest any more */
    if (k) id = k->id, type = !k->root;
    else if (type == 0) id = f->id;
    else if (type == 1) for (unsigned k = 0; k < KRM_BUCKETS && !id; k++) id = krm_root_has(f->work, k) ? f->work->id[k] : NULL;
    else for (unsigned k = 0; k < REPL_BATCHES && !id; k++) id = R->batch[k].number ? R->batch[k].d.object_id : NULL;
    if (!id) return;
    const int rc = G->type[type]->get_open(G->type[type]->arg, P->peer[peer].name, id, &d, &io, &o);
    if (rc != CTL_OK) return;
    /* a feed that it has, and in which it is now (a zone can be again as it was before); or it fetches a manifest that had it */
    bool may = false, now = false, had = false;
    for (unsigned i = 0; i < R->nfeeds; i++) {
        const ctrl_feed_t *const s = &R->feed[i];
        if (!feed_serves(s, P->peer[peer].name)) continue;
        may = true;
        now = now || (type == 0 && memcmp(s->id, id, 48) == 0);
        for (unsigned n = 0; type == 1 && n < KRM_BUCKETS; n++) now = now || (krm_root_has(s->work, n) && memcmp(s->work->id[n], id, 48) == 0);
        for (const feed_kept_t *q = s->kept; q; q = q->next) for (unsigned n = 0; n < s->npeers; n++)
            had = had || (q->root == !type && memcmp(q->id, id, 48) == 0 && strcmp(s->peers[n].name, P->peer[peer].name) == 0 && s->peers[n].fills && q->born <= s->peers[n].fills && s->peers[n].fills < q->gone);
    }
    MUST(may && (type == 2 || now || had));
    is = (ctl_bulk_desc_t){ .chunk_size = d.chunk_size, .total_len = d.total_len };
    MUST(ctl_bulk_describe(C, &io, &is) == CTL_OK && memcmp(is.object_hash, d.object_hash, 48) == 0 && memcmp(is.chunk_root, d.chunk_root, 48) == 0);
    MUST(io.read(io.arg, 0, b, OBJ_HDR) == CTL_OK && memcmp(b, "KRO1", 4) == 0 && ctl_get16(b + 4) == type + 1 && b[6] <= 1 && b[7] == 0);
    /* a batch: nothing in it has left the feed that it was given for */
    const fetch_t *const g = o;
    for (unsigned i = 0; g->batch && i < R->nfeeds; i++) {
        krm_entry_t e;
        size_t zn;
        if (R->feed[i].number != g->born || R->feed[i].making) continue;
        for (size_t at = 0; at < g->batch->zones_len; at += zn + ANSWER_FIX) {
            zn = name_end(g->batch->zones + at);
            MUST(feed_find(&R->feed[i], g->batch->zones + at, zn, &e) != 0);
        }
    }
    G->type[type]->end(G->type[type]->arg, o, x & 0x40 ? CTL_BULK_ABORTED : CTL_BULK_COMPLETE, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t b[CTL_KCR_MAX];
    static ctrl_bulk_reg_t G;
    ctl_kcr_t f;
    uint64_t mono = CTL_SEC;
    char line[1400];
    if (size > 20000) return 0;
    if (!C) start();
    /* the parser alone, at a buffer that ends where the octets end */
    uint8_t *const p = malloc(size + 1);
    MUST(p);
    memcpy(p, data, size);
    const int k = ctl_kcr_next(p, size, CTL_KCR_BACKEND, size & 1, &f);
    MUST(k <= (int)size);
    if (k > 0 && f.type == CTL_KCR_FEED) for (unsigned i = 0; i < f.npeers; i++) ctl_kcr_peer(&f, i, line);
    if (k > 1) MUST(ctl_kcr_next(p, (size_t)k - 1, CTL_KCR_BACKEND, size & 1, &f) == 0);
    free(p);
    D = data;
    N = size;
    g_nin = 0;
    g_eof = g_full = false;
    memset(&g_want, 0, sizeof(g_want));
    memset(g_told, 0, sizeof(g_told));
    memset(&P->rpc, 0, sizeof(P->rpc));
    memset(&G, 0, sizeof(G));
    G.c = C;
    MUST((R = ctrl_repl_open(C, g_dir, 3, 4, &G)) != NULL && G.ntypes == REPL_TYPES);
    ctrl_repl_attach(R, P);
    while (N && g_nin < sizeof(g_in) - 2 * CTL_KCR_MAX) {
        const uint8_t s = next();
        size_t n = 0;
        switch (s & 7) {
            case 0: for (size_t c = next(); c && N; c--) b[n++] = next(); break;
            case 1: case 2: n = server_says(s >> 3, b); break;
            case 3: case 4: if (g_want.type) n = answer(s, b); break;
            case 5: ask(s, mono); break;
            case 6: fetch(&G); break;
            default:
                mono += (uint64_t)next() * CTL_SEC;
                if (s & 0x10) g_full = !g_full;
                if (s & 0x20) P->rpc.call[next() % CTL_CALLS].s = NULL;      /* (its session has ended) */
                if (s == 0xff) g_eof = true;
                break;
        }
        if (n && next() == 0x5a) b[next() % n] ^= (uint8_t)(1u << next() % 8);
        memcpy(g_in + g_nin, b, n);
        g_nin += n;
        ctrl_repl_read(R);
        for (int i = 0; i < 2000 && ctrl_repl_turn(R, (ctl_now_t){ mono, 0 }) == mono; i++) { }
        while (ctrl_repl_says(R, (ctl_now_t){ mono, 0 }, line, sizeof(line)) != REPL_QUIET) MUST(strncmp(line, "feed '", 6) == 0);
        for (unsigned i = 0; i < CTL_CALLS; i++) MUST(P->rpc.call[i].running == (P->rpc.call[i].used && !g_told[i]));
        MUST(R->spooled <= REPL_SPOOL_MAX);
    }
    ctrl_repl_free(R);
    R = NULL;
    return 0;
}

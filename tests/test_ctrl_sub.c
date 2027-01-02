/*
 * test_ctrl_sub.c - the zones that a server takes from the feeds of others, in `karidns-ctrl serve` (src/ctrld/ctrl_sub.c, ctrl_up.c, ctrl_obj.c): between upstreams that are the real other side
 * (src/ctrld/ctrl_repl.c), or hostile, and a stand-in for the server, with a clock that the test moves.  See ctrl_sub_world.h.
 */
#include "ctl_fake_pq.h"
#include "ctl_test.h"

static int t_no_memory;                          /* the n-th allocation from now fails (0: none) */
static unsigned t_allocations;
static bool t_none(void) { t_allocations++; return t_no_memory > 0 && --t_no_memory == 0; }
static void *t_malloc(size_t n) { return t_none() ? NULL : malloc(n); }
static void *t_calloc(size_t k, size_t n) { return t_none() ? NULL : calloc(k, n); }
static void *t_realloc(void *p, size_t n) { return t_none() ? NULL : realloc(p, n); }
#define malloc t_malloc
#define calloc t_calloc
#define realloc t_realloc
#define AGES_MOST (6 * AGES_PIECE)               /* octets of a list of ages */
#include "../src/ctrld/ctrl_sub.c"
#undef malloc
#undef calloc
#undef realloc

#include "ctrl_sub_world.h"

static const int ONE[] = { 0, -1 }, TWO[] = { 0, 1, -1 }, THREE[] = { 0, 1, 2, -1 };

/* the usual begin: n upstreams that run and have the same feed, and a server that takes it from all of them */
static bsub_t *simple(unsigned n, unsigned zones, size_t size) {
    world(n);
    for (unsigned i = 0; i < n; i++) {
        u_feed(&U[i], 0, "all", zones, size);
        u_start(&U[i]);
    }
    bsub_t *const x = b_take(0, "all", n == 1 ? ONE : n == 2 ? TWO : THREE);
    b_begin();
    return x;
}
static uint64_t since(uint64_t t) { return g_now.mono - t; }
/* until this is so, at most so many seconds */
#define UNTIL(cond, s) do { const uint64_t end_ = g_now.mono + (s) * CTL_SEC; while (!(cond) && g_now.mono < end_ && r_goes_on()) run(10 * CTL_MSEC); if (!(cond)) dump(); CHECK(cond); } while (0)

/* === one upstream ==================================================================================================================================== */

/* everything comes, and what changes follows at once; FRESH comes twice a minute */
static void one_feed(void) {
    bsub_t *const x = simple(1, 300, 700);
    const uint64_t t0 = g_now.mono;
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    printf("    300 zones: %.2f s, %u buckets, %llu objects\n", (double)since(t0) / 1e6, x->buckets, (unsigned long long)U[0].gets);
    CHECK(x->roots == 1 && x->not_there == 0 && x->broke == 0 && x->link_state == 1 && x->link_up == 0);
    run(CTL_SEC);
    const unsigned fresh = x->fresh;
    run(120 * CTL_SEC);
    CHECK(x->fresh >= fresh + 3 && x->fresh <= fresh + 5 && memcmp(x->fresh_id, x->id, 48) == 0 && x->roots == 1);
    /* a change, a new zone, and one that goes */
    const uint64_t t1 = g_now.mono, gets = U[0].gets;
    u_set(&U[0], 0, 7, 2, 90000);
    u_set(&U[0], 0, 1000, 1, 5);
    u_set(&U[0], 0, 9, 0, 0);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->roots == 2 && x->deleted == 1);
    printf("    3 changes: %.3f s, %llu objects\n", (double)since(t1) / 1e6, (unsigned long long)(U[0].gets - gets));
    CHECK(U[0].gets - gets <= 1 + 3 + 1 && x->broke == 0 && x->not_there == 0);
    CHECK(r_goes_on());
    world_end();
}

/* an empty feed; one without a whole set; a zone of one octet */
static void small_feeds(void) {
    world(1);
    u_feed(&U[0], 0, "all", 0, 0);
    U[0].f[0].incomplete = true;
    u_start(&U[0]);
    bsub_t *const x = b_take(0, "all", ONE);
    b_begin();
    run(20 * CTL_SEC);
    CHECK(!x->have && x->roots == 0 && x->fresh == 0);
    run(20 * CTL_SEC);                           /* (the answer comes after WAIT) */
    CHECK(x->link_state == 0 && strstr(x->link_text, "no whole manifest"));
    U[0].f[0].incomplete = false;
    U[0].f[0].dirty = true;
    u_told(&U[0]);
    UNTIL(x->have, 2);
    CHECK(x->roots == 1 && x->link_state == 1 && x->buckets == 0);
    u_set(&U[0], 0, 3, 1, 1);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 2 * CTL_SEC) && x->held[3]);
    /* one that nobody there can read is left out, and the others come; it comes when it can be read */
    u_set(&U[0], 0, 4, 1, 100);
    U[0].f[0].z[4].bad = true;
    u_set(&U[0], 0, 5, 1, 100);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 2 * CTL_SEC));
    UNTIL(x->not_there > 0, 2);
    CHECK(!x->held[4] && x->held[5]);
    U[0].f[0].z[4].bad = false;
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->held[4]);
    world_end();
}

/* 2,000 zones, and one that is a batch of its own.  What is held here stays small, whatever the size */
static void large(void) {
    world(1);
    u_feed(&U[0], 0, "all", 1999, 300);
    wz_set(&U[0].f[0].z[1999], 1999, 1, 20u << 20);
    u_start(&U[0]);
    g_delay = 5000;
    bsub_t *const x = b_take(0, "all", ONE);
    b_begin();
    const uint64_t t0 = g_now.mono;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    printf("    2,000 zones and 20 MiB, round trip 10 ms: %.1f s, %llu objects, %llu requests\n", (double)since(t0) / 1e6, (unsigned long long)U[0].gets, (unsigned long long)U[0].rpcs);
    CHECK(x->broke == 0 && x->not_there == 0 && U[0].rpcs < 20);
    world_end();
}

static void lossy(void) {
    for (unsigned loss = 20; loss <= 150; loss += 65) {
        bsub_t *const x = simple(1, 200, 3000);
        g_loss = loss;
        g_delay = 20000;
        const uint64_t t0 = g_now.mono;
        CHECK(until_same(x, &U[0], 0, 300 * CTL_SEC));
        printf("    %u of 1,000 datagrams lost: %.1f s\n", loss, (double)since(t0) / 1e6);
        for (unsigned v = 2; v < 6; v++) {
            for (unsigned i = 0; i < 20; i++) u_set(&U[0], 0, (unsigned)(t_rand() % 200), v, (size_t)(t_rand() % 20000));
            u_told(&U[0]);
            CHECK(until_same(x, &U[0], 0, 300 * CTL_SEC));
        }
        world_end();
    }
    /* The content of a manifest is here, and the word that this was all was lost: it is waited for, because the upstream keeps the place of one that is let go of.  (The size grows by 48
     * octets each time, so that the end comes in a packet of its own now and then) */
    bsub_t *const x = simple(1, 200, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    g_loss = 100;
    for (unsigned i = 200; i < 500; i++) {
        u_set(&U[0], 0, i, 1, 100);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    }
    CHECK(U[0].let_go == 0 || U[0].r->handshakes > 1);
    printf("    %llu manifests and buckets, %llu let go of too early, %llu sessions\n", (unsigned long long)(U[0].gets), (unsigned long long)U[0].let_go, (unsigned long long)U[0].r->handshakes);
    world_end();
}

/* === what breaks ====================================================================================================================================================== */

/* Whatever ends, and whenever: nothing is lost, and what was there stays.  `what`: 0 the upstream, 1 this process, 2 the way for a while */
static void breaks_at(unsigned rounds, int what) {
    bsub_t *const x = simple(1, 60, 30000);
    bool held[W_ZONES];
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    for (unsigned i = 0; i < 40; i++) u_set(&U[0], 0, i, 2, 30000);
    u_set(&U[0], 0, 59, 2, 700000);
    u_told(&U[0]);
    for (unsigned i = 0; i < rounds && !same(x, &U[0], 0); i++) run(2 * CTL_MSEC);
    memcpy(held, x->held, sizeof(held));
    if (what == 0) {
        u_stop(&U[0]);
        run((t_rand() % 40) * CTL_SEC);
        u_start(&U[0]);
    } else if (what == 1) {
        r_stop();
        run(CTL_SEC);
        r_start();
        m_socket(&U[0], true);
        b_begin();
    } else {
        U[0].cut = true;
        run((1 + t_rand() % 80) * CTL_SEC);
        U[0].cut = false;
    }
    for (unsigned i = 0; i < W_ZONES; i++) CHECK(x->held[i] == held[i] || !held[i]);
    CHECK(until_same(x, &U[0], 0, 120 * CTL_SEC));
    CHECK(x->deleted == 0);
    world_end();
}
static void breaks(void) { for (int what = 0; what < 3; what++) for (unsigned r = 0; r < 100; r += 7) breaks_at(r, what); }

/* A transfer that breaks off goes on where it was, over a session that ends: a large zone is not fetched twice, and the server gets it in one piece */
static void goes_on(void) {
    bsub_t *const x = simple(1, 1, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    g_delay = 5000;
    u_set(&U[0], 0, 0, 2, 40u << 20);
    u_told(&U[0]);
    const uint64_t before = U[0].gets;
    UNTIL(x->token && x->object == CTL_KCA_ZONE && x->len > 3u << 20, 20);
    const uint64_t token = x->token;
    for (unsigned k = 0; k < 4; k++) {
        const size_t len = x->len;
        U[0].cut = true;
        run((k % 2 ? 5 : 45) * CTL_SEC);         /* (the session survives the shorter one) */
        U[0].cut = false;
        UNTIL(!x->token || x->len > len + (2u << 20), 60);
        CHECK(x->token == token);
    }
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC) && x->broke == 0 && x->not_there == 0 && B.last_token == token);
    CHECK(U[0].gets - before <= 1 + 1 + 1 + 8);  /* manifest, bucket, batch, and after each break */
    world_end();
}

/* The server here has no time: nothing waits for it, and nothing is lost.  Its pipe is full, and so is the other one */
static void slow_server(void) {
    bsub_t *const x = simple(2, 700, 2000);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    for (unsigned i = 0; i < 700; i++) for (int u = 0; u < 2; u++) u_set(&U[u], 0, i, 2, i ? 2000 : 300000);      /* (the first one is more than a pipe holds) */
    u_told(&U[0]);
    u_told(&U[1]);
    B.deaf_at_zone = true;
    UNTIL(B.deaf, 20);
    u_set(&U[0], 0, 5, 3, 100);                  /* (a new manifest comes meanwhile, and has to wait: so there is no FRESH either) */
    u_told(&U[0]);
    const uint64_t turns = g_turns;
    run(100 * CTL_SEC);
    printf("    %llu turns in 100 s of a server that does not read\n", (unsigned long long)(g_turns - turns));
    CHECK(g_turns - turns < 100000 && ctrl_subs_waiting(R));
    B.deaf = B.deaf_at_zone = false;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC) && x->link_up == 0 && U[1].rpcs == 0);       /* (an object was on its way all the time: no reason to leave) */
    world_end();
}

/* What has changed comes as changes: no root and no bucket.  Whenever that is not possible, the root comes, and everything is right all the same */
static struct { int how; unsigned times; } G;    /* what becomes of an answer to REPL_CHANGES */
enum { G_RIGHT, G_BUSY, G_NONE, G_OTHER, G_EMPTY, G_NO_ZONES, G_CUT, G_TURNED, G_WRONG_ENTRY, G_KINDS };
static bool g_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX], c[CTL_RPC_REQ_MAX];
    ctl_tlv_t from;
    uint8_t to[48];
    size_t n = 0, m = 0;
    if (k->op->op != CTL_OP_REPL_CHANGES || G.how == G_RIGHT || !G.times) return false;
    G.times--;
    if (G.how == G_BUSY) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_BUSY, NULL, 0), true;
    if (G.how == G_NONE) return true;            /* no answer at all */
    CHECK(ctl_tlv_find(body, len, CTL_T_MANIFEST, &from) && u->rp && w_feed_changes(u->rp, from.val, c, sizeof(c) - 200, &m, to));
    if (G.how == G_OTHER) to[7] ^= 1;
    if (G.how == G_EMPTY) m = 0;
    if (G.how == G_CUT) m -= 5;
    if (G.how == G_TURNED) c[m - 3] ^= 0x10;     /* an id */
    if (G.how == G_WRONG_ENTRY) c[0] = 70;       /* a label that is too long */
    CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, to, 48) == CTL_OK);
    if (G.how != G_NO_ZONES) CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, c, m) == CTL_OK);
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static uint64_t change_costs(bool way, uint64_t *before) {      /* octets on the line for one zone of 2,000 that changes, and the root of the time before */
    bsub_t *const x = simple(1, 2000, 100);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    g_changes = way;
    run(CTL_SEC);
    *before = g_octets;
    u_set(&U[0], 0, 9, 2, 100);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC));
    const uint64_t o = g_octets - *before;
    world_end();
    return o;
}
static void changes(void) {
    uint64_t at;
    const uint64_t with = change_costs(true, &at), without = change_costs(false, &at);
    printf("    one zone of 2,000: %llu octets both ways, %llu with a root\n", (unsigned long long)with, (unsigned long long)without);
    CHECK(with < 8000 && without > 30000);
    bsub_t *x = simple(1, 1000, 100);
    g_changes = true;
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC) && x->roots == 1 && x->diffs == 0 && U[0].changes == 0);          /* (nothing was in force) */
    uint64_t gets = U[0].gets;
    unsigned v = 1, manys = (unsigned)U[0].manys;
    for (unsigned i = 0; i < 60; i++) {          /* changed, new, gone, back again */
        const unsigned z = i < 20 ? i : 1100 + (i - 20) / 2;
        u_set(&U[0], 0, z, i < 20 || i % 2 == 0 ? ++v : 0, 80 + i);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC) && x->diffs == i + 1 && x->roots == i + 2);
        run(20 * CTL_MSEC);
    }
    CHECK(U[0].roots == 1 && U[0].manys == manys && U[0].gets - gets <= 60 && x->broke == 0);      /* (a batch for each at most) */
    /* a zone that has gone and is back before anybody has asked: not deleted here for a moment */
    U[0].cut = true;
    u_set(&U[0], 0, 500, 0, 0);
    u_told(&U[0]);
    run(CTL_SEC);
    u_set(&U[0], 0, 500, 1, 100);
    u_set(&U[0], 0, 501, ++v, 100);
    u_told(&U[0]);
    run(CTL_SEC);
    const unsigned deleted = x->deleted;
    U[0].cut = false;
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && x->deleted == deleted);
    /* (the answer to REPL_HEAD can be about the one in the middle, and the changes lead to the next one then: that is as good) */
    const uint64_t r0 = U[0].roots;
    CHECK(r0 == 1);
    /* the server here does not take them: the root, at once, and that is no word against the upstream */
    B.no_changes = 1;
    u_set(&U[0], 0, 3, ++v, 90);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, CTL_SEC) && !B.no_changes && U[0].roots == r0 + 1 && x->link_state == 1);
    /* more than an answer holds */
    for (unsigned i = 0; i < 1000; i++) u_set(&U[0], 0, i, 9000, 50);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC) && U[0].roots == r0 + 2);
    /* the upstream was started again, and knows nothing of before */
    u_stop(&U[0]);
    u_set(&U[0], 0, 4, ++v, 90);
    u_start(&U[0]);
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && U[0].roots == r0 + 3);
    /* answers that are none, or lead somewhere else */
    U[0].exec = g_exec;
    for (int how = G_BUSY; how < G_KINDS; how++) {
        const uint64_t roots = U[0].roots;
        const unsigned wrong = B.changes_wrong;
        G.how = how;
        G.times = 1;
        u_set(&U[0], 0, 5, ++v, 90);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, (how == G_NONE ? 17 : 2) * CTL_SEC) && !G.times && U[0].roots == roots + (how == G_OTHER ? 2 : 1) && x->link_state == 1);     /* (that one is asked for too, and is not there) */
        CHECK(B.changes_wrong - wrong == (how == G_OTHER || how == G_CUT || how == G_TURNED || how == G_WRONG_ENTRY));
    }
    /* the session ends while they are asked for */
    G.how = G_NONE;
    G.times = 1;
    u_set(&U[0], 0, 6, ++v, 90);
    u_told(&U[0]);
    UNTIL(!G.times, 5);
    m_socket(&U[0], true);
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    world_end();
    /* two upstreams: the changes of one lead from the manifest that the other one gave */
    x = simple(2, 100, 100);
    g_changes = true;
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    for (int u = 0; u < 2; u++) u_set(&U[u], 0, 7, 2, 100), u_told(&U[u]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].cut = true;
    u_set(&U[1], 0, 8, 2, 100);
    u_told(&U[1]);
    CHECK(until_same(x, &U[1], 0, 70 * CTL_SEC) && x->link_up == 1 && x->diffs == 2 && U[1].roots == 0);
    world_end();
}

/* A zone that is held comes as the difference from that version, when the upstream has one; in every other case whole, and nobody is blamed for it */
static void diffs(void) {
    bsub_t *x = simple(1, 300, 20000);
    g_changes = true;
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC) && x->krd1 == 0 && U[0].wants_has == 0);
    const uint64_t before = g_octets, plans = U[0].plans;
    for (unsigned i = 0; i < 50; i++) u_diff(&U[0], 0, i, 2, 20000, 200);
    for (unsigned i = 50; i < 55; i++) u_set(&U[0], 0, i, 2, 300);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC) && x->krd1 == 50 && U[0].wants_has == 50 && U[0].plans == plans + 1);
    printf("    50 zones of 20,000 octets that change: %llu octets both ways\n", (unsigned long long)(g_octets - before));
    CHECK(g_octets - before < 60000);
    /* two versions behind */
    U[0].cut = true;
    u_diff(&U[0], 0, 1, 3, 20000, 200);
    u_told(&U[0]);
    run(CTL_SEC);
    u_diff(&U[0], 0, 1, 4, 20000, 200);
    u_told(&U[0]);
    run(CTL_SEC);
    U[0].cut = false;
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && x->krd1 == 50 && x->misfits == 0);
    /* it is taken back, or gone when the zone is asked for */
    u_diff(&U[0], 0, 2, 3, 20000, 200);
    u_no_diff(&U[0], 0, 2);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC) && x->krd1 == 50 && U[0].wants_has == 50);
    u_diff(&U[0], 0, 3, 3, 20000, 200);
    U[0].f[0].z[3].diff = 0;
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC) && x->krd1 == 50 && U[0].wants_has == 51);
    /* the server here has another version when it comes: whole, and that is no word against the upstream */
    u_diff(&U[0], 0, 4, 3, 20000, 200);
    U[0].holds = true;
    u_told(&U[0]);
    UNTIL(x->nopen > 0 && x->have && x->zone_open[4], 3);
    run(CTL_SEC);
    x->id_of[4][5] ^= 1;
    U[0].holds = false;
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->misfits == 1 && x->link_state == 1);
    /* larger than one may be: the server gets nothing of the kind to its end */
    u_diff(&U[0], 0, 5, 3, 20000, (1u << 20) + 1);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->krd1 == 50 && U[0].wants_has == 52);
    world_end();
    /* karidns-ctrl of the upstream has a server that sends one that is too large all the same: nothing of it is taken, and after two minutes it is the turn of the next one */
    x = simple(2, 30, 20000);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    for (int u = 0; u < 2; u++) {
        u_diff(&U[u], 0, 5, 2, 20000, u ? 0 : 200);
        U[0].f[0].z[5].diff = (1u << 20) + 1;
        u_told(&U[u]);
    }
    CHECK(until_same(x, &U[1], 0, 140 * CTL_SEC) && x->krd1 == 0 && x->link_up == 1);
    world_end();
}

/* === how old the zones are (13.5, "The age") ================================================================================================================================ */

/* the zones 0 to n - 1 have been known since `when`, or up to 3 s less: never more */
static void known_since(const bsub_t *x, unsigned from, unsigned to, ctl_when_t when, int line) {
    for (unsigned i = from; i < to; i++) {
        if (x->when[i] > when || x->when[i] < when - 3000) printf("line %d, zone %u: %lld and not %lld\n", line, i, (long long)x->when[i], (long long)when);
        CHECK(x->held[i] && x->when[i] <= when && x->when[i] >= when - 3000);
    }
}
#define SINCE(from, to, when) known_since(x, from, to, when, __LINE__)
static struct { uint16_t op; int how; unsigned times, seen; } Y;         /* what becomes of an answer */
static bool y_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[2000];
    ctl_tlv_t no, from;
    size_t n = 0;
    if (k->op->op != Y.op) return false;
    Y.seen++;
    if (!Y.times) return false;
    Y.times--;
    if (Y.how == 0) return true;                 /* none */
    if (Y.how == 1) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_BUSY, NULL, 0), true;
    if (Y.how == 2) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_PRECONDITION, NULL, 0), true;
    if (Y.how == 3) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, NULL, 0), true;
    CHECK(ctl_tlv_find(body, len, CTL_T_TIMES, &no));
    uint8_t other[8];
    memcpy(other, no.val, 8);
    if (Y.how == 4) other[7] ^= 1;               /* another list */
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, other, 8);
    const nm_t a = nm(3), b = nm(4);
    uint8_t e[100] = { 0 };
    const nm_t *const one = Y.how == 5 ? &b : &a, *const two = Y.how == 5 ? &a : &b;     /* 5: out of order */
    memcpy(e, one->w, one->n);
    memcpy(e + one->n + 4, two->w, two->n);
    if (Y.how == 6) memset(e + one->n, 0xff, 4);                         /* no age */
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_ENTRIES, e, Y.how == 7 ? 0 : one->n + two->n + 8u);
    if (Y.how == 7 || Y.how == 8) (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_CURSOR, a.w, a.n);           /* 7: more, behind nothing; 8: a cursor that is not the last name: again and again the same */
    if (Y.how == 9 && ctl_tlv_find(body, len, CTL_T_CURSOR, &from)) return false;
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static void ages(void) {
    /* an origin: now, and again every 30 s */
    bsub_t *x = simple(1, 100, 300);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(100 * CTL_MSEC);
    SINCE(0, 100, w_ms());
    CHECK(x->fresh == 1 && x->lists == 0);       /* the word came as soon as the manifest was in force, and not with the next REPL_HEAD */
    run(300 * CTL_SEC);
    for (unsigned i = 0; i < 100; i++) CHECK(x->when[i] >= w_ms() - 34000);
    /* one that has them from somebody else, and that one is gone: they stay as old as they are, however often it is said */
    const ctl_when_t last = w_ms();
    U[0].f[0].aged = true;
    U[0].f[0].when = last;
    u_age(&U[0], 0);
    run(200 * CTL_SEC);
    for (unsigned i = 0; i < 100; i++) CHECK(x->when[i] <= last && x->when[i] >= last - 34000);
    CHECK(x->fresh >= 10);
    /* another manifest from there, long after: the zones that come with it, and all others, are as old as it says */
    u_set(&U[0], 0, 5, 2, 300);
    u_set(&U[0], 0, 100, 1, 300);
    U[0].f[0].when = last + 50000;
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC));
    run(100 * CTL_MSEC);
    SINCE(0, 101, last + 50000);
    world_end();

    /* zones that are older than their feed */
    x = simple(1, 300, 300);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(100 * CTL_MSEC);
    U[0].f[0].aged = true;
    U[0].f[0].when = w_ms();
    u_age(&U[0], 0);
    const ctl_when_t old = w_ms() - 5000000;
    for (unsigned i = 200; i < 300; i++) {       /* (they were confirmed with the origin before: that stays) */
        U[0].f[0].z[i].old = true;
        U[0].f[0].z[i].when = old;
        u_old(&U[0], 0, i);
    }
    const ctl_when_t before = x->when[250];
    run(40 * CTL_SEC);
    U[0].f[0].when = w_ms();
    u_age(&U[0], 0);
    run(40 * CTL_SEC);
    CHECK(x->lists == 1 && x->when[250] == before && x->when[100] > before + 30000);
    /* a new manifest: the marks come once more before anything is confirmed, and a zone that comes is as old as the list says */
    for (unsigned i = 200; i < 260; i++) {
        u_set(&U[0], 0, i, 2, 300);
        U[0].f[0].z[i].old = true;
        U[0].f[0].z[i].when = old + i;
        u_old(&U[0], 0, i);
    }
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(100 * CTL_MSEC);
    CHECK(x->lists == 2);
    for (unsigned i = 200; i < 260; i++) SINCE(i, i + 1, old + i);
    CHECK(x->when[270] == before);
    run(100 * CTL_SEC);
    for (unsigned i = 200; i < 260; i++) SINCE(i, i + 1, old + i);
    /* a list without the half of them, and then none: they are as the others again */
    for (unsigned i = 200; i < 230; i++) U[0].f[0].z[i].old = false, u_old(&U[0], 0, i);
    U[0].f[0].when = w_ms();
    u_age(&U[0], 0);
    run(95 * CTL_SEC);
    CHECK(x->lists == 3 && x->when[210] > old + 1000000 && x->when[240] < old + 1000);
    for (unsigned i = 230; i < 300; i++) U[0].f[0].z[i].old = false, u_old(&U[0], 0, i);
    U[0].f[0].when = w_ms();
    u_age(&U[0], 0);
    run(95 * CTL_SEC);
    CHECK(x->lists == 4 && x->when[240] > old + 1000000 && x->when[299] > old + 1000000);
    world_end();
    /* the list stays the same, and the manifest does not: the server has to have it for this one too */
    x = simple(1, 20, 300);
    U[0].f[0].z[3].old = true;
    U[0].f[0].z[3].when = w_ms() - 90000;
    u_old(&U[0], 0, 3);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(35 * CTL_SEC);
    CHECK(x->lists == 1 && x->fresh >= 1);
    for (unsigned k = 0; k < 3; k++) {
        u_set(&U[0], 0, 5, 2 + k, 300);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        run(CTL_SEC);
        CHECK(x->lists == 2 + k && memcmp(x->fresh_id, x->id, 48) == 0);
    }
    world_end();
}

/* An upstream that says that the question has waited longer than it can have: that makes no zone younger */
static bool w_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    uint8_t t[200], b[4], id[48];
    size_t n = 0;
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_HEAD) return false;
    ctl_put32(b, 100);
    w_feed_id(u->rp, id);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, 48);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_AGE, b, 4);
    (void)ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_WAIT, 0xffffffffu);
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static void long_wait(void) {
    bsub_t *const x = simple(1, 20, 300);
    U[0].secret = true;
    U[0].exec = w_exec;
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    for (int i = 0; i < 100; i++) {
        run(CTL_SEC);
        for (unsigned z = 0; z < 20; z++) CHECK(x->when[z] <= w_ms() - 100000);
    }
    CHECK(x->fresh > 0);
    world_end();
}

/* The list cannot be had: nothing is confirmed, and no zone is given; and what is wrong counts against the upstream, as a zone that it does not give */
static void no_list(void) {
    for (int how = 0; how <= 9; how++) {
        bsub_t *x = simple(2, 50, 300);
        for (unsigned i = 0; i < 2; i++) {
            U[i].f[0].aged = true;
            U[i].f[0].when = w_ms();
            u_age(&U[i], 0);
        }
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        run(100 * CTL_MSEC);
        const ctl_when_t was = x->when[7];
        run(2 * CTL_SEC);
        U[0].secret = how % 2;                   /* (else a zone comes with its own age, and is given: that is not the list) */
        Y.op = CTL_OP_REPL_EXPIRE;
        Y.how = how;
        Y.times = 1000000;
        Y.seen = 0;
        U[0].exec = y_exec;
        for (unsigned u = 0; u < 2; u++) {
            u_set(&U[u], 0, 9, 2, 300);
            for (unsigned i = 5; i < 45; i++) {
                U[u].f[0].z[i].old = true;
                U[u].f[0].z[i].when = was - 1000;
                u_old(&U[u], 0, i);
            }
            U[u].f[0].when = w_ms();
            u_told(&U[u]);
        }
        run(50 * CTL_SEC);
        if (how == 9) {                          /* (only the first page was wrong: that is a list for all that anybody can see) */
            world_end();
            continue;
        }
        CHECK(Y.seen > 0 && Y.seen < 12 && x->when[7] == was && x->when[1] == x->when[7] && same(x, &U[0], 0) == !U[0].secret && x->when[9] <= was && x->link_up == 0);
        /* the next upstream has the same manifest, and gives it */
        for (unsigned i = 0; i < 13 && !U[0].secret && x->link_up == 0; i++) {     /* (also when zones come all the time) */
            for (unsigned u = 0; u < 2; u++) u_set(&U[u], 0, 1, 10 + i, 300), U[u].f[0].when = w_ms(), u_told(&U[u]);
            run(10 * CTL_SEC);
        }
        UNTIL(x->link_up == 1 && x->link_state == 1, U[0].secret ? 130 : 5);
        CHECK(strstr(x->no_text, "the ages of its zones"));
        CHECK(until_same(x, &U[1], 0, 2 * CTL_SEC));
        run(CTL_SEC);
        CHECK(x->lists == 1 && x->when[1] > was && x->when[7] <= was && x->when[9] <= was);
        world_end();
    }
    /* once, and then it comes */
    for (int how = 0; how <= 8; how++) {
        bsub_t *x = simple(1, 50, 300);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        Y.how = how;
        Y.times = 1;
        U[0].exec = y_exec;
        U[0].f[0].z[3].old = true;
        U[0].f[0].z[3].when = w_ms() - 1000000;
        u_set(&U[0], 0, 9, 2, 300);
        u_old(&U[0], 0, 3);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, (how == 0 ? 20 : 5) * CTL_SEC));
        UNTIL(x->lists == 1, how == 0 ? 20 : 5);
        run(CTL_SEC);
        CHECK(x->lists == 1 && x->marked[3] && !x->marked[4] && x->link_state == 1);
        world_end();
    }
}

/* The list has many pages: 0: every fifth question has an answer that is none, and it begins again from the first page; 1: it has no end */
static struct { int how; unsigned n; } O;
static bool o_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[8000], e[6000];
    ctl_tlv_t no, from;
    size_t n = 0, m = 0;
    unsigned i = 0;
    if (k->op->op != CTL_OP_REPL_EXPIRE) return false;
    if (O.how == 0 && ++O.n % 5 == 0) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_PRECONDITION, NULL, 0), true;
    CHECK(ctl_tlv_find(body, len, CTL_T_TIMES, &no));
    if (ctl_tlv_find(body, len, CTL_T_CURSOR, &from)) CHECK(sscanf((const char *)from.val + 1, "z%4u", &i) == 1 && i++ < 9999);
    for (unsigned c = 0; c < 200 && i < 10000; c++, i++) {
        const nm_t z = nm(i);
        memcpy(e + m, z.w, z.n);
        ctl_put32(e + m + z.n, 1000);
        m += z.n + 4u;
    }
    const nm_t last = nm(i - 1);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no.val, 8);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_ENTRIES, e, m);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_CURSOR, last.w, last.n);
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static void endless_list(void) {
    for (O.how = 0; O.how < 2; O.how++) {
        bsub_t *const x = simple(2, 50, 300);
        O.n = 0;
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        U[0].exec = o_exec;
        U[0].f[0].z[3].old = true;
        U[0].f[0].z[3].when = w_ms() - 60000;
        u_old(&U[0], 0, 3);
        const uint64_t t0 = g_now.mono;
        UNTIL(x->link_up == 1 && x->link_state == 1, 260);
        printf("    %s: left after %.0f s, \"%s\"\n", O.how ? "a list without an end" : "one that breaks off again and again", (double)since(t0) / 1e6, x->no_text);
        CHECK(strstr(x->no_text, O.how ? "the ages of its zones: the list has more than" : "the ages of its zones: precondition") || strstr(x->no_text, "too slowly"));
        world_end();
    }
}

/* A relay whose zones and whose list change all the time, and more often than all pages of the list can be fetched: it is confirmed all the same */
static void busy_list(void) {
    bsub_t *x = simple(1, 400, 200);
    g_changes = true;
    U[0].f[0].aged = true;
    g_delay = 60000;
    U[0].f[0].when = w_ms();
    for (unsigned i = 0; i < 300; i++) U[0].f[0].z[i].old = true, U[0].f[0].z[i].when = w_ms() - 60000, u_old(&U[0], 0, i);
    u_told(&U[0]);
    u_age(&U[0], 0);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    int64_t most = 0;
    for (unsigned k = 0; k < 600; k++) {
        const unsigned i = (unsigned)(t_rand() % 300);
        u_set(&U[0], 0, i, 2 + k, 200);
        U[0].f[0].z[i].old = true;
        U[0].f[0].z[i].when = w_ms() - 60000;
        u_old(&U[0], 0, i);
        U[0].f[0].when = w_ms();
        u_told(&U[0]);
        run(300 * CTL_MSEC);
        if (k > 20 && w_ms() - x->known > most) most = w_ms() - x->known;
    }
    printf("    a change and another list every 0.3 s, 8 pages in 1 s: confirmed at most %.1f s ago\n", (double)most / 1e3);
    CHECK(most < 10000);
    g_delay = 1000;
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC) && x->link_state == 1);
    world_end();
}

/* A batch has the version of now, and that can be newer than the manifest: a relay has got it by AXFR from a server that was behind, and the list of the older zones that is here does not name it.  It
 * is as old as it is, and not as the feed.  secret: the server there does not say how old it is: then it waits for the manifest that names it, and its list */
static void own_age(void) {
    for (int secret = 0; secret < 2; secret++) {
        bsub_t *const x = simple(1, 20, 300);
        wfeed_t *const f = &U[0].f[0];
        g_changes = true;
        U[0].secret = secret;
        f->aged = true;
        f->when = w_ms();
        u_age(&U[0], 0);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        run(40 * CTL_SEC);
        U[0].holds = true;
        u_set(&U[0], 0, 5, 2, 300);
        u_set(&U[0], 0, 6, 2, 300);
        f->when = w_ms();
        u_told(&U[0]);
        UNTIL(x->zone_open[5] && x->zone_open[6], 5);
        run(100 * CTL_MSEC);                     /* (the plan is there) */
        const ctl_when_t old = w_ms() - 3600000;
        wz_set(&f->z[5], 5, 3, 300);             /* (nothing was said of it yet) */
        f->z[5].old = true;
        f->z[5].when = old;
        U[0].holds = false;
        for (unsigned i = 0; i < 300; i++) {
            run(100 * CTL_MSEC);
            CHECK(memcmp(x->id_of[5], f->z[5].id, 48) != 0 || (!secret && x->when[5] <= old && x->when[5] >= old - 3000));
        }
        CHECK(memcmp(x->id_of[6], f->z[6].id, 48) == 0 && x->when[6] > old + 3500000);
        CHECK((memcmp(x->id_of[5], f->z[5].id, 48) == 0) == !secret);
        u_zone(&U[0], 0, 5);
        u_old(&U[0], 0, 5);
        f->when = w_ms();
        f->dirty = true;
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 70 * CTL_SEC));
        run(100 * CTL_SEC);
        CHECK(x->when[5] <= old && x->when[5] >= old - 3000 && x->link_state == 1);
        /* one that is known to be younger than its feed is as old as that: the server starts with the time of its newest zone, and no manifest of this upstream may be from before it */
        u_set(&U[0], 0, 8, 2, 300);
        f->z[8].old = true;                      /* (for BEGIN; it is in no list) */
        f->z[8].when = w_ms();
        CHECK(f->when < w_ms() - 90000);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->when[8] <= f->when && x->when[8] > f->when - 3000);
        world_end();
    }
}

/* The word on a manifest is one on the versions that this manifest names, and only when the upstream has said it of just this one.  (The server there does not say how old a zone is) */
static void relay(wup_t *u, ctl_when_t when);
static void hear(const bsub_t *x, unsigned who, unsigned seconds);
static bool between_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_CHANGES || !Y.times) return false;
    Y.times = 0;                                 /* after REPL_HEAD, which has said that there is no older zone: one comes, and then more changes than an answer holds */
    u_set(u, 0, 7, 2, 60);
    u->f[0].z[7].old = true;
    u->f[0].z[7].when = w_ms() - 3600000;
    u_old(u, 0, 7);
    u_told(u);
    for (int i = 0; i < 200; i++) ctrl_repl_read(u->rp), (void)ctrl_repl_turn(u->rp, now);
    for (unsigned set = 0; set < 9; set++) {     /* (so there is no REPL_HEAD for some seconds) */
        for (unsigned i = 0; i < 400; i++) u_set(u, 0, 100 + (set * 190 + i) % 1800, 2 + set, 60);
        u_told(u);
        for (int i = 0; i < 200; i++) ctrl_repl_read(u->rp), (void)ctrl_repl_turn(u->rp, now);
    }
    return false;
}
/* A zone comes over from another feed while a list is on its way: that is not for it, and the list comes again.  With names in it, and without: then the one before had some */
static void comes_over(void) {
    for (int empty = 0; empty < 2; empty++) {
        bsub_t *const x = simple(1, 100, 300);
        wfeed_t *const f = &U[0].f[0];
        relay(&U[0], w_ms());
        f->z[9].old = true;
        f->z[9].when = w_ms() - 60000;
        u_old(&U[0], 0, 9);
        u_age(&U[0], 0);
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
        hear(x, 1, 100);
        const unsigned lists = x->lists;
        CHECK(lists > 0 && x->when[5] > w_ms() - 40000);
        x->over = 5;
        if (empty) f->z[9].old = false;
        else f->z[9].when += 1000;
        u_old(&U[0], 0, 9);
        hear(x, 1, 200);
        if (x->when[5] <= w_ms() - 40000) printf("%d: %u lists more, and the zone was confirmed %.0f s ago\n", empty, x->lists - lists, (double)(w_ms() - x->when[5]) / 1e3);
        CHECK(x->over == 0 && x->when[5] > w_ms() - 40000 && x->lists - lists == 2);
        world_end();
    }
}
static void whose_age(void) {
    comes_over();
    /* a zone is on its way for one manifest, and waits because the ages for that do not come; when it can go on there is another manifest, which names another version */
    bsub_t *x = simple(1, 20, 300);
    wfeed_t *f = &U[0].f[0];
    g_changes = U[0].secret = true;
    f->z[9].old = true;
    f->z[9].when = w_ms() - 60000;
    u_old(&U[0], 0, 9);
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    run(100 * CTL_SEC);
    Y.op = CTL_OP_REPL_EXPIRE;
    Y.how = 0;
    Y.times = 1;
    U[0].exec = y_exec;
    u_set(&U[0], 0, 5, 2, 300);
    f->z[9].when += 5000;
    u_old(&U[0], 0, 9);
    const ctl_when_t first = f->when = w_ms();
    u_told(&U[0]);
    UNTIL(x->zone_open[5], 5);
    run(10 * CTL_SEC);
    CHECK(Y.times == 0 && memcmp(x->id_of[5], x->want[5], 48) != 0);
    uint8_t second[48];
    memcpy(second, f->z[5].id, 48);
    U[0].holds = true;                           /* (the batch is made; the next version does not come at once) */
    u_set(&U[0], 0, 5, 3, 300);
    f->z[9].when += 5000;
    u_old(&U[0], 0, 9);
    f->when = w_ms();
    u_told(&U[0]);
    for (unsigned i = 0; i < 600; i++) {
        run(100 * CTL_MSEC);
        CHECK(memcmp(x->id_of[5], second, 48) != 0 || x->when[5] <= first);
        if (i == 400) U[0].holds = false;
    }
    CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC));
    world_end();
    /* a step behind the manifest that REPL_HEAD has named */
    x = simple(1, 1900, 60);
    f = &U[0].f[0];
    g_changes = U[0].secret = B.slow = true;
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    run(40 * CTL_SEC);
    Y.times = 1;
    U[0].exec = between_exec;
    u_set(&U[0], 0, 3, 2, 60);
    f->when = w_ms();
    u_told(&U[0]);
    for (unsigned i = 0; i < 600; i++) {
        run(50 * CTL_MSEC);
        CHECK(memcmp(x->id_of[7], f->z[7].id, 48) != 0 || !f->z[7].old || x->when[7] <= f->z[7].when);
    }
    CHECK(Y.times == 0 && until_same(x, &U[0], 0, 60 * CTL_SEC) && x->when[7] <= f->z[7].when);
    world_end();
}

/* A list that comes in drops, one zone in 13 s: it is no list */
static struct { ctl_call_t *k; uint64_t at; unsigned n; } Q;
static bool q_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)u;
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_EXPIRE) return false;
    Q.k = k;
    Q.at = now.mono + 13 * CTL_SEC;
    return true;
}
static void q_hook(void) {
    uint8_t t[200], e[100] = { 0 }, no[8];
    size_t n = 0;
    if (!Q.k || !U[0].r) return;
    if (g_now.mono < Q.at) return sooner(Q.at);
    const nm_t a = nm(Q.n++);
    ctl_put64(no, U[0].rp ? R->sub[0]->page_no : 0);
    memcpy(e, a.w, a.n);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no, 8);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_ENTRIES, e, a.n + 4u);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_CURSOR, a.w, a.n);
    ctl_rpc_finish(&U[0].r->rpc, Q.k, g_now.mono, CTL_ST_OK, t, n);
    Q.k = NULL;
    g_moved++;
}
static void slow_list(void) {
    bsub_t *const x = simple(2, 50, 200);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    memset(&Q, 0, sizeof(Q));
    U[0].exec = q_exec;
    g_hook = q_hook;
    U[0].f[0].z[3].old = true;
    U[0].f[0].z[3].when = w_ms() - 60000;
    u_old(&U[0], 0, 3);
    UNTIL(x->link_up == 1 && x->link_state == 1, 260);
    printf("    one zone of the list in 13 s: left after %u of them\n", Q.n);
    CHECK(Q.n >= 8 && strstr(x->no_text, "the ages of its zones: they come too slowly"));
    g_hook = NULL;
    world_end();
}

/* Which upstream may take the place of another one */
static void older(void) {
    /* the first one goes; the second one has what was before: it is not taken, whatever it has, and the first one is used again when it is back */
    bsub_t *x = simple(2, 50, 300);
    for (unsigned i = 0; i < 2; i++) {
        U[i].f[0].aged = true;
        U[i].f[0].when = w_ms() - (i ? 20000 : 0);
        if (i) u_set(&U[i], 0, 3, 0, 0), u_set(&U[i], 0, 4, 7, 100);
        u_told(&U[i]);
        u_age(&U[i], 0);
    }
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(CTL_SEC);
    U[0].cut = true;
    run(65 * CTL_SEC);
    CHECK(x->link_up == 1 && x->link_state == 0 && strstr(x->link_text, "it has an older state than this server"));
    run(600 * CTL_SEC);
    CHECK(x->deleted == 0 && x->moves < 30 && U[1].plans == 0 && same(x, &U[0], 0) && U[1].rpcs < 60);
    U[0].cut = false;
    UNTIL(x->link_up == 0 && x->link_state == 1, 130);
    /* ... or when it has something that is newer.  What was newer is newer by more than 3 s */
    U[0].cut = true;
    run(150 * CTL_SEC);
    const ctl_when_t have = x->known;
    U[1].f[0].when = have + 2000;
    u_age(&U[1], 0);
    run(130 * CTL_SEC);
    CHECK(x->deleted == 0 && x->link_state == 0);
    U[1].f[0].when = have + 7000;                /* (with both ages rounded it is more than 5 s) */
    u_age(&U[1], 0);
    UNTIL(x->link_up == 1 && x->link_state == 1, 200);
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC) && x->deleted == 1);
    /* now the first one is the older one, and it is not used again although it is in front */
    U[0].cut = false;
    run(300 * CTL_SEC);
    CHECK(x->link_up == 1 && x->deleted == 1 && same(x, &U[1], 0));
    U[0].f[0].when = have + 15000;
    u_age(&U[0], 0);
    UNTIL(x->link_up == 0 && x->link_state == 1, 130);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    /* a server where the zones begin is always right, also with an older copy of them */
    U[0].cut = true;
    U[1].f[0].aged = false;
    u_age(&U[1], 0);
    UNTIL(x->link_up == 1 && x->link_state == 1, 130);
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC));
    world_end();

    /* a start with stored zones and without a manifest: one that is as old is good enough, an older one is not; and one that has the same manifest always is */
    static const struct { int back; bool taken; } T[] = { { 0, true }, { 2, true }, { 10, false }, { 5000, false }, { -100, true } };
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        x = simple(1, 50, 300);
        U[0].f[0].aged = true;
        const ctl_when_t t = U[0].f[0].when = w_ms() - 200000;
        u_age(&U[0], 0);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        run(CTL_SEC);
        SINCE(0, 50, t);
        r_stop();
        for (unsigned k = 0; k < KRM_BUCKETS; k++) free(x->bucket[k]), x->bucket[k] = NULL;
        x->have = false;
        x->known = t;
        x->link_state = -1;
        u_set(&U[0], 0, 3, 0, 0);
        u_set(&U[0], 0, 4, 9, 300);
        U[0].f[0].when = t - T[i].back * 1000;
        u_told(&U[0]);
        r_start();
        m_socket(&U[0], true);
        b_begin();
        run(20 * CTL_SEC);
        CHECK(same(x, &U[0], 0) == T[i].taken && x->deleted == T[i].taken && x->link_state == T[i].taken);
        world_end();
    }
    /* zones of the manifest in force are missing when the upstream goes: they are not taken from one that has an older one, which would give other versions of them */
    x = simple(2, 50, 300);
    for (unsigned u = 0; u < 2; u++) {
        U[u].f[0].aged = true;
        U[u].f[0].when = w_ms() - (u ? 100000 : 0);
        u_age(&U[u], 0);
    }
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    uint8_t was[48];
    memcpy(was, x->id_of[9], 48);
    U[0].holds = true;
    u_set(&U[0], 0, 9, 3, 300);
    u_told(&U[0]);
    u_set(&U[1], 0, 9, 2, 300);
    u_told(&U[1]);
    UNTIL(x->zone_open[9], 5);
    U[0].cut = true;
    run(100 * CTL_SEC);
    CHECK(U[1].rpcs > 0 && U[1].plans == 0 && memcmp(was, x->id_of[9], 48) == 0);
    U[0].cut = U[0].holds = false;
    CHECK(until_same(x, &U[0], 0, 200 * CTL_SEC));
    world_end();
    /* all of them are older: each is asked now and then, and nothing is taken */
    x = simple(3, 50, 300);
    for (unsigned u = 0; u < 3; u++) {
        U[u].f[0].aged = true;
        U[u].f[0].when = w_ms() - 100000;
        u_age(&U[u], 0);
        u_set(&U[u], 0, 7, 0, 0);
        u_told(&U[u]);
    }
    x->known = w_ms();
    b_state(x);
    run(CTL_SEC);
    const uint64_t rpcs = U[0].rpcs + U[1].rpcs + U[2].rpcs;
    run(600 * CTL_SEC);
    CHECK(x->roots == 0 && x->fresh == 0 && x->link_state == 0 && U[0].rpcs + U[1].rpcs + U[2].rpcs - rpcs < 100 && U[0].rpcs > 3 && U[1].rpcs > 3 && U[2].rpcs > 3);
    world_end();
    /* nobody knows how old its zones are: it has no manifest for anybody */
    x = simple(1, 50, 300);
    U[0].f[0].aged = true;
    U[0].f[0].when = CTL_WHEN_NEVER;
    u_age(&U[0], 0);
    run(100 * CTL_SEC);
    CHECK(x->fresh == 0 && x->roots == 0 && x->link_state == 0);
    U[0].f[0].when = w_ms();
    u_age(&U[0], 0);
    CHECK(until_same(x, &U[0], 0, 35 * CTL_SEC));
    world_end();
}

/* A relay that has lost the server where the zones begin gives its list all the same, and says how old it is: the next upstream, when that knows more */
static void relay(wup_t *u, ctl_when_t when) {   /* what its zones are known to be */
    u->f[0].aged = true;
    u->f[0].when = when;
    u_age(u, 0);
}
/* so long, and these upstreams (as bits) hear of the origin all the time */
static unsigned g_moves, g_last_up;
static void hear(const bsub_t *x, unsigned who, unsigned seconds) {
    for (unsigned i = 0; i < seconds; i++) {
        for (unsigned u = 0; u < W_UPS; u++) if (who >> u & 1) relay(&U[u], w_ms());
        run(CTL_SEC);
        if (x->link_state == 1 && (unsigned)x->link_up != g_last_up) g_moves++, g_last_up = (unsigned)x->link_up;
    }
}
/* The first server is gone, and this one starts.  The other one has heard of the first one 20 s earlier than this one has.  With the same manifest it is used, and gives what is missing here; with another one, or
 * when the server does not know what it had, it is not */
static void starts_beside(int how) {
    bsub_t *const x = simple(2, 50, 300);
    relay(&U[1], w_ms());
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(5 * CTL_SEC);
    U[0].holds = true;
    for (int i = 0; i < 2; i++) u_set(&U[i], 0, 7, 2, 60);
    if (how == 1) u_set(&U[0], 0, 8, 2, 60);
    const ctl_when_t t = U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_told(&U[i]);
    UNTIL(x->known > t + 10000, 100);
    CHECK(x->zone_open[7]);
    r_stop();
    u_stop(&U[0]);
    for (unsigned k = 0; k < KRM_BUCKETS; k++) free(x->bucket[k]), x->bucket[k] = NULL;
    x->have = false;
    x->had = how != 2;
    x->link_state = -1;
    r_start();
    m_socket(&U[0], true);
    m_socket(&U[1], true);
    b_begin();
    if (how == 0) UNTIL(same(x, &U[1], 0) && x->link_up == 1 && x->link_state == 1, 100);       /* (after that it says that the other one has lost the first one) */
    run(300 * CTL_SEC);
    if (how == 0) CHECK(same(x, &U[1], 0) && x->link_up == 1 && x->deleted == 0);
    else CHECK(!x->have && x->link_state == 0 && memcmp(x->id_of[7], U[1].f[0].z[7].id, 48) != 0);
    world_end();
}
/* A host that was started a moment ago: "nothing has ever come from there" is not "something came a moment ago" */
static void just_started(void) {
    bsub_t *const x = simple(1, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    sub_t *const q = R->sub[0];
    peer_t *const p = q->up[0];
    const unsigned fetches = p->fetches;
    const int state = (int)q->root.f.state;
    p->fetches = FETCHES;                        /* (it wants a root, and others have the places) */
    q->root.f.state = F_WANT;
    q->root.f.again = 0;
    const ctl_now_t was = R->now;
    CHECK(p->chunk_at && behind_others(R, q));
    p->chunk_at = 0;
    CHECK(!behind_others(R, q));
    R->now.mono = CTL_SEC;
    CHECK(!behind_others(R, q));
    R->now = was;
    p->fetches = fetches;
    q->root.f.state = state;
    world_end();
}
/* It gets no CPU for 20 s, and a STATE waits in the pipe: what the server has does not get newer by that */
static void stood(void) {
    bsub_t *const x = simple(1, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    run(50 * CTL_SEC);
    const ctl_when_t t = ctl_when_later(x->known, x->reach);
    U[0].cut = true;
    b_state(x);
    b_write();
    g_now.mono += 20 * CTL_SEC;
    run(CTL_MSEC);
    if (R->sub[0]->have > t + 1000 || R->sub[0]->have <= t - 3000) printf("%lld ms after that of the server\n", (long long)(R->sub[0]->have - t));
    CHECK(R->sub[0]->have <= t + 1000 && R->sub[0]->have >= t);                  /* (exactly that, or what the upstream has said: the server here has that in whole seconds) */
    world_end();
}
static void lost_origin(void) {
    just_started();
    stood();
    for (int how = 0; how < 3; how++) starts_beside(how);
    bsub_t *x = simple(2, 50, 300);              /* the first one is a relay, the second one the origin */
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    g_moves = g_last_up = 0;
    hear(x, 1, 300);
    CHECK(x->link_up == 0 && x->link_state == 1 && U[1].rpcs == 0);
    u_set(&U[1], 0, 3, 2, 300);                  /* from here on the relay hears nothing, and the origin goes on */
    u_set(&U[1], 0, 60, 1, 300);
    u_told(&U[1]);
    const ctl_when_t lost = w_ms();
    CHECK(until_same(x, &U[1], 0, 220 * CTL_SEC) && x->link_up == 1 && x->link_state == 1);
    printf("    the relay has lost the origin: on the origin after %.0f s\n", (double)(w_ms() - lost) / 1e3);
    run(3000 * CTL_SEC);
    CHECK(x->link_up == 1 && x->when[5] > w_ms() - 60000);                /* ... and it stays there */
    world_end();

    /* the relay was away for a minute: to the origin, and back to the relay, which has the same list, and is always a little behind */
    x = simple(2, 50, 300);
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    g_moves = g_last_up = 0;
    hear(x, 1, 60);
    U[0].cut = true;
    hear(x, 1, 100);
    CHECK(x->link_up == 1 && x->link_state == 1);
    U[0].cut = false;
    hear(x, 1, 150);
    CHECK(x->link_up == 0 && x->link_state == 1 && g_moves == 2);
    /* and directly after that it loses the origin: left once, and not used again */
    const ctl_when_t gone = w_ms();
    hear(x, 0, 300);
    CHECK(x->link_up == 1 && x->link_state == 1 && g_moves == 3);
    hear(x, 0, 7200);
    CHECK(x->link_up == 1 && g_moves == 3 && x->when[5] > w_ms() - 60000 && gone < x->when[5]);
    /* it hears of it again: back */
    hear(x, 1, 150);
    CHECK(x->link_up == 0 && x->link_state == 1 && g_moves == 4);
    world_end();

    /* the relay was away, and is back with the same list and without its origin */
    x = simple(2, 50, 300);
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    g_moves = g_last_up = 0;
    hear(x, 1, 60);
    U[0].cut = true;
    hear(x, 0, 300);
    U[0].cut = false;
    hear(x, 0, 1000);
    CHECK(x->link_up == 1 && x->link_state == 1 && g_moves == 1 && x->when[5] > w_ms() - 60000);
    world_end();

    /* everybody has lost the same origin, at times that are a little different, and one after the other of them has the later one: one round at most, and then nothing moves any more */
    static const int AT[][3] = { { 0, 0, 0 }, { 20, 0, 40 }, { 0, 20, 40 }, { 40, 20, 0 }, { 2, 1, 0 }, { 0, 1, 2 } };
    static const unsigned MOVES[] = { 0, 2, 2, 0, 0, 2 };                /* (one in front that has the same list, and is less than 2 minutes behind, is tried once; 2 s can seem to be 4) */
    for (unsigned i = 0; i < sizeof(AT) / sizeof(AT[0]); i++) {
        x = simple(3, 50, 300);
        for (unsigned u = 0; u < 3; u++) relay(&U[u], w_ms());
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
        g_moves = g_last_up = 0;
        hear(x, 7, 100);
        CHECK(g_moves == 0);
        const ctl_when_t end = w_ms() + 40000;
        for (int k = 0; k < 40; k++) hear(x, (k < AT[i][0]) | (k < AT[i][1]) << 1 | (k < AT[i][2]) << 2, 1);
        const int most = AT[i][0] > AT[i][1] ? AT[i][0] > AT[i][2] ? AT[i][0] : AT[i][2] : AT[i][1] > AT[i][2] ? AT[i][1] : AT[i][2];
        const ctl_when_t truth = end - 40000 + most * 1000;
        hear(x, 0, 600);
        const unsigned moves = g_moves, rpcs = (unsigned)(U[0].rpcs + U[1].rpcs + U[2].rpcs);
        const ctl_when_t known = x->when[7];
        if (moves > MOVES[i] || x->link_state) printf("case %u: %u moves, state %d, %s\n", i, moves, x->link_state, x->link_text);
        CHECK(moves <= MOVES[i] && x->link_state == 0 && strstr(x->link_text, "it has not heard of the server where the zones begin"));
        CHECK(known <= truth && known > truth - 35000);
        hear(x, 0, 7200);
        CHECK(g_moves == moves && x->when[7] >= known && x->when[7] <= truth && x->deleted == 0 && U[0].rpcs + U[1].rpcs + U[2].rpcs - rpcs < 7200 / 30 * 4 + 20);
        /* the origin is back, for one that is not in use */
        const unsigned other = ((unsigned)x->link_up + 1) % 3;
        hear(x, 1u << other, 100);
        CHECK((unsigned)x->link_up == other && x->link_state == 1 && x->when[7] > w_ms() - 60000);
        world_end();
    }
    /* there is no other one: it is said, and that is all */
    x = simple(1, 50, 300);
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    hear(x, 1, 100);
    CHECK(x->link_state == 1);
    const ctl_when_t known = w_ms();
    hear(x, 0, 200);
    CHECK(x->link_state == 0 && strstr(x->link_text, "it has not heard of the server where the zones begin"));
    hear(x, 0, 4000);
    CHECK(x->when[7] <= known && x->fresh > 100);
    hear(x, 1, 40);
    CHECK(x->link_state == 1 && x->when[7] > known);
    world_end();
}

/* It is an older one from one question to the next: REPL_HEAD has named a manifest that is right, and the changes end at one that was the present one an hour before */
static bool back_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_CHANGES || !u->f[0].dirty) return false;
    for (unsigned i = 40; i < 50; i++) u_set(u, 0, i, 0, 0);
    u->f[0].when = w_ms() - 3600 * 1000;
    u_told(u);
    for (int i = 0; i < 200; i++) ctrl_repl_read(u->rp), (void)ctrl_repl_turn(u->rp, now);
    return false;
}
static void back_between(void) {
    bsub_t *const x = simple(1, 50, 300);
    g_changes = true;
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    hear(x, 1, 40);
    U[0].exec = back_exec;
    u_set(&U[0], 0, 5, 2, 300);
    U[0].f[0].when = w_ms();
    u_told(&U[0]);
    U[0].f[0].dirty = true;                      /* (for back_exec()) */
    UNTIL(!U[0].f[0].dirty, 5);
    hear(x, 0, 100);
    CHECK(x->deleted == 0 && x->held[45] && x->link_state == 0 && strstr(x->link_text, "it has an older state than this server"));
    U[0].f[0].when = w_ms();
    for (unsigned i = 40; i < 50; i++) u_set(&U[0], 0, i, 5, 300);
    u_told(&U[0]);
    hear(x, 1, 70);
    CHECK(same(x, &U[0], 0) && x->deleted == 0 && x->link_state == 1);
    world_end();
}

/* The upstream in use has an older state than before: it was started again without its store, or got the list of a server that is behind.  Nothing of it is taken */
static void goes_back(void) {
    for (int how = 0; how < 4; how++) {
        const bool other = how == 3;             /* another upstream has the newer state */
        bsub_t *const x = simple(other ? 2 : 1, 50, 300);
        g_changes = how != 1;
        for (unsigned u = 0; u < (other ? 2 : 1); u++) relay(&U[u], w_ms());
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
        hear(x, other ? 3 : 1, 40);
        const ctl_when_t had = x->known;
        uint8_t was[48];
        if (how == 2) {                          /* a zone of its newer manifest is still to come */
            u_set(&U[0], 0, 9, 2, 300);
            u_told(&U[0]);
            hear(x, 1, 3);
            U[0].holds = true;
            u_set(&U[0], 0, 9, 3, 300);
            u_told(&U[0]);
            UNTIL(x->zone_open[9], 5);
            u_set(&U[0], 0, 9, 1, 300);
        }
        memcpy(was, x->id_of[9], 48);
        if (how == 0 || other) u_stop(&U[0]);
        for (unsigned i = 40; i < 50; i++) u_set(&U[0], 0, i, 0, 0);
        u_set(&U[0], 0, 5, 77, 300);
        U[0].f[0].when = had - 3600 * 1000;
        if (how == 0 || other) u_start(&U[0]);
        else u_told(&U[0]);
        run(2 * CTL_SEC);
        U[0].holds = false;
        hear(x, other ? 2 : 0, 400);
        CHECK(memcmp(was, x->id_of[9], 48) == 0);
        CHECK(x->deleted == 0 && x->held[45] && x->when[5] >= had);
        if (other) CHECK(x->link_up == 1 && x->link_state == 1 && same(x, &U[1], 0) && x->when[5] > w_ms() - 60000);
        else CHECK(x->link_state == 0 && strstr(x->link_text, "it has an older state than this server") && (how == 2 || U[0].plans <= 1));
        /* it has the present state again: that is taken */
        for (unsigned i = 40; i < 50; i++) u_set(&U[0], 0, i, 5, 300);
        U[0].f[0].when = w_ms();
        u_told(&U[0]);
        if (!other) CHECK(until_same(x, &U[0], 0, 70 * CTL_SEC) && x->link_state == 1);
        world_end();
    }
}

/* One in front has a newer state, and its root takes a while; until it is here the one in use has given a state that is newer still */
static uint64_t g_busy_until;
static int busy_root(wup_t *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len) {
    (void)u;
    (void)id;
    (void)p;
    (void)len;
    return type == REPL_OBJ_ROOT && g_now.mono < g_busy_until ? CTL_ERR_BUSY : CTL_ERR_AGAIN;
}
static void overtaken(void) {
    bsub_t *const x = simple(2, 50, 300);
    for (unsigned u = 0; u < 2; u++) relay(&U[u], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    U[0].cut = true;
    UNTIL(x->link_up == 1 && x->link_state == 1, 200);
    relay(&U[1], w_ms());
    run(70 * CTL_SEC);
    u_set(&U[0], 0, 7, 2, 300);
    U[0].f[0].when = w_ms();
    u_told(&U[0]);
    U[0].open = busy_root;
    g_busy_until = g_now.mono + 1000 * CTL_SEC;
    const uint64_t gets = U[0].gets;
    U[0].cut = false;
    UNTIL(U[0].gets > gets, 130);
    u_set(&U[1], 0, 7, 3, 300);                  /* (the origin has had the version 3 since then) */
    U[1].f[0].when = w_ms() + 5000;
    run(5 * CTL_SEC);
    u_told(&U[1]);
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC));
    g_busy_until = 0;
    for (int i = 0; i < 100; i++) {
        run(CTL_SEC);
        CHECK(same(x, &U[1], 0));
    }
    world_end();
}

/* The way is slow, and the relay has a new list of ages every second: each one is kept until it was read */
static void long_list(void) {
    static const struct { unsigned old; uint64_t delay; } T[] = { { 300, 60000 }, { 300, 150000 }, { 1400, 50000 }, { 1400, 100000 } };
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        bsub_t *const x = simple(1, 1500, 100);
        g_changes = true;
        g_delay = T[i].delay;
        for (unsigned z = 0; z < T[i].old; z++) U[0].f[0].z[z].old = true, U[0].f[0].z[z].when = w_ms() - 60000, u_old(&U[0], 0, z);
        U[0].f[0].aged = true;
        U[0].f[0].when = w_ms();
        u_told(&U[0]);
        u_age(&U[0], 0);
        CHECK(until_same(x, &U[0], 0, 200 * CTL_SEC));
        run(100 * CTL_SEC);
        const uint64_t t0 = g_now.mono;
        int64_t most = 0;
        const unsigned lists = x->lists;
        for (unsigned k = 0; since(t0) < 200 * CTL_SEC; k++) {
            const unsigned z = k % T[i].old;
            u_set(&U[0], 0, z, 2 + k, 100);
            U[0].f[0].z[z].old = true;
            U[0].f[0].z[z].when = w_ms() - 60000;
            u_old(&U[0], 0, z);
            U[0].f[0].when = w_ms();
            u_told(&U[0]);
            run(CTL_SEC);
            CHECK(x->link_state == 1);
            if (k > 60 && w_ms() - x->known > most) most = w_ms() - x->known;
        }
        printf("    %u zones in the list, round trip %u ms, another list every second: confirmed %.0f s ago at most, %u lists\n", T[i].old, (unsigned)(T[i].delay / 500), (double)most / 1e3, x->lists - lists);
        CHECK(most < 60000 && x->lists - lists >= 10);
        world_end();
    }
}

/* What the server here has of the first upstream is never younger than it is there: a zone that is in no list as the feed, one that is older as itself */
static void no_younger(const bsub_t *x) {
    const wfeed_t *const f = &U[0].f[0];
    for (unsigned i = 0; i < W_ZONES; i++) {
        const wz_t *const z = &f->z[i];
        if (!x->held[i] || !z->there || memcmp(x->id_of[i], z->id, 48) != 0) continue;
        const ctl_when_t most = z->old ? z->when : f->aged ? f->when : w_ms();
        if (x->when[i] > most) printf("zone %u: %lld ms too young\n", i, (long long)(x->when[i] - most));
        CHECK(x->when[i] <= most);
    }
}

/* A feed that changes about as fast as a question and its answer take, or faster, and one with more changes than an answer holds: every answer is a step, everything comes, and it is confirmed.
 * how: the upstream is the origin; a relay with a zone that it has by AXFR, and that is older than the others */
static unsigned g_no_bucket;                     /* so many are not there when they are asked for by themselves */
static int no_bucket(wup_t *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len) {
    (void)u;
    (void)id;
    (void)p;
    (void)len;
    if (type != REPL_OBJ_BUCKET || !g_no_bucket) return CTL_ERR_AGAIN;
    return g_no_bucket--, CTL_ERR_NOT_FOUND;
}
/* The steps have led further than what was confirmed, and then the upstream is gone.  Another one has a state from between the two: that is older than what is here, and is not taken.
 * list: the same with a manifest that is in force and whose list of ages has not come yet */
static void steps_gone(void) {
    for (int list = 0; list < 2; list++) {
        bsub_t *const x = simple(2, list ? 300 : 1900, 100);
        unsigned k = 0;
        g_changes = true;
        B.slow = true;
        relay(&U[0], w_ms());
        relay(&U[1], w_ms());
        CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
        hear(x, 3, 40);
        g_delay = list ? 1000 : 300000;
        run(5 * CTL_SEC);
        ctl_when_t known = x->known;
        bool between = false;
        if (list) {                              /* (REPL_EXPIRE has no answer) */
            Y.op = CTL_OP_REPL_EXPIRE;
            Y.how = 0;
            Y.times = 1000000;
            U[0].exec = y_exec;
            run(6 * CTL_SEC);
            relay(&U[1], w_ms());
            run(6 * CTL_SEC);
        }
        for (unsigned i = 0; i < (list ? 1u : 400u); i++) {               /* so fast that the end is not reached */
            for (unsigned j = 0; j < (list ? 10 : 50); j++, k++) u_set(&U[0], 0, (k * 7) % 1900, 10 + k, 100);
            if (list) U[0].f[0].z[299].old = true, U[0].f[0].z[299].when = known - 100000, u_old(&U[0], 0, 299);
            if (i == 0) u_set(&U[0], 0, 1950, 1, 100);
            U[0].f[0].when = w_ms();
            u_told(&U[0]);
            run(60 * CTL_MSEC);
            if (list) break;
            if (x->known != known) known = x->known, between = false;
            if (!between && w_ms() - known > 4500) relay(&U[1], w_ms()), between = true;         /* the state of the other one is of this moment, and does not have the zone that is new */
            if (between && w_ms() - U[1].f[0].when > 3500 && x->listed[1950]) break;
        }
        if (list) run(3 * CTL_SEC);
        U[0].cut = true;
        const unsigned z = 1950;
        CHECK(x->listed[z] && x->known == known && U[1].f[0].when > known + 3000);
        hear(x, 0, 200);
        CHECK(x->listed[z] && x->deleted == 0 && x->link_state == 0);
        /* it has gone on, and knows more than what is here */
        u_set(&U[1], 0, 1960, 1, 100);
        u_told(&U[1]);
        hear(x, 2, 100);
        CHECK(x->link_up == 1 && x->link_state == 1 && x->held[1960] && !x->listed[z]);
        world_end();
    }
}
static unsigned as_at(const bsub_t *x, const wup_t *u) {                 /* zones that are here as they are there */
    unsigned n = 0;
    for (unsigned i = 0; i < W_ZONES; i++) n += u->f[0].z[i].there ? x->held[i] && memcmp(x->id_of[i], u->f[0].z[i].id, 48) == 0 : !x->held[i];
    return n;
}
static void both(unsigned z, unsigned version) { for (int i = 0; i < 2; i++) u_set(&U[i], 0, z, version, 60); }
static void both_told(void) {                    /* the second one is a relay of the first, and hears of it at once */
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_told(&U[i]);
}
/* The origin dies while this server catches up by steps; its relay has everything, and has heard of it at most `lag` before that.  `anew`: the relay was started again, and has no changes to lead from
 * what is here: its age alone has to do */
/* near: the relay is confirmed at that many ms after the step, and not lag seconds ago */
#define NOT_NEAR INT_MIN
static void dead_in_steps(unsigned step, unsigned lag, bool anew, int near) {
    world(2);
    g_changes = B.slow = true;
    g_delay = 100000;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 1900, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    U[0].cut = U[1].cut = true;
    for (unsigned k = 0; k < 1800; k++) {
        both(k, 2);
        if (k % 300 < 299) continue;
        both_told();
        run(CTL_SEC);
    }
    if (anew) u_stop(&U[1]), u_start(&U[1]);
    run(20 * CTL_SEC);
    const unsigned diffs = x->diffs;
    U[0].cut = U[1].cut = false;
    UNTIL(x->diffs == diffs + step, 100);
    run(200 * CTL_MSEC);
    U[1].f[0].when = near == NOT_NEAR ? w_ms() - lag * 1000 : x->reach + near;
    u_age(&U[1], 0);
    u_stop(&U[0]);
    CHECK(as_at(x, &U[1]) < W_ZONES - 500);
    run(120 * CTL_SEC);
    if (as_at(x, &U[1]) != W_ZONES) printf("step %u, %u s, %d, %d: %u zones as at the relay; %s\n", step, lag, anew, near, as_at(x, &U[1]), x->link_text);
    CHECK(as_at(x, &U[1]) == W_ZONES && x->link_up == 1 && x->link_state == 1 && x->deleted == 0);
    for (unsigned i = 0; i < W_ZONES; i++) CHECK(!x->held[i] || x->when[i] <= U[1].f[0].when);
    /* it stays there, although what it says is older than what the origin has said */
    U[1].f[0].when = w_ms();
    u_set(&U[1], 0, 7, 3, 60);
    u_told(&U[1]);
    CHECK(until_same(x, &U[1], 0, 35 * CTL_SEC) && x->link_state == 1);
    world_end();
}
/* It was in step, and has just missed the last change of the origin.  The relay has that, and its time is as good as the same: its changes say that it is the later one.
 * how 0: so it is; 4: so it is, and its time seems to be 1 s older; 1: the relay was started again and has no changes, 2: it is the one before, 3: another feed altogether: nobody knows, or knows better, and what is here stays */
static void just_missed(int how) {
    world(2);
    g_changes = true;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 100, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    run(40 * CTL_SEC);
    if (how == 2) {                              /* the relay misses it, and not this server */
        u_set(&U[0], 0, 5, 2, 60);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    } else {
        both(3, 2);                              /* (one that confirms what is here, now) */
        both_told();
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        U[0].cut = true;
        if (how == 3) u_set(&U[1], 0, 3, 9, 60), u_told(&U[1]), u_stop(&U[1]), u_start(&U[1]);
        both(5, 2);
        for (unsigned z = 10; z < 20; z++) both(z, 0);
        both_told();
        if (how == 1) u_stop(&U[1]), u_start(&U[1]);
    }
    U[1].f[0].when = w_ms() - 1000;
    u_age(&U[1], 0);
    run(200 * CTL_MSEC);
    u_stop(&U[0]);
    U[1].f[0].when = x->known + (how == 4 ? -1000 : 1500);
    u_age(&U[1], 0);
    const ctl_when_t known = x->known;
    run(200 * CTL_SEC);
    if (how == 0 || how == 4) CHECK(as_at(x, &U[1]) == W_ZONES && x->deleted == 10 && x->link_up == 1);
    else CHECK(x->deleted == 0 && x->held[15] && memcmp(x->id_of[5], how == 2 ? U[0].f[0].z[5].id : U[1].f[0].z[6].id, 48) != (how == 2) && x->known == known && x->link_state == 0);
    const unsigned moves = x->moves;
    for (unsigned i = 0; i < 3600; i++) {
        run(CTL_SEC);
        CHECK((how != 0 && how != 4) || (x->moves == moves && !strstr(x->link_text, "older state")));
    }
    world_end();
}
/* A relay is used again with the same manifest, although it has heard of the origin a little earlier than this server (13.5).  Then it has another one, and has not heard of the origin again: a zone was missing
 * there and has come.  It has not gone back, and stays in use */
/* REPL_HEAD had named the first of many changes, and the first step leads past that */
static void named_early(void) {
    world(2);
    g_changes = B.slow = true;
    g_delay = 100000;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 1900, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    const unsigned diffs = x->diffs;
    both(1850, 2);
    both_told();
    for (unsigned k = 0; k < 1800; k++) {
        both(k, 2);
        if (k % 300 < 299) continue;
        run(20 * CTL_MSEC);
        both_told();
    }
    u_stop(&U[1]);
    u_start(&U[1]);
    UNTIL(x->diffs == diffs + 1, 100);
    run(500 * CTL_MSEC);
    U[1].f[0].when = x->reach + 500;
    u_age(&U[1], 0);
    u_stop(&U[0]);
    CHECK(as_at(x, &U[1]) < W_ZONES - 500);
    run(120 * CTL_SEC);
    CHECK(as_at(x, &U[1]) == W_ZONES && x->link_up == 1 && x->link_state == 1);
    world_end();
}
/* The changes have led past the manifest that REPL_HEAD had named, and the relay has just that one */
static void led_past(void) {
    bsub_t *const x = simple(2, 1900, 60);
    g_changes = B.slow = true;
    g_delay = 100000;
    relay(&U[1], w_ms());
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    Y.times = 1;
    U[0].exec = between_exec;
    const unsigned diffs = x->diffs;
    both(3, 2);
    U[1].f[0].when = w_ms();
    both_told();
    UNTIL(x->diffs == diffs + 1, 20);
    u_stop(&U[0]);
    CHECK(Y.times == 0 && memcmp(x->want[7], U[0].f[0].z[7].id, 48) == 0);
    run(300 * CTL_SEC);
    CHECK(memcmp(x->want[7], U[0].f[0].z[7].id, 48) == 0 && x->link_state == 0);
    world_end();
}
/* ... and past the one that it has named after the first step */
static bool past_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_CHANGES || !Y.times || --Y.times) return false;
    for (unsigned i = 0; i < 1800; i++) {
        u_set(u, 0, i, 3, 60);
        if (i % 100 < 99) continue;
        u_told(u);
        for (int n = 0; n < 200; n++) ctrl_repl_read(u->rp), (void)ctrl_repl_turn(u->rp, now);
    }
    return false;
}
static void led_past_again(void) {
    bsub_t *const x = simple(2, 1900, 60);
    g_changes = B.slow = true;
    g_delay = 100000;
    relay(&U[1], w_ms());
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    U[0].exec = past_exec;
    Y.times = 2;
    const unsigned diffs = x->diffs;
    for (unsigned k = 0; k < 900; k++) {
        both(k, 2);
        if (k % 100 < 99) continue;
        both_told();
        run(CTL_MSEC);
    }
    UNTIL(x->diffs == diffs + 2, 20);
    u_stop(&U[0]);
    run(CTL_SEC);                                /* (what was on its way) */
    unsigned n = 0, now = 0;
    for (unsigned i = 0; i < W_ZONES; i++) n += memcmp(x->want[i], U[1].f[0].z[i].id, 48) != 0;
    if (Y.times || n < 100) printf("    %u differ, %u, %u steps, %s\n", n, (unsigned)Y.times, x->diffs - diffs, x->link_text);
    CHECK(Y.times == 0 && n >= 100);
    run(300 * CTL_SEC);
    for (unsigned i = 0; i < W_ZONES; i++) now += memcmp(x->want[i], U[1].f[0].z[i].id, 48) != 0;
    if (now != n) printf("    %u differ now, %u did, upstream %u, %s\n", now, n, x->link_up, x->link_text);
    CHECK(now == n && x->link_state == 0);
    world_end();
}
static void own_words(void) {
    bsub_t *const x = simple(2, 50, 300);
    relay(&U[0], w_ms());
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    hear(x, 1, 60);
    U[0].cut = true;
    hear(x, 0, 100);
    CHECK(x->link_up == 1 && x->link_state == 1);
    relay(&U[0], w_ms() - 40000);
    U[0].cut = false;
    UNTIL(x->link_up == 0 && x->link_state == 1, 100);
    u_set(&U[0], 0, 9, 2, 300);
    u_told(&U[0]);
    run(20 * CTL_SEC);
    CHECK(same(x, &U[0], 0) && x->link_up == 0 && x->link_state == 1);
    world_end();
}
/* A feed that is again as it was before, E F E: the relay has seen E and F, and not the second E.  Its changes lead on from what is here, to what is older: its time says that */
static void as_before(void) {
    world(2);
    g_changes = true;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 100, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    run(5 * CTL_SEC);
    both(100, 1);
    both(5, 2);
    both_told();
    run(5 * CTL_SEC);
    u_set(&U[0], 0, 100, 0, 0);
    u_set(&U[0], 0, 5, 1, 60);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && !x->held[100]);
    run(10 * CTL_SEC);
    u_stop(&U[0]);
    run(600 * CTL_SEC);
    CHECK(!x->held[100] && x->when[7] > U[1].f[0].when && x->link_state == 0);
    world_end();
}
/* A feed that is again as it was.  E; 1,500 zones go in five steps, and come back all at once; the relay has seen only the way there.  Then it hears of the origin again, which has E and one zone more, and the
 * origin ends.  For the relay the way from E leads through every list without them: whoever has E goes on to the present one, and no zone goes meanwhile */
static bsub_t *g_whole;
static unsigned g_least;
static void whole_hook(void) {
    unsigned n = 0;
    for (unsigned i = 0; i < 1900; i++) n += g_whole->held[i];
    if (n < g_least) g_least = n;
}
static void there_and_back(bool away, bool soon) {     /* soon: only a moment passes between the last of the five and the way back, and not much more until the end */
    world(2);
    g_changes = B.slow = true;
    g_delay = 50000;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 1900, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    U[0].cut = U[1].cut = away;                  /* (from this server: it has E all the time, or has been there and back too) */
    for (unsigned z = 0; z < 1500; z++) {
        both(z, 0);
        if (z % 300 < 299) continue;
        both_told();
        run(CTL_SEC);
    }
    for (unsigned z = 0; z < 1500; z++) u_set(&U[0], 0, z, 1, 60);
    u_told(&U[0]);
    U[0].cut = U[1].cut = false;
    CHECK(until_same(x, &U[0], 0, 200 * CTL_SEC));
    run((soon ? 5 : 100) * CTL_SEC);
    if (soon) CHECK(x->known < U[1].f[0].when + 3000);
    g_whole = x;
    g_least = 1900;
    g_hook = whole_hook;
    u_stop(&U[0]);
    for (unsigned z = 0; z < 1500; z++) u_set(&U[1], 0, z, 1, 60);
    u_set(&U[1], 0, 1950, 1, 60);
    U[1].f[0].when = w_ms();
    u_told(&U[1]);
    u_age(&U[1], 0);
    hear(x, 2, 200);
    if (g_least < 1900) printf("%d: %u of 1900 zones at the least\n", away, g_least);
    CHECK(g_least == 1900 && x->held[1950] && as_at(x, &U[1]) == W_ZONES && x->link_up == 1);
    g_hook = NULL;
    world_end();
}

/* The end of steps that are long over says nothing.  The origin changes six groups of zones; this server takes them by steps, and one ends where four are changed: S.  Later S is the present list again.  Then the
 * origin ends, before it is asked again, and the relay still has the end of those steps, F, or with 0 what the origin has named on the way back.  how 0: S comes while the way back is asked for; 1: while the
 * next step from S is; 2: from the origin in front, while the relay is in use */
static int g_past;
static void group(int u, unsigned g, unsigned version) { for (unsigned z = g * 300; z < (g + 1) * 300; z++) u_set(&U[u], 0, z, version, 60); }
static bool undo_exec(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)body;
    (void)len;
    if (k->op->op != CTL_OP_REPL_CHANGES || !g_past || --g_past) return false;
    for (unsigned g = 5; g >= 4; g--) {
        group(0, g, 1);
        u_told(u);
        for (int n = 0; n < 400; n++) ctrl_repl_read(u->rp), (void)ctrl_repl_turn(u->rp, now);
    }
    return false;
}
static void old_end(int how) {
    world(2);
    g_changes = B.slow = true;
    g_delay = 50000;
    for (int i = 0; i < 2; i++) u_feed(&U[i], 0, "all", 1900, 60);
    U[1].f[0].aged = true;
    U[1].f[0].when = w_ms();
    for (int i = 0; i < 2; i++) u_start(&U[i]);
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(40 * CTL_SEC);
    U[0].cut = U[1].cut = true;
    run(3 * CTL_SEC);
    for (unsigned g = 0; g < 6; g++) {
        for (int i = 0; i < (how == 0 && g == 5 ? 1 : 2); i++) group(i, g, 2);
        both_told();
        run(CTL_SEC);
    }
    U[0].exec = undo_exec;
    g_past = how == 1 ? 3 : 0;
    const unsigned diffs = x->diffs;
    U[0].cut = false;
    if (how == 1) UNTIL(g_past == 0, 60);
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC) && x->diffs - diffs == (how == 1 ? 2 : 3));
    if (how == 0) {
        run(3600 * CTL_SEC);
        g_past = 1;
        group(0, 5, 1);
        u_told(&U[0]);
        UNTIL(g_past == 0, 20);
    } else if (how == 2) {
        U[1].cut = false;
        U[0].cut = true;
        U[1].f[0].when = w_ms();
        u_age(&U[1], 0);
        UNTIL(x->link_up == 1 && x->link_state == 1, 200);
        for (unsigned g = 5; g >= 4; g--) group(0, g, 1), u_told(&U[0]), run(CTL_SEC);
        U[0].cut = false;
        UNTIL(x->link_up == 0 && x->link_state == 1, 200);
    }
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    run(2 * CTL_SEC);
    U[1].cut = false;
    u_stop(&U[0]);
    run(300 * CTL_SEC);
    if (as_at(x, &U[0]) != W_ZONES) printf("%d: back at the end of the steps: %s\n", how, x->link_text);
    CHECK(as_at(x, &U[0]) == W_ZONES && x->link_state == 0);
    world_end();
}

/* A feed to and fro at random, so that the same lists come again and again: an origin, two relays of it that take from each other when it is not there, and this server with some of the three, in any order.
 * Everything is cut, linked, ended and started.  It never goes back to a list that was over 4.5 s before what it had was confirmed, and in the end it has what the best one that it can reach has */
enum { FLIP_G = 6, FLIP_GS = 300, FLIP_Z = FLIP_G * FLIP_GS, FLIP_LISTS = 1000 };
static struct {
    uint8_t id[FLIP_Z][3][48];                   /* of each version of a zone; 0: it is not there */
    unsigned now[FLIP_G], n;                     /* the version of each group at the origin, and the number of the present list */
    uint64_t hash[FLIP_LISTS];                   /* the lists that there were, and when each was over; 0: it is the present one */
    ctl_when_t over[FLIP_LISTS];
    unsigned has[3];                             /* the list that each server has */
    bool linked[3], dead;                        /* the relay hears of the origin; that is gone for good */
    uint64_t next[3];
} F;
static uint64_t flip_mix(unsigned z, unsigned v) {
    uint64_t x = (uint64_t)z * 0x9e3779b97f4a7c15ull ^ (uint64_t)v * 0xc2b2ae3d27d4eb4full;
    x ^= x >> 29;
    x *= 0xbf58476d1ce4e5b9ull;
    return x ^ x >> 32;
}
static int flip_list(const bsub_t *x) {          /* the last one that is what the server has now */
    uint64_t h = 0;
    for (unsigned z = 0; z < FLIP_Z; z++) if (x->listed[z]) h += flip_mix(z, memcmp(F.id[z][1], x->want[z], 48) == 0 ? 1 : memcmp(F.id[z][2], x->want[z], 48) == 0 ? 2 : 0);
    int at = (int)F.n;
    while (at >= 0 && F.hash[at] != h) at--;
    return at;
}
static void flip_note(void) {
    uint64_t h = 0;
    for (unsigned z = 0; z < FLIP_Z; z++) if (U[0].f[0].z[z].there) h += flip_mix(z, U[0].f[0].z[z].version);
    F.hash[F.n] = h;
    F.over[F.n] = 0;
    F.has[0] = F.n;
}
static void flip_change(void) {
    const unsigned g = (unsigned)(t_rand() % FLIP_G);
    F.now[g] = 3 - F.now[g];
    for (unsigned z = g * FLIP_GS; z < (g + 1) * FLIP_GS; z++) u_set(&U[0], 0, z, g == 5 ? 2 - F.now[g] : F.now[g], 40);          /* (the last group is there, or not) */
    F.over[F.n++] = w_ms();
    CHECK(F.n < FLIP_LISTS);
    flip_note();
    u_told(&U[0]);
}
static void flip_take(int to, int from) {        /* a relay has what another server has */
    wfeed_t *const a = &U[to].f[0], *const b = &U[from].f[0];
    a->when = from ? b->when : w_ms();
    F.has[to] = F.has[from];
    for (unsigned z = 0; z < FLIP_Z; z++) {
        if (a->z[z].there == b->z[z].there && (!a->z[z].there || a->z[z].version == b->z[z].version)) continue;
        a->z[z] = b->z[z];
        a->dirty = true;
        if (U[to].up) u_zone(&U[to], 0, z);
    }
    if (U[to].up) u_age(&U[to], 0);
    if (a->dirty) u_told(&U[to]);
}
static void flip_run(uint64_t us) {
    for (const uint64_t end = g_now.mono + us; g_now.mono < end;) {
        for (int u = 1; u < 3; u++) {
            if (!F.linked[u] || F.dead || !U[u].up || !U[0].up || (F.has[u] == F.n && g_now.mono < F.next[u])) continue;
            flip_take(u, 0);
            F.next[u] = g_now.mono + 30 * CTL_SEC;
        }
        run(end - g_now.mono < CTL_SEC ? end - g_now.mono : CTL_SEC);
    }
}
static void flip(uint64_t seed) {
    static const int ORDER[][4] = { { 0, 1, 2, -1 }, { 1, 0, 2, -1 }, { 1, 2, -1, -1 }, { 2, 0, 1, -1 } };
    t_seed = seed;
    world(3);
    g_changes = B.slow = B.gone_ok = true;
    g_delay = 1000 + t_rand() % 100000;
    if (ctl_is_zero(F.id[0][1], 48)) {
        for (unsigned z = 0; z < FLIP_Z; z++) for (unsigned v = 1; v < 3; v++) {
            wz_t w;
            wz_set(&w, z, v, 40);
            memcpy(F.id[z][v], w.id, 48);
        }
    }
    F.dead = false;
    F.n = 0;
    for (unsigned g = 0; g < FLIP_G; g++) F.now[g] = 1;
    for (int u = 0; u < 3; u++) {
        u_feed(&U[u], 0, "all", FLIP_Z, 40);
        U[u].f[0].aged = u > 0;
        U[u].f[0].when = w_ms();
        u_start(&U[u]);
        F.has[u] = 0;
        F.linked[u] = true;
        F.next[u] = 0;
    }
    flip_note();
    const int *const order = ORDER[t_rand() % 4];
    bsub_t *const x = b_take(0, "all", order);
    b_begin();
    flip_run(40 * CTL_SEC);
    int was = 0;
    ctl_when_t confirmed = CTL_WHEN_NEVER;
    for (unsigned i = 0; i < 70; i++) {
        const unsigned w = (unsigned)(t_rand() % 100);
        const int u = (int)(t_rand() % 3), t = u ? u : 1;
        if (w < 35) {
            for (unsigned k = U[0].up ? 1 + (unsigned)(t_rand() % 7) : 0; k > 0; k--) {
                flip_change();
                flip_run(t_rand() % (t_rand() % 2 ? 300 * CTL_MSEC : 5 * CTL_SEC));
            }
        } else if (w < 52) {
            if (u) F.linked[u] = !F.linked[u];
        } else if (w < 70) {
            U[u].cut = !U[u].cut;
        } else if (w < 74) {
            if (U[u].up) u_stop(&U[u]);
        } else if (w < 84) {
            if (!U[u].up && !(u == 0 && F.dead)) u_start(&U[u]);
        } else if (w < 87) {
            r_stop();
            r_start();
            for (int k = 0; k < 3; k++) m_socket(&U[k], true);
            b_begin();
        } else if (w < 89) {
            if (!F.dead && i > 20) {
                F.dead = true;
                if (U[0].up) u_stop(&U[0]);
            }
        } else if (w < 95 && (F.dead || !F.linked[t]) && U[t].f[0].when + 3000 < U[3 - t].f[0].when) {
            flip_take(t, 3 - t);
        }
        for (uint64_t left = t_rand() % 3 == 0 ? t_rand() % (90 * CTL_SEC) : t_rand() % (3 * CTL_SEC); left > 0;) {
            const uint64_t us = left < CTL_SEC ? left : CTL_SEC;
            flip_run(us);
            left -= us;
            CHECK(r_goes_on());
            if (!x->have) continue;
            const int at = flip_list(x);
            CHECK(at >= 0);
            const bool back = at < was && confirmed - F.over[at] > 4500;
            if (back) printf("seed %llu: list %d after %d, and it was over %.1f s before that was confirmed; upstream %d, %s\n", (unsigned long long)seed, at, was, (double)(confirmed - F.over[at]) / 1e3, x->link_up, x->link_text);
            CHECK(!back);
            was = at;
            confirmed = R->sub[0]->have;
        }
    }
    flip_run(420 * CTL_SEC);
    int best = -1;
    for (int k = 0; order[k] >= 0; k++) if (U[order[k]].up && !U[order[k]].cut && (best < 0 || F.has[order[k]] > F.has[best])) best = order[k];
    const bool stuck = best >= 0 && x->have && flip_list(x) < (int)F.has[best] && U[best].f[0].when > R->sub[0]->have + 5000;
    if (stuck) printf("seed %llu: stays at list %d, and server %d has %u; %s\n", (unsigned long long)seed, flip_list(x), best, F.has[best], x->link_text);
    CHECK(!stuck);
    world_end();
}
static void to_and_fro(void) {
    for (int how = 0; how < 4; how++) there_and_back(how & 1, how & 2);
    for (int how = 0; how < 3; how++) old_end(how);
    static const unsigned BACK[] = { 97, 192, 487, 816 };                /* (those of the first 900 that went back when an old step was taken) */
    const uint64_t was = t_seed;
    for (uint64_t seed = 1; seed <= 20; seed++) flip(seed);
    for (unsigned i = 0; i < sizeof(BACK) / sizeof(BACK[0]); i++) flip(BACK[i]);
    t_seed = was;
}
/* Three relays that have all lost the origin, with three lists of its last seconds, and each is as sure of its time as the others.  The changes lead to the last list, and there it ends */
static void last_seconds(void) {
    static const int LAST[][3] = { { 0, 1, 2 }, { 2, 1, 0 }, { 1, 2, 0 }, { 2, 0, 1 } };             /* so many changes has each of them */
    for (unsigned c = 0; c < 4; c++) {
        world(3);
        g_changes = true;
        for (int i = 0; i < 3; i++) u_feed(&U[i], 0, "all", 100, 60), U[i].f[0].aged = true, U[i].f[0].when = w_ms(), u_start(&U[i]);
        bsub_t *const x = b_take(0, "all", THREE);
        b_begin();
        CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
        hear(x, 7, 40);
        const ctl_when_t end = w_ms();
        for (int k = 1; k <= 2; k++) for (int i = 0; i < 3; i++) if (LAST[c][i] >= k) u_set(&U[i], 0, (unsigned)k, 2, 60), U[i].f[0].when = end + 300 * k, u_told(&U[i]);
        const int best = LAST[c][0] == 2 ? 0 : LAST[c][1] == 2 ? 1 : 2;
        g_moves = g_last_up = 0;
        hear(x, 0, 900);
        if (as_at(x, &U[best]) != W_ZONES) printf("case %u: %u as at the best; upstream %d, %u moves\n", c, as_at(x, &U[best]), x->link_up, x->moves);
        CHECK(as_at(x, &U[best]) == W_ZONES);
        const unsigned moves = x->moves, roots = x->roots;
        CHECK(moves <= 3);
        hear(x, 0, 3600);
        CHECK(x->moves == moves && x->roots == roots && x->when[50] <= end + 600);
        world_end();
    }
}
/* karidns-ctrl alone starts again after steps that have only taken zones away, and the upstream is gone just then: another one that has them still is older, and STATE says so.
 * how 0: directly after they came into force; 1: a second later; 2: the list of ages for the new manifest is still on its way */
static void only_gone(int how) {
    const unsigned n = how == 2 ? 500 : 100;
    world(2);
    g_changes = true;
    if (how == 2) g_delay = 100000;
    for (int i = 0; i < 2; i++) {
        u_feed(&U[i], 0, "all", n, 60);
        U[i].f[0].aged = true;
        U[i].f[0].when = w_ms();
        for (unsigned z = 100; z < n; z++) U[i].f[0].z[z].old = true, U[i].f[0].z[z].when = w_ms() - 60000;
        u_start(&U[i]);
    }
    bsub_t *const x = b_take(0, "all", TWO);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(95 * CTL_SEC);
    relay(&U[1], w_ms());                        /* the other one has heard of the origin before they went */
    run(6 * CTL_SEC);
    for (unsigned z = 0; z < 10; z++) u_set(&U[0], 0, z, 0, 0);
    for (unsigned z = 100; z < n; z++) U[0].f[0].z[z].when = w_ms() - 50000, u_old(&U[0], 0, z);
    U[0].f[0].when = w_ms();
    u_told(&U[0]);
    UNTIL(x->deleted == 10, 20);
    run(how * 500 * CTL_MSEC / (how == 2 ? 3 : 1));
    if (how == 1) run(500 * CTL_MSEC);
    if (how == 2) CHECK(memcmp(x->fresh_id, x->id, 48) != 0);
    r_stop();
    r_start();
    for (int k = 0; k < 2; k++) m_socket(&U[k], true);
    b_begin();
    U[0].cut = true;
    run(400 * CTL_SEC);
    for (unsigned z = 0; z < 10; z++) CHECK(!x->held[z]);
    CHECK(x->have && x->link_state == 0);
    relay(&U[1], w_ms());                        /* (it hears of it again, and has them still: that is the later word) */
    run(100 * CTL_SEC);
    CHECK(x->held[3] && x->link_up == 1);
    world_end();
}
static void origin_gone(void) {
    dead_in_steps(1, 5, false, NOT_NEAR);
    dead_in_steps(2, 14, false, NOT_NEAR);
    dead_in_steps(1, 5, true, NOT_NEAR);
    /* the relay does not know the manifest of the step, but it has the one to which the steps led */
    dead_in_steps(1, 0, true, 2100);
    dead_in_steps(1, 0, true, -900);
    for (int how = 0; how < 5; how++) just_missed(how);
    named_early();
    led_past();
    led_past_again();
    own_words();
    as_before();
    last_seconds();
    for (int how = 0; how < 3; how++) only_gone(how);
}

/* The server has taken a step, and does not bring it into force: it is asked on all the same, and the upstream is not blamed */
static void held_back(void) {
    for (unsigned n = 1; n <= 2; n++) {
        bsub_t *const x = simple(n, 1900, 60);
        g_changes = true;
        g_delay = 50000;
        CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
        run(40 * CTL_SEC);
        for (unsigned i = 0; i < n; i++) U[i].cut = true;
        for (unsigned k = 0; k < 1500; k++) for (unsigned i = 0; i < n; i++) {
            u_set(&U[i], 0, k, 2, 60);
            if (k % 300 == 299) u_told(&U[i]), run(CTL_SEC);
        }
        x->turn = g_now.mono + 86400 * CTL_SEC;
        B.slow = true;
        for (unsigned i = 0; i < n; i++) U[i].cut = false;
        run(150 * CTL_SEC);
        const uint64_t rpcs = U[0].rpcs;
        const unsigned moves = x->moves;
        for (unsigned i = 0; i < n; i++) u_set(&U[i], 0, 5, 9, 60), u_told(&U[i]);
        run(1800 * CTL_SEC);
        CHECK(U[0].rpcs - rpcs >= 25 && U[0].rpcs - rpcs < 200 && x->link_state == 1 && x->moves == moves);
        x->turn = 0;
        CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
        world_end();
    }
}
typedef struct { unsigned n; uint64_t every, delay; int away; unsigned late, first; } steps_t;       /* n zones each time; away: seconds without a line; late: confirmed so many seconds ago at most */
static void steps_one(const steps_t *t, int how, int event) {
    const unsigned zones = t->n > 100 || t->away ? 1900 : event == 5 ? 60 : 300;
    bsub_t *const x = simple(1, zones, 100);
    wfeed_t *const f = &U[0].f[0];
    int64_t most = 0;
    unsigned k = 0, away = 0;
    g_changes = true;
    if (how) {
        f->z[7].old = true;
        f->z[7].when = w_ms() - 3600000;
        u_old(&U[0], 0, 7);
        relay(&U[0], w_ms());
    }
    B.slow = true;
    if (event != 2) CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    g_delay = t->delay;
    run(40 * CTL_SEC);
    const unsigned roots = (unsigned)U[0].roots, diffs = x->diffs;
    uint64_t t0 = g_now.mono, at = 0;
    if (t->away) U[0].cut = true;
    if (event == 1 || event == 5) u_stop(&U[0]), u_set(&U[0], 0, 3, 5000, 100), u_start(&U[0]);
    if (event == 4) B.no_changes = 1000000;
    if (event == 5) U[0].many = W_MANY_ALONE, U[0].open = no_bucket, g_no_bucket = 20;
    while (since(t0) < (event == 3 ? 125 : event == 5 ? 100 : 40) * CTL_SEC) {
        const uint64_t s = since(t0) / CTL_SEC;
        if (t->away && !away && s >= (uint64_t)t->away) U[0].cut = false, away = 1, t0 = g_now.mono;
        if (event == 3) U[0].cut = s % 60 >= 20 && s % 60 < (s / 60 % 2 ? 25 : 55);      /* (the session lives on, or it does not) */
        for (unsigned j = 0; j < t->n; j++, k++) {
            const unsigned z = (k * 7) % zones;
            if (how && z == 7) continue;
            u_set(&U[0], 0, z, 10 + k, 100);
        }
        if (how && k / t->n % 8 == 0) {          /* by AXFR from a server that has not heard of its own one for an hour */
            u_set(&U[0], 0, 7, 10 + k, 100);
            f->z[7].old = true;
            f->z[7].when = w_ms() - 3600000;
            u_old(&U[0], 0, 7);
        }
        if (how) f->when = w_ms();
        u_told(&U[0]);
        run(t->every);
        if (event == 5 && !g_no_bucket) U[0].many = W_MANY_REAL;
        no_younger(x);
        if (!at && x->known != CTL_WHEN_NEVER && (!t->away || away) && since(t0) > CTL_SEC && w_ms() - x->known < 10000) at = since(t0);
        if (event != 3 && at && w_ms() - x->known > most) most = w_ms() - x->known;
    }
    U[0].cut = false;
    B.no_changes = 0;
    printf("    %s, %3u zones every %4.0f ms, round trip %3.0f ms%s: %u steps, %u roots; confirmed after %.0f s, and then %.0f s ago at most\n", how ? "relay " : "origin", t->n, (double)t->every / 1e3, (double)t->delay / 500,
           event == 1 ? ", it was started again" : event == 2 ? ", first fill" : event == 3 ? ", cut now and then" : event == 4 ? ", the server takes no changes" : event == 5 ? ", ... and some buckets cannot be had" : t->away ? ", after 30 s without a line" : "", x->diffs - diffs, (unsigned)U[0].roots - roots, (double)at / 1e6, (double)most / 1e3);
    CHECK(at > 0 && (unsigned)(most / 1000) <= t->late + (event >= 4 ? 5 : 0) && at <= t->first * CTL_SEC && x->link_state == 1);
    CHECK(until_same(x, &U[0], 0, 100 * CTL_SEC));
    run(35 * CTL_SEC);
    no_younger(x);
    CHECK(x->deleted == 0 && x->broke == 0 && (!how || x->when[7] < w_ms() - 3600000) && x->when[8] > w_ms() - (how ? 300000 : 40000));
    world_end();
}
/* A step that comes into force after a minute, when the present manifest has been asked for, and the next one before that has its answer: one question is under way then, and in the end none is left */
static void step_late(void) {
    bsub_t *const x = simple(1, 1900, 100);
    g_changes = true;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    run(5 * CTL_SEC);
    const sub_t *const y = R->sub[0];
    U[0].cut = true;
    for (unsigned i = 0; i < 1900; i++) {        /* ten manifests: more than one answer holds */
        u_set(&U[0], 0, i, 2, 100);
        if (i % 190 < 189) continue;
        u_told(&U[0]);
        run(CTL_SEC);
    }
    U[0].cut = false;
    x->turn = UINT64_MAX;
    UNTIL(x->pending && y->behind && y->taken, 60);
    run(5 * CTL_SEC);
    CHECK(x->pending && y->behind && !y->head.at);
    g_delay = 300000;
    UNTIL(y->head.at, 120);
    CHECK(x->pending && y->behind);
    x->turn = 0;
    UNTIL(y->changes.at, 1);
    run(2 * CTL_SEC);
    g_delay = 1000;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    run(20 * CTL_SEC);
    CHECK(!y->changes.at && !y->goal.at && !y->expire.at && R->peer[0].others == 0);
    world_end();
}
/* More changes than come over the line: it says so, and how many; and when they get less it is in step again */
static void steps_behind(void) {
    static const unsigned RATE[] = { 50, 45, 55, 40, 60 };                /* (the line gets faster with what goes over it: one of these is too much for some time, and not for the log) */
    bsub_t *const x = simple(1, 1900, 100);
    unsigned k = 0, n = 0;
    g_changes = true;
    B.slow = true;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    g_delay = 300000;
    run(5 * CTL_SEC);
    for (unsigned r = 0; r < 5 && !strstr(x->link_text, "behind"); r++) for (const uint64_t t0 = g_now.mono; since(t0) < 20 * CTL_SEC && !strstr(x->link_text, "behind");) {
        for (unsigned j = 0; j < RATE[r]; j++, k++) u_set(&U[0], 0, (k * 7) % 1900, 10 + k, 100);
        u_told(&U[0]);
        run(60 * CTL_MSEC);
    }
    printf("    more than comes over the line: \"%s\"\n", x->link_text);
    CHECK(x->link_state == 1 && sscanf(x->link_text, "in use, and behind: %u changes are still to come", &n) == 1 && n > 100 && n < 4096);
    CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC));
    run(35 * CTL_SEC);
    CHECK(x->link_state == 1 && strcmp(x->link_text, "in use") == 0 && w_ms() - x->known < 35000);
    world_end();
}
static void steps(void) {
    static const steps_t T[] = { { 1, 100000, 50000, 0, 5, 5 }, { 30, 100000, 150000, 0, 5, 5 }, { 1, 1000000, 300000, 0, 8, 8 }, { 100, 1000000, 150000, 30, 10, 10 }, { 900, 1000000, 150000, 0, 12, 10 } };
    static const steps_t A = { 30, 1000000, 300000, 0, 10, 100 }, B1 = { 30, 300000, 150000, 0, 10, 100 };
    step_late();
    steps_behind();
    steps_gone();
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) steps_one(&T[i], i != 2, 0);
    steps_one(&T[1], 0, 0);
    for (int event = 1; event <= 5; event++) steps_one(event == 3 ? &B1 : &A, event % 2, event);
}

/* An origin whose zones change, and three servers that have them from there now and then, with whatever is cut meanwhile.  What the server here has never goes back, and none of its zones is
 * younger than the truth: the last moment when the origin had this version */
static struct { unsigned ver[60]; ctl_when_t when; } PAST[200];            /* what one of them had once */
static void truth(uint64_t seed, unsigned steps) {
    static unsigned ver[60];
    static ctl_when_t end[60][400], known;              /* [zone][version]: when the origin had it the last time; 0: it has it now */
    t_seed = seed;
    world(3);
    g_changes = seed % 3 != 0;
    unsigned nstate = 0, npast = 0, backs = 0, had[3] = { 0 };
    ctl_when_t alive = w_ms();
    memset(end, 0, sizeof(end));
    for (unsigned z = 0; z < 60; z++) ver[z] = 1;
    for (int u = 0; u < 3; u++) {
        u_feed(&U[u], 0, "all", 60, 200);
        U[u].f[0].aged = true;
        U[u].f[0].when = alive;
        u_start(&U[u]);
    }
    bsub_t *const x = b_take(0, "all", THREE);
    b_begin();
    B.gone_ok = true;
    run(3 * CTL_SEC);
    for (unsigned i = 0; i < steps; i++) {
        const unsigned what = (unsigned)(t_rand() % 100), u = (unsigned)(t_rand() % 3);
        const bool origin = i < steps * 3 / 4;   /* then it is gone for good */
        if (origin) alive = w_ms();
        if (what < 35 && origin) {               /* the origin changes some */
            for (unsigned k = 1 + (unsigned)(t_rand() % 5); k > 0; k--) {
                const unsigned z = (unsigned)(t_rand() % 60);
                if (ver[z] >= 399) continue;
                end[z][ver[z]] = alive;
                ver[z]++;
            }
            nstate++;
        } else if (what < 75 && origin) {        /* one of them has it all now */
            for (unsigned z = 0; z < 60; z++) if (U[u].f[0].z[z].version != ver[z]) {
                wz_set(&U[u].f[0].z[z], z, ver[z], 200);
                if (U[u].up) u_zone(&U[u], 0, z);
                U[u].f[0].dirty = true;
            }
            U[u].f[0].when = alive;
            had[u] = nstate;
            memcpy(PAST[npast % 200].ver, ver, sizeof(ver));
            PAST[npast++ % 200].when = alive;
            if (U[u].f[0].dirty) u_told(&U[u]);
            else if (U[u].up) u_age(&U[u], 0);
        } else if (what < 82) {
            U[u].cut = !U[u].cut;
        } else if (what < 85) {
            u_stop(&U[u]);
        } else if (what < 90) {
            if (!U[u].up) u_start(&U[u]);
        } else if (what < 92) {                  /* karidns-ctrl here is new, and the server knows no manifest: it was started too */
            r_stop();
            r_start();
            for (int k = 0; k < 3; k++) m_socket(&U[k], true);
            for (unsigned k = 0; k < KRM_BUCKETS; k++) free(x->bucket[k]), x->bucket[k] = NULL;
            x->have = false;
            memset(x->marked, 0, sizeof(x->marked));
            b_begin();
        } else if (what < 95) {
            g_loss = (unsigned)(t_rand() % 3) * 50;
        } else if (what < 98 && npast) {         /* one of them has an older state again, in the same process or after a start: from its store, or from a server that is behind */
            const unsigned p = (unsigned)(t_rand() % (npast < 200 ? npast : 200));
            const bool again = U[u].up && t_rand() % 2;
            if (again) u_stop(&U[u]);
            for (unsigned z = 0; z < 60; z++) if (U[u].f[0].z[z].version != PAST[p].ver[z]) {
                wz_set(&U[u].f[0].z[z], z, PAST[p].ver[z], 200);
                if (U[u].up) u_zone(&U[u], 0, z);
                U[u].f[0].dirty = true;
            }
            U[u].f[0].when = PAST[p].when;
            if (again) u_start(&U[u]);
            u_told(&U[u]);
            if (U[u].up) u_age(&U[u], 0);
            backs++;
        }
        CHECK(r_goes_on());
        run(t_rand() % 4 == 0 ? t_rand() % (100 * CTL_SEC) : t_rand() % (3 * CTL_SEC));
        for (unsigned z = 0; z < 60; z++) {
            if (!x->held[z]) continue;
            unsigned v = 1;
            for (; v <= ver[z]; v++) {
                wz_t w;
                static uint8_t ids[60][400][48];
                if (ctl_is_zero(ids[z][v], 48)) wz_set(&w, z, v, 200), memcpy(ids[z][v], w.id, 48);
                if (memcmp(ids[z][v], x->id_of[z], 48) == 0) break;
            }
            CHECK(v <= ver[z]);
            const ctl_when_t most = end[z][v] ? end[z][v] : origin ? w_ms() : alive;
            if (x->when[z] > most) printf("seed %llu, step %u, zone %u, version %u of %u: %lld and not %lld\n", (unsigned long long)seed, i, z, v, ver[z], (long long)x->when[z], (long long)most);
            CHECK(x->when[z] <= most);
            static unsigned last[60];
            if (i == 0) last[z] = 0;
            const bool same_time = most + 4000 > known;          /* (after a start one that is 3 s older is good enough: ages are rounded) */
            if (v < last[z] && !same_time) printf("seed %llu, step %u, zone %u: version %u after %u; it was so until %lld, and %lld was known\n", (unsigned long long)seed, i, z, v, last[z], (long long)most, (long long)known);
            CHECK(v >= last[z] || same_time);
            last[z] = v;
        }
        known = x->known;
    }
    /* everybody can be reached: the one that has heard of the origin last is what the server here has too */
    g_loss = 0;
    unsigned best = 0;
    for (unsigned k = 0; k < 3; k++) {
        U[k].cut = false;
        if (!U[k].up) u_start(&U[k]);
        if (U[k].f[0].when > U[best].f[0].when) best = k;
    }
    run(400 * CTL_SEC);
    printf("    %llu: %u states, upstreams at %u %u %u, %u times one had an older state again, %u times to another one, %u changes\n", (unsigned long long)seed, nstate, had[0], had[1], had[2], backs, x->moves, x->diffs);
    CHECK(same(x, &U[best], 0) || U[best].f[0].when <= x->known + 3000);
    world_end();
}
static void truths(void) { for (uint64_t i = 1; i <= 12; i++) truth(i, 400); }

/* === which upstream ===================================================================================================================================================== */

/* the first one does not answer: the second one after 60 s; the first one again when it has a manifest, and not before */
static void failover(void) {
    bsub_t *x = simple(2, 50, 500);
    u_stop(&U[0]);
    const uint64_t t0 = g_now.mono;
    UNTIL(x->roots, 120);
    CHECK(since(t0) >= 60 * CTL_SEC && since(t0) < 63 * CTL_SEC);
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC) && x->link_up == 1 && x->link_state == 1);
    /* it answers, and its feed has no whole set: that is no reason to go back */
    U[0].f[0].incomplete = true;
    u_start(&U[0]);
    run(200 * CTL_SEC);
    CHECK(x->link_up == 1 && x->link_state == 1 && U[0].rpcs >= 2 && U[0].rpcs <= 5);
    const unsigned fresh = x->fresh;
    /* the same manifest: used again, and nothing is fetched */
    U[0].f[0].incomplete = false;
    U[0].f[0].dirty = true;
    u_told(&U[0]);
    const uint64_t t1 = g_now.mono, gets = U[0].gets;
    UNTIL(x->link_up == 0 && x->link_state == 1, 70);
    CHECK(since(t1) <= 62 * CTL_SEC && U[0].gets == gets && x->fresh > fresh && x->roots == 1);
    run(40 * CTL_SEC);
    CHECK(memcmp(x->fresh_id, x->id, 48) == 0 && since(x->fresh_at) < 35 * CTL_SEC);
    world_end();
    /* another one: it is fetched, and comes with the change.  The transfer that was under way ends */
    x = simple(2, 50, 500);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].cut = true;
    UNTIL(x->link_up == 1 && x->link_state == 1, 100);
    u_set(&U[0], 0, 3, 9, 600);
    u_told(&U[0]);
    for (unsigned i = 0; i < 2; i++) u_set(&U[1], 0, i, 5, 30u << 20);
    u_told(&U[1]);
    UNTIL(x->token && x->object == CTL_KCA_ZONE, 20);
    U[0].cut = false;
    UNTIL(x->link_up == 0 && x->link_state == 1, 100);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC));
    world_end();
}

/* What does not count as an answer, on an upstream that is up all the time */
static uint16_t g_status;
static bool all_status(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)body;
    (void)len;
    ctl_rpc_finish(&u->r->rpc, k, now.mono, g_status, NULL, 0);
    return true;
}
static void no_answer(void) {
    static const struct { uint16_t status; const char *text; } T[] = { { CTL_ST_NOT_FOUND, "no feed of this name" }, { CTL_ST_DENIED, "bulk-get" }, { CTL_ST_OK, "no whole manifest" }, { CTL_ST_BUSY, "" }, { CTL_ST_FAILED, "" } };
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        bsub_t *const x = simple(2, 20, 100);
        U[0].exec = all_status;
        g_status = T[i].status;
        run(5 * CTL_SEC);
        CHECK(x->link_up == 0 && x->link_state == 0 && strstr(x->link_text, T[i].text));
        UNTIL(x->link_up == 1 && x->link_state == 1, 70);
        CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC));
        CHECK(U[0].rpcs < 15);                   /* 1, 2, 4 ... s between two questions */
        const uint64_t rpcs = U[0].rpcs;
        run(300 * CTL_SEC);
        CHECK(U[0].rpcs - rpcs >= 4 && U[0].rpcs - rpcs <= 6 && x->link_up == 1);
        world_end();
    }
}

/* Three of them: each has its time, and then the first one again.  The needs end with NOT_THERE */
static void all_down(void) {
    bsub_t *const x = simple(3, 30, 500);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    B.lazy = true;
    u_set(&U[0], 0, 1, 2, 100);
    u_told(&U[0]);
    UNTIL(x->roots == 2 && !x->pending, 5);
    for (int i = 0; i < 3; i++) u_stop(&U[i]);
    B.lazy = false;
    run(CTL_SEC);
    CHECK(x->zone_open[1]);
    const uint64_t t0 = g_now.mono;
    unsigned seen = 0;
    int last = 0;
    while (since(t0) < 400 * CTL_SEC) {
        run(CTL_SEC);
        if ((int)R->sub[0]->cur == last) continue;
        CHECK((int)R->sub[0]->cur == (last + 1) % 3);
        last = (int)R->sub[0]->cur;
        seen++;
    }
    CHECK(seen >= 6 && seen <= 7 && x->not_there >= seen - 1 && x->link_state == 0 && x->link_text[0]);
    unsigned held = 0;
    for (unsigned i = 0; i < W_ZONES; i++) held += x->held[i];
    CHECK(held == 30 && x->deleted == 0);
    u_set(&U[2], 0, 1, 2, 100);
    u_start(&U[2]);
    CHECK(until_same(x, &U[2], 0, 250 * CTL_SEC));
    world_end();
}

/* The only one is away for minutes: a transfer goes on when it is back */
static void alone(void) {
    bsub_t *const x = simple(1, 1, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    u_set(&U[0], 0, 0, 2, 20u << 20);
    u_told(&U[0]);
    UNTIL(x->token && x->object == CTL_KCA_ZONE && x->len > 3u << 20, 20);
    const uint64_t token = x->token;
    U[0].cut = true;
    const unsigned links = x->links;
    run(400 * CTL_SEC);
    CHECK(x->links <= links + 3);                /* (that it is silent, and not every two minutes that it does not give the zone) */
    CHECK(x->link_state == 0 && strstr(x->link_text, "no answer") && x->held[0] && x->token == token);
    U[0].cut = false;
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && B.last_token == token);
    world_end();
}

/* === many feeds from one upstream ============================================================================================================================================ */

/* Six can wait there.  Each of them has its FRESH in time, a change is seen within the time that the manual says, and nobody goes to the other upstream */
static void many_feeds(void) {
    static const unsigned N[] = { 6, 7, 16 };
    for (unsigned c = 0; c < 3; c++) {
        const unsigned n = N[c];
        uint64_t most = 0, longest = 0, seen[W_FEEDS] = { 0 };
        unsigned fresh[W_FEEDS] = { 0 };
        char name[16];
        world(2);
        for (unsigned k = 0; k < n; k++) {
            snprintf(name, sizeof(name), "f%u", k);
            for (int u = 0; u < 2; u++) u_feed(&U[u], k, name, 5 + k, 200);
        }
        u_start(&U[0]);
        u_start(&U[1]);
        for (unsigned k = 0; k < n; k++) {
            snprintf(name, sizeof(name), "f%u", k);
            (void)b_take(k, name, TWO);
        }
        b_begin();
        for (unsigned k = 0; k < n; k++) CHECK(until_same(&B.s[k], &U[0], k, 40 * CTL_SEC));
        for (unsigned k = 0; k < n; k++) seen[k] = g_now.mono;
        const uint64_t t0 = g_now.mono, rpcs = U[0].rpcs;
        unsigned version = 1;
        while (since(t0) < 900 * CTL_SEC) {
            const unsigned k = (unsigned)(t_rand() % n);
            u_set(&U[0], k, 2, ++version, 300);
            u_told(&U[0]);
            const uint64_t t1 = g_now.mono;
            while (!same(&B.s[k], &U[0], k)) {
                run(20 * CTL_MSEC);
                CHECK(since(t1) < 60 * CTL_SEC);
            }
            if (since(t1) > most) most = since(t1);
            run(3 * CTL_SEC);
            for (unsigned i = 0; i < n; i++) {
                bsub_t *const x = &B.s[i];
                CHECK(x->link_up == 0 && x->link_state == 1);
                if (x->fresh + x->roots != fresh[i]) {
                    if (g_now.mono - seen[i] > longest) longest = g_now.mono - seen[i];
                    fresh[i] = x->fresh + x->roots;
                    seen[i] = g_now.mono;
                }
                CHECK(g_now.mono - seen[i] < 40 * CTL_SEC);
            }
        }
        printf("    %2u feeds: a change is here after %.1f s at most, %.1f s at most between two answers, %.1f requests a minute\n", n, (double)most / 1e6, (double)longest / 1e6, (double)(U[0].rpcs - rpcs) * 60e6 / (double)since(t0));
        CHECK(U[1].rpcs == 0 && most < (n <= 6 ? 1 : 30 * (n - 5) / n + 1) * CTL_SEC && longest < 50 * CTL_SEC);
        world_end();
    }
}

/* === what the server says ========================================================================================================================================================= */

/* A manifest that is not taken comes again after 5, 10, 20 ... s, and a newer one at once */
static void not_now(void) {
    world(1);
    u_feed(&U[0], 0, "all", 10, 100);
    u_start(&U[0]);
    bsub_t *const x = b_take(0, "all", ONE);
    B.roots_later = 5;
    b_begin();
    UNTIL(x->roots == 1, 5);
    static const unsigned T[] = { 5, 10, 20 };
    for (unsigned i = 0; i < 3; i++) {
        const uint64_t t = x->root_at;
        UNTIL(x->roots == i + 2, 70);
        CHECK(x->root_at - t >= T[i] * CTL_SEC && x->root_at - t < T[i] * CTL_SEC + CTL_SEC);
    }
    CHECK(x->fresh == 0);                        /* (it is asked with this manifest all the same, but nothing is confirmed by one that is not in force) */
    const uint64_t gets = U[0].gets;
    CHECK(gets == 1);                            /* it is not fetched again */
    u_set(&U[0], 0, 1, 2, 50);
    u_told(&U[0]);
    UNTIL(x->roots == 5, 1);                     /* the last one that is not taken */
    CHECK(!B.roots_later && U[0].gets == 2);
    const uint64_t t = x->root_at;
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC) && x->root_at - t >= 5 * CTL_SEC);
    /* STATE again: the server is ready to try the same one */
    x->have = false;
    b_state(x);
    const unsigned roots = x->roots;
    UNTIL(x->roots == roots + 1, 2);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    /* ... also before the time for the next try has come: at once, and it is not fetched again */
    B.roots_later = 1;
    u_set(&U[0], 0, 1, 3, 50);
    u_told(&U[0]);
    UNTIL(!B.roots_later, 2);
    const uint64_t t2 = g_now.mono, g2 = U[0].roots;
    const unsigned r2 = x->roots;
    b_state(x);
    UNTIL(x->roots == r2 + 1, 2);
    CHECK(since(t2) < CTL_SEC && U[0].roots == g2);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    world_end();
}

/* It has seen enough of a zone before the end, or refuses it: the others of the batch come */
static void enough(void) {
    bsub_t *x = simple(1, 40, 3000);
    wz_set(&U[0].f[0].z[20], 20, 2, 900000);
    u_zone(&U[0], 0, 20);
    U[0].f[0].dirty = true;
    u_told(&U[0]);
    B.enough = 100000;
    run(10 * CTL_SEC);
    unsigned held = 0;
    for (unsigned i = 0; i < 40; i++) held += x->held[i];
    CHECK(B.early == 1 && held == 39 && !x->held[20] && r_goes_on());
    world_end();
    x = simple(1, 40, 3000);
    B.zones_refused = 7;
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC) && B.zones_refused == 0);
    world_end();
}

/* Feeds come and go, and their upstreams change, while something is on its way */
static void lists(void) {
    world(3);
    for (int u = 0; u < 3; u++) {
        u_feed(&U[u], 0, "all", 40, 60000);
        u_feed(&U[u], 1, "few", 5, 100);
        u_start(&U[u]);
    }
    bsub_t *x = b_take(0, "all", TWO);
    b_begin();
    UNTIL(x->token && x->object == CTL_KCA_ZONE, 5);
    /* another feed beside it, and the upstreams in another order: what is on its way goes on */
    const uint64_t token = x->token;
    const ctl_kca_up_t first_up = x->up[0];
    x->up[0] = x->up[1];
    x->up[1] = first_up;
    bsub_t *const y = b_take(1, "few", ONE);
    x->link_up = -1;                             /* (what was said is of the old order) */
    b_list();
    b_state(y);
    UNTIL(x->token != token, 5);
    CHECK(x->broke == 0 && x->not_there == 0 && R->sub[0]->cur == 1);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && until_same(y, &U[0], 1, 5 * CTL_SEC));
    UNTIL(x->link_up == 1 && x->link_state == 1, 40);
    /* (ns2 is in front of it now, and has the same manifest) */
    UNTIL(x->link_up == 0 && x->link_state == 1, 70);
    CHECK(R->sub[0]->cur == 0 && U[1].rpcs > 0);
    /* the one in use is not in the list any more: the first of the new list */
    for (int u = 0; u < 3; u++) for (unsigned i = 0; i < 40; i++) u_set(&U[u], 0, i, 2, 60000);
    for (int u = 0; u < 3; u++) u_told(&U[u]);
    UNTIL(x->token && x->object == CTL_KCA_ZONE, 5);
    x->nup = 1;
    x->up[0].addr = U[2].addr;
    snprintf(x->up[0].name, sizeof(x->up[0].name), "%s", U[2].name);
    const unsigned broke = x->broke + x->not_there;
    b_list();
    CHECK(until_same(x, &U[2], 0, 10 * CTL_SEC) && x->broke + x->not_there > broke);
    run(20 * CTL_SEC);
    CHECK(ctl_sesstab_count(&U[1].r->sess, -1, 0) == 0 && ctl_sesstab_count(&U[0].r->sess, -1, 0) == 1);    /* (the other feed) */
    /* it goes in the middle of a zone, and comes again with another number */
    for (int round = 0; round < 40; round++) {
        for (unsigned i = 0; i < 40; i++) u_set(&U[2], 0, i, 3 + (unsigned)round, 60000);
        u_told(&U[2]);
        UNTIL(x->roots >= 1 && (round % 4 == 3 || x->token), 5);
        run((t_rand() % 60) * CTL_MSEC);
        B.gone_ok = true;
        b_forget(x);
        b_list();
        run((t_rand() % 20) * CTL_MSEC);
        static const int LAST[] = { 2, -1 };
        x = b_take(0, "all", LAST);
        b_list();
        b_state(x);
        run(CTL_MSEC * 5);
    }
    CHECK(until_same(x, &U[2], 0, 20 * CTL_SEC) && same(y, &U[0], 1) && y->broke == 0);
    /* and without a feed */
    b_forget(x);
    b_forget(y);
    b_list();
    run(5 * CTL_SEC);
    CHECK(R->nsub == 0 && r_goes_on());
    for (int u = 0; u < 3; u++) CHECK(ctl_sesstab_count(&U[u].r->sess, -1, 0) == 0);
    world_end();
}

/* What a server may not say: each of these ends the connection, and says why */
static uint8_t g_bad[70000];
static void rules(void) {
    enum { MANY = 17 };
    for (int c = 0; c < 17; c++) {
        bsub_t *const x = simple(1, 5, 100);
        const char *why = NULL, *want = NULL;
        size_t n = 0;
        const uint8_t id[48] = { 1 };
        const nm_t z = nm(1);
        ctl_kca_up_t up[4];
        memcpy(up, x->up, sizeof(up));
        if (c != 0) CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        b_quiet = true;
        switch (c) {
            case 0: B.nout = 0; n = ctl_kca_put_hello(g_bad); ctl_put16(g_bad + CTL_KCA_HDR, CTL_KCA_VERSION + 1); want = "another version"; break;
            case 1: memset(g_bad, 'x', n = 20); want = "no frame"; break;
            case 2: n = ctl_kca_put_subs(g_bad, 3); want = "not whole"; break;
            case 3: n = ctl_kca_put_sub(g_bad, 1, "all", up, 1); n += ctl_kca_put_sub(g_bad + n, 1, "all", up, 1); want = "twice"; break;
            case 4: n = ctl_kca_put_sub(g_bad, 1, "other", up, 1); n += ctl_kca_put_subs(g_bad + n, 1); want = "number of another"; break;
            case 5: n = ctl_kca_put_subs(g_bad, 0); n += ctl_kca_put_sub(g_bad + n, 1, "all", up, 1); n += ctl_kca_put_subs(g_bad + n, 1); want = "used before"; break;
            case 6: for (unsigned i = 0; i < MANY; i++) n += ctl_kca_put_sub(g_bad + n, 10 + i, "all", up, 1); want = "too many feeds"; break;
            case 7: n = ctl_kca_put_state(g_bad, 9, id, 0); want = "not there"; break;
            case 8: n = ctl_kca_put_need(g_bad, 5000, 9, CTL_KCA_BUCKET, id, NULL, NULL, 0); want = "not there"; break;
            case 9: n = ctl_kca_put_done(g_bad, B.last_token + 1, 0); want = "that there was not"; break;
            case 10: n = ctl_kca_put_done(g_bad, 0, 0); want = "that there was not"; break;
            case 11: for (int i = 0; i < 2; i++) n += ctl_kca_put_need(g_bad + n, 5000, 1, CTL_KCA_ZONE, id, NULL, z.w, z.n); want = "number of another"; break;
            case 12: for (unsigned i = 0; i < CTL_KCA_NEEDS + 1; i++) n += ctl_kca_put_need(g_bad + n, 5000 + i, 1, CTL_KCA_BUCKET, id, NULL, NULL, 0); want = "more needs"; break;
            case 13: n = ctl_kca_put_done(g_bad, B.last_token, 0); break;                     /* it has ended: this one crossed that */
            case 14: n = ctl_kca_put_done(g_bad, 1, 3); break;
            case 15: close(B.wr); B.wr = open("/dev/null", O_WRONLY); break;                  /* the end of a pipe */
            default: close(B.rd); B.rd = open("/dev/null", O_RDONLY); u_set(&U[0], 0, 1, 7, 10); u_told(&U[0]); break;
        }
        b_put(g_bad, n);
        run(3 * CTL_SEC);
        const bool over = ctrl_subs_over(R, &why);
        if (over != (want || c >= 15) || (want && !strstr(why, want))) fprintf(stderr, "case %d: %d, %s\n", c, over, why ? why : "-");
        CHECK(over == (want || c >= 15) && (want ? why && strstr(why, want) : !why));
        if (over) CHECK(ctrl_subs_turn(R, g_now) == UINT64_MAX);
        ctrl_subs_read(R);
        world_end();
    }
}

/* === objects ================================================================================================================================================================================= */

/* all of it in chunks of 1,000 octets, read in pieces of `cap`: how many octets, or OBJ_BAD */
static long object(uint16_t type, const uint8_t *p, size_t n, size_t cap, uint8_t *out) {
    obj_in_t o;
    long len = 0;
    int k;
    CHECK(obj_start(&o, type, 1000));
    while ((k = obj_pull(&o, out + len, cap)) != OBJ_END && k != OBJ_BAD) {
        len += k;
        if (k != OBJ_DRY) continue;
        CHECK(obj_room(&o) && !obj_give(&o, o.have + 1, p, 1, n) && !obj_give(&o, o.have, p, 1001, n));      /* not the next ones; more than a chunk */
        if (o.have == n) { k = OBJ_BAD; break; }                                    /* (nothing was given at all) */
        const size_t m = n - o.have < 1000 ? n - (size_t)o.have : 1000;
        CHECK(obj_give(&o, o.have, p + o.have, m, n) && !obj_room(&o));
    }
    if (o.have) CHECK(obj_pull(&o, out, cap) == k);                                 /* it stays so */
    obj_free(&o);
    return k == OBJ_BAD ? OBJ_BAD : len;
}
static void objects(void) {
    static uint8_t c[50000], p[120000], out[60000];
    for (int packed = 0; packed < 2; packed++) for (size_t n = 0; n < 50000; n = n * 5 + 1) {
        uLongf z = sizeof(p) - 1000;
        w_content(1, 1, c, n);
        memcpy(p, "KRO1\0\2\0\0", OBJ_HDR);
        p[6] = (uint8_t)packed;
        if (packed) CHECK(compress2(p + OBJ_HDR, &z, c, (uLong)n, 1) == Z_OK);
        else memcpy(p + OBJ_HDR, c, z = n);
        const size_t all = OBJ_HDR + z;
        for (size_t cap = 1; cap < 60000; cap = cap * 40 + 3) {
            if (cap > sizeof(out) - n) break;
            CHECK(object(REPL_OBJ_BUCKET, p, all, cap, out) == (long)n && memcmp(out, c, n) == 0);
        }
        CHECK(object(REPL_OBJ_ROOT, p, all, 1000, out) == OBJ_BAD && object(REPL_OBJ_BUCKET, p, 0, 1000, out) == OBJ_BAD && object(REPL_OBJ_BUCKET, p, 7, 1000, out) == OBJ_BAD);
        for (int i = 0; i < 8; i++) {
            const uint8_t was = p[i];
            p[i] ^= i == 6 ? 2 : 1;
            CHECK(object(REPL_OBJ_BUCKET, p, all, 1000, out) == OBJ_BAD);
            p[i] = was;
        }
        if (!packed) continue;
        for (size_t cut = 1; cut <= z && cut < 3000; cut = cut * 3 + 1) CHECK(object(REPL_OBJ_BUCKET, p, all - cut, 1000, out) == OBJ_BAD);
        memset(p + all, 0, 1000);                /* something behind the end: in the same chunk, and in another one */
        CHECK(object(REPL_OBJ_BUCKET, p, all + 1, 1000, out) == OBJ_BAD && object(REPL_OBJ_BUCKET, p, all + 1000, 1000, out) == OBJ_BAD);
        p[all - 1] ^= 1;                         /* the sum of zlib */
        CHECK(object(REPL_OBJ_BUCKET, p, all, 1000, out) == OBJ_BAD);
    }
}

/* === hostile upstreams ===================================================================================================================================================================== */

/* what they give in place of an object: the unpacked content comes from here, and this is done to it */
static struct { uint16_t type; int how; unsigned times; size_t len; const uint8_t *data; } H;
enum { H_RAW, H_PLAIN, H_PACKED, H_NOT_FOUND, H_BUSY, H_FAILED, H_TAIL, H_CUT, H_HEADER, H_EMPTY, H_LONG };
static int h_open(wup_t *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len) {
    (void)u;
    (void)id;
    if (type != H.type || H.times == 0) return CTL_ERR_AGAIN;
    H.times--;
    if (H.how == H_NOT_FOUND) return CTL_ERR_NOT_FOUND;
    if (H.how == H_BUSY) return CTL_ERR_BUSY;
    if (H.how == H_FAILED) return CTL_ERR;
    uLongf n = compressBound((uLong)H.len);
    *p = malloc(OBJ_HDR + n + H.len + 100);
    memcpy(*p, "KRO1", 4);
    ctl_put16(*p + 4, type);
    (*p)[6] = H.how != H_PLAIN;
    (*p)[7] = 0;
    if (H.how == H_PLAIN) memcpy(*p + OBJ_HDR, H.data, n = H.len);
    else CHECK(compress2(*p + OBJ_HDR, &n, H.data, (uLong)H.len, 1) == Z_OK);
    if (H.how == H_TAIL) memset(*p + OBJ_HDR + n, 'x', 9), n += 9;
    if (H.how == H_CUT) n -= 3;
    if (H.how == H_HEADER) (*p)[t_rand() % 8] ^= 1 << t_rand() % 8;
    *len = H.how == H_EMPTY ? 0 : OBJ_HDR + n;
    return CTL_OK;
}
static void hostile(uint16_t type, int how, unsigned times, const uint8_t *data, size_t len) {
    H.type = type;
    H.how = how;
    H.times = times;
    H.data = data;
    H.len = len;
    U[0].open = h_open;
    U[0].many = type == REPL_OBJ_BUCKET ? W_MANY_ALONE : W_MANY_REAL;
}

/* Manifests and buckets that are not what their id says: the server never sees one, and everything is right as soon as the upstream is */
static void false_tables(void) {
    static uint8_t big[KRM_BUCKET_MAX + 100];
    t_fill(big, sizeof(big));
    static const struct { int how; size_t len; } T[] = { { H_PLAIN, 0 }, { H_PLAIN, 1 }, { H_PLAIN, 132 }, { H_PACKED, 5000 }, { H_PACKED, KRM_ROOT_MAX }, { H_PACKED, KRM_ROOT_MAX + 1 }, { H_PLAIN, KRM_BUCKET_MAX + 1 }, { H_PACKED, KRM_BUCKET_MAX + 1 },
        { H_NOT_FOUND, 0 }, { H_BUSY, 0 }, { H_FAILED, 0 }, { H_TAIL, 500 }, { H_CUT, 500 }, { H_HEADER, 500 }, { H_HEADER, 40000 }, { H_EMPTY, 0 } };
    for (uint16_t type = REPL_OBJ_ROOT; type <= REPL_OBJ_BUCKET; type++) for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        world(1);
        u_feed(&U[0], 0, "all", 4, 100);
        u_start(&U[0]);
        hostile(type, T[i].how, T[i].how == H_FAILED ? 8 : 3, big, T[i].len);       /* (a transfer that fails is tried three times) */
        bsub_t *const x = b_take(0, "all", ONE);
        b_begin();
        if (!until_same(x, &U[0], 0, 40 * CTL_SEC)) fprintf(stderr, "type %u, case %u\n", type, i);
        CHECK(same(x, &U[0], 0) && H.times == 0 && r_goes_on());
        CHECK((x->not_there > 0) == (type == REPL_OBJ_BUCKET && T[i].how != H_BUSY));
        CHECK(x->broke == 0);
        world_end();
    }
    /* the right bucket, but one bit */
    bsub_t *const x = simple(1, 4, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    unsigned b = 0;
    while (!x->bucket[b]) b++;
    uint8_t *const c = malloc(x->bucket_len[b]);
    memcpy(c, x->bucket[b], x->bucket_len[b]);
    c[x->bucket_len[b] - 1] ^= 1;
    x->have = false;
    hostile(REPL_OBJ_BUCKET, H_PACKED, 4, c, x->bucket_len[b]);
    b_state(x);
    UNTIL(x->have, 40);
    free(c);
    world_end();
}

/* Buckets come many in one answer.  Whatever is in place of the right answer: the server never sees a wrong bucket, and what does not come so is fetched by itself */
static void many_buckets(void) {
    bsub_t *x = simple(1, 600, 60);
    CHECK(until_same(x, &U[0], 0, 20 * CTL_SEC) && x->buckets > 300 && x->not_there == 0 && x->broke == 0);
    CHECK(U[0].manys >= x->buckets / 128 && U[0].manys <= x->buckets / 128 + 4 && U[0].gets == 1 + U[0].plans);      /* (the manifest and the batches) */
    printf("    %u buckets in %llu answers\n", x->buckets, (unsigned long long)U[0].manys);
    world_end();
    for (int how = W_MANY_ALONE; how < W_MANY_N; how++) for (unsigned zones = 1; zones <= 40; zones += 39) {
        world(1);
        u_feed(&U[0], 0, "all", zones, 100);
        u_start(&U[0]);
        U[0].many = how;
        x = b_take(0, "all", ONE);
        b_begin();
        if (how == W_MANY_BUSY) {                /* later: it is not fetched in another way meanwhile */
            run(20 * CTL_SEC);
            CHECK(!x->have && U[0].gets == 1 && U[0].manys >= 4 && U[0].manys <= 6);
            U[0].many = W_MANY_REAL;
        }
        if (!until_same(x, &U[0], 0, (how == W_MANY_SILENT ? 75 : 20) * CTL_SEC)) fprintf(stderr, "answer %d, %u zones\n", how, zones), dump();
        CHECK(same(x, &U[0], 0) && x->broke == 0 && x->not_there == 0 && r_goes_on());
        const uint64_t alone = U[0].gets - 1 - U[0].plans;
        const uint64_t most = how == W_MANY_BIT || how == W_MANY_CUT || how == W_MANY_LONG || (zones == 1 && how == W_MANY_OTHER) ? 1 : how == W_MANY_BUSY || how == W_MANY_BEHIND ? 0 : x->buckets;
        if (alone > most) fprintf(stderr, "answer %d, %u zones: %llu of %u buckets by themselves\n", how, zones, (unsigned long long)alone, x->buckets);
        CHECK(alone <= most && (most != x->buckets || zones == 1 || alone > 0));
        /* the next change finds an upstream that is right */
        U[0].many = W_MANY_REAL;
        u_set(&U[0], 0, 0, 2, 100);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
        world_end();
    }
    /* it is gone, or leaves the feed, while the answer is waited for */
    x = simple(1, 40, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].many = W_MANY_SILENT;
    u_set(&U[0], 0, 0, 2, 100);
    u_told(&U[0]);
    run(3 * CTL_SEC);
    u_stop(&U[0]);
    run(5 * CTL_SEC);
    U[0].many = W_MANY_REAL;
    u_start(&U[0]);
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC) && x->broke == 0);
    world_end();
}

/* a batch that is made by hand */
static uint8_t g_batch[4u << 20];
static size_t g_nbatch;
static void bt(const void *p, size_t n) {
    CHECK(g_nbatch + n <= sizeof(g_batch));
    memcpy(g_batch + g_nbatch, p, n);
    g_nbatch += n;
}
static void bt32(uint32_t v) {
    uint8_t b[4];
    ctl_put32(b, v);
    bt(b, 4);
}
/* zone i as it is at U[0], in pieces of so many octets, with a tail that can be wrong */
static void bt_zone(unsigned i, size_t piece, int wrong) {
    const wz_t *const z = &U[0].f[0].z[i];
    const nm_t name = nm(i);
    uint8_t *const c = malloc(z->size + 1), t[60] = { 0 };
    w_content(i, z->version, c, z->size);
    bt(name.w, name.n);
    bt("\0\0\0", 4);
    for (size_t at = 0, n; at < z->size; at += n) {
        n = z->size - at < piece ? z->size - at : piece;
        bt32((uint32_t)n);
        bt(c + at, n);
    }
    bt32(0);
    ctl_put64(t + 4, z->size + (wrong == 1));
    memcpy(t + 12, z->id, 48);
    if (wrong == 2) t[20] ^= 1;
    if (wrong == 3) t[0] = 1;
    if (wrong == 4) t[0] = 2;
    if (wrong == 5) t[2] = 1;
    bt(t, 60);
    free(c);
}
/* REPL_PLAN is answered by hand: this batch, and this list of zones (n < 0: as the plan has them) */
typedef struct { unsigned times; const uint8_t *id, *list; long n; uint16_t status; bool none; } answer_t;
static answer_t A;
static bool a_plan(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX], l[CTL_RPC_REQ_MAX];
    ctl_tlv_t z;
    size_t n = 0, m = 0;
    if (k->op->op != CTL_OP_REPL_PLAN || A.times == 0) return false;
    A.times--;
    CHECK(ctl_tlv_find(body, len, CTL_T_ZONES, &z));
    for (size_t at = 0; at < z.len; at += 12 + 96) {      /* (all names here have 12 octets) */
        memcpy(l + m, z.val + at, 12 + 48);
        ctl_put32(l + m + 60, 0);
        m += 64;
    }
    if (A.id) CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_BATCH, A.id, 48) == CTL_OK);
    if (!A.none) CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, A.n < 0 ? l : A.list, A.n < 0 ? m : (size_t)A.n) == CTL_OK);
    ctl_rpc_finish(&u->r->rpc, k, now.mono, A.status, t, n);
    return true;
}
/* The batch g_batch for the next plan(s).  Then the real one */
static uint8_t g_bid[48];
static bsub_t *false_batch(unsigned times, int how) {
    CHECK(ctl_hash1(C, g_batch, g_nbatch, g_bid) == CTL_OK);
    hostile(REPL_OBJ_BATCH, how, times, g_batch, g_nbatch);
    A = (answer_t){ .times = times, .id = g_bid, .n = -1 };
    U[0].exec = a_plan;
    bsub_t *const x = b_take(0, "all", ONE);
    b_begin();
    return x;
}
static void ups4(size_t size) {
    world(1);
    u_feed(&U[0], 0, "all", 4, size);
    u_start(&U[0]);
    g_nbatch = 0;
}

/* g_batch, read by itself: Z a zone begins, T/F it ends and is right by what it says itself/is not, E the end, B it is wrong */
static const char *walk(const uint8_t id[48]) {
    static char s[20];
    static uint8_t out[5000];
    batch_in_t b;
    size_t n = 0, k;
    const uint8_t *z;
    uint8_t *const p = malloc(OBJ_HDR + g_nbatch);
    memcpy(p, "KRO1\0\3\0", OBJ_HDR);
    memcpy(p + OBJ_HDR, g_batch, g_nbatch);
    CHECK(batch_start(&b, C, CHUNK));
    CHECK(OBJ_HDR + g_nbatch <= CHUNK && obj_give(&b.in, 0, p, OBJ_HDR + g_nbatch, OBJ_HDR + g_nbatch));
    free(p);
    for (int r = 0; r != BATCH_END && r != BATCH_BAD;) {
        r = batch_next(&b, out, sizeof(out), &k, id);
        CHECK(r != BATCH_DRY && n < sizeof(s) - 1);
        if (r == BATCH_DATA) continue;
        s[n++] = r == BATCH_ZONE ? 'Z' : r == BATCH_END ? 'E' : r == BATCH_BAD ? 'B' : batch_tail(&b, &z) ? 'T' : 'F';
        if (r == BATCH_BAD) CHECK(batch_next(&b, out, sizeof(out), &k, id) == BATCH_BAD);
    }
    s[n] = '\0';
    batch_free(&b);
    return s;
}
static void batches(void) {
    static const struct { int wrong; const char *what; } T[] = { { 0, "ZTZTE" }, { 1, "ZTZFE" }, { 2, "ZTZTE" }, { 3, "ZTZFE" }, { 4, "ZTZB" }, { 5, "ZTZB" } };
    uint8_t id[48];
    ups4(2000);
    CHECK(ctl_hash1(C, g_batch, 0, id) == CTL_OK && strcmp(walk(id), "E") == 0);     /* one without a zone */
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        g_nbatch = 0;
        bt_zone(1, 700, 0);
        const size_t one = g_nbatch;
        bt_zone(0, 5000, T[i].wrong);
        CHECK(ctl_hash1(C, g_batch, g_nbatch, id) == CTL_OK && strcmp(walk(id), T[i].what) == 0);
        if (i) continue;
        id[47] ^= 1;
        CHECK(strcmp(walk(id), "ZTZTB") == 0);   /* it is another batch */
        g_batch[one + 12] = 1;                   /* a difference */
        CHECK(ctl_hash1(C, g_batch, g_nbatch, id) == CTL_OK && strcmp(walk(id), "ZTZTE") == 0);
        for (int k = 0; k < 4; k++) {            /* another kind, and what is reserved */
            g_batch[one + 12 + (size_t)k] = k ? 1 : 2;
            CHECK(ctl_hash1(C, g_batch, g_nbatch, id) == CTL_OK && strcmp(walk(id), "ZTB") == 0);
            g_batch[one + 12 + (size_t)k] = 0;
        }
        const size_t all = g_nbatch;
        for (g_nbatch = one + 1; g_nbatch < all; g_nbatch += g_nbatch < one + 30 || g_nbatch > all - 70 ? 1 : 100) {      /* cut off anywhere */
            CHECK(ctl_hash1(C, g_batch, g_nbatch, id) == CTL_OK);
            const char *const w = walk(id);
            CHECK(strcmp(w, "ZTB") == 0 || strcmp(w, "ZTZB") == 0);
        }
    }
    world_end();
}

static void false_batches(void) {
    /* pieces of every size, and the server gets the same */
    static const size_t PIECE[] = { 1, 7, 4096, 65535, 65536, 65537, 1u << 20 };
    for (unsigned i = 0; i < sizeof(PIECE) / sizeof(PIECE[0]); i++) {
        ups4(i < 2 ? 3000 : 150000);
        for (unsigned z = 0; z < 4; z++) bt_zone(z, PIECE[i], 0);
        bsub_t *const x = false_batch(1, H_PACKED);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->not_there == 0 && x->broke == 0 && B.zones_wrong == 0 && H.times == 0);
        world_end();
    }
    /* in all of these the second zone, or the batch, is wrong; the first one is right.  What the server gets of it ends with an END 1, or is wrong for it */
    for (int c = 0; c < 26; c++) {
        ups4(2000);
        const nm_t two = nm(2);
        bt_zone(0, 1000, 0);
        int how = H_PACKED;
        switch (c) {
            case 0: case 1: case 2: case 3: case 4: bt_zone(1, 500, c + 1); break;
            case 5: bt_zone(0, 500, 0); break;                                      /* the same again */
            case 6: bt_zone(1000, 500, 0); break;                                   /* one that nobody has asked for */
            case 7: bt_zone(2, 500, 0); bt_zone(1, 500, 0); bt_zone(3, 500, 0); break;                  /* out of order: the first two are taken */
            case 8: bt(two.w, two.n); bt("\2\0\0", 4); break;                       /* a kind that is not defined */
            case 25: { const nm_t next = nm(1); const size_t k = g_nbatch + next.n; bt_zone(1, 500, 0); g_batch[k] = 1; break; }      /* a difference, and the plan has named no version */
            case 9: bt(two.w, two.n); bt("\0\0\1", 4); break;
            case 10: bt(two.w, two.n - 1); break;                                   /* cut off everywhere */
            case 11: bt(two.w, two.n); bt("\0\0", 2); break;
            case 12: bt(two.w, two.n); bt("\0\0\0", 4); break;
            case 13: bt(two.w, two.n); bt("\0\0\0", 4); bt32(5000); bt(g_batch, 10); break;
            case 14: bt_zone(1, 500, 0); g_nbatch -= 1; break;
            case 15: bt_zone(1, 500, 0); g_nbatch -= 60; break;
            case 16: bt("\100zzzz", 5); break;                                      /* names */
            case 17: bt("\2ZZ", 4); break;
            case 18: for (int i = 0; i < 5; i++) { bt32(0x3fffffff); for (int k = 0; k < 15; k++) bt32(0x61616161); } bt32(0); break;
            case 19: how = H_CUT; bt_zone(1, 500, 0); break;
            case 20: how = H_TAIL; break;
            case 21: how = H_HEADER; H.len = 0; break;
            case 22: how = H_EMPTY; break;
            case 23: bt_zone(1, 500, 0); break;
            default: bt_zone(2, 500, 0); bt_zone(3, 500, 0); break;                 /* one of the list is missing: it could not be read there meanwhile */
        }
        bsub_t *const x = false_batch(1, how);
        if (c == 23) g_bid[0] ^= 1;                                                 /* the batch has another id than the answer to the plan said */
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC) && r_goes_on());
        if (B.zones_wrong || (c <= 2 && x->broke != 1)) fprintf(stderr, "case %d: %u, %u\n", c, B.zones_wrong, x->broke);
        if (c == 24) CHECK(U[0].plans == 2 && x->not_there == 0 && x->broke == 0 && x->deleted == 0);
        if (c == 7) CHECK(U[0].plans == 2);      /* the rest of the batch is of no use, and asked for again */
        if (c <= 2) CHECK(x->broke == 1);        /* the zone is all there, but the upstream says something else of it */
        CHECK(B.zones_wrong == 0);               /* (the id of the plan was right, and an END 0 comes only when size and id are) */
        world_end();
    }
    /* Content that is not that of the id: the server sees that */
    ups4(2000);
    for (unsigned z = 0; z < 4; z++) bt_zone(z, 1000, 0);
    g_batch[200] ^= 1;
    bsub_t *const x = false_batch(1, H_PACKED);
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC) && B.zones_wrong == 1);
    world_end();
}

/* the packed octets as they are */
static int raw_open(wup_t *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len) {
    (void)u;
    (void)id;
    if (type != H.type || H.times == 0) return CTL_ERR_AGAIN;
    H.times--;
    memcpy(*p = malloc(H.len), H.data, *len = H.len);
    return CTL_OK;
}

/* A zone without an end, 1 octet packed for 1,000: the server has had enough, and so has this one.  Nobody waits for it, and the memory stays small */
static uint64_t g_skipped;
static void skip_hook(void) { if (R->nsub && R->sub[0]->skipped > g_skipped) g_skipped = R->sub[0]->skipped; }
static void endless(void) {
    ups4(500);
    bt_zone(0, 1000, 0);
    const nm_t one = nm(1);
    bt(one.w, one.n);
    bt("\0\0\0", 4);
    static uint8_t zeros[3u << 20];
    bt32(0x7fffffff);
    bt(zeros, sizeof(zeros));
    static uint8_t packed[1u << 20];
    /* the same 3 MiB again and again: one stream of 200 MiB */
    z_stream z;
    memset(&z, 0, sizeof(z));
    CHECK(deflateInit(&z, 9) == Z_OK);
    memcpy(packed, "KRO1\0\3\1\0", OBJ_HDR);
    z.next_out = packed + OBJ_HDR;
    z.avail_out = sizeof(packed) - OBJ_HDR;
    z.next_in = g_batch;
    z.avail_in = (uInt)g_nbatch;
    CHECK(deflate(&z, Z_NO_FLUSH) == Z_OK && z.avail_in == 0);
    for (int i = 0; i < 66; i++) {
        z.next_in = zeros;
        z.avail_in = sizeof(zeros);
        CHECK(deflate(&z, Z_NO_FLUSH) == Z_OK && z.avail_in == 0);
    }
    CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END);
    const size_t n = OBJ_HDR + z.total_out;
    deflateEnd(&z);
    printf("    %zu octets for 200 MiB\n", n);
    B.enough = 1u << 20;
    bsub_t *const x = false_batch(1, H_PACKED);
    H.data = packed;
    H.len = n;
    U[0].open = raw_open;
    g_hook = skip_hook;
    g_skipped = 0;
    run(5 * CTL_SEC);
    CHECK(g_skipped > SKIP_MAX / 2 && g_skipped <= SKIP_MAX + CHUNK && B.early == 1 && x->held[0] && x->held[2] && x->held[3] && !x->held[1] && r_goes_on());
    world_end();
}

/* The answers to REPL_PLAN: what is no answer ends the needs, and BUSY does not */
static void false_plans(void) {
    static const uint8_t id[48] = { 7 };
    uint8_t l[400];
    for (int c = 0; c < 12; c++) {
        ups4(100);
        const nm_t z0 = nm(0), z1 = nm(1), z9 = nm(999);
        size_t n = 0;
#define ENTRY(z) do { memcpy(l + n, (z).w, (z).n); memset(l + n + (z).n, 5, 52); n += (z).n + 52u; } while (0)
        A = (answer_t){ .times = 3, .id = id };
        switch (c) {
            case 0: A.status = CTL_ST_BUSY; break;
            case 1: A.status = CTL_ST_FAILED; break;
            case 2: A.id = NULL; A.none = true; break;                              /* nothing of it is there any more */
            case 3: A.none = true; break;
            case 4: A.id = NULL; ENTRY(z0); break;
            case 5: break;                                                          /* a list without a zone */
            case 6: ENTRY(z9); break;
            case 7: ENTRY(z1); ENTRY(z0); break;
            case 8: ENTRY(z0); ENTRY(z0); break;
            case 9: ENTRY(z0); n--; break;
            case 10: ENTRY(z0); memcpy(l + n, z1.w, z1.n); n += 3; break;
            default: ENTRY(z0); ENTRY(z1); break;                                   /* a list that is right, and no such batch */
        }
        A.list = l;
        A.n = (long)n;
        U[0].exec = a_plan;
        bsub_t *const x = b_take(0, "all", ONE);
        b_begin();
        const uint64_t t0 = g_now.mono;
        CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC) && A.times == 0);
        CHECK(c == 0 ? x->not_there == 0 && since(t0) >= 7 * CTL_SEC && since(t0) < 9 * CTL_SEC : x->not_there >= 3);
        world_end();
    }
    /* BUSY for the batch: later, and it is not asked for with another plan */
    ups4(100);
    hostile(REPL_OBJ_BATCH, H_BUSY, 3, NULL, 0);
    bsub_t *const x = b_take(0, "all", ONE);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC) && x->not_there == 0 && x->broke == 0 && H.times == 0 && B.last_token == 1 + x->buckets + 4);
    world_end();
}

/* An upstream that answers REPL_HEAD at once, again and again: with the same id, with another one each time that does not exist */
static int g_heads;
static uint8_t g_long[KRM_ROOT_MAX + 1];
static bool a_head(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    uint8_t t[64], id[48];
    size_t n = 0;
    ctl_tlv_t m;
    if (k->op->op != CTL_OP_REPL_HEAD) return false;
    memset(id, 3, sizeof(id));
    if (g_heads == 0 && ctl_tlv_find(body, len, CTL_T_MANIFEST, &m)) memcpy(id, m.val, 48);
    if (g_heads == 1) t_fill(id, sizeof(id));
    if (g_heads == 2) memset(id, 0, sizeof(id));
    if (g_heads == 3) CHECK(krm_manifest_id(g_long, sizeof(g_long), id));
    CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, 48) == CTL_OK);
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static void false_heads(void) {
    bsub_t *x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].exec = a_head;
    u_set(&U[0], 0, 1, 2, 5);                    /* (the one that waits is answered) */
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    g_heads = 0;
    const uint64_t rpcs = U[0].rpcs;
    run(300 * CTL_SEC);
    printf("    the same id at once, always: %llu requests in 300 s\n", (unsigned long long)(U[0].rpcs - rpcs));
    CHECK(U[0].rpcs - rpcs < 25 && x->link_up == 0 && x->roots == 2 && since(x->fresh_at) < 40 * CTL_SEC);
    g_heads = 1;
    const uint64_t more = U[0].rpcs, gets = U[0].gets;
    UNTIL(x->link_up == 1 && x->link_state == 1, 150);
    printf("    manifests that do not exist: %llu requests and %llu objects, then the next upstream\n", (unsigned long long)(U[0].rpcs - more), (unsigned long long)(U[0].gets - gets));
    CHECK(U[0].rpcs - more < 20 && U[0].gets - gets < 20);
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC));
    run(300 * CTL_SEC);
    CHECK(x->link_up == 1 && x->roots <= 3);     /* a manifest that nobody can fetch is no reason to go back */
    world_end();
    /* a manifest that is one octet too long, and has the id that was said */
    x = simple(1, 5, 100);
    U[0].exec = a_head;
    g_heads = 3;
    hostile(REPL_OBJ_ROOT, H_PACKED, 1000, g_long, sizeof(g_long));
    run(30 * CTL_SEC);
    CHECK(x->roots == 0 && H.times < 1000 && H.times > 980 && r_goes_on());
    world_end();
    /* an id of zeros is none, also when nothing is known here */
    x = simple(2, 5, 100);
    U[0].exec = a_head;
    g_heads = 2;
    run(40 * CTL_SEC);
    CHECK(x->fresh == 0 && x->roots == 0 && x->link_state == 0 && strstr(x->link_text, "no whole manifest"));
    B.lazy = true;
    UNTIL(x->link_up == 1 && x->link_state == 1, 40);
    run(CTL_SEC);
    U[1].exec = a_head;
    x->have = false;
    b_state(x);
    run(CTL_SEC);
    const unsigned fresh = x->fresh;
    run(130 * CTL_SEC);
    CHECK(x->fresh == fresh && x->link_state == 0);
    world_end();
}

/* === sockets, keys and files ====================================================================================================================================================== */

static void sockets(void) {
    bsub_t *const x = simple(1, 20, 60000);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    /* the address of this host has changed, in the middle of a transfer */
    for (unsigned i = 0; i < 20; i++) u_set(&U[0], 0, i, 2, 60000);
    u_told(&U[0]);
    for (int i = 0; i < 5000 && !(x->token && x->object == CTL_KCA_ZONE); i++) run(CTL_MSEC);
    CHECK(x->token && x->object == CTL_KCA_ZONE);
    m_socket(&U[0], true);
    const uint64_t t0 = g_now.mono;
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->broke == 0);
    printf("    another socket: %.2f s\n", (double)since(t0) / 1e6);
    /* none any more, and one again */
    m_socket(&U[0], false);
    run(15 * CTL_SEC);
    CHECK(R->nsock == 0 && x->link_state == 0 && strstr(x->link_text, "no way to its address"));
    m_socket(&U[0], false);                      /* (one that is not there goes without a word) */
    run(CTL_SEC);
    u_set(&U[0], 0, 3, 3, 10);
    u_told(&U[0]);
    m_socket(&U[0], true);
    CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC));
    /* a datagram that is none, and one that is too long */
    static uint8_t junk[1500];
    for (int i = 0; i < 300; i++) {
        t_fill(junk, sizeof(junk));
        if (i % 2) junk[0] = CTL_DATA;
        if (i % 3 == 0) memcpy(junk, "\1\1\1", 3);
        (void)!send(U[0].sock, junk, (size_t)(t_rand() % sizeof(junk)), 0);
    }
    run(CTL_SEC);
    CHECK(r_goes_on() && !ctrl_subs_dgram(R, 9999, g_now));
    world_end();
    /* messages that are none */
    for (int c = 0; c < 5; c++) {
        world(1);
        run(10 * CTL_MSEC);
        uint8_t b[60] = { 0 };
        const ctl_upmsg_t m = { .gone = c == 1, .to = U[1].addr };
        ctl_upmsg_put(b, &m);
        union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } k;
        struct iovec v = { b, c == 0 ? 10 : c == 4 ? CTL_UPMSG_LEN + 1 : CTL_UPMSG_LEN };
        struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = &k, .msg_controllen = sizeof(k) };
        const int fd = open("/dev/null", O_RDONLY);
        memset(&k, 0, sizeof(k));
        k.h.cmsg_len = CMSG_LEN(sizeof(int));
        k.h.cmsg_level = SOL_SOCKET;
        k.h.cmsg_type = SCM_RIGHTS;
        memcpy(CMSG_DATA(&k.h), &fd, sizeof(fd));
        if (c == 2) h.msg_control = NULL, h.msg_controllen = 0;                     /* a socket that did not come */
        if (c == 3) close(g_ups), g_ups = dup(fd);
        else CHECK(sendmsg(g_ups, &h, 0) > 0);
        close(fd);
        const int next = open("/dev/null", O_RDONLY);
        close(next);
        CHECK(!ctrl_subs_sockets(R, g_now) && R->nsock == 1);
        const int after = open("/dev/null", O_RDONLY);
        close(after);
        CHECK(after <= next);                    /* what came with it is closed */
        world_end();
    }
}

static int file_at(const char *path) {
    char p[200];
    snprintf(p, sizeof(p), "%s/me/%s", g_top, path);
    return open(p, O_RDWR);
}
static void file_gone(const char *path) {
    char p[200];
    snprintf(p, sizeof(p), "%s/me/%s", g_top, path);
    (void)unlink(p);
}
/* After each of these there is no session, and the reason is said; and as soon as it is mended there is one, without a new start */
static void files(void) {
    profile_t p;
    uint8_t k[ST_KEY_LEN];
    for (int c = 0; c < 7; c++) {
        bsub_t *const x = simple(1, 3, 100);
        const char *want = "";
        profile_make(&U[0], &p);
        profile_t bad = p;
        int fd = -1;
        switch (c) {
            case 0: file_gone("client.key"); want = "karidns-ctrl enroll"; break;
            case 1: fd = file_at("client.key"); CHECK(pwrite(fd, "xx", 2, 50) == 2); close(fd); want = "damaged"; break;
            case 2: file_gone("servers/ns1"); want = "no profile"; break;
            case 3: fd = file_at("servers/ns1"); CHECK(pwrite(fd, "xx", 2, 0) == 2); close(fd); want = "profile cannot be used"; break;
            case 4: bad.key_fpr[0] ^= 1; profile_store_to(&bad); want = "another key"; break;
            case 5: bad.locator[0] ^= 1; profile_store_to(&bad); want = "no answer"; break;
            default: bad.pk[5] ^= 1; profile_store_to(&bad); want = "no answer"; break;
        }
        run(45 * CTL_SEC);
        if (x->link_state != 0 || !strstr(x->link_text, want)) fprintf(stderr, "case %d: \"%s\"\n", c, x->link_text);
        CHECK(!x->roots && x->link_state == 0 && strstr(x->link_text, want));
        profile_store_to(&p);
        CHECK(st_key_put(C, k, ST_CLIENT_KEY, g_seed, NULL) == CTL_OK);
        file_put(g_dir, "client.key", k, sizeof(k));
        CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && x->link_state == 1);
        world_end();
    }
    /* the directories cannot be used: nothing else is hurt by that */
    char path[200], away[220];
    snprintf(path, sizeof(path), "%s/me/seq", g_top);
    CHECK(chmod(path, 0755) == 0);
    bsub_t *x = simple(1, 3, 100);
    run(20 * CTL_SEC);
    CHECK(x->link_state == 0 && strstr(x->link_text, "mode 0700") && r_goes_on());
    world_end();
    CHECK(chmod(path, 0700) == 0);
    /* seq/ can be read, and has no room for another file */
    x = simple(1, 3, 100);
    snprintf(away, sizeof(away), "%s.away", path);
    CHECK(rename(path, away) == 0 && chmod(away, 0500) == 0);
    run(20 * CTL_SEC);
    if (geteuid() != 0) CHECK(x->link_state == 0 && strstr(x->link_text, "lock file"));
    CHECK(chmod(away, 0700) == 0 && rename(away, path) == 0);
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC));
    world_end();
}

/* The way breaks right behind the handshake: a session that says nothing is none */
static uint64_t g_met;
static void cut_hook(void) { if (U[0].r && U[0].r->handshakes != g_met) U[0].cut = true; }
static void no_hello(void) {
    bsub_t *const x = simple(1, 3, 100);
    g_met = 0;
    g_hook = cut_hook;
    run(18 * CTL_SEC);
    CHECK(U[0].cut && !x->roots && !ctrl_up_conn(R->peer[0].u));
    run(12 * CTL_SEC);
    CHECK(x->link_state == 0 && x->link_text[0]);
    g_hook = NULL;
    U[0].cut = false;
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC) && x->link_state == 1);
    world_end();
}

/* 7.1: the lock, and the last timestamp */
static void lock_and_time(void) {
    bsub_t *x = simple(1, 3, 100);
    ctl_sigkey_t k;
    CHECK(ctl_sig_from_seed(C, U[0].seed, &k) == CTL_OK);
    char path[200];
    snprintf(path, sizeof(path), "%s/me/seq", g_top);
    const int seq = open(path, O_RDONLY | O_DIRECTORY), fd = cl_seq_open(C, seq, g_me.h, k.h);
    CHECK(fd >= 0 && flock(fd, LOCK_EX) == 0);
    run(17 * CTL_SEC);
    CHECK(!x->roots && x->link_state == 0 && strstr(x->link_text, "another karidns-ctrl"));
    run(CTL_SEC);
    CHECK(flock(fd, LOCK_UN) == 0);
    CHECK(until_same(x, &U[0], 0, 40 * CTL_SEC));
    const uint64_t last = cl_seq_read(C, fd);
    CHECK(last && last <= g_now.wall);
    CHECK(flock(fd, LOCK_EX | LOCK_NB) == 0 && flock(fd, LOCK_UN) == 0);           /* it is free while a session is there */
    world_end();
    /* the clock was wrong when it was stored, or is now */
    x = simple(1, 3, 100);
    CHECK(ctl_sig_from_seed(C, U[0].seed, &k) == CTL_OK);
    const int f2 = cl_seq_open(C, seq, g_me.h, k.h);
    CHECK(cl_seq_write(C, f2, g_now.wall + 1000 * CTL_SEC) == CTL_OK);
    run(17 * CTL_SEC);
    CHECK(!x->roots && x->link_state == 0 && strstr(x->link_text, "ahead of this clock"));
    CHECK(ftruncate(f2, 0) == 0);                /* karidns-ctrl reset-clock */
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC));
    close(fd);
    close(f2);
    close(seq);
    world_end();
}

static void profile_read(const char *name, profile_t *p) {
    char path[60], err[200];
    uint8_t *b;
    size_t n;
    snprintf(path, sizeof(path), "servers/%s", name);
    CHECK(st_read(g_dir, path, PROFILE_MAX, &b, &n) == CTL_OK && profile_get(p, (const char *)b, n, err, sizeof(err)));
    st_free(b, n);
}
/* a command stores this profile when the next handshake has been answered */
static const profile_t *g_store;
static uint64_t g_store_at;
static void store_hook(void) {
    if (!g_store || U[0].r->handshakes == g_store_at) return;
    profile_store_to(g_store);
    g_store = NULL;
}
/* 10.1 and 10.2: the keys of both sides change while the zones are taken */
static void rotations(void) {
    profile_t p, q;
    bsub_t *x = simple(1, 3, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    /* a new key of the server: the next session hears of it, stores it, and confirms it; then the old one can go */
    unsigned unconfirmed;
    CHECK(ctl_resp_rotate_server(U[0].r, false) == CTL_OK && ctl_resp_rotate_finish(U[0].r, g_now, false, &unconfirmed) == CTL_ERR_LIMIT);
    profile_read("ns1", &p);
    m_socket(&U[0], true);
    run(5 * CTL_SEC);
    profile_read("ns1", &q);
    CHECK(!q.have_next && memcmp(q.pk, p.pk, sizeof(p.pk)) != 0 && memcmp(q.locator, p.locator, sizeof(p.locator)) != 0);
    CHECK(ctl_resp_rotate_finish(U[0].r, g_now, false, &unconfirmed) == CTL_OK);
    m_socket(&U[0], true);
    run(5 * CTL_SEC);
    u_set(&U[0], 0, 1, 2, 10);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    /* A command has changed the profile meanwhile: it is not overwritten, and the server is not told that its key is stored */
    CHECK(ctl_resp_rotate_server(U[0].r, false) == CTL_OK);
    profile_read("ns1", &p);
    p.rot_locator[0] = 9;                        /* (a mark: what `karidns-ctrl rotate` stores) */
    p.have_rotate = true;
    g_store = &p;
    g_store_at = U[0].r->handshakes;
    g_hook = store_hook;
    m_socket(&U[0], true);
    run(5 * CTL_SEC);
    g_hook = NULL;
    CHECK(!g_store);
    profile_read("ns1", &q);
    CHECK(q.have_rotate && !q.have_next && ctl_resp_rotate_finish(U[0].r, g_now, false, &unconfirmed) == CTL_ERR_LIMIT);
    world_end();
    /* the own key: `karidns-ctrl rotate` has stored a next one, and the server knows it.  The old one is gone at the server after the first session with the new one */
    x = simple(1, 3, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    uint8_t next[32], k[ST_KEY_LEN];
    ctl_sigkey_t n;
    t_fill(next, sizeof(next));
    CHECK(ctl_sig_from_seed(C, next, &n) == CTL_OK);
    profile_make(&U[0], &p);
    p.have_rotate = true;
    t_fill(p.rot_locator, sizeof(p.rot_locator));
    memcpy(p.rot_fpr, n.h, CTL_FPR_LEN);
    p.approved = false;
    profile_store_to(&p);
    CHECK(st_key_put(C, k, ST_CLIENT_KEY, g_seed, next) == CTL_OK);
    file_put(g_dir, "client.key", k, sizeof(k));
    /* the server does not know it: the old one is tried after it */
    m_socket(&U[0], true);
    run(20 * CTL_SEC);
    profile_read("ns1", &q);
    CHECK(q.have_rotate && q.approved && ctrl_up_conn(R->peer[0].u));
    /* ... and now it does */
    memcpy(U[0].loc, p.rot_locator, sizeof(U[0].loc));
    ctl_sig_free(&g_me);
    g_me = n;
    u_stop(&U[0]);
    U[0].known = false;
    u_start(&U[0]);
    u_set(&U[0], 0, 1, 2, 10);
    u_told(&U[0]);
    CHECK(until_same(x, &U[0], 0, 80 * CTL_SEC));
    profile_read("ns1", &q);
    CHECK(!q.have_rotate && memcmp(q.locator, p.rot_locator, sizeof(q.locator)) == 0 && memcmp(q.key_fpr, p.rot_fpr, sizeof(q.key_fpr)) == 0);
    world_end();
}

/* `karidns-ctrl rotate` is about to write the profile: its file is not touched, and nothing takes its place */
static void beside_rotate(void) {
    bsub_t *const x = simple(1, 3, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    char path[260];
    snprintf(path, sizeof(path), "%s/me/servers", g_top);
    const int d = open(path, O_RDONLY | O_DIRECTORY);
    CHECK(d >= 0 && flock(d, LOCK_EX) == 0);
    const int tmp = openat(d, ".ns1.tmp", O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(tmp >= 0 && close(tmp) == 0);
    profile_t p, q;
    unsigned unconfirmed;
    profile_read("ns1", &p);
    CHECK(ctl_resp_rotate_server(U[0].r, false) == CTL_OK);
    m_socket(&U[0], true);
    run(5 * CTL_SEC);
    CHECK(unlinkat(d, ".ns1.tmp", 0) == 0);
    profile_read("ns1", &q);
    CHECK(memcmp(q.pk, p.pk, sizeof(p.pk)) == 0 && !q.have_next && ctl_resp_rotate_finish(U[0].r, g_now, false, &unconfirmed) == CTL_ERR_LIMIT);
    CHECK(flock(d, LOCK_UN) == 0 && close(d) == 0);
    /* the other way round: the command has read the profile, and stops; the new key of the server is stored; and then the command writes.  Both are there */
    static client_t cl;
    snprintf(path, sizeof(path), "%s/me", g_top);
    CHECK(cl_open(&cl, path, 10) == CL_OK && cl_profile_disk(&cl, "ns1") == CL_OK);
    m_socket(&U[0], true);
    run(5 * CTL_SEC);
    cl.p.have_rotate = true;
    memset(cl.p.rot_locator, 7, sizeof(cl.p.rot_locator));
    memset(cl.p.rot_fpr, 8, sizeof(cl.p.rot_fpr));
    CHECK(cl_profile_save(&cl) == CL_OK);
    CHECK(cl.p.have_rotate && memcmp(cl.p.pk, p.pk, sizeof(p.pk)) != 0);
    cl_free(&cl);
    profile_read("ns1", &q);
    CHECK(q.have_rotate && q.rot_locator[0] == 7 && q.rot_fpr[0] == 8 && memcmp(q.locator, p.locator, sizeof(p.locator)) != 0);
    profile_read("ns1", &q);
    CHECK(memcmp(q.pk, p.pk, sizeof(p.pk)) != 0 && ctl_resp_rotate_finish(U[0].r, g_now, false, &unconfirmed) == CTL_OK);
    world_end();
}

/* === an upstream that gives its manifest, and not what is in it ==================================================================================================================== */

static bool plan_status(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    if (k->op->op != CTL_OP_REPL_PLAN) return false;
    if (g_status != CTL_ST_TIMEOUT) return all_status(u, k, now, body, len);
    /* no answer at all.  Those that nobody waits for any more are ended, as ctrl_repl.c does: a peer has 8 at most */
    for (int i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *const o = &u->r->rpc.call[i];
        if (o->used && o != k && o->op->op == CTL_OP_REPL_PLAN && (!o->s || o->answered)) ctl_rpc_finish(&u->r->rpc, o, now.mono, CTL_ST_TIMEOUT, NULL, 0);
    }
    return true;
}
static const struct { const char *what, *says; uint16_t type; int how; uint16_t plan; } LACK[] = {
    { "a bucket: BUSY", "a part of its manifest: busy", REPL_OBJ_BUCKET, H_BUSY, 0 },
    { "a bucket: NOT_FOUND", "a part of its manifest: not-found", REPL_OBJ_BUCKET, H_NOT_FOUND, 0 },
    { "a bucket: FAILED", "a part of its manifest: failed", REPL_OBJ_BUCKET, H_FAILED, 0 },
    { "REPL_PLAN: BUSY", "zones: busy", 0, 0, CTL_ST_BUSY },
    { "REPL_PLAN: FAILED", "zones: failed", 0, 0, CTL_ST_FAILED },
    { "REPL_PLAN: no answer", "nothing comes", 0, 0, CTL_ST_TIMEOUT },
    { "a batch: BUSY", "zones: busy", REPL_OBJ_BATCH, H_BUSY, 0 },
    { "a batch: NOT_FOUND", "zones: not-found", REPL_OBJ_BATCH, H_NOT_FOUND, 0 },
    { "a bucket: another one", "a part of its manifest: not what the id says", REPL_OBJ_BUCKET, H_PACKED, 0 },
    { "a batch: another one", "zones: not what the id says", REPL_OBJ_BATCH, H_PACKED, 0 },
    { "its disk is nearly full", "zones: busy", 0, 0, 0 },
};
static void lack_on(unsigned c, wup_t *u) {
    H.type = LACK[c].type;
    H.how = LACK[c].how;
    H.times = UINT32_MAX;
    H.data = (const uint8_t *)LACK[c].what;
    H.len = strlen(LACK[c].what);
    g_status = LACK[c].plan;
    u->many = LACK[c].type == REPL_OBJ_BUCKET ? W_MANY_ALONE : W_MANY_REAL;
    if (LACK[c].type) u->open = h_open;
    else if (LACK[c].plan) u->exec = plan_status;
    else w_full = u->rp;
}
static void lack_off(wup_t *u) {
    u->open = NULL;
    u->exec = NULL;
    u->many = W_MANY_REAL;
    w_full = NULL;
}
static void change(unsigned n, unsigned version) {
    for (unsigned i = 0; i < n; i++) {
        u_set(&U[i], 0, version % 5, version, 70);
        u_told(&U[i]);
    }
}
static void lacking(void) {
    for (unsigned c = 0; c < sizeof(LACK) / sizeof(LACK[0]); c++) {
        unsigned v = 1;
        const uint64_t back = (LACK[c].plan == CTL_ST_TIMEOUT ? 185 : 125) * CTL_SEC;                    /* (the last REPL_PLAN without an answer has 120 s, and then a pause) */
        /* the second one is used after two minutes, and the reason is said.  The first one is tried again from time to time, and not more often than that */
        bsub_t *x = simple(2, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        run(5 * CTL_SEC);
        lack_on(c, &U[0]);
        change(2, ++v);
        uint64_t t = g_now.mono, most = 0;
        CHECK(until_same(x, &U[1], 0, 130 * CTL_SEC));
        CHECK(since(t) >= 115 * CTL_SEC && strstr(x->no_text, "it gives its manifest, but not what is in it") && strstr(x->no_text, LACK[c].says));
        UNTIL(x->link_up == 1 && x->link_state == 1, 2);
        CHECK(x->moves == 1);
        char say[24];                            /* the first one is left alone, and until when: that is said beside the one in use */
        struct tm tm;
        const time_t in10 = (time_t)(g_now.wall / CTL_SEC) + 600;
        CHECK(gmtime_r(&in10, &tm) && strftime(say, sizeof(say), "until %Y-%m-%d %H:%M", &tm));
        CHECK(strncmp(x->link_text, "ns1 is left alone until ", 24) == 0 && strstr(x->link_text, LACK[c].says) && (strstr(x->link_text, say) || g_now.wall / CTL_SEC % 60 < 10));
        const unsigned minutes = c == 0 || !(LACK[c].type || LACK[c].plan) ? 40 : 21;
        for (const uint64_t t0 = g_now.mono; since(t0) < minutes * 60 * CTL_SEC;) {
            change(2, ++v);
            t = g_now.mono;
            CHECK(until_same(x, &U[1], 0, 130 * CTL_SEC));
            if (since(t) > most) most = since(t);
            run(100 * CTL_SEC);
        }
        const unsigned moves = x->moves;
        CHECK(moves <= 1 + 2 * (minutes / 10));
        lack_off(&U[0]);
        UNTIL(x->link_up == 0 && x->link_state == 1, 800);
        const unsigned now = x->moves;
        for (unsigned i = 0; i < 12; i++) {
            change(2, ++v);
            CHECK(until_same(x, &U[0], 0, 2 * CTL_SEC));
            run(60 * CTL_SEC);
        }
        CHECK(x->moves == now);
        world_end();
        /* there is no other one: it says so, goes on trying, and all is well as soon as it is there */
        x = simple(1, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        lack_on(c, &U[0]);
        change(1, 2);
        run(100 * CTL_SEC);
        CHECK(x->link_state == 1);
        for (unsigned i = 0; i < 30; i++) {
            run(30 * CTL_SEC);
            CHECK(x->link_state == 0 && strstr(x->link_text, LACK[c].says) && !same(x, &U[0], 0));
        }
        const unsigned links = x->links;
        lack_off(&U[0]);
        CHECK(links <= 5 && until_same(x, &U[0], 0, back));
        run(CTL_SEC);
        CHECK(x->link_state == 1);
        world_end();
        /* and all of them are the same */
        x = simple(2, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        lack_on(c, &U[0]);
        if (w_full) U[0].exec = plan_status, g_status = CTL_ST_BUSY;
        lack_on(c, &U[1]);
        change(2, 2);
        unsigned bad = 0;
        for (unsigned i = 0; i < 3600; i++) {
            run(CTL_SEC);
            bad += x->link_state == 0;
        }
        CHECK(x->moves >= 1 && x->moves <= 7 && bad > 2400 && strstr(x->no_text, LACK[c].says));
        const unsigned both = x->moves;
        lack_off(&U[0]);
        lack_off(&U[1]);
        CHECK(until_same(x, &U[0], 0, back));
        world_end();
        printf("    %-24s then a change is here after %5.1f s at most, %2u times to another one in %3u min, %u times in an hour when all are so\n", LACK[c].what, (double)most / 1e6, moves, minutes, both);
    }
}

/* The only upstream needs 7 minutes for a large zone.  It is asked again meanwhile, and does not throw away what it has; so the zone comes as soon as it is there */
static void slow_packer(void) {
    bsub_t *const x = simple(1, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].holds = true;
    change(1, 2);
    const uint64_t plans = U[0].plans;
    run(420 * CTL_SEC);
    CHECK(!same(x, &U[0], 0) && x->link_state == 0 && U[0].plans >= plans + 4 && U[0].plans <= plans + 15);
    U[0].holds = false;
    CHECK(until_same(x, &U[0], 0, 2 * CTL_SEC) && U[0].cancels == 0);
    world_end();
}

/* Zones that the upstream cannot read, and one that has no room beside them in a batch: that one comes at once, wherever it is in the plan */
static void unreadable(void) {
    static const struct { unsigned from, to, large; } T[] = { { 1, 1, 2 }, { 1, 5, 6 }, { 4, 4, 2 }, { 1, 40, 20 } };
    for (unsigned c = 0; c < sizeof(T) / sizeof(T[0]); c++) {
        bsub_t *const x = simple(1, 50, 200);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        for (unsigned i = T[c].from; i <= T[c].to; i++) {
            u_set(&U[0], 0, i, 2, 200);
            U[0].f[0].z[i].bad = true;
        }
        u_set(&U[0], 0, T[c].large, 2, 2u << 20);
        u_set(&U[0], 0, 45, 2, 300);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        const uint64_t plans = U[0].plans;
        run(60 * CTL_SEC);                       /* (the stand-in for the server asks again every second) */
        CHECK(U[0].plans - plans <= 62 * (T[c].to - T[c].from + 1));
        /* they can be read again */
        for (unsigned i = T[c].from; i <= T[c].to; i++) U[0].f[0].z[i].bad = false;
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC) && x->moves == 0);
        world_end();
    }
}

/* The batch is right, and the zone in it is not: DONE 1, again and again, is no progress */
static void wrong_zones(void) {
    bsub_t *const x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    u_set(&U[0], 0, 2, 2, 70);
    u_set(&U[1], 0, 2, 2, 70);
    g_nbatch = 0;
    bt_zone(2, 700, 0);
    g_batch[nm(2).n + 4 + 4 + 10] ^= 1;
    CHECK(ctl_hash1(C, g_batch, g_nbatch, g_bid) == CTL_OK);
    hostile(REPL_OBJ_BATCH, H_PACKED, UINT32_MAX, g_batch, g_nbatch);
    A = (answer_t){ .times = UINT32_MAX, .id = g_bid, .n = -1 };
    U[0].exec = a_plan;
    u_told(&U[0]);
    u_told(&U[1]);
    const uint64_t t = g_now.mono;
    CHECK(until_same(x, &U[1], 0, 130 * CTL_SEC));
    CHECK(since(t) >= 115 * CTL_SEC && B.zones_wrong >= 5 && x->moves <= 1 && strstr(x->no_text, "a zone that is not what the id says"));
    world_end();
}

/* The one in use lacks something, and the other one is down: that is looked at from time to time, and no more */
static void lacking_alone(void) {
    bsub_t *const x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    u_stop(&U[1]);
    lack_on(0, &U[0]);
    change(1, 2);
    unsigned moves = 0, cur = 0, bad = 0;
    for (unsigned i = 0; i < 3600; i++) {
        run(CTL_SEC);
        bad += x->link_state == 0;
        moves += R->sub[0]->cur != cur;
        cur = R->sub[0]->cur;
    }
    printf("    %u times to the other one and back in an hour\n", moves);
    CHECK(moves >= 4 && moves <= 13 && bad > 2400);
    lack_off(&U[0]);
    CHECK(until_same(x, &U[0], 0, 125 * CTL_SEC));
    world_end();
}

/* A manifest that comes in drops, or not at all: that is not on its way */
static void slow_root(void) {
    static const unsigned BITS[] = { 1000, 8 };
    for (unsigned c = 0; c < 2; c++) {
        bsub_t *const x = simple(2, 1900, 50);
        CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC));
        ctl_pool_set_rate(&U[0].r->pool, BITS[c], g_now.mono);
        change(2, 2);
        const uint64_t t = g_now.mono;
        CHECK(until_same(x, &U[1], 0, 200 * CTL_SEC));
        printf("    %u bit/s: the other one has given it after %.0f s\n", BITS[c], (double)since(t) / 1e6);
        CHECK(since(t) < 125 * CTL_SEC && x->moves == 1);
        world_end();
    }
    /* the first one of two in front is like that: the other one is asked all the same */
    bsub_t *const x = simple(3, 1900, 50);
    U[0].cut = U[1].cut = true;
    UNTIL(x->link_up == 2 && x->link_state == 1, 200);
    CHECK(until_same(x, &U[2], 0, 30 * CTL_SEC));
    ctl_pool_set_rate(&U[0].r->pool, 1000, g_now.mono);
    change(1, 2);
    U[0].cut = U[1].cut = false;
    UNTIL(x->link_up == 1 && x->link_state == 1, 200);
    world_end();
}

/* The server says no to a manifest that came from an upstream which is not in use any more: that is no word on the one that is */
static void left_behind(void) {
    bsub_t *const x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].cut = true;
    UNTIL(x->link_up == 1 && x->link_state == 1, 100);
    B.refuse = B.deaf = true;
    u_set(&U[1], 0, 1, 2, 70);
    u_told(&U[1]);
    run(CTL_SEC);
    CHECK(R->sub[0]->out.state == O_DONE);
    U[0].cut = false;
    UNTIL(R->sub[0]->cur == 0, 125);
    const unsigned moves = x->moves;
    B.deaf = false;
    run(300 * CTL_SEC);
    CHECK(!ctl_is_zero(B.refused, 48) && R->sub[0]->cur == 0 && x->moves <= moves + 1 && x->link_up == 0 && x->link_state == 1 && since(x->fresh_at) < 60 * CTL_SEC);
    world_end();
}

/* A manifest that the server does not take */
static void refused(void) {
    bsub_t *x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    B.refuse = true;
    change(1, 2);
    UNTIL(strstr(x->no_text, "did not take its manifest"), 2);
    UNTIL(x->link_up == 1 && x->link_state == 1, 31);                    /* (it has nothing new: that is its first answer) */
    CHECK(x->roots == 2);
    unsigned good = 0;
    for (unsigned i = 0; i < 3600; i++) {
        run(CTL_SEC);
        good += x->link_up == 1 && x->link_state == 1;
    }
    printf("    a manifest that is not taken: %u times in an hour, and %u s of it with the other one\n", x->roots - 1, good);
    CHECK(x->roots <= 8 && x->moves <= 13 && good > 3300);
    UNTIL(x->link_up == 1 && x->link_state == 1, 31);
    CHECK(since(x->fresh_at) < 60 * CTL_SEC && memcmp(x->fresh_id, x->id, 48) == 0);
    /* what the second one has comes at once */
    u_set(&U[1], 0, 3, 7, 100);
    u_told(&U[1]);
    CHECK(until_same(x, &U[1], 0, 2 * CTL_SEC));
    /* and the first one is used again with the next one that it has */
    change(1, 9);
    CHECK(until_same(x, &U[0], 0, 700 * CTL_SEC) && x->link_up == 0 && x->link_state == 1);
    world_end();
    /* "not now" once is the trouble of the server here, and no reason to leave; twice for the same one is */
    for (unsigned n = 1; n <= 2; n++) {
        x = simple(2, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        B.roots_later = n;
        change(1, 2);
        run(60 * CTL_SEC);
        CHECK(!B.roots_later && x->moves == n - 1 && same(x, &U[n - 1], 0));
        world_end();
    }
    /* ... and once for that of the second one, and then once for that of the first one, which is used again just then, is not twice */
    x = simple(2, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    U[0].cut = true;
    UNTIL(x->link_up == 1 && x->link_state == 1, 100);
    change(1, 2);
    hostile(REPL_OBJ_ROOT, H_NOT_FOUND, UINT32_MAX, NULL, 0);
    U[0].cut = false;
    run(100 * CTL_SEC);
    CHECK(x->link_up == 1 && ctrl_up_conn(R->peer[0].u));
    while (R->sub[0]->fronting || R->sub[0]->front_at - g_now.mono > 3 * CTL_SEC) run(CTL_SEC / 10);
    B.roots_later = 2;
    u_set(&U[1], 0, 3, 3, 90);
    u_told(&U[1]);
    U[0].open = NULL;
    UNTIL(B.roots_later == 1, 2);
    UNTIL(B.roots_later == 0, 4);
    const unsigned moves = x->moves;
    CHECK(R->sub[0]->cur == 0);
    run(30 * CTL_SEC);
    CHECK(x->moves <= moves + 1 && x->link_up == 0 && x->link_state == 1 && same(x, &U[0], 0));
    world_end();
    x = simple(1, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    B.refuse = true;
    change(1, 2);
    run(300 * CTL_SEC);
    CHECK(x->link_state == 0 && strstr(x->link_text, "did not take its manifest") && x->roots <= 10);
    /* it goes back to the one that is in force: nothing is needed, and all is well */
    u_set(&U[0], 0, 2, 1, 100);
    u_told(&U[0]);
    UNTIL(x->link_state == 1, 70);
    CHECK(same(x, &U[0], 0));
    change(1, 2);
    run(60 * CTL_SEC);
    CHECK(x->link_state == 0);
    B.refuse = false;
    CHECK(until_same(x, &U[0], 0, 61 * CTL_SEC));
    run(35 * CTL_SEC);
    CHECK(x->link_state == 1);
    world_end();
}

/* A manifest that cannot be had: the one in front is not used for its id alone; and the one in use is left when it has another one all the time that nobody can get */
static void not_given(void) {
    static const int HOW[] = { H_NOT_FOUND, H_BUSY, H_FAILED };
    for (unsigned c = 0; c < 3; c++) {
        bsub_t *const x = simple(2, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        hostile(REPL_OBJ_ROOT, HOW[c], UINT32_MAX, NULL, 0);
        change(2, 2);
        CHECK(until_same(x, &U[1], 0, 125 * CTL_SEC) && x->moves == 1);
        change(1, 3);
        const uint64_t roots = U[0].roots;
        for (unsigned i = 0; i < 100; i++) {
            run(6 * CTL_SEC);
            CHECK(x->link_up == 1 && x->link_state == 1);
        }
        CHECK(U[0].roots >= roots + 3 && x->moves == 1);
        U[0].open = NULL;
        UNTIL(x->link_up == 0 && x->link_state == 1, 125);
        world_end();
    }
}

/* 64 kbit/s and nothing wrong: a zone that takes much longer than all these times, and nobody leaves; also when the one in front is quick, and gives nothing but manifests */
static void slow_line(void) {
    bsub_t *x = simple(2, 300, 200);
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    ctl_pool_set_rate(&U[0].r->pool, 64000, g_now.mono);
    for (int u = 0; u < 2; u++) {
        for (unsigned i = 1; i < 300; i++) u_set(&U[u], 0, i, 2, 300);
        u_set(&U[u], 0, 0, 2, 8u << 20);
        u_told(&U[u]);
    }
    uint64_t t = g_now.mono;
    while (!same(x, &U[0], 0)) {
        run(CTL_SEC);
        CHECK(since(t) < 2400 * CTL_SEC && x->link_up == 0 && x->link_state == 1);
    }
    printf("    8 MiB over 64 kbit/s: %llu s\n", (unsigned long long)(since(t) / CTL_SEC));
    CHECK(since(t) > 600 * CTL_SEC && x->moves == 0 && U[1].rpcs == 0);
    const uint64_t took = since(t);
    world_end();
    x = simple(2, 5, 200);
    CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC));
    ctl_pool_set_rate(&U[1].r->pool, 64000, g_now.mono);
    U[0].exec = plan_status;
    g_status = CTL_ST_TIMEOUT;
    for (int u = 0; u < 2; u++) {
        u_set(&U[u], 0, 0, 2, 8u << 20);
        u_told(&U[u]);
    }
    t = g_now.mono;
    CHECK(until_same(x, &U[1], 0, took + 200 * CTL_SEC) && x->moves == 1);
    world_end();
}

/* Both serve many others, and have a place for this one now and then only: nobody goes to and fro */
static unsigned g_free;                          /* of 100 */
static int busy_open(wup_t *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len) {
    (void)u;
    (void)type;
    (void)id;
    (void)p;
    (void)len;
    return t_rand() % 100 < g_free ? CTL_ERR_AGAIN : CTL_ERR_BUSY;
}
static void busy(void) {
    static const unsigned FREE[] = { 50, 25 };
    for (unsigned c = 0; c < 2; c++) {
        bsub_t *const x = simple(2, 5, 100);
        CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
        g_free = FREE[c];
        U[0].open = U[1].open = busy_open;
        uint64_t most = 0, sum = 0;
        const uint64_t t0 = g_now.mono;
        for (unsigned v = 2; v < 27; v++) {
            change(2, v);
            const uint64_t t = g_now.mono;
            CHECK(until_same(x, &U[0], 0, 1200 * CTL_SEC));
            sum += since(t);
            if (since(t) > most) most = since(t);
            run(300 * CTL_SEC);
        }
        printf("    %u of 100 have a place: a change is here after %.0f s, %.0f s at most; %u times to another one in %.0f min\n", g_free, (double)sum / 25e6, (double)most / 1e6, x->moves, (double)since(t0) / 60e6);
        CHECK(x->moves <= 2 + 2 * (since(t0) / (600 * CTL_SEC)));
        world_end();
    }
}

/* 16 feeds from one upstream, which gives two objects at a time to one peer: the ones that wait for the others do not leave it */
static void own_places(void) {
    char name[16];
    world(2);
    for (unsigned k = 0; k < W_FEEDS; k++) {
        snprintf(name, sizeof(name), "f%u", k);
        for (int u = 0; u < 2; u++) u_feed(&U[u], k, name, 3, 100);
    }
    u_start(&U[0]);
    u_start(&U[1]);
    for (unsigned k = 0; k < W_FEEDS; k++) {
        snprintf(name, sizeof(name), "f%u", k);
        (void)b_take(k, name, TWO);
    }
    b_begin();
    for (unsigned k = 0; k < W_FEEDS; k++) CHECK(until_same(&B.s[k], &U[0], k, 40 * CTL_SEC));
    ctl_pool_set_rate(&U[0].r->pool, 250000, g_now.mono);
    for (unsigned k = 0; k < W_FEEDS; k++) for (int u = 0; u < 2; u++) u_set(&U[u], k, 1, 2, 1u << 20);
    for (int u = 0; u < 2; u++) u_told(&U[u]);
    const uint64_t t = g_now.mono;
    for (unsigned k = 0; k < W_FEEDS; k++) CHECK(until_same(&B.s[k], &U[0], k, 900 * CTL_SEC));
    printf("    16 feeds with 1 MiB each over 250 kbit/s: %llu s\n", (unsigned long long)(since(t) / CTL_SEC));
    CHECK(since(t) > 240 * CTL_SEC && U[1].rpcs == 0);
    for (unsigned k = 0; k < W_FEEDS; k++) CHECK(B.s[k].moves == 0 && B.s[k].link_state == 1);
    world_end();
}

/* === the frames ============================================================================================================================================================== */

/* DONE 3 for a manifest whose END has not been written: it comes again after 5 s, and is not fetched again */
static void done_at_begin(void) {
    world(1);
    u_feed(&U[0], 0, "all", 1900, 50);
    u_feed(&U[0], 1, "large", 1, 100);
    u_start(&U[0]);
    bsub_t *const x = b_take(0, "all", ONE), *const y = b_take(1, "large", ONE);
    b_begin();
    CHECK(until_same(x, &U[0], 0, 30 * CTL_SEC) && until_same(y, &U[0], 1, 5 * CTL_SEC));
    unsigned seen = 0;
    for (unsigned v = 2; v < 12 && seen < 3; v++) {
        u_set(&U[0], 1, 0, v, 3u << 20);         /* (the pipe is full of this one) */
        u_told(&U[0]);
        UNTIL(y->token && y->object == CTL_KCA_ZONE && y->len, 20);
        B.deaf = true;
        const unsigned roots = x->roots, crossed = B.crossed;
        const uint64_t gets = U[0].roots;
        u_set(&U[0], 0, 7, v, 50);
        u_told(&U[0]);
        run(3 * CTL_SEC);
        B.at_begin = 1;
        B.deaf = false;
        UNTIL(x->roots == roots + 1 && !x->token, 10);
        const uint64_t t = g_now.mono;
        CHECK(!B.at_begin);
        UNTIL(x->roots == roots + 2, 10);
        if (B.crossed == crossed) {
            CHECK(since(t) > 4 * CTL_SEC && since(t) < 6 * CTL_SEC && U[0].roots == gets + 1);
            seen++;
        }
        CHECK(until_same(x, &U[0], 0, 10 * CTL_SEC) && until_same(y, &U[0], 1, 60 * CTL_SEC));
    }
    CHECK(seen == 3);
    world_end();
}

/* The server here does not read, and the chunk that came last is still there when a new session begins: the transfer has no place at the upstream until there is room for the next one */
static void unread(void) {
    bsub_t *const x = simple(1, 5, 100);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    u_set(&U[0], 0, 1, 2, 20u << 20);
    u_told(&U[0]);
    B.deaf_at_zone = true;
    UNTIL(B.deaf, 20);
    run(5 * CTL_SEC);
    CHECK(R->sub[0]->batch.state == F_RUN && !obj_room(R->sub[0]->batch.in));
    const uint64_t gets = U[0].gets, hand = U[0].r->handshakes;
    m_socket(&U[0], true);
    run(50 * CTL_SEC);
    CHECK(U[0].r->handshakes > hand && ctrl_up_conn(R->peer[0].u) && U[0].gets == gets && R->peer[0].fetches == 0);
    B.deaf = B.deaf_at_zone = false;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC) && x->moves == 0);
    world_end();
}

/* What another upstream makes this one do: zones that nobody has asked for, 1 octet for 1,000, one after the other.  The feed from a good one goes on beside that */
static uint8_t g_packed[4u << 20];
static bool only_first(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    uint8_t t[200];
    ctl_tlv_t z;
    size_t n = 0;
    if (k->op->op != CTL_OP_REPL_PLAN) return false;
    CHECK(ctl_tlv_find(body, len, CTL_T_ZONES, &z) && ctl_tlv_put(t, sizeof(t), &n, CTL_T_BATCH, g_bid, 48) == CTL_OK && ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, z.val, 64) == CTL_OK);      /* (the next 4 octets are an age) */
    ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_OK, t, n);
    return true;
}
static void deflate_all(z_stream *z, const void *p, size_t n) {
    z->next_in = (uint8_t *)(uintptr_t)p;
    z->avail_in = (uInt)n;
    CHECK(deflate(z, Z_NO_FLUSH) == Z_OK && z->avail_in == 0);
}
static void pack_begin(z_stream *z) {
    memset(z, 0, sizeof(*z));
    CHECK(deflateInit(z, 9) == Z_OK);
    memcpy(g_packed, "KRO1\0\3\1\0", OBJ_HDR);
    z->next_out = g_packed + OBJ_HDR;
    z->avail_out = sizeof(g_packed) - OBJ_HDR;
}
static void pack_end(z_stream *z) {
    CHECK(deflate(z, Z_FINISH) == Z_STREAM_END);
    H.data = g_packed;
    H.len = OBJ_HDR + z->total_out;
    deflateEnd(z);
}
static void fair(void) {
    static const int A1[] = { 0, -1 }, A2[] = { 1, -1 };
    static uint8_t zeros[1u << 20];
    z_stream z;
    world(2);
    u_feed(&U[0], 0, "bad", 30, 100);
    u_feed(&U[1], 0, "good", 5, 100);
    pack_begin(&z);
    for (unsigned i = 1; i < 30; i++) {
        const nm_t w = nm(i);
        uint8_t h[4], tail[64] = { 0 };
        deflate_all(&z, w.w, w.n);
        deflate_all(&z, tail, 4);
        ctl_put32(h, 15u << 20);
        deflate_all(&z, h, 4);
        for (int k = 0; k < 15; k++) deflate_all(&z, zeros, sizeof(zeros));
        tail[4] = 1;
        deflate_all(&z, tail, 64);
    }
    hostile(REPL_OBJ_BATCH, H_RAW, 1, NULL, 0);
    pack_end(&z);
    U[0].open = raw_open;
    U[0].exec = only_first;
    u_start(&U[0]);
    u_start(&U[1]);
    (void)b_take(0, "bad", A1);
    bsub_t *const x = b_take(1, "good", A2);
    b_begin();
    CHECK(until_same(x, &U[1], 0, 5 * CTL_SEC));
    UNTIL(R->sub[0]->skipped > 0, 5);
    u_set(&U[1], 0, 1, 2, 5000);
    u_told(&U[1]);
    unsigned at = 0;
    while (!same(x, &U[1], 0) && r_goes_on()) {     /* (run() does not move the clock while there is something to unpack) */
        g_now.mono += CTL_MSEC;
        g_now.wall += CTL_MSEC;
        g_next = UINT64_MAX;
        r_turn();
        for (int i = 0; i < 2; i++) (void)u_turn(&U[i]);
        b_turn();
        net_turn();
        CHECK(++at < 100);
    }
    CHECK(R->sub[0]->batch.state != F_NONE && !R->sub[0]->batch_over);                             /* (it is still at it) */
    printf("    a change is here after %u turns\n", at);
    world_end();
}

/* The same in pieces of one octet: a turn is not longer for that */
static uint64_t g_was, g_most;
static void piece_hook(void) {
    const uint64_t n = R->nsub ? R->sub[0]->skipped : 0;
    if (n > g_was && n - g_was > g_most) g_most = n - g_was;
    g_was = n;
    if (n > g_skipped) g_skipped = n;
}
static void small_pieces(void) {
    static uint8_t body[5000 * 5];
    const nm_t one = nm(0);
    z_stream z;
    ups4(500);
    for (size_t i = 0; i < sizeof(body); i += 5) memcpy(body + i, "\0\0\0\1a", 5);
    pack_begin(&z);
    deflate_all(&z, one.w, one.n);
    deflate_all(&z, "\0\0\0", 4);
    for (int i = 0; i < 200; i++) deflate_all(&z, body, sizeof(body));
    B.enough = 1000;
    (void)false_batch(1, H_RAW);
    pack_end(&z);
    U[0].open = raw_open;
    g_was = g_most = g_skipped = 0;
    g_hook = piece_hook;
    run(5 * CTL_SEC);
    g_hook = NULL;
    printf("    1,000,000 pieces of one octet: %llu in a turn at most\n", (unsigned long long)g_most);
    CHECK(B.early == 1 && g_skipped > 900000 && g_most <= (1u << 20) / 64 + 1 && r_goes_on());
    world_end();
}

/* A session is replaced before it is too old, in the middle of a transfer, and nobody notices: there is one all the time */
static void session_hook(void) { CHECK(ctrl_up_conn(R->peer[0].u)); }
static void long_life(void) {
    bsub_t *const x = simple(2, 10, 500);
    CHECK(until_same(x, &U[0], 0, 5 * CTL_SEC));
    const uint64_t hand = U[0].r->handshakes;
    g_hook = session_hook;
    for (unsigned v = 2; since(0) && U[0].r->handshakes < hand + 4; v++) {
        CHECK(v < 2000);
        u_set(&U[0], 0, v % 10, v, 30000);
        u_told(&U[0]);
        CHECK(until_same(x, &U[0], 0, 3 * CTL_SEC));
        run(9 * CTL_SEC);
        CHECK(x->link_up == 0 && x->link_state == 1);
    }
    CHECK(x->broke == 0 && x->not_there == 0 && U[1].rpcs == 0);
    g_hook = NULL;
    /* the upstream starts again: a new session after the silence, and not after the 120 s that a session lives */
    u_stop(&U[0]);
    run(CTL_SEC);
    u_start(&U[0]);
    u_set(&U[0], 0, 1, 7, 10);
    u_told(&U[0]);
    const uint64_t t0 = g_now.mono;
    CHECK(until_same(x, &U[0], 0, 60 * CTL_SEC));
    printf("    after a restart of the upstream: %.1f s\n", (double)since(t0) / 1e6);
    CHECK(since(t0) < 30 * CTL_SEC && x->link_up == 0);
    world_end();
}

/* === everything at once ======================================================================================================================================================================= */

/* Hours of changes, losses, starts and ends of everybody, slow servers and other upstreams; then it is quiet, and everything is right */
static void storm(uint64_t seed, uint64_t steps) {
    t_seed = seed;
    world(3);
    g_changes = seed % 4 != 0;
    static const char *const NAME[] = { "a", "b", "c" };
    unsigned version = 1;
    uint64_t events[12] = { 0 };
    for (int u = 0; u < 3; u++) {
        for (unsigned f = 0; f < 3; f++) u_feed(&U[u], f, NAME[f], 30 + 60 * f, 400);
        u_start(&U[u]);
    }
    for (unsigned f = 0; f < 3; f++) (void)b_take(f, NAME[f], f == 0 ? THREE : f == 1 ? TWO : ONE);
    b_begin();
    B.gone_ok = true;
    for (uint64_t i = 0; i < steps; i++) {
        const unsigned what = (unsigned)(t_rand() % 100), u = (unsigned)(t_rand() % 3), f = (unsigned)(t_rand() % 3);
        if (what < 40) {                         /* the same change at all of them */
            const unsigned z = (unsigned)(t_rand() % 200);
            const size_t size = 1 + (t_rand() % 30 == 0 ? t_rand() % (3u << 20) : t_rand() % 5000);      /* (no zone is empty) */
            version++;
            for (int k = 0; k < 3; k++) u_set(&U[k], f, z, t_rand() % 4 ? version : 0, size);
            for (unsigned k = 1; k < 3; k++) U[k].f[f].z[z] = U[0].f[f].z[z];       /* (the draws above can differ) */
            for (unsigned k = 0; k < 3; k++) if (U[k].up) u_zone(&U[k], f, z);
            if (t_rand() % 3 == 0) for (int k = 0; k < 3; k++) u_told(&U[k]);
            events[0]++;
        } else if (what < 45) {
            g_loss = (unsigned)(t_rand() % 4) * 60;
        } else if (what < 50) {
            g_delay = 200 + t_rand() % 60000;
        } else if (what < 53) {
            u_stop(&U[u]);
            events[1]++;
        } else if (what < 60) {
            if (!U[u].up) u_start(&U[u]);
        } else if (what < 63) {
            U[u].cut = !U[u].cut;
            events[2]++;
        } else if (what < 65) {
            r_stop();
            r_start();
            for (int k = 0; k < 3; k++) m_socket(&U[k], true);
            b_begin();
            events[3]++;
        } else if (what < 70) {
            B.deaf = !B.deaf;
            events[4]++;
        } else if (what < 73) {
            B.roots_later = (unsigned)(t_rand() % 3);
            B.zones_refused = (unsigned)(t_rand() % 5);
        } else if (what < 76) {
            m_socket(&U[u], t_rand() % 4 != 0);
            events[5]++;
        } else if (what < 78) {
            U[u].holds = !U[u].holds;
        } else if (what < 80) {                  /* a feed goes and comes again */
            b_forget(&B.s[f]);
            if (t_rand() % 2) b_list();
            const bsub_t *const x = b_take(f, NAME[f], t_rand() % 2 ? THREE : TWO);
            b_list();
            b_state(x);
            events[6]++;
        }
        CHECK(r_goes_on());
        run(t_rand() % 10 == 0 ? t_rand() % (100 * CTL_SEC) : t_rand() % (300 * CTL_MSEC));
    }
    g_loss = 0;
    g_delay = 1000;
    B.deaf = false;
    B.roots_later = B.zones_refused = 0;
    for (int k = 0; k < 3; k++) {
        U[k].cut = U[k].holds = false;
        if (!U[k].up) u_start(&U[k]);
        if (U[k].sock < 0) m_socket(&U[k], true);
        u_told(&U[k]);
        for (unsigned f = 0; f < 3; f++) u_complete(&U[k], f);
    }
    const uint64_t t0 = g_now.mono;
    for (unsigned f = 0; f < 3; f++) CHECK(until_same(&B.s[f], &U[0], f, 400 * CTL_SEC));
    CHECK(r_goes_on() && B.zones_wrong == 0);
    printf("    %llu, %llu steps: %llu changes, %llu ends of an upstream, %llu cuts, %llu starts, %llu times deaf, %llu sockets, %llu lists; right %.0f s after the last one\n", (unsigned long long)seed, (unsigned long long)steps, (unsigned long long)events[0],
           (unsigned long long)events[1], (unsigned long long)events[2], (unsigned long long)events[3], (unsigned long long)events[4], (unsigned long long)events[5], (unsigned long long)events[6], (double)since(t0) / 1e6);
    world_end();
}

/* Every allocation of ctrl_sub.c fails once: it goes on, or says that it cannot, and nothing is lost of what the server has */
static void memory(void) {
    unsigned ended = 0, right = 0;
    for (int n = 1;; n++) {
        world(2);
        for (int u = 0; u < 2; u++) {
            u_feed(&U[u], 0, "all", 12, 3000);
            u_start(&U[u]);
        }
        bsub_t *const x = b_take(0, "all", TWO);
        g_changes = true;
        for (int u = 0; u < 2; u++) {            /* a relay, with zones that are older */
            U[u].f[0].aged = true;
            U[u].f[0].when = w_ms();
            for (unsigned i = 0; i < 12; i += 3) U[u].f[0].z[i].old = true, U[u].f[0].z[i].when = w_ms() - 60000, u_old(&U[u], 0, i);
            u_age(&U[u], 0);
        }
        b_begin();
        t_no_memory = n;
        run(2 * CTL_SEC);
        for (unsigned i = 0; i < 5; i++) u_set(&U[0], 0, i, 2, 80000);
        u_told(&U[0]);
        const char *why;
        for (int i = 0; i < 4000 && !same(x, &U[0], 0) && !ctrl_subs_over(R, &why); i++) run(20 * CTL_MSEC);
        const bool over = ctrl_subs_over(R, &why), all = t_no_memory > 0;
        if (over) CHECK(strstr(why, "no memory"));
        else CHECK(same(x, &U[0], 0));
        for (unsigned i = 0; i < 12; i++) CHECK(!x->held[i] || x->id_of[i][0] != U[0].f[0].z[i].id[0] || x->when[i] <= w_ms() - (U[0].f[0].z[i].old ? 60000 : 0));
        ended += over;
        right += !over;
        t_no_memory = 0;
        world_end();
        if (all) break;                          /* there were no more */
    }
    printf("    %u ended, %u right\n", ended, right);
    CHECK(ended >= 2 && right >= 10);
    for (int n = 1; n <= 4; n++) {               /* the start */
        int p[2];
        CHECK(pipe(p) == 0);
        t_no_memory = n;
        CHECK(ctrl_subs_open(C, g_dir, p[0], p[1], -1, r_watch, &B) == NULL);
        t_no_memory = 0;
        close(p[0]);
        close(p[1]);
    }
    ctrl_subs_free(NULL);
}

static void storms(void) { for (uint64_t i = 1; i <= 4; i++) storm(i, 300); }

/* test_ctrl_sub [NAME ...]: these tests only; `storm FROM TO STEPS`: more of that one, the numbers begin its random sequence */
int main(int argc, char **argv) {
#define T(f) { #f, f }
    static const struct { const char *name; void (*f)(void); } TESTS[] = { T(one_feed), T(small_feeds), T(large), T(lossy), T(breaks), T(goes_on), T(slow_server), T(changes), T(diffs), T(ages), T(own_age), T(whose_age), T(long_wait), T(no_list), T(busy_list), T(slow_list), T(endless_list), T(long_list), T(steps), T(origin_gone), T(to_and_fro), T(held_back), T(older), T(lost_origin), T(goes_back), T(back_between), T(overtaken), T(truths), T(failover), T(no_answer), T(all_down), T(alone), T(many_feeds),
        T(not_now), T(enough), T(lists), T(rules), T(objects), T(batches), T(false_tables), T(many_buckets), T(false_batches), T(endless), T(false_plans), T(false_heads), T(sockets), T(files), T(no_hello), T(lock_and_time), T(rotations),
        T(beside_rotate), T(lacking), T(wrong_zones), T(unreadable), T(slow_packer), T(lacking_alone), T(slow_root), T(left_behind), T(refused), T(not_given), T(slow_line), T(busy), T(own_places), T(done_at_begin), T(unread), T(fair), T(small_pieces), T(long_life), T(storms), T(memory) };
    printf("test_ctrl_sub:\n");
    if (argc == 5 && strcmp(argv[1], "storm") == 0) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        for (uint64_t i = strtoull(argv[2], NULL, 10); i <= strtoull(argv[3], NULL, 10); i++) storm(i, strtoull(argv[4], NULL, 10));
        return 0;
    }
    for (size_t i = 0; i < sizeof(TESTS) / sizeof(TESTS[0]); i++) {
        bool on = argc < 2;
        for (int k = 1; k < argc; k++) on = on || strcmp(argv[k], TESTS[i].name) == 0;
        if (!on) continue;
        printf("  %s\n", TESTS[i].name);
        fflush(stdout);
        TESTS[i].f();
    }
    printf("test_ctrl_sub: all tests passed\n");
    return 0;
}

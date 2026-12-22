/*
 * ctl_budget.c - token buckets of the control channel (docs/kdctl1-spec.md 8.3, 8.4, 12.4a).  See ctl_budget.h.
 */
#include "../lib/dns_siphash.h"
#include "ctl_budget.h"

#define PER_S(n, burst) ((ctl_rate_t){ (n), CTL_SEC, (burst) })
#define TAG_GUARANTEE PER_S(4, 12)
#define TAG_POOL PER_S(5000, 500)
#define TAG_CAP PER_S(30, 12)                    /* 50/s, burst 24 per locator ... */
#define TAG_CAP_GOOD PER_S(20, 12)               /* ... of which this is for the last good source */
#define VER_GUARANTEE ((ctl_rate_t){ 1, 5 * CTL_SEC, 2 })
#define VER_POOL PER_S(100, 50)
#define VER_SOURCE PER_S(8, 16)
#define VER_CAP PER_S(2, 4)                      /* 4/s, burst 8 per locator, divided in the same way */
#define VER_CAP_GOOD PER_S(2, 4)
#define HS_ALL PER_S(20, 20)
#define HS_PEER PER_S(1, 4)
#define DATA_FAIL PER_S(100, 200)
#define ROTATE ((ctl_rate_t){ 1, 60 * CTL_SEC, 3 })
#define NEXT_KEY PER_S(2, 4)
#define CLOCK_CHECK PER_S(1, 4)
#define CLOCK_LOG ((ctl_rate_t){ 1, 60 * CTL_SEC, 1 })
#define RPC PER_S(50, 100)
#define REJECT PER_S(20000, 1000)

void ctl_bucket_fill(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono) {
    b->level = r.burst * r.den_us;
    b->last = mono;
}

bool ctl_bucket_ready(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono, uint64_t n) {
    if (mono > b->last) {
        const uint64_t room = r.burst * r.den_us - b->level, dt = mono - b->last;
        b->level = dt >= room / r.num + 1 ? r.burst * r.den_us : b->level + dt * r.num;       /* no overflow: dt * num is about room at most */
        if (b->level > r.burst * r.den_us) b->level = r.burst * r.den_us;
        b->last = mono;
    }
    return b->level >= n * r.den_us;
}

bool ctl_bucket_take(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono, uint64_t n) {
    if (!ctl_bucket_ready(b, r, mono, n)) return false;
    b->level -= n * r.den_us;
    return true;
}

void ctl_budget_init(ctl_budget_t *b, const uint64_t key[2], uint64_t mono) {
    memset(b, 0, sizeof(*b));
    b->key[0] = key[0];
    b->key[1] = key[1];
    ctl_bucket_fill(&b->tag_pool, TAG_POOL, mono);
    ctl_bucket_fill(&b->ver_pool, VER_POOL, mono);
    ctl_bucket_fill(&b->handshake, HS_ALL, mono);
    ctl_bucket_fill(&b->next_key, NEXT_KEY, mono);
    ctl_bucket_fill(&b->clock_check, CLOCK_CHECK, mono);
    ctl_bucket_fill(&b->reject, REJECT, mono);
    for (size_t i = 0; i < CTL_SOURCES; i++) ctl_bucket_fill(&b->source[i], VER_SOURCE, mono);
}

void ctl_loc_budget_init(ctl_loc_budget_t *l, uint64_t mono) {
    memset(l, 0, sizeof(*l));
    ctl_bucket_fill(&l->tag, TAG_GUARANTEE, mono);
    ctl_bucket_fill(&l->tag_cap, TAG_CAP, mono);
    ctl_bucket_fill(&l->tag_cap_good, TAG_CAP_GOOD, mono);
    ctl_bucket_fill(&l->ver, VER_GUARANTEE, mono);
    ctl_bucket_fill(&l->ver_cap, VER_CAP, mono);
    ctl_bucket_fill(&l->ver_cap_good, VER_CAP_GOOD, mono);
}

void ctl_peer_budget_init(ctl_peer_budget_t *p, uint64_t mono) {
    ctl_bucket_fill(&p->handshake, HS_PEER, mono);
    ctl_bucket_fill(&p->rotate, ROTATE, mono);
    ctl_bucket_fill(&p->rpc, RPC, mono);
    ctl_bucket_fill(&p->clock_log, CLOCK_LOG, mono);
}

/* the bucket of the locator's cap that has a token for this source, or NULL */
static ctl_bucket_t *cap_ready(const ctl_loc_budget_t *l, ctl_bucket_t *all, ctl_rate_t ra, ctl_bucket_t *good, ctl_rate_t rg, const ctl_addr_t *src, uint64_t mono) {
    if (l->good.family && l->good.family == src->family && memcmp(l->good.addr, src->addr, sizeof(src->addr)) == 0 && ctl_bucket_ready(good, rg, mono, 1)) return good;
    return ctl_bucket_ready(all, ra, mono, 1) ? all : NULL;
}

/* every bucket here has den_us = one second, so one token is the same number of units in each */
static void take_one(ctl_bucket_t *b) { b->level -= CTL_SEC; }

bool ctl_budget_tag(ctl_budget_t *b, ctl_loc_budget_t *l, const ctl_addr_t *src, uint64_t mono) {
    if (ctl_bucket_take(&l->tag, TAG_GUARANTEE, mono, 1)) {
        b->tag_guarantee_used++;
        return true;
    }
    ctl_bucket_t *cap = cap_ready(l, &l->tag_cap, TAG_CAP, &l->tag_cap_good, TAG_CAP_GOOD, src, mono);
    if (!cap || !ctl_bucket_take(&b->tag_pool, TAG_POOL, mono, 1)) return false;
    take_one(cap);
    b->tag_shared_used++;
    return true;
}

bool ctl_budget_verify(ctl_budget_t *b, ctl_loc_budget_t *l, const ctl_addr_t *src, uint64_t mono) {
    if (ctl_bucket_take(&l->ver, VER_GUARANTEE, mono, 1)) {
        b->ver_guarantee_used++;
        return true;
    }
    uint8_t k[17];
    k[0] = src->family;
    memset(k + 1, 0, 16);
    memcpy(k + 1, src->addr, src->family == 4 ? 4 : 8);
    ctl_bucket_t *s = &b->source[dns_siphash24(k, sizeof(k), b->key) % CTL_SOURCES];
    ctl_bucket_t *cap = cap_ready(l, &l->ver_cap, VER_CAP, &l->ver_cap_good, VER_CAP_GOOD, src, mono);
    if (!cap || !ctl_bucket_ready(s, VER_SOURCE, mono, 1) || !ctl_bucket_take(&b->ver_pool, VER_POOL, mono, 1)) return false;
    take_one(cap);
    take_one(s);
    b->ver_shared_used++;
    return true;
}

bool ctl_budget_handshake(ctl_budget_t *b, ctl_peer_budget_t *p, uint64_t mono) {
    if (!ctl_bucket_ready(&b->handshake, HS_ALL, mono, 1)) return false;
    if (p && !ctl_bucket_take(&p->handshake, HS_PEER, mono, 1)) return false;
    take_one(&b->handshake);
    return true;
}

bool ctl_budget_rotate(ctl_peer_budget_t *p, uint64_t mono) { return ctl_bucket_take(&p->rotate, ROTATE, mono, 1); }
bool ctl_budget_next_key(ctl_budget_t *b, uint64_t mono) { return ctl_bucket_take(&b->next_key, NEXT_KEY, mono, 1); }
bool ctl_budget_clock_check(ctl_budget_t *b, uint64_t mono) { return ctl_bucket_take(&b->clock_check, CLOCK_CHECK, mono, 1); }
bool ctl_budget_clock_log(ctl_peer_budget_t *p, uint64_t mono) { return ctl_bucket_take(&p->clock_log, CLOCK_LOG, mono, 1); }
bool ctl_budget_rpc(ctl_peer_budget_t *p, uint64_t mono) { return ctl_bucket_take(&p->rpc, RPC, mono, 1); }

void ctl_fail_budget_init(ctl_bucket_t *b, uint64_t mono) { ctl_bucket_fill(b, DATA_FAIL, mono); }
bool ctl_fail_budget_ok(ctl_bucket_t *b, uint64_t mono) { return ctl_bucket_ready(b, DATA_FAIL, mono, 1); }
void ctl_fail_budget_failed(ctl_bucket_t *b, uint64_t mono) { ctl_bucket_take(b, DATA_FAIL, mono, 1); }

void ctl_gov_rejected(ctl_budget_t *b, uint64_t mono) {
    if (!ctl_bucket_take(&b->reject, REJECT, mono, 1)) b->paused_until = mono + CTL_GOV_PAUSE;
}

bool ctl_gov_may_read(const ctl_budget_t *b, uint64_t mono) { return mono >= b->paused_until || b->paused_until - mono > CTL_GOV_PAUSE; }

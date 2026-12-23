/* dnsherd: the state machine of a client (dnsherd_client.h) */
#include "dnsherd_client.h"
#include "dq_text.h"
#include <string.h>

#define SEC 1000000000ull
#define RTT_MAX (10 * SEC)
#define COOKIE_LIFE (86400 * SEC)   /* RFC 7873 7.1: a day, less a random part of up to 40 % */
#define MAX_REDOS 8                 /* of one lookup: a server cannot keep a client busy for ever */
enum { STEP_TOP = 0, STEP_512, STEP_NONE };

static unsigned below(hd_mach_t *m, unsigned n) { return (unsigned)(dq_rng_next(&m->rng) >> 33) % n; }

void hd_client_init(hd_mach_t *m, hd_client_t *c, hd_srv_t *srv) {
    c->srv = srv;
    memset(srv, 0, m->cfg->nsrv * sizeof *srv);
    c->rr = below(m, m->cfg->nsrv);
}

/* ---------------------------------------------------------------- which server */
static unsigned pick_from(hd_mach_t *m, hd_client_t *c, uint32_t set) {   /* set: the servers to choose from, at least one */
    unsigned n = m->cfg->nsrv, best = n;
    if (m->cfg->select == HD_SEL_RR) {
        while (!(set >> c->rr & 1)) c->rr = (c->rr + 1) % n;
        best = c->rr;
        c->rr = (c->rr + 1) % n;
        return best;
    }
    if (m->cfg->select == HD_SEL_RANDOM) {
        unsigned have = 0;
        for (unsigned i = 0; i < n; i++) have += set >> i & 1;
        for (unsigned nth = below(m, have) + 1; nth; nth -= set >> best & 1) best = (best + 1) % (n + 1);
        return best;
    }
    unsigned at = below(m, n);   /* a random start: servers that look the same are chosen alike */
    for (unsigned k = 0; k < n; k++) {
        unsigned i = (at + k) % n;
        if (set >> i & 1 && (best == n || c->srv[i].srtt_ns < c->srv[best].srtt_ns)) best = i;   /* (one that was never asked is at 0) */
    }
    for (unsigned i = 0; i < n; i++)   /* the ones passed over look a little better each time, so that they are asked again some day */
        if (i != best && set >> i & 1) c->srv[i].srtt_ns -= c->srv[i].srtt_ns / 50;
    return best;
}

static unsigned pick(hd_mach_t *m, hd_client_t *c, const hd_lookup_t *l, uint64_t now) {
    uint32_t alive = 0, all = 0;
    for (unsigned i = 0; i < m->cfg->nsrv; i++) {
        hd_srv_t *s = &c->srv[i];
        all |= 1u << i;
        if (!s->dead_until) { alive |= 1u << i; continue; }
        if (now >= s->dead_until && !(l->tried >> i & 1)) {   /* the time is up: this lookup asks it, the others go on without it */
            s->dead_until = now + m->cfg->reprobe_ns;
            return i;
        }
    }
    if (alive & ~l->tried) return pick_from(m, c, alive & ~l->tried);
    if (alive) return pick_from(m, c, alive);
    uint32_t set = all & ~l->tried ? all & ~l->tried : all;   /* every one is dead: the one that is due first */
    unsigned best = m->cfg->nsrv;
    for (unsigned i = 0; i < m->cfg->nsrv; i++)
        if (set >> i & 1 && (best == m->cfg->nsrv || c->srv[i].dead_until < c->srv[best].dead_until)) best = i;
    return best;
}

/* ---------------------------------------------------------------- a try */
static int begin(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now, bool tcp) {
    hd_srv_t *s = &c->srv[l->srv];
    l->tcp = tcp;
    l->id = (uint16_t)(dq_rng_next(&m->rng) >> 40);
    if (s->edns_until && now >= s->edns_until) { s->edns_until = 0; s->step = STEP_TOP; s->step_timeouts = 0; }
    l->step = m->cfg->edns ? s->step : STEP_NONE;
    l->cookie_sent = m->cfg->cookies && l->step != STEP_NONE;
    if (l->cookie_sent) {
        if (now >= s->cc_renew) {
            uint64_t r = dq_rng_next(&m->rng);
            memcpy(s->cc, &r, 8);
            s->cc_renew = now + COOKIE_LIFE - (dq_rng_next(&m->rng) >> 1) % (COOKIE_LIFE * 4 / 10);
            s->sc_len = 0;   /* (it was made for the old client cookie) */
        }
        memcpy(l->cc, s->cc, 8);
    }
    double t = (double)m->cfg->timeout_ns;
    for (unsigned i = 0; i < l->tries && t < (double)m->cfg->max_timeout_ns; i++) t *= m->cfg->backoff;
    l->begun = now;
    l->deadline = now + (t < (double)m->cfg->max_timeout_ns ? (uint64_t)t : m->cfg->max_timeout_ns);
    return HD_SEND;
}

static int next_try(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now) {
    l->tried |= 1u << l->srv;
    if (++l->tries >= m->cfg->tries) return HD_FAIL;
    m->ct->retries++;
    l->srv = (uint8_t)pick(m, c, l, now);
    return begin(m, c, l, now, m->cfg->tcp_only);
}

/* the same server again, in another way: no try is used up */
static int redo(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now, bool tcp) {
    if (++l->redos > MAX_REDOS) return next_try(m, c, l, now);
    return begin(m, c, l, now, tcp);
}

int hd_lookup_start(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now) {
    l->tries = l->redos = l->badcookies = 0;
    l->tried = 0;
    l->srv = (uint8_t)pick(m, c, l, now);
    return begin(m, c, l, now, m->cfg->tcp_only);
}

size_t hd_lookup_query(const hd_mach_t *m, const hd_client_t *c, hd_lookup_t *l, uint8_t *out, size_t cap) {
    const hd_srv_t *s = &c->srv[l->srv];
    uint8_t opt[CKC_OPTION_MAX];
    size_t ol = 0;
    /* the server cookie goes with the client cookie it was given for */
    if (l->cookie_sent) ol = ckc_option_put(opt, sizeof opt, l->cc, s->sc, memcmp(l->cc, s->cc, 8) ? 0 : s->sc_len);
    hd_query_t q = { .id = l->id, .qtype = l->qtype, .bufsize = l->step == STEP_TOP ? m->cfg->bufsize : 512, .name = l->name, .nlen = l->nlen, .rd = m->cfg->rd,
                     .cd = l->cd, .edns = l->step != STEP_NONE, .dobit = l->dobit, .opt = opt, .optlen = ol };
    return hd_query_build(out, cap, &q);
}

void hd_lookup_sent(hd_mach_t *m, const hd_lookup_t *l, size_t bytes) {
    if (l->tcp) m->ct->tcp++; else m->ct->udp++;
    m->ct->sent_bytes += bytes;
    m->ct->srv[l->srv].queries++;
}

/* ---------------------------------------------------------------- what happened */
static void step_down(hd_mach_t *m, hd_srv_t *s, uint64_t now, unsigned to) {
    if (to == STEP_512 && m->cfg->bufsize <= 512) to = STEP_NONE;   /* (the same query again) */
    s->step = (uint8_t)to;
    s->step_timeouts = 0;
    s->edns_until = now + m->cfg->edns_hold_ns;
    m->ct->edns_fallbacks++;
}

/* no answer: the server looks slower, and after dead_after times in a row it is left alone */
static void no_answer(hd_mach_t *m, hd_srv_t *s, uint64_t now, uint64_t waited) {
    s->srtt_ns = s->srtt_ns * 2 > waited ? s->srtt_ns * 2 : waited;
    if (s->srtt_ns > RTT_MAX) s->srtt_ns = RTT_MAX;
    if (s->fails < 255) s->fails++;
    if (s->fails < m->cfg->dead_after || s->dead_until) return;
    s->dead_until = now + m->cfg->reprobe_ns;
    s->sc_len = 0;            /* it may come back as another server, without cookies and with EDNS */
    s->capable = false;
    s->step = STEP_TOP;
    s->step_timeouts = 0;
    s->edns_until = 0;
    m->ct->dead_marks++;
}

int hd_lookup_timeout(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now) {
    hd_srv_t *s = &c->srv[l->srv];
    m->ct->timeouts++;
    m->ct->srv[l->srv].timeouts++;
    /* EDNS may be what is dropped on the way (RFC 6891 6.2.5); a timeout of a query from before the last step says nothing of this one */
    if (!l->tcp && l->step == s->step && l->step != STEP_NONE && ++s->step_timeouts >= m->cfg->edns_timeouts) step_down(m, s, now, l->step + 1u);
    no_answer(m, s, now, l->deadline - l->begun);
    return next_try(m, c, l, now);
}

int hd_lookup_neterr(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now) {
    m->ct->net_errors++;
    no_answer(m, &c->srv[l->srv], now, m->cfg->timeout_ns);
    return next_try(m, c, l, now);
}

/* RFC 7873 5.3: false = the answer is not taken */
static bool cookie_ok(hd_srv_t *s, const hd_lookup_t *l, const uint8_t *p, const hd_resp_t *r, ckc_seen_t *seen) {
    memset(seen, 0, sizeof *seen);
    if (!l->cookie_sent) return true;
    if (r->opt && !ckc_option_parse(p + r->opt_off, r->opt_len, l->cc, seen)) return false;
    if (seen->kind != CKC_SERVER) return l->tcp || !s->capable;
    if (!memcmp(l->cc, s->cc, 8)) {
        memcpy(s->sc, seen->sc, seen->sc_len);
        s->sc_len = seen->sc_len;
        s->capable = true;
    }
    return true;
}

int hd_lookup_answer(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now, const uint8_t *p, size_t n) {
    hd_srv_t *s = &c->srv[l->srv];
    hd_counts_t *ct = m->ct;
    hd_resp_t r;
    ckc_seen_t ck;
    if (hd_resp_parse(p, n, &r) < 0 || r.id != l->id || !hd_resp_is_for(p, n, &r, l->name, l->nlen, l->qtype) || !cookie_ok(s, l, p, &r, &ck)) {
        ct->stray++;
        return HD_WAIT;
    }
    uint64_t rtt = now > l->begun ? now - l->begun : 1;
    ct->answers++;
    ct->recv_bytes += n;
    ct->srv[l->srv].answers++;
    ct->srv[l->srv].rtt_ns += rtt;
    s->srtt_ns = s->srtt_ns ? s->srtt_ns - s->srtt_ns / 8 + rtt / 8 + 1 : rtt;
    s->fails = 0;
    s->step_timeouts = 0;
    s->dead_until = 0;

    if (r.rcode == CKC_RCODE_BADCOOKIE && l->cookie_sent) {   /* RFC 7873 5.3: again with the server cookie just learnt; the second time over TCP */
        ct->badcookies++;
        if (l->tcp) return next_try(m, c, l, now);
        return redo(m, c, l, now, ++l->badcookies > 1 || ck.kind != CKC_SERVER);
    }
    if (l->step != STEP_NONE && ((!r.opt && (r.rcode == HD_RC_FORMERR || r.rcode == HD_RC_NOTIMP)) || r.rcode == HD_RC_BADVERS)) {   /* RFC 6891 6.2.2, 7 */
        if (l->step == s->step) step_down(m, s, now, r.rcode == HD_RC_BADVERS ? STEP_NONE : l->step + 1u);
        return redo(m, c, l, now, l->tcp);
    }
    if (r.tc && !l->tcp) {
        ct->truncated++;
        return redo(m, c, l, now, true);
    }
    if (r.bad || r.tc) {
        ct->malformed++;
        return next_try(m, c, l, now);
    }
    switch (r.rcode) {
    case 0: ct->noerror++; return HD_OK;
    case HD_RC_NXDOMAIN: ct->nxdomain++; return HD_OK;
    case HD_RC_SERVFAIL: ct->servfail++; break;
    case HD_RC_REFUSED: ct->refused++; break;
    default: ct->other_rcode++; break;
    }
    return next_try(m, c, l, now);
}

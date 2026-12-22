/*
 * ctl_cc.c - acknowledgements, loss detection, congestion control and pacing (docs/kdctl1-spec.md 11.3, 11.4; RFC 9002).  See ctl_cc.h.
 */
#include <stdlib.h>

#include "ctl_cc.h"

#define PACKET_THRESHOLD 3
#define INITIAL_RTT CTL_SEC

_Static_assert(sizeof(ctl_sent_t) <= 32, "14.6 counts 32 bytes per sent packet");

int ctl_cc_init(ctl_cc_t *c, uint64_t mono, uint64_t handshake_rtt, uint64_t granularity) {
    memset(c, 0, sizeof(*c));
    c->sent = calloc(CTL_CC_RECORDS, sizeof(*c->sent));
    if (!c->sent) return CTL_ERR;
    c->t0 = mono;
    c->granularity = granularity < CTL_MSEC ? CTL_MSEC : granularity;
    c->have_rtt = handshake_rtt != 0;
    c->srtt = c->latest = c->min_rtt = handshake_rtt ? handshake_rtt : INITIAL_RTT;
    c->rttvar = c->srtt / 2;
    c->cwnd = CTL_CC_WINDOW0;
    c->ssthresh = UINT64_MAX;
    c->last_ack = mono;
    c->loss_time = UINT64_MAX;
    c->largest_acked = -1;
    return CTL_OK;
}

void ctl_cc_free(ctl_cc_t *c) {
    free(c->sent);
    c->sent = NULL;
    c->n = 0;
}

static ctl_sent_t *rec(const ctl_cc_t *c, unsigned i) { return &c->sent[(c->head + i) % CTL_CC_RECORDS]; }

static bool window_open(const ctl_cc_t *c) { return c->n < CTL_CC_RECORDS && (c->probes || c->flight + CTL_DGRAM_MAX <= c->cwnd); }

bool ctl_cc_may_send(const ctl_cc_t *c, uint64_t mono) { return window_open(c) && (c->probes || c->pace_next <= mono * 1000); }

uint64_t ctl_cc_next_send(const ctl_cc_t *c) { return window_open(c) ? (c->probes ? 0 : (c->pace_next + 999) / 1000) : UINT64_MAX; }

void ctl_cc_sent(ctl_cc_t *c, uint64_t mono, uint32_t pn, unsigned size, const ctl_sent_t *what) {
    ctl_sent_t *s = rec(c, c->n++);
    *s = *what;
    s->pn = pn;
    s->t = (uint32_t)(mono - c->t0);
    s->size = size & 0x7ff;
    s->gone = 0;
    c->flight += size;
    c->flight_n++;
    c->last_sent = mono;
    if (c->probes) c->probes--;
    /* 1.25 windows per round trip, and a burst of CTL_CC_BURST packets after a pause */
    const uint64_t per_packet = c->srtt * 1000 * 4 / 5 * CTL_DGRAM_MAX / c->cwnd, burst = per_packet * (CTL_CC_BURST - 1), now = mono * 1000;
    if (c->pace_next + burst < now) c->pace_next = now - burst;
    c->pace_next += per_packet * size / CTL_DGRAM_MAX;
}

static void leave(ctl_cc_t *c, ctl_sent_t *s) {
    s->gone = 1;
    c->flight -= s->size;
    c->flight_n--;
}

static void trim(ctl_cc_t *c) {
    while (c->n && rec(c, 0)->gone) {
        c->head = (c->head + 1) % CTL_CC_RECORDS;
        c->n--;
    }
}

static void rtt_sample(ctl_cc_t *c, uint64_t rtt, uint64_t delay) {      /* RFC 9002 5.3 */
    c->latest = rtt ? rtt : 1;
    if (!c->have_rtt) {
        c->have_rtt = true;
        c->min_rtt = c->srtt = c->latest;
        c->rttvar = c->latest / 2;
        return;
    }
    if (c->latest < c->min_rtt) c->min_rtt = c->latest;
    if (delay > CTL_ACK_DELAY) delay = CTL_ACK_DELAY;
    const uint64_t adj = c->latest >= c->min_rtt + delay ? c->latest - delay : c->latest;
    const uint64_t diff = c->srtt > adj ? c->srtt - adj : adj - c->srtt;
    c->rttvar = (3 * c->rttvar + diff) / 4;
    c->srtt = (7 * c->srtt + adj) / 8;
}

/* packets that are 3 behind the largest acknowledged one, or older than 9/8 of the round trip (RFC 9002 6.1) */
static void detect_loss(ctl_cc_t *c, uint64_t mono, ctl_cc_fn fn, void *arg) {
    uint64_t delay = (c->srtt > c->latest ? c->srtt : c->latest) * 9 / 8;
    if (delay < c->granularity) delay = c->granularity;
    bool event = false;
    c->loss_time = UINT64_MAX;
    for (unsigned i = 0; i < c->n; i++) {
        ctl_sent_t *s = rec(c, i);
        if ((int64_t)s->pn > c->largest_acked) break;
        if (s->gone) continue;
        const uint64_t at = c->t0 + s->t;
        if ((int64_t)s->pn + PACKET_THRESHOLD <= c->largest_acked || at + delay <= mono) {
            leave(c, s);
            c->lost_packets++;
            if (at > c->recovery || !c->recovery) event = true;
            fn(arg, s, false);
        } else if (at + delay < c->loss_time) {
            c->loss_time = at + delay;
        }
    }
    if (event) {                                                         /* once per round trip: later losses are of packets sent before now */
        c->recovery = mono;
        c->congestion_events++;
        c->cwnd = c->cwnd / 2 < CTL_CC_WINDOW_MIN ? CTL_CC_WINDOW_MIN : c->cwnd / 2;
        c->ssthresh = c->cwnd;
    }
    trim(c);
}

int ctl_cc_ack(ctl_cc_t *c, uint64_t mono, const ctl_ack_t *a, uint64_t next_pn, ctl_cc_fn fn, void *arg) {
    if (a->largest >= next_pn) return CTL_ERR;
    const uint64_t flight = c->flight;
    uint64_t hi = a->largest, lo = hi + 1 - a->first_len;
    unsigned range = 0, acked = 0;
    for (unsigned i = c->n; i-- > 0;) {
        ctl_sent_t *s = rec(c, i);
        while (s->pn < lo && range < a->n) {
            hi = lo - 1 - a->r[range].gap;                               /* ctl_frame_next() has checked that this stays above 0 */
            lo = hi + 1 - a->r[range].len;
            range++;
        }
        if (s->pn < lo) break;
        if (s->gone || s->pn > hi) continue;
        if (s->pn == a->largest) rtt_sample(c, mono - c->t0 - s->t, a->delay_us);
        leave(c, s);
        acked++;
        /* a window that was not used does not grow (RFC 9002 7.8), nor does one of a packet from before the loss */
        if (flight * 2 >= c->cwnd && c->t0 + s->t > c->recovery) c->cwnd += c->cwnd < c->ssthresh ? s->size : (uint64_t)CTL_DGRAM_MAX * s->size / c->cwnd;
        fn(arg, s, true);
    }
    if ((int64_t)a->largest > c->largest_acked) c->largest_acked = (int64_t)a->largest;
    if (acked) {
        c->last_ack = mono;
        c->pto_count = 0;
        c->probes = 0;
    }
    detect_loss(c, mono, fn, arg);
    return CTL_OK;
}

uint64_t ctl_cc_pto(const ctl_cc_t *c) { return c->srtt + (4 * c->rttvar > c->granularity ? 4 * c->rttvar : c->granularity) + CTL_ACK_DELAY; }

uint64_t ctl_cc_deadline(const ctl_cc_t *c) {
    if (c->loss_time != UINT64_MAX) return c->loss_time;
    return c->flight_n ? c->last_sent + (ctl_cc_pto(c) << (c->pto_count < 10 ? c->pto_count : 10)) : UINT64_MAX;
}

void ctl_cc_timer(ctl_cc_t *c, uint64_t mono, ctl_cc_fn fn, void *arg) {
    if (mono < ctl_cc_deadline(c)) return;
    if (c->loss_time != UINT64_MAX) {
        detect_loss(c, mono, fn, arg);
        return;
    }
    c->pto_count++;
    /* The contents of the two oldest packets go into the two probes.  This is no loss event; if the packets were lost, the ACK of a probe
     * shows it for all others at once. */
    unsigned k = 0;
    uint64_t oldest = mono;
    for (unsigned i = 0; i < c->n && k < 2; i++) {
        ctl_sent_t *s = rec(c, i);
        if (s->gone) continue;
        if (c->t0 + s->t < oldest) oldest = c->t0 + s->t;
        leave(c, s);
        k++;
        fn(arg, s, false);
    }
    trim(c);
    c->probes = 2;
    const uint64_t since = c->last_ack > oldest ? c->last_ack : oldest;
    if (mono - since >= 3 * ctl_cc_pto(c)) {                                /* persistent congestion */
        c->cwnd = CTL_CC_WINDOW_MIN;
        c->recovery = mono;
    }
}

/* --- receiving side ---------------------------------------------------------------------------------------------------------------------- */

void ctl_ackgen_init(ctl_ackgen_t *g) {
    memset(g, 0, sizeof(*g));
    g->due = UINT64_MAX;
}

void ctl_ackgen_rx(ctl_ackgen_t *g, uint64_t mono, uint64_t pn, bool eliciting) {
    const bool in_order = g->n == 0 || pn == g->r[0].hi + 1;
    unsigned i = 0;
    while (i < g->n && g->r[i].lo > pn + 1) i++;                         /* the first range that pn can touch or that is below it */
    if (i == 0 && (g->n == 0 || pn > g->r[0].hi)) g->largest_at = mono;
    if (i < g->n && pn == g->r[i].hi + 1) {
        g->r[i].hi = pn;
    } else if (i < g->n && pn + 1 == g->r[i].lo) {
        g->r[i].lo = pn;
        if (i + 1 < g->n && g->r[i + 1].hi + 1 == pn) {
            g->r[i].lo = g->r[i + 1].lo;
            memmove(&g->r[i + 1], &g->r[i + 2], (g->n - i - 2) * sizeof(g->r[0]));
            g->n--;
        }
    } else if (i < CTL_ACK_RANGES + 1 && (i == g->n || pn > g->r[i].hi)) {                                 /* a new range; the lowest one falls off */
        if (g->n == CTL_ACK_RANGES + 1) g->n--;
        memmove(&g->r[i + 1], &g->r[i], (g->n - i) * sizeof(g->r[0]));
        g->r[i].lo = g->r[i].hi = pn;
        g->n++;
    }
    if (!eliciting) return;
    g->waiting++;
    if (!in_order || g->waiting >= CTL_ACK_EVERY) g->due = mono;
    else if (g->due == UINT64_MAX) g->due = mono + CTL_ACK_DELAY;
}

void ctl_ackgen_build(ctl_ackgen_t *g, uint64_t mono, ctl_ack_t *a) {
    memset(a, 0, sizeof(*a));
    a->largest = g->r[0].hi;
    a->first_len = (uint32_t)(g->r[0].hi - g->r[0].lo + 1);
    const uint64_t d = mono - g->largest_at;
    a->delay_us = d > UINT32_MAX ? UINT32_MAX : (uint32_t)d;
    a->n = (uint8_t)(g->n - 1);
    for (unsigned i = 0; i < a->n; i++) {
        a->r[i].gap = (uint32_t)(g->r[i].lo - g->r[i + 1].hi - 1);
        a->r[i].len = (uint32_t)(g->r[i + 1].hi - g->r[i + 1].lo + 1);
    }
    g->waiting = 0;
    g->due = UINT64_MAX;
}

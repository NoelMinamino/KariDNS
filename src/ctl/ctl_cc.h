#ifndef CTL_CC_H
#define CTL_CC_H

/*
 * ctl_cc.h - acknowledgements, loss detection, congestion control and pacing of one session (docs/kdctl1-spec.md 11.3, 11.4).
 *
 * RTT, loss and PTO follow RFC 9002 sections 5 and 6, the window follows its section 7 (AIMD).  Only ack-eliciting packets are recorded and
 * count as in flight.
 */

#include "ctl_wire.h"

#define CTL_CC_RECORDS 1024                      /* the cap of packets in flight (11.4) */
#define CTL_CC_WINDOW0 (10 * CTL_DGRAM_MAX)
#define CTL_CC_WINDOW_MIN (2 * CTL_DGRAM_MAX)
#define CTL_CC_BURST 10
#define CTL_ACK_DELAY (25 * CTL_MSEC)
#define CTL_ACK_EVERY 2

/* what a packet carried, to send it again when the packet is lost: at most one stream's data and controls, and the limits, which are computed
 * anew.  A packet with none of them is a PING. */
enum {
    CTL_W_RPC_MAX = 1, CTL_W_BULK_MAX = 2, CTL_W_STREAM_MAX = 4, CTL_W_RESET = 8, CTL_W_STOP = 16, CTL_W_DATA = 32, CTL_W_FIN = 64
};
typedef struct {
    uint32_t pn;
    uint32_t t;                                  /* microseconds since the session began; a session ends after an hour */
    uint64_t off;
    uint32_t stream;
    uint32_t size : 11, len : 11, what : 8, gone : 1;
} ctl_sent_t;

/* a recorded packet was acknowledged, or is taken as lost */
typedef void (*ctl_cc_fn)(void *arg, const ctl_sent_t *s, bool acked);

typedef struct {
    ctl_sent_t *sent;                            /* a ring in order of packet numbers */
    unsigned head, n;
    unsigned flight_n;
    uint64_t flight;                             /* bytes */
    uint64_t t0;
    uint64_t srtt, rttvar, latest, min_rtt, granularity;
    bool have_rtt;
    uint64_t cwnd, ssthresh;
    uint64_t recovery;                           /* packets sent up to this time do not reduce the window again */
    uint64_t last_sent, last_ack, loss_time;
    unsigned pto_count, probes;
    int64_t largest_acked;
    uint64_t pace_next;                          /* nanoseconds */
    uint64_t lost_packets, congestion_events;
} ctl_cc_t;

int ctl_cc_init(ctl_cc_t *c, uint64_t mono, uint64_t handshake_rtt, uint64_t granularity);     /* rtt 0: not known, 1 s is assumed */
void ctl_cc_free(ctl_cc_t *c);
bool ctl_cc_may_send(const ctl_cc_t *c, uint64_t mono);
uint64_t ctl_cc_next_send(const ctl_cc_t *c);                             /* when pacing allows the next packet; UINT64_MAX: an ACK must come first */
void ctl_cc_sent(ctl_cc_t *c, uint64_t mono, uint32_t pn, unsigned size, const ctl_sent_t *what);
/* next_pn: the first number not sent yet.  CTL_ERR: an ACK for a packet that was never sent. */
int ctl_cc_ack(ctl_cc_t *c, uint64_t mono, const ctl_ack_t *a, uint64_t next_pn, ctl_cc_fn fn, void *arg);
uint64_t ctl_cc_pto(const ctl_cc_t *c);
uint64_t ctl_cc_deadline(const ctl_cc_t *c);                              /* UINT64_MAX: none */
void ctl_cc_timer(ctl_cc_t *c, uint64_t mono, ctl_cc_fn fn, void *arg);

/* --- the receiving side: which packets came --------------------------------------------------------------------------------------------- */
typedef struct {
    struct { uint64_t lo, hi; } r[CTL_ACK_RANGES + 1];      /* descending */
    unsigned n;
    unsigned waiting;                            /* ack-eliciting packets not acknowledged yet */
    uint64_t due;                                /* UINT64_MAX: nothing to acknowledge */
    uint64_t largest_at;
} ctl_ackgen_t;
void ctl_ackgen_init(ctl_ackgen_t *g);
void ctl_ackgen_rx(ctl_ackgen_t *g, uint64_t mono, uint64_t pn, bool eliciting);
void ctl_ackgen_build(ctl_ackgen_t *g, uint64_t mono, ctl_ack_t *a);      /* g->n > 0 */

#endif

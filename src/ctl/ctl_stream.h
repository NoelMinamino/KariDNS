#ifndef CTL_STREAM_H
#define CTL_STREAM_H

/*
 * ctl_stream.h - streams, flow control and the memory behind it (docs/kdctl1-spec.md 11.1, 11.2, 11.5).
 *
 * A ctl_conn_t is the data channel of one session above the packet encryption: plaintext packets go in and come out.  Credit is a promise, so
 * memory is taken from the pool before a limit is announced.  The initiator has no pool (NULL).
 */

#include "ctl_budget.h"
#include "ctl_cc.h"

#define CTL_POOL_RECV_BULK (3584u * 1024)        /* of the receive pool, for transfers; the other 4,608 KiB are 72 KiB for each session */
#define CTL_POOL_RECV_PEER (1280u * 1024)        /* bulk memory of one peer, its sessions' starting credit included */
#define CTL_POOL_PEER_SESSIONS 7                 /* starting credits that transfers leave free in it, so that a peer can always rekey */
#define CTL_POOL_SMALL 4096u
#define CTL_POOL_SMALLS 256
#define CTL_POOL_SMALL_PEER 16
#define CTL_POOL_LARGE (3072u * 1024)
#define CTL_POOL_LARGE_PEER (1024u * 1024)
#define CTL_POOL_LARGE_GROW (2048u * 1024)       /* so much of it can be taken by streams that grow; the rest is for answers and for transfers that begin */
#define CTL_BULK_SEND_MEM (128u * 1024)          /* for outgoing bulk data: at the start, */
#define CTL_BULK_SEND_MAX (768u * 1024)          /* and at most, for one peer: 100 Mbit/s at a round trip of 50 ms */
#define CTL_BULK_WINDOW_MIN (128u * 1024)
#define CTL_BULK_WINDOW_MAX (1024u * 1024)

typedef struct {
    uint32_t recv_bulk, large;
    uint32_t recv_peer[CTL_PEERS + 1], large_peer[CTL_PEERS + 1];
    uint8_t sessions[CTL_PEERS + 1];             /* whose starting credit is part of recv_peer */
    uint16_t small;
    uint8_t small_peer[CTL_PEERS + 1];
    ctl_rate_t bulk_rate;                        /* bytes per second over all sessions; burst 10 packets */
    ctl_bucket_t bulk;
} ctl_pool_t;
void ctl_pool_init(ctl_pool_t *p, uint64_t bulk_bits_per_s, uint64_t mono);
void ctl_pool_set_rate(ctl_pool_t *p, uint64_t bulk_bits_per_s, uint64_t mono);
bool ctl_pool_recv(ctl_pool_t *p, unsigned peer, uint32_t bytes);          /* for a transfer; p NULL: always true */
void ctl_pool_recv_free(ctl_pool_t *p, unsigned peer, uint32_t bytes);
bool ctl_pool_session(ctl_pool_t *p, unsigned peer);                       /* the starting credit of a session, counted for the peer only */
void ctl_pool_session_free(ctl_pool_t *p, unsigned peer);

/* up to 8 ranges of bytes, relative to the start of a buffer */
#define CTL_SPANS 8
typedef struct {
    struct { uint32_t a, b; } r[CTL_SPANS];
    uint8_t n;
} ctl_spans_t;
bool ctl_spans_add(ctl_spans_t *s, uint32_t a, uint32_t b);                 /* false: no room for one more, nothing has changed */
void ctl_spans_cover(ctl_spans_t *s, uint32_t a, uint32_t b);               /* the same, but covers more than asked for when there is no room */
void ctl_spans_shift(ctl_spans_t *s, uint32_t k);                           /* the buffer now starts k bytes later */

#define CTL_STREAMS 36                           /* twice what the responder announces: 32 RPC and 4 bulk */
#define CTL_NO_FINAL UINT64_MAX
#define CTL_STREAM_STALL (30 * CTL_SEC)
#define CTL_KEEP_PING (15 * CTL_SEC)

enum { CTL_CTRL_NONE = 0, CTL_CTRL_PENDING, CTL_CTRL_SENT, CTL_CTRL_ACKED };

typedef struct {
    uint32_t id;
    bool used;
    /* receiving */
    bool discard;                                /* refused, or stopped by this side: bytes are counted and dropped */
    bool rx_reset;                               /* ended by the other side with RESET_STREAM */
    bool rx_told;                                /* the user of an own stream knows about it; the record stays until then */
    bool rx_max;                                 /* MAX_STREAM_DATA is to be sent */
    bool work;                                   /* its user has work that waits for no packet: ctl_conn_deadline() is now */
    uint16_t rx_code;                            /* of RESET_STREAM */
    uint8_t *rx;
    uint32_t rx_cap, rx_head;
    uint32_t rx_ready;                           /* bytes in order from rx_base */
    uint32_t rx_win, rx_extra;                   /* the window, and the part of it that was taken from the pool */
    uint64_t rx_base;                            /* consumed */
    uint64_t rx_high, rx_limit, rx_final;
    ctl_spans_t rx_sp;                           /* what lies beyond rx_ready */
    /* sending */
    bool tx_fin, fin_sent, fin_acked, fin_lost;
    bool tx_done;                                /* all of it was acknowledged */
    bool stopped;                                /* the other side sent STOP_STREAM */
    uint8_t reset, stop;                         /* CTL_CTRL_* of our RESET_STREAM and STOP_STREAM */
    uint8_t mem;                                 /* 0, 1 a small piece, 2 large */
    uint16_t reset_code, stop_code;
    uint8_t *tx;
    uint32_t tx_cap, tx_head;
    uint32_t tx_len, tx_sent;                    /* bytes held from tx_base, and how many of them were sent at least once */
    uint64_t tx_base, tx_limit, tx_gate;         /* tx_gate: the end of the RPC message that may be sent */
    uint64_t tx_final;                           /* of a reset */
    ctl_spans_t lost, acked;
    uint64_t progress;
} ctl_stream_t;

typedef struct ctl_conn ctl_conn_t;
/* the end of what was sent on a stream: all of it acknowledged, or the stream was reset or ended with its session */
typedef void (*ctl_tx_end_fn)(void *arg, ctl_conn_t *c, uint32_t id, bool acked);

struct ctl_conn {
    bool initiator;
    bool closed;                                 /* the other side sent CLOSE, or an error ended the session */
    bool close_due;                              /* a CLOSE is to be sent */
    bool want_ping;
    bool blocked;                                /* the last build found data without credit */
    uint16_t close_code, peer_close_code;
    unsigned peer;
    ctl_pool_t *pool;
    ctl_params_t mine, theirs;
    struct { uint64_t sum, consumed, limit; uint32_t window; bool max_due; } rx[2];       /* 0 RPC, 1 bulk */
    struct { uint64_t used, limit; } tx[2];
    uint32_t opened[2], seen[2];                 /* streams opened by this side and by the other, per class */
    unsigned turn;
    uint64_t next_pn;
    uint64_t last_eliciting;
    uint64_t bulk_wait;                          /* bulk data waits for the rate limit until then */
    ctl_cc_t cc;
    ctl_ackgen_t ag;
    ctl_tx_end_fn tx_end;
    void *arg;
    ctl_stream_t st[CTL_STREAMS];
};

/* pool: the starting credit has been taken with ctl_pool_session() */
int ctl_conn_init(ctl_conn_t *c, bool initiator, unsigned peer, ctl_pool_t *pool, const ctl_params_t *mine, uint64_t mono, uint64_t rtt, uint64_t granularity);
void ctl_conn_set_peer_params(ctl_conn_t *c, const ctl_params_t *theirs);
void ctl_conn_free(ctl_conn_t *c);

/* an authenticated packet.  CTL_ERR: the session has to end; c->close_code says why.  CTL_ERR_LIMIT: the packet counts as not received. */
int ctl_conn_rx(ctl_conn_t *c, uint64_t mono, uint64_t pn, const uint8_t *p, size_t len);
/* the plaintext of the next packet, at most cap bytes; 0: nothing to send now.  *what is for ctl_conn_sent(). */
size_t ctl_conn_build(ctl_conn_t *c, uint64_t mono, uint8_t *out, size_t cap, ctl_sent_t *what, bool *eliciting);
void ctl_conn_sent(ctl_conn_t *c, uint64_t mono, uint64_t pn, size_t dgram_len, const ctl_sent_t *what, bool eliciting);
void ctl_conn_tick(ctl_conn_t *c, uint64_t mono);
uint64_t ctl_conn_deadline(const ctl_conn_t *c, uint64_t mono);             /* the next call of ctl_conn_tick() / _build() */
void ctl_conn_close(ctl_conn_t *c, uint16_t code);

/* --- streams, for ctl_rpc.c and ctl_bulk.c --------------------------------------------------------------------------------------------------- */
static inline bool ctl_stream_is_bulk(uint32_t id) { return (id & 2) != 0; }
bool ctl_stream_is_mine(const ctl_conn_t *c, uint32_t id);
ctl_stream_t *ctl_stream_find(ctl_conn_t *c, uint32_t id);
ctl_stream_t *ctl_stream_open(ctl_conn_t *c, uint64_t mono, bool bulk);     /* NULL: as many as the other side allows are open */
/* memory for `bytes` of data to be sent; CTL_ERR_BUSY: the pool or the peer's part of it is used up */
int ctl_stream_reserve(ctl_conn_t *c, ctl_stream_t *s, uint32_t bytes);
void ctl_stream_unreserve(ctl_conn_t *c, ctl_stream_t *s);                  /* before anything was written */
/* The memory of a bulk stream is full.  If all of it is on its way, so that only the memory holds the stream up, it gets twice as much, as far as the limits allow */
void ctl_stream_more(ctl_conn_t *c, ctl_stream_t *s);
uint32_t ctl_stream_room(const ctl_stream_t *s);
int ctl_stream_write(ctl_conn_t *c, ctl_stream_t *s, uint64_t mono, const void *p, size_t n, bool fin);
static inline const uint8_t *ctl_stream_data(const ctl_stream_t *s) { return s->rx ? s->rx + s->rx_head : NULL; }        /* s->rx_ready bytes */
static inline bool ctl_stream_ended(const ctl_stream_t *s) { return s->rx_final == s->rx_base + s->rx_ready; }    /* FIN, and nothing is missing */
void ctl_stream_consume(ctl_conn_t *c, ctl_stream_t *s, uint32_t n);
void ctl_stream_announce(ctl_conn_t *c, ctl_stream_t *s, bool stream_too);  /* new limits, computed when they are sent */
int ctl_stream_window(ctl_conn_t *c, ctl_stream_t *s, uint32_t bytes);      /* bulk: grows the window; CTL_ERR_BUSY: it stays as it is */
void ctl_stream_alive(ctl_conn_t *c, ctl_stream_t *s);                      /* bulk: a limit that is one byte higher, which is progress for the other side */
void ctl_stream_reset(ctl_conn_t *c, ctl_stream_t *s, uint16_t code);
void ctl_stream_stop(ctl_conn_t *c, ctl_stream_t *s, uint16_t code);
void ctl_stream_sweep(ctl_conn_t *c, ctl_stream_t *s);                      /* frees the record when both directions have ended */

#endif

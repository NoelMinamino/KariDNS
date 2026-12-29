#ifndef CTL_TXREC_H
#define CTL_TXREC_H

/*
 * ctl_txrec.h - what goes to the egress helper of the control channel, and what it lets through (docs/kdctl1-spec.md 14.2, 14.3):
 *   - the records on the pipe from karidns-ctrl to karidns-ctrl-tx;
 *   - the configuration sets that the manager writes to both of them;
 *   - the guards of the helper, which does not trust the protocol process.
 *
 * Pure code without a crypto library: karidns-ctrl-tx links none, and the manager links this file too.  A pipe keeps no boundaries, so both formats have
 * a length, and the readers below put octets together until something is whole.
 */

#include "ctl_budget.h"

#define CTL_LINK_VERSION 4                       /* of the descriptors, the arguments, the records and the sets between the manager and the two programs */

/* the descriptors that the manager gives them (14.3), beside 0 and 1 (/dev/null) and 2 (the log) */
enum { CTL_FD_SET = 3, CTL_FD_ADMIN, CTL_FD_RECORDS, CTL_FD_FLUSHED, CTL_FD_KCW_IN, CTL_FD_KCW_OUT, CTL_FD_KCR_IN, CTL_FD_KCR_OUT, CTL_FD_KCA_IN, CTL_FD_KCA_OUT, CTL_FD_UPS,
       CTL_FD_UDP };                             /* karidns-ctrl serve */
enum { CTL_TXFD_SET = 3, CTL_TXFD_RECORDS, CTL_TXFD_FLUSHED, CTL_TXFD_UDP };                                          /* karidns-ctrl-tx */

/* how they end; 0: they were asked to */
enum {
    CTL_EXIT_USAGE = 64,                         /* arguments that they do not know */
    CTL_EXIT_SELFTEST = 78,                      /* this OpenSSL cannot do it (14.8) */
    CTL_EXIT_SOCKET = 79,                        /* a UDP socket was connected, or lost its address: it has to be replaced (14.2) */
    CTL_EXIT_STATE = 80,                         /* the state directory, server.key or peers cannot be used (14.5) */
    CTL_EXIT_TORN = 81,                          /* a file was replaced, but it is not sure to stay (14.5) */
    CTL_EXIT_LINK = 82,                          /* CTL_LINK_VERSION of the manager is another one */
    CTL_EXIT_PARTNER = 83,                       /* the other program has ended */
    CTL_EXIT_BACKEND = 84                        /* the connection to the Backend has ended (14.7) */
};

/* --- records: kind, sock, family, reserved, port (2), length (2), address (16), payload ----------------------------------------------------- */
enum { CTL_TX_SEND = 0, CTL_TX_FLUSH = 1 };
#define CTL_TX_SOCKS 8
#define CTL_TXREC_HDR 24
#define CTL_TX_PAYLOAD_MIN 33                    /* the shortest datagram of the protocol (7.4) */
#define CTL_TXREC_MAX (CTL_TXREC_HDR + CTL_DGRAM_MAX)
typedef struct {
    uint8_t kind, sock;
    ctl_addr_t to;                               /* zero for FLUSH */
    uint16_t len;                                /* of the payload */
} ctl_txrec_t;
size_t ctl_txrec_put(uint8_t out[CTL_TXREC_MAX], const ctl_txrec_t *r, const uint8_t *payload);
int ctl_txrec_get(const uint8_t in[CTL_TXREC_HDR], ctl_txrec_t *r);

typedef struct {
    size_t have;
    ctl_txrec_t rec;                             /* valid from CTL_TXREC_HDR octets on */
    uint8_t b[CTL_TXREC_MAX];
} ctl_txrec_rd_t;
/* where the next octets go, and how many: never beyond the end of the record that is being read */
uint8_t *ctl_txrec_room(ctl_txrec_rd_t *r, size_t *n);
/* n octets have come.  1: r->rec is whole, its payload is at r->b + CTL_TXREC_HDR until the next call of ctl_txrec_room(); 0: not yet;
 * CTL_ERR: not a record, and there is no way to find the next one */
int ctl_txrec_took(ctl_txrec_rd_t *r, size_t n);

/* --- configuration sets: "KCC1", version, flags, reserved (2), length (4), body ----------------------------------------------------------------- */
#define CTL_ALLOW_MAX 128
#define CTL_RATE_MIN 1000000ULL                  /* bulk-rate-limit, bit/s */
#define CTL_RATE_MAX 10000000000ULL
#define CTL_SET_HDR 12
#define CTL_SET_MAX (CTL_SET_HDR + 18 + 18 * CTL_ALLOW_MAX)
typedef struct {
    uint8_t family, prefix;
    uint8_t addr[16];                            /* IPv4: the first 4 octets, the rest zero */
} ctl_prefix_t;
typedef struct {
    uint32_t ceiling;                            /* CTL_R_* */
    uint64_t rate;                               /* bulk-rate-limit, bit/s */
    uint32_t dgrams;                             /* the helper's ceiling, datagrams per second */
    bool allow_set;                              /* allow-from is configured; false: every address */
    uint16_t nallow;
    ctl_prefix_t allow[CTL_ALLOW_MAX];
} ctl_set_t;
/* the larger of 20,000/s and 1.5 x rate / 9,600 bit: never tighter than what the protocol process may send (14.2) */
uint32_t ctl_set_dgrams(uint64_t rate);
size_t ctl_set_put(uint8_t out[CTL_SET_MAX], const ctl_set_t *s);
bool ctl_set_allowed(const ctl_set_t *s, const ctl_addr_t *a);

typedef struct {
    size_t have;
    uint8_t b[CTL_SET_MAX];
} ctl_set_rd_t;
uint8_t *ctl_set_room(ctl_set_rd_t *r, size_t *n);
/* 1: *s is a whole new set; 0: not yet, *s is as it was; CTL_ERR: not a set.  The writer is root, so that is a mistake and not an attack */
int ctl_set_took(ctl_set_rd_t *r, size_t n, ctl_set_t *s);

/* --- the sockets to the upstreams (14.11): messages on CTL_FD_UPS, a one-way socket pair, each about one address: "KCU1", kind, family, port (2), address (16) -------------- */
#define CTL_UPMSG_LEN 24
typedef struct {
    bool gone;                                   /* no feed is taken from there any more; else one descriptor comes with the message: a UDP socket that is connected to the address, in place of
                                                  * the one before */
    ctl_addr_t to;
} ctl_upmsg_t;
void ctl_upmsg_put(uint8_t out[CTL_UPMSG_LEN], const ctl_upmsg_t *m);
int ctl_upmsg_get(const uint8_t *in, size_t len, ctl_upmsg_t *m);

/* --- the guards of the helper (the table of 14.2) ------------------------------------------------------------------------------------------------- */
enum {
    CTL_TXG_SEND = 0,                            /* it may leave */
    CTL_TXG_TYPE,                                /* not a datagram that a responder sends */
    CTL_TXG_ADDRESS,                             /* never a destination: port 0, multicast, link-local ..., or of another family than the socket */
    CTL_TXG_ALLOW,                               /* outside allow-from */
    CTL_TXG_HS_RATE,                             /* answers to handshakes */
    CTL_TXG_RATE,                                /* all datagrams, or all octets */
    CTL_TXG_COUNT
};
typedef struct {
    ctl_rate_t r_dgrams, r_octets;
    ctl_bucket_t hs, dgrams, octets;
} ctl_txguard_t;
/* at the start, and with every new set */
void ctl_txguard_init(ctl_txguard_t *g, const ctl_set_t *s, uint64_t mono);
/* r and payload: from ctl_txrec_took(), r->kind CTL_TX_SEND.  family: of the socket r->sock */
int ctl_txguard(ctl_txguard_t *g, const ctl_set_t *s, uint8_t family, const ctl_txrec_t *r, const uint8_t *payload, uint64_t mono);
/* a unicast address that an answer can go to; the port is not looked at */
bool ctl_tx_address_ok(const ctl_addr_t *a);

#endif
